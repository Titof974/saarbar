package checker

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/images"
	"github.com/canarytech-io/saarbar/internal/scanner"
	"github.com/canarytech-io/saarbar/internal/store"
)

// puller pulls an image as the test says, and records the images the checks are done with.
type puller struct {
	pull func(ctx context.Context, b store.Branch) (images.Pulled, error)
	done []images.Pulled
}

func (p *puller) Pull(ctx context.Context, b store.Branch) (images.Pulled, error) {
	return p.pull(ctx, b)
}

func (p *puller) Done(pulled images.Pulled) { p.done = append(p.done, pulled) }

// imageScanner is an osv-scanner that answers a scan of an image archive with one Alpine
// package's vulnerability, and fails anything else.
func imageScanner(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "osv-scanner")
	script := `#!/bin/sh
case "$1 $2 $3" in
"--version"*) echo "osv-scanner version: 2.5.1" ;;
"scan image --archive")
	echo '{"results": [{"source": {"path": "/lib/apk/db/installed", "type": "os"}, "packages": [
	  {"package": {"name": "busybox", "version": "1.36.1-r15", "ecosystem": "Alpine:v3.19"},
	   "vulnerabilities": [{"id": "ALPINE-CVE-2023-42363", "aliases": ["CVE-2023-42363"]}],
	   "groups": [{"ids": ["ALPINE-CVE-2023-42363"], "aliases": ["CVE-2023-42363"], "max_severity": "5.5"}]}]}]}'
	exit 1 ;;
*) exit 2 ;;
esac
`
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRunChecksAnImagesTag(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	if _, err := s.PutImageWatch(store.Unassigned, store.ImageWatch{Repository: "alpine", Reference: "docker.io/library/alpine",
		Mode: store.WatchTag, Pattern: "3.19.0", Platform: "linux/amd64"}, "alice"); err != nil {
		t.Fatal(err)
	}
	w, _ := s.ImageWatchNamed("alpine")
	if _, _, err := s.SetImageBranches(w.RepositoryID, store.Listing{Watch: w, Branches: []string{"3.19.0"}}); err != nil {
		t.Fatal(err)
	}
	b, err := s.FindBranch("alpine", "3.19.0")
	if err != nil {
		t.Fatal(err)
	}
	const digest = "sha256:51b67269f354137895d43f3b3d810bfacd3945438e94dc5ac55fdac340352f48"
	c := &Checker{Store: s, Scanner: scanner.New(imageScanner(t)), Workdir: t.TempDir(),
		Timeout: 30 * time.Second, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}

	// A server that pulls no image fails the check, and says why.
	id, _ := s.QueueCheck(b.ID, store.TriggerManual)
	if err := c.Run(context.Background(), id, b); err == nil {
		t.Fatal("a check with no puller succeeded")
	}

	p := &puller{pull: func(_ context.Context, got store.Branch) (images.Pulled, error) {
		if got.ID != b.ID {
			return images.Pulled{}, errors.New("another branch")
		}
		return images.Pulled{Archive: "/images/alpine.tar", Digest: digest, Tag: "3.19.0"}, nil
	}}
	c.Images = p
	id, _ = s.QueueCheck(b.ID, store.TriggerManual)
	if err := c.Run(context.Background(), id, b); err != nil {
		t.Fatal(err)
	}
	// The image scanned is given back, to be deleted when room is needed.
	if len(p.done) != 1 || p.done[0].Archive != "/images/alpine.tar" {
		t.Errorf("done = %+v", p.done)
	}
	got, err := s.Check(id)
	if err != nil {
		t.Fatal(err)
	}
	if got.Revision == nil || *got.Revision != digest || len(got.CommitTags) != 1 || got.CommitTags[0] != "3.19.0" {
		t.Errorf("check = %+v, want the digest and the tag", got)
	}
	findings, _ := s.Findings(id, "")
	if len(findings) != 1 || findings[0].Package != "busybox" || findings[0].SourcePath != "/lib/apk/db/installed" {
		t.Errorf("findings = %+v", findings)
	}

	// The registry's refusal is the check's failure.
	c.Images = &puller{pull: func(context.Context, store.Branch) (images.Pulled, error) {
		return images.Pulled{}, errors.New("the registry refused")
	}}
	id, _ = s.QueueCheck(b.ID, store.TriggerManual)
	if err := c.Run(context.Background(), id, b); err == nil {
		t.Fatal("a refused pull succeeded")
	}
	if got, _ := s.Check(id); got.Error == nil || *got.Error != "the registry refused" {
		t.Errorf("error = %v", got.Error)
	}
}
