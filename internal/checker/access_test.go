package checker

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/git"
	"github.com/canarytech-io/saarbar/internal/scanner"
	"github.com/canarytech-io/saarbar/internal/store"
)

// access answers for one repository added by hand, and records the host keys kept.
type access struct {
	repository string
	auth       git.Auth
	err        error
	kept       map[string]string
}

func (a *access) Auth(_ context.Context, repository string) (git.Auth, bool, error) {
	if a.err != nil {
		return git.Auth{}, false, a.err
	}
	if repository != a.repository {
		return git.Auth{}, false, nil
	}
	return a.auth, true, nil
}

func (a *access) RecordHostKeys(repository, keys string) error {
	if a.kept == nil {
		a.kept = map[string]string{}
	}
	a.kept[repository] = keys
	return nil
}

// local makes a repository on disk with one commit on main.
func local(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, args := range [][]string{
		{"init", "--quiet", "--initial-branch", "main"},
		{"-c", "user.name=t", "-c", "user.email=t@example.org", "commit", "--quiet", "--allow-empty", "-m", "first"},
	} {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	return dir
}

// failure runs a check of the branch and returns the error it recorded.
func failure(t *testing.T, c *Checker, s *store.Store, b store.Branch) string {
	t.Helper()
	id, _ := s.QueueCheck(b.ID, store.TriggerManual)
	if err := c.Run(context.Background(), id, b); err == nil {
		t.Fatal("the check succeeded")
	}
	got, _ := s.Check(id)
	if got.Error == nil {
		t.Fatalf("check = %+v", got)
	}
	return *got.Error
}

func newAccessChecker(t *testing.T, s *store.Store, a Access) *Checker {
	t.Helper()
	// The scanner is missing, so that a check that fetched fails right after.
	return &Checker{Store: s, Scanner: scanner.New(filepath.Join(t.TempDir(), "no-scanner")), Workdir: t.TempDir(),
		Timeout: time.Minute, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Access: a}
}

// A repository added by hand is fetched with its own access; another is fetched as before.
func TestARepositoryAddedByHandIsFetchedWithItsOwnAccess(t *testing.T) {
	s, b := newStoreAt(t, local(t))

	// Its own access, restricted to https and ssh, refuses the local path.
	c := newAccessChecker(t, s, &access{repository: "p", auth: git.Auth{Restrict: true}})
	if got := failure(t, c, s, b); !strings.Contains(got, "transport 'file' not allowed") {
		t.Errorf("error = %q, want the fetch refused", got)
	}
	// Not its own, it is fetched: the check fails only past the fetch, at the scanner.
	c = newAccessChecker(t, s, &access{repository: "other", auth: git.Auth{Restrict: true}})
	if got := failure(t, c, s, b); strings.Contains(got, "fetching") || strings.Contains(got, "not allowed") {
		t.Errorf("error = %q, want the fetch to pass", got)
	}
	// An access that cannot be read fails the check rather than fall back on the token.
	c = newAccessChecker(t, s, &access{err: errors.New("sealed under another secret key")})
	if got := failure(t, c, s, b); !strings.Contains(got, "another secret key") {
		t.Errorf("error = %q", got)
	}
}

// The keys an SSH host answers with at the first contact are kept.
func TestTheHostKeysOfTheFirstContactAreKept(t *testing.T) {
	src := local(t)
	dir := t.TempDir()
	// An ssh that records a host key when asked to accept a new one, then runs on this
	// machine the command git gives it.
	script := `#!/bin/sh
for a in "$@"; do case "$a" in UserKnownHostsFile=*) kh="${a#UserKnownHostsFile=}";; esac; done
echo "example.org ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFake" >> "$kh"
for last; do :; done
exec sh -c "$last"
`
	if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	s, b := newStoreAt(t, "git@example.org:"+src)
	a := &access{repository: "p", auth: git.Auth{SSHKey: "key", Restrict: true}}
	failure(t, newAccessChecker(t, s, a), s, b)
	if got := a.kept["p"]; !strings.HasPrefix(got, "example.org ssh-ed25519 ") {
		t.Errorf("kept = %q", got)
	}
}
