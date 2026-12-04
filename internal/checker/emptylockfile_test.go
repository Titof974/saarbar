package checker

import (
	"context"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/scanner"
	"github.com/canarytech-io/saarbar/internal/store"
)

// emptyResolved is Swift's lockfile for a project that pulls no package.
const emptyResolved = "{\n  \"originHash\" : \"0\",\n  \"pins\" : [ ],\n  \"version\" : 2\n}\n"

// committed makes a repository whose one commit holds the files given, by path.
func committed(t *testing.T, files map[string]string) string {
	t.Helper()
	repo := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.org",
			"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.org")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	run("init", "--quiet", "--initial-branch", "main")
	for path, body := range files {
		full := filepath.Join(repo, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	run("add", ".")
	run("commit", "--quiet", "-m", "files")
	return repo
}

// emptyScanner is an osv-scanner that reads the lockfile named and finds no package in it,
// as osv-scanner 2.5.1 does with a Package.resolved that pins nothing: it says so on its
// standard error and exits as when there is nothing to scan.
func emptyScanner(t *testing.T, lockfile string) *scanner.Scanner {
	t.Helper()
	fake := filepath.Join(t.TempDir(), "osv-scanner")
	script := "#!/bin/sh\n" +
		"if [ \"$1\" = --version ]; then echo 'osv-scanner version: 2.5.1'; exit 0; fi\n" +
		"echo 'Scanning dir .' >&2\n" +
		"echo \"Scanned $PWD/" + lockfile + " file and found 0 packages\" >&2\n" +
		"echo 'No package sources found, --help for usage information.' >&2\n" +
		"exit 128\n"
	if err := os.WriteFile(fake, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return scanner.New(fake)
}

// A branch whose lockfile pins no package has nothing to be vulnerable in: its check
// succeeds, empty, where a branch with no lockfile at all fails.
func TestABranchWhoseLockfileListsNothingIsCheckedClean(t *testing.T) {
	const lockfile = "App.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved"
	repo := committed(t, map[string]string{lockfile: emptyResolved})
	s, b := newStoreAt(t, repo)
	notifier := &recorder{}
	c := &Checker{Store: s, Scanner: emptyScanner(t, lockfile), Notifier: notifier,
		Workdir: t.TempDir(), Timeout: time.Minute, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	id, _ := s.QueueCheck(b.ID, store.TriggerManual)
	if err := c.Run(context.Background(), id, b); err != nil {
		t.Fatalf("the check failed: %v", err)
	}
	got, _ := s.Check(id)
	if got.Status != store.StatusSucceeded || got.Counts.Total() != 0 {
		t.Errorf("check = %+v, want succeeded with nothing found", got)
	}
	if got.Revision == nil || *got.Revision == "" || got.ScannerVersion == nil || *got.ScannerVersion != "2.5.1" {
		t.Errorf("check = %+v, want the commit and the scanner's version", got)
	}
	if notifier.calls != 0 {
		t.Errorf("notified %d times about a branch with nothing in it", notifier.calls)
	}
}

// The real scanner, given a Swift project that pulls no package, has the check succeed.
func TestTheRealScannerChecksAnEmptyPackageResolvedClean(t *testing.T) {
	path, err := exec.LookPath("osv-scanner")
	if err != nil {
		t.Skip("osv-scanner not installed")
	}
	repo := committed(t, map[string]string{
		"App.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved": emptyResolved})
	s, b := newStoreAt(t, repo)
	c := &Checker{Store: s, Scanner: scanner.New(path), Notifier: &recorder{}, Workdir: t.TempDir(),
		Timeout: 2 * time.Minute, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	id, _ := s.QueueCheck(b.ID, store.TriggerManual)
	if err := c.Run(context.Background(), id, b); err != nil {
		t.Fatalf("the check failed: %v", err)
	}
	if got, _ := s.Check(id); got.Status != store.StatusSucceeded {
		t.Errorf("check = %+v, want succeeded", got)
	}
}

// An uploaded SBOM in which the scanner finds no package it can match fails, saying why,
// rather than being taken for an image with nothing installed.
func TestAnSBOMWithNoPackageItCanMatchFails(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	b, err := s.EnsureSBOMBranch(store.Unassigned, "api-image", "production")
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"name":"x"}]}`)
	if err := s.PutSBOM(b.ID, store.SBOM{Format: "cyclonedx", SpecVersion: "1.6",
		Digest: store.Digest(body), UploadedAt: store.Now(), Body: body}); err != nil {
		t.Fatal(err)
	}
	c := &Checker{Store: s, Scanner: emptyScanner(t, "bom.cdx.json"), Workdir: t.TempDir(),
		Timeout: time.Minute, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	id, _ := s.QueueCheck(b.ID, store.TriggerManual)
	if err := c.Run(context.Background(), id, b); err == nil {
		t.Fatal("an SBOM with no package to match was checked")
	}
	got, _ := s.Check(id)
	if got.Status != store.StatusFailed || got.Error == nil ||
		*got.Error != "the scanner found no package it can match in the SBOM: none carries a purl" {
		t.Errorf("check = %v, %v, want it failed for want of a purl", got.Status, got.Error)
	}
}
