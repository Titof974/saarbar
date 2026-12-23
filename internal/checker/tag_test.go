package checker

import (
	"context"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/scanner"
	"github.com/canarytech-io/saarbar/internal/store"
)

// oneName builds a repository whose tag v1.0.0 and branch v1.0.0 are on different commits,
// held by a store as lib, and returns the store, the repository's id and
// the two commits.
func oneName(t *testing.T) (s *store.Store, repository int64, tagged, branched string) {
	t.Helper()
	repo := t.TempDir()
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.org",
			"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.org")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	git("init", "--quiet", "--initial-branch", "main")
	// The fake scanner finds packages only where there is an SBOM.
	if err := os.WriteFile(filepath.Join(repo, "bom.cdx.json"), []byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","version":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	git("add", ".")
	git("commit", "--quiet", "-m", "released")
	git("tag", "-a", "v1.0.0", "-m", "one")
	tagged = git("rev-parse", "HEAD")
	git("checkout", "--quiet", "-b", "v1.0.0")
	git("commit", "--quiet", "--allow-empty", "-m", "a branch of the tag's name")
	branched = git("rev-parse", "HEAD")
	git("checkout", "--quiet", "main")

	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	repository, err = s.EnsureRepository(store.Unassigned, "lib", repo)
	if err != nil {
		t.Fatal(err)
	}
	return s, repository, tagged, branched
}

// revisionChecked checks a branch and returns the commit the check reports.
func revisionChecked(t *testing.T, s *store.Store, b store.Branch) string {
	t.Helper()
	c := &Checker{Store: s, Scanner: scanner.New(fakeScanner(t)), Workdir: t.TempDir(),
		Timeout: 30 * time.Second, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	id, err := s.QueueCheck(b.ID, store.TriggerManual)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Run(context.Background(), id, b); err != nil {
		t.Fatal(err)
	}
	got, err := s.Check(id)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != store.StatusSucceeded || got.Revision == nil {
		t.Fatalf("check = %+v, want it to succeed at a commit", got)
	}
	return *got.Revision
}

// A tag's branch checks the commit the tag names, even where the remote has a branch of the
// same name elsewhere.
func TestRunChecksATagNotABranchOfItsName(t *testing.T) {
	s, _, tagged, _ := oneName(t)
	if _, err := s.PutTagWatch(store.TagWatch{Repository: "lib"}, "alice"); err != nil {
		t.Fatal(err)
	}
	w, err := s.TagWatchNamed("lib")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.SetTagBranches(w.RepositoryID, store.TagListing{Watch: w, Branches: []string{"v1.0.0"}}); err != nil {
		t.Fatal(err)
	}
	b, err := s.FindBranch("lib", "v1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if got := revisionChecked(t, s, b); got != tagged {
		t.Errorf("checked %s, want the tag's commit %s", got, tagged)
	}
}

// A branch is checked at its own tip, even where the remote has a tag of the same name
// elsewhere.
func TestRunChecksABranchNotATagOfItsName(t *testing.T) {
	s, repository, _, branched := oneName(t)
	b, err := s.EnsureBranch(repository, "v1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if got := revisionChecked(t, s, b); got != branched {
		t.Errorf("checked %s, want the branch's tip %s", got, branched)
	}
}
