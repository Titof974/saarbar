package tagwatch

import (
	"context"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/canarytech-io/saarbar/internal/git"
	"github.com/canarytech-io/saarbar/internal/store"
)

// remote makes a repository holding the tags given, all on one commit, and returns its path.
func remote(t *testing.T, tags ...string) string {
	t.Helper()
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.org",
			"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.org")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	run("init", "--quiet", "--initial-branch", "main")
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.org/m\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run("add", ".")
	run("commit", "--quiet", "-m", "first")
	for _, tag := range tags {
		run("tag", tag)
	}
	return dir
}

// held is a store holding a repository at an address, with a branch of its own, whose tags
// are watched by the rules given.
func held(t *testing.T, address string, rules ...store.TagRule) (*store.Store, store.TagWatch) {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "saarbar.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	id, err := s.EnsureRepository(store.Unassigned, "lib", address)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddBranch(id, "main", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutTagWatch(store.TagWatch{Repository: "lib", Rules: rules}, "alice"); err != nil {
		t.Fatal(err)
	}
	w, err := s.TagWatchNamed("lib")
	if err != nil {
		t.Fatal(err)
	}
	return s, w
}

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// A reading gives the repository a branch per tag selected, and takes those no longer
// selected away, the repository's own branch staying.
func TestAReadingFollowsTheTagsSelected(t *testing.T) {
	dir := remote(t, "v1.0.0", "v1.1.0", "v1.1.1", "v2.0.0", "nightly")
	s, w := held(t, dir, store.TagRule{Latest: 2, Per: "minor"})
	watcher := &Watcher{Store: s, Log: quiet()}
	if err := watcher.ListAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if w, _ = s.TagWatchNamed("lib"); !slices.Equal(w.Branches, []string{"v1.1.1", "v2.0.0"}) || w.ListError != "" ||
		w.ListedAt == "" {
		t.Errorf("after a reading: %+v", w)
	}

	if _, err := s.PutTagWatch(store.TagWatch{Repository: "lib", Rules: []store.TagRule{{Range: "1.0.0"}}}, "bob"); err != nil {
		t.Fatal(err)
	}
	if w, _ = s.TagWatchNamed("lib"); true {
		added, removed, err := watcher.List(context.Background(), w)
		if err != nil || !slices.Equal(added, []string{"v1.0.0"}) || !slices.Equal(removed, []string{"v1.1.1", "v2.0.0"}) {
			t.Errorf("after the rules changed: added %v, removed %v, %v", added, removed, err)
		}
	}
	if _, err := s.FindBranch("lib", "main"); err != nil {
		t.Errorf("the repository's own branch: %v", err)
	}
	// A reading made for rules changed since is dropped, quietly.
	stale := w
	stale.Rules = []store.TagRule{{Range: "2.x"}}
	if added, removed, err := watcher.List(context.Background(), stale); err != nil || added != nil || removed != nil {
		t.Errorf("a stale reading: added %v, removed %v, %v", added, removed, err)
	}
}

// A repository that cannot be read is recorded on its watch, and keeps its branches.
func TestAReadingThatFailsKeepsTheBranches(t *testing.T) {
	dir := remote(t, "v1.0.0")
	s, w := held(t, dir, store.TagRule{})
	watcher := &Watcher{Store: s, Log: quiet()}
	if _, _, err := watcher.List(context.Background(), w); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if _, _, err := watcher.List(context.Background(), w); err != nil {
		t.Fatal(err)
	}
	w, _ = s.TagWatchNamed("lib")
	if !strings.Contains(w.ListError, "reading the tags") || !slices.Equal(w.Branches, []string{"v1.0.0"}) {
		t.Errorf("after a failed reading: %+v", w)
	}
}

// access stands for the keys of a repository added by hand.
type access struct {
	auth  git.Auth
	err   error
	asked []string
}

func (a *access) Auth(_ context.Context, repository string) (git.Auth, bool, error) {
	a.asked = append(a.asked, repository)
	return a.auth, a.err == nil && a.auth != (git.Auth{}), a.err
}

func (a *access) RecordHostKeys(string, string) error { return nil }

// A preview says what the rules would select, and changes nothing; a repository added by hand
// is read with its own access.
func TestAPreviewChangesNothing(t *testing.T) {
	dir := remote(t, "v1.0.0", "v1.1.0", "release-candidate")
	s, w := held(t, dir, store.TagRule{})
	keys := &access{auth: git.Auth{Restrict: true}}
	watcher := &Watcher{Store: s, Access: keys, Log: quiet()}
	// The repository's own access allows no local path, which the reading is then refused.
	if _, _, _, failure := watcher.Preview(context.Background(), "lib", dir, w.Rules); failure == "" ||
		!slices.Equal(keys.asked, []string{"lib"}) {
		t.Errorf("a preview read without the repository's access: %q, asked %v", failure, keys.asked)
	}
	watcher.Access = nil
	followed, note, n, failure := watcher.Preview(context.Background(), "lib", dir, []store.TagRule{{Range: ">1.0.0"}})
	if failure != "" || !slices.Equal(followed, []string{"v1.1.0"}) || note != "" || n != 3 {
		t.Errorf("preview: %v, %q, %d, %q", followed, note, n, failure)
	}
	if _, _, _, failure := watcher.Preview(context.Background(), "lib", dir, []store.TagRule{{Pattern: "("}}); failure == "" {
		t.Error("a broken pattern previewed")
	}
	if w, _ = s.TagWatchNamed("lib"); len(w.Branches) != 0 || w.ListedAt != "" {
		t.Errorf("after previews: %+v", w)
	}
}
