package store

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

func watchTags(t *testing.T, s *Store, name string, rules ...TagRule) TagWatch {
	t.Helper()
	created, err := s.PutTagWatch(TagWatch{Repository: name, Rules: rules,
		Targets: []Target{{Medium: MediumEmail, Address: "team@example.org"}}}, "alice")
	if err != nil || !created {
		t.Fatalf("watching the tags of %s: created %v, %v", name, created, err)
	}
	w, err := s.TagWatchNamed(name)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// A repository's tags followed are branches of source tag beside the dashboard's, which the
// readings add and delete without touching the others.
func TestATagWatchFollowsTheTagsRead(t *testing.T) {
	s := open(t)
	id := seed(t, s, "api", "main", "v1.1.0")
	w := watchTags(t, s, "api", TagRule{Range: ">=1.0.0", Latest: 3, Per: "minor"})
	if w.RepositoryID != id || w.Address != "https://git.example.org/api" || len(w.Rules) != 1 ||
		w.Rules[0].Per != "minor" || len(w.Branches) != 0 || w.CreatedBy != "alice" || len(w.Targets) != 1 {
		t.Errorf("watch = %+v", w)
	}

	added, removed, err := s.SetTagBranches(id, TagListing{Watch: w, Branches: []string{"v1.0.0", "v1.1.0", "v1.2.0"}})
	if err != nil || !slices.Equal(added, []string{"v1.0.0", "v1.2.0"}) || len(removed) != 0 {
		t.Fatalf("first reading: added %v, removed %v, %v", added, removed, err)
	}
	b, err := s.FindBranch("api", "v1.2.0")
	if err != nil {
		t.Fatal(err)
	}
	if b.Source != SourceTag || !b.Monitored() || b.RepoURL != "https://git.example.org/api" {
		t.Errorf("branch = %+v", b)
	}
	if targets, _ := s.Targets(b.ID); len(targets) != 1 || targets[0].Address != "team@example.org" {
		t.Errorf("targets = %+v, want the watch's", targets)
	}
	// The dashboard's branch of a tag's name is left to it, and the note says so.
	if own, err := s.FindBranch("api", "v1.1.0"); err != nil || own.Source != SourceDashboard {
		t.Errorf("the dashboard's branch = %+v, %v", own, err)
	}
	w, err = s.TagWatchNamed("api")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(w.Branches, []string{"v1.0.0", "v1.2.0"}) || w.ListedAt == "" ||
		!strings.Contains(w.ListNote, "v1.1.0") {
		t.Errorf("after the first reading: %+v", w)
	}

	// A tag no longer selected goes; the dashboard's branches stay whatever the reading says.
	added, removed, err = s.SetTagBranches(id, TagListing{Watch: w, Branches: []string{"v1.2.0", "v1.3.0"}, Note: "a note"})
	if err != nil || !slices.Equal(added, []string{"v1.3.0"}) || !slices.Equal(removed, []string{"v1.0.0"}) {
		t.Fatalf("second reading: added %v, removed %v, %v", added, removed, err)
	}
	for _, name := range []string{"main", "v1.1.0"} {
		if _, err := s.FindBranch("api", name); err != nil {
			t.Errorf("the dashboard's %s after a reading: %v", name, err)
		}
	}

	// A reading that failed changes no branch, and is recorded.
	if added, removed, err = s.SetTagBranches(id, TagListing{Watch: w, Error: "the host refused"}); err != nil ||
		added != nil || removed != nil {
		t.Fatalf("a failed reading: added %v, removed %v, %v", added, removed, err)
	}
	if w, _ = s.TagWatchNamed("api"); w.ListError != "the host refused" || len(w.Branches) != 2 {
		t.Errorf("after a failed reading: %+v", w)
	}
	if _, _, err := s.SetTagBranches(id+100, TagListing{}); !errors.Is(err, ErrNotFound) {
		t.Errorf("a repository not watched: %v", err)
	}
}

// A reading made for rules changed since is dropped; changing the rules keeps the branches,
// which the next reading sorts out, and forgets what the last reading said.
func TestATagWatchIsChangedAndStopped(t *testing.T) {
	s := open(t)
	id := seed(t, s, "api", "main")
	w := watchTags(t, s, "api", TagRule{Latest: 2})
	if _, _, err := s.SetTagBranches(id, TagListing{Watch: w, Branches: []string{"1.0.0"}, Note: "a note"}); err != nil {
		t.Fatal(err)
	}
	created, err := s.PutTagWatch(TagWatch{Repository: "api", Rules: []TagRule{{Range: "2.x"}}}, "bob")
	if err != nil || created {
		t.Fatalf("changing: created %v, %v", created, err)
	}
	if _, _, err := s.SetTagBranches(id, TagListing{Watch: w, Branches: []string{"2.0.0"}}); !errors.Is(err, ErrWatchChanged) {
		t.Errorf("a reading of the rules before: %v", err)
	}
	now, err := s.TagWatchNamed("api")
	if err != nil {
		t.Fatal(err)
	}
	if now.Rules[0].Range != "2.x" || now.UpdatedBy != "bob" || now.CreatedBy != "alice" || now.ListedAt != "" ||
		now.ListNote != "" || len(now.Targets) != 0 || !slices.Equal(now.Branches, []string{"1.0.0"}) {
		t.Errorf("watch = %+v", now)
	}
	if all, err := s.TagWatches(Everywhere); err != nil || len(all) != 1 {
		t.Errorf("watches = %+v, %v", all, err)
	}
	watchNginx(t, s, Unassigned)
	if git, err := s.GitRepositories(Everywhere); err != nil || len(git) != 1 || git[0].Name != "api" {
		t.Errorf("git repositories = %+v, %v, want api alone", git, err)
	}
	if none, err := s.GitRepositories(Within(5)); err != nil || len(none) != 0 {
		t.Errorf("git repositories of another project = %+v, %v", none, err)
	}
	if none, err := s.TagWatches(Within(5)); err != nil || len(none) != 0 {
		t.Errorf("watches of another project = %+v, %v", none, err)
	}

	branches, gone, err := s.DeleteTagWatch("api")
	if err != nil || gone || !slices.Equal(branches, []string{"1.0.0"}) {
		t.Fatalf("stopping: %v, repository gone %v, %v", branches, gone, err)
	}
	if _, err := s.TagWatchNamed("api"); !errors.Is(err, ErrNotFound) {
		t.Errorf("after the watch stopped: %v", err)
	}
	if _, err := s.FindBranch("api", "main"); err != nil {
		t.Errorf("the dashboard's branch after the watch stopped: %v", err)
	}
	if _, _, err := s.DeleteTagWatch("api"); !errors.Is(err, ErrNotFound) {
		t.Errorf("stopping twice: %v", err)
	}
}

// A repository whose tags are watched outlives its last branch, and goes with the watch when
// nothing else holds it.  Only a git repository's tags are watched.
func TestATagWatchHoldsItsRepository(t *testing.T) {
	s := open(t)
	id := seed(t, s, "api", "main")
	w := watchTags(t, s, "api")
	main, err := s.FindBranch("api", "main")
	if err != nil {
		t.Fatal(err)
	}
	if gone, err := s.DeleteBranch(main.ID); err != nil || gone {
		t.Fatalf("deleting the last branch: gone %v, %v", gone, err)
	}
	if _, _, err := s.SetTagBranches(id, TagListing{Watch: w, Branches: []string{"v2"}}); err != nil {
		t.Fatal(err)
	}
	if _, gone, err := s.DeleteTagWatch("api"); err != nil || !gone {
		t.Fatalf("stopping the watch of a repository with nothing else: gone %v, %v", gone, err)
	}
	if _, err := s.FindBranch("api", "v2"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a tag's branch after its repository went: %v", err)
	}

	if _, err := s.PutTagWatch(TagWatch{Repository: "nowhere"}, "bob"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a repository not held: %v", err)
	}
	if _, err := s.EnsureSBOMBranch(Unassigned, "appliance", "4.2"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutTagWatch(TagWatch{Repository: "appliance"}, "bob"); !errors.Is(err, ErrNotGitRepository) {
		t.Errorf("an SBOM subject: %v", err)
	}
	watchNginx(t, s, Unassigned)
	if _, err := s.PutTagWatch(TagWatch{Repository: "nginx"}, "bob"); !errors.Is(err, ErrNotGitRepository) {
		t.Errorf("an image watched: %v", err)
	}
}

// Removing a repository added by hand stops the watch of its tags with it.
func TestRemovingARepositoryStopsItsTagWatch(t *testing.T) {
	s := open(t)
	if _, err := s.AddManualRepository(manual("widgets", "git@gitlab.example.org:acme/widgets.git")); err != nil {
		t.Fatal(err)
	}
	w := watchTags(t, s, "widgets")
	if _, _, err := s.SetTagBranches(w.RepositoryID, TagListing{Watch: w, Branches: []string{"v1"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteRepository("widgets"); err != nil {
		t.Fatal(err)
	}
	if all, err := s.TagWatches(Everywhere); err != nil || len(all) != 0 {
		t.Errorf("watches after the repository went = %+v, %v", all, err)
	}
}
