package store

import (
	"errors"
	"slices"
	"testing"
)

func watchNginx(t *testing.T, s *Store, project int64) ImageWatch {
	t.Helper()
	w := ImageWatch{Repository: "nginx", Reference: "docker.io/library/nginx", Mode: WatchPattern,
		Pattern: `^1\.27`, Platform: "linux/amd64",
		Targets: []Target{{Medium: MediumEmail, Address: "team@example.org"}}}
	created, err := s.PutImageWatch(project, w, "alice")
	if err != nil || !created {
		t.Fatalf("watching: created %v, %v", created, err)
	}
	got, err := s.ImageWatchNamed("nginx")
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// An image watched is a repository with no address, in its project, whose branches follow
// the registry's tags as the readings find them.
func TestAnImageWatchFollowsTheTagsRead(t *testing.T) {
	s := open(t)
	p, err := s.AddProject("web", "Web", "alice")
	if err != nil {
		t.Fatal(err)
	}
	w := watchNginx(t, s, p.ID)
	if w.ProjectID != p.ID || w.Project != "web" || w.Mode != WatchPattern || w.Pattern != `^1\.27` ||
		len(w.Branches) != 0 || w.CreatedBy != "alice" || len(w.Targets) != 1 {
		t.Errorf("watch = %+v", w)
	}

	added, removed, err := s.SetImageBranches(w.RepositoryID, Listing{Watch: w, Branches: []string{"1.27.0", "1.27.1"}, Note: "2 of 300"})
	if err != nil || !slices.Equal(added, []string{"1.27.0", "1.27.1"}) || len(removed) != 0 {
		t.Fatalf("first reading: added %v, removed %v, %v", added, removed, err)
	}
	b, err := s.FindBranch("nginx", "1.27.1")
	if err != nil {
		t.Fatal(err)
	}
	if b.Source != SourceImage || b.RepoURL != "" || !b.Monitored() || b.ProjectID != p.ID {
		t.Errorf("branch = %+v", b)
	}
	if targets, _ := s.Targets(b.ID); len(targets) != 1 || targets[0].Address != "team@example.org" {
		t.Errorf("targets = %+v, want the watch's", targets)
	}
	if err := s.SetBranchDisabled(b.ID, true); err != nil {
		t.Fatal(err)
	}

	// A tag gone is deleted with its branch; one still followed keeps its branch, disabled.
	added, removed, err = s.SetImageBranches(w.RepositoryID, Listing{Watch: w, Branches: []string{"1.27.1", "1.27.2"}})
	if err != nil || !slices.Equal(added, []string{"1.27.2"}) || !slices.Equal(removed, []string{"1.27.0"}) {
		t.Fatalf("second reading: added %v, removed %v, %v", added, removed, err)
	}
	if again, _ := s.FindBranch("nginx", "1.27.1"); !again.Disabled || again.ID != b.ID {
		t.Errorf("1.27.1 = %+v, want the same branch, disabled", again)
	}
	if w, _ = s.ImageWatchNamed("nginx"); !slices.Equal(w.Branches, []string{"1.27.1", "1.27.2"}) || w.ListedAt == "" || w.ListNote != "" {
		t.Errorf("watch = %+v", w)
	}

	// A reading that failed says why, and changes no branch.
	if added, removed, err = s.SetImageBranches(w.RepositoryID, Listing{Watch: w, Error: "the registry refused"}); err != nil || added != nil || removed != nil {
		t.Errorf("failed reading: added %v, removed %v, %v", added, removed, err)
	}
	if w, _ = s.ImageWatchNamed("nginx"); w.ListError != "the registry refused" || len(w.Branches) != 2 {
		t.Errorf("watch = %+v", w)
	}
	if _, _, err := s.SetImageBranches(w.RepositoryID+100, Listing{}); !errors.Is(err, ErrNotFound) {
		t.Errorf("reading of no watch: %v", err)
	}

	// Deleting a branch keeps the watch's repository, which the next reading adds it to.
	if _, err := s.DeleteBranch(b.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteBranch(mustBranch(t, s, "nginx", "1.27.2").ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ImageWatchNamed("nginx"); err != nil {
		t.Errorf("the watch went with its last branch: %v", err)
	}
}

// A reading of the tags made for the watch as it was before a change, as the periodic one is
// while the watch is changed, is dropped: it changes neither the branches nor what the watch
// says of its last reading.  One made for the watch as it is now is taken.
func TestAReadingOfAWatchChangedSinceIsDropped(t *testing.T) {
	s := open(t)
	w := watchNginx(t, s, Unassigned)
	if _, _, err := s.SetImageBranches(w.RepositoryID, Listing{Watch: w, Branches: []string{"1.27.0"}}); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*ImageWatch){
		"reference": func(c *ImageWatch) { c.Reference = "ghcr.io/team/nginx" },
		"mode":      func(c *ImageWatch) { c.Mode, c.Pattern = WatchAll, "" },
		"pattern":   func(c *ImageWatch) { c.Pattern = `^1\.28` },
		"platform":  func(c *ImageWatch) { c.Platform = "linux/arm64" },
	} {
		stale := w
		change(&stale)
		added, removed, err := s.SetImageBranches(w.RepositoryID, Listing{Watch: stale, Branches: []string{"1.27.1"}})
		if !errors.Is(err, ErrWatchChanged) || added != nil || removed != nil {
			t.Errorf("%s changed: added %v, removed %v, %v", name, added, removed, err)
		}
	}
	if got, _ := s.ImageWatchNamed("nginx"); !slices.Equal(got.Branches, []string{"1.27.0"}) {
		t.Errorf("branches = %v, want those of the reading taken", got.Branches)
	}

	changed := w
	changed.Pattern = `^1\.28`
	if _, err := s.PutImageWatch(Unassigned, changed, "bob"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.SetImageBranches(w.RepositoryID, Listing{Watch: w, Error: "the registry refused"}); !errors.Is(err, ErrWatchChanged) {
		t.Errorf("a failed reading of the watch as it was: %v", err)
	}
	now, _ := s.ImageWatchNamed("nginx")
	if now.ListedAt != "" || now.ListError != "" {
		t.Errorf("watch = %+v, want no reading since the change", now)
	}
	added, removed, err := s.SetImageBranches(w.RepositoryID, Listing{Watch: now, Branches: []string{"1.28.0"}})
	if err != nil || !slices.Equal(added, []string{"1.28.0"}) || !slices.Equal(removed, []string{"1.27.0"}) {
		t.Errorf("a reading of the watch as it is: added %v, removed %v, %v", added, removed, err)
	}
}

func mustBranch(t *testing.T, s *Store, repository, branch string) Branch {
	t.Helper()
	b, err := s.FindBranch(repository, branch)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Changing a watch keeps its project and its branches, which the next reading sorts out,
// and forgets what the last reading said.  A name a git repository or an SBOM subject goes
// by is no image's, and an image's is no SBOM subject's.
func TestAnImageWatchIsChangedAndStopped(t *testing.T) {
	s := open(t)
	w := watchNginx(t, s, Unassigned)
	if _, _, err := s.SetImageBranches(w.RepositoryID, Listing{Watch: w, Branches: []string{"1.27.0"}, Note: "a note"}); err != nil {
		t.Fatal(err)
	}
	created, err := s.PutImageWatch(7, ImageWatch{Repository: "nginx", Reference: "docker.io/library/nginx",
		Mode: WatchTag, Pattern: "stable", Platform: "linux/arm64"}, "bob")
	if err != nil || created {
		t.Fatalf("changing: created %v, %v", created, err)
	}
	w, err = s.ImageWatchNamed("nginx")
	if err != nil {
		t.Fatal(err)
	}
	if w.ProjectID != Unassigned || w.Mode != WatchTag || w.Pattern != "stable" || w.Platform != "linux/arm64" ||
		w.UpdatedBy != "bob" || w.CreatedBy != "alice" || w.ListedAt != "" || w.ListNote != "" ||
		len(w.Targets) != 0 || !slices.Equal(w.Branches, []string{"1.27.0"}) {
		t.Errorf("watch = %+v", w)
	}
	if all, err := s.ImageWatches(Everywhere); err != nil || len(all) != 1 {
		t.Errorf("watches = %+v, %v", all, err)
	}
	if none, err := s.ImageWatches(Within(5)); err != nil || len(none) != 0 {
		t.Errorf("watches of another project = %+v, %v", none, err)
	}

	seed(t, s, "api", "main")
	if _, err := s.PutImageWatch(Unassigned, ImageWatch{Repository: "api", Reference: "docker.io/library/api",
		Mode: WatchAll, Platform: "linux/amd64"}, "bob"); !errors.Is(err, ErrNotImageWatch) {
		t.Errorf("a git repository's name: %v", err)
	}
	if _, err := s.EnsureSBOMBranch(Unassigned, "appliance", "4.2"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutImageWatch(Unassigned, ImageWatch{Repository: "appliance", Reference: "docker.io/library/a",
		Mode: WatchAll, Platform: "linux/amd64"}, "bob"); !errors.Is(err, ErrNotImageWatch) {
		t.Errorf("an SBOM subject's name: %v", err)
	}
	if _, err := s.EnsureSBOMBranch(Unassigned, "nginx", "1.27.0"); !errors.Is(err, ErrNotSBOMSubject) {
		t.Errorf("an SBOM uploaded to an image: %v", err)
	}
	if _, err := s.CreateMachine(Unassigned, "nginx", "staging", "hash", "hint", "bob"); !errors.Is(err, ErrNotSBOMSubject) {
		t.Errorf("a machine made in an image's repository: %v", err)
	}

	if err := s.DeleteImageWatch("nginx"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ImageWatchNamed("nginx"); !errors.Is(err, ErrNotFound) {
		t.Errorf("after the watch stopped: %v", err)
	}
	if _, err := s.FindBranch("nginx", "1.27.0"); !errors.Is(err, ErrNotFound) {
		t.Errorf("its branch stayed: %v", err)
	}
	if err := s.DeleteImageWatch("nginx"); !errors.Is(err, ErrNotFound) {
		t.Errorf("stopping it again: %v", err)
	}
	// The name is free again, for a git repository as for another image.
	if _, err := s.EnsureSBOMBranch(Unassigned, "nginx", "1.27.0"); err != nil {
		t.Errorf("the name stayed taken: %v", err)
	}
}

func TestRegistryLogins(t *testing.T) {
	s := open(t)
	if _, err := s.RegistryLoginOf("ghcr.io"); !errors.Is(err, ErrNotFound) {
		t.Errorf("before any: %v", err)
	}
	for _, l := range []RegistryLogin{
		{Host: "ghcr.io", Username: "bot", Secret: "sealed-1", SecretHint: "…ab12", UpdatedBy: "alice", UpdatedAt: Now(),
			ProjectIDs: []int64{1, 2}},
		{Host: "ghcr.io", Username: "robot", Secret: "sealed-2", SecretHint: "…cd34", UpdatedBy: "bob", UpdatedAt: Now(),
			ProjectIDs: []int64{3, Unassigned}},
		{Host: "docker.io", Username: "me", Secret: "sealed-3", SecretHint: "…ef56", UpdatedBy: "bob", UpdatedAt: Now()},
	} {
		if err := s.SetRegistryLogin(l); err != nil {
			t.Fatal(err)
		}
	}
	all, err := s.RegistryLogins()
	// A login kept again is given to the projects it is kept for, and those alone.
	if err != nil || len(all) != 2 || all[0].Host != "docker.io" || len(all[0].ProjectIDs) != 0 ||
		!slices.Equal(all[1].ProjectIDs, []int64{Unassigned, 3}) {
		t.Fatalf("logins = %+v, %v", all, err)
	}
	l, err := s.RegistryLoginOf("ghcr.io")
	if err != nil || l.Username != "robot" || l.Secret != "sealed-2" || l.UpdatedBy != "bob" ||
		!slices.Equal(l.ProjectIDs, []int64{Unassigned, 3}) {
		t.Errorf("login = %+v, %v", l, err)
	}
	if err := s.DeleteRegistryLogin("ghcr.io"); err != nil {
		t.Fatal(err)
	}
	// Its projects go with it: kept again, it is given to none it is not kept for.
	if err := s.SetRegistryLogin(RegistryLogin{Host: "ghcr.io", Username: "bot", Secret: "sealed-4", UpdatedBy: "bob",
		UpdatedAt: Now()}); err != nil {
		t.Fatal(err)
	}
	if l, err := s.RegistryLoginOf("ghcr.io"); err != nil || len(l.ProjectIDs) != 0 {
		t.Errorf("kept again = %+v, %v", l, err)
	}
	if err := s.DeleteRegistryLogin("ghcr.io"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteRegistryLogin("ghcr.io"); !errors.Is(err, ErrNotFound) {
		t.Errorf("removing it again: %v", err)
	}
}

// A project deleted is taken from the logins given to it, so that one made later under its
// id is given none of them.
func TestAProjectDeletedIsTakenFromTheLogins(t *testing.T) {
	s := open(t)
	p, err := s.AddProject("web", "Web", "alice")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetRegistryLogin(RegistryLogin{Host: "ghcr.io", Username: "bot", Secret: "sealed", UpdatedBy: "alice",
		UpdatedAt: Now(), ProjectIDs: []int64{p.ID, Unassigned}}); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteProject(p.ID); err != nil {
		t.Fatal(err)
	}
	if l, err := s.RegistryLoginOf("ghcr.io"); err != nil || !slices.Equal(l.ProjectIDs, []int64{Unassigned}) {
		t.Errorf("login = %+v, %v", l, err)
	}
}
