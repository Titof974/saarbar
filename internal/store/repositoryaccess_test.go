package store

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

func manual(name, address string) RepositoryAccess {
	return RepositoryAccess{Repository: name, Address: address, Method: "ssh", Host: "gitlab",
		Secret: "v1:sealed", PublicKey: "ssh-ed25519 AAAA saarbar@" + name, CreatedBy: "ana"}
}

func TestARepositoryAddedByHandIsKeptWithItsAccess(t *testing.T) {
	s := open(t)
	a, err := s.AddManualRepository(manual("widgets", "git@gitlab.example.org:acme/widgets.git"))
	if err != nil {
		t.Fatal(err)
	}
	if a.RepositoryID == 0 || a.Method != "ssh" || a.Host != "gitlab" || a.Secret != "v1:sealed" ||
		a.CreatedBy != "ana" || a.UpdatedBy != "ana" || a.CreatedAt == "" || len(a.Branches) != 0 {
		t.Errorf("added = %+v", a)
	}
	// The repository is one like any other: a request naming it by another spelling finds it.
	if id, name, err := s.RepositoryByAddress("ssh://git@gitlab.example.org/acme/widgets"); err != nil ||
		id != a.RepositoryID || name != "widgets" {
		t.Errorf("by address: %d %q %v", id, name, err)
	}
	// Its secret and its host keys never leave in JSON.
	a.HostKeys = "gitlab.example.org ssh-ed25519 AAAA"
	raw, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "v1:sealed") || strings.Contains(string(raw), "gitlab.example.org ssh-ed25519") {
		t.Errorf("JSON = %s", raw)
	}

	for _, again := range []RepositoryAccess{
		manual("widgets", "git@gitlab.example.org:acme/other.git"),
		manual("other", "https://gitlab.example.org/acme/widgets"),
	} {
		if _, err := s.AddManualRepository(again); !errors.Is(err, ErrExists) {
			t.Errorf("%s at %s: %v, want ErrExists", again.Repository, again.Address, err)
		}
	}
	if _, err := s.RepositoryAccessNamed("other"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a refused repository was kept: %v", err)
	}
}

func TestTheRepositoriesAddedByHandListTheirBranches(t *testing.T) {
	s := open(t)
	a, err := s.AddManualRepository(manual("widgets", "git@gitlab.example.org:acme/widgets.git"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddManualRepository(manual("tools", "git@gitlab.example.org:acme/tools.git")); err != nil {
		t.Fatal(err)
	}
	for _, b := range []string{"release/1", "main"} {
		if _, err := s.AddBranch(a.RepositoryID, b, nil); err != nil {
			t.Fatal(err)
		}
	}
	// A request's branch is a merge request's, not one watched.
	if _, err := s.EnsureBranch(a.RepositoryID, "feature/x"); err != nil {
		t.Fatal(err)
	}
	// A repository of the organization is not listed.
	if _, err := s.EnsureRepository(Unassigned, "api", "https://github.com/acme/api"); err != nil {
		t.Fatal(err)
	}
	list, err := s.ManualRepositories()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[0].Repository != "tools" || list[1].Repository != "widgets" ||
		!slices.Equal(list[1].Branches, []string{"main", "release/1"}) || len(list[0].Branches) != 0 {
		t.Errorf("listed = %+v", list)
	}
}

func TestUpdatingARepositorysAccess(t *testing.T) {
	s := open(t)
	a, err := s.AddManualRepository(manual("widgets", "git@gitlab.example.org:acme/widgets.git"))
	if err != nil {
		t.Fatal(err)
	}
	// The host keys of the first contact are kept, and never replaced from a check.
	if err := s.RecordHostKeys("widgets", "first"); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordHostKeys("widgets", "second"); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.RepositoryAccessNamed("widgets"); got.HostKeys != "first" {
		t.Errorf("host keys = %q", got.HostKeys)
	}
	a.Secret, a.PublicKey, a.HostKeys, a.Host, a.UpdatedBy = "v1:other", "ssh-ed25519 BBBB", "", "forgejo", "bo"
	if err := s.UpdateRepositoryAccess(a); err != nil {
		t.Fatal(err)
	}
	got, err := s.RepositoryAccessNamed("widgets")
	if err != nil {
		t.Fatal(err)
	}
	if got.Secret != "v1:other" || got.PublicKey != "ssh-ed25519 BBBB" || got.HostKeys != "" ||
		got.Host != "forgejo" || got.UpdatedBy != "bo" || got.CreatedBy != "ana" {
		t.Errorf("updated = %+v", got)
	}
	a.RepositoryID = 999
	if err := s.UpdateRepositoryAccess(a); !errors.Is(err, ErrNotFound) {
		t.Errorf("updating a missing repository: %v", err)
	}
}

// A repository added by hand outlives its last branch, keeping its key, and goes only when
// it is removed itself, with every branch and what was recorded against them.
func TestARepositoryAddedByHandGoesWhenRemoved(t *testing.T) {
	s := open(t)
	a, err := s.AddManualRepository(manual("widgets", "git@gitlab.example.org:acme/widgets.git"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"main", "release/1"} {
		if _, err := s.AddBranch(a.RepositoryID, name, []Target{{Medium: "email", Address: "ana@example.com"}}); err != nil {
			t.Fatal(err)
		}
	}
	b, err := s.FindBranch("widgets", "main")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.QueueCheck(b.ID, "manual"); err != nil {
		t.Fatal(err)
	}
	release, err := s.FindBranch("widgets", "release/1")
	if err != nil {
		t.Fatal(err)
	}
	if gone, err := s.DeleteBranch(release.ID); err != nil || gone {
		t.Fatalf("deleting a branch: %v, repository removed %v", err, gone)
	}
	if gone, err := s.DeleteBranch(b.ID); err != nil || gone {
		t.Fatalf("deleting the last branch: %v, repository removed %v", err, gone)
	}
	if _, err := s.RepositoryAccessNamed("widgets"); err != nil {
		t.Fatalf("the repository went with its last branch: %v", err)
	}
	if _, err := s.AddBranch(a.RepositoryID, "main", nil); err != nil {
		t.Fatal(err)
	}

	if err := s.DeleteRepository("widgets"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RepositoryAccessNamed("widgets"); !errors.Is(err, ErrNotFound) {
		t.Errorf("access after the removal: %v", err)
	}
	if _, _, err := s.RepositoryNamed("widgets"); !errors.Is(err, ErrNotFound) {
		t.Errorf("repository after the removal: %v", err)
	}
	if _, err := s.FindBranch("widgets", "main"); !errors.Is(err, ErrNotFound) {
		t.Errorf("branch after the removal: %v", err)
	}
	if err := s.DeleteRepository("widgets"); !errors.Is(err, ErrNotFound) {
		t.Errorf("removing it again: %v", err)
	}
	// One of the organization is not removed this way.
	if _, err := s.EnsureRepository(Unassigned, "api", "https://github.com/acme/api"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteRepository("api"); !errors.Is(err, ErrNotFound) {
		t.Errorf("removing a repository of the organization: %v", err)
	}
}
