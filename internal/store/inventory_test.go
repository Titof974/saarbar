package store

import (
	"errors"
	"slices"
	"testing"
	"time"
)

// complete queues a check of a branch and completes it with the packages.
func complete(t *testing.T, s *Store, b Branch, packages ...Package) int64 {
	t.Helper()
	id, err := s.QueueCheck(b.ID, TriggerSchedule)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CompleteCheck(id, Result{Revision: "abc", Packages: packages}); err != nil {
		t.Fatal(err)
	}
	return id
}

func pkg(ecosystem, name, version string, groups ...string) Package {
	return Package{Ecosystem: ecosystem, Name: name, Version: version,
		SourcePath: "lockfile", Groups: groups}
}

func countRows(t *testing.T, s *Store, table string) int {
	t.Helper()
	var n int
	if err := s.DB().QueryRow(`SELECT count(*) FROM ` + table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestChecksFindingTheSamePackagesShareAnInventory(t *testing.T) {
	s := open(t)
	seed(t, s, "p", "main", "dev")
	main, _ := s.FindBranch("p", "main")
	dev, _ := s.FindBranch("p", "dev")

	first := complete(t, s, main, pkg("npm", "ms", "2.1.3"), pkg("npm", "chalk", "4.1.2", "dev"))
	// The same packages in another order, on another branch.
	complete(t, s, dev, pkg("npm", "chalk", "4.1.2", "dev"), pkg("npm", "ms", "2.1.3"))
	if n := countRows(t, s, "inventory"); n != 1 {
		t.Errorf("inventories = %d, want the two checks to share one", n)
	}
	got, err := s.Packages(first)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Name != "chalk" || len(got[0].Groups) != 1 || got[0].Groups[0] != "dev" {
		t.Errorf("packages = %+v", got)
	}

	// A version bump is another inventory.
	complete(t, s, main, pkg("npm", "ms", "2.1.4"), pkg("npm", "chalk", "4.1.2", "dev"))
	if n := countRows(t, s, "inventory"); n != 2 {
		t.Errorf("inventories = %d, want 2", n)
	}
}

func TestUsagesReadTheLatestSucceededCheck(t *testing.T) {
	s := open(t)
	seed(t, s, "api", "main")
	seed(t, s, "web", "main", "legacy")
	seed(t, s, "docs", "main")
	api, _ := s.FindBranch("api", "main")
	web, _ := s.FindBranch("web", "main")
	legacy, _ := s.FindBranch("web", "legacy")
	docs, _ := s.FindBranch("docs", "main")

	complete(t, s, api, pkg("Go", "golang.org/x/net", "0.20.0"))
	// The branch has since upgraded: only the latest succeeded check counts.
	complete(t, s, web, pkg("npm", "lodash", "4.17.20"))
	webLatest := complete(t, s, web, pkg("npm", "lodash", "4.17.21"), pkg("npm", "lodash.merge", "4.6.2"))
	// A failed check after it changes nothing.
	failed, _ := s.QueueCheck(web.ID, TriggerSchedule)
	s.FailCheck(failed, errors.New("clone failed"))
	complete(t, s, legacy, pkg("npm", "Lodash", "3.10.1"))
	// A check made before the inventory was recorded.
	old, _ := s.QueueCheck(docs.ID, TriggerSchedule)
	s.CompleteCheck(old, Result{})
	s.DB().Exec(`UPDATE check_run SET inventory_id = NULL WHERE id = ?`, old)

	exact, err := s.Usages(Everywhere, PackageQuery{Name: "lodash"})
	if err != nil {
		t.Fatal(err)
	}
	if len(exact) != 2 {
		t.Fatalf("usages = %+v, want web/legacy and web/main", exact)
	}
	if exact[0].Branch != "legacy" || exact[0].Version != "3.10.1" {
		t.Errorf("first usage = %+v, want the name compared without case", exact[0])
	}
	if exact[1].Branch != "main" || exact[1].Version != "4.17.21" || exact[1].CheckID != webLatest {
		t.Errorf("second usage = %+v, want the latest succeeded check", exact[1])
	}

	contains, _ := s.Usages(Everywhere, PackageQuery{Name: "dash.", Contains: true})
	if len(contains) != 1 || contains[0].Name != "lodash.merge" {
		t.Errorf("contains = %+v", contains)
	}
	// LIKE wildcards in the name are matched as themselves.
	if wild, _ := s.Usages(Everywhere, PackageQuery{Name: "lo_ash", Contains: true}); len(wild) != 0 {
		t.Errorf("wildcard matched %+v", wild)
	}
	if none, _ := s.Usages(Everywhere, PackageQuery{Name: "lodash", Ecosystem: "PyPI"}); len(none) != 0 {
		t.Errorf("ecosystem filter let through %+v", none)
	}

	missing, err := s.Uninventoried(Everywhere, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(missing) != 1 || missing[0].Repository != "docs" {
		t.Errorf("uninventoried = %+v, want docs/main", missing)
	}
}

// monitored is a filter and no stored source, so comparing it with the column found nothing,
// and a caller read "uninventoried": [] as an answer that held no gap.
func TestUninventoriedFiltersBySourceAsUsagesDoes(t *testing.T) {
	s := open(t)
	id := seed(t, s, "docs", "main")
	if _, err := s.EnsureBranch(id, "pr-42"); err != nil {
		t.Fatal(err)
	}
	seed(t, s, "api", "main")
	checked, _ := s.FindBranch("api", "main")
	complete(t, s, checked, pkg("npm", "lodash", "4.17.21"))

	for _, c := range []struct {
		source string
		want   []string
	}{
		{"", []string{"main", "pr-42"}},
		{SourceDashboard, []string{"main"}},
		{SourceRequest, []string{"pr-42"}},
		{Monitored, []string{"main"}},
		{SourceSBOM, nil},
	} {
		branches, err := s.Uninventoried(Everywhere, c.source)
		if err != nil {
			t.Fatalf("source %q: %v", c.source, err)
		}
		var got []string
		for _, b := range branches {
			if b.Repository != "docs" {
				t.Errorf("source %q lists %s, which has an inventory", c.source, b.Repository)
			}
			got = append(got, b.Name)
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("source %q = %v, want %v", c.source, got, c.want)
		}
	}
}

func TestPruningDropsUnreferencedInventories(t *testing.T) {
	s := open(t)
	seed(t, s, "p", "main")
	b, _ := s.FindBranch("p", "main")
	old := complete(t, s, b, pkg("npm", "ms", "2.1.3"))
	s.DB().Exec(`UPDATE check_run SET queued_at = ? WHERE id = ?`,
		Stamp(time.Now().Add(-400*24*time.Hour)), old)
	complete(t, s, b, pkg("npm", "ms", "2.1.4"))

	if _, err := s.Prune(1, 365); err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, s, "inventory"); n != 1 {
		t.Errorf("inventories = %d after pruning, want 1", n)
	}
	if n := countRows(t, s, "inventory_package"); n != 1 {
		t.Errorf("packages = %d after pruning, want 1", n)
	}

	if _, err := s.DeleteBranch(b.ID); err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, s, "inventory"); n != 0 {
		t.Errorf("inventories = %d after deleting the branch, want 0", n)
	}
}

func TestSpreadsListThePackagesInstalledInTheMostVersions(t *testing.T) {
	s := open(t)
	seed(t, s, "api", "main", "dev")
	seed(t, s, "web", "main")
	api, _ := s.FindBranch("api", "main")
	dev, _ := s.FindBranch("api", "dev")
	web, _ := s.FindBranch("web", "main")
	// An earlier check's versions no longer count.
	complete(t, s, api, pkg("npm", "lodash", "4.17.4"))
	complete(t, s, api, pkg("npm", "lodash", "4.17.15"), pkg("npm", "qs", "6.5.2"), pkg("Go", "golang.org/x/net", "0.20.0"))
	complete(t, s, dev, pkg("npm", "lodash", "4.17.21"), pkg("npm", "qs", "6.5.3"))
	complete(t, s, web, pkg("npm", "lodash", "4.17.15"), pkg("npm", "qs", "6.5.2"), pkg("Go", "golang.org/x/net", "0.20.0"))

	spreads, err := s.Spreads(Everywhere, 10)
	if err != nil {
		t.Fatal(err)
	}
	want := []Spread{{"npm", "lodash", 2, 3}, {"npm", "qs", 2, 3}}
	if !slices.Equal(spreads, want) {
		t.Errorf("spreads = %+v; want %+v, golang.org/x/net in one version left out", spreads, want)
	}
	if one, _ := s.Spreads(Everywhere, 1); len(one) != 1 || one[0].Name != "lodash" {
		t.Errorf("limited to one = %+v", one)
	}
	if none, _ := s.Spreads(Scope{}, 10); len(none) != 0 {
		t.Errorf("the zero scope sees %+v", none)
	}
}

// A package's licences are kept with it.  An inventory found again with licences is another
// one, while one without keeps its digest, which an older binary recorded.
func TestAnInventoryKeepsItsLicences(t *testing.T) {
	s := open(t)
	seed(t, s, "p", "main")
	b, _ := s.FindBranch("p", "main")
	plain := pkg("crates.io", "anyhow", "1.0.105")
	complete(t, s, b, plain)
	before := digest([]Package{plain})
	if before != digest([]Package{{Ecosystem: "crates.io", Name: "anyhow", Version: "1.0.105", SourcePath: "lockfile", Licenses: []string{}}}) {
		t.Error("no licence changed the digest")
	}
	licensed := plain
	licensed.Licenses = []string{"Apache-2.0 OR MIT"}
	id := complete(t, s, b, licensed)
	if n := countRows(t, s, "inventory"); n != 2 {
		t.Errorf("inventories = %d, want the licensed one apart", n)
	}
	got, err := s.Packages(id)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !slices.Equal(got[0].Licenses, []string{"Apache-2.0 OR MIT"}) {
		t.Errorf("packages = %+v", got)
	}
	usages, err := s.Usages(Everywhere, PackageQuery{Name: "anyhow"})
	if err != nil || len(usages) != 1 || !slices.Equal(usages[0].Licenses, []string{"Apache-2.0 OR MIT"}) {
		t.Errorf("usages = %+v, %v", usages, err)
	}
}
