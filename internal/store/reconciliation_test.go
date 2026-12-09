package store

import (
	"errors"
	"testing"
)

// checked stores a succeeded check of a branch that found the packages given.
func checked(t *testing.T, s *Store, branchID int64, packages ...Package) int64 {
	t.Helper()
	id, err := s.QueueCheck(branchID, TriggerSchedule)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CompleteCheck(id, Result{Packages: packages}); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestAnInventoryIsReadInPagesWithWhatItAdds(t *testing.T) {
	s := open(t)
	seed(t, s, "p", "main")
	b, _ := s.FindBranch("p", "main")
	a, bb, c := Package{Ecosystem: "npm", Name: "a", Version: "1"}, Package{Ecosystem: "npm", Name: "b", Version: "1"},
		Package{Ecosystem: "npm", Name: "c", Version: "1"}
	first := checked(t, s, b.ID, a, bb)
	digest, err := s.InventoryDigest(first)
	if err != nil || digest == "" {
		t.Fatalf("digest = %q, %v", digest, err)
	}
	if _, err := s.InventoryDigest(999); err != ErrNotFound {
		t.Errorf("digest of no check: %v", err)
	}
	second := checked(t, s, b.ID, a, Package{Ecosystem: "npm", Name: "b", Version: "2"}, c)

	var rows []InventoryRow
	var after Package
	for {
		page, err := s.InventoryPage(second, digest, after, 2)
		if err != nil {
			t.Fatal(err)
		}
		if len(page) == 0 {
			break
		}
		rows = append(rows, page...)
		after = page[len(page)-1].Package
	}
	if len(rows) != 3 || rows[0].Name != "a" || rows[0].Fresh || !rows[1].Fresh || rows[1].Version != "2" || !rows[2].Fresh {
		t.Errorf("rows = %+v, want a kept, b changed and c added", rows)
	}
	// Against no inventory, everything is added.
	if page, _ := s.InventoryPage(second, "", Package{}, 10); len(page) != 3 || !page[0].Fresh {
		t.Errorf("page = %+v", page)
	}
}

func TestTheIndexIsLookedUpByNameUpToAMark(t *testing.T) {
	s := open(t)
	read := func(guid string, e Extraction) int64 {
		id, _ := s.AddArticle(Article{Source: "oss", GUID: guid, State: ArticlePending})
		if err := s.ArticleExtracted(id, "test:model", "", e); err != nil {
			t.Fatal(err)
		}
		return id
	}
	first := read("1", Extraction{Vulnerability: true, IDs: []string{"CVE-2026-1"},
		Packages: []ArticlePackage{{Ecosystem: "npm", Name: "Left-Pad", Versions: []string{"1.0.0"}}}})
	mark, _ := s.PackageMark()
	read("2", Extraction{Vulnerability: true, Packages: []ArticlePackage{{Ecosystem: "npm", Name: "left-pad"}}})
	got, err := s.ArticlePackagesNamed([]string{"left-pad", "other"}, mark)
	if err != nil || len(got) != 1 || got[0].ArticleID != first || got[0].IDs[0] != "CVE-2026-1" ||
		got[0].Versions[0] != "1.0.0" {
		t.Errorf("packages = %+v, %v", got, err)
	}
	all, _ := s.PackageMark()
	if got, _ := s.ArticlePackagesNamed([]string{"LEFT-PAD"}, all); len(got) != 2 {
		t.Errorf("packages without case = %+v", got)
	}
	if got, _ := s.ArticlePackagesNamed(nil, all); got != nil {
		t.Errorf("packages of no name = %+v", got)
	}
}

func TestMatchesStillInstalledStayCurrent(t *testing.T) {
	s := open(t)
	seed(t, s, "p", "main")
	b, _ := s.FindBranch("p", "main")
	lodash := Package{Ecosystem: "npm", Name: "lodash", Version: "4.17.20", SourcePath: "package-lock.json"}
	first := checked(t, s, b.ID, lodash)
	article, _ := s.AddArticle(Article{Source: "oss", GUID: "g", State: ArticlePending})
	if _, _, err := s.RecordArticleMatch(ArticleMatch{ArticleID: article, BranchID: b.ID, CheckID: first,
		Ecosystem: "npm", Package: "lodash", Version: "4.17.20", SourcePath: "package-lock.json",
		Origin: OriginInventory}); err != nil {
		t.Fatal(err)
	}
	current := func() (bool, string) {
		m, err := s.ArticleMatches(Everywhere, ArticleMatchQuery{})
		if err != nil || len(m) != 1 {
			t.Fatalf("matches = %+v, %v", m, err)
		}
		return m[0].Current, m[0].Origin
	}
	if now, origin := current(); !now || origin != OriginInventory {
		t.Errorf("current = %v, origin = %q", now, origin)
	}
	// A later check, still installing it: current once moved onto it.
	second := checked(t, s, b.ID, lodash, Package{Ecosystem: "npm", Name: "chalk", Version: "5"})
	if now, _ := current(); now {
		t.Error("current before being moved onto the later check")
	}
	if n, err := s.RefreshArticleMatches(b.ID, second); err != nil || n != 1 {
		t.Fatalf("moved %d, %v", n, err)
	}
	if now, _ := current(); !now {
		t.Error("not current once moved onto the check still installing it")
	}
	// A check without it leaves it as history.
	third := checked(t, s, b.ID, Package{Ecosystem: "npm", Name: "chalk", Version: "5"})
	if n, _ := s.RefreshArticleMatches(b.ID, third); n != 0 {
		t.Errorf("moved %d onto a check no longer installing it", n)
	}
	if now, _ := current(); now {
		t.Error("a removed package is current")
	}

	r, err := s.BranchReconciliation(b.ID)
	if err != nil || r != (Reconciliation{}) {
		t.Errorf("never reconciled = %+v, %v", r, err)
	}
	if err := s.SetBranchReconciliation(b.ID, Reconciliation{CheckID: third, Digest: "d", Mark: 7}); err != nil {
		t.Fatal(err)
	}
	s.SetBranchReconciliation(b.ID, Reconciliation{CheckID: third, Digest: "e", Mark: 9})
	if r, _ := s.BranchReconciliation(b.ID); r.CheckID != third || r.Digest != "e" || r.Mark != 9 || r.ReconciledAt == "" {
		t.Errorf("reconciliation = %+v", r)
	}
}

func TestStaleBranchesAreThoseNotMatchedUpToTheMark(t *testing.T) {
	s := open(t)
	seed(t, s, "p", "main", "dev", "off")
	main, _ := s.FindBranch("p", "main")
	dev, _ := s.FindBranch("p", "dev")
	off, _ := s.FindBranch("p", "off")
	seed(t, s, "q", "unchecked")
	pkg := Package{Ecosystem: "npm", Name: "a", Version: "1"}
	mainCheck := checked(t, s, main.ID, pkg)
	devCheck := checked(t, s, dev.ID, pkg)
	checked(t, s, off.ID, pkg)
	s.SetBranchDisabled(off.ID, true)

	ids := func(mark int64) []int64 {
		var out []int64
		for after := int64(0); ; {
			page, err := s.StaleBranches(mark, after, 1)
			if err != nil {
				t.Fatal(err)
			}
			if len(page) == 0 {
				return out
			}
			for _, st := range page {
				out = append(out, st.BranchID)
				after = st.BranchID
			}
		}
	}
	if got := ids(5); len(got) != 2 || got[0] != main.ID || got[1] != dev.ID {
		t.Errorf("stale = %v, want main and dev, not the disabled or unchecked ones", got)
	}
	s.SetBranchReconciliation(main.ID, Reconciliation{CheckID: mainCheck, Digest: "d", Mark: 5})
	s.SetBranchReconciliation(dev.ID, Reconciliation{CheckID: devCheck, Digest: "d", Mark: 3})
	if got := ids(5); len(got) != 1 || got[0] != dev.ID {
		t.Errorf("stale = %v, want dev, matched below the mark", got)
	}
	checked(t, s, main.ID, pkg)
	if got := ids(3); len(got) != 1 || got[0] != main.ID {
		t.Errorf("stale = %v, want main, checked since", got)
	}
}

func TestTheReconciliationsOutcomeIsKept(t *testing.T) {
	s := open(t)
	if st, err := s.Retrospective(); err != nil || st != (RetrospectiveState{}) {
		t.Fatalf("before any = %+v, %v", st, err)
	}
	if err := s.RecordReconciliation(errTest); err != nil {
		t.Fatal(err)
	}
	if st, _ := s.Retrospective(); st.BootstrappedAt != "" || st.LastError != "test" || st.LastRunAt == "" {
		t.Errorf("after a failure = %+v", st)
	}
	s.RecordReconciliation(nil)
	first, _ := s.Retrospective()
	if first.BootstrappedAt == "" || first.LastSuccessAt == "" || first.LastError != "" {
		t.Errorf("after a success = %+v", first)
	}
	s.db.Exec(`UPDATE retrospective_state SET bootstrapped_at = '2026-01-01T00:00:00Z'`)
	s.RecordReconciliation(nil)
	if st, _ := s.Retrospective(); st.BootstrappedAt != "2026-01-01T00:00:00Z" {
		t.Errorf("the first success moved: %+v", st)
	}
}

var errTest = errors.New("test")

func TestRetrospectiveSettingsAreKept(t *testing.T) {
	s := open(t)
	if _, kept, err := s.RetrospectiveSettingsKept(); kept || err != nil {
		t.Fatalf("kept before any = %v, %v", kept, err)
	}
	if err := s.SetRetrospectiveSettings(RetrospectiveSettings{Enabled: true, PeriodS: 3600, UpdatedBy: "admin"}); err != nil {
		t.Fatal(err)
	}
	s.SetRetrospectiveSettings(RetrospectiveSettings{Notify: true, PeriodS: 7200, UpdatedBy: "other"})
	r, kept, err := s.RetrospectiveSettingsKept()
	if !kept || err != nil || r.Enabled || !r.Notify || r.PeriodS != 7200 || r.UpdatedBy != "other" || r.UpdatedAt == "" {
		t.Errorf("kept = %+v, %v, %v", r, kept, err)
	}
}
