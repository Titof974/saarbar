package articles

import (
	"context"
	"testing"

	"github.com/canarytech-io/saarbar/internal/store"
)

// readArticle records an article a model read, as the watch does.
func readArticle(t *testing.T, s *store.Store, guid string, e store.Extraction) int64 {
	t.Helper()
	id, err := s.AddArticle(store.Article{Source: "oss", GUID: guid, Title: guid, Published: "2026-01-02T03:04:05Z",
		State: store.ArticlePending})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ArticleExtracted(id, "test:model", "", e); err != nil {
		t.Fatal(err)
	}
	return id
}

// installs stores a check of shop/main that found the packages and findings given, and
// matches its inventory against the articles read.
func installs(t *testing.T, s *store.Store, m *Matcher, findings []store.Finding, packages ...store.Package) int64 {
	t.Helper()
	b, _ := s.FindBranch("shop", "main")
	check, _ := s.QueueCheck(b.ID, store.TriggerSchedule)
	if err := s.CompleteCheck(check, store.Result{Findings: findings, Packages: packages}); err != nil {
		t.Fatal(err)
	}
	if err := m.MatchInventory(context.Background(), check, b); err != nil {
		t.Fatal(err)
	}
	return check
}

func npm(name, version string) store.Package {
	return store.Package{Ecosystem: "npm", Name: name, Version: version, SourcePath: "package-lock.json"}
}

// retrospective is a matcher of the setup's branch, past its first reconciliation.
func retrospective(t *testing.T) (*Matcher, *store.Store, *recorder) {
	t.Helper()
	w, s, _, _, rec := setup(t)
	if err := s.RecordReconciliation(nil); err != nil {
		t.Fatal(err)
	}
	return &Matcher{Store: s, Notifier: rec, Log: w.Log}, s, rec
}

func matches(t *testing.T, s *store.Store) []store.ArticleMatch {
	t.Helper()
	out, err := s.ArticleMatches(store.Everywhere, store.ArticleMatchQuery{})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestAPackageInstalledAfterItsArticleWasReadIsMatched(t *testing.T) {
	m, s, rec := retrospective(t)
	// Read before any branch installs it, and without a CVE.
	readArticle(t, s, "left-pad flaw", store.Extraction{Vulnerability: true, Severity: "critical",
		Packages: []store.ArticlePackage{{Ecosystem: "npm", Name: "left-pad", Fixed: "1.3.0"}}})
	installs(t, s, m, nil, npm("lodash", "4.17.20"), npm("left-pad", "1.2.0"))
	if len(rec.calls) != 1 || len(rec.calls[0].matches) != 1 {
		t.Fatalf("notified %+v", rec.calls)
	}
	got := rec.calls[0].matches[0]
	if got.Package != "left-pad" || got.FixedVersion != "1.3.0" || got.Origin != store.OriginInventory ||
		got.Undetermined || !got.Historical() || got.ID == 0 {
		t.Errorf("match = %+v", got)
	}
	if all := matches(t, s); len(all) != 1 || !all[0].Current || all[0].Origin != store.OriginInventory {
		t.Errorf("matches = %+v", all)
	}

	// The same inventory checked again is neither matched nor notified again.
	installs(t, s, m, nil, npm("lodash", "4.17.20"), npm("left-pad", "1.2.0"))
	if len(rec.calls) != 1 || len(matches(t, s)) != 1 {
		t.Errorf("notified %d times, %d matches, after an unchanged inventory", len(rec.calls), len(matches(t, s)))
	}
}

func TestAVersionChangedIntoAndOutOfTheRangeIsFollowed(t *testing.T) {
	m, s, rec := retrospective(t)
	readArticle(t, s, "lodash flaw", store.Extraction{Vulnerability: true,
		Packages: []store.ArticlePackage{{Ecosystem: "npm", Name: "lodash", Fixed: "4.17.21"}}})
	installs(t, s, m, nil, npm("lodash", "4.17.21"))
	if len(matches(t, s)) != 0 {
		t.Fatal("the fixed version is matched")
	}
	// Downgraded to an affected version.
	installs(t, s, m, nil, npm("lodash", "4.17.20"))
	if len(rec.calls) != 1 || len(matches(t, s)) != 1 {
		t.Fatalf("a downgrade to an affected version: %d notified, %d matches", len(rec.calls), len(matches(t, s)))
	}
	// Checked again with something else added, the match stays current.
	installs(t, s, m, nil, npm("lodash", "4.17.20"), npm("chalk", "5.0.0"))
	if all := matches(t, s); len(all) != 1 || !all[0].Current {
		t.Errorf("a package still installed is not current: %+v", all)
	}
	// Upgraded to the fix, the match is kept as history and no longer current.
	installs(t, s, m, nil, npm("lodash", "4.17.21"))
	if all := matches(t, s); len(all) != 1 || all[0].Current {
		t.Errorf("after the upgrade: %+v", all)
	}
	// Removed, likewise, and nothing more is notified.
	installs(t, s, m, nil, npm("chalk", "5.0.0"))
	if all := matches(t, s); len(all) != 1 || all[0].Current || len(rec.calls) != 1 {
		t.Errorf("after the removal: %+v, notified %d times", all, len(rec.calls))
	}
}

func TestTheEcosystemAndTheVersionsAnArticleGivesAreHeldTo(t *testing.T) {
	m, s, rec := retrospective(t)
	readArticle(t, s, "PyPI left-pad", store.Extraction{Vulnerability: true,
		Packages: []store.ArticlePackage{{Ecosystem: "PyPI", Name: "left-pad"}}})
	readArticle(t, s, "frob, no versions", store.Extraction{Vulnerability: true,
		Packages: []store.ArticlePackage{{Name: "FROB"}}})
	readArticle(t, s, "no vulnerability", store.Extraction{Vulnerability: false,
		Packages: []store.ArticlePackage{{Ecosystem: "npm", Name: "left-pad"}}})
	installs(t, s, m, nil, npm("left-pad", "1.2.0"), npm("frob", "2.0.0"))
	all := matches(t, s)
	if len(all) != 1 || all[0].Package != "frob" || !all[0].Undetermined {
		t.Fatalf("matches = %+v, want frob alone, undetermined", all)
	}
	if len(rec.calls) != 1 {
		t.Errorf("notified %d times", len(rec.calls))
	}
}

func TestWhatTheCheckReportsIsNotMatchedAgain(t *testing.T) {
	m, s, rec := retrospective(t)
	readArticle(t, s, "undici flaw", store.Extraction{Vulnerability: true, IDs: []string{"CVE-2026-5"},
		Packages: []store.ArticlePackage{{Ecosystem: "npm", Name: "undici"}}})
	installs(t, s, m, []store.Finding{{OSVID: "GHSA-x", Aliases: []string{"CVE-2026-5"}, Ecosystem: "npm",
		Package: "undici", Version: "6.0.0", Severity: store.SeverityHigh}}, npm("undici", "6.0.0"))
	if len(matches(t, s)) != 0 || len(rec.calls) != 0 {
		t.Errorf("a vulnerability the check reports was matched from an article")
	}
}

func TestAnArticleReadAfterTheInventoryIsMatchedAtTheNextCheck(t *testing.T) {
	m, s, rec := retrospective(t)
	installs(t, s, m, nil, npm("left-pad", "1.2.0"))
	// The article read while the matching of the article watch failed, say: the unchanged
	// inventory checked next is matched against it alone.
	readArticle(t, s, "left-pad flaw", store.Extraction{Vulnerability: true,
		Packages: []store.ArticlePackage{{Ecosystem: "npm", Name: "left-pad", Fixed: "1.3.0"}}})
	installs(t, s, m, nil, npm("left-pad", "1.2.0"))
	if len(matches(t, s)) != 1 || len(rec.calls) != 1 {
		t.Errorf("%d matches, notified %d times", len(matches(t, s)), len(rec.calls))
	}
}

func TestASupersededCheckIsLeftToItsSuccessor(t *testing.T) {
	m, s, rec := retrospective(t)
	readArticle(t, s, "left-pad flaw", store.Extraction{Vulnerability: true,
		Packages: []store.ArticlePackage{{Ecosystem: "npm", Name: "left-pad"}}})
	b, _ := s.FindBranch("shop", "main")
	older, _ := s.QueueCheck(b.ID, store.TriggerSchedule)
	s.CompleteCheck(older, store.Result{Packages: []store.Package{npm("left-pad", "1.2.0")}})
	newer, _ := s.QueueCheck(b.ID, store.TriggerSchedule)
	s.CompleteCheck(newer, store.Result{Packages: []store.Package{npm("chalk", "5.0.0")}})
	if err := m.MatchInventory(context.Background(), older, b); err != nil {
		t.Fatal(err)
	}
	if len(matches(t, s)) != 0 || len(rec.calls) != 0 {
		t.Error("a superseded inventory was matched")
	}
}

func TestMatchingInventoriesMayBeTurnedOffOrKeptQuiet(t *testing.T) {
	m, s, rec := retrospective(t)
	readArticle(t, s, "left-pad flaw", store.Extraction{Vulnerability: true,
		Packages: []store.ArticlePackage{{Ecosystem: "npm", Name: "left-pad"}}})
	m.Settings = func() Retrospective { return Retrospective{} }
	installs(t, s, m, nil, npm("left-pad", "1.2.0"))
	if len(matches(t, s)) != 0 {
		t.Fatal("matched while turned off")
	}
	m.Settings = func() Retrospective { return Retrospective{Enabled: true} }
	installs(t, s, m, nil, npm("left-pad", "1.2.0"))
	if len(matches(t, s)) != 1 || len(rec.calls) != 0 {
		t.Errorf("%d matches, notified %d times, want one recorded quietly", len(matches(t, s)), len(rec.calls))
	}
}

func TestALargeInventoryIsMatchedInBatches(t *testing.T) {
	m, s, rec := retrospective(t)
	m.BatchSize = 2
	readArticle(t, s, "two flaws", store.Extraction{Vulnerability: true, Packages: []store.ArticlePackage{
		{Ecosystem: "npm", Name: "a-pkg"}, {Ecosystem: "npm", Name: "e-pkg"}}})
	installs(t, s, m, nil, npm("a-pkg", "1"), npm("b-pkg", "1"), npm("c-pkg", "1"), npm("d-pkg", "1"),
		npm("e-pkg", "1"))
	if len(matches(t, s)) != 2 || len(rec.calls) != 1 || len(rec.calls[0].matches) != 2 {
		t.Errorf("%d matches, notified %+v", len(matches(t, s)), rec.calls)
	}
}

func TestADisabledBranchsInventoryIsNotMatched(t *testing.T) {
	m, s, _ := retrospective(t)
	readArticle(t, s, "left-pad flaw", store.Extraction{Vulnerability: true,
		Packages: []store.ArticlePackage{{Ecosystem: "npm", Name: "left-pad"}}})
	b, _ := s.FindBranch("shop", "main")
	s.SetBranchDisabled(b.ID, true)
	installs(t, s, m, nil, npm("left-pad", "1.2.0"))
	if len(matches(t, s)) != 0 {
		t.Error("a disabled branch was matched")
	}
}
