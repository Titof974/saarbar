package store

import (
	"slices"
	"strconv"
	"strings"
	"testing"
)

// threatBranch holds a branch checked twice, and a second branch.
func threatBranch(t *testing.T, s *Store) (Branch, Branch, int64, int64) {
	t.Helper()
	repo, _ := s.EnsureRepository(Unassigned, "shop", "u")
	s.AddBranch(repo, "main", nil)
	s.AddBranch(repo, "dev", nil)
	main, _ := s.FindBranch("shop", "main")
	dev, _ := s.FindBranch("shop", "dev")
	complete := func(b Branch, findings ...Finding) int64 {
		id, _ := s.QueueCheck(b.ID, TriggerSchedule)
		if err := s.CompleteCheck(id, Result{Findings: findings}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	old := complete(main)
	last := complete(main,
		Finding{OSVID: "GHSA-jfh8-c2jp-5v3q", Aliases: []string{"CVE-2021-44228"}, Ecosystem: "Maven",
			Package: "log4j-core", Version: "2.14.1", Severity: SeverityCritical, Summary: "Log4Shell"},
		Finding{OSVID: "GHSA-quiet", Ecosystem: "npm", Package: "debug", Version: "2.0.0",
			Severity: SeverityLow, Ignored: true, IgnoreReason: "dev only"})
	complete(dev, Finding{OSVID: "CVE-2021-44228", Ecosystem: "Maven", Package: "log4j-api",
		Version: "2.14.1", Severity: SeverityHigh})
	return main, dev, old, last
}

func article(t *testing.T, s *Store, source, guid string, ids []string, severity string) int64 {
	t.Helper()
	id, err := s.AddArticle(Article{Source: source, GUID: guid, URL: "https://" + source + ".example/" + guid,
		Title: guid, State: ArticlePending})
	if err != nil {
		t.Fatal(err)
	}
	s.ArticleExtracted(id, "openai:m", "", Extraction{Vulnerability: true, Summary: "from " + source,
		Severity: severity, IDs: ids})
	return id
}

func TestThreatsGatherTheEvidenceOfAVulnerability(t *testing.T) {
	s := open(t)
	main, _, old, last := threatBranch(t, s)
	// An advisory matched since the last check, of another package, by the same CVE.
	s.RecordMatch(AdvisoryMatch{BranchID: main.ID, CheckID: last, Finding: Finding{OSVID: "GHSA-new",
		Aliases: []string{"CVE-2021-44228"}, Ecosystem: "Maven", Package: "log4j-web", Version: "2.14.1",
		Severity: SeverityHigh}})
	// Two sources reporting it, one writing the id in lower case; then a source repeating itself.
	for _, a := range []struct{ source, guid string }{{"oss-security", "a"}, {"aikido", "b"}, {"aikido", "c"}} {
		id := article(t, s, a.source, a.guid, []string{"cve-2021-44228"}, "medium")
		s.RecordArticleMatch(ArticleMatch{ArticleID: id, BranchID: main.ID, CheckID: last, Ecosystem: "Maven",
			Package: "log4j-core", Version: "2.14.1"})
	}
	// An article giving no id is a threat of its own, unconfirmed.
	lone := article(t, s, "oss-security", "lone", nil, "high")
	s.RecordArticleMatch(ArticleMatch{ArticleID: lone, BranchID: main.ID, CheckID: last, Ecosystem: "npm",
		Package: "left-pad", Version: "1.0.0", Undetermined: true})
	// Matched against an earlier check, and not since: of the past.
	s.RecordMatch(AdvisoryMatch{BranchID: main.ID, CheckID: old, Finding: Finding{OSVID: "GHSA-gone",
		Ecosystem: "npm", Package: "minimist", Version: "1.2.0", Severity: SeverityCritical}})
	s.ReplaceKEV([]KEVEntry{{CVE: "CVE-2021-44228", KEV: KEV{DateAdded: "2021-12-10"}}})

	threats, err := s.Threats(Everywhere, ThreatQuery{})
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, th := range threats {
		ids = append(ids, th.ID)
	}
	// Known exploited first; the suppressed one is current too; the past one is left out.
	if strings.Join(ids, " ") != "CVE-2021-44228 article:"+strconv.FormatInt(lone, 10)+" GHSA-quiet" {
		t.Fatalf("threats = %v", ids)
	}
	log4j := threats[0]
	if !log4j.Confirmed || log4j.Severity != SeverityCritical || log4j.Summary != "Log4Shell" ||
		!log4j.Exploitation.Known() || log4j.Sources != 2 || len(log4j.Articles) != 3 {
		t.Errorf("log4j = %+v", log4j)
	}
	sorted := func(ids []string) string { return strings.Join(slices.Sorted(slices.Values(ids)), " ") }
	if sorted(log4j.IDs) != "CVE-2021-44228 GHSA-jfh8-c2jp-5v3q GHSA-new" ||
		sorted(log4j.Advisories) != "CVE-2021-44228 GHSA-jfh8-c2jp-5v3q GHSA-new" {
		t.Errorf("ids = %v, advisories = %v: kept as the databases write them", log4j.IDs, log4j.Advisories)
	}
	if len(log4j.Branches) != 2 {
		t.Fatalf("branches = %+v", log4j.Branches)
	}
	onMain := log4j.Branches[1]
	if onMain.Branch != "main" || onMain.State != ThreatAffected || len(onMain.Packages) != 2 {
		t.Errorf("on main = %+v: log4j-core once, whatever told of it, and log4j-web", onMain)
	}
	if lonely := threats[1]; lonely.Confirmed || lonely.Severity != SeverityHigh ||
		!lonely.Branches[0].Packages[0].Undetermined || len(lonely.IDs) != 0 {
		t.Errorf("article alone = %+v", lonely)
	}
	if quiet := threats[2]; quiet.Branches[0].State != ThreatSuppressed {
		t.Errorf("suppressed = %+v", quiet)
	}

	past, _ := s.Threats(Everywhere, ThreatQuery{Past: true})
	if len(past) != 4 || past[1].ID != "GHSA-gone" || past[1].Branches[0].State != ThreatPast {
		t.Errorf("with the past = %+v", past)
	}
	ofMain, _ := s.Threats(Everywhere, ThreatQuery{BranchID: main.ID})
	if len(ofMain[0].Branches) != 1 || ofMain[0].Branches[0].Branch != "main" {
		t.Errorf("of main = %+v", ofMain[0].Branches)
	}
}

func TestContradictionsAreKept(t *testing.T) {
	pkg := ThreatPackage{Ecosystem: "npm", Package: "lodash", Version: "4.17.20"}
	db, art := pkg, pkg
	db.FixedVersion, art.FixedVersion = "4.17.21", "4.17.22"
	group := []evidence{
		{osvID: "GHSA-1", pkg: db, vex: "not_affected"},
		{article: &Article{ID: 7}, pkg: art},
		{osvID: "GHSA-1", pkg: db}, // the same claim twice is no contradiction
		{osvID: "GHSA-2", pkg: ThreatPackage{Package: "undici", Version: "6"}, vex: "affected", vexConflict: true},
	}
	var got []string
	for _, c := range conflicts(group) {
		got = append(got, c.Text)
	}
	want := []string{
		"lodash 4.17.20: VEX says not affected, article 7 reports it affected",
		"the fix for lodash 4.17.20: GHSA-1 says 4.17.21; article 7 says 4.17.22",
		"undici 6: the checkout's VEX says affected, its configuration suppresses it",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("contradictions =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
