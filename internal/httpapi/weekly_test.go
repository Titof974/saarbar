package httpapi

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/store"
)

func TestWeekStart(t *testing.T) {
	now := time.Date(2026, 12, 8, 15, 0, 0, 0, time.UTC) // a Tuesday
	for week, want := range map[string]string{
		"":         "2026-12-07",
		"2026-W50": "2026-12-07",
		"2026-W01": "2025-12-29", // the week holding the fourth of January
		"2026-W53": "2026-12-28",
		"2027-W01": "2027-01-04",
	} {
		got, err := weekStart(week, now)
		if err != nil || got.Format("2006-01-02") != want {
			t.Errorf("weekStart(%q) = %v, %v; want %s", week, got, err, want)
		}
	}
	for _, week := range []string{"2026-50", "2026-W5", "2025-W53", "2026-W00", "W50"} {
		if _, err := weekStart(week, now); err == nil {
			t.Errorf("weekStart(%q) accepted", week)
		}
	}
	if name := weekName(time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)); name != "2026-W53" {
		t.Errorf("weekName = %s", name)
	}
	for from, want := range map[string]string{
		"2026-12-07": "7 to 13 December 2026",
		"2026-11-30": "30 November to 6 December 2026",
		"2026-12-28": "28 December 2026 to 3 January 2027",
	} {
		day, _ := time.Parse("2006-01-02", from)
		if got := weekDays(day); got != want {
			t.Errorf("weekDays(%s) = %q, want %q", from, got, want)
		}
	}
}

// readOne is an article a model read, reporting what is given.
func readOne(id int64, source, title string, family int64, severity string, ids []string, packages ...string) store.Article {
	a := store.Article{ID: id, Source: source, Title: title, URL: "https://example.org/" + title,
		State: store.ArticleExtracted, Family: family}
	a.Vulnerability, a.Severity, a.IDs = true, severity, ids
	for _, p := range packages {
		eco, name, _ := strings.Cut(p, " ")
		a.Packages = append(a.Packages, store.ArticlePackage{Ecosystem: eco, Name: name})
	}
	return a
}

// The week's articles are joined into one line per vulnerability by any identifier they
// share or the story they tell, counted per independent account, and ordered: installed
// first, then exploited, then by severity and accounts.
func TestTheWeeksVulnerabilitiesAreJoinedAndOrdered(t *testing.T) {
	articles := []store.Article{
		readOne(1, "oss", "lodash flaw", 1, "medium", []string{"GHSA-2222-3333-4444"}, "npm lodash"),
		readOne(2, "news", "lodash again", 2, "high", []string{"CVE-2026-10001", "GHSA-2222-3333-4444"}, "npm lodash"),
		readOne(3, "news", "lodash, copied", 2, "", nil, "npm lodash"), // the same story as 2
		readOne(4, "blog", "openssl critical", 4, "critical", []string{"CVE-2026-10002"}, "Debian openssl"),
		readOne(5, "blog", "exploited thing", 5, "low", []string{"CVE-2026-10003"}),
		readOne(6, "blog", "installed one", 6, "low", []string{"CVE-2026-10004"}, "npm left-pad"),
		// What a small model writes where an identifier goes joins nothing: these two stay apart.
		readOne(11, "blog", "one", 11, "", []string{"GHSA-XXXX", "2.8", "Siemens simatic_s7"}),
		readOne(12, "blog", "two", 12, "", []string{"ghsa-xxxx", "2.8"}),
		{ID: 7, Source: "oss", Title: "not a flaw", State: store.ArticleExtracted},
		{ID: 8, Source: "news", Title: "waiting", State: store.ArticlePending},
		{ID: 9, Source: "news", Title: "given up", State: store.ArticleFailed},
		{ID: 10, Source: "news", Title: "unrelated", State: store.ArticleUnrelated},
	}
	for i := range articles {
		articles[i].SeenAt = "2026-12-08T10:00:00Z"
	}
	articles[1].Published = "2026-12-01T08:00:00Z" // lodash again, published before it was seen
	articles[0].Published = "Mon, 1 Dec"           // a date that reads as no time: when seen counts
	articles[4].Exploitation = &store.Exploitation{CVE: "CVE-2026-10003", KEV: &store.KEV{DateAdded: "2026-12-01"},
		EPSS: &store.EPSS{Score: .125}}

	got := weekVulnerabilities(articles, map[string]bool{"CVE-2026-10004": true})
	var names []string
	for _, v := range got {
		names = append(names, v.Name)
	}
	if strings.Join(names, " ") != "CVE-2026-10004 CVE-2026-10003 CVE-2026-10002 CVE-2026-10001 one two" {
		t.Fatalf("order = %v", names)
	}
	lodash := got[3]
	// The earliest of its articles' dates: one published, the others only seen.
	if lodash.Reported != "2026-12-01T08:00:00Z" {
		t.Errorf("lodash first reported %q", lodash.Reported)
	}
	if lodash.Lineages != 2 || len(lodash.Articles) != 3 || lodash.Severity != "high" ||
		strings.Join(lodash.IDs, " ") != "CVE-2026-10001 GHSA-2222-3333-4444" || strings.Join(lodash.Packages, " ") != "npm lodash" {
		t.Errorf("lodash = %+v", lodash)
	}
	if v := got[1]; !v.Exploited || v.EPSSPercent() != "12.5%" || !got[0].Installed {
		t.Errorf("exploited = %+v, installed = %+v", v, got[0])
	}

	if v := got[4]; len(v.IDs) != 0 || len(v.Articles) != 1 {
		t.Errorf("junk joined = %+v", v)
	}

	// A bulletin naming many identifiers joins no one by them.
	bulletin := readOne(20, "vendor", "bulletin", 20, "high", strings.Fields("CVE-2026-20001 CVE-2026-20002 CVE-2026-20003 CVE-2026-10003"))
	if joined := weekVulnerabilities(append(articles, bulletin), nil); len(joined) != len(got)+1 {
		t.Errorf("a bulletin joined others: %d lines, want %d", len(joined), len(got)+1)
	}

	c := countWeek(articles, 2)
	if c != (WeekCounts{Seen: 12, Read: 9, Vulnerabilities: 8, Pending: 1, Failed: 1, Matched: 2}) {
		t.Errorf("counts = %+v", c)
	}
	packages := weekPackages(articles, map[string]bool{"npm\x00left-pad": true})
	if len(packages) != 3 || packages[0].Name != "lodash" || packages[0].Articles != 3 || !packages[1].Matched {
		t.Errorf("packages = %+v", packages)
	}
	sources := weekSources(articles)
	if sources[0].Source != "blog" || sources[0].Vulnerabilities != 5 || sources[1].Source != "news" || sources[1].Seen != 5 {
		t.Errorf("sources = %+v", sources)
	}
}

// The week's matches are joined by package, with every branch it is installed on, the
// articles that reported it, and exploited and the worst severity first.
func TestTheWeeksMatchesAreJoinedByPackage(t *testing.T) {
	quiet := readOne(1, "oss", "quiet", 1, "low", nil, "npm a")
	loud := readOne(2, "oss", "loud", 2, "critical", nil, "npm b")
	exploited := readOne(3, "oss", "exploited", 3, "medium", []string{"CVE-2026-10009"}, "npm c")
	exploited.Exploitation = &store.Exploitation{KEV: &store.KEV{DateAdded: "2026-12-01"}}
	got := weekMatches([]store.ArticleMatch{
		{Repository: "api", Branch: "main", Ecosystem: "npm", Package: "a", Version: "1.0.0", Article: &quiet},
		{Repository: "web", Branch: "main", Ecosystem: "npm", Package: "a", Version: "1.0.1", FixedVersion: "1.1.0", Article: &quiet},
		{Repository: "api", Branch: "main", Ecosystem: "npm", Package: "b", Version: "2.0.0", Article: &loud},
		{Repository: "api", Branch: "main", Ecosystem: "npm", Package: "c", Version: "3.0.0", Article: &exploited},
	})
	if len(got) != 3 || got[0].Package != "c" || got[1].Package != "b" || got[2].Package != "a" {
		t.Fatalf("matches = %+v", got)
	}
	if a := got[2]; strings.Join(a.Branches, ",") != "api/main 1.0.0,web/main 1.0.1" || a.Fixed != "1.1.0" || len(a.Articles) != 1 {
		t.Errorf("a = %+v", a)
	}
}

// The API answers the current week from the store, the matches of the caller's branches
// only, and refuses a week that is no ISO week or has not begun; the page shows it.
func TestTheWeeklyReportIsServed(t *testing.T) {
	ts, s, _ := setup(t)
	id, err := s.AddArticle(store.Article{Source: "oss", GUID: "1", URL: "https://example.org/1", Title: "lodash flaw",
		State: store.ArticlePending})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ArticleExtracted(id, "test:model", "p1", store.Extraction{Vulnerability: true, Severity: "high",
		IDs: []string{"CVE-2026-10007"}, Packages: []store.ArticlePackage{{Ecosystem: "npm", Name: "lodash"}}}); err != nil {
		t.Fatal(err)
	}
	b := mustBranch(t, s, "acme-api", "main")
	if _, _, err := s.RecordArticleMatch(store.ArticleMatch{ArticleID: id, BranchID: b.ID, Ecosystem: "npm",
		Package: "lodash", Version: "4.17.20"}); err != nil {
		t.Fatal(err)
	}

	res, raw := send(t, "GET", ts.URL+"/v1/reports/weekly", token, "")
	var report WeeklyReport
	if res.StatusCode != http.StatusOK || json.Unmarshal(raw, &report) != nil {
		t.Fatalf("= %d %s", res.StatusCode, raw)
	}
	if report.Week != weekName(time.Now().UTC()) || report.Next != "" || report.Counts.Vulnerabilities != 1 ||
		report.Counts.Matched != 1 || len(report.Matches) != 1 || !report.Vulnerabilities[0].Installed {
		t.Errorf("report = %+v", report)
	}
	if v := report.Vulnerabilities[0]; !v.Today || v.Found == "" {
		t.Errorf("a vulnerability seen today = %+v, want it marked found today", v)
	}
	// The same, read a day later, is no longer today's.
	now := time.Now()
	from, _ := weekStart("", now)
	if later, err := weeklyReport(s, store.Everywhere, from, now.Add(24*time.Hour)); err != nil || later.Vulnerabilities[0].Today {
		t.Errorf("a day later = %+v, %v; want it no longer today's", later.Vulnerabilities, err)
	}
	res, raw = send(t, "GET", ts.URL+"/v1/reports/weekly?week="+report.Previous, token, "")
	if json.Unmarshal(raw, &report) != nil || res.StatusCode != http.StatusOK || report.Counts.Seen != 0 || report.Next == "" {
		t.Errorf("the week before = %d %s", res.StatusCode, raw)
	}
	for _, week := range []string{"soon", "2999-W01"} {
		if res, _ := send(t, "GET", ts.URL+"/v1/reports/weekly?week="+week, token, ""); res.StatusCode != http.StatusBadRequest {
			t.Errorf("week %q = %d, want 400", week, res.StatusCode)
		}
	}
	res, raw = send(t, "GET", ts.URL+"/reports/weekly", token, "")
	for _, part := range []string{`class="sev high"`, `class="glyph star filled found-today"`, `<th data-sorted="down">First reported</th>`, "CVE-2026-10007", "4.17.20", `href="/reports/weekly?week=` + report.Week} {
		if res.StatusCode != http.StatusOK || !strings.Contains(string(raw), part) {
			t.Errorf("the page lacks %s", part)
		}
	}
}

// Only a database's identifiers are kept, written as it writes them.
func TestValidIDs(t *testing.T) {
	got := validIDs([]string{" cve-2026-12345 ", "ghsa-H9JM-vfr6-ppcp", "GHSA-XXXX", "2.8", "CVE-2026-12345", "Siemens s7"})
	if strings.Join(got, " ") != "CVE-2026-12345 GHSA-h9jm-vfr6-ppcp" {
		t.Errorf("validIDs = %v", got)
	}
}

// A line of the page lists the first few of a vulnerability's ids, packages and articles,
// and counts the rest.
func TestALineListsTheFirstFew(t *testing.T) {
	v := WeekVulnerability{IDs: strings.Fields("a b c d e f g h"), Packages: []string{"npm x"},
		Articles: make([]WeekArticle, 7)}
	if ids := v.ShownIDs(); len(ids.Items) != 6 || ids.More != 2 {
		t.Errorf("ids = %+v", ids)
	}
	if p := v.ShownPackages(); len(p.Items) != 1 || p.More != 0 {
		t.Errorf("packages = %+v", p)
	}
	if a := v.ShownArticles(); len(a.Items) != 5 || a.More != 2 {
		t.Errorf("articles = %+v", a)
	}
}

// A vulnerability in a product is a line of its own, with the products the articles name,
// ordered with the exploited when an article says it is, and is never installed.
func TestAProductsVulnerabilityIsALineOfTheWeek(t *testing.T) {
	product := readOne(1, "vendor", "admin bypass", 1, "critical", []string{"CVE-2026-30001"})
	product.Affects, product.Products, product.Exploited = store.AffectsProduct, []string{"Example Manager 8.0.2"}, true
	echo := readOne(2, "news", "admin bypass exploited", 2, "", []string{"CVE-2026-30001"})
	echo.Products = []string{"Example Manager 8.0.2", "Example Analyzer 8.0.2"}
	library := readOne(3, "oss", "lodash flaw", 3, "critical", []string{"CVE-2026-30002"}, "npm lodash")
	got := weekVulnerabilities([]store.Article{library, product, echo}, nil)
	if len(got) != 2 || got[0].Name != "CVE-2026-30001" {
		t.Fatalf("lines = %+v", got)
	}
	v := got[0]
	if !v.ExploitedReported || v.Exploited || v.Installed || len(v.Packages) != 0 ||
		strings.Join(v.Products, ", ") != "Example Manager 8.0.2, Example Analyzer 8.0.2" {
		t.Errorf("product line = %+v", v)
	}
	o := osvRecord([]*store.Article{&product, &echo})
	if len(o.Affected) != 0 || !o.DatabaseSpecific.ExploitedReported || len(o.DatabaseSpecific.Products) != 2 {
		t.Errorf("record = %+v", o)
	}
}
