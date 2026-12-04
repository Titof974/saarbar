package httpapi

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/canarytech-io/saarbar/internal/store"
)

// inventoried completes a check of a branch that found the packages.
func inventoried(t *testing.T, s *store.Store, b store.Branch, packages ...store.Package) int64 {
	t.Helper()
	id, err := s.QueueCheck(b.ID, store.TriggerSchedule)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CompleteCheck(id, store.Result{Revision: "0123456789abcdef",
		ScannerVersion: "2.5.1", Packages: packages}); err != nil {
		t.Fatal(err)
	}
	return id
}

func npm(name, version string) store.Package {
	return store.Package{Ecosystem: "npm", Name: name, Version: version, SourcePath: "package-lock.json"}
}

func usagesOf(t *testing.T, body map[string]any) []map[string]any {
	t.Helper()
	raw, ok := body["usages"].([]any)
	if !ok {
		t.Fatalf("no usages in %v", body)
	}
	out := make([]map[string]any, len(raw))
	for i, u := range raw {
		out[i] = u.(map[string]any)
	}
	return out
}

func TestInventorySearch(t *testing.T) {
	ts, s, _ := setup(t)
	inventoried(t, s, mustBranch(t, s, "acme-api", "main"), npm("lodash", "4.17.20"), npm("ms", "2.1.3"))
	inventoried(t, s, mustBranch(t, s, "multi", "main"), npm("lodash", "4.17.21"))
	inventoried(t, s, mustBranch(t, s, "multi", "dev"),
		store.Package{Ecosystem: "Nonexistent", Name: "lodash", Version: "1"})

	res, body := do(t, ts, "GET", "/v1/inventory?package=lodash")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status = %d: %v", res.StatusCode, body)
	}
	if got := usagesOf(t, body); len(got) != 3 {
		t.Errorf("usages = %v, want three branches", got)
	}

	// Only the versions below the fix, and the one the range cannot be compared with.
	_, body = do(t, ts, "GET", "/v1/inventory?package=lodash&fixed=4.17.21")
	got := usagesOf(t, body)
	if len(got) != 2 {
		t.Fatalf("usages below the fix = %v", got)
	}
	if got[0]["repository"] != "acme-api" || got[0]["version"] != "4.17.20" || got[0]["undetermined"] != nil {
		t.Errorf("first usage = %v", got[0])
	}
	if got[1]["branch"] != "dev" || got[1]["undetermined"] != true {
		t.Errorf("second usage = %v, want it marked undetermined", got[1])
	}

	_, body = do(t, ts, "GET", "/v1/inventory?package=dash&contains=true&ecosystem=npm")
	if got := usagesOf(t, body); len(got) != 2 {
		t.Errorf("contains = %v", got)
	}
	if missing := body["uninventoried"].([]any); len(missing) != 0 {
		t.Errorf("uninventoried = %v, want none", missing)
	}

	for _, bad := range []string{"/v1/inventory", "/v1/inventory?package=x&contains=maybe",
		"/v1/inventory?package=x&source=other"} {
		if res, _ := do(t, ts, "GET", bad); res.StatusCode != http.StatusBadRequest {
			t.Errorf("%s = %d, want 400", bad, res.StatusCode)
		}
	}
}

func TestInventoryNamesTheBranchesItCannotAnswerFor(t *testing.T) {
	ts, s, _ := setup(t)
	inventoried(t, s, mustBranch(t, s, "acme-api", "main"), npm("ms", "2.1.3"))
	_, body := do(t, ts, "GET", "/v1/inventory?package=ms")
	missing, _ := body["uninventoried"].([]any)
	if len(missing) != 2 {
		t.Fatalf("uninventoried = %v, want multi/dev and multi/main", missing)
	}
	if first := missing[0].(map[string]any); first["repository"] != "multi" || first["branch"] != "dev" {
		t.Errorf("first uninventoried = %v", first)
	}
}

func TestCheckPackages(t *testing.T) {
	ts, s, _ := setup(t)
	b := mustBranch(t, s, "acme-api", "main")
	id := inventoried(t, s, b, npm("ms", "2.1.3"), npm("chalk", "4.1.2"))

	res, body := do(t, ts, "GET", "/v1/vulns/acme-api/main/checks/latest/packages")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status = %d: %v", res.StatusCode, body)
	}
	packages := body["packages"].([]any)
	if len(packages) != 2 || packages[0].(map[string]any)["package"] != "chalk" || body["inventoried"] != true {
		t.Errorf("body = %v", body)
	}
	if res, _ := do(t, ts, "GET", "/v1/vulns/multi/main/checks/"+itoa(id)+"/packages"); res.StatusCode != http.StatusNotFound {
		t.Errorf("a check of another branch = %d, want 404", res.StatusCode)
	}
}

func TestInventoryDashboard(t *testing.T) {
	ts, s, _ := setup(t)
	id := inventoried(t, s, mustBranch(t, s, "acme-api", "main"), npm("lodash", "4.17.20"))

	res, body := do(t, ts, "GET", "/inventory")
	page := body["_html"].(string)
	if res.StatusCode != http.StatusOK || !strings.Contains(page, `name="package"`) {
		t.Fatalf("empty search = %d: %s", res.StatusCode, page)
	}
	if strings.Contains(page, "No branch has it installed") {
		t.Error("the page reports a search nobody made")
	}
	// Before a search, with one version of each package, there is no spread to list.
	if !strings.Contains(page, "No package is installed in more than one version.") {
		t.Errorf("the page opens on nothing:\n%s", page)
	}
	inventoried(t, s, mustBranch(t, s, "multi", "main"), npm("lodash", "4.17.21"))
	_, body = do(t, ts, "GET", "/inventory")
	if page := body["_html"].(string); !strings.Contains(page,
		`<a class="wrap" href="/inventory?package=lodash&amp;ecosystem=npm">`) || !strings.Contains(page, "2 versions in 2 branches") {
		t.Errorf("the page does not list lodash, installed in two versions:\n%s", page)
	}

	_, body = do(t, ts, "GET", "/inventory?package=lodash&fixed=4.17.21")
	page = body["_html"].(string)
	for _, want := range []string{"4.17.20", "/dashboard/acme-api/main#check=" + itoa(id),
		// The branches of multi were never checked, so the answer does not cover them.
		"/dashboard/multi/dev", `<option value="npm">`} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %q", want)
		}
	}

	// The package is a card, its version within it.
	if !strings.Contains(page, `<section class="wrap package-card" aria-label="lodash">`) ||
		!strings.Contains(page, `<span class="version-name">4.17.20</span>`) {
		t.Errorf("the package is not a card of its versions:\n%s", page)
	}

	_, body = do(t, ts, "GET", "/inventory?package=lodash&fixed=4.17.20")
	if page := body["_html"].(string); !strings.Contains(page, "No branch has it installed") {
		t.Error("a range nothing lies in listed something")
	}
}

func TestAdvisories(t *testing.T) {
	ts, s, _ := setup(t)
	b := mustBranch(t, s, "acme-api", "main")
	other := mustBranch(t, s, "multi", "dev")
	for _, m := range []store.AdvisoryMatch{
		{BranchID: b.ID, Finding: store.Finding{OSVID: "GHSA-a", Ecosystem: "npm", Package: "lodash",
			Version: "4.17.20", Severity: store.SeverityHigh, Summary: "Prototype pollution"}},
		{BranchID: other.ID, Undetermined: true, Finding: store.Finding{OSVID: "MAL-1",
			Ecosystem: "npm", Package: "evil", Version: "1", Severity: store.SeverityUnknown}},
	} {
		if _, _, err := s.RecordMatch(m); err != nil {
			t.Fatal(err)
		}
	}
	s.SetFeedPosition("osv/npm", "2026-10-23T10:00:00Z")
	s.RecordMatch(store.AdvisoryMatch{BranchID: b.ID, Finding: store.Finding{OSVID: "GHSA-jfh8",
		Aliases: []string{"CVE-2021-44228"}, Ecosystem: "Maven", Package: "log4j-core", Version: "2.14.1",
		Severity: store.SeverityCritical}})
	s.ReplaceKEV([]store.KEVEntry{{CVE: "CVE-2021-44228", KEV: store.KEV{DateAdded: "2021-12-10"}}})
	s.ReplaceEPSS(func(add func(string, store.EPSS) error) error {
		return add("CVE-2021-44228", store.EPSS{Score: 0.94, Percentile: 0.9995})
	})

	res, body := do(t, ts, "GET", "/v1/advisories")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status = %d: %v", res.StatusCode, body)
	}
	matches := body["matches"].([]any)
	if len(matches) != 3 {
		t.Fatalf("matches = %v", matches)
	}
	if e := matches[0].(map[string]any)["exploitation"].(map[string]any); e["cve"] != "CVE-2021-44228" ||
		e["kev"].(map[string]any)["date_added"] != "2021-12-10" || e["epss"].(map[string]any)["score"] != 0.94 {
		t.Errorf("exploitation = %v", e)
	}
	if watch := body["watch"].(map[string]any); watch["enabled"] != false {
		t.Errorf("watch = %v, want it reported disabled", watch)
	}
	_, body = do(t, ts, "GET", "/v1/advisories?repository=acme-api&branch=main")
	if matches := body["matches"].([]any); len(matches) != 2 || matches[1].(map[string]any)["osv_id"] != "GHSA-a" {
		t.Errorf("matches of acme-api/main = %v", matches)
	}
	for _, bad := range []string{"/v1/advisories?since=yesterday", "/v1/advisories?limit=0"} {
		if res, _ := do(t, ts, "GET", bad); res.StatusCode != http.StatusBadRequest {
			t.Errorf("%s = %d, want 400", bad, res.StatusCode)
		}
	}
	if res, _ := do(t, ts, "GET", "/v1/advisories?repository=multi"); res.StatusCode != http.StatusConflict {
		t.Errorf("an ambiguous repository = %d, want 409", res.StatusCode)
	}

	_, body = do(t, ts, "GET", "/advisories")
	page := body["_html"].(string)
	for _, want := range []string{"https://osv.dev/vulnerability/GHSA-a", "Prototype pollution",
		"osv/npm", "advisory watch is disabled", `class="undetermined"`,
		`<span class="kev" title="CISA lists CVE-2021-44228 as exploited since 2021-12-10; EPSS 94%, 99th percentile">exploited</span>`,
		`>EPSS 94%</span>`} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %q", want)
		}
	}
}

func TestArticles(t *testing.T) {
	ts, s, _ := setup(t)
	b := mustBranch(t, s, "acme-api", "main")
	id, _ := s.AddArticle(store.Article{Source: "oss-security", GUID: "g", URL: "https://example.org/1",
		Title: "lodash flaw", State: store.ArticlePending})
	s.ArticleExtracted(id, "ollama:gpt-oss:20b", "", store.Extraction{Vulnerability: true, Summary: "Prototype pollution.",
		Severity: "high", Packages: []store.ArticlePackage{{Ecosystem: "npm", Name: "lodash"}}})
	s.AddArticle(store.Article{Source: "oss-security", GUID: "u", State: store.ArticleUnrelated})
	s.RecordArticleMatch(store.ArticleMatch{ArticleID: id, BranchID: b.ID, Ecosystem: "npm",
		Package: "lodash", Version: "4.17.20", Undetermined: true})

	res, body := do(t, ts, "GET", "/v1/articles")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status = %d: %v", res.StatusCode, body)
	}
	matches := body["matches"].([]any)
	if len(matches) != 1 || matches[0].(map[string]any)["article"].(map[string]any)["title"] != "lodash flaw" {
		t.Errorf("matches = %v", matches)
	}
	if read := body["articles"].([]any); len(read) != 1 {
		t.Errorf("articles = %v, want the one a model read", read)
	}
	if body["watch"].(map[string]any)["enabled"] != false {
		t.Errorf("watch = %v", body["watch"])
	}
	_, body = do(t, ts, "GET", "/articles")
	page := body["_html"].(string)
	for _, want := range []string{"lodash flaw", "read by ollama:gpt-oss:20b", "article watch is off", `class="undetermined"`,
		// What matched is one column, beside the article, which has the room left.
		`<th>Match</th><th>Article</th>`, `<td class="article-match">`, "no fixed version named",
		// The sidebar marks it among the intelligence pages, and it repeats them in no tabs.
		`<a href="/articles" aria-current="page"><svg`} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Contains(page, `class="page-tabs"`) {
		t.Error("the page repeats the sidebar's links in tabs")
	}
}

func TestThreats(t *testing.T) {
	ts, s, _ := setup(t)
	b := mustBranch(t, s, "acme-api", "main")
	check, _ := s.QueueCheck(b.ID, store.TriggerSchedule)
	s.CompleteCheck(check, store.Result{Findings: []store.Finding{{OSVID: "GHSA-a",
		Aliases: []string{"CVE-2026-1"}, Ecosystem: "npm", Package: "lodash", Version: "4.17.20",
		Severity: store.SeverityHigh, Summary: "Prototype pollution"}}})
	id, _ := s.AddArticle(store.Article{Source: "aikido", GUID: "g", URL: "https://aikido.example/1",
		Title: "lodash flaw", State: store.ArticlePending})
	s.ArticleExtracted(id, "openai:m", "", store.Extraction{Vulnerability: true, IDs: []string{"CVE-2026-1"}})
	s.RecordArticleMatch(store.ArticleMatch{ArticleID: id, BranchID: b.ID, CheckID: check,
		Ecosystem: "npm", Package: "lodash", Version: "4.17.20"})

	res, body := do(t, ts, "GET", "/v1/threats")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status = %d: %v", res.StatusCode, body)
	}
	threats := body["threats"].([]any)
	if len(threats) != 1 {
		t.Fatalf("threats = %v", threats)
	}
	th := threats[0].(map[string]any)
	if th["id"] != "CVE-2026-1" || th["confirmed"] != true || len(th["articles"].([]any)) != 1 {
		t.Errorf("threat = %v", th)
	}
	if res, _ := do(t, ts, "GET", "/v1/threats?repository=nope"); res.StatusCode != http.StatusNotFound {
		t.Errorf("an unknown repository = %d, want 404", res.StatusCode)
	}
	// The page holds a line per threat, which the search reads; unfolding one fetches its
	// detail.
	_, body = do(t, ts, "GET", "/threats")
	page := body["_html"].(string)
	for _, want := range []string{"CVE-2026-1", "Prototype pollution", "acme-api/main", `data-id="CVE-2026-1"`,
		"lodash flaw", `data-told="GHSA-a lodash flaw"`, "confirmed"} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Contains(page, `class="threat-detail-body"`) {
		t.Error("the page carries a threat's detail, which is fetched when it unfolds")
	}
	_, body = do(t, ts, "GET", "/threats/CVE-2026-1/detail")
	detail := body["_html"].(string)
	for _, want := range []string{`class="threat-detail-body"`, `href="https://osv.dev/vulnerability/GHSA-a"`, "lodash flaw",
		`data-repository="acme-api"`} {
		if !strings.Contains(detail, want) {
			t.Errorf("the detail lacks %q", want)
		}
	}
	if strings.Contains(detail, "<html") {
		t.Error("the detail is a whole page, not a part of one")
	}
	if res, _ := do(t, ts, "GET", "/threats/CVE-1999-1/detail"); res.StatusCode != http.StatusNotFound {
		t.Errorf("the detail of no threat = %d", res.StatusCode)
	}
}

func TestTriage(t *testing.T) {
	ts, s, _ := setup(t)
	b := mustBranch(t, s, "acme-api", "main")
	check, _ := s.QueueCheck(b.ID, store.TriggerSchedule)
	s.CompleteCheck(check, store.Result{Findings: []store.Finding{{OSVID: "GHSA-a",
		Aliases: []string{"CVE-2026-1"}, Ecosystem: "npm", Package: "lodash", Version: "4.17.20",
		Severity: store.SeverityHigh}}})
	triage := func(body string) (*http.Response, map[string]any) {
		res, answer, _ := call(t, ts, "POST", "/v1/threats/triage", body)
		return res, answer
	}
	for body, want := range map[string]int{
		`{"repository": "acme-api", "branch": "main", "threat": "CVE-9", "action": "dismiss", "reason": "x"}`:     http.StatusNotFound,
		`{"repository": "acme-api", "branch": "main", "threat": "cve-2026-1", "action": "dismiss", "reason": ""}`: http.StatusBadRequest,
		`{"repository": "acme-api", "branch": "main", "threat": "cve-2026-1", "action": "dismiss"`:                http.StatusBadRequest,
		`{"repository": "nope", "threat": "CVE-2026-1", "action": "dismiss", "reason": "x"}`:                      http.StatusNotFound,
	} {
		if res, answer := triage(body); res.StatusCode != want {
			t.Errorf("%s = %d %v, want %d", body, res.StatusCode, answer, want)
		}
	}
	res, answer := triage(`{"repository": "acme-api", "branch": "main", "threat": "GHSA-a", "action": "dismiss",
		"reason": "only in the test fixtures", "until": "2099-12-31"}`)
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("status = %d: %v", res.StatusCode, answer)
	}
	if d := answer["decision"].(map[string]any); answer["threat"] != "CVE-2026-1" || d["by"] == "" || d["until"] != "2099-12-31" {
		t.Errorf("answer = %v", answer)
	}
	_, body := do(t, ts, "GET", "/v1/threats")
	if threats := body["threats"].([]any); len(threats) != 0 {
		t.Errorf("a dismissed threat is listed: %v", threats)
	}
	_, body = do(t, ts, "GET", "/threats/CVE-2026-1/detail?past=1")
	if page := body["_html"].(string); !strings.Contains(page, "only in the test fixtures") ||
		!strings.Contains(page, ", until 2099-12-31") || !strings.Contains(page, `value="reopen"`) {
		t.Errorf("page lacks the decision")
	}
}

// The packages a search finds are grouped by name and ecosystem, and each one's versions by
// version, the latest first, numbers compared as numbers.
func TestPackagesOfAreGroupedLatestFirst(t *testing.T) {
	use := func(eco, name, version, repo string) store.Usage {
		return store.Usage{Repository: repo, Branch: "main", Package: store.Package{Ecosystem: eco, Name: name, Version: version}}
	}
	got := packagesOf([]store.Usage{
		use("npm", "lodash", "4.9.0", "a"), use("npm", "lodash", "4.17.21", "b"),
		use("npm", "axios", "1.6.0", "a"), use("npm", "lodash", "4.9.0", "c"), use("PyPI", "lodash", "1.0", "d"),
	})
	var shape []string
	for _, p := range got {
		var vs []string
		for _, v := range p.Versions {
			vs = append(vs, fmt.Sprintf("%s×%d", v.Version, len(v.Usages)))
		}
		shape = append(shape, fmt.Sprintf("%s/%s %d: %s", p.Ecosystem, p.Name, p.Branches, strings.Join(vs, " ")))
	}
	want := []string{"npm/axios 1: 1.6.0×1", "PyPI/lodash 1: 1.0×1", "npm/lodash 3: 4.17.21×1 4.9.0×2"}
	if !slices.Equal(shape, want) {
		t.Errorf("packages = %q, want %q", shape, want)
	}
}
