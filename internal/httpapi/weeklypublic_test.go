package httpapi

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/store"
)

// reportWorld is a store with one article reporting a vulnerability, matched to a branch.
func reportWorld(t *testing.T) *store.Store {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	seed(t, s, "acme-api", "https://git.example.org/acme/api", "main")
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
	return s
}

// publicOnly is what a visitor's page holds and what it must not: the vulnerability,
// linked to OSV, without the counts, the branches, the sidebar or its script.
func publicOnly(t *testing.T, what string, raw []byte) {
	t.Helper()
	page := string(raw)
	for _, part := range []string{"CVE-2026-10007", `href="https://osv.dev/vulnerability/CVE-2026-10007"`,
		"Monday to Monday in UTC.</p>"} {
		if !strings.Contains(page, part) {
			t.Errorf("%s lacks %s", what, part)
		}
	}
	for _, part := range []string{"Affecting your branches", "articles seen", "matched to your branches",
		"on your branches", "acme-api", "4.17.20", `class="sidebar"`, "/static/layout.js", "what reached your"} {
		if strings.Contains(page, part) {
			t.Errorf("%s shows %q", what, part)
		}
	}
}

// On the main listener, the weekly report opens to a visitor only where the configuration
// says so, as the public page; nothing else does, the API included.  Someone signed in
// sees it whole, and the public one when they ask to.
func TestTheWeeklyReportOpensToAnyoneWhenConfigured(t *testing.T) {
	s := reportWorld(t)
	srv := &Server{Store: s, Trigger: &trigger{}, Token: token, DefaultPeriod: time.Hour, Timezone: "UTC",
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	for _, path := range []string{"/reports/weekly", "/static/app.css", "/v1/feed/atom", "/v1/feed/osv/all.zip"} {
		if res, _ := send(t, "GET", ts.URL+path, "", ""); res.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s closed = %d, want 401", path, res.StatusCode)
		}
	}

	srv.PublicReport = true
	res, raw := send(t, "GET", ts.URL+"/reports/weekly", "", "")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("the public report = %d %s", res.StatusCode, raw)
	}
	publicOnly(t, "the public report", raw)
	// What it lists comes as a feed and as OSV records, which a reader and a scanner ask
	// for without a token; what the model read in each article does not.
	for _, path := range []string{"/static/app.css", "/v1/feed/atom", "/v1/feed/osv/all.zip", "/v1/feed/osv/CVE-2026-10007"} {
		if res, _ := send(t, "GET", ts.URL+path, "", ""); res.StatusCode != http.StatusOK {
			t.Errorf("%s to a visitor = %d", path, res.StatusCode)
		}
	}
	for _, c := range []struct{ method, path string }{{"GET", "/v1/reports/weekly"}, {"GET", "/dashboard"},
		{"GET", "/v1/feed/articles"},
		{"GET", "/articles"}, {"POST", "/reports/weekly"}} {
		if res, _ := send(t, c.method, ts.URL+c.path, "", ""); res.StatusCode != http.StatusUnauthorized &&
			res.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("%s %s to a visitor = %d", c.method, c.path, res.StatusCode)
		}
	}
	if res, _ := send(t, "GET", ts.URL+"/reports/weekly?week=soon", "", ""); res.StatusCode != http.StatusBadRequest {
		t.Errorf("a week that is none = %d", res.StatusCode)
	}

	_, raw = send(t, "GET", ts.URL+"/reports/weekly", token, "")
	for _, part := range []string{"Affecting your branches", "acme-api", "articles seen", `href="/threats/CVE-2026-10007"`} {
		if !strings.Contains(string(raw), part) {
			t.Errorf("the report signed in lacks %s", part)
		}
	}
	if !strings.Contains(string(raw), "&amp;view=public\">as anyone sees it</a>") {
		t.Error("the report signed in offers no look at the public one")
	}
	_, raw = send(t, "GET", ts.URL+"/reports/weekly?view=public", token, "")
	publicOnly(t, "the public view asked for", raw)
	if !strings.Contains(string(raw), "&amp;view=public\" rel=\"prev\"") {
		t.Error("the weeks either side leave the public view")
	}
}

// On the public listener, a visitor reaches the public report rather than the sign-in.
func TestAVisitorOnThePublicAddressReadsThePublicReport(t *testing.T) {
	s := reportWorld(t)
	srv := &Server{Store: s, Trigger: &trigger{}, DefaultPeriod: time.Hour, Timezone: "UTC", Token: token,
		PublicReport: true,
		Public: &Public{URL: must(url.Parse("https://saarbar.example.org")),
			Proxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ts := httptest.NewServer(srv.PublicHandler())
	defer ts.Close()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	get := func(path string) (*http.Response, []byte) {
		req, _ := http.NewRequest("GET", ts.URL+path, nil)
		req.Header.Set("X-Forwarded-For", "198.51.100.7")
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		raw, _ := io.ReadAll(res.Body)
		return res, raw
	}
	res, raw := get("/reports/weekly")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("the public report = %d", res.StatusCode)
	}
	publicOnly(t, "the public report on the public address", raw)
	if res, _ := get("/articles"); res.StatusCode != http.StatusFound {
		t.Errorf("another page to a visitor = %d, want the sign-in", res.StatusCode)
	}
}

// A visitor's report is kept a few minutes, so that the public does not have one built for
// each request, and built again after.
func TestAVisitorsReportIsKeptAWhile(t *testing.T) {
	s := reportWorld(t)
	srv := &Server{Store: s, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	now := time.Now()
	from, _ := weekStart("", now)
	first, err := srv.publicReport(from, now)
	if err != nil || len(first.Vulnerabilities) != 1 || first.Counts.Seen != 0 || first.Matches != nil {
		t.Fatalf("the public report = %+v, %v", first, err)
	}
	id, _ := s.AddArticle(store.Article{Source: "oss", GUID: "2", Title: "another", State: store.ArticlePending})
	s.ArticleExtracted(id, "test:model", "p1", store.Extraction{Vulnerability: true, IDs: []string{"CVE-2026-10008"}})
	if kept, _ := srv.publicReport(from, now.Add(time.Minute)); len(kept.Vulnerabilities) != 1 {
		t.Errorf("a minute later, %d vulnerabilities: the report was built again", len(kept.Vulnerabilities))
	}
	if again, _ := srv.publicReport(from, now.Add(publicFor+time.Second)); len(again.Vulnerabilities) != 2 {
		t.Errorf("past the while, %d vulnerabilities: the report was kept", len(again.Vulnerabilities))
	}
}
