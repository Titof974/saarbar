package httpapi

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/dependencytrack"
	"github.com/canarytech-io/saarbar/internal/embed"
	"github.com/canarytech-io/saarbar/internal/graph"
	"github.com/canarytech-io/saarbar/internal/metrics"
	"github.com/canarytech-io/saarbar/internal/store"
)

// indexState answers for an embedding model.
type indexState struct {
	Embeddings
	state  embed.State
	counts map[string]int
}

func (e indexState) State() embed.State              { return e.state }
func (e indexState) Counts() (map[string]int, error) { return e.counts, nil }

// stateServer is a server holding one of everything /metrics reads from the database: a
// branch with findings, one failing, one never checked, one disabled, a request's, two feeds,
// a threat dismissed, an article, a recent and an old change of maturity, and the graph.
func stateServer(t *testing.T) *Server {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	for _, name := range []string{"acme-api", "failing", "quiet", "gone", "other"} {
		seed(t, s, name, "https://git.example.org/acme/"+name, "main")
	}
	api := mustBranch(t, s, "acme-api", "main")
	complete(t, s, api, store.Finding{OSVID: "GHSA-a", Aliases: []string{"CVE-2026-1"}, Ecosystem: "npm",
		Package: "lodash", Version: "4.17.20", Severity: store.SeverityCritical},
		store.Finding{OSVID: "GHSA-b", Ecosystem: "npm", Package: "debug", Version: "2.0.0", Severity: store.SeverityMedium},
		store.Finding{OSVID: "GHSA-c", Ecosystem: "npm", Package: "ms", Version: "2.0.0", Severity: store.SeverityLow,
			Ignored: true})
	other := mustBranch(t, s, "other", "main")
	complete(t, s, other, store.Finding{OSVID: "GHSA-a", Aliases: []string{"CVE-2026-1"}, Ecosystem: "npm",
		Package: "lodash", Version: "4.17.20", Severity: store.SeverityCritical})
	if _, err := s.AddTriage(other.ID, store.Triage{IDs: []string{"GHSA-a", "CVE-2026-1"}, Action: store.TriageDismiss,
		Reason: "not reachable", By: "someone", Scope: "branch"}); err != nil {
		t.Fatal(err)
	}
	failing := mustBranch(t, s, "failing", "main")
	for range 2 {
		id, err := s.QueueCheck(failing.ID, store.TriggerSchedule)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.FailCheck(id, errors.New("clone failed")); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.SetBranchDisabled(mustBranch(t, s, "gone", "main").ID, true); err != nil {
		t.Fatal(err)
	}
	repository, err := s.EnsureRepository(store.Unassigned, "requested", "https://git.example.org/acme/requested")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.EnsureBranch(repository, "pr-1"); err != nil {
		t.Fatal(err)
	}
	s.FeedPolled("osv/npm", nil)
	s.FeedPolled("cisa/kev", errors.New("the catalog is down"))
	if err := s.ReplaceKEV([]store.KEVEntry{{CVE: "CVE-2026-1", KEV: store.KEV{DateAdded: "2026-10-01"}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddArticle(store.Article{Source: "feed", GUID: "1", State: store.ArticlePending}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddArticle(store.Article{Source: "feed", GUID: "2", State: store.ArticleUnrelated}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := s.AddTransitions([]store.Transition{
		{BranchID: api.ID, Threat: "CVE-2026-1", Names: []string{"CVE-2026-1"}, Impact: "AFFECTED", Maturity: "HIGH",
			PreviousMaturity: "MEDIUM", Rule: "r", Policy: "p", At: store.Stamp(now.Add(-time.Hour))},
		{BranchID: api.ID, Threat: "GHSA-b", Names: []string{"GHSA-b"}, Impact: "AFFECTED", Maturity: "HIGH",
			Rule: "r", Policy: "p", At: store.Stamp(now.Add(-48 * time.Hour))},
		{BranchID: api.ID, Threat: "GHSA-b", Names: []string{"GHSA-b"}, Impact: "AFFECTED", Maturity: "HIGH",
			PreviousMaturity: "HIGH", Rule: "r", Policy: "p", At: store.Stamp(now.Add(-2 * time.Hour))},
	}); err != nil {
		t.Fatal(err)
	}

	threatGraph, err := graph.Open(context.Background(), "sqlite", "", s.DB())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { threatGraph.Close() })
	discard := slog.New(slog.NewTextHandler(io.Discard, nil))
	builder := &graph.Builder{Store: s, Graph: threatGraph, Period: time.Hour, Log: discard}
	if _, err := builder.Build(context.Background(), now); err != nil {
		t.Fatal(err)
	}

	tracker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/version" {
			io.WriteString(w, `{"version":"4.11.0"}`)
			return
		}
		io.WriteString(w, `[]`)
	}))
	t.Cleanup(tracker.Close)
	connector := &dependencytrack.Connector{Client: dependencytrack.NewClient(tracker.URL, "test-key"), Store: s,
		Period: time.Hour, Log: discard}
	if err := connector.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}

	return &Server{Store: s, Token: token, DefaultPeriod: time.Hour, Graph: threatGraph, DependencyTrack: connector,
		Embeddings: indexState{state: embed.State{Pending: 3, LastPass: now},
			counts: map[string]int{embed.KindArticle: 4, embed.KindThreat: 2}},
		Log: discard}
}

// What a scrape writes of the database, whatever shape the code takes: every family in its
// order, and each value it derives.
func TestMetricsWriteTheState(t *testing.T) {
	var b strings.Builder
	w := metrics.NewWriter(&b)
	if err := stateServer(t).writeState(w); err != nil {
		t.Fatal(err)
	}
	if w.Err() != nil {
		t.Fatal(w.Err())
	}
	out := b.String()

	var families []string
	for line := range strings.Lines(out) {
		if name, ok := strings.CutPrefix(line, "# TYPE saarbar_"); ok {
			families = append(families, strings.TrimSuffix(strings.TrimSpace(name), " gauge"))
		}
	}
	want := []string{"branch_vulnerabilities", "branch_last_success_timestamp_seconds", "branch_failed_checks",
		"feed_up", "feed_last_read_timestamp_seconds", "connector_up", "connector_last_success_timestamp_seconds",
		"threats", "threat_dismissals", "threat_maturity", "impact_findings", "threat_quality",
		"threat_maturity_newly_high", "articles", "article_indexed_packages", "graph_nodes", "graph_edges", "graph_orphan_references",
		"graph_sync_lag_seconds", "embeddings", "embedding_queue_depth", "embedding_last_pass_timestamp_seconds"}
	if !slices.Equal(families, want) {
		t.Errorf("families =\n%v\nwant\n%v", families, want)
	}
	if !strings.Contains(out, "saarbar_article_indexed_packages 0\n") {
		t.Error("no indexed packages counted")
	}

	for _, line := range []string{
		`saarbar_branch_vulnerabilities{repository="acme-api",branch="main",severity="critical"} 1`,
		`saarbar_branch_vulnerabilities{repository="acme-api",branch="main",severity="high"} 0`,
		`saarbar_branch_vulnerabilities{repository="acme-api",branch="main",severity="medium"} 1`,
		`saarbar_branch_vulnerabilities{repository="acme-api",branch="main",severity="low"} 0`,
		`saarbar_branch_vulnerabilities{repository="acme-api",branch="main",severity="unknown"} 0`,
		`saarbar_branch_vulnerabilities{repository="acme-api",branch="main",severity="suppressed"} 1`,
		`saarbar_branch_vulnerabilities{repository="quiet",branch="main",severity="critical"} 0`,
		`saarbar_branch_failed_checks{repository="failing",branch="main"} 2`,
		`saarbar_branch_failed_checks{repository="acme-api",branch="main"} 0`,
		`saarbar_feed_up{feed="osv/npm"} 1`,
		`saarbar_feed_up{feed="cisa/kev"} 0`,
		`saarbar_connector_up{connector="dependency-track"} 1`,
		`saarbar_threats{confirmed="true",exploited="true"} 1`,
		`saarbar_threats{confirmed="true",exploited="false"} 2`,
		`saarbar_threats{confirmed="false",exploited="true"} 0`,
		`saarbar_threats{confirmed="false",exploited="false"} 0`,
		`saarbar_threat_dismissals 1`,
		`saarbar_threat_maturity_newly_high 1`,
		`saarbar_articles{state="pending"} 1`,
		`saarbar_articles{state="unrelated"} 1`,
		`saarbar_articles{state="extracted"} 0`,
		`saarbar_graph_orphan_references 0`,
		`saarbar_embeddings{kind="article"} 4`,
		`saarbar_embeddings{kind="threat"} 2`,
		`saarbar_embedding_queue_depth 3`,
	} {
		if !strings.Contains(out, line+"\n") {
			t.Errorf("lacks %q in:\n%s", line, out)
		}
	}
	for _, sample := range []string{
		`saarbar_branch_last_success_timestamp_seconds{repository="acme-api",branch="main"} `,
		`saarbar_feed_last_read_timestamp_seconds{feed="osv/npm"} `,
		`saarbar_feed_last_read_timestamp_seconds{feed="cisa/kev"} `,
		`saarbar_connector_last_success_timestamp_seconds{connector="dependency-track"} `,
		`saarbar_threat_maturity{maturity="HIGH"} `,
		`saarbar_impact_findings{impact="AFFECTED"} `,
		`saarbar_threat_quality{band="`,
		`saarbar_graph_nodes{type="Threat"} `,
		`saarbar_graph_edges{type="`,
		`saarbar_graph_sync_lag_seconds `,
		`saarbar_embedding_last_pass_timestamp_seconds `,
	} {
		if !strings.Contains(out, sample) {
			t.Errorf("lacks %q in:\n%s", sample, out)
		}
	}
	for _, absent := range []string{
		// A branch never checked has no last success, one disabled nothing, a request's neither.
		`saarbar_branch_last_success_timestamp_seconds{repository="quiet"`,
		`saarbar_branch_last_success_timestamp_seconds{repository="failing"`,
		`repository="gone"`,
		`repository="requested"`,
	} {
		if strings.Contains(out, absent) {
			t.Errorf("holds %q in:\n%s", absent, out)
		}
	}
}

// What is optional stays out of the scrape altogether when the server does not have it.
func TestMetricsLeaveOutWhatIsNotConfigured(t *testing.T) {
	srv := stateServer(t)
	srv.Graph, srv.DependencyTrack, srv.Embeddings = nil, nil, nil
	var b strings.Builder
	if err := srv.writeState(metrics.NewWriter(&b)); err != nil {
		t.Fatal(err)
	}
	for _, absent := range []string{"saarbar_connector_", "saarbar_graph_", "saarbar_embedding"} {
		if strings.Contains(b.String(), absent) {
			t.Errorf("holds %q in:\n%s", absent, b.String())
		}
	}
	if !strings.Contains(b.String(), "saarbar_articles") {
		t.Errorf("lost what the database always holds:\n%s", b.String())
	}
}

// A database that cannot be read is an error to report, not an empty scrape.
func TestMetricsFailWhenTheDatabaseDoes(t *testing.T) {
	srv := stateServer(t)
	srv.Store.Close()
	var b strings.Builder
	if err := srv.writeState(metrics.NewWriter(&b)); err == nil {
		t.Errorf("a closed database wrote:\n%s", b.String())
	}
}

func TestMetrics(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	seed(t, s, "acme-api", "https://git.example.org/acme/api", "main")
	b := mustBranch(t, s, "acme-api", "main")
	complete(t, s, b, store.Finding{OSVID: "GHSA-a", Aliases: []string{"CVE-2026-1"}, Ecosystem: "npm",
		Package: "lodash", Version: "4.17.20", Severity: store.SeverityHigh},
		store.Finding{OSVID: "GHSA-b", Ecosystem: "npm", Package: "debug", Version: "2.0.0",
			Severity: store.SeverityLow, Ignored: true})
	s.FeedPolled("osv/npm", nil)
	s.ReplaceKEV([]store.KEVEntry{{CVE: "CVE-2026-1", KEV: store.KEV{DateAdded: "2026-10-01"}}})
	counted := metrics.New()
	counted.Checks.Inc(store.StatusSucceeded)
	srv := &Server{Store: s, Token: token, MetricsToken: "scrape", Metrics: counted, DefaultPeriod: time.Hour,
		Integrations: []Integration{{Name: "watcher", Token: "watcher-pass", Routes: []string{"GET /metrics"}}},
		Log:          slog.New(slog.NewTextHandler(io.Discard, nil))}
	if err := srv.CheckIntegrations(); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	get := func(path, bearer string) (int, string) {
		req, _ := http.NewRequest("GET", ts.URL+path, nil)
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		body, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(body)
	}
	status, body := get("/metrics", "scrape")
	if status != http.StatusOK {
		t.Fatalf("status = %d: %s", status, body)
	}
	for _, want := range []string{
		`saarbar_build_info{version="`,
		`saarbar_checks_total{status="succeeded"} 1`,
		`saarbar_branch_vulnerabilities{repository="acme-api",branch="main",severity="high"} 1`,
		`saarbar_branch_vulnerabilities{repository="acme-api",branch="main",severity="suppressed"} 1`,
		`saarbar_branch_vulnerabilities{repository="acme-api",branch="main",severity="low"} 0`,
		`saarbar_branch_failed_checks{repository="acme-api",branch="main"} 0`,
		`saarbar_branch_last_success_timestamp_seconds{repository="acme-api",branch="main"} `,
		`saarbar_feed_up{feed="osv/npm"} 1`,
		`saarbar_threats{confirmed="true",exploited="true"} 1`,
		`saarbar_articles{state="extracted"} 0`,
		// The scrape that answered is counted by the next one.
		"# TYPE saarbar_http_requests_total counter",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("lacks %q in:\n%s", want, body)
		}
	}
	if _, again := get("/metrics", "scrape"); !strings.Contains(again, `saarbar_http_requests_total{code="200"} 1`) {
		t.Errorf("the first scrape was not counted")
	}
	// The scraping token opens nothing else; the main one opens /metrics too.
	if status, _ := get("/v1/vulns", "scrape"); status != http.StatusUnauthorized {
		t.Errorf("the metrics token read the findings: %d", status)
	}
	if status, _ := get("/metrics", ""); status != http.StatusUnauthorized {
		t.Errorf("/metrics without a token = %d", status)
	}
	if status, _ := get("/metrics", token); status != http.StatusOK {
		t.Errorf("/metrics with the main token = %d", status)
	}
	// An integration is no admin, and the metrics name every project's branches: a route
	// listed for it does not open them.
	if status, _ := get("/metrics", "watcher-pass"); status != http.StatusForbidden {
		t.Errorf("/metrics with an integration's token = %d, want 403", status)
	}
}
