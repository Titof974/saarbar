package research

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/articles"
	"github.com/canarytech-io/saarbar/internal/store"
)

func seeded(t *testing.T) *store.Store {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	for _, b := range []struct {
		repo     string
		packages []store.Package
	}{
		{"shop", []store.Package{{Ecosystem: "npm", Name: "lodash", Version: "4.17.20"}, {Ecosystem: "npm", Name: "jest",
			Version: "29.0.0", Groups: []string{"dev"}}, {Ecosystem: "npm", Name: "express", Version: "4.18.0"}}},
		{"api", []store.Package{{Ecosystem: "npm", Name: "lodash", Version: "4.17.20"}}},
	} {
		repo, _ := s.EnsureRepository(store.Unassigned, b.repo, "https://git.example.org/"+b.repo)
		s.AddBranch(repo, "main", nil)
		br, _ := s.FindBranch(b.repo, "main")
		check, _ := s.QueueCheck(br.ID, store.TriggerSchedule)
		if err := s.CompleteCheck(check, store.Result{Revision: "abc", Packages: b.packages}); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

type none struct{}

func (none) Name() string { return "none" }
func (none) Find(context.Context, Package, time.Time) ([]articles.Item, string, error) {
	return nil, "", nil
}

func TestAPlanTakesTheShippedPackagesMostInstalledFirst(t *testing.T) {
	r := &Runner{Store: seeded(t), Searches: map[string]Search{"nvd": none{}, "news": none{}}}
	plan, err := r.NewPlan(store.Everywhere, Selector{All: true}, nil, 30, Budget{Queries: 10})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, p := range plan.Packages {
		names = append(names, p.Name)
	}
	if strings.Join(names, ",") != "lodash,express" || plan.Packages[0].Purl != "pkg:npm/lodash" ||
		len(plan.Packages[0].Assets) != 2 || strings.Join(plan.Searches, ",") != "news,nvd" {
		t.Errorf("plan = %+v", plan)
	}
	// Two searches, three queries: one package.
	if plan, _ := r.NewPlan(store.Everywhere, Selector{Repository: "shop", Branch: "main"}, nil, 30, Budget{Queries: 3}); len(plan.Packages) != 1 {
		t.Errorf("capped plan = %+v", plan.Packages)
	}
	if plan, _ := r.NewPlan(store.Everywhere, Selector{Packages: []string{"express"}}, []string{"nvd"}, 500, Budget{}); len(plan.Packages) != 1 ||
		plan.WindowDays != 120 || plan.Budget != DefaultBudget {
		t.Errorf("named plan = %+v", plan)
	}
	if _, err := r.NewPlan(store.Everywhere, Selector{Packages: []string{"left-pad"}}, nil, 30, Budget{}); err != ErrNoAsset {
		t.Errorf("no package: err = %v", err)
	}
	if _, err := r.NewPlan(store.Everywhere, Selector{All: true}, []string{"bing"}, 30, Budget{}); err == nil {
		t.Error("an unknown search was planned")
	}
}

// nvdLayout is how NVD writes a date, in UTC without saying so.
const nvdLayout = "2006-01-02T15:04:05.000"

// nvdPublished is when a record of nvdAnswer was published, days before now.
func nvdPublished(now time.Time, days int) string {
	return now.UTC().AddDate(0, 0, -days).Format(nvdLayout)
}

// nvdAnswer is what NVD answers of lodash: two records published two days and a day before
// now, so that they fall inside the window a campaign plans whatever the day the tests run.
func nvdAnswer(now time.Time) string {
	return fmt.Sprintf(nvdRecords, nvdPublished(now, 2), nvdPublished(now, 1))
}

const nvdRecords = `{"format": "NVD_CVE", "totalResults": 2, "vulnerabilities": [
 {"cve": {"id": "CVE-2026-50001", "published": "%s",
   "descriptions": [{"lang": "en", "value": "Prototype pollution in lodash before 4.17.22 lets an attacker set Object.prototype."},
                    {"lang": "es", "value": "Contaminación de prototipos."}],
   "references": [{"url": "https://github.com/lodash/lodash/security/advisories/x?utm_source=nvd"}],
   "configurations": [{"nodes": [{"cpeMatch": [{"criteria": "cpe:2.3:a:lodash:lodash:*:*:*:*:*:node.js:*:*",
     "versionEndExcluding": "4.17.22"}]}]}]}},
 {"cve": {"id": "CVE-2026-50002", "published": "%s",
   "descriptions": [{"lang": "en", "value": "A library like lodash, but another one, has a bug."}]}}]}`

func TestNVDRecordsBecomeItems(t *testing.T) {
	now := time.Now()
	var asked string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = r.URL.RawQuery
		io.WriteString(w, nvdAnswer(now))
	}))
	defer srv.Close()
	n := &NVD{URL: srv.URL, HTTP: srv.Client(), APIKey: "k"}
	items, query, err := n.Find(context.Background(), Package{Name: "lodash"}, time.Now().Add(-400*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if query != "keyword lodash" || !strings.Contains(asked, "keywordSearch=lodash") || !strings.Contains(asked, "pubStartDate=") {
		t.Errorf("query %q, asked %q", query, asked)
	}
	if len(items) != 2 {
		t.Fatalf("items = %+v", items)
	}
	it := items[0]
	if it.GUID != "CVE-2026-50001" || !it.Full || it.URL != "https://nvd.nist.gov/vuln/detail/CVE-2026-50001" ||
		!strings.Contains(it.Text, "before 4.17.22") || !strings.Contains(it.Text, "cpe:2.3:a:lodash") ||
		len(it.Links) != 1 || it.Links[0] != "github.com/lodash/lodash/security/advisories/x" || it.Published.Format(nvdLayout) != nvdPublished(now, 2) {
		t.Errorf("item = %+v", it)
	}
}

// reader reads every article as reporting lodash before 4.17.22 affected, under the id in
// its title.
type reader struct{ read int }

func (r *reader) Name() string { return "test:model" }
func (r *reader) Extract(_ context.Context, article string) (store.Extraction, error) {
	r.read++
	e := store.Extraction{Usage: store.ModelUsage{InputTokens: 100, OutputTokens: 10}}
	if strings.Contains(article, "Prototype pollution in lodash") {
		e.Vulnerability, e.Summary, e.IDs = true, "Prototype pollution.", []string{"CVE-2026-50001"}
		e.Packages = []store.ArticlePackage{{Ecosystem: "npm", Name: "lodash", Fixed: "4.17.22"}}
	}
	return e, nil
}

func TestACampaignFindsThroughThePipeline(t *testing.T) {
	s := seeded(t)
	answer := nvdAnswer(time.Now())
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, answer) }))
	defer srv.Close()
	x := &reader{}
	w := &articles.Watcher{Store: s, Extractor: x, Prefilter: true, HTTP: srv.Client(),
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	r := &Runner{Store: s, Watcher: w, Log: w.Log, Searches: map[string]Search{"nvd": &NVD{URL: srv.URL, HTTP: srv.Client(), APIKey: "k"}}}
	plan, err := r.NewPlan(store.Everywhere, Selector{Packages: []string{"lodash"}}, nil, 30, Budget{Queries: 5, Articles: 5, Tokens: 10_000})
	if err != nil {
		t.Fatal(err)
	}
	id, err := s.AddCampaign(store.Campaign{Name: "lodash", Plan: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	res, err := r.Execute(context.Background(), id, store.Everywhere, plan)
	if err != nil {
		t.Fatal(err)
	}
	// Both records name lodash, and the model reads both; one reports it affected, which
	// matches the branches' lodash.
	if res.Queries != 1 || res.Candidates != 2 || res.Articles != 2 || res.Read != 2 || res.Findings != 1 || res.Tokens != 220 {
		t.Errorf("results = %+v", res)
	}
	ds, _ := s.Discoveries(id)
	if len(ds) != 2 || ds[0].Search != "nvd" || ds[0].Query != "keyword lodash" {
		t.Errorf("discoveries = %+v", ds)
	}
	a, _ := s.Article(ds[0].ArticleID)
	if a.Source != "research:nvd" || a.State != store.ArticleExtracted {
		t.Errorf("article = %+v", a)
	}
	// A spent budget stops the next run before it asks.
	res, err = r.Execute(context.Background(), id, store.Everywhere, Plan{Packages: plan.Packages, Searches: plan.Searches, WindowDays: 30,
		Budget: Budget{Queries: 0, Articles: 5, Tokens: 1}})
	if err != nil || res.Queries != 0 || res.Stopped == "" {
		t.Errorf("spent budget: %+v (%v)", res, err)
	}
}
