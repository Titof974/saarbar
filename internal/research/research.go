// Package research looks for threats to the packages the organization installs, rather
// than waiting for them to reach a feed: a campaign takes chosen assets, a branch, an SBOM
// subject or all of them, plans a bounded set of searches about their packages, runs them,
// and hands what they return to the article watch's pipeline, which reads, matches and
// notifies as it does for its own feeds.
//
// What research finds is an observation like any article: unconfirmed until a
// vulnerability database records it, and marked as found by research.
package research

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/canarytech-io/saarbar/internal/articles"
	"github.com/canarytech-io/saarbar/internal/families"
	"github.com/canarytech-io/saarbar/internal/fetch"
	"github.com/canarytech-io/saarbar/internal/metrics"
	"github.com/canarytech-io/saarbar/internal/store"
)

// Package is a package a campaign searches about.
type Package struct {
	Ecosystem string   `json:"ecosystem"`
	Name      string   `json:"name"`
	Purl      string   `json:"purl,omitempty"`
	Assets    []string `json:"assets"`
}

// Search finds what is written about a package since a time.
type Search interface {
	Name() string
	// Find answers the items found, and the query it made.
	Find(ctx context.Context, p Package, since time.Time) ([]articles.Item, string, error)
}

// RSS is a search answering an RSS feed for a query, such as a news search's.
type RSS struct {
	Label string
	// Template is the address, {query} and {days} replaced, escaped.
	Template string
	// Query is the query of a package, {name} replaced: "{name}" vulnerability unless set.
	Query string
	HTTP  *http.Client
}

func (r *RSS) Name() string { return r.Label }

func (r *RSS) Find(ctx context.Context, p Package, since time.Time) ([]articles.Item, string, error) {
	query := strings.ReplaceAll(cmp.Or(r.Query, `"{name}" vulnerability`), "{name}", p.Name)
	days := max(int(time.Since(since).Hours()/24), 1)
	address := strings.NewReplacer("{query}", url.QueryEscape(query), "{days}", fmt.Sprint(days)).Replace(r.Template)
	body, err := get(ctx, r.HTTP, address, nil)
	if err != nil {
		return nil, query, err
	}
	items, err := articles.ParseFeed(body)
	return items, query, err
}

// NVD searches the National Vulnerability Database's CVE records by keyword: what is
// published about a package, often before the ecosystem's advisory database records it.
// Without a key, the API takes five requests in thirty seconds; with one, fifty.
type NVD struct {
	APIKey string
	HTTP   *http.Client
	// URL is the API, NVD's unless set.
	URL string

	mu   sync.Mutex
	last time.Time
}

// nvdWindow is the longest publication range the API takes in one request.
const nvdWindow = 120 * 24 * time.Hour

func (n *NVD) Name() string { return "nvd" }

func (n *NVD) Find(ctx context.Context, p Package, since time.Time) ([]articles.Item, string, error) {
	n.wait(ctx)
	now := time.Now().UTC()
	if now.Sub(since) > nvdWindow {
		since = now.Add(-nvdWindow)
	}
	q := url.Values{"keywordSearch": {p.Name}, "resultsPerPage": {"50"},
		"pubStartDate": {since.UTC().Format("2006-01-02T15:04:05.000")}, "pubEndDate": {now.Format("2006-01-02T15:04:05.000")}}
	header := http.Header{}
	if n.APIKey != "" {
		header.Set("apiKey", n.APIKey)
	}
	body, err := get(ctx, n.HTTP, cmp.Or(n.URL, "https://services.nvd.nist.gov/rest/json/cves/2.0")+"?"+q.Encode(), header)
	if err != nil {
		return nil, "keyword " + p.Name, err
	}
	var answer struct {
		Vulnerabilities []struct {
			CVE struct {
				ID           string `json:"id"`
				Published    string `json:"published"`
				Descriptions []struct {
					Lang  string `json:"lang"`
					Value string `json:"value"`
				} `json:"descriptions"`
				References []struct {
					URL string `json:"url"`
				} `json:"references"`
				Configurations []struct {
					Nodes []struct {
						CPEMatch []struct {
							Criteria              string `json:"criteria"`
							VersionEndExcluding   string `json:"versionEndExcluding"`
							VersionStartIncluding string `json:"versionStartIncluding"`
						} `json:"cpeMatch"`
					} `json:"nodes"`
				} `json:"configurations"`
			} `json:"cve"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(body, &answer); err != nil {
		return nil, "keyword " + p.Name, fmt.Errorf("parsing NVD's answer: %w", err)
	}
	var items []articles.Item
	for _, v := range answer.Vulnerabilities {
		c := v.CVE
		var desc string
		for _, d := range c.Descriptions {
			if d.Lang == "en" {
				desc = d.Value
			}
		}
		text := c.ID + ": " + desc
		var cpes []string
		for _, conf := range c.Configurations {
			for _, node := range conf.Nodes {
				for _, m := range node.CPEMatch {
					s := m.Criteria
					if m.VersionStartIncluding != "" {
						s += " from " + m.VersionStartIncluding
					}
					if m.VersionEndExcluding != "" {
						s += " before " + m.VersionEndExcluding
					}
					cpes = append(cpes, s)
				}
			}
		}
		if len(cpes) > 0 {
			text += "\n\nAffected configurations (CPE): " + strings.Join(cpes, "; ")
		}
		it := articles.Item{GUID: c.ID, URL: "https://nvd.nist.gov/vuln/detail/" + c.ID,
			Title: c.ID + ": " + shorten(desc, 120), Text: text, Full: true}
		if t, err := time.Parse("2006-01-02T15:04:05.000", c.Published); err == nil {
			it.Published = t.UTC()
		}
		for _, r := range c.References {
			if l := families.Canonical(r.URL); l != "" && !slices.Contains(it.Links, l) {
				it.Links = append(it.Links, l)
			}
		}
		items = append(items, it)
	}
	return items, "keyword " + p.Name, nil
}

// wait spaces the requests as the API asks.
func (n *NVD) wait(ctx context.Context) {
	n.mu.Lock()
	defer n.mu.Unlock()
	gap := 6500 * time.Millisecond
	if n.APIKey != "" {
		gap = 700 * time.Millisecond
	}
	if d := gap - time.Since(n.last); d > 0 {
		select {
		case <-time.After(d):
		case <-ctx.Done():
		}
	}
	n.last = time.Now()
}

func shorten(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := strings.LastIndex(s[:n], " ")
	if cut < n/2 {
		cut = n
	}
	return s[:cut] + "…"
}

func get(ctx context.Context, c *http.Client, address string, header http.Header) ([]byte, error) {
	res, err := fetch.Get(ctx, c, address, header)
	if err != nil {
		return nil, fetch.WithoutAddress(err) // the address may hold a key
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the search answered %s", res.Status)
	}
	return io.ReadAll(io.LimitReader(res.Body, 16<<20))
}

// Budget bounds a campaign: the queries it makes, the articles the model reads of what
// they return, and the tokens that costs.
type Budget struct {
	Queries  int `json:"queries"`
	Articles int `json:"articles"`
	Tokens   int `json:"tokens"`
}

// DefaultBudget is a campaign's unless it gives its own, and MaxQueries what none may pass.
var (
	DefaultBudget = Budget{Queries: 20, Articles: 20, Tokens: 300_000}
	MaxQueries    = 200
)

// Plan is what a campaign does: the assets chosen, their packages with their identifiers,
// the searches, the window and the budget.
type Plan struct {
	Assets     []string  `json:"assets"`
	Packages   []Package `json:"packages"`
	Searches   []string  `json:"searches"`
	WindowDays int       `json:"window_days"`
	Budget     Budget    `json:"budget"`
	// Strategy says how the queries are made, for whoever reads the plan.
	Strategy string `json:"strategy"`
}

// Selector chooses a campaign's assets: a repository, and a branch of it, or packages by
// name, or every monitored branch.
type Selector struct {
	Repository string   `json:"repository,omitempty"`
	Branch     string   `json:"branch,omitempty"`
	Packages   []string `json:"packages,omitempty"`
	All        bool     `json:"all,omitempty"`
}

// Results is what a run found.
type Results struct {
	Queries    int      `json:"queries"`
	Candidates int      `json:"candidates"`
	Articles   int      `json:"articles"`
	Read       int      `json:"read"`
	Tokens     int      `json:"tokens"`
	Deferred   int      `json:"deferred"`
	Findings   int      `json:"findings"`
	Failures   []string `json:"failures,omitempty"`
	Stopped    string   `json:"stopped,omitempty"`
	Seconds    float64  `json:"seconds"`
}

// Runner plans and runs the campaigns.
type Runner struct {
	Store    *store.Store
	Watcher  *articles.Watcher
	Searches map[string]Search
	Log      *slog.Logger
	Metrics  *metrics.Set // nil counts nothing
}

// ErrNoAsset is answered for a selection that names no package.
var ErrNoAsset = errors.New("the selection names no installed package")

// NewPlan plans a campaign: the packages of the assets chosen among the scope's, those
// installed only to build or test left out, the most widely installed first, as many as the
// budget's queries allow across the searches.
func (r *Runner) NewPlan(scope store.Scope, sel Selector, searches []string, windowDays int, budget Budget) (Plan, error) {
	if len(searches) == 0 {
		for name := range r.Searches {
			searches = append(searches, name)
		}
		slices.Sort(searches)
	}
	for _, s := range searches {
		if r.Searches[s] == nil {
			return Plan{}, fmt.Errorf("no search is called %q", s)
		}
	}
	budget.Queries = min(cmp.Or(budget.Queries, DefaultBudget.Queries), MaxQueries)
	budget.Articles = cmp.Or(budget.Articles, DefaultBudget.Articles)
	budget.Tokens = cmp.Or(budget.Tokens, DefaultBudget.Tokens)
	plan := Plan{Searches: searches, WindowDays: min(max(windowDays, 1), 120), Budget: budget,
		Strategy: "each package by name, in each search, within the window; the most widely installed first"}
	summaries, err := r.Store.Summaries(scope, store.Monitored)
	if err != nil {
		return Plan{}, err
	}
	byKey := map[[2]string]*Package{}
	for _, sum := range summaries {
		b := sum.Branch
		chosen := sel.All || (sel.Repository == b.Repository && (sel.Branch == "" || sel.Branch == b.Name)) || len(sel.Packages) > 0
		if b.Disabled || !chosen {
			continue
		}
		asset := b.Repository + "/" + b.Name
		check, err := r.Store.LatestSucceeded(b.ID)
		if err != nil {
			return Plan{}, err
		}
		if check == 0 {
			continue
		}
		pkgs, err := r.Store.Packages(check)
		if err != nil {
			return Plan{}, err
		}
		for _, p := range pkgs {
			if len(sel.Packages) > 0 && !slices.ContainsFunc(sel.Packages, func(n string) bool { return strings.EqualFold(n, p.Name) }) {
				continue
			}
			if len(p.Groups) > 0 && !slices.ContainsFunc(p.Groups, func(g string) bool { return g != "dev" }) {
				continue // built or tested with, not shipped
			}
			k := [2]string{p.Ecosystem, p.Name}
			pk := byKey[k]
			if pk == nil {
				pk = &Package{Ecosystem: p.Ecosystem, Name: p.Name, Purl: purl(p.Ecosystem, p.Name)}
				byKey[k] = pk
			}
			if !slices.Contains(pk.Assets, asset) {
				pk.Assets = append(pk.Assets, asset)
			}
			if !slices.Contains(plan.Assets, asset) {
				plan.Assets = append(plan.Assets, asset)
			}
		}
	}
	for _, p := range byKey {
		plan.Packages = append(plan.Packages, *p)
	}
	slices.SortFunc(plan.Packages, func(a, b Package) int {
		if d := len(b.Assets) - len(a.Assets); d != 0 {
			return d
		}
		return cmp.Or(strings.Compare(a.Name, b.Name), strings.Compare(a.Ecosystem, b.Ecosystem))
	})
	if len(plan.Packages) == 0 {
		return Plan{}, ErrNoAsset
	}
	// The same name in two ecosystems is one query.
	var named []Package
	for _, p := range plan.Packages {
		if !slices.ContainsFunc(named, func(n Package) bool { return strings.EqualFold(n.Name, p.Name) }) {
			named = append(named, p)
		}
	}
	plan.Packages = named[:min(len(named), max(budget.Queries/len(searches), 1))]
	return plan, nil
}

// purl names a package by its package URL, where its ecosystem has a purl type.
func purl(ecosystem, name string) string {
	kinds := map[string]string{"npm": "npm", "PyPI": "pypi", "Go": "golang", "Maven": "maven", "crates.io": "cargo",
		"RubyGems": "gem", "Packagist": "composer", "NuGet": "nuget", "Debian": "deb/debian", "Alpine": "apk/alpine"}
	kind, ok := kinds[strings.SplitN(ecosystem, ":", 2)[0]]
	if !ok {
		return ""
	}
	return "pkg:" + kind + "/" + strings.ReplaceAll(name, ":", "/")
}
