package articles

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/llm"
	"github.com/canarytech-io/saarbar/internal/metrics"
	"github.com/canarytech-io/saarbar/internal/store"
)

// feed serves an RSS feed whose items are added as a test goes, and the pages of the
// articles it was given one of.
type feed struct {
	mu    sync.Mutex
	items []string
	// base is where the items link to, example.org unless set; pages are what the
	// server answers there, by guid.
	base  string
	pages map[string]string
}

func (f *feed) add(guid, title, body string, published time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	base := f.base
	if base == "" {
		base = "https://example.org"
	}
	f.items = append([]string{fmt.Sprintf(`<item><guid>%s</guid><title>%s</title>
		<link>%s/%s</link><pubDate>%s</pubDate><description><![CDATA[%s]]></description></item>`,
		guid, title, base, guid, published.Format(time.RFC1123Z), body)}, f.items...)
}

func (f *feed) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.URL.Path != "/feed" {
		if page, ok := f.pages[strings.TrimPrefix(r.URL.Path, "/")]; ok {
			io.WriteString(w, "<html><body><article>"+page+"</article></body></html>")
			return
		}
		// An article's own page says no more than its summary.
		io.WriteString(w, "<html><body></body></html>")
		return
	}
	io.WriteString(w, `<rss version="2.0"><channel>`+strings.Join(f.items, "")+`</channel></rss>`)
}

// extractor answers what it is told to per article title, and remembers what it read.
type extractor struct {
	answers map[string]store.Extraction
	fail    map[string]bool
	// refuse answers as a model server refusing for now, 429.
	refuse map[string]bool
	// down answers as a model server that could not answer, its model unloaded.
	down map[string]bool
	// slow answers as a model server that took the request and did not answer it in time.
	slow map[string]bool
	read []string
}

func (e *extractor) Name() string { return "test:model" }

func (e *extractor) Extract(_ context.Context, article string) (store.Extraction, error) {
	for title, answer := range e.answers {
		if strings.Contains(article, "Title: "+title+"\n") {
			e.read = append(e.read, title)
			if e.fail[title] {
				return store.Extraction{}, errors.New("model unreachable")
			}
			if e.refuse[title] {
				return store.Extraction{}, fmt.Errorf("the model server answered 429 Too Many Requests: %w", llm.ErrRateLimited)
			}
			if e.down[title] {
				return store.Extraction{}, fmt.Errorf("the model server answered 400 Bad Request: No models loaded: %w", llm.ErrUnavailable)
			}
			if e.slow[title] {
				return store.Extraction{}, fmt.Errorf("Post \"http://192.0.2.1/api/chat\": %w: %w", context.DeadlineExceeded,
					llm.ErrUnavailable)
			}
			return answer, nil
		}
	}
	e.read = append(e.read, "?")
	return store.Extraction{}, nil
}

type notified struct {
	branch  store.Branch
	article store.Article
	matches []store.ArticleMatch
}

type recorder struct{ calls []notified }

func (r *recorder) NotifyArticleMatches(_ context.Context, b store.Branch, a store.Article, m []store.ArticleMatch) error {
	r.calls = append(r.calls, notified{b, a, m})
	return nil
}

// setup holds a branch whose last check found lodash 4.17.20, undici 6.21.1 and the Go
// module github.com/acme/frob/v2, and reported CVE-2021-1 on undici.
func setup(t *testing.T) (*Watcher, *store.Store, *feed, *extractor, *recorder) {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	repo, _ := s.EnsureRepository(store.Unassigned, "shop", "https://git.example.org/shop")
	s.AddBranch(repo, "main", nil)
	b, _ := s.FindBranch("shop", "main")
	check, _ := s.QueueCheck(b.ID, store.TriggerSchedule)
	if err := s.CompleteCheck(check, store.Result{
		Findings: []store.Finding{{OSVID: "GHSA-old", Aliases: []string{"CVE-2021-1"}, Ecosystem: "npm",
			Package: "undici", Version: "6.21.1", Severity: store.SeverityLow}},
		Packages: []store.Package{
			{Ecosystem: "npm", Name: "lodash", Version: "4.17.20", SourcePath: "package-lock.json"},
			{Ecosystem: "npm", Name: "undici", Version: "6.21.1", SourcePath: "package-lock.json"},
			{Ecosystem: "Go", Name: "github.com/acme/frob/v2", Version: "2.3.0", SourcePath: "go.mod"},
		}}); err != nil {
		t.Fatal(err)
	}
	f := &feed{}
	ts := httptest.NewServer(f)
	t.Cleanup(ts.Close)
	x := &extractor{answers: map[string]store.Extraction{}, fail: map[string]bool{}}
	rec := &recorder{}
	w := &Watcher{Store: s, Sources: []Source{{Name: "oss", URL: ts.URL + "/feed"}}, Extractor: x,
		Prefilter: true, Notifier: rec, HTTP: ts.Client(),
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	return w, s, f, x, rec
}

func TestFirstReadingReachesBackAFewDays(t *testing.T) {
	w, s, f, x, _ := setup(t)
	f.add("old", "Old lodash flaw", "lodash is affected", time.Now().Add(-10*24*time.Hour))
	f.add("recent", "Recent lodash flaw", "lodash is affected", time.Now().Add(-time.Hour))
	x.answers["Recent lodash flaw"] = store.Extraction{}
	if err := w.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if strings.Join(x.read, ",") != "Recent lodash flaw" {
		t.Errorf("read %v, want the recent article only", x.read)
	}
	if _, state, _, _, _ := s.ArticleState("oss", "old"); state != store.ArticleBaseline {
		t.Errorf("old article = %q", state)
	}
}

func TestAnArticleNamingAnInstalledPackageIsMatched(t *testing.T) {
	w, s, f, x, rec := setup(t)
	ctx := context.Background()
	w.Poll(ctx) // the first reading of an empty feed

	f.add("1", "Unrelated", "A flaw in leftpad-ng, nothing we install.", time.Now())
	f.add("2", "lodash and frob", "lodash before 4.17.21 and frob are affected; express is not.", time.Now())
	f.add("3", "undici again", "undici CVE-2021-1, already reported by the check.", time.Now())
	x.answers["lodash and frob"] = store.Extraction{Vulnerability: true, Summary: "Prototype pollution.",
		Severity: "high", IDs: []string{"CVE-2026-9"}, Packages: []store.ArticlePackage{
			{Ecosystem: "npm", Name: "lodash", Fixed: "4.17.21"},
			{Ecosystem: "npm", Name: "express", Fixed: "5.0.0"},
			{Ecosystem: "", Name: "github.com/acme/frob/v2"},
			{Ecosystem: "PyPI", Name: "lodash", Fixed: "9"}}}
	x.answers["undici again"] = store.Extraction{Vulnerability: true, IDs: []string{"CVE-2021-1"},
		Packages: []store.ArticlePackage{{Ecosystem: "npm", Name: "undici", Fixed: "6.21.2"}}}
	if err := w.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(x.read, ","), "Unrelated") {
		t.Errorf("the prefilter let through an article naming no installed package: %v", x.read)
	}
	if len(rec.calls) != 1 {
		t.Fatalf("notified %d times, want once: %+v", len(rec.calls), rec.calls)
	}
	call := rec.calls[0]
	if call.article.Title != "lodash and frob" || len(call.matches) != 2 {
		t.Fatalf("notified %+v", call)
	}
	lodash, frob := call.matches[0], call.matches[1]
	if lodash.Package != "lodash" || lodash.Undetermined || lodash.FixedVersion != "4.17.21" {
		t.Errorf("lodash match = %+v", lodash)
	}
	// The article gives frob neither an ecosystem nor a version.
	if frob.Package != "github.com/acme/frob/v2" || !frob.Undetermined {
		t.Errorf("frob match = %+v", frob)
	}

	// Read again, nothing is read or notified twice.
	x.read = nil
	w.Poll(ctx)
	if len(x.read) != 0 || len(rec.calls) != 1 {
		t.Errorf("read %v and notified %d times on an unchanged feed", x.read, len(rec.calls))
	}
	if matches, _ := s.ArticleMatches(store.Everywhere, store.ArticleMatchQuery{}); len(matches) != 2 {
		t.Errorf("matches = %d, want 2", len(matches))
	}
}

func TestAnArticleRepeatingAnEarlierOneIsKeptAndNotNotified(t *testing.T) {
	w, s, f, x, rec := setup(t)
	ctx := context.Background()
	w.Poll(ctx)
	f.add("1", "lodash flaw", "lodash is affected.", time.Now())
	x.answers["lodash flaw"] = store.Extraction{Vulnerability: true, IDs: []string{"CVE-2026-9"},
		Packages: []store.ArticlePackage{{Ecosystem: "npm", Name: "lodash"}}}
	w.Poll(ctx)
	// Another source's copy, writing the id in lower case, and one naming another flaw.
	f.add("2", "lodash flaw, again", "lodash is affected, as reported.", time.Now())
	x.answers["lodash flaw, again"] = store.Extraction{Vulnerability: true, IDs: []string{"cve-2026-9"},
		Packages: []store.ArticlePackage{{Ecosystem: "npm", Name: "lodash"}}}
	f.add("3", "lodash, another flaw", "lodash is affected by something else.", time.Now())
	x.answers["lodash, another flaw"] = store.Extraction{Vulnerability: true, IDs: []string{"CVE-2026-10"},
		Packages: []store.ArticlePackage{{Ecosystem: "npm", Name: "lodash"}}}
	if err := w.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	var titles []string
	for _, c := range rec.calls {
		titles = append(titles, c.article.Title)
	}
	if strings.Join(titles, "|") != "lodash flaw|lodash, another flaw" {
		t.Errorf("notified %v, want the repeat left out", titles)
	}
	if matches, _ := s.ArticleMatches(store.Everywhere, store.ArticleMatchQuery{}); len(matches) != 3 {
		t.Errorf("matches = %d, want the repeat kept as evidence", len(matches))
	}
}

func TestAFailedReadingIsRetried(t *testing.T) {
	w, s, f, x, rec := setup(t)
	ctx := context.Background()
	w.Poll(ctx)
	f.add("1", "lodash flaw", "lodash before 4.17.21", time.Now())
	x.answers["lodash flaw"] = store.Extraction{Vulnerability: true,
		Packages: []store.ArticlePackage{{Ecosystem: "npm", Name: "lodash", Fixed: "4.17.21"}}}
	x.fail["lodash flaw"] = true
	if err := w.Poll(ctx); err == nil {
		t.Fatal("a failed reading reported no error")
	}
	x.fail["lodash flaw"] = false
	if err := w.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	if len(rec.calls) != 1 {
		t.Errorf("notified %d times after the retry, want once", len(rec.calls))
	}
	if _, state, attempts, _, _ := s.ArticleState("oss", "1"); state != store.ArticleExtracted || attempts != 2 {
		t.Errorf("article = %s after %d attempts", state, attempts)
	}
}

func TestMentions(t *testing.T) {
	m := newMentions([]string{"ms", "lodash", "@babel/core", "github.com/acme/frob/v2", "golang.org/x/net",
		"org.apache.logging.log4j:log4j-core"})
	for text, want := range map[string]bool{
		"A flaw in Lodash.":              true,
		"lodash.merge is affected":       true,
		"the lodashes":                   false,
		"Babel's core package":           true, // "core" is a word of its own
		"FROB 2.3 is vulnerable":         true,
		"log4j-core before 2.17":         true,
		"ms is two letters":              false,
		"a .NET runtime flaw":            false,
		"golang.org/x/net before 0.36":   true,
		"nothing installed is named":     false,
		"github.com/acme/frob/v2 module": true,
	} {
		if got := m.in(text); got != want {
			t.Errorf("%q: %v, want %v", text, got, want)
		}
	}
}

// A budget stops the cycle asking the model once spent; the articles it leaves stay
// pending, and a later cycle reads them, from their page once the feed has moved on.
func TestABudgetDefersWhatTheCycleCannotAfford(t *testing.T) {
	w, s, f, x, _ := setup(t)
	w.Metrics = metrics.New()
	ctx := context.Background()
	w.Poll(ctx) // the first reading of an empty feed
	f.base = strings.TrimSuffix(w.Sources[0].URL, "/feed")
	f.pages = map[string]string{}
	titles := []string{"lodash one", "lodash two", "lodash three"}
	for i, title := range titles {
		guid := fmt.Sprint(i + 1)
		f.add(guid, title, "lodash is affected", time.Now())
		f.pages[guid] = "<p>" + strings.Repeat("lodash before 4.17.21 is affected. ", 60) + "</p>"
		x.answers[title] = store.Extraction{Usage: store.ModelUsage{Model: "qwen@fp1", InputTokens: 100, OutputTokens: 10}}
	}

	w.Budget = Budget{Articles: 1}
	if err := w.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	if strings.Join(x.read, ",") != "lodash one" {
		t.Fatalf("read %v, want the oldest article alone", x.read)
	}
	id, state, attempts, _, _ := s.ArticleState("oss", "1")
	if state != store.ArticleExtracted {
		t.Errorf("article read = %q", state)
	}
	a, err := s.Article(id)
	if err != nil {
		t.Fatal(err)
	}
	if a.Model != "qwen@fp1" || a.InputTokens != 100 || a.OutputTokens != 10 {
		t.Errorf("recorded usage = %+v", a.ModelUsage)
	}
	for _, guid := range []string{"2", "3"} {
		if _, state, attempts, _, _ = s.ArticleState("oss", guid); state != store.ArticlePending || attempts != 0 {
			t.Errorf("deferred article %s = %q after %d attempts, want pending and untried", guid, state, attempts)
		}
	}

	// The feed moves on.  The next cycle affords one article by tokens: the first it reads
	// passes the bound, and the other waits again.
	f.items = nil
	w.Budget = Budget{Tokens: 50}
	if err := w.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	if strings.Join(x.read, ",") != "lodash one,lodash two" {
		t.Errorf("read %v, want the next deferred article from its page", x.read)
	}
	if _, state, _, _, _ = s.ArticleState("oss", "3"); state != store.ArticlePending {
		t.Errorf("third article = %q, want still pending", state)
	}

	var out strings.Builder
	w.Metrics.Write(metrics.NewWriter(&out))
	for _, want := range []string{
		`saarbar_llm_requests_total{task="extract",family="test",result="ok"} 2`,
		`saarbar_llm_tokens_total{task="extract",direction="input"} 200`,
		`saarbar_llm_tokens_total{task="extract",direction="output"} 20`,
		`saarbar_llm_budget_exhaustions_total{task="extract"} 3`,
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("metrics lack %q in:\n%s", want, out.String())
		}
	}
}

// Articles of one source reporting one CVE again are one lineage of evidence: the threat
// counts them once.
func TestArticlesOfOneStoryAreOneLineage(t *testing.T) {
	w, s, f, x, _ := setup(t)
	ctx := context.Background()
	w.Poll(ctx)
	answer := store.Extraction{Vulnerability: true, Summary: "Prototype pollution.", Severity: "high",
		IDs: []string{"CVE-2026-9"}, Packages: []store.ArticlePackage{{Ecosystem: "npm", Name: "lodash", Fixed: "4.17.21"}}}
	f.add("1", "lodash flaw", "lodash before 4.17.21 is affected", time.Now().Add(-time.Hour))
	f.add("2", "lodash flaw, more", "lodash before 4.17.21 is affected, details", time.Now())
	x.answers["lodash flaw"], x.answers["lodash flaw, more"] = answer, answer
	if err := w.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	first, _, _, _, _ := s.ArticleState("oss", "1")
	second, _, _, _, _ := s.ArticleState("oss", "2")
	a, err := s.Article(second)
	if err != nil {
		t.Fatal(err)
	}
	if a.Family != first || len(a.FamilySignals) != 1 || a.FamilySignals[0].Kind != "same_source" {
		t.Errorf("second article: family %d %+v, want article %d's", a.Family, a.FamilySignals, first)
	}
	threats, err := s.Threats(store.Everywhere, store.ThreatQuery{})
	if err != nil {
		t.Fatal(err)
	}
	for _, th := range threats {
		if th.ID == "CVE-2026-9" {
			if len(th.Articles) != 2 || th.Lineages != 1 {
				t.Errorf("threat: %d articles in %d lineages, want 2 in 1", len(th.Articles), th.Lineages)
			}
			return
		}
	}
	t.Errorf("no threat CVE-2026-9 among %d", len(threats))
}

// unset stands in for a model the settings have not set.
type unset struct{}

func (unset) Name() string { return "none" }
func (unset) Extract(context.Context, string) (store.Extraction, error) {
	return store.Extraction{}, ErrNoModel
}

func TestAnArticleWaitsForAModel(t *testing.T) {
	w, s, f, x, rec := setup(t)
	ctx := context.Background()
	w.Poll(ctx)
	f.add("1", "lodash flaw", "lodash before 4.17.21", time.Now())
	x.answers["lodash flaw"] = store.Extraction{Vulnerability: true,
		Packages: []store.ArticlePackage{{Ecosystem: "npm", Name: "lodash", Fixed: "4.17.21"}}}
	w.Extractor = unset{}
	w.Budget = Budget{Articles: 1}
	for range 3 {
		if err := w.Poll(ctx); err != nil {
			t.Fatalf("a poll without a model failed: %v", err)
		}
	}
	if _, state, attempts, _, _ := s.ArticleState("oss", "1"); state != store.ArticlePending || attempts != 0 {
		t.Fatalf("article = %s after %d attempts; want it pending, no attempt counted", state, attempts)
	}
	w.Extractor = x
	if err := w.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	if _, state, attempts, _, _ := s.ArticleState("oss", "1"); state != store.ArticleExtracted || attempts != 1 || len(rec.calls) != 1 {
		t.Errorf("once a model is set: %s after %d attempts, notified %d times", state, attempts, len(rec.calls))
	}
}

// A rate a minute spaces the requests to the model: each after the first waits out what
// remains of the gap since the one before, a later cycle included, and an article left
// pending for want of a model asks nothing and so waits for nothing.
func TestARateSpacesTheRequestsToTheModel(t *testing.T) {
	w, _, f, x, _ := setup(t)
	ctx := context.Background()
	w.Poll(ctx) // the first reading of an empty feed
	var waits []time.Duration
	w.wait = func(_ context.Context, d time.Duration) error {
		waits = append(waits, d)
		return nil
	}
	w.RatePerMinute = 2 // a request every 30 seconds
	for i, title := range []string{"lodash one", "lodash two", "lodash three"} {
		f.add(fmt.Sprint(i+1), title, "lodash before 4.17.21 is affected", time.Now())
		x.answers[title] = store.Extraction{}
	}
	if err := w.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	if len(x.read) != 3 {
		t.Fatalf("read %v, want all three", x.read)
	}
	if len(waits) != 2 {
		t.Fatalf("waited %v, want before the second and the third request alone", waits)
	}
	for _, d := range waits {
		if d <= 25*time.Second || d > 30*time.Second {
			t.Errorf("waited %v, want close to the 30 seconds between two requests", d)
		}
	}

	// The next cycle waits for its first request too, the last one being so recent.
	f.add("4", "lodash four", "lodash before 4.17.21 is affected", time.Now())
	x.answers["lodash four"] = store.Extraction{}
	waits = nil
	if err := w.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	if len(waits) != 1 {
		t.Errorf("the next cycle waited %v, want once before its request", waits)
	}

	// Without a model, nothing is asked, and nothing waits after the first.
	f.add("5", "lodash five", "lodash before 4.17.21 is affected", time.Now())
	f.add("6", "lodash six", "lodash before 4.17.21 is affected", time.Now())
	w.Extractor = unset{}
	waits = nil
	if err := w.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	if len(waits) > 2 {
		t.Errorf("without a model it waited %v", waits)
	}
	w.asked = time.Time{}
	waits = nil
	if err := w.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	if len(waits) != 0 {
		t.Errorf("without a model, and no request made, it waited %v", waits)
	}

	// A context that ends while it waits stops the reading.
	w.Extractor = x
	w.wait = nil
	w.asked = time.Now()
	w.RatePerMinute = 1
	stop, cancel := context.WithTimeout(ctx, 10*time.Millisecond)
	defer cancel()
	if err := w.Poll(stop); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a context ending in the wait gave %v", err)
	}
}

func TestGap(t *testing.T) {
	for _, c := range []struct {
		rate int
		want time.Duration
	}{{0, 0}, {-1, 0}, {1, time.Minute}, {20, 3 * time.Second}, {600, 100 * time.Millisecond}} {
		if got := gap(c.rate); got != c.want {
			t.Errorf("gap(%d) = %v, want %v", c.rate, got, c.want)
		}
	}
}

// An article the budget left pending is read at once when asked, from its page, outside
// the budget; one already read, one unknown, one with no model and one whose page gives
// nothing are refused, each by its own error.
func TestAnArticleIsReadAtOnceWhenAsked(t *testing.T) {
	w, s, f, x, _ := setup(t)
	ctx := context.Background()
	w.Poll(ctx) // the first reading of an empty feed
	f.base = strings.TrimSuffix(w.Sources[0].URL, "/feed")
	f.pages = map[string]string{}
	for i, title := range []string{"lodash one", "lodash two", "lodash three"} {
		guid := fmt.Sprint(i + 1)
		f.add(guid, title, "lodash is affected", time.Now())
		f.pages[guid] = "<p>" + strings.Repeat("lodash before 4.17.21 is affected. ", 60) + "</p>"
		x.answers[title] = store.Extraction{}
	}
	w.Budget = Budget{Articles: 1}
	if err := w.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	second, state, _, _, _ := s.ArticleState("oss", "2")
	if state != store.ArticlePending {
		t.Fatalf("second article = %q, want pending past the budget", state)
	}

	if err := w.ReadArticle(ctx, second); err != nil {
		t.Fatal(err)
	}
	if _, state, attempts, _, _ := s.ArticleState("oss", "2"); state != store.ArticleExtracted || attempts != 1 {
		t.Errorf("article asked for = %q after %d attempts, want read once", state, attempts)
	}
	if !slices.Contains(x.read, "lodash two") {
		t.Errorf("read %v, want the article asked for", x.read)
	}
	if err := w.ReadArticle(ctx, second); !errors.Is(err, ErrAlreadyRead) {
		t.Errorf("reading it again = %v", err)
	}
	if err := w.ReadArticle(ctx, 9999); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("an unknown article = %v", err)
	}

	third, _, _, _, _ := s.ArticleState("oss", "3")
	w.Extractor = unset{}
	if err := w.ReadArticle(ctx, third); !errors.Is(err, ErrNoModel) {
		t.Errorf("with no model = %v", err)
	}
	w.Extractor = x
	f.pages["3"] = "<p></p>"
	if err := w.ReadArticle(ctx, third); !errors.Is(err, ErrNothingToRead) {
		t.Errorf("an empty page = %v", err)
	}
	// Read again, it would give nothing again: it is given up rather than left pending.
	if _, state, attempts, _, _ := s.ArticleState("oss", "3"); state != store.ArticleFailed || attempts != 1 {
		t.Errorf("third article = %q after %d attempts, want failed after one", state, attempts)
	}
}
