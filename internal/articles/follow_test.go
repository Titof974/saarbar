package articles

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/store"
)

// origin is another server's article feed: the readings it holds, given two a page from
// the number asked, to the token it accepts alone, follower-s3cret unless set.
type origin struct {
	mu       sync.Mutex
	readings []FeedArticle
	fail     bool
	asked    []int64
	token    string
}

func (o *origin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if r.URL.Path != "/v1/feed/articles" || r.Header.Get("Authorization") != "Bearer "+cmp.Or(o.token, "follower-s3cret") {
		http.Error(w, "no", http.StatusUnauthorized)
		return
	}
	if o.fail {
		http.Error(w, "down", http.StatusBadGateway)
		return
	}
	after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
	o.asked = append(o.asked, after)
	page := FeedPage{Articles: []FeedArticle{}, Next: after}
	for _, a := range o.readings {
		if a.Seq <= after {
			continue
		}
		if len(page.Articles) == 2 {
			page.More = true
			break
		}
		page.Articles = append(page.Articles, a)
		page.Next = a.Seq
	}
	json.NewEncoder(w).Encode(page)
}

func (o *origin) read(a FeedArticle) {
	o.mu.Lock()
	defer o.mu.Unlock()
	a.Seq = int64(len(o.readings) + 1)
	o.readings = append(o.readings, a)
}

// plain seals by marking: a test's sealer.
type plain struct{}

func (plain) Seal(v string) (string, error) { return "sealed:" + v, nil }
func (plain) Open(v string) (string, error) {
	if rest, ok := strings.CutPrefix(v, "sealed:"); ok {
		return rest, nil
	}
	return "", errors.New("not sealed here")
}

// engineWatch is the watch of setup reading what the settings keep, with one engine added
// for each origin given, named after its place.
func engineWatch(t *testing.T, origins ...*origin) (*Watcher, *store.Store, *feed, *extractor, *recorder, Kept) {
	t.Helper()
	w, s, f, x, rec := setup(t)
	k := Kept{Store: s, Watch: w, Sealer: plain{}}
	w.Load = k.Load
	for i, o := range origins {
		ts := httptest.NewServer(o)
		t.Cleanup(ts.Close)
		token := "follower-s3cret"
		if err := k.AddEngine(context.Background(), EngineInput{Name: "engine-" + strconv.Itoa(i), URL: ts.URL + "/",
			Token: &token}, "ana@example.org"); err != nil {
			t.Fatal(err)
		}
	}
	return w, s, f, x, rec, k
}

// A server takes what other servers' models read, page by page, from each engine and beside
// its own sources: a recent vulnerability is matched to its branches and notified, an old
// one is kept without, and the next reading asks each engine for what is new.
func TestTheEnginesAreTakenFromBesideTheSources(t *testing.T) {
	o, other := &origin{}, &origin{}
	w, s, f, x, rec, _ := engineWatch(t, o, other)
	if err := s.AddArticleSource(store.ArticleSource{Name: "oss", URL: w.Sources[0].URL, AddedBy: "ana@example.org"}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	lodash := store.Extraction{Vulnerability: true, Summary: "Prototype pollution.", Severity: "high",
		IDs: []string{"CVE-2026-9"}, Packages: []store.ArticlePackage{{Ecosystem: "npm", Name: "lodash", Fixed: "4.17.21"}}}
	o.read(FeedArticle{Source: "news", GUID: "old", URL: "https://example.org/old", Title: "Old lodash flaw",
		SeenAt: store.Stamp(now.Add(-30 * 24 * time.Hour)), Extractor: "ollama:big", Prompt: "p9", Extraction: lodash})
	o.read(FeedArticle{Source: "news", GUID: "nothing", Title: "Nothing to see", SeenAt: store.Stamp(now)})
	o.read(FeedArticle{Source: "news", GUID: "new", URL: "https://example.org/new", Title: "New lodash flaw",
		SeenAt: store.Stamp(now), Extractor: "ollama:big", Prompt: "p9", Extraction: lodash,
		Fingerprint: "00ff00ff00ff00ff", Sketch: []uint32{1, 2}, Links: []string{"https://example.org/advisory"}})
	other.read(FeedArticle{Source: "blog", GUID: "b1", Title: "Something else", SeenAt: store.Stamp(now)})
	f.add("own", "Read here", "lodash is affected", now)
	x.answers["Read here"] = store.Extraction{}

	if err := w.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if strings.Join(x.read, ",") != "Read here" {
		t.Errorf("its own model read %v, want its own source's article alone", x.read)
	}
	if len(o.asked) != 3 || o.asked[1] != 0 || o.asked[2] != 2 {
		t.Errorf("the first engine was asked after %v, want the check, then 0 then 2", o.asked)
	}
	id, state, _, seen, _ := s.ArticleState("news", "new")
	a, _ := s.Article(id)
	if !seen || state != store.ArticleExtracted || a.Extractor != "ollama:big" || a.Prompt != "p9" ||
		a.Packages[0].Fixed != "4.17.21" || a.Fingerprint != "00ff00ff00ff00ff" || len(a.Links) != 1 {
		t.Errorf("the article taken = %+v", a)
	}
	if _, _, _, seen, _ := s.ArticleState("blog", "b1"); !seen {
		t.Error("the second engine's article was not taken")
	}
	if len(rec.calls) != 1 || rec.calls[0].article.Title != "New lodash flaw" {
		t.Fatalf("notified %+v, want the new article alone", rec.calls)
	}
	if _, state, _, seen, _ := s.ArticleState("news", "old"); !seen || state != store.ArticleExtracted {
		t.Errorf("the old article = %v %s, want it kept", seen, state)
	}
	engines, _ := s.ArticleEngines()
	if engines[0].After != 3 || engines[0].TakenItems != 3 || engines[0].TakenOKAt == "" || engines[1].After != 1 {
		t.Errorf("the engines after = %+v", engines)
	}

	// Nothing new: one request, nothing taken.  Then a reading done again there comes again.
	o.asked = nil
	if err := w.Poll(context.Background()); err != nil || len(o.asked) != 1 || o.asked[0] != 3 {
		t.Errorf("an idle engine asked after %v, %v", o.asked, err)
	}
	o.read(FeedArticle{Source: "news", GUID: "nothing", Title: "Nothing to see, read again",
		SeenAt: store.Stamp(now), Extraction: store.Extraction{Summary: "still nothing"}})
	if err := w.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	id, _, _, _, _ = s.ArticleState("news", "nothing")
	if a, _ := s.Article(id); a.Title != "Nothing to see, read again" || a.Summary != "still nothing" {
		t.Errorf("the article read again = %+v", a)
	}

	// An engine failing is reported and kept on it, its number stays, and the other goes on.
	o.fail = true
	other.read(FeedArticle{Source: "blog", GUID: "b2", Title: "Still taken", SeenAt: store.Stamp(now)})
	if err := w.Poll(context.Background()); err == nil || !strings.Contains(err.Error(), "engine-0") {
		t.Errorf("an engine answering 502 reported %v", err)
	}
	engines, _ = s.ArticleEngines()
	if engines[0].After != 4 || !strings.Contains(engines[0].TakenError, "502") {
		t.Errorf("the failing engine = %+v", engines[0])
	}
	if _, _, _, seen, _ := s.ArticleState("blog", "b2"); !seen {
		t.Error("the other engine was not taken from while one failed")
	}
}

// An engine whose answer is no page of a feed, or whose token cannot be opened, is reported
// and nothing is taken; an article giving no time it was seen is seen now.
func TestAnEngineThatFailsIsReported(t *testing.T) {
	answer := `{"articles": [{"seq": 1, "source": "news", "guid": "g", "seen_at": "yesterday"}], "next": 1}`
	ts := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.Write([]byte(answer))
	}))
	t.Cleanup(ts.Close)
	w, s, _, _, _, k := engineWatch(t)
	if err := k.AddEngine(context.Background(), EngineInput{Name: "open", URL: ts.URL}, "ana@example.org"); err != nil {
		t.Fatal(err)
	}
	if err := w.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	id, _, _, seen, _ := s.ArticleState("news", "g")
	if a, _ := s.Article(id); !seen || a.SeenAt < store.Stamp(time.Now().Add(-time.Minute)) {
		t.Errorf("an article seen at no time = %+v, want it seen now", a)
	}
	answer = "<html>no feed here</html>"
	if err := w.Poll(context.Background()); err == nil {
		t.Error("an answer that is no page reported nothing")
	}
	if err := s.RemoveArticleEngine("open"); err != nil {
		t.Fatal(err)
	}
	if err := s.AddArticleEngine(store.ArticleEngine{Name: "broken", URL: ts.URL, Token: "sealed under another key",
		AddedBy: "ana@example.org"}); err != nil {
		t.Fatal(err)
	}
	if err := w.Poll(context.Background()); err == nil || !strings.Contains(err.Error(), "its token") {
		t.Errorf("a token that cannot be opened reported %v", err)
	}
	if engines, _ := s.ArticleEngines(); !strings.Contains(engines[0].TakenError, "not sealed here") {
		t.Errorf("the broken engine = %+v", engines[0])
	}
	if _, err := feedPage(context.Background(), nil, Engine{URL: "http://127.0.0.1:1"}, 0, 0); err == nil {
		t.Error("a server unreachable reported nothing")
	}
	if _, err := feedPage(context.Background(), nil, Engine{URL: "http://exa mple.org"}, 0, 0); err == nil {
		t.Error("an address that is none reported nothing")
	}
}

// An engine is kept once its feed answers to its token; it is changed, paused and removed,
// and the watch takes from it only while it is not paused.
func TestAnEngineIsManagedOnTheSettings(t *testing.T) {
	o := &origin{}
	ts := httptest.NewServer(o)
	t.Cleanup(ts.Close)
	_, s, _, _, _, k := engineWatch(t)
	ctx := context.Background()
	good, bad := "follower-s3cret", "wrong-token"
	for _, c := range []struct {
		in   EngineInput
		want string
	}{
		{EngineInput{Name: "no name!", URL: ts.URL, Token: &good}, "an engine's name"},
		{EngineInput{Name: "central", URL: "ftp://x", Token: &good}, "not an http address"},
		{EngineInput{Name: "central", URL: ts.URL, Token: &bad}, "401"},
		{EngineInput{Name: "central", URL: "http://169.254.169.254/", Token: &good}, "link-local"},
		{EngineInput{Name: "central", URL: ts.URL + "/x?", Token: &good}, "before any ?"},
		{EngineInput{Name: "central", URL: ts.URL + "/x#", Token: &good}, "before any ?"},
	} {
		if err := k.AddEngine(ctx, c.in, "ana@example.org"); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("adding %+v = %v, want it refused for %q", c.in, err, c.want)
		}
	}
	if err := (Kept{Store: s}).AddEngine(ctx, EngineInput{Name: "central", URL: ts.URL, Token: &good}, "ana@example.org"); !errors.Is(err, ErrNoKey) {
		t.Errorf("a token without a secret key = %v", err)
	}
	long := "follower-s3cret-long-enough"
	if err := k.AddEngine(ctx, EngineInput{Name: "central", URL: ts.URL, Token: &good}, "ana@example.org"); err != nil {
		t.Fatal(err)
	}
	if err := k.AddEngine(ctx, EngineInput{Name: "central", URL: ts.URL, Token: &good}, "ana@example.org"); !errors.Is(err, store.ErrExists) {
		t.Errorf("added twice = %v", err)
	}
	overview, _ := k.Overview()
	if len(overview.Engines) != 1 || overview.Engines[0].TokenHint != "" || overview.Engines[0].Token != "sealed:follower-s3cret" {
		t.Errorf("the overview = %+v", overview.Engines)
	}
	if err := k.ChangeEngine(ctx, "central", EngineInput{}, "ana@example.org"); !errors.Is(err, ErrInvalid) {
		t.Errorf("a change of nothing = %v", err)
	}
	if err := k.ChangeEngine(ctx, "central", EngineInput{Token: &bad}, "ana@example.org"); !errors.Is(err, ErrInvalid) {
		t.Errorf("a token the feed refuses = %v", err)
	}
	if err := k.ChangeEngine(ctx, "nobody", EngineInput{URL: ts.URL}, "ana@example.org"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("an engine not kept = %v", err)
	}
	// The address alone is checked with the token kept.
	if err := k.ChangeEngine(ctx, "central", EngineInput{URL: ts.URL + "/"}, "ana@example.org"); err != nil {
		t.Errorf("another address = %v", err)
	}
	o.mu.Lock()
	o.token = long
	o.mu.Unlock()
	if err := k.ChangeEngine(ctx, "central", EngineInput{Token: &long}, "ana@example.org"); err != nil {
		t.Fatal(err)
	}
	if engines, _ := s.ArticleEngines(); engines[0].TokenHint != "ough" || engines[0].URL != ts.URL+"/" {
		t.Errorf("after the changes = %+v", engines[0])
	}
	paused, resumed := true, false
	if err := k.ChangeEngine(ctx, "central", EngineInput{Paused: &paused}, "ana@example.org"); err != nil {
		t.Fatal(err)
	}
	if loaded, _ := k.Load(); len(loaded.Engines) != 0 {
		t.Errorf("a paused engine is taken from: %+v", loaded.Engines)
	}
	if err := k.ChangeEngine(ctx, "central", EngineInput{Paused: &resumed}, "ana@example.org"); err != nil {
		t.Fatal(err)
	}
	if loaded, _ := k.Load(); len(loaded.Engines) != 1 || loaded.Engines[0].Token != long {
		t.Errorf("a resumed engine = %+v", loaded.Engines)
	}
	if err := k.RemoveEngine("central"); err != nil {
		t.Fatal(err)
	}
	// Changing the token of an engine kept under another key asks for it again.
	if err := s.AddArticleEngine(store.ArticleEngine{Name: "old", URL: ts.URL, Token: "under another key", AddedBy: "x"}); err != nil {
		t.Fatal(err)
	}
	if err := k.ChangeEngine(ctx, "old", EngineInput{URL: ts.URL}, "ana@example.org"); !errors.Is(err, ErrInvalid) ||
		!strings.Contains(err.Error(), "give it again") {
		t.Errorf("a token that cannot be opened = %v", err)
	}
}
