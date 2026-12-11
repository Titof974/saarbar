package articles

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/store"
)

// A pending article its feed no longer lists, whose page gives no text, is given up: read
// again, the page would give none again, and the article would wait for good.
func TestABacklogPageGivingNoTextEndsTheArticleFailed(t *testing.T) {
	w, s, _, x, _ := setup(t)
	ctx := context.Background()
	w.Poll(ctx) // the first reading of an empty feed
	id, err := s.AddArticle(store.Article{Source: "oss", GUID: "shell", URL: strings.TrimSuffix(w.Sources[0].URL, "/feed") + "/shell",
		Title: "A page built by its script", State: store.ArticlePending})
	if err != nil {
		t.Fatal(err)
	}
	x.answers["A page built by its script"] = store.Extraction{}
	if err := w.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	if len(x.read) != 0 {
		t.Errorf("the model read %v from a page giving no text", x.read)
	}
	a, err := s.Article(id)
	if err != nil {
		t.Fatal(err)
	}
	if a.State != store.ArticleFailed || !strings.Contains(a.Error, "nothing to read") {
		t.Errorf("article is %s (%q), want failed for its empty page", a.State, a.Error)
	}
}

// A page that does not answer in time is skipped, the attempt counted, and the reading goes
// on with the next article.
func TestASlowPageSkipsTheArticle(t *testing.T) {
	w, s, f, x, _ := setup(t)
	ctx := context.Background()
	w.Poll(ctx) // the first reading of an empty feed
	f.base = strings.TrimSuffix(w.Sources[0].URL, "/feed")
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		select {
		case <-release:
		case <-time.After(5 * time.Second):
		}
	}))
	// The handler is released before the server closes, which waits for it.
	t.Cleanup(slow.Close)
	t.Cleanup(func() { close(release) })
	readTimeoutFor(t, 100*time.Millisecond)
	stuck, err := s.AddArticle(store.Article{Source: "oss", GUID: "stuck", URL: slow.URL + "/stuck",
		Title: "A page that never answers", State: store.ArticlePending})
	if err != nil {
		t.Fatal(err)
	}
	f.add("next", "lodash flaw", "lodash is affected", time.Now())
	x.answers["lodash flaw"] = store.Extraction{}
	err = w.Poll(ctx)
	if err == nil || !strings.Contains(err.Error(), "longer than") {
		t.Errorf("poll = %v, want the slow page reported", err)
	}
	if !strings.Contains(strings.Join(x.read, ","), "lodash flaw") {
		t.Errorf("read %v, want the next article read all the same", x.read)
	}
	a, _ := s.Article(stuck)
	if a.State != store.ArticlePending || a.Attempts != 1 || !strings.Contains(a.Error, "longer than") {
		t.Errorf("slow article = %s after %d attempts (%q), want pending, one attempt counted", a.State, a.Attempts, a.Error)
	}
}

// readTimeoutFor shortens the time a page or a record is given, for one test.
func readTimeoutFor(t *testing.T, d time.Duration) {
	t.Helper()
	kept := readTimeout
	readTimeout = d
	t.Cleanup(func() { readTimeout = kept })
}
