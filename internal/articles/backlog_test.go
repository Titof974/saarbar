package articles

import (
	"context"
	"errors"
	"fmt"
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

// A pending article whose page answers with an error that passes, a rate limit or a server
// unavailable for now, keeps its place: the attempt is counted, and it is read again at the
// next reading until it has failed as many times as any other.  Only a page that is gone,
// or one that answers with no text, is given up at once.
func TestABacklogPageFailingForNowCountsAnAttempt(t *testing.T) {
	for _, tc := range []struct {
		status int
		want   string
	}{
		{http.StatusTooManyRequests, store.ArticlePending},
		{http.StatusServiceUnavailable, store.ArticlePending},
		{http.StatusInternalServerError, store.ArticlePending},
		{http.StatusNotFound, store.ArticleFailed},
		{http.StatusGone, store.ArticleFailed},
	} {
		t.Run(http.StatusText(tc.status), func(t *testing.T) {
			w, s, _, x, _ := setup(t)
			ctx := context.Background()
			w.Poll(ctx) // the first reading of an empty feed
			page := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
				rw.WriteHeader(tc.status)
			}))
			t.Cleanup(page.Close)
			id, err := s.AddArticle(store.Article{Source: "oss", GUID: "flaky", URL: page.URL + "/flaky",
				Title: "A page answering an error", State: store.ArticlePending})
			if err != nil {
				t.Fatal(err)
			}
			w.Poll(ctx)
			if len(x.read) != 0 {
				t.Errorf("the model read %v from a page answering %d", x.read, tc.status)
			}
			a, _ := s.Article(id)
			if a.State != tc.want || a.Attempts != 1 || !strings.Contains(a.Error, fmt.Sprint(tc.status)) {
				t.Errorf("article = %s after %d attempts (%q), want %s after one, its status told",
					a.State, a.Attempts, a.Error, tc.want)
			}
		})
	}
}

// readTimeoutFor shortens the time a page or a record is given, for one test.
func readTimeoutFor(t *testing.T, d time.Duration) {
	t.Helper()
	kept := readTimeout
	readTimeout = d
	t.Cleanup(func() { readTimeout = kept })
}

// A pending article its feed no longer lists, whose page other articles of its source link
// to as well, is not read from that page, which lists them all: nothing of its own is left
// to read, so it is given up rather than left pending for good.
func TestABacklogArticleOnASharedPageEndsFailed(t *testing.T) {
	w, s, _, x, _ := setup(t)
	ctx := context.Background()
	w.Poll(ctx) // the first reading of an empty feed
	listing := strings.TrimSuffix(w.Sources[0].URL, "/feed") + "/upcoming"
	var ids []int64
	for _, guid := range []string{"ZDI-CAN-1", "ZDI-CAN-2"} {
		id, err := s.AddArticle(store.Article{Source: "oss", GUID: guid, URL: listing, Title: guid + ": Acme",
			State: store.ArticlePending})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	if err := w.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	if len(x.read) != 0 {
		t.Errorf("the model read %v from a page listing them all", x.read)
	}
	for _, id := range ids {
		if a, _ := s.Article(id); a.State != store.ArticleFailed || !strings.Contains(a.Error, "lists other articles") {
			t.Errorf("article %d is %s (%q), want failed for its shared page", id, a.State, a.Error)
		}
	}
}

// A feed that gives an article a new guid at each reading, as CrowdStrike's does, has it
// recorded and read once; another article at the same address, under another title, as
// an index of upcoming advisories lists them, is its own.
func TestAnArticleGivenANewGuidIsNotRecordedAgain(t *testing.T) {
	w, s, f, x, _ := setup(t)
	ctx := context.Background()
	w.Prefilter = false
	w.Poll(ctx) // the first reading of an empty feed
	f.base = strings.TrimSuffix(w.Sources[0].URL, "/feed")
	post := func(guid string) string {
		return fmt.Sprintf(`<item><guid>%s</guid><title>A post</title><link>%s/blog/a-post</link><pubDate>%s</pubDate>
			<description>lodash is affected</description></item>`, guid, f.base, time.Now().Format(time.RFC1123Z))
	}
	f.items = []string{post("?p=1")}
	x.answers["A post"] = store.Extraction{}
	w.Poll(ctx)
	f.items = []string{post("?p=2")}
	w.Poll(ctx)
	_, _, _, first, _ := s.ArticleState("oss", "?p=1")
	_, _, _, second, _ := s.ArticleState("oss", "?p=2")
	if !first || second || len(x.read) != 1 {
		t.Errorf("recorded %v and %v, read %v; want the first only, read once", first, second, x.read)
	}
	other := strings.Replace(post("?p=3"), "<title>A post</title>", "<title>Another post</title>", 1)
	f.items = []string{other}
	x.answers["Another post"] = store.Extraction{}
	w.Poll(ctx)
	if _, _, _, third, _ := s.ArticleState("oss", "?p=3"); !third || len(x.read) != 2 {
		t.Errorf("another title at the address = %v, read %v", third, x.read)
	}
}

// Read at once or listed by its feed with no summary, an article whose page fails is counted
// the same: given up at once when the page is gone, one attempt counted when it fails for
// now.
func TestAPageFailingIsCountedWhereverItIsRead(t *testing.T) {
	w, s, f, x, _ := setup(t)
	ctx := context.Background()
	w.Prefilter = false
	w.Poll(ctx) // the first reading of an empty feed
	status := map[string]int{"/gone": http.StatusNotFound, "/busy": http.StatusServiceUnavailable}
	page := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rw.WriteHeader(status[r.URL.Path])
	}))
	t.Cleanup(page.Close)

	// Read at once.
	gone, err := s.AddArticle(store.Article{Source: "oss", GUID: "gone", URL: page.URL + "/gone", Title: "Gone",
		State: store.ArticlePending})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.ReadArticle(ctx, gone); !errors.Is(err, ErrPageGone) {
		t.Errorf("reading a gone page at once = %v, want it gone", err)
	}
	if a, _ := s.Article(gone); a.State != store.ArticleFailed {
		t.Errorf("read at once, a gone page's article is %s, want failed", a.State)
	}

	// Listed with no summary.
	f.base = page.URL
	f.add("busy", "Busy", "", time.Now())
	x.answers["Busy"] = store.Extraction{}
	if err := w.Poll(ctx); err == nil || !strings.Contains(err.Error(), "503") {
		t.Errorf("poll = %v, want the failing page told", err)
	}
	if _, state, attempts, _, _ := s.ArticleState("oss", "busy"); state != store.ArticlePending || attempts != 1 || len(x.read) != 0 {
		t.Errorf("a listed article whose page fails = %s after %d attempts, read %v; want pending after one, unread",
			state, attempts, x.read)
	}
}
