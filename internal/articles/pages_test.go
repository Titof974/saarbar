package articles

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/store"
)

// texts remembers the article each reading was given.
type texts struct {
	mu   sync.Mutex
	read []string
}

func (x *texts) Name() string { return "test:model" }

func (x *texts) Extract(_ context.Context, article string) (store.Extraction, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.read = append(x.read, article)
	return store.Extraction{}, nil
}

// Items that link to one page, a listing of them all, are each read from what the feed
// carries of it, and the page is never fetched: not when first seen, nor from the backlog
// once the feed no longer lists them.
func TestItemsLinkingToOneListingAreReadFromTheFeed(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	var mu sync.Mutex
	listed, fetched := true, 0
	item := func(guid, title, body, link string) string {
		return fmt.Sprintf(`<item><guid>%s</guid><title>%s</title><link>%s</link><pubDate>%s</pubDate>
			<description>%s</description></item>`, guid, title, link, time.Now().Format(time.RFC1123Z), body)
	}
	var ts *httptest.Server
	ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/feed":
			io.WriteString(w, `<rss version="2.0"><channel>`)
			if listed {
				io.WriteString(w, item("a", "ZDI-CAN-1: Example", "A flaw in Example Router.", ts.URL+"/upcoming/")+
					item("b", "ZDI-CAN-2: Other", "A flaw in Other Switch.", ts.URL+"/upcoming/"))
			}
			io.WriteString(w, item("c", "One of its own", "Short.", ts.URL+"/own"))
			io.WriteString(w, `</channel></rss>`)
		case "/upcoming/":
			fetched++
			io.WriteString(w, "<html><body><article>"+strings.Repeat("Every upcoming advisory. ", 500)+"</article></body></html>")
		default:
			io.WriteString(w, "<html><body><article>The whole of its own article, longer than the summary.</article></body></html>")
		}
	}))
	t.Cleanup(ts.Close)
	x := &texts{}
	w := &Watcher{Store: s, Sources: []Source{{Name: "zdi", URL: ts.URL + "/feed"}}, Extractor: x,
		HTTP: ts.Client(), Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if err := w.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if fetched != 0 {
		t.Errorf("the listing was fetched %d times", fetched)
	}
	joined := strings.Join(x.read, "\n---\n")
	for _, want := range []string{"A flaw in Example Router.", "A flaw in Other Switch.",
		"The whole of its own article"} {
		if !strings.Contains(joined, want) {
			t.Errorf("no reading was given %q:\n%s", want, joined)
		}
	}

	// Put back to be read, and no longer in the feed, they are given up rather than read
	// from the listing: nothing of their own is left to read.  Only the articles of a source
	// the server keeps are put back.
	if err := s.AddArticleSource(store.ArticleSource{Name: "zdi", URL: ts.URL + "/feed", AddedBy: "admin@example.org"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RequeueArticles(time.Now().Add(-time.Hour), "another prompt"); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	listed = false
	mu.Unlock()
	x.read = nil
	if err := w.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if fetched != 0 || strings.Contains(strings.Join(x.read, ""), "Every upcoming advisory") {
		t.Errorf("the backlog read the listing: fetched %d, read %v", fetched, x.read)
	}
	for _, guid := range []string{"a", "b"} {
		if _, state, _, _, _ := s.ArticleState("zdi", guid); state != store.ArticleFailed {
			t.Errorf("article %s is %s, want failed", guid, state)
		}
	}
}

func TestOwnText(t *testing.T) {
	items := []Item{{URL: "https://example.org/list"}, {URL: "https://example.org/list"},
		{URL: "https://example.org/one"}, {}, {}}
	got := ownText(items)
	if !got[0].Full || !got[1].Full || got[2].Full || got[3].Full || got[4].Full {
		t.Errorf("ownText = %+v", got)
	}
	if items[0].Full {
		t.Error("ownText changed the items it was given")
	}
}
