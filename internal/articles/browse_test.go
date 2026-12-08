package articles

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const aFeed = `<rss version="2.0"><channel><item><guid>1</guid><title>lodash flaw</title></item></channel></rss>`

// browser stands in for the browser service: it answers its pages, or fails.
type browser struct {
	pages map[string]string
	asked []string
}

func (b *browser) Read(_ context.Context, address string, _ int64) ([]byte, error) {
	b.asked = append(b.asked, address)
	if page, ok := b.pages[address]; ok {
		return []byte(page), nil
	}
	return nil, errors.New("the browser answered 502: timeout")
}

// A site that turns a plain request away, or answers a challenge page in place of its
// feed, is read through the browser; one that answers is not; a page that is not there is
// not asked of the browser; and what the browser cannot read either says both whys.
func TestASiteTurningAwayAPlainRequestIsReadThroughTheBrowser(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/open":
			io.WriteString(w, aFeed)
		case "/guarded", "/article":
			w.WriteHeader(http.StatusForbidden)
		case "/challenge":
			io.WriteString(w, "<!doctype html><title>Just a moment...</title>")
		default:
			http.NotFound(w, r)
		}
	}))
	defer site.Close()
	b := &browser{pages: map[string]string{site.URL + "/guarded": aFeed, site.URL + "/challenge": aFeed,
		site.URL + "/article": "<p>lodash before 4.17.21 is affected</p>"}}
	w := &Watcher{HTTP: site.Client(), Browser: b, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ctx := context.Background()

	for _, path := range []string{"/open", "/guarded", "/challenge"} {
		items, err := w.Feed(ctx, site.URL+path)
		if err != nil || len(items) != 1 || items[0].Title != "lodash flaw" {
			t.Errorf("%s = %v, %v", path, items, err)
		}
	}
	if strings.Join(b.asked, " ") != site.URL+"/guarded "+site.URL+"/challenge" {
		t.Errorf("the browser was asked for %v, want the guarded feed and the challenge alone", b.asked)
	}
	b.asked = nil
	if _, err := w.Feed(ctx, site.URL+"/gone"); err == nil || len(b.asked) != 0 {
		t.Errorf("a feed not there = %v, the browser asked %v", err, b.asked)
	}
	delete(b.pages, site.URL+"/guarded")
	if _, err := w.Feed(ctx, site.URL+"/guarded"); err == nil || !strings.Contains(err.Error(), "403") ||
		!strings.Contains(err.Error(), "through the browser") {
		t.Errorf("a feed the browser cannot read either = %v", err)
	}

	page, err := w.get(ctx, site.URL+"/article", 1<<10)
	if err != nil || !strings.Contains(string(page), "lodash") {
		t.Errorf("an article's page = %q, %v", page, err)
	}
	if _, err := w.get(ctx, site.URL+"/guarded", 1<<10); err == nil || !strings.Contains(err.Error(), "through the browser") {
		t.Errorf("a page the browser cannot read either = %v", err)
	}

	// Without a browser, a site turning the request away is a failure as it was.
	w.Browser = nil
	if _, err := w.Feed(ctx, site.URL+"/challenge"); !errors.Is(err, ErrNoFeed) {
		t.Errorf("a challenge with no browser = %v", err)
	}
	if _, err := w.get(ctx, site.URL+"/article", 1<<10); err == nil {
		t.Error("a page turning the request away was read with no browser")
	}
}
