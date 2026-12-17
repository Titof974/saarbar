package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/canarytech-io/saarbar/internal/articles"
	"github.com/canarytech-io/saarbar/internal/store"
)

// articleReader stands in for the article watch asked to read one article: it answers the
// error set for an id, and marks the article read otherwise.
type articleReader struct {
	store *store.Store
	fail  map[int64]error
	asked []int64
}

func (r *articleReader) ReadArticle(_ context.Context, id int64) error {
	r.asked = append(r.asked, id)
	if err := r.fail[id]; err != nil {
		return err
	}
	if _, err := r.store.Article(id); err != nil {
		return err
	}
	return r.store.ArticleExtracted(id, "test:model", "p1", store.Extraction{Summary: "read at once"})
}

// An admin has the model read a pending or failed article at once, from the page's button
// or the API; anyone else is refused, and what the watch answers decides the status.
func TestAnAdminHasAnArticleReadAtOnce(t *testing.T) {
	w := articleServer(t)
	add := func(guid, state string) int64 {
		id, err := w.store.AddArticle(store.Article{Source: "feed", GUID: guid, URL: "https://example.org/" + guid,
			Title: "article " + guid, State: state})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	pending, failed := add("1", store.ArticlePending), add("2", store.ArticlePending)
	for range 3 {
		if err := w.store.ArticleFailed(failed, errors.New("429 Too Many Requests"), 3); err != nil {
			t.Fatal(err)
		}
	}
	path := func(id int64) string { return "/v1/articles/" + itoa(id) + "/read" }

	// No reader: the watch cannot be asked, and the page offers no button.
	if res, raw := w.send(t, owner, "POST", path(pending), ""); res.StatusCode != http.StatusNotFound {
		t.Errorf("with no reader = %d %s", res.StatusCode, raw)
	}
	if _, raw := w.send(t, owner, "GET", "/articles", ""); strings.Contains(string(raw), "read-article") {
		t.Error("the page offers to read with no reader")
	}

	r := &articleReader{store: w.store, fail: map[int64]error{}}
	w.watch.Reader = r
	_, raw := w.send(t, owner, "GET", "/articles", "")
	for _, id := range []int64{pending, failed} {
		if !strings.Contains(string(raw), `class="btn read-article" data-id="`+itoa(id)+`"`) {
			t.Errorf("the page offers no button for article %d", id)
		}
	}
	if !strings.Contains(string(raw), `src="/static/articles.js"`) {
		t.Error("the page does not load its script")
	}
	if _, raw := w.send(t, "someone@example.org", "GET", "/articles", ""); strings.Contains(string(raw), "read-article") {
		t.Error("the page offers someone who is no admin to read")
	}
	if res, _ := w.send(t, "someone@example.org", "POST", path(pending), ""); res.StatusCode != http.StatusForbidden {
		t.Errorf("someone who is no admin = %d, want 403", res.StatusCode)
	}

	res, raw := w.send(t, owner, "POST", path(failed), "")
	if res.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"state": "extracted"`) {
		t.Errorf("reading a failed article = %d %s", res.StatusCode, raw)
	}
	if _, raw := w.send(t, owner, "GET", "/articles", ""); strings.Contains(string(raw), `data-id="`+itoa(failed)+`"`) {
		t.Error("an article read still offers its button")
	}

	for _, c := range []struct {
		name string
		id   int64
		err  error
		want int
	}{
		{"no such article", 999, nil, http.StatusNotFound},
		{"one already read", pending, articles.ErrAlreadyRead, http.StatusConflict},
		{"no model", pending, articles.ErrNoModel, http.StatusConflict},
		{"a model refusing", pending, errors.New("the model server answered 429 Too Many Requests"), http.StatusBadGateway},
	} {
		r.fail[c.id] = c.err
		if res, raw := w.send(t, owner, "POST", path(c.id), ""); res.StatusCode != c.want {
			t.Errorf("%s = %d %s, want %d", c.name, res.StatusCode, raw, c.want)
		}
	}
	if res, _ := w.send(t, owner, "POST", "/v1/articles/x/read", ""); res.StatusCode != http.StatusNotFound {
		t.Errorf("an id that is no number = %d, want 404", res.StatusCode)
	}
}

// The articles read come a page at a time, in the API by offset and on the page by links
// to the newer and the older, which keep the request's other terms; each page says how many
// there are in all, an article no model reads left out.
func TestTheArticlesReadComeAPageAtATime(t *testing.T) {
	w := articleServer(t)
	if _, err := w.store.AddArticle(store.Article{Source: "feed", GUID: "unrelated", State: store.ArticleUnrelated}); err != nil {
		t.Fatal(err)
	}
	for i := range 5 {
		if _, err := w.store.AddArticle(store.Article{Source: "feed", GUID: itoa(int64(i)),
			URL: "https://example.org/" + itoa(int64(i)), Title: "article " + itoa(int64(i)), State: store.ArticlePending}); err != nil {
			t.Fatal(err)
		}
	}
	var page ArticlesAnswer
	res, raw := w.send(t, owner, "GET", "/v1/articles?limit=2&offset=2", "")
	if res.StatusCode != http.StatusOK || json.Unmarshal(raw, &page) != nil || len(page.Articles) != 2 ||
		page.Offset != 2 || !page.More || page.Articles[0].Title != "article 2" || page.Total != 5 {
		t.Errorf("second page = %d %s", res.StatusCode, raw)
	}
	var last ArticlesAnswer
	if _, raw := w.send(t, owner, "GET", "/v1/articles?limit=2&offset=4", ""); json.Unmarshal(raw, &last) != nil ||
		len(last.Articles) != 1 || last.More {
		t.Errorf("last page = %s", raw)
	}
	for _, bad := range []string{"-1", "x"} {
		if res, _ := w.send(t, owner, "GET", "/v1/articles?offset="+bad, ""); res.StatusCode != http.StatusBadRequest {
			t.Errorf("offset %s = %d, want 400", bad, res.StatusCode)
		}
	}

	_, raw = w.send(t, owner, "GET", "/articles?limit=2&offset=2&since=2026-01-01T00:00:00Z", "")
	body := string(raw)
	for _, want := range []string{`href="/articles?limit=2&amp;since=2026-01-01T00%3A00%3A00Z" rel="prev"`,
		`href="/articles?limit=2&amp;offset=4&amp;since=2026-01-01T00%3A00%3A00Z" rel="next"`, "articles 3 to 4 of 5"} {
		if !strings.Contains(body, want) {
			t.Errorf("the page holds no %s", want)
		}
	}
	if _, raw := w.send(t, owner, "GET", "/articles", ""); strings.Contains(string(raw), `class="pager"`) ||
		!strings.Contains(string(raw), "Articles read: 5") {
		t.Error("a single page offers pages, or does not say how many articles there are")
	}
}
