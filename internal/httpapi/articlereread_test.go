package httpapi

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/canarytech-io/saarbar/internal/articles"
	"github.com/canarytech-io/saarbar/internal/store"
)

// An admin puts back to be read the articles the library may lack; someone with a role on
// one project only, even its admin, is refused, the articles being every project's.
func TestAnAdminHasTheArticlesReadAgain(t *testing.T) {
	w := articleServer(t)
	if err := w.store.AddArticleSource(store.ArticleSource{Name: "feed", URL: "https://example.org/feed", AddedBy: owner}); err != nil {
		t.Fatal(err)
	}
	add := func(guid, state string) int64 {
		id, err := w.store.AddArticle(store.Article{Source: "feed", GUID: guid, URL: "https://example.org/" + guid,
			Title: "article " + guid, State: state})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	narrow := add("narrow", store.ArticlePending)
	if err := w.store.ArticleExtracted(narrow, "test:model", "older", store.Extraction{}); err != nil {
		t.Fatal(err)
	}
	current := add("current", store.ArticlePending)
	if err := w.store.ArticleExtracted(current, "test:model", articles.PromptVersion, store.Extraction{}); err != nil {
		t.Fatal(err)
	}
	add("unrelated", store.ArticleUnrelated)

	p, err := w.store.AddProject("shop", "", owner)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.store.AddGrant("project admin", "someone@example.org", "", p.ID, owner); err != nil {
		t.Fatal(err)
	}
	if res, _ := w.send(t, "someone@example.org", "POST", "/v1/articles/reread", `{"days": 30}`); res.StatusCode != http.StatusForbidden {
		t.Errorf("a project's admin = %d, want 403", res.StatusCode)
	}
	for _, body := range []string{`{"days": 0}`, `{"days": 91}`, `{}`, `{"days": 30, "all": true}`} {
		if res, raw := w.send(t, owner, "POST", "/v1/articles/reread", body); res.StatusCode != http.StatusBadRequest {
			t.Errorf("%s = %d %s, want 400", body, res.StatusCode, raw)
		}
	}

	res, raw := w.send(t, owner, "POST", "/v1/articles/reread", `{"days": 30}`)
	var got RereadAnswer
	if res.StatusCode != http.StatusAccepted || json.Unmarshal(raw, &got) != nil || got.Requeued != 2 || got.Days != 30 {
		t.Fatalf("reread = %d %s", res.StatusCode, raw)
	}
	for id, want := range map[int64]string{narrow: store.ArticlePending, current: store.ArticleExtracted} {
		if a, _ := w.store.Article(id); a.State != want {
			t.Errorf("article %d is %s, want %s", id, a.State, want)
		}
	}
	events, err := w.store.AuditEvents(5)
	if err != nil || len(events) == 0 || events[0].Detail != "put 2 articles of the last 30 days back to be read" {
		t.Errorf("audit = %+v, %v", events, err)
	}
}
