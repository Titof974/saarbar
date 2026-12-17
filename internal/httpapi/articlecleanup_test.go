package httpapi

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/articles"
	"github.com/canarytech-io/saarbar/internal/store"
)

// An admin sets how the articles are cleaned up, and has them cleaned up now; someone with
// a role on one project only, even its admin, is refused, the articles being every
// project's.
func TestAnAdminCleansTheArticlesUp(t *testing.T) {
	w := articleServer(t)
	old, err := w.store.TakeArticle(store.Article{Source: "feed", GUID: "old", SeenAt: store.Stamp(time.Now().AddDate(-1, 0, 0))})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.store.ArticleExtracted(old, "test:model", articles.PromptVersion, store.Extraction{}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.store.AddArticle(store.Article{Source: "feed", GUID: "new", State: store.ArticleUnrelated}); err != nil {
		t.Fatal(err)
	}
	p, err := w.store.AddProject("shop", "", owner)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.store.AddGrant("project admin", "someone@example.org", "", p.ID, owner); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ method, path, body string }{
		{"PUT", "/v1/settings/articles/cleanup", `{"keep_days": 30}`},
		{"POST", "/v1/articles/cleanup", ""},
	} {
		if res, _ := w.send(t, "someone@example.org", c.method, c.path, c.body); res.StatusCode != http.StatusForbidden {
			t.Errorf("a project's admin: %s %s = %d, want 403", c.method, c.path, res.StatusCode)
		}
	}
	for _, body := range []string{`{"keep_days": -1}`, `{"keep_mb": 99999999}`, `{"keep_days": 30, "all": true}`} {
		if res, raw := w.send(t, owner, "PUT", "/v1/settings/articles/cleanup", body); res.StatusCode != http.StatusBadRequest {
			t.Errorf("%s = %d %s, want 400", body, res.StatusCode, raw)
		}
	}

	res, raw := w.send(t, owner, "PUT", "/v1/settings/articles/cleanup", `{"keep_days": 30, "keep_articles": 0, "keep_mb": 100}`)
	var o articles.Overview
	if res.StatusCode != http.StatusOK || json.Unmarshal(raw, &o) != nil || o.Cleanup.KeepDays != 30 || o.Cleanup.KeepMB != 100 ||
		o.Cleanup.UpdatedBy != owner || o.Library.Articles != 2 {
		t.Fatalf("set = %d %s", res.StatusCode, raw)
	}
	res, raw = w.send(t, owner, "POST", "/v1/articles/cleanup", "")
	var got CleanupAnswer
	if res.StatusCode != http.StatusOK || json.Unmarshal(raw, &got) != nil || got.Removed != 1 || got.Library.Articles != 1 {
		t.Fatalf("cleanup = %d %s", res.StatusCode, raw)
	}
	events, err := w.store.AuditEvents(5)
	if err != nil || len(events) < 2 || events[0].Detail != "cleaned up 1 articles" ||
		!strings.HasPrefix(events[1].Detail, "the articles are cleaned up past 30 days, no bound of articles and 100 MB") {
		t.Errorf("audit = %+v, %v", events, err)
	}
	// The settings page shows the cleanup kept, and how many articles are left.
	_, raw = w.send(t, owner, "GET", "/settings", "")
	for _, want := range []string{`id="article-cleanup"`, `name="keep_days" type="number" min="0" max="3650" step="1" value="30"`,
		`id="clean-up-now"`, "1 article kept"} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("the settings page holds no %s", want)
		}
	}
}
