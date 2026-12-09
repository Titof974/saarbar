package httpapi

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/canarytech-io/saarbar/internal/articles"
	"github.com/canarytech-io/saarbar/internal/metrics"
	"github.com/canarytech-io/saarbar/internal/store"
)

// reconciling keeps the settings in the store, and counts the reconciliations asked for.
type reconciling struct {
	articles.RetrospectiveKept
	asked int
}

func (r *reconciling) Reconcile() { r.asked++ }

func TestAnAdminSetsHowInventoriesAreMatchedAndReconcilesThem(t *testing.T) {
	w := articleServer(t)
	const path = "/v1/settings/articles/retrospective"
	if res, _ := w.send(t, owner, "GET", path, ""); res.StatusCode != http.StatusNotFound {
		t.Errorf("without matching = %d, want 404", res.StatusCode)
	}
	keeper := &reconciling{RetrospectiveKept: articles.RetrospectiveKept{Store: w.store,
		Configured: articles.DefaultRetrospective}}
	w.srv.Retrospective = keeper

	overview := func(raw []byte) articles.RetrospectiveOverview {
		t.Helper()
		var o articles.RetrospectiveOverview
		if err := json.Unmarshal(raw, &o); err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		return o
	}
	res, raw := w.send(t, owner, "GET", path, "")
	if o := overview(raw); res.StatusCode != http.StatusOK || !o.Enabled || !o.Notify || o.Period != "24h0m0s" || o.Kept {
		t.Errorf("before saving = %d %+v", res.StatusCode, o)
	}
	for _, r := range []struct{ method, path, body string }{{"GET", path, ""},
		{"PUT", path, `{"enabled": false, "notify": true, "period": "6h"}`}, {"POST", "/v1/articles/reconcile", ""}} {
		if res, _ := w.send(t, "someone@example.org", r.method, r.path, r.body); res.StatusCode != http.StatusForbidden {
			t.Errorf("%s %s by someone who is no admin = %d, want 403", r.method, r.path, res.StatusCode)
		}
	}
	if res, _ := w.send(t, owner, "PUT", path, `{"enabled": true, "notify": true, "period": "5m"}`); res.StatusCode != http.StatusBadRequest {
		t.Errorf("a period under an hour = %d, want 400", res.StatusCode)
	}
	res, raw = w.send(t, owner, "PUT", path, `{"enabled": false, "notify": true, "period": "6h"}`)
	if o := overview(raw); res.StatusCode != http.StatusOK || o.Enabled || o.Period != "6h0m0s" || !o.Kept || o.UpdatedBy != owner {
		t.Errorf("saved = %d %+v", res.StatusCode, o)
	}
	if res, _ := w.send(t, owner, "POST", "/v1/articles/reconcile", ""); res.StatusCode != http.StatusAccepted || keeper.asked != 1 {
		t.Errorf("reconcile = %d, asked %d times", res.StatusCode, keeper.asked)
	}
	audit, _ := w.store.AuditEvents(20)
	var said []string
	for _, a := range audit {
		said = append(said, a.Detail)
	}
	if all := strings.Join(said, "|"); !strings.Contains(all, "reconciled every 6h") || !strings.Contains(all, "had the inventories reconciled") {
		t.Errorf("audit = %v", said)
	}

	_, raw = w.send(t, owner, "GET", "/settings", "")
	for _, want := range []string{`id="retrospective"`, `id="reconcile-now"`, `<option value="6h0m0s" selected>`} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("the settings page lacks %s", want)
		}
	}
}

func TestMatchesSayHowTheyWereFoundAndWhetherTheyStillHold(t *testing.T) {
	w := articleServer(t)
	shop, err := w.store.AddProject("shop", "Shop", owner)
	if err != nil {
		t.Fatal(err)
	}
	mine, _ := w.store.EnsureRepository(shop.ID, "web", "https://git.example.org/web")
	w.store.AddBranch(mine, "main", nil)
	other, _ := w.store.EnsureRepository(store.Unassigned, "other", "https://git.example.org/other")
	w.store.AddBranch(other, "main", nil)
	if _, err := w.store.AddUser("reader@example.org", owner); err != nil {
		t.Fatal(err)
	}
	if _, err := w.store.AddGrant("viewer", "reader@example.org", "", shop.ID, owner); err != nil {
		t.Fatal(err)
	}
	article, _ := w.store.AddArticle(store.Article{Source: "oss", GUID: "g", URL: "https://example.org/g",
		Title: "left-pad flaw", Published: "2026-01-02T03:04:05Z", State: store.ArticlePending})
	w.store.ArticleExtracted(article, "test:model", "", store.Extraction{Vulnerability: true})
	for _, repo := range []string{"web", "other"} {
		b, _ := w.store.FindBranch(repo, "main")
		installed, _ := w.store.QueueCheck(b.ID, store.TriggerSchedule)
		w.store.CompleteCheck(installed, store.Result{Packages: []store.Package{{Ecosystem: "npm", Name: "left-pad", Version: "1.2.0"}}})
		w.store.RecordArticleMatch(store.ArticleMatch{ArticleID: article, BranchID: b.ID, CheckID: installed,
			Ecosystem: "npm", Package: "left-pad", Version: "1.2.0", Origin: store.OriginInventory})
		// The package since removed.
		removed, _ := w.store.QueueCheck(b.ID, store.TriggerSchedule)
		w.store.CompleteCheck(removed, store.Result{Packages: []store.Package{{Ecosystem: "npm", Name: "chalk", Version: "5"}}})
	}

	// A person with a role on the shop project alone sees its match, and only it.
	res, raw := w.send(t, "reader@example.org", "GET", "/v1/articles", "")
	var answer ArticlesAnswer
	if err := json.Unmarshal(raw, &answer); err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("%d %s", res.StatusCode, raw)
	}
	if len(answer.Matches) != 1 || answer.Matches[0].Repository != "web" ||
		answer.Matches[0].Origin != store.OriginInventory || answer.Matches[0].Current {
		t.Errorf("matches = %+v", answer.Matches)
	}
	_, raw = w.send(t, owner, "GET", "/articles", "")
	for _, want := range []string{`class="origin"`, `historical intelligence`, `class="exposure"`, `no longer installed`,
		`published <time datetime="2026-01-02T03:04:05Z">`} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("the articles page lacks %s", want)
		}
	}
}

func TestAScrapeSaysWhenTheLastReconciliationCompleted(t *testing.T) {
	w := articleServer(t)
	if err := w.store.RecordReconciliation(nil); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	m := metrics.NewWriter(&b)
	if err := w.srv.writeArticles(m); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "saarbar_article_retrospective_last_success_timestamp_seconds ") {
		t.Errorf("scrape:\n%s", b.String())
	}
}
