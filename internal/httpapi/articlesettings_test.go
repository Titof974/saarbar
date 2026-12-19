package httpapi

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/articles"
	"github.com/canarytech-io/saarbar/internal/store"
)

// named names the model that reads the articles.
type named string

func (n named) Name() string { return string(n) }

// articleWorld is a server whose article watch keeps its sources in the store, with a
// feed and a page that is no feed to point them at.
type articleWorld struct {
	settingsWorld
	feed, page string
	// watch is the server's, for a test to give it a Reader.
	watch *ArticleWatch
	// srv is the server, for a test to change what it is given.
	srv *Server
}

func articleServer(t *testing.T) articleWorld {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	if _, err := s.AddUser("someone@example.org", owner); err != nil {
		t.Fatal(err)
	}
	feeds := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/feed" {
			io.WriteString(w, `<rss version="2.0"><channel><item><guid>1</guid><title>A flaw</title></item></channel></rss>`)
			return
		}
		io.WriteString(w, `<!doctype html><html><body>Moved.</body></html>`)
	}))
	t.Cleanup(feeds.Close)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	watch := &articles.Watcher{Store: s, HTTP: feeds.Client(), Log: log}
	who := &signer{store: s}
	aw := &ArticleWatch{Extractor: named("test:model"), Kept: articles.Kept{Store: s, Watch: watch},
		Drift: []string{"config.yaml's articles.period is 1h0m0s, and the settings read every 30m0s: the settings apply"}}
	srv := &Server{Store: s, Trigger: &trigger{}, DefaultPeriod: time.Hour, Timezone: "UTC",
		Owners: []string{owner}, Log: log, ArticleWatch: aw}
	ts := who.serve(t, srv)
	return articleWorld{settingsWorld: settingsWorld{ts: ts, who: who, store: s}, feed: feeds.URL + "/feed",
		page: feeds.URL + "/moved", watch: aw, srv: srv}
}

func TestAnAdminKeepsTheArticleSources(t *testing.T) {
	w := articleServer(t)
	want := func(what string, res *http.Response, raw []byte, status int) {
		t.Helper()
		if res.StatusCode != status {
			t.Fatalf("%s = %d: %s, want %d", what, res.StatusCode, raw, status)
		}
	}
	overview := func(raw []byte) articles.Overview {
		t.Helper()
		var o articles.Overview
		if err := json.Unmarshal(raw, &o); err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		return o
	}
	res, raw := w.send(t, owner, "GET", "/v1/settings/articles", "")
	want("the settings never kept", res, raw, 200)
	if o := overview(raw); o.Period != "30m0s" || o.Settings.Prefilter || len(o.Sources) != 0 {
		t.Errorf("the defaults = %+v", o)
	}
	// The watch reads nothing: the articles page says it is off.
	if _, raw := w.send(t, owner, "GET", "/v1/articles", ""); !strings.Contains(string(raw), `"enabled": false`) {
		t.Errorf("the watch with no source = %s", raw)
	}

	for _, bad := range []struct{ what, body string }{
		{"a name with a space", `{"name": "two words", "url": "` + w.feed + `"}`},
		{"an address of no feed", `{"name": "moved", "url": "` + w.page + `"}`},
		{"no http address", `{"name": "local", "url": "file:///etc/passwd"}`},
	} {
		res, raw := w.send(t, owner, "POST", "/v1/settings/articles/sources", bad.body)
		want(bad.what, res, raw, 400)
	}
	res, raw = w.send(t, owner, "POST", "/v1/settings/articles/sources", `{"name": "feed", "url": "`+w.feed+`"}`)
	want("adding a feed", res, raw, 201)
	if o := overview(raw); len(o.Sources) != 1 || o.Sources[0].AddedBy != owner || o.Sources[0].URL != w.feed {
		t.Errorf("the source added = %+v", o.Sources)
	}
	res, raw = w.send(t, owner, "POST", "/v1/settings/articles/sources", `{"name": "feed", "url": "`+w.feed+`"}`)
	want("adding the name again", res, raw, 409)
	if _, raw := w.send(t, owner, "GET", "/v1/articles", ""); !strings.Contains(string(raw), `"sources": [
      "feed"
    ]`) || !strings.Contains(string(raw), `"period": "30m0s"`) {
		t.Errorf("the watch with a source = %s", raw)
	}

	res, raw = w.send(t, owner, "PATCH", "/v1/settings/articles/sources/feed", `{"url": "`+w.page+`"}`)
	want("moving it to a page", res, raw, 400)
	res, raw = w.send(t, owner, "PATCH", "/v1/settings/articles/sources/feed", `{}`)
	want("changing nothing", res, raw, 400)
	res, raw = w.send(t, owner, "PATCH", "/v1/settings/articles/sources/feed", `{"url": "`+w.feed+`?v=2", "paused": true}`)
	want("moving and pausing it", res, raw, 200)
	if o := overview(raw); o.Sources[0].URL != w.feed+"?v=2" || o.Sources[0].PausedBy != owner {
		t.Errorf("the source changed = %+v", o.Sources[0])
	}
	if _, raw := w.send(t, owner, "GET", "/v1/articles", ""); !strings.Contains(string(raw), `"enabled": false`) {
		t.Errorf("the watch with its one source paused = %s", raw)
	}
	res, raw = w.send(t, owner, "PATCH", "/v1/settings/articles/sources/feed", `{"paused": false}`)
	want("resuming it", res, raw, 200)
	res, raw = w.send(t, owner, "PATCH", "/v1/settings/articles/sources/none", `{"paused": true}`)
	want("pausing no source", res, raw, 404)

	res, raw = w.send(t, owner, "PUT", "/v1/settings/articles", `{"period": "30s", "prefilter": true}`)
	want("a period under a minute", res, raw, 400)
	res, raw = w.send(t, owner, "PUT", "/v1/settings/articles", `{"period": "1h", "prefilter": true, "budget_articles": -1}`)
	want("a bound below none", res, raw, 400)
	res, raw = w.send(t, owner, "PUT", "/v1/settings/articles", `{"period": "1h", "prefilter": true, "rate_per_minute": -1}`)
	want("a rate below none", res, raw, 400)
	res, raw = w.send(t, owner, "PUT", "/v1/settings/articles", `{"period": "1h", "prefilter": true, "rate_per_minute": 601}`)
	want("a rate past one a second", res, raw, 400)
	res, raw = w.send(t, owner, "PUT", "/v1/settings/articles", `{"period": "2h", "prefilter": false, "budget_articles": 20, "rate_per_minute": 15}`)
	want("the watch's settings", res, raw, 200)
	if o := overview(raw); o.Period != "2h0m0s" || o.Settings.Prefilter || o.Settings.BudgetArticles != 20 ||
		o.Settings.RatePerMinute != 15 || o.Settings.UpdatedBy != owner {
		t.Errorf("the settings changed = %+v", o)
	}

	// The page shows the section with what is kept, and where config.yaml differs.
	res, raw = w.send(t, owner, "GET", "/settings", "")
	want("the settings page", res, raw, 200)
	for _, part := range []string{`id="article-watch"`, `<option value="2h0m0s" selected>2h</option>`,
		`<input name="budget_articles" type="number" min="0" step="1" value="20"`,
		`<input name="rate_per_minute" type="number" min="0" max="600" step="1" value="15"`,
		`data-name="feed" data-url="` + w.feed + `?v=2" data-paused="false"`, `id="add-source"`,
		"config.yaml&#39;s articles.period is 1h0m0s"} {
		if !strings.Contains(string(raw), part) {
			t.Errorf("the page lacks %s", part)
		}
	}

	res, raw = w.send(t, owner, "DELETE", "/v1/settings/articles/sources/feed", "")
	want("removing it", res, raw, 204)
	res, raw = w.send(t, owner, "DELETE", "/v1/settings/articles/sources/feed", "")
	want("removing it again", res, raw, 404)
	if _, raw := w.send(t, owner, "GET", "/settings", ""); !strings.Contains(string(raw), "The article watch is off") {
		t.Error("the page with no source does not say the watch is off")
	}

	events, err := w.store.AuditEvents(20)
	if err != nil {
		t.Fatal(err)
	}
	var said []string
	for _, e := range events {
		if e.Kind == store.AuditArticles {
			said = append(said, e.Detail)
		}
	}
	for _, detail := range []string{"source feed added at " + w.feed, "source feed now at " + w.feed + "?v=2 and paused",
		"source feed resumed", "the article watch reads every 2h, not prefiltered, at most 20 articles and no bound of tokens per reading",
		"source feed removed"} {
		if !strings.Contains(strings.Join(said, "\n"), detail) {
			t.Errorf("the audit log lacks %q: %q", detail, said)
		}
	}
}

func TestOnlyAnAdminKeepsTheArticleSources(t *testing.T) {
	w := articleServer(t)
	for _, r := range []struct{ method, path, body string }{
		{"GET", "/v1/settings/articles", ""},
		{"PUT", "/v1/settings/articles", `{"period": "1h"}`},
		{"POST", "/v1/settings/articles/sources", `{"name": "x", "url": "https://example.org/feed"}`},
		{"PATCH", "/v1/settings/articles/sources/x", `{"paused": true}`},
		{"DELETE", "/v1/settings/articles/sources/x", ""},
	} {
		if res, raw := w.send(t, "someone@example.org", r.method, r.path, r.body); res.StatusCode != http.StatusForbidden {
			t.Errorf("%s %s by someone = %d: %s", r.method, r.path, res.StatusCode, raw)
		}
	}
	// A server running no article watch has none to keep.
	bare := settingsServer(t, false, false)
	if res, raw := bare.send(t, owner, "GET", "/v1/settings/articles", ""); res.StatusCode != http.StatusNotFound {
		t.Errorf("a server with no watch = %d: %s", res.StatusCode, raw)
	}
	if res, raw := bare.send(t, owner, "GET", "/settings", ""); res.StatusCode != 200 || strings.Contains(string(raw), `id="article-watch"`) {
		t.Errorf("the page of a server with no watch = %d", res.StatusCode)
	}
}

// A source's change is logged by what it was changed to, not by where in memory the
// request held it: a pause logged as an address helps no one reading the log.
func TestTheLogSaysWhatASourceWasChangedTo(t *testing.T) {
	w := articleServer(t)
	if res, raw := w.send(t, owner, "POST", "/v1/settings/articles/sources", `{"name": "feed", "url": "`+w.feed+`"}`); res.StatusCode != 201 {
		t.Fatalf("adding a feed = %d: %s", res.StatusCode, raw)
	}
	var out strings.Builder
	w.srv.Log = slog.New(slog.NewTextHandler(&out, nil))
	for _, change := range []struct{ body, want, not string }{
		{`{"paused": true}`, "paused=true", "url="},
		{`{"paused": false}`, "paused=false", "template="},
		{`{"url": "` + w.feed + `?v=2"}`, `url="` + w.feed + `?v=2"`, "paused="},
	} {
		out.Reset()
		if res, raw := w.send(t, owner, "PATCH", "/v1/settings/articles/sources/feed", change.body); res.StatusCode != 200 {
			t.Fatalf("%s = %d: %s", change.body, res.StatusCode, raw)
		}
		line := out.String()
		if !strings.Contains(line, "source=feed") || !strings.Contains(line, change.want) ||
			strings.Contains(line, change.not) || strings.Contains(line, "0x") {
			t.Errorf("%s is logged as %q, want %s and no %s", change.body, line, change.want, change.not)
		}
	}
}
