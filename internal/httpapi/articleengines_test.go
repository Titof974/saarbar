package httpapi

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/canarytech-io/saarbar/internal/articles"
	"github.com/canarytech-io/saarbar/internal/secrets"
)

// An admin adds an engine once its feed answers to its token, which is sealed and never
// answered; changes, pauses and removes it; and the settings page lists it.
func TestAnAdminKeepsTheArticleEngines(t *testing.T) {
	w := articleServer(t)
	sealer, err := secrets.New(bytes.Repeat([]byte{9}, secrets.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	k := w.watch.Kept.(articles.Kept)
	k.Sealer = sealer
	w.watch.Kept = k
	const token = "example-token-of-the-central-engine"
	engine := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/feed/articles" || r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(rw, "no", http.StatusUnauthorized)
			return
		}
		rw.Write([]byte(`{"articles": [], "next": 0, "more": false}`))
	}))
	t.Cleanup(engine.Close)
	status := func(what string, res *http.Response, raw []byte, want int) {
		t.Helper()
		if res.StatusCode != want {
			t.Fatalf("%s = %d: %s, want %d", what, res.StatusCode, raw, want)
		}
	}
	for _, bad := range []struct{ what, body string }{
		{"a name with a space", `{"name": "two words", "url": "` + engine.URL + `", "token": "` + token + `"}`},
		{"a token refused", `{"name": "central", "url": "` + engine.URL + `", "token": "wrong"}`},
		{"no http address", `{"name": "central", "url": "file:///etc/passwd"}`},
	} {
		res, raw := w.send(t, owner, "POST", "/v1/settings/articles/engines", bad.body)
		status(bad.what, res, raw, 400)
	}
	res, raw := w.send(t, owner, "POST", "/v1/settings/articles/engines",
		`{"name": "central", "url": "`+engine.URL+`", "token": "`+token+`"}`)
	status("adding an engine", res, raw, 201)
	if strings.Contains(string(raw), "central-engine\"") || strings.Contains(string(raw), "v1:") {
		t.Errorf("the token is answered: %s", raw)
	}
	var o articles.Overview
	if err := json.Unmarshal(raw, &o); err != nil || len(o.Engines) != 1 || o.Engines[0].TokenHint != "gine" ||
		o.Engines[0].AddedBy != owner {
		t.Fatalf("the engine added = %+v, %v", o.Engines, err)
	}
	res, raw = w.send(t, owner, "POST", "/v1/settings/articles/engines", `{"name": "central", "url": "`+engine.URL+`", "token": "`+token+`"}`)
	status("adding the name again", res, raw, 409)
	// With an engine and no source, the watch runs: the articles page and the settings say so.
	if _, raw := w.send(t, owner, "GET", "/v1/articles", ""); !strings.Contains(string(raw), `"enabled": true`) ||
		!strings.Contains(string(raw), `"engines": [`) {
		t.Errorf("the watch with an engine alone = %s", raw)
	}
	if _, raw := w.send(t, owner, "GET", "/articles", ""); !strings.Contains(string(raw), "engine central read is taken every") ||
		strings.Contains(string(raw), "The sources") {
		t.Error("the articles page does not say what the engine reads")
	}
	if _, raw := w.send(t, owner, "GET", "/settings", ""); !strings.Contains(string(raw), "only the engines below read") {
		t.Error("the settings do not say the engines read alone")
	}
	// The log says what the engine was changed to, never where the request held it.
	var logged strings.Builder
	w.srv.Log = slog.New(slog.NewTextHandler(&logged, nil))
	res, raw = w.send(t, owner, "PATCH", "/v1/settings/articles/engines/central", `{"url": "`+engine.URL+`/", "paused": true}`)
	status("changing it", res, raw, 200)
	if line := logged.String(); !strings.Contains(line, "engine=central") || !strings.Contains(line, "paused=true") ||
		strings.Contains(line, "token=") || strings.Contains(line, "0x") {
		t.Errorf("the change is logged as %q", line)
	}
	if err := json.Unmarshal(raw, &o); err != nil || o.Engines[0].PausedBy != owner || o.Engines[0].URL != engine.URL+"/" {
		t.Errorf("the engine changed = %+v", o.Engines)
	}
	res, raw = w.send(t, owner, "PATCH", "/v1/settings/articles/engines/nobody", `{"paused": false}`)
	status("changing none", res, raw, 404)
	if _, raw := w.send(t, owner, "GET", "/settings", ""); !strings.Contains(string(raw), `data-engine="central"`) ||
		!strings.Contains(string(raw), "…gine") {
		t.Error("the settings page does not list the engine")
	}
	res, raw = w.send(t, owner, "DELETE", "/v1/settings/articles/engines/central", "")
	status("removing it", res, raw, 204)
	res, raw = w.send(t, owner, "DELETE", "/v1/settings/articles/engines/central", "")
	status("removing it again", res, raw, 404)
	for _, r := range []struct{ method, path, body string }{
		{"POST", "/v1/settings/articles/engines", `{"name": "x", "url": "https://example.org"}`},
		{"PATCH", "/v1/settings/articles/engines/x", `{"paused": true}`},
		{"DELETE", "/v1/settings/articles/engines/x", ""},
	} {
		if res, raw := w.send(t, "someone@example.org", r.method, r.path, r.body); res.StatusCode != http.StatusForbidden {
			t.Errorf("%s %s by someone = %d: %s", r.method, r.path, res.StatusCode, raw)
		}
	}
}

func TestJoinAll(t *testing.T) {
	if got := joinAll([]string{"a", "b", "c"}); got != "a, b and c" {
		t.Errorf("joinAll = %q", got)
	}
}
