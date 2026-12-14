package httpapi

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/models"
	"github.com/canarytech-io/saarbar/internal/secrets"
	"github.com/canarytech-io/saarbar/internal/store"
)

// testProviderKey is an API key made for the tests, which nothing the server answers or
// records may hold.
const testProviderKey = "test-key-9999-not-a-real-key"

type settingsWorld struct {
	ts    *httptest.Server
	who   *signer
	store *store.Store
	// models is a stand-in Ollama listing two models.
	models *httptest.Server
}

func settingsServer(t *testing.T, sealed bool, withModels bool) settingsWorld {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	if _, err := s.AddUser("someone@example.org", owner); err != nil {
		t.Fatal(err)
	}
	ollama := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"models": [{"name": "gpt-oss:20b"}, {"name": "nomic-embed-text"}]}`))
	}))
	t.Cleanup(ollama.Close)
	who := &signer{store: s}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := &Server{Store: s, Trigger: &trigger{}, DefaultPeriod: time.Hour, Timezone: "UTC",
		Owners: []string{owner}, Log: log}
	if withModels {
		r := &models.Registry{Store: s, Log: log}
		if sealed {
			if r.Sealer, err = secrets.New(bytes.Repeat([]byte{5}, secrets.KeySize)); err != nil {
				t.Fatal(err)
			}
		}
		if err := r.Load(); err != nil {
			t.Fatal(err)
		}
		srv.Models = r
	}
	ts := who.serve(t, srv)
	return settingsWorld{ts: ts, who: who, store: s, models: ollama}
}

func (w settingsWorld) send(t *testing.T, login, method, path, body string) (*http.Response, []byte) {
	t.Helper()
	w.who.user = as(login)
	req, err := http.NewRequest(method, w.ts.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	if strings.Contains(string(raw), testProviderKey) || strings.Contains(string(raw), "v1:") {
		t.Errorf("%s %s answered a key: %s", method, path, raw)
	}
	return res, raw
}

func TestAnAdminSetsTheModels(t *testing.T) {
	w := settingsServer(t, true, true)
	want := func(what string, res *http.Response, raw []byte, status int) {
		t.Helper()
		if res.StatusCode != status {
			t.Fatalf("%s = %d: %s, want %d", what, res.StatusCode, raw, status)
		}
	}
	res, raw := w.send(t, owner, "GET", "/v1/settings/models", "")
	want("the empty settings", res, raw, 200)
	var settings models.Settings
	if err := json.Unmarshal(raw, &settings); err != nil || !settings.Encryption || len(settings.Providers) != 0 || len(settings.Tasks) != 3 {
		t.Fatalf("settings = %s, %v", raw, err)
	}

	res, raw = w.send(t, owner, "POST", "/v1/settings/providers", `{"name": "Local", "kind": "ollama", "url": "`+w.models.URL+`"}`)
	want("adding Ollama", res, raw, 201)
	var local store.ModelProvider
	json.Unmarshal(raw, &local)
	res, raw = w.send(t, owner, "POST", "/v1/settings/providers",
		`{"name": "Cloud", "kind": "openai", "url": "https://models.example.org/v1", "api_key": "`+testProviderKey+`"}`)
	want("adding a provider with a key", res, raw, 201)
	if !strings.Contains(string(raw), `"key_hint": "-key"`) {
		t.Errorf("added = %s; want its key's last characters", raw)
	}
	var cloud store.ModelProvider
	json.Unmarshal(raw, &cloud)
	res, raw = w.send(t, owner, "POST", "/v1/settings/providers", `{"name": "Local", "kind": "ollama", "url": "http://localhost:11434"}`)
	want("a second Local", res, raw, 409)
	res, raw = w.send(t, owner, "POST", "/v1/settings/providers", `{"name": "Other", "kind": "gemini", "url": "https://example.org"}`)
	want("a kind there is not", res, raw, 400)

	res, raw = w.send(t, owner, "GET", "/v1/settings/providers/"+itoa(local.ID)+"/models", "")
	want("testing Ollama", res, raw, 200)
	if !strings.Contains(string(raw), "nomic-embed-text") {
		t.Errorf("models = %s", raw)
	}
	res, raw = w.send(t, owner, "GET", "/v1/settings/providers/"+itoa(cloud.ID)+"/models", "")
	want("testing a provider that does not answer", res, raw, 502)

	res, raw = w.send(t, owner, "PUT", "/v1/settings/tasks/read_articles",
		`{"provider": `+itoa(local.ID)+`, "model": "gpt-oss:20b", "options": {"effort": "low", "context": 32768}}`)
	want("giving the reading a model", res, raw, 200)
	if !strings.Contains(string(raw), `"model": "gpt-oss:20b"`) {
		t.Errorf("the answer = %s; want the settings as they now are", raw)
	}
	res, raw = w.send(t, owner, "PUT", "/v1/settings/tasks/summarising", `{"provider": `+itoa(local.ID)+`, "model": "m"}`)
	want("a task there is not", res, raw, 400)
	res, raw = w.send(t, owner, "DELETE", "/v1/settings/providers/"+itoa(local.ID), "")
	want("removing a provider in use", res, raw, 409)

	res, raw = w.send(t, owner, "PATCH", "/v1/settings/providers/"+itoa(cloud.ID), `{"name": "Cloud", "url": "https://models.example.org/v1", "api_key": ""}`)
	want("removing a key", res, raw, 200)
	if strings.Contains(string(raw), "key_hint") {
		t.Errorf("changed = %s; want no key left", raw)
	}
	res, raw = w.send(t, owner, "PATCH", "/v1/settings/providers/x", `{"name": "Cloud"}`)
	want("a provider id that is none", res, raw, 404)

	res, raw = w.send(t, owner, "GET", "/settings", "")
	want("the page", res, raw, 200)
	for _, text := range []string{"Local", "Cloud", "gpt-oss:20b", "What each task uses", "/static/settings.js"} {
		if !strings.Contains(string(raw), text) {
			t.Errorf("the page lacks %q", text)
		}
	}

	res, raw = w.send(t, owner, "DELETE", "/v1/settings/tasks/read_articles", "")
	want("leaving the reading without a model", res, raw, 200)
	res, raw = w.send(t, owner, "DELETE", "/v1/settings/providers/"+itoa(local.ID), "")
	want("removing a provider no task uses", res, raw, 204)

	events, err := w.store.AuditEvents(20)
	if err != nil {
		t.Fatal(err)
	}
	var said []string
	for _, e := range events {
		if e.Kind == store.AuditModels {
			said = append(said, e.Detail)
		}
		if strings.Contains(e.Detail, testProviderKey) {
			t.Errorf("the audit log holds the key: %q", e.Detail)
		}
	}
	if len(said) != 6 {
		t.Errorf("audited %d model changes: %q", len(said), said)
	}
}

func TestOnlyAnAdminSeesTheSettings(t *testing.T) {
	w := settingsServer(t, true, true)
	for _, r := range []struct{ method, path, body string }{
		{"GET", "/v1/settings/models", ""},
		{"POST", "/v1/settings/providers", `{"name": "Local", "kind": "ollama", "url": "http://localhost:11434"}`},
		{"PATCH", "/v1/settings/providers/1", `{"name": "Local"}`},
		{"DELETE", "/v1/settings/providers/1", ""},
		{"GET", "/v1/settings/providers/1/models", ""},
		{"GET", "/v1/settings/providers/1/upstreams?model=m", ""},
		{"PUT", "/v1/settings/tasks/read_articles", `{"provider": 1, "model": "m"}`},
		{"DELETE", "/v1/settings/tasks/read_articles", ""},
		{"GET", "/settings", ""},
	} {
		if res, raw := w.send(t, "someone@example.org", r.method, r.path, r.body); res.StatusCode != 403 {
			t.Errorf("%s %s by a user = %d: %s", r.method, r.path, res.StatusCode, raw)
		}
	}
}

func TestSettingsWithoutASecretKeyKeepNoKey(t *testing.T) {
	w := settingsServer(t, false, true)
	res, raw := w.send(t, owner, "POST", "/v1/settings/providers",
		`{"name": "Cloud", "kind": "openai", "url": "https://models.example.org/v1", "api_key": "`+testProviderKey+`"}`)
	if res.StatusCode != 409 || !strings.Contains(string(raw), "secret key") {
		t.Errorf("a key without a secret key = %d: %s", res.StatusCode, raw)
	}
	if res, raw := w.send(t, owner, "POST", "/v1/settings/providers", `{"name": "Local", "kind": "ollama", "url": "http://localhost:11434"}`); res.StatusCode != 201 {
		t.Errorf("a provider needing no key = %d: %s", res.StatusCode, raw)
	}
	res, raw = w.send(t, owner, "GET", "/settings", "")
	if res.StatusCode != 200 || !strings.Contains(string(raw), "No secret key is set") || !strings.Contains(string(raw), "unavailable until the server has a secret key") {
		t.Errorf("the page without a secret key = %d", res.StatusCode)
	}
}

func TestAServerWithoutSettings(t *testing.T) {
	w := settingsServer(t, false, false)
	if res, raw := w.send(t, owner, "GET", "/v1/settings/models", ""); res.StatusCode != 404 {
		t.Errorf("settings of a server keeping none = %d: %s", res.StatusCode, raw)
	}
	res, raw := w.send(t, owner, "GET", "/settings", "")
	if res.StatusCode != 200 || !strings.Contains(string(raw), "keeps no model settings") {
		t.Errorf("the page = %d", res.StatusCode)
	}
	// The MCP tab is there all the same: connecting an agent needs no model.
	for _, want := range []string{`data-tab="mcp"`, `id="token-form"`, "started without the list of tools"} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("the page of a server without settings lacks %s", want)
		}
	}
}

// The settings' MCP tab offers an admin signed in the tokens a coding agent connects with,
// and what the agent may call; an admin who came by the server's token is told to sign in.
func TestTheSettingsConnectAnAgent(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	who := &signer{store: s}
	srv := &Server{Store: s, Trigger: &trigger{}, DefaultPeriod: time.Hour, Timezone: "UTC", Token: token,
		Owners: []string{owner}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		MCPTools: []MCPTool{
			{Name: "check", Description: "Has the saarbar server check a branch."},
			{Name: "findings", Description: "Returns the latest check of a branch.", ReadOnly: true},
		}}
	public := who.serve(t, srv)
	main := httptest.NewServer(srv.Handler())
	t.Cleanup(main.Close)

	who.user = as(owner)
	code, page := tokenWorld{}.call(t, public, "GET", "/settings", "", "")
	who.user = nil
	if code != http.StatusOK {
		t.Fatalf("GET /settings = %d", code)
	}
	for _, want := range []string{
		`<button type="button" role="tab" data-tab="mcp" aria-selected="false">MCP</button>`,
		`<section class="access-section mcp-settings" id="mcp" data-panel="mcp" role="tabpanel">`,
		`<form class="form-inline token-form" id="token-form">`, `<code id="connect-claude">`, `<tbody id="tokens">`,
		`<code><span class="origin">http`, `</span>/mcp</code>`,
		`<code>findings</code> <span class="tool-kind">reads</span>`,
		`<code>check</code> <span class="tool-kind acts">acts</span>`,
		`<a href="/api#mcp">`,
		`<script defer src="/static/connect.js"></script>`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the settings lack %s", want)
		}
	}
	if found := inlineCode(page); len(found) > 0 {
		t.Errorf("the settings hold %v", found)
	}

	code, page = tokenWorld{}.call(t, main, "GET", "/settings", token, "")
	if code != http.StatusOK || strings.Contains(page, `id="token-form"`) || !strings.Contains(page, "sign in on this server's") {
		t.Errorf("the settings by the server's token = %d, offering a personal token or not saying where to get one", code)
	}
}

func TestAnAdminGivesATaskModelsToFallBackOn(t *testing.T) {
	w := settingsServer(t, true, true)
	res, raw := w.send(t, owner, "POST", "/v1/settings/providers", `{"name": "Local", "kind": "ollama", "url": "`+w.models.URL+`"}`)
	if res.StatusCode != 201 {
		t.Fatalf("adding Ollama = %d: %s", res.StatusCode, raw)
	}
	var local store.ModelProvider
	json.Unmarshal(raw, &local)
	res, raw = w.send(t, owner, "POST", "/v1/settings/providers", `{"name": "Anthropic", "kind": "anthropic"}`)
	if res.StatusCode != 201 {
		t.Fatalf("adding Anthropic = %d: %s", res.StatusCode, raw)
	}
	var cloud store.ModelProvider
	json.Unmarshal(raw, &cloud)

	res, raw = w.send(t, owner, "PUT", "/v1/settings/tasks/answer_questions", `{"provider": `+itoa(local.ID)+
		`, "model": "qwen3:30b-a3b", "fallbacks": [{"provider": `+itoa(cloud.ID)+`, "model": "claude-sonnet-5-5",
		"options": {"context": 200000, "parallel": 6}}]}`)
	if res.StatusCode != 200 {
		t.Fatalf("giving the answers a fallback = %d: %s", res.StatusCode, raw)
	}
	var settings models.Settings
	if err := json.Unmarshal(raw, &settings); err != nil {
		t.Fatal(err)
	}
	if f := settings.Tasks[1].Fallbacks; len(f) != 1 || f[0].Model != "claude-sonnet-5-5" || f[0].ProviderName != "Anthropic" ||
		f[0].Options.Context != 200000 || f[0].Options.Parallel != 6 {
		t.Errorf("fallbacks = %+v", f)
	}
	res, raw = w.send(t, owner, "PUT", "/v1/settings/tasks/embeddings", `{"provider": `+itoa(local.ID)+
		`, "model": "nomic-embed-text", "fallbacks": [{"provider": `+itoa(local.ID)+`, "model": "other"}]}`)
	if res.StatusCode != 400 {
		t.Errorf("embeddings with a fallback = %d: %s, want 400", res.StatusCode, raw)
	}
	res, raw = w.send(t, owner, "DELETE", "/v1/settings/providers/"+itoa(cloud.ID), "")
	if res.StatusCode != 409 {
		t.Errorf("removing a provider a task falls back on = %d: %s, want 409", res.StatusCode, raw)
	}

	res, raw = w.send(t, owner, "GET", "/settings", "")
	for _, text := range []string{`class="model-fallback" data-task="answer_questions"`, `value="claude-sonnet-5-5"`,
		`<template class="fallback-row" data-task="read_articles">`, `class="add-fallback btn"`,
		`placeholder="the task's" value="200000"`, `placeholder="same" value="6"`} {
		if !strings.Contains(string(raw), text) {
			t.Errorf("the page lacks %q", text)
		}
	}
	if strings.Contains(string(raw), `<template class="fallback-row" data-task="embeddings">`) {
		t.Error("the page offers embeddings a fallback")
	}

	events, err := w.store.AuditEvents(20)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range events {
		found = found || strings.Contains(e.Detail, "falling back on claude-sonnet-5-5 of provider "+itoa(cloud.ID))
	}
	if !found {
		t.Error("the audit log does not say what the task falls back on")
	}
}
