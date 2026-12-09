package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// An admin routes a task through the upstream providers OpenRouter lists for its model: the
// page offers them on an OpenAI-compatible provider, keeps those ticked, and the API lists
// them and refuses them where they cannot apply.
func TestATaskIsRoutedThroughOpenRoutersUpstreams(t *testing.T) {
	w := settingsServer(t, true, true)
	router := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/models/google/gemma:free/endpoints" {
			rw.Write([]byte(`{"data": {"endpoints": [{"tag": "google-ai-studio", "provider_name": "Google AI Studio",
				"uptime_last_30m": 100}, {"tag": "deepinfra", "provider_name": "DeepInfra"}]}}`))
			return
		}
		http.NotFound(rw, r)
	}))
	defer router.Close()
	add := func(body string) int64 {
		t.Helper()
		res, raw := w.send(t, owner, "POST", "/v1/settings/providers", body)
		if res.StatusCode != http.StatusCreated {
			t.Fatalf("adding a provider = %d %s", res.StatusCode, raw)
		}
		var p struct {
			ID int64 `json:"id"`
		}
		json.Unmarshal(raw, &p)
		return p.ID
	}
	open := add(`{"name": "OpenRouter", "kind": "openai", "url": "` + router.URL + `/api/v1"}`)
	local := add(`{"name": "Local", "kind": "ollama", "url": "` + w.models.URL + `"}`)

	res, raw := w.send(t, owner, "GET", "/v1/settings/providers/"+itoa(open)+"/upstreams?model=google/gemma:free", "")
	if res.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"tag": "deepinfra"`) ||
		!strings.Contains(string(raw), `"uptime": 100`) {
		t.Errorf("the upstreams = %d %s", res.StatusCode, raw)
	}
	if res, raw := w.send(t, owner, "GET", "/v1/settings/providers/"+itoa(local)+"/upstreams?model=m", ""); res.StatusCode != http.StatusOK ||
		!strings.Contains(string(raw), `"upstreams": []`) {
		t.Errorf("an Ollama's upstreams = %d %s", res.StatusCode, raw)
	}
	if res, _ := w.send(t, owner, "GET", "/v1/settings/providers/999/upstreams?model=m", ""); res.StatusCode != http.StatusNotFound {
		t.Errorf("an unknown provider's upstreams = %d", res.StatusCode)
	}

	res, raw = w.send(t, owner, "PUT", "/v1/settings/tasks/read_articles",
		`{"provider": `+itoa(local)+`, "model": "m", "options": {"upstream": ["deepinfra"]}}`)
	if res.StatusCode != http.StatusBadRequest {
		t.Errorf("upstreams on an Ollama = %d %s", res.StatusCode, raw)
	}
	res, raw = w.send(t, owner, "PUT", "/v1/settings/tasks/read_articles",
		`{"provider": `+itoa(open)+`, "model": "google/gemma:free", "options": {"upstream": ["deepinfra", "google-ai-studio"], "upstream_only": true, "parallel": 4}}`)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("routing the task = %d %s", res.StatusCode, raw)
	}
	_, raw = w.send(t, owner, "GET", "/settings", "")
	for _, part := range []string{
		`<option value="` + itoa(open) + `" selected data-routes>OpenRouter</option>`,
		`<option value="` + itoa(local) + `" data-unloads>Local</option>`,
		`<fieldset class="upstreams" data-chosen="deepinfra,google-ai-studio" hidden>`,
		`<input type="checkbox" name="upstream_only" checked> only these`,
		`<input name="parallel" type="number" min="1" max="16" step="1" placeholder="1" value="4"`,
	} {
		if !strings.Contains(string(raw), part) {
			t.Errorf("the page lacks %s", part)
		}
	}
	// An Ollama answering questions is told to unload its model after ten minutes unused.
	res, raw = w.send(t, owner, "PUT", "/v1/settings/tasks/answer_questions",
		`{"provider": `+itoa(local)+`, "model": "lfm", "options": {"keep_alive": "10m"}}`)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("an Ollama's keep-alive = %d %s", res.StatusCode, raw)
	}
	if res, raw := w.send(t, owner, "PUT", "/v1/settings/tasks/answer_questions",
		`{"provider": `+itoa(open)+`, "model": "m", "options": {"keep_alive": "10m"}}`); res.StatusCode != http.StatusBadRequest {
		t.Errorf("a keep-alive on OpenRouter = %d %s", res.StatusCode, raw)
	}
	_, raw = w.send(t, owner, "GET", "/settings", "")
	for _, part := range []string{
		`<option value="` + itoa(local) + `" selected data-unloads>Local</option>`,
		`<label class="keep-alive" hidden>unload after <input name="keep_alive" value="10m"`,
	} {
		if !strings.Contains(string(raw), part) {
			t.Errorf("the page lacks %s", part)
		}
	}
}
