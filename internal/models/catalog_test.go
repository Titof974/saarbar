package models

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTheCatalogListsEachKindsModels(t *testing.T) {
	const key = "test-key-7777-not-a-real-key"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/tags":
			w.Write([]byte(`{"models": [{"name": "qwen3:30b-a3b"}, {"name": "gpt-oss:20b"}]}`))
		case "/v1/models":
			// The OpenAI-compatible listing, and the Anthropic API's under the same path.
			switch {
			case r.Header.Get("Authorization") == "Bearer "+key:
				w.Write([]byte(`{"data": [{"id": "big"}, {"id": "small"}, {"id": "big"}]}`))
			case r.Header.Get("X-Api-Key") == key:
				w.Write([]byte(`{"data": [{"id": "claude-test", "type": "model", "display_name": "Test",
					"created_at": "2026-01-01T00:00:00Z"}], "has_more": false, "first_id": "claude-test", "last_id": "claude-test"}`))
			default:
				w.WriteHeader(http.StatusUnauthorized)
				w.Write([]byte(`{"type": "error", "error": {"type": "authentication_error", "message": "echoes ` + r.Header.Get("Authorization") + `"}}`))
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	r := registry(t, openStore(t), testSealer(t), nil)
	add := func(in ProviderInput) int64 {
		t.Helper()
		p, err := r.AddProvider(in, "ana")
		if err != nil {
			t.Fatal(err)
		}
		return p.ID
	}
	ctx := context.Background()
	for _, c := range []struct {
		in   ProviderInput
		want string
	}{
		{ProviderInput{Name: "Ollama", Kind: KindOllama, URL: server.URL}, "gpt-oss:20b qwen3:30b-a3b"},
		{ProviderInput{Name: "Server", Kind: KindOpenAI, URL: server.URL + "/v1", APIKey: ptr(key)}, "big small"},
		{ProviderInput{Name: "Anthropic", Kind: KindAnthropic, URL: server.URL, APIKey: ptr(key)}, "claude-test"},
	} {
		names, err := r.Catalog(ctx, add(c.in))
		if err != nil || strings.Join(names, " ") != c.want {
			t.Errorf("%s lists %q, %v; want %q", c.in.Name, names, err, c.want)
		}
	}

	refused := add(ProviderInput{Name: "No key", Kind: KindOpenAI, URL: server.URL + "/v1", APIKey: ptr("test-key-wrong-not-a-real-key")})
	_, err := r.Catalog(ctx, refused)
	if err == nil || !strings.Contains(err.Error(), "401") || strings.Contains(err.Error(), "wrong") {
		t.Errorf("a refused listing = %v; want its status, and nothing the server echoed", err)
	}
	refusedClaude := add(ProviderInput{Name: "No Claude", Kind: KindAnthropic, URL: server.URL, APIKey: ptr("test-key-wrong-not-a-real-key")})
	if _, err := r.Catalog(ctx, refusedClaude); err == nil || !strings.Contains(err.Error(), "401") {
		t.Errorf("a refused Anthropic listing = %v", err)
	}
	missing := add(ProviderInput{Name: "Elsewhere", Kind: KindOllama, URL: server.URL + "/nothing"})
	if _, err := r.Catalog(ctx, missing); err == nil || !strings.Contains(err.Error(), "404") {
		t.Errorf("a listing at the wrong address = %v", err)
	}
	if _, err := r.Catalog(ctx, 99); err == nil {
		t.Error("a provider that is not was listed")
	}
	notJSON := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("<html>")) }))
	defer notJSON.Close()
	if _, err := r.Catalog(ctx, add(ProviderInput{Name: "Page", Kind: KindOllama, URL: notJSON.URL})); err == nil ||
		!strings.Contains(err.Error(), "not a list of models") {
		t.Errorf("an answer that is no listing = %v", err)
	}
}
