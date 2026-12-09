package models

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/canarytech-io/saarbar/internal/llm"
)

// OpenRouter lists a model's upstream providers by tag, name and uptime; a server that
// lists none, an Ollama, or no model given answer none; one that fails says so.
func TestTheUpstreamsOfAModelAreListed(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/models/google/gemma:free/endpoints":
			w.Write([]byte(`{"data": {"endpoints": [
				{"tag": "google-ai-studio", "provider_name": "Google AI Studio", "uptime_last_30m": 99.5},
				{"tag": "deepinfra/fp8", "provider_name": "DeepInfra"},
				{"tag": "not a tag", "provider_name": "Broken"}]}}`))
		case "/broken/models/any/endpoints":
			w.WriteHeader(http.StatusInternalServerError)
		case "/lmstudio/models/inkling-2-mini/endpoints":
			http.Error(w, `{"error": "Unexpected endpoint or method."}`, http.StatusBadRequest)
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
	router := add(ProviderInput{Name: "Router", Kind: KindOpenAI, URL: server.URL + "/v1"})
	ctx := context.Background()

	got, err := r.Upstreams(ctx, router, "google/gemma:free")
	if err != nil {
		t.Fatal(err)
	}
	uptime := 99.5
	want := []Upstream{{Tag: "google-ai-studio", Name: "Google AI Studio", Uptime: &uptime}, {Tag: "deepinfra/fp8", Name: "DeepInfra"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("upstreams = %+v, want %+v", got, want)
	}
	for name, c := range map[string]struct {
		id    int64
		model string
	}{
		"a server listing none": {router, "unknown/model"},
		"an LM Studio":          {add(ProviderInput{Name: "PC", Kind: KindOpenAI, URL: server.URL + "/lmstudio"}), "inkling-2-mini"},
		"no model":              {router, " "},
		"an Ollama":             {add(ProviderInput{Name: "Local", Kind: KindOllama, URL: server.URL}), "qwen3"},
	} {
		if got, err := r.Upstreams(ctx, c.id, c.model); err != nil || got == nil || len(got) != 0 {
			t.Errorf("%s = %v, %v; want an empty list", name, got, err)
		}
	}
	broken := add(ProviderInput{Name: "Broken", Kind: KindOpenAI, URL: server.URL + "/broken"})
	if _, err := r.Upstreams(ctx, broken, "any"); err == nil || !strings.Contains(err.Error(), "500") {
		t.Errorf("a failing server = %v", err)
	}
	if _, err := r.Upstreams(ctx, 999, "any"); err == nil {
		t.Error("an unknown provider answered")
	}
}

// A task names upstream providers only of an OpenAI-compatible provider, to read or answer
// with, and the requests its model then sends carry them.
func TestATaskIsRoutedToTheUpstreamsItNames(t *testing.T) {
	var mu sync.Mutex
	var bodies []map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		bodies = append(bodies, body)
		mu.Unlock()
		w.Write([]byte(`{"choices":[{"message":{"content":"{}"}}]}`))
	}))
	defer server.Close()
	r := registry(t, openStore(t), testSealer(t), nil)
	router, err := r.AddProvider(ProviderInput{Name: "Router", Kind: KindOpenAI, URL: server.URL + "/v1"}, "ana")
	if err != nil {
		t.Fatal(err)
	}
	local, err := r.AddProvider(ProviderInput{Name: "Local", Kind: KindOllama, URL: "http://localhost:11434"}, "ana")
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		task string
		in   TaskInput
	}{
		"an Ollama":         {TaskRead, TaskInput{Provider: local.ID, Model: "m", Options: Options{Upstream: []string{"x"}}}},
		"embeddings":        {TaskEmbeddings, TaskInput{Provider: router.ID, Model: "m", Options: Options{Upstream: []string{"x"}}}},
		"a malformed tag":   {TaskRead, TaskInput{Provider: router.ID, Model: "m", Options: Options{Upstream: []string{"two words"}}}},
		"only, naming none": {TaskRead, TaskInput{Provider: router.ID, Model: "m", Options: Options{UpstreamOnly: true}}},
		"too many":          {TaskRead, TaskInput{Provider: router.ID, Model: "m", Options: Options{Upstream: strings.Fields(strings.Repeat("p ", 21))}}},
	} {
		if err := r.SetTask(c.task, c.in, "ana"); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s = %v, want ErrInvalid", name, err)
		}
	}

	route := Options{Upstream: []string{"deepinfra", "together"}, UpstreamOnly: true}
	for _, task := range []string{TaskRead, TaskAnswer} {
		if err := r.SetTask(task, TaskInput{Provider: router.ID, Model: "free", Options: route}, "ana"); err != nil {
			t.Fatal(err)
		}
	}
	settings, err := r.Settings()
	if err != nil {
		t.Fatal(err)
	}
	for _, task := range settings.Tasks {
		if task.Task != TaskEmbeddings && !reflect.DeepEqual(task.Options.Upstream, route.Upstream) {
			t.Errorf("%s keeps upstreams %v", task.Task, task.Options.Upstream)
		}
	}
	r.Reader().Extract(context.Background(), "an article")
	r.Answerer().Complete(context.Background(), llm.Request{System: "s", User: "u"})
	mu.Lock()
	defer mu.Unlock()
	want := map[string]any{"order": []any{"deepinfra", "together"}, "allow_fallbacks": false}
	if len(bodies) != 2 {
		t.Fatalf("%d requests sent, want the reader's and the answerer's", len(bodies))
	}
	for i, body := range bodies {
		if !reflect.DeepEqual(body["provider"], want) {
			t.Errorf("request %d's provider = %#v, want %#v", i, body["provider"], want)
		}
	}
}

// A task through an Ollama keeps its model loaded as long as it says once unused, from a
// minute to a day; another provider, embeddings or a duration that does not parse are
// refused.  The requests its models send say it, in seconds.
func TestAnOllamaTaskSaysWhenToUnloadItsModel(t *testing.T) {
	var mu sync.Mutex
	var bodies []map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		bodies = append(bodies, body)
		mu.Unlock()
		w.Write([]byte(`{"model":"lfm","message":{"content":"{}"}}`))
	}))
	defer server.Close()
	r := registry(t, openStore(t), testSealer(t), nil)
	local, err := r.AddProvider(ProviderInput{Name: "Local", Kind: KindOllama, URL: server.URL}, "ana")
	if err != nil {
		t.Fatal(err)
	}
	router, err := r.AddProvider(ProviderInput{Name: "Router", Kind: KindOpenAI, URL: server.URL + "/v1"}, "ana")
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		task string
		in   TaskInput
	}{
		"an OpenAI-compatible provider": {TaskRead, TaskInput{Provider: router.ID, Model: "m", Options: Options{KeepAlive: "10m"}}},
		"embeddings":                    {TaskEmbeddings, TaskInput{Provider: local.ID, Model: "m", Options: Options{KeepAlive: "10m"}}},
		"no duration":                   {TaskRead, TaskInput{Provider: local.ID, Model: "m", Options: Options{KeepAlive: "ten"}}},
		"under a minute":                {TaskRead, TaskInput{Provider: local.ID, Model: "m", Options: Options{KeepAlive: "30s"}}},
		"past a day":                    {TaskRead, TaskInput{Provider: local.ID, Model: "m", Options: Options{KeepAlive: "25h"}}},
	} {
		if err := r.SetTask(c.task, c.in, "ana"); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s = %v, want ErrInvalid", name, err)
		}
	}
	for _, task := range []string{TaskRead, TaskAnswer} {
		if err := r.SetTask(task, TaskInput{Provider: local.ID, Model: "lfm", Options: Options{KeepAlive: "10m"}}, "ana"); err != nil {
			t.Fatal(err)
		}
	}
	r.Reader().Extract(context.Background(), "an article")
	r.Answerer().Complete(context.Background(), llm.Request{System: "s", User: "u"})
	mu.Lock()
	defer mu.Unlock()
	if len(bodies) != 2 {
		t.Fatalf("%d requests sent, want the reader's and the answerer's", len(bodies))
	}
	for i, body := range bodies {
		if body["keep_alive"] != float64(600) {
			t.Errorf("request %d's keep_alive = %v, want 600 seconds", i, body["keep_alive"])
		}
	}
}
