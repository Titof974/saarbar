package models

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/canarytech-io/saarbar/internal/llm"
	"github.com/canarytech-io/saarbar/internal/store"
)

// ollama stands in for an Ollama that answers every request with the status and content
// given, and counts the requests.
type ollama struct {
	status  int
	content string
	asked   atomic.Int32
	// keepAlive is the keep-alive the last request named, 0 for none.
	keepAlive atomic.Int64
}

func (o *ollama) serve(t *testing.T) string {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		o.asked.Add(1)
		var body struct {
			KeepAlive int64 `json:"keep_alive"`
		}
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &body)
		o.keepAlive.Store(body.KeepAlive)
		w.WriteHeader(o.status)
		if o.status != http.StatusOK {
			io.WriteString(w, `{"error":"no"}`)
			return
		}
		answer, _ := json.Marshal(map[string]any{"model": "served", "message": map[string]string{"content": o.content},
			"done_reason": "stop", "prompt_eval_count": 10, "eval_count": 2})
		w.Write(answer)
	}))
	t.Cleanup(ts.Close)
	return ts.URL
}

// chained gives the task a model on the first Ollama, falling back on the others in order.
func chained(t *testing.T, r *Registry, task string, o Options, servers ...*ollama) {
	t.Helper()
	var ids []int64
	for i, s := range servers {
		p, err := r.AddProvider(ProviderInput{Name: "Ollama " + string(rune('A'+i)), Kind: KindOllama, URL: s.serve(t)}, "ana")
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, p.ID)
	}
	in := TaskInput{Provider: ids[0], Model: "own", Options: o}
	for i, id := range ids[1:] {
		in.Fallbacks = append(in.Fallbacks, FallbackInput{Provider: id, Model: "fallback-" + string(rune('1'+i))})
	}
	if err := r.SetTask(task, in, "ana"); err != nil {
		t.Fatal(err)
	}
}

func TestATaskFallsBackWhenItsModelCannotAnswer(t *testing.T) {
	for name, status := range map[string]int{"a refusal for now": http.StatusTooManyRequests,
		"a server error": http.StatusInternalServerError} {
		t.Run(name, func(t *testing.T) {
			r := registry(t, openStore(t), testSealer(t), nil)
			own, next := &ollama{status: status}, &ollama{status: http.StatusOK, content: `{"answer":"yes"}`}
			chained(t, r, TaskAnswer, Options{KeepAlive: "10m"}, own, next)
			answerer := r.Answerer()
			if answerer.Name() != "ollama:own" {
				t.Errorf("name = %s, want the task's own model", answerer.Name())
			}
			a, err := answerer.Complete(context.Background(), llm.Request{User: "?"})
			if err != nil || a.Text != `{"answer":"yes"}` {
				t.Fatalf("answer = %+v, %v", a, err)
			}
			if a.Usage.By != "ollama:fallback-1" || a.Usage.InputTokens != 10 || own.asked.Load() != 1 {
				t.Errorf("usage = %+v, own asked %d times", a.Usage, own.asked.Load())
			}
			// A fallback takes the task's keep-alive.
			if next.keepAlive.Load() != 600 {
				t.Errorf("the fallback was told to keep its model %d seconds, want 600", next.keepAlive.Load())
			}
		})
	}
}

func TestATaskReadsWithItsFallback(t *testing.T) {
	r := registry(t, openStore(t), testSealer(t), nil)
	own, next := &ollama{status: http.StatusBadGateway}, &ollama{status: http.StatusOK, content: `{"vulnerability":true,"summary":"a flaw"}`}
	chained(t, r, TaskRead, Options{}, own, next)
	e, err := r.Reader().Extract(context.Background(), "<article>a flaw</article>")
	if err != nil || !e.Vulnerability || e.Summary != "a flaw" || e.Usage.By != "ollama:fallback-1" {
		t.Errorf("extraction = %+v, %v", e, err)
	}
}

// A model that answers wrongly is not a reason to ask another: the request is at fault, or
// the model, and the next one would cost as much to learn the same.
func TestATaskFallsBackOnlyWhenItsModelCannotAnswer(t *testing.T) {
	r := registry(t, openStore(t), testSealer(t), nil)
	own, next := &ollama{status: http.StatusBadRequest}, &ollama{status: http.StatusOK, content: `{}`}
	chained(t, r, TaskAnswer, Options{}, own, next)
	if _, err := r.Answerer().Complete(context.Background(), llm.Request{User: "?"}); err == nil || next.asked.Load() != 0 {
		t.Errorf("err = %v, the fallback asked %d times", err, next.asked.Load())
	}
}

// When no model of the chain answers, the error names each, and is the last one's: a
// refusal for now keeps an article pending.
func TestATaskWhoseModelsAllRefuseSaysWhy(t *testing.T) {
	r := registry(t, openStore(t), testSealer(t), nil)
	chained(t, r, TaskAnswer, Options{}, &ollama{status: http.StatusServiceUnavailable},
		&ollama{status: http.StatusTooManyRequests}, &ollama{status: http.StatusTooManyRequests})
	_, err := r.Answerer().Complete(context.Background(), llm.Request{User: "?"})
	if !errors.Is(err, llm.ErrRateLimited) {
		t.Errorf("err = %v, want the last refusal", err)
	}
	for _, name := range []string{"ollama:own", "ollama:fallback-1", "ollama:fallback-2"} {
		if err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("err = %v, want it to name %s", err, name)
		}
	}
}

// A fallback whose key will not open is left out, and said so; a task whose own model cannot
// be used goes on with its fallbacks.
func TestAFallbackThatCannotBeUsedIsSaid(t *testing.T) {
	db := openStore(t)
	r := registry(t, db, testSealer(t), nil)
	next := &ollama{status: http.StatusOK, content: `{"answer":"yes"}`}
	local, err := r.AddProvider(ProviderInput{Name: "Local", Kind: KindOllama, URL: next.serve(t)}, "ana")
	if err != nil {
		t.Fatal(err)
	}
	cloud, err := r.AddProvider(ProviderInput{Name: "Cloud", Kind: KindOpenAI, URL: "https://models.example.org/v1",
		APIKey: ptr("test-key-4444-not-a-real-key")}, "ana")
	if err != nil {
		t.Fatal(err)
	}
	if err := r.SetTask(TaskAnswer, TaskInput{Provider: cloud.ID, Model: "big",
		Fallbacks: []FallbackInput{{Provider: local.ID, Model: "small"}}}, "ana"); err != nil {
		t.Fatal(err)
	}
	keyless := registry(t, db, nil, nil)
	if !keyless.Answerer().Ready() || keyless.Answerer().Name() != "ollama:small" ||
		!strings.Contains(keyless.Problem(TaskAnswer), "no secret key") {
		t.Errorf("without the secret key: ready %v, name %s, problem %q", keyless.Answerer().Ready(),
			keyless.Answerer().Name(), keyless.Problem(TaskAnswer))
	}
	if err := r.SetTask(TaskAnswer, TaskInput{Provider: local.ID, Model: "small",
		Fallbacks: []FallbackInput{{Provider: cloud.ID, Model: "big"}}}, "ana"); err != nil {
		t.Fatal(err)
	}
	keyless = registry(t, db, nil, nil)
	if p := keyless.Problem(TaskAnswer); !strings.Contains(p, "the fallback big of Cloud") {
		t.Errorf("problem = %q, want it to name the fallback", p)
	}
}

func TestTheSettingsKeepATasksFallbacks(t *testing.T) {
	r := registry(t, openStore(t), testSealer(t), nil)
	local, err := r.AddProvider(ProviderInput{Name: "Local", Kind: KindOllama, URL: "http://localhost:11434"}, "ana")
	if err != nil {
		t.Fatal(err)
	}
	other, err := r.AddProvider(ProviderInput{Name: "Other", Kind: KindAnthropic}, "ana")
	if err != nil {
		t.Fatal(err)
	}
	if err := r.SetTask(TaskRead, TaskInput{Provider: local.ID, Model: "own",
		Fallbacks: []FallbackInput{{Provider: other.ID, Model: " claude-opus-5-5 "}}}, "ana"); err != nil {
		t.Fatal(err)
	}
	settings, err := r.Settings()
	if err != nil {
		t.Fatal(err)
	}
	want := []store.ModelFallback{{Provider: other.ID, ProviderName: "Other", Model: "claude-opus-5-5"}}
	if f := settings.Tasks[0].Fallbacks; len(f) != 1 || f[0] != want[0] {
		t.Errorf("fallbacks = %+v, want %+v", f, want)
	}
	for _, p := range settings.Providers {
		if p.Name == "Other" && (len(p.UsedBy) != 1 || p.UsedBy[0] != TaskRead) {
			t.Errorf("a provider a task falls back on is used by %v", p.UsedBy)
		}
	}

	for name, in := range map[string][]FallbackInput{
		"no name":   {{Provider: local.ID, Model: " "}},
		"too many":  make([]FallbackInput, MaxFallbacks+1),
		"long name": {{Provider: local.ID, Model: strings.Repeat("m", 201)}},
	} {
		if err := r.SetTask(TaskAnswer, TaskInput{Provider: local.ID, Model: "own", Fallbacks: in}, "ana"); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", name, err)
		}
	}
	if err := r.SetTask(TaskEmbeddings, TaskInput{Provider: local.ID, Model: "nomic-embed-text",
		Fallbacks: []FallbackInput{{Provider: local.ID, Model: "other"}}}, "ana"); !errors.Is(err, ErrInvalid) {
		t.Errorf("embeddings with a fallback = %v, want ErrInvalid", err)
	}
	if err := r.SetTask(TaskAnswer, TaskInput{Provider: local.ID, Model: "own",
		Fallbacks: []FallbackInput{{Provider: 99, Model: "m"}}}, "ana"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("a fallback on a provider that is not = %v, want ErrNotFound", err)
	}
}
