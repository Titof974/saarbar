package llm

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

// model stands in for a model server: it keeps what it was asked and answers as told.
type model struct {
	path    string
	headers http.Header
	body    map[string]any
}

func (m *model) serve(t *testing.T, status int, answer string) *httptest.Server {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.path, m.headers = r.URL.Path, r.Header.Clone()
		raw, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(raw, &m.body); err != nil {
			t.Errorf("the request is not JSON: %s", raw)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		io.WriteString(w, answer)
	}))
	t.Cleanup(ts.Close)
	return ts
}

var request = Request{System: "be brief", User: "what is it?", Effort: "medium",
	Schema: map[string]any{"type": "object"}}

// wantFailure checks that a request failed saying what, and still told what it cost.
func wantFailure(t *testing.T, a Answer, err error, says string, input int) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), says) {
		t.Errorf("err = %v, want it to say %q", err, says)
	}
	if a.Text != "" {
		t.Errorf("a failure answered %q", a.Text)
	}
	if a.Usage.InputTokens != input {
		t.Errorf("input tokens = %d, want %d", a.Usage.InputTokens, input)
	}
}

func TestOllama(t *testing.T) {
	var m model
	ts := m.serve(t, http.StatusOK, `{"model":"llama","message":{"content":"{\"a\":1}"},
		"done_reason":"stop","prompt_eval_count":12,"eval_count":3}`)
	client := &Ollama{URL: ts.URL + "/", Model: "llama", Context: 2048, HTTP: ts.Client()}

	if got := client.Name(); got != "ollama:llama" {
		t.Errorf("name = %q", got)
	}
	a, err := client.Complete(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if a.Text != `{"a":1}` || a.Usage.Model != "llama" || a.Usage.InputTokens != 12 || a.Usage.OutputTokens != 3 {
		t.Errorf("answer = %+v", a)
	}
	if m.path != "/api/chat" {
		t.Errorf("asked at %s", m.path)
	}
	if m.body["model"] != "llama" || m.body["stream"] != false {
		t.Errorf("request = %v", m.body)
	}
	if format, _ := m.body["format"].(map[string]any); format["type"] != "object" {
		t.Errorf("format = %v, want the schema", m.body["format"])
	}
	options, _ := m.body["options"].(map[string]any)
	if options["temperature"] != float64(0) || options["num_ctx"] != float64(2048) {
		t.Errorf("options = %v", options)
	}
	messages, _ := m.body["messages"].([]any)
	if len(messages) != 2 {
		t.Fatalf("messages = %v", messages)
	}
	if first, _ := messages[0].(map[string]any); first["role"] != "system" || first["content"] != "be brief" {
		t.Errorf("first message = %v", first)
	}
	if second, _ := messages[1].(map[string]any); second["role"] != "user" || second["content"] != "what is it?" {
		t.Errorf("second message = %v", second)
	}
}

func TestOllamaLeavesItsContextAloneUnlessToldOtherwise(t *testing.T) {
	var m model
	ts := m.serve(t, http.StatusOK, `{"message":{"content":"x"}}`)
	client := &Ollama{URL: ts.URL, Model: "llama", HTTP: ts.Client()}
	if _, err := client.Complete(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	options, _ := m.body["options"].(map[string]any)
	if _, set := options["num_ctx"]; set {
		t.Errorf("options = %v", options)
	}
}

func TestOllamaFailures(t *testing.T) {
	for name, c := range map[string]struct {
		status int
		answer string
		says   string
		input  int
	}{
		"status":   {http.StatusInternalServerError, "out of memory", "ollama answered 500", 0},
		"not JSON": {http.StatusOK, "<html>", "parsing the ollama answer", 0},
		"too long": {http.StatusOK, `{"done_reason":"length","prompt_eval_count":7,"message":{"content":"cut"}}`, "token limit", 7},
	} {
		t.Run(name, func(t *testing.T) {
			var m model
			ts := m.serve(t, c.status, c.answer)
			a, err := (&Ollama{URL: ts.URL, Model: "llama", HTTP: ts.Client()}).Complete(context.Background(), request)
			wantFailure(t, a, err, c.says, c.input)
		})
	}
}

func TestOllamaServerGone(t *testing.T) {
	ts := httptest.NewServer(http.NotFoundHandler())
	url := ts.URL
	ts.Close()
	if _, err := (&Ollama{URL: url, Model: "llama", HTTP: http.DefaultClient}).Complete(context.Background(), request); err == nil {
		t.Error("a server that is gone answered")
	}
}

func TestOpenAI(t *testing.T) {
	var m model
	ts := m.serve(t, http.StatusOK, `{"model":"local","system_fingerprint":"b12",
		"choices":[{"message":{"content":"{\"a\":1}"},"finish_reason":"stop"}],
		"usage":{"prompt_tokens":20,"completion_tokens":4}}`)
	client := &OpenAI{URL: ts.URL + "/v1/", Model: "local", APIKey: "test-key", Effort: "high", HTTP: ts.Client()}

	if got := client.Name(); got != "openai:local" {
		t.Errorf("name = %q", got)
	}
	a, err := client.Complete(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if a.Text != `{"a":1}` || a.Usage.Model != "local@b12" || a.Usage.InputTokens != 20 || a.Usage.OutputTokens != 4 {
		t.Errorf("answer = %+v", a)
	}
	if m.path != "/v1/chat/completions" {
		t.Errorf("asked at %s", m.path)
	}
	if got := m.headers.Get("Authorization"); got != "Bearer test-key" {
		t.Errorf("authorization = %q", got)
	}
	if m.body["model"] != "local" || m.body["stream"] != false || m.body["temperature"] != float64(0) {
		t.Errorf("request = %v", m.body)
	}
	// The request's effort wins over the client's.
	if m.body["reasoning_effort"] != "medium" {
		t.Errorf("effort = %v", m.body["reasoning_effort"])
	}
	format, _ := m.body["response_format"].(map[string]any)
	schema, _ := format["json_schema"].(map[string]any)
	if format["type"] != "json_schema" || schema["strict"] != true || schema["name"] != "answer" {
		t.Errorf("response format = %v", format)
	}
}

func TestOpenAIEffortAndKey(t *testing.T) {
	for name, c := range map[string]struct {
		client, request string
		want            any
	}{
		"the client's": {"high", "", "high"},
		"none":         {"", "", nil},
	} {
		t.Run(name, func(t *testing.T) {
			var m model
			ts := m.serve(t, http.StatusOK, `{"choices":[{"message":{"content":"x"}}]}`)
			client := &OpenAI{URL: ts.URL, Model: "local", Effort: c.client, HTTP: ts.Client()}
			if _, err := client.Complete(context.Background(), Request{Effort: c.request}); err != nil {
				t.Fatal(err)
			}
			if m.body["reasoning_effort"] != c.want {
				t.Errorf("effort = %v, want %v", m.body["reasoning_effort"], c.want)
			}
			if got := m.headers.Get("Authorization"); got != "" {
				t.Errorf("authorization = %q with no key", got)
			}
		})
	}
}

func TestOpenAIFailures(t *testing.T) {
	for name, c := range map[string]struct {
		status int
		answer string
		says   string
		input  int
	}{
		"error message": {http.StatusBadRequest, `{"error":{"message":"no such model"}}`, "answered 400 Bad Request: no such model", 0},
		"bare status":   {http.StatusBadGateway, "upstream down", "answered 502 Bad Gateway: upstream down", 0},
		"not JSON":      {http.StatusOK, "<html>", "parsing the model server's answer", 0},
		"no choice":     {http.StatusOK, `{"choices":[],"usage":{"prompt_tokens":5}}`, "no choice", 5},
		"refusal":       {http.StatusOK, `{"choices":[{"message":{"refusal":"I cannot"}}],"usage":{"prompt_tokens":6}}`, "refused: I cannot", 6},
		"too long": {http.StatusOK, `{"choices":[{"message":{"content":"cut"},"finish_reason":"length"}],"usage":{"prompt_tokens":8}}`,
			"token limit", 8},
	} {
		t.Run(name, func(t *testing.T) {
			var m model
			ts := m.serve(t, c.status, c.answer)
			a, err := (&OpenAI{URL: ts.URL, Model: "local", HTTP: ts.Client()}).Complete(context.Background(), request)
			wantFailure(t, a, err, c.says, c.input)
		})
	}
}

func TestClaude(t *testing.T) {
	var m model
	ts := m.serve(t, http.StatusOK, `{"id":"msg_1","type":"message","role":"assistant","model":"claude-test",
		"content":[{"type":"text","text":"{\"a\":"},{"type":"text","text":"1}"}],"stop_reason":"end_turn",
		"usage":{"input_tokens":10,"cache_creation_input_tokens":2,"cache_read_input_tokens":3,"output_tokens":5}}`)
	client := NewClaude("claude-test", "test-key", ts.URL)

	if got := client.Name(); got != "claude:claude-test" {
		t.Errorf("name = %q", got)
	}
	a, err := client.Complete(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	// What was read from the cache, or written to it, is read all the same.
	if a.Text != `{"a":1}` || a.Usage.Model != "claude-test" || a.Usage.InputTokens != 15 || a.Usage.OutputTokens != 5 {
		t.Errorf("answer = %+v", a)
	}
	if m.path != "/v1/messages" {
		t.Errorf("asked at %s", m.path)
	}
	if got := m.headers.Get("X-Api-Key"); got != "test-key" {
		t.Errorf("key = %q", got)
	}
	if strings.Contains(m.headers.Get("Anthropic-Beta"), "fallback") {
		t.Errorf("a model with no fallback asked for one: %q", m.headers.Get("Anthropic-Beta"))
	}
	output, _ := m.body["output_config"].(map[string]any)
	if output["effort"] != "medium" {
		t.Errorf("output config = %v", output)
	}
	if format, _ := output["format"].(map[string]any); format["type"] != "json_schema" {
		t.Errorf("format = %v", output["format"])
	}
}

func TestClaudeEffortDefaultsToLow(t *testing.T) {
	var m model
	ts := m.serve(t, http.StatusOK, `{"type":"message","role":"assistant","model":"claude-test",
		"content":[{"type":"text","text":"x"}],"stop_reason":"end_turn","usage":{}}`)
	if _, err := NewClaude("claude-test", "test-key", ts.URL).Complete(context.Background(), Request{}); err != nil {
		t.Fatal(err)
	}
	if output, _ := m.body["output_config"].(map[string]any); output["effort"] != "low" {
		t.Errorf("output config = %v", output)
	}
}

// An article about an exploit can read like a request for one, so the models that allow it
// ask to be served by another when a classifier declines.
func TestClaudeAsksForAFallbackWhereOneExists(t *testing.T) {
	var m model
	ts := m.serve(t, http.StatusOK, `{"type":"message","role":"assistant","model":"claude-opus-5-5",
		"content":[{"type":"text","text":"x"}],"stop_reason":"end_turn","usage":{}}`)
	if _, err := NewClaude("claude-opus-5-5", "test-key", ts.URL).Complete(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	if got := m.headers.Get("Anthropic-Beta"); !strings.Contains(got, "fallback") {
		t.Errorf("beta header = %q", got)
	}
	if _, set := m.body["fallbacks"]; !set {
		t.Errorf("request = %v", m.body)
	}
}

func TestClaudeFailures(t *testing.T) {
	for name, c := range map[string]struct {
		status int
		answer string
		says   string
		input  int
	}{
		"API error": {http.StatusBadRequest, `{"type":"error","error":{"type":"invalid_request_error","message":"no"}}`,
			"anthropic API answered 400", 0},
		"refusal": {http.StatusOK, `{"type":"message","role":"assistant","model":"m","content":[],"stop_reason":"refusal",
			"stop_details":{"category":"cyber"},"usage":{"input_tokens":9}}`, "declined the request (cyber)", 9},
		"too long": {http.StatusOK, `{"type":"message","role":"assistant","model":"m","content":[{"type":"text","text":"cut"}],
			"stop_reason":"max_tokens","usage":{"input_tokens":4}}`, "token limit", 4},
	} {
		t.Run(name, func(t *testing.T) {
			var m model
			ts := m.serve(t, c.status, c.answer)
			a, err := NewClaude("claude-test", "test-key", ts.URL).Complete(context.Background(), request)
			wantFailure(t, a, err, c.says, c.input)
		})
	}
}

// A route names OpenRouter's upstream providers in order, with or without falling back to
// others; with none, the request carries no provider object for another server to refuse.
func TestOpenAIRoutesToTheUpstreamsNamed(t *testing.T) {
	for name, c := range map[string]struct {
		route Route
		want  any
	}{
		"in order, falling back": {Route{Order: []string{"deepinfra", "together"}},
			map[string]any{"order": []any{"deepinfra", "together"}, "allow_fallbacks": true}},
		"only these": {Route{Order: []string{"google-ai-studio"}, Only: true},
			map[string]any{"order": []any{"google-ai-studio"}, "allow_fallbacks": false}},
		"none": {Route{Only: true}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			var m model
			ts := m.serve(t, http.StatusOK, `{"choices":[{"message":{"content":"x"}}]}`)
			client := &OpenAI{URL: ts.URL, Model: "free", Route: c.route, HTTP: ts.Client()}
			if _, err := client.Complete(context.Background(), Request{}); err != nil {
				t.Fatal(err)
			}
			if got := m.body["provider"]; !reflect.DeepEqual(got, c.want) {
				t.Errorf("provider = %#v, want %#v", got, c.want)
			}
		})
	}
}

// A keep-alive tells Ollama, in seconds, how long to hold the model once unused; with none,
// the request leaves Ollama's own default.
func TestOllamaIsToldHowLongToKeepTheModel(t *testing.T) {
	for name, c := range map[string]struct {
		keep time.Duration
		want any
	}{
		"ten minutes": {10 * time.Minute, float64(600)},
		"none":        {0, nil},
	} {
		t.Run(name, func(t *testing.T) {
			var m model
			ts := m.serve(t, http.StatusOK, `{"model":"lfm","message":{"content":"{}"}}`)
			client := &Ollama{URL: ts.URL, Model: "lfm", KeepAlive: c.keep, HTTP: ts.Client()}
			if _, err := client.Complete(context.Background(), request); err != nil {
				t.Fatal(err)
			}
			if got := m.body["keep_alive"]; got != c.want {
				t.Errorf("keep_alive = %v, want %v", got, c.want)
			}
		})
	}
}

// A 429 from any model server is a refusal for now, its message kept; another failure is not.
func TestARefusalForNowIsMarked(t *testing.T) {
	for name, c := range map[string]struct {
		status  int
		limited bool
	}{"too many requests": {http.StatusTooManyRequests, true}, "a server error": {http.StatusInternalServerError, false}} {
		t.Run(name, func(t *testing.T) {
			var m model
			ts := m.serve(t, c.status, `{"error": {"message": "Provider returned error"}}`)
			for _, client := range []Client{
				&OpenAI{URL: ts.URL, Model: "free", HTTP: ts.Client()},
				&Ollama{URL: ts.URL, Model: "lfm", HTTP: ts.Client()},
				NewClaude("claude-test", "test-key", ts.URL),
			} {
				_, err := client.Complete(context.Background(), request)
				if err == nil || errors.Is(err, ErrRateLimited) != c.limited || !strings.Contains(err.Error(), strconv.Itoa(c.status)) {
					t.Errorf("%s = %v, limited %v", client.Name(), err, errors.Is(err, ErrRateLimited))
				}
			}
		})
	}
}

// A server that fails, or is not reached, is marked unavailable, so that the request may go
// to another model; one that answers that the request is wrong is not.
func TestAFailureToAnswerIsMarked(t *testing.T) {
	for name, c := range map[string]struct {
		status      int
		unavailable bool
	}{"a server error": {http.StatusBadGateway, true}, "a bad request": {http.StatusBadRequest, false}} {
		t.Run(name, func(t *testing.T) {
			var m model
			ts := m.serve(t, c.status, `{"error": {"message": "Provider returned error"}}`)
			for _, client := range []Client{
				&OpenAI{URL: ts.URL, Model: "free", HTTP: ts.Client()},
				&Ollama{URL: ts.URL, Model: "lfm", HTTP: ts.Client()},
				NewClaude("claude-test", "test-key", ts.URL),
			} {
				_, err := client.Complete(context.Background(), request)
				if err == nil || Transient(err) != c.unavailable || errors.Is(err, ErrRateLimited) {
					t.Errorf("%s = %v, transient %v", client.Name(), err, Transient(err))
				}
			}
		})
	}
	ts := httptest.NewServer(http.NotFoundHandler())
	gone := ts.URL
	ts.Close()
	for _, client := range []Client{
		&OpenAI{URL: gone, Model: "free", HTTP: http.DefaultClient},
		&Ollama{URL: gone, Model: "lfm", HTTP: http.DefaultClient},
		NewClaude("claude-test", "test-key", gone),
	} {
		if _, err := client.Complete(context.Background(), request); !errors.Is(err, ErrUnavailable) {
			t.Errorf("%s, its server gone = %v, want ErrUnavailable", client.Name(), err)
		}
		// A request its caller gave up is no fault of the server's.
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := client.Complete(ctx, request); err == nil || Transient(err) {
			t.Errorf("%s, cancelled = %v, want an error that is not transient", client.Name(), err)
		}
	}
}

// A server with no model loaded, as LM Studio answers with a 400 once it has unloaded an idle
// one, cannot answer for now: the request may go to another model, and nothing is wrong with
// it.  Another 400 is still the request's own.
func TestAServerWithNoModelLoadedIsUnavailable(t *testing.T) {
	for answer, want := range map[string]bool{
		`{"error": "No models loaded. Please load a model in the developer page or use the 'lms load' command."}`: true,
		`{"error": {"message": "No models loaded. Please load a model."}}`:                                        true,
		`{"error": {"message": "the context is longer than the model's"}}`:                                        false,
	} {
		var m model
		ts := m.serve(t, http.StatusBadRequest, answer)
		client := &OpenAI{URL: ts.URL, Model: "inkling", HTTP: ts.Client()}
		_, err := client.Complete(context.Background(), request)
		if err == nil || errors.Is(err, ErrUnavailable) != want || errors.Is(err, ErrRateLimited) {
			t.Errorf("%s = %v, unavailable %v, want %v", answer, err, errors.Is(err, ErrUnavailable), want)
		}
	}
}
