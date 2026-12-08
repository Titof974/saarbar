package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/llm"
	"github.com/canarytech-io/saarbar/internal/rag"
	"github.com/canarytech-io/saarbar/internal/store"
)

// asker answers what it is set to, and keeps what it was asked.
type asker struct {
	answer          rag.Answer
	err             error
	question, focus string
	asked           int
}

func (a *asker) Ask(_ context.Context, _ store.Scope, question, focus string) (rag.Answer, error) {
	a.question, a.focus = question, focus
	a.asked++
	return a.answer, a.err
}

// askServer is a server answering questions through ask, nil for one that answers none.
func askServer(t *testing.T, ask Asker) *httptest.Server {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	seed(t, s, "acme-api", "https://git.example.org/acme/api", "main")
	srv := &Server{Store: s, Token: token, DefaultPeriod: time.Hour, Ask: ask,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts
}

func TestAskAnswers(t *testing.T) {
	a := &asker{answer: rag.Answer{QueryID: "q-1", Question: "does it reach us?", Answer: "It does [E1].",
		Citations: []string{"E1"}, Model: "test:model", Usage: store.ModelUsage{InputTokens: 12},
		Context: rag.Package{Policy: "r2", Items: []rag.Item{{Ref: "E1", Text: "evidence"}}}}}
	ts := askServer(t, a)

	res, raw := send(t, "POST", ts.URL+"/v1/ask", token,
		`{"question": "  does it reach us?  ", "threat": " CVE-2026-1 "}`)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status = %d: %s", res.StatusCode, raw)
	}
	if a.question != "does it reach us?" || a.focus != "CVE-2026-1" {
		t.Errorf("asked %q about %q: the spaces are the caller's", a.question, a.focus)
	}
	var answer rag.Answer
	if err := json.Unmarshal(raw, &answer); err != nil {
		t.Fatal(err)
	}
	if answer.QueryID != "q-1" || answer.Answer != "It does [E1]." || len(answer.Citations) != 1 ||
		answer.Model != "test:model" || answer.Usage.InputTokens != 12 || len(answer.Context.Items) != 1 {
		t.Errorf("answer = %s", raw)
	}
}

// What the page reads when a model is named and did not answer: it has no usage.
func TestAskWithoutAModelsAnswerHasNoUsage(t *testing.T) {
	ts := askServer(t, &asker{answer: rag.Answer{QueryID: "q-1", Model: "test:model"}})
	_, raw := send(t, "POST", ts.URL+"/v1/ask", token, `{"question": "anything"}`)
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatal(err)
	}
	if _, present := body["usage"]; present {
		t.Errorf("answer = %s", raw)
	}
	if body["model"] != "test:model" {
		t.Errorf("answer = %s", raw)
	}
}

func TestAskRefuses(t *testing.T) {
	long := strings.Repeat("x", maxQuestion+1)
	for name, c := range map[string]struct {
		body   string
		status int
		says   string
	}{
		"not JSON":         {`nonsense`, http.StatusBadRequest, ""},
		"an unknown field": {`{"question": "q", "topic": "t"}`, http.StatusBadRequest, "unknown field"},
		"no question":      {`{"threat": "CVE-2026-1"}`, http.StatusBadRequest, "question is required"},
		"only spaces":      {`{"question": "   "}`, http.StatusBadRequest, "question is required"},
		"too long":         {`{"question": "` + long + `"}`, http.StatusBadRequest, "at most 2000 bytes"},
		"too large a body": {`{"question": "` + strings.Repeat("x", 9<<10) + `"}`, http.StatusBadRequest, ""},
	} {
		t.Run(name, func(t *testing.T) {
			a := &asker{}
			ts := askServer(t, a)
			res, raw := send(t, "POST", ts.URL+"/v1/ask", token, c.body)
			if res.StatusCode != c.status || !strings.Contains(string(raw), c.says) {
				t.Errorf("= %d, want %d saying %q: %s", res.StatusCode, c.status, c.says, raw)
			}
			if a.asked != 0 {
				t.Error("the engine was asked")
			}
		})
	}
}

func TestAskFailsWhenTheEngineDoes(t *testing.T) {
	ts := askServer(t, &asker{err: errors.New("the rate is spent")})
	res, raw := send(t, "POST", ts.URL+"/v1/ask", token, `{"question": "anything"}`)
	if res.StatusCode != http.StatusInternalServerError || !strings.Contains(string(raw), "the rate is spent") {
		t.Errorf("= %d: %s", res.StatusCode, raw)
	}
}

func TestAskIsNotAnsweredWithoutAnEngine(t *testing.T) {
	ts := askServer(t, nil)
	res, raw := send(t, "POST", ts.URL+"/v1/ask", token, `{"question": "anything"}`)
	if res.StatusCode != http.StatusNotFound || !strings.Contains(string(raw), "not answered here") {
		t.Errorf("= %d: %s", res.StatusCode, raw)
	}
}

func TestAskNeedsCredentials(t *testing.T) {
	a := &asker{}
	ts := askServer(t, a)
	res, _ := send(t, "POST", ts.URL+"/v1/ask", "", `{"question": "anything"}`)
	if res.StatusCode != http.StatusUnauthorized || a.asked != 0 {
		t.Errorf("= %d, asked %d times", res.StatusCode, a.asked)
	}
}

func TestAskPage(t *testing.T) {
	ts := askServer(t, &asker{})
	res, raw := send(t, "GET", ts.URL+"/ask?threat=CVE-2026-1", token, "")
	if res.StatusCode != http.StatusOK || !strings.Contains(string(raw), `value="CVE-2026-1"`) {
		t.Errorf("= %d, without the threat filled in: %s", res.StatusCode, raw)
	}
	if strings.Contains(string(raw), "Questions are not answered here.") {
		t.Error("the page warns on a server that answers")
	}

	// A link from a finding writes the question, escaped, for the reader to send; one past
	// the bound is left out.
	res, raw = send(t, "GET", ts.URL+"/ask?threat=GHSA-1&q="+url.QueryEscape("What does <b>GHSA-1</b> mean?"), token, "")
	if res.StatusCode != http.StatusOK || !strings.Contains(string(raw), `>What does &lt;b&gt;GHSA-1&lt;/b&gt; mean?</textarea>`) {
		t.Errorf("= %d, without the question written in", res.StatusCode)
	}
	if _, raw := send(t, "GET", ts.URL+"/ask?q="+strings.Repeat("a", maxQuestion+1), token, ""); strings.Contains(string(raw), "aaaa</textarea>") {
		t.Error("a question past the bound is written in")
	}

	ts = askServer(t, nil)
	if res, raw := send(t, "GET", ts.URL+"/ask", token, ""); res.StatusCode != http.StatusOK ||
		!strings.Contains(string(raw), "Questions are not answered here.") {
		t.Errorf("= %d, without the warning", res.StatusCode)
	}
}

// answering is a model that answers, citing what it is told to.
type answering struct{ text string }

func (a answering) Name() string { return "test:model" }
func (a answering) Complete(context.Context, llm.Request) (llm.Answer, error) {
	return llm.Answer{Text: a.text, Usage: store.ModelUsage{Model: "m", InputTokens: 100, OutputTokens: 20}}, nil
}

// The route with the real engine behind it, from a finding in the store to the JSON a page
// reads.
func TestAskThroughTheEngine(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	seed(t, s, "acme-api", "https://git.example.org/acme/api", "main")
	complete(t, s, mustBranch(t, s, "acme-api", "main"), store.Finding{OSVID: "GHSA-1", Aliases: []string{"CVE-2026-1"},
		Ecosystem: "npm", Package: "lodash", Version: "4.17.20", FixedVersion: "4.17.21",
		Severity: store.SeverityHigh, Summary: "Prototype pollution"})
	discard := slog.New(slog.NewTextHandler(io.Discard, nil))
	engine := &rag.Engine{Store: s, Log: discard, Limits: rag.DefaultLimits,
		Model: answering{text: `{"answer": "The branch installs it [E1].", "citations": ["E1"]}`}}
	srv := &Server{Store: s, Token: token, DefaultPeriod: time.Hour, Ask: engine, Log: discard}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	res, raw := send(t, "POST", ts.URL+"/v1/ask", token, `{"question": "are we affected by CVE-2026-1?"}`)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status = %d: %s", res.StatusCode, raw)
	}
	var answer rag.Answer
	if err := json.Unmarshal(raw, &answer); err != nil {
		t.Fatal(err)
	}
	if answer.Answer != "The branch installs it [E1]." || len(answer.Citations) != 1 || answer.Citations[0] != "E1" {
		t.Errorf("answer = %s", raw)
	}
	if len(answer.Context.Items) == 0 || answer.Context.Policy == "" || answer.Model != "test:model" || answer.QueryID == "" {
		t.Errorf("answer = %s", raw)
	}

	res, raw = send(t, "POST", ts.URL+"/v1/ask", token, `{"question": "what of a package nothing here installs?"}`)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status = %d: %s", res.StatusCode, raw)
	}
	if err := json.Unmarshal(raw, &answer); err != nil {
		t.Fatal(err)
	}
	if len(answer.Context.Items) != 0 || answer.Missing == "" {
		t.Errorf("with no evidence, answer = %s", raw)
	}
}

// Asking comes with reading a project: someone let in with no role is refused before the
// model is called, and spends none of the budget every reader shares.
func TestAskingNeedsARoleOnAProject(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	p, err := s.AddProject("shop", "", owner)
	if err != nil {
		t.Fatal(err)
	}
	for _, login := range []string{"ana@example.org", "bea@example.org"} {
		if _, err := s.AddUser(login, owner); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.AddGrant("viewer", "bea@example.org", "", p.ID, owner); err != nil {
		t.Fatal(err)
	}
	a := &asker{answer: rag.Answer{QueryID: "q-1"}}
	srv := &Server{Store: s, Token: token, DefaultPeriod: time.Hour, Ask: a, Owners: []string{owner},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	if res, raw := send(t, "POST", ts.URL+"/v1/ask", personalFor(t, s, "ana@example.org"),
		`{"question": "anything"}`); res.StatusCode != http.StatusForbidden || a.asked != 0 {
		t.Errorf("no role = %d %s, model asked %d times", res.StatusCode, raw, a.asked)
	}
	if res, raw := send(t, "POST", ts.URL+"/v1/ask", personalFor(t, s, "bea@example.org"),
		`{"question": "anything"}`); res.StatusCode != http.StatusOK || a.asked != 1 {
		t.Errorf("a reader of one project = %d %s", res.StatusCode, raw)
	}
	if res, _ := send(t, "POST", ts.URL+"/v1/ask", token, `{"question": "anything"}`); res.StatusCode != http.StatusOK {
		t.Errorf("the main token = %d", res.StatusCode)
	}
}
