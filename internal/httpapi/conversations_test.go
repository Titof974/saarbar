package httpapi

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/rag"
	"github.com/canarytech-io/saarbar/internal/store"
)

// conversant answers with evidence from bma-app, and keeps the history it was given.
type conversant struct {
	asker
	history [][]rag.Exchange
}

func (c *conversant) Converse(ctx context.Context, scope store.Scope, question, focus string, h []rag.Exchange) (rag.Answer, error) {
	c.history = append(c.history, h)
	return c.Ask(ctx, scope, question, focus)
}

const (
	talker = "vera@example.org" // a viewer of bma
	lurker = "bob@example.org"  // let in, with no role
)

type talkWorld struct {
	ts    *httptest.Server
	who   *signer
	store *store.Store
	ask   *conversant
	grant int64
}

func talkServer(t *testing.T) talkWorld {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	bma, err := s.AddProject("bma", "Payments", owner)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.EnsureRepository(bma.ID, "bma-app", "https://git.example.org/bma"); err != nil {
		t.Fatal(err)
	}
	g, err := s.AddGrant("viewer", talker, "", bma.ID, owner)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddUser(lurker, owner); err != nil {
		t.Fatal(err)
	}
	// Both read another project, as asking needs: the lurker sees nothing of bma, and the
	// talker still reads something once bma is taken from them.
	lab, err := s.AddProject("lab", "", owner)
	if err != nil {
		t.Fatal(err)
	}
	for _, login := range []string{talker, lurker} {
		if _, err := s.AddGrant("viewer", login, "", lab.ID, owner); err != nil {
			t.Fatal(err)
		}
	}
	c := &conversant{asker: asker{answer: rag.Answer{QueryID: "q-1", Answer: "lodash is fixed in 4.17.21 [E1].",
		Citations: []string{"E1"}, Model: "test:model",
		Context: rag.Package{Threats: []string{"CVE-2026-1"}, Items: []rag.Item{{Ref: "E1", Kind: "finding",
			Source: "branch:bma-app/main", Text: "On bma-app/main, CVE-2026-1 is AFFECTED."}}}}}}
	who := &signer{store: s}
	srv := &Server{Store: s, Trigger: &trigger{}, DefaultPeriod: time.Hour, Timezone: "UTC", Ask: c,
		Owners: []string{owner}, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ts := who.serve(t, srv)
	return talkWorld{ts: ts, who: who, store: s, ask: c, grant: g.ID}
}

func (w talkWorld) send(t *testing.T, login, method, path, body string) (int, map[string]any) {
	t.Helper()
	w.who.user = as(login)
	req, err := http.NewRequest(method, w.ts.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	out := map[string]any{}
	json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

func TestAQuestionIsKeptAndFollowedUp(t *testing.T) {
	w := talkServer(t)
	code, first := w.send(t, talker, "POST", "/v1/ask", `{"question": "Is lodash fixed?"}`)
	id, _ := first["conversation"].(float64)
	if code != 200 || id == 0 || first["answer"] != "lodash is fixed in 4.17.21 [E1]." {
		t.Fatalf("first = %d %v", code, first)
	}
	conversation := itoa(int64(id))
	code, second := w.send(t, talker, "POST", "/v1/ask", `{"question": "And which version?", "conversation": `+conversation+`}`)
	if code != 200 || second["conversation"] != id {
		t.Fatalf("follow-up = %d %v", code, second)
	}
	if len(w.ask.history) != 1 || len(w.ask.history[0]) != 1 {
		t.Fatalf("history given = %+v; want the first turn for the follow-up", w.ask.history)
	}
	if h := w.ask.history[0][0]; h.Question != "Is lodash fixed?" || h.Answer != "lodash is fixed in 4.17.21 [E1]." ||
		h.Threats[0] != "CVE-2026-1" {
		t.Errorf("exchange = %+v", h)
	}

	_, list := w.send(t, talker, "GET", "/v1/conversations", "")
	conversations, _ := list["conversations"].([]any)
	if list["kept"] != true || len(conversations) != 1 || conversations[0].(map[string]any)["turns"] != float64(2) {
		t.Errorf("list = %v", list)
	}
	code, read := w.send(t, talker, "GET", "/v1/conversations/"+conversation, "")
	turns, _ := read["turns"].([]any)
	if code != 200 || len(turns) != 2 || turns[1].(map[string]any)["question"] != "And which version?" ||
		turns[0].(map[string]any)["answer"].(map[string]any)["model"] != "test:model" {
		t.Errorf("read = %d %v", code, read)
	}

	// Another person neither reads it, follows it nor deletes it: it does not exist for them.
	for _, r := range []struct{ method, path, body string }{
		{"GET", "/v1/conversations/" + conversation, ""},
		{"DELETE", "/v1/conversations/" + conversation, ""},
		{"POST", "/v1/ask", `{"question": "q", "conversation": ` + conversation + `}`},
		{"GET", "/v1/conversations/x", ""},
	} {
		if code, body := w.send(t, lurker, r.method, r.path, r.body); code != 404 {
			t.Errorf("%s %s by another = %d %v", r.method, r.path, code, body)
		}
	}
	if _, theirs := w.send(t, lurker, "GET", "/v1/conversations", ""); len(theirs["conversations"].([]any)) != 0 {
		t.Errorf("another's list = %v", theirs)
	}
	if code, _ := w.send(t, talker, "DELETE", "/v1/conversations/"+conversation, ""); code != 204 {
		t.Errorf("deleting = %d", code)
	}
	if code, _ := w.send(t, talker, "GET", "/v1/conversations/"+conversation, ""); code != 404 {
		t.Errorf("a deleted conversation = %d", code)
	}
}

func TestAnAnswerFromAProjectNoLongerSeenIsHidden(t *testing.T) {
	w := talkServer(t)
	_, first := w.send(t, talker, "POST", "/v1/ask", `{"question": "Is lodash fixed?"}`)
	conversation := itoa(int64(first["conversation"].(float64)))
	if err := w.store.RemoveGrant(w.grant); err != nil {
		t.Fatal(err)
	}
	if _, err := w.store.AddUser(talker, owner); err != nil {
		t.Fatal(err)
	}
	code, read := w.send(t, talker, "GET", "/v1/conversations/"+conversation, "")
	turn := read["turns"].([]any)[0].(map[string]any)
	if code != 200 || turn["question"] != "Is lodash fixed?" || turn["answer"] != nil ||
		!strings.Contains(turn["hidden"].(string), "no longer see") {
		t.Errorf("read = %d %v; want the question kept and the answer hidden", code, turn)
	}
	if code, _ := w.send(t, talker, "POST", "/v1/ask", `{"question": "And?", "conversation": `+conversation+`}`); code != 200 {
		t.Fatalf("follow-up = %d", code)
	}
	if len(w.ask.history) != 0 {
		t.Errorf("history given = %+v; want none, the only earlier turn being hidden", w.ask.history)
	}
}

func TestATokenKeepsNoConversation(t *testing.T) {
	a := &asker{answer: rag.Answer{QueryID: "q-1", Answer: "x"}}
	ts := askServer(t, a)
	res, raw := send(t, "POST", ts.URL+"/v1/ask", token, `{"question": "q"}`)
	if res.StatusCode != 200 || strings.Contains(string(raw), `"conversation"`) {
		t.Errorf("a token's question = %d %s", res.StatusCode, raw)
	}
	res, raw = send(t, "GET", ts.URL+"/v1/conversations", token, "")
	if res.StatusCode != 200 || !strings.Contains(string(raw), `"kept": false`) {
		t.Errorf("a token's list = %d %s", res.StatusCode, raw)
	}
	if res, raw := send(t, "POST", ts.URL+"/v1/ask", token, `{"question": "q", "conversation": 1}`); res.StatusCode != 400 {
		t.Errorf("a token following up = %d %s", res.StatusCode, raw)
	}
	if res, _ := send(t, "GET", ts.URL+"/v1/conversations/1", token, ""); res.StatusCode != 404 {
		t.Errorf("a token reading one = %d", res.StatusCode)
	}
}

func TestALoopbackServerKeepsItsOnePersonsConversations(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	srv := &Server{Store: s, DefaultPeriod: time.Hour, Ask: &asker{answer: rag.Answer{Answer: "x"}},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	res, raw := send(t, "POST", ts.URL+"/v1/ask", "", `{"question": "q"}`)
	if res.StatusCode != 200 || !strings.Contains(string(raw), `"conversation": 1`) {
		t.Fatalf("ask = %d %s", res.StatusCode, raw)
	}
	for range store.MaxTurns - 1 {
		if err := s.AddTurn(1, ownerLocal, store.Turn{Question: "q", Answer: json.RawMessage(`{}`)}); err != nil {
			t.Fatal(err)
		}
	}
	if res, raw := send(t, "POST", ts.URL+"/v1/ask", "", `{"question": "q", "conversation": 1}`); res.StatusCode != 409 {
		t.Errorf("a full conversation = %d %s", res.StatusCode, raw)
	}
}

func TestALoopbackServerRecordsItsPersonAsLocal(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	srv := &Server{Store: s, DefaultPeriod: time.Hour, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	res, raw := send(t, "POST", ts.URL+"/v1/projects", "", `{"slug": "shop", "name": "Shop"}`)
	if res.StatusCode != http.StatusCreated || !strings.Contains(string(raw), `"created_by": "local"`) {
		t.Errorf("a project made on a loopback server = %d %s", res.StatusCode, raw)
	}
}
