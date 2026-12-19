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

	"github.com/canarytech-io/saarbar/internal/store"
)

// tokenWorld is a server's two listeners: the public one, where its signer signs people in,
// and the main one, which takes tokens alone.
type tokenWorld struct {
	public, main *httptest.Server
	who          *signer
	store        *store.Store
}

func newTokenWorld(t *testing.T) tokenWorld {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	seed(t, s, "acme-api", "https://git.example.org/acme/api", "main")
	if _, err := s.AddUser("ana@example.org", owner); err != nil {
		t.Fatal(err)
	}
	who := &signer{store: s}
	srv := &Server{Store: s, Trigger: &trigger{}, DefaultPeriod: time.Hour, Timezone: "UTC", Token: token,
		Owners: []string{owner}, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	public := who.serve(t, srv)
	main := httptest.NewServer(srv.Handler())
	t.Cleanup(main.Close)
	return tokenWorld{public: public, main: main, who: who, store: s}
}

// call sends a request with a bearer, when one is given, and a JSON body.
func (w tokenWorld) call(t *testing.T, ts *httptest.Server, method, path, bearer, body string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(raw)
}

// make has the person signed in make a token, and answers it.
func (w tokenWorld) make(t *testing.T, login, name string) madeToken {
	t.Helper()
	w.who.user = as(login)
	defer func() { w.who.user = nil }()
	code, body := w.call(t, w.public, "POST", "/v1/tokens", "", `{"name": "`+name+`"}`)
	var made madeToken
	if code != http.StatusCreated || json.Unmarshal([]byte(body), &made) != nil {
		t.Fatalf("making a token = %d %s", code, body)
	}
	return made
}

func TestAPersonalTokenLetsItsPersonIn(t *testing.T) {
	w := newTokenWorld(t)
	made := w.make(t, "ana@example.org", "laptop")
	if !strings.HasPrefix(made.Token, personalPrefix) || len(made.Token) < 40 ||
		made.PersonalToken.Hint != made.Token[:hintLength] || made.PersonalToken.Name != "laptop" {
		t.Fatalf("made = %+v", made)
	}
	// It is the person on either listener, with no session, as themselves.
	for name, ts := range map[string]*httptest.Server{"public": w.public, "main": w.main} {
		code, body := w.call(t, ts, "GET", "/v1/me", made.Token, "")
		var me meAnswer
		if code != http.StatusOK || json.Unmarshal([]byte(body), &me) != nil ||
			me.Login != "ana@example.org" || me.Via != viaToken || me.Admin {
			t.Errorf("%s: me = %d %s", name, code, body)
		}
	}
	// The list shows it, never the token itself, and its use.
	code, body := w.call(t, w.main, "GET", "/v1/tokens", made.Token, "")
	if code != http.StatusOK || strings.Contains(body, made.Token) || !strings.Contains(body, `"last_used_at"`) {
		t.Errorf("tokens = %d %s", code, body)
	}
	// A token makes no other: one revoked would otherwise live on in what it made.
	if code, body := w.call(t, w.main, "POST", "/v1/tokens", made.Token, `{}`); code != http.StatusForbidden {
		t.Errorf("a token making a token = %d %s", code, body)
	}
	// Nor does the main token, which is no one.
	if code, _ := w.call(t, w.main, "POST", "/v1/tokens", token, `{}`); code != http.StatusForbidden {
		t.Errorf("the main token making a token = %d", code)
	}
	// Another person cannot revoke it; its person can, with it.
	other := w.make(t, owner, "")
	if other.PersonalToken.Name != "Claude Code" {
		t.Errorf("a token named nothing = %q", other.PersonalToken.Name)
	}
	path := "/v1/tokens/" + itoa(made.PersonalToken.ID)
	if code, _ := w.call(t, w.main, "DELETE", path, other.Token, ""); code != http.StatusNotFound {
		t.Errorf("another's revoking = %d", code)
	}
	if code, _ := w.call(t, w.main, "DELETE", path, made.Token, ""); code != http.StatusNoContent {
		t.Errorf("revoking = %d", code)
	}
	for name, ts := range map[string]*httptest.Server{"public": w.public, "main": w.main} {
		code, body := w.call(t, ts, "GET", "/v1/vulns", made.Token, "")
		if code != http.StatusUnauthorized || !strings.Contains(body, "unknown or revoked") {
			t.Errorf("%s: a revoked token = %d %s", name, code, body)
		}
	}
	events, err := w.store.AuditEvents(10)
	if err != nil {
		t.Fatal(err)
	}
	var made2, revoked int
	for _, e := range events {
		if e.Kind == store.AuditPersonalToken && strings.HasPrefix(e.Detail, "made") {
			made2++
		}
		if e.Kind == store.AuditPersonalToken && strings.HasPrefix(e.Detail, "revoked") {
			revoked++
		}
	}
	if made2 != 2 || revoked != 1 {
		t.Errorf("audit: %d made, %d revoked: %+v", made2, revoked, events)
	}
}

// A token is its person's while they are let in, and sees what their roles show.
func TestAPersonalTokenEndsWithItsPerson(t *testing.T) {
	w := newTokenWorld(t)
	made := w.make(t, "ana@example.org", "ci")
	// Ana holds no role: she is let in, and sees nothing.
	code, body := w.call(t, w.main, "GET", "/v1/vulns", made.Token, "")
	if code != http.StatusOK || strings.Contains(body, "acme-api") {
		t.Errorf("a person with no role = %d %s", code, body)
	}
	if _, err := w.store.RemoveUser("ana@example.org"); err != nil {
		t.Fatal(err)
	}
	if code, _ := w.call(t, w.main, "GET", "/v1/vulns", made.Token, ""); code != http.StatusUnauthorized {
		t.Errorf("a removed person's token = %d", code)
	}
	// A token of the shape, never made, is refused rather than taken for the main one.
	if code, _ := w.call(t, w.main, "GET", "/v1/vulns", personalPrefix+"made-up", ""); code != http.StatusUnauthorized {
		t.Errorf("a made-up token = %d", code)
	}
	// The main token still works, and a name too long is refused.
	if code, _ := w.call(t, w.main, "GET", "/v1/vulns", token, ""); code != http.StatusOK {
		t.Errorf("the main token = %d", code)
	}
	w.who.user = as(owner)
	if code, _ := w.call(t, w.public, "POST", "/v1/tokens", "", `{"name": "`+strings.Repeat("x", 61)+`"}`); code != http.StatusBadRequest {
		t.Errorf("a long name = %d", code)
	}
	if code, _ := w.call(t, w.public, "DELETE", "/v1/tokens/nope", "", ""); code != http.StatusBadRequest {
		t.Errorf("a bad number = %d", code)
	}
}

// The public listener answers an MCP client with no credential 401, not with the sign-in page.
func TestThePublicListenerAsksAnMCPClientForAToken(t *testing.T) {
	w := newTokenWorld(t)
	code, _ := w.call(t, w.public, "POST", "/mcp", "", `{}`)
	if code != http.StatusUnauthorized {
		t.Errorf("POST /mcp = %d", code)
	}
	// With a token, a server built with no MCP endpoint says so.
	made := w.make(t, owner, "")
	if code, _ := w.call(t, w.main, "POST", "/mcp", made.Token, `{}`); code != http.StatusNotFound {
		t.Errorf("no MCP endpoint = %d", code)
	}
}

// The MCP endpoint calls the API in-process with its caller's own credential: what a tool
// reads, the caller would read.
func TestTheMCPEndpointCallsTheAPIAsItsCaller(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	if _, err := s.AddUser("ana@example.org", owner); err != nil {
		t.Fatal(err)
	}
	// A stand-in for the MCP server: it answers what /v1/me says of whoever called it.
	srv := &Server{Store: s, Trigger: &trigger{}, DefaultPeriod: time.Hour, Token: token, Owners: []string{owner},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		MCP: func(api http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				inner := httptest.NewRequest("GET", "/v1/me", nil)
				inner.Header.Set("Authorization", r.Header.Get("Authorization"))
				api.ServeHTTP(w, OnBehalfOf(inner, r))
			})
		}}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	w := tokenWorld{main: ts, store: s}
	made := personalFor(t, s, "ana@example.org")
	code, body := w.call(t, ts, "POST", "/mcp", made, `{}`)
	if code != http.StatusOK || !strings.Contains(body, `"login": "ana@example.org"`) {
		t.Errorf("the endpoint as ana = %d %s", code, body)
	}
	if code, _ := w.call(t, ts, "POST", "/mcp", "", `{}`); code != http.StatusUnauthorized {
		t.Errorf("the endpoint with no token = %d", code)
	}
	if code, _ := w.call(t, ts, "GET", "/mcp", made, ""); code != http.StatusNotFound {
		t.Errorf("GET /mcp = %d", code)
	}
}

// personalFor keeps a token for a login straight in the store, as a person once made it.
func personalFor(t *testing.T, s *store.Store, login string) string {
	t.Helper()
	token := personalPrefix + randomID()
	if _, err := s.CreatePersonalToken(login, "test", hashID(token), token[:hintLength]); err != nil {
		t.Fatal(err)
	}
	return token
}

// A token outlives nothing that let its person in: an owner the configuration no longer
// names, and is no user, is refused.  A caller who is no one has no tokens, and a person
// holds a bounded number.
func TestPersonalTokensKeepToTheirLimits(t *testing.T) {
	w := newTokenWorld(t)
	gone := personalFor(t, w.store, "former-owner@example.org")
	if code, _ := w.call(t, w.main, "GET", "/v1/vulns", gone, ""); code != http.StatusUnauthorized {
		t.Errorf("a token of someone no longer let in = %d", code)
	}
	if code, _ := w.call(t, w.main, "GET", "/v1/tokens", token, ""); code != http.StatusForbidden {
		t.Errorf("the main token listing tokens = %d", code)
	}
	for i := 0; i < store.MaxPersonalTokens; i++ {
		personalFor(t, w.store, owner)
	}
	w.who.user = as(owner)
	if code, body := w.call(t, w.public, "POST", "/v1/tokens", "", `{}`); code != http.StatusConflict {
		t.Errorf("one token too many = %d %s", code, body)
	}
}
