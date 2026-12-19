package httpapi

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// toolCalls stands in for the MCP server: each request to /mcp names, in its headers, the
// request a tool makes to the API, which it makes on behalf of whoever sent it.
func toolCalls(api http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inner := httptest.NewRequest(r.Header.Get("Tool-Method"), "http://saarbar"+r.Header.Get("Tool-Path"), nil)
		inner.Header.Set("Authorization", r.Header.Get("Authorization"))
		api.ServeHTTP(w, OnBehalfOf(inner, r))
	})
}

// throughATool has a tool make a request to the API, the tool being called with a bearer,
// or by the session of whoever the signer is set to.
func throughATool(t *testing.T, ts *httptest.Server, bearer, method, path string) (int, string) {
	t.Helper()
	res, body := sendAs(t, "POST", ts.URL+"/mcp", bearer, "{}", map[string]string{"Tool-Method": method, "Tool-Path": path})
	return res.StatusCode, body
}

// publicWithNoToken serves isolation's projects on a public listener whose main one, on a
// loopback address, has no token.
func publicWithNoToken(t *testing.T) isolated {
	t.Helper()
	w := isolation(t)
	w.ts = w.who.serve(t, &Server{Store: w.store, Trigger: &trigger{}, DefaultPeriod: time.Hour, Timezone: "UTC",
		Owners: []string{owner}, MCP: toolCalls, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Integrations: []Integration{{Name: "agent", Token: "integration-token-of-the-agent-x",
			Routes: []string{"POST /mcp", "GET /v1/vulns"}, Projects: []string{"databridge"}}}})
	w.who.user = nil
	return w
}

// A main listener with no token lets in whoever is on the machine as its owner.  That says
// nothing of who comes by the public address: their tools are theirs, not an owner's.
func TestAToolOnThePublicAddressIsNeverTheOwnerForWantOfAToken(t *testing.T) {
	w := publicWithNoToken(t)
	const eve = "eve@example.org"
	if _, err := w.store.AddUser(eve, owner); err != nil {
		t.Fatal(err)
	}
	check := func(how, login, via, bearer string) {
		t.Helper()
		var me meAnswer
		code, body := throughATool(t, w.ts, bearer, "GET", "/v1/me")
		if code != http.StatusOK || json.Unmarshal([]byte(body), &me) != nil || me.Owner || me.Admin ||
			me.Login != login || me.Via != via {
			t.Errorf("%s: /v1/me = %d: %s", how, code, body)
		}
	}
	made := personalFor(t, w.store, eve)
	check("eve's token", eve, viaToken, made)
	if code, body := throughATool(t, w.ts, made, "GET", "/v1/vulns"); code != http.StatusOK || strings.Contains(body, `"shop"`) ||
		strings.Contains(body, "secret-app") {
		t.Errorf("someone of no project reads the branches = %d: %s", code, body)
	}
	// A browser's session, with no token at all, is its person too.
	w.who.user = as(eve)
	check("eve's session", eve, viaSession, "")
	w.who.user = nil
	if code, body := throughATool(t, w.ts, "", "GET", "/v1/me"); code != http.StatusUnauthorized {
		t.Errorf("no credential = %d: %s", code, body)
	}
}

// An integration's tools are held to the integration's own routes and projects.
func TestAnIntegrationsToolsKeepToItsRoutes(t *testing.T) {
	w := publicWithNoToken(t)
	const bearer = "integration-token-of-the-agent-x"
	if code, body := throughATool(t, w.ts, bearer, "GET", "/v1/vulns"); code != http.StatusOK ||
		!strings.Contains(body, `"shop"`) || strings.Contains(body, "secret-app") {
		t.Errorf("a route of its own = %d: %s", code, body)
	}
	if code, body := throughATool(t, w.ts, bearer, "GET", "/v1/threats"); code != http.StatusUnauthorized {
		t.Errorf("another route = %d: %s", code, body)
	}
}

// A call made in-process with nothing saying who it is for is refused, whatever the
// listeners are configured with, even one that carries a token.
func TestAToolCallForNoOneIsRefused(t *testing.T) {
	w := isolation(t)
	for _, main := range []string{"", token} {
		srv := &Server{Store: w.store, Token: main, Owners: []string{owner}, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
		for _, bearer := range []string{"", token, personalFor(t, w.store, owner)} {
			r := httptest.NewRequest("GET", "http://saarbar/v1/vulns", nil)
			r.Header.Set("Authorization", "Bearer "+bearer)
			rec := httptest.NewRecorder()
			srv.calls().ServeHTTP(rec, r)
			if rec.Code != http.StatusUnauthorized {
				t.Errorf("token %q, bearer %q = %d: %s", main, bearer, rec.Code, rec.Body)
			}
		}
	}
}

// No route answers a caller more through a tool than it does directly, with a main token or
// with none.
func TestAToolReadsNoMoreThanItsCaller(t *testing.T) {
	for _, main := range []string{"", token} {
		w := isolation(t)
		w.ts = w.who.serve(t, &Server{Store: w.store, Trigger: &trigger{}, DefaultPeriod: time.Hour, Timezone: "UTC",
			Token: main, Owners: []string{owner}, MCP: toolCalls, Build: func() (string, error) { return "test", nil },
			Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
		w.who.user = nil
		const nobody, admin = "nobody@example.org", "admin@example.org"
		for _, login := range []string{nobody, admin} {
			if _, err := w.store.AddUser(login, owner); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := w.store.SetAdmin(admin, true, owner); err != nil {
			t.Fatal(err)
		}
		named := strings.NewReplacer("{repository}", "secret-app", "{branch}", "main", "{slug}", "acme",
			"{id}", "1", "{name}", "x", "{ecosystem}", "npm")
		for _, login := range []string{nobody, reader, projAdmn, admin} {
			bearer := personalFor(t, w.store, login)
			for _, g := range apiRoutes {
				for _, route := range g.Routes {
					// The metrics are no part of the public address, and no tool reads them.
					if route.Method() != "GET" || route.Path() == "/metrics" {
						continue
					}
					path := named.Replace(route.Path())
					res, direct := sendAs(t, "GET", w.ts.URL+path, bearer, "", nil)
					code, body := throughATool(t, w.ts, bearer, "GET", path)
					if code != res.StatusCode {
						t.Errorf("token %q, %s: GET %s = %d through a tool, %d directly", main, login, path, code, res.StatusCode)
					}
					if login != admin && strings.Contains(body, "secretlib") && !strings.Contains(direct, "secretlib") {
						t.Errorf("token %q, %s: GET %s shows another project's through a tool", main, login, path)
					}
				}
			}
		}
	}
}
