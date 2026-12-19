package httpapi

import (
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"
)

// No change is let through a tool that its caller could not make directly, whoever they are.
// Each route is asked directly first, so that what a tool is let do is never the first's
// doing.
func TestAToolChangesNoMoreThanItsCaller(t *testing.T) {
	refused := func(code int) bool {
		return code == http.StatusUnauthorized || code == http.StatusForbidden || code == http.StatusNotFound
	}
	const nobody = "nobody@example.org"
	for _, main := range []string{"", token} {
		for _, login := range []string{"", nobody, reader, projAdmn} {
			w := isolation(t)
			w.ts = w.who.serve(t, &Server{Store: w.store, Trigger: &trigger{}, DefaultPeriod: time.Hour, Timezone: "UTC",
				Token: main, Owners: []string{owner}, MCP: toolCalls, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
			w.who.user = nil
			if _, err := w.store.AddUser(nobody, owner); err != nil {
				t.Fatal(err)
			}
			named := strings.NewReplacer("{repository}", "secret-app", "{branch}", "main", "{slug}", "acme",
				"{id}", "1", "{name}", "x", "{login}", reader, "{ecosystem}", "npm")
			bearer := ""
			if login != "" {
				bearer = personalFor(t, w.store, login)
			}
			asked := 0
			for _, g := range apiRoutes {
				for _, route := range g.Routes {
					// The caller's own tokens are theirs to remove, the one in use among them.
					if route.Method() == "GET" || route.Path() == "/mcp" || strings.HasPrefix(route.Path(), "/v1/me/") {
						continue
					}
					path := named.Replace(route.Path())
					res, _ := sendAs(t, route.Method(), w.ts.URL+path, bearer, "", nil)
					code, body := throughATool(t, w.ts, bearer, route.Method(), path)
					if refused(res.StatusCode) && !refused(code) {
						t.Errorf("token %q, %q: %s %s = %d through a tool, %d directly: %s",
							main, login, route.Method(), path, code, res.StatusCode, body)
					}
					asked++
				}
			}
			if asked < 40 {
				t.Errorf("%d routes were asked: the list is not the API's", asked)
			}
		}
	}
}
