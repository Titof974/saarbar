package httpapi

import (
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

func TestLoopbackName(t *testing.T) {
	for host, want := range map[string]bool{
		"localhost":             true,
		"localhost:8080":        true,
		"LOCALHOST.":            true,
		"app.localhost:8080":    true,
		"127.0.0.1":             true,
		"127.0.0.1:8080":        true,
		"127.1.2.3:8080":        true,
		"[::1]:8080":            true,
		"[::ffff:127.0.0.1]":    true,
		"":                      false,
		"example.com":           false,
		"example.com:8080":      false,
		"localhost.example.com": false,
		"evil-localhost":        false,
		"127.0.0.1.nip.io":      false,
		"0.0.0.0:8080":          false,
		"192.0.2.1:8080":        false,
		"[2001:db8::1]:8080":    false,
	} {
		if got := loopbackName(host); got != want {
			t.Errorf("loopbackName(%q) = %v, want %v", host, got, want)
		}
	}
}

// A server with no token lets in whoever reaches it as its owner, so it answers only what is
// addressed to the loopback: a page that points a name of its own at 127.0.0.1 still sends
// that name, and is refused.  A server with a token is not bound to its name.
func TestAServerWithNoTokenAnswersOnlyAtItsLoopbackName(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	seed(t, s, "acme-api", "https://git.example.org/acme/api", "main")
	serve := func(token string) *httptest.Server {
		srv := &Server{Store: s, Trigger: &trigger{}, Token: token, DefaultPeriod: time.Hour,
			Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
		ts := httptest.NewServer(srv.Handler())
		t.Cleanup(ts.Close)
		return ts
	}
	get := func(ts *httptest.Server, host, bearer, path string) (int, string) {
		t.Helper()
		req, err := http.NewRequest("GET", ts.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		body, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(body)
	}

	open := serve("")
	for _, host := range []string{"127.0.0.1:8080", "localhost:8080", "[::1]:8080", "saarbar.localhost"} {
		if code, body := get(open, host, "", "/v1/vulns"); code != http.StatusOK {
			t.Errorf("open, Host %s: %d %s", host, code, body)
		}
	}
	for _, host := range []string{"attacker.example.com", "attacker.example.com:8080", "192.0.2.1:8080"} {
		code, body := get(open, host, "", "/v1/vulns")
		if code != http.StatusMisdirectedRequest || !strings.Contains(body, "loopback") {
			t.Errorf("open, Host %s: %d %s", host, code, body)
		}
		// Not even the liveness probe: it says which version runs.
		if code, _ := get(open, host, "", "/healthz"); code != http.StatusMisdirectedRequest {
			t.Errorf("open, Host %s, /healthz: %d", host, code)
		}
	}

	guarded := serve(token)
	if code, _ := get(guarded, "saarbar.example.com", token, "/v1/vulns"); code != http.StatusOK {
		t.Errorf("with a token, under another name: %d", code)
	}
	if code, _ := get(guarded, "saarbar.example.com", "", "/v1/vulns"); code != http.StatusUnauthorized {
		t.Errorf("with a token, none sent: %d", code)
	}
}
