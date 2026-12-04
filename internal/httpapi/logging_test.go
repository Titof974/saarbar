package httpapi

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/store"
)

// logged runs one request against a server logging into a buffer and returns the log.
func logged(t *testing.T, method, path string, authorized bool) string {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	seed(t, s, "p", "https://git.example.org/acme/p", "main")
	b, _ := s.FindBranch("p", "main")
	id, _ := s.QueueCheck(b.ID, store.TriggerSchedule)
	if err := s.CompleteCheck(id, store.Result{Revision: "abc",
		Findings: []store.Finding{{OSVID: "GHSA-1", Ecosystem: "npm", Package: "lodash",
			Version: "1", Severity: store.SeverityHigh, Summary: "a secret-looking summary"}}}); err != nil {
		t.Fatal(err)
	}

	var out strings.Builder
	srv := &Server{Store: s, Trigger: &trigger{}, Token: token, DefaultPeriod: time.Hour,
		Log: slog.New(slog.NewTextHandler(&out, nil))}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	req, err := http.NewRequest(method, ts.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if authorized {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := (&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	return out.String()
}

func TestLogsRequestAndStatus(t *testing.T) {
	out := logged(t, "GET", "/v1/vulns/p/main/checks/latest", true)
	for _, want := range []string{
		`msg=request`, `ip=127.0.0.1`, `method=GET`,
		`url=/v1/vulns/p/main/checks/latest`, `msg=response`, `status=200`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("log is missing %q:\n%s", want, out)
		}
	}
	// The reply carried the findings; none of it may reach the log.
	for _, forbidden := range []string{"a secret-looking summary", "GHSA-1", "lodash"} {
		if strings.Contains(out, forbidden) {
			t.Errorf("log carries the response body (%q):\n%s", forbidden, out)
		}
	}
}

func TestLogsErrorMessageWithStatus(t *testing.T) {
	out := logged(t, "GET", "/v1/vulns/nope/main/checks/latest", true)
	if !strings.Contains(out, "status=404") {
		t.Errorf("log is missing the status:\n%s", out)
	}
	if !strings.Contains(out, `error="no such repository or branch"`) {
		t.Errorf("log is missing the error message:\n%s", out)
	}
}

func TestLogsUnauthorized(t *testing.T) {
	out := logged(t, "GET", "/v1/vulns", false)
	if !strings.Contains(out, "status=401") {
		t.Errorf("log is missing the status:\n%s", out)
	}
	if !strings.Contains(out, "invalid or missing bearer token") {
		t.Errorf("log is missing the error message:\n%s", out)
	}
}

// The liveness probe runs on a timer and is logged at debug, so an info log carries
// nothing about it.
func TestDoesNotLogTheLivenessProbe(t *testing.T) {
	if out := logged(t, "GET", "/healthz", false); out != "" {
		t.Errorf("the probe was logged:\n%s", out)
	}
}

func TestLogsSuccessWithoutAnError(t *testing.T) {
	out := logged(t, "GET", "/v1/vulns", true)
	if !strings.Contains(out, "status=200") {
		t.Errorf("log is missing the status:\n%s", out)
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "msg=response") && strings.Contains(line, "error=") {
			t.Errorf("a successful response logged an error: %s", line)
		}
	}
}

func TestLogRedactsTheToken(t *testing.T) {
	out := logged(t, "GET", "/dashboard?token="+token, false)
	if strings.Contains(out, token) {
		t.Errorf("log carries the token:\n%s", out)
	}
	if !strings.Contains(out, "token=redacted") {
		t.Errorf("log is missing the redacted parameter:\n%s", out)
	}
	if !strings.Contains(out, "status=302") {
		t.Errorf("log is missing the status:\n%s", out)
	}
}

func TestLoggableURLRedactsTheSignInCallbacksCredentials(t *testing.T) {
	u, _ := url.Parse("/auth/google/callback?code=4/abc&state=xyz&scope=email")
	got := loggableURL(u)
	if strings.Contains(got, "abc") || strings.Contains(got, "xyz") || !strings.Contains(got, "scope=email") {
		t.Errorf("logged as %s", got)
	}
}
