package httpapi

import (
	"net/http"
	"net/netip"
	"testing"
)

// The policy is spelled out here rather than read from the constant, so that a change to it
// is a change to this test too.
const wantPolicy = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; " +
	"connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"

func assertSecurityHeaders(t *testing.T, name string, res *http.Response, public bool) {
	t.Helper()
	for header, want := range map[string]string{
		"Content-Security-Policy": wantPolicy,
		"X-Content-Type-Options":  "nosniff",
		"X-Frame-Options":         "DENY",
		"Referrer-Policy":         "strict-origin-when-cross-origin",
	} {
		if got := res.Header.Get(header); got != want {
			t.Errorf("%s: %s = %q, want %q", name, header, got, want)
		}
	}
	want := ""
	if public {
		want = "max-age=31536000"
	}
	if got := res.Header.Get("Strict-Transport-Security"); got != want {
		t.Errorf("%s: Strict-Transport-Security = %q, want %q", name, got, want)
	}
}

func TestTheMainListenerSetsTheSecurityHeaders(t *testing.T) {
	ts, _, _ := setup(t)
	for _, path := range []string{"/dashboard", "/v1/vulns", "/static/app.js", "/healthz"} {
		res, _ := send(t, "GET", ts.URL+path, token, "")
		if res.StatusCode != http.StatusOK {
			t.Errorf("%s = %d", path, res.StatusCode)
		}
		assertSecurityHeaders(t, path, res, false)
	}
	// A refusal and a missing page carry them as an answer does.
	res, _ := send(t, "GET", ts.URL+"/v1/vulns", "not the token", "")
	if res.StatusCode != http.StatusUnauthorized {
		t.Errorf("a wrong token = %d, want 401", res.StatusCode)
	}
	assertSecurityHeaders(t, "a wrong token", res, false)
	res, _ = send(t, "GET", ts.URL+"/nowhere", token, "")
	if res.StatusCode != http.StatusNotFound {
		t.Errorf("a missing page = %d, want 404", res.StatusCode)
	}
	assertSecurityHeaders(t, "a missing page", res, false)
}

func publicGet(t *testing.T, url, forwarded string) *http.Response {
	t.Helper()
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		t.Fatal(err)
	}
	if forwarded != "" {
		req.Header.Set("X-Forwarded-For", forwarded)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	return res
}

func TestThePublicListenerSetsTheSecurityHeaders(t *testing.T) {
	server := newPublic(t).server
	for path, want := range map[string]int{
		"/login":         http.StatusOK,
		"/healthz":       http.StatusOK,
		"/static/app.js": http.StatusOK,
		"/v1/vulns":      http.StatusUnauthorized,
	} {
		res := publicGet(t, server.URL+path, "198.51.100.7")
		if res.StatusCode != want {
			t.Errorf("%s = %d, want %d", path, res.StatusCode, want)
		}
		assertSecurityHeaders(t, path, res, true)
	}
}

// The proxy check answers before anything else on the listener, so these two are what a
// wrapper inside it would miss.
func TestTheProxyChecksRefusalsCarryTheSecurityHeaders(t *testing.T) {
	res := publicGet(t, newPublic(t).server.URL+"/login", "")
	if res.StatusCode != http.StatusBadRequest {
		t.Errorf("no client address = %d, want 400", res.StatusCode)
	}
	assertSecurityHeaders(t, "no client address", res, true)

	res = publicGet(t, newPublic(t, netip.MustParsePrefix("192.0.2.0/24")).server.URL+"/login", "198.51.100.7")
	if res.StatusCode != http.StatusForbidden {
		t.Errorf("not from the proxy = %d, want 403", res.StatusCode)
	}
	assertSecurityHeaders(t, "not from the proxy", res, true)
}
