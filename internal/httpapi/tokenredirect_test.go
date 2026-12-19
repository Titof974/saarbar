package httpapi

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// Taking the token out of an address leads back to this server, whatever the path: a browser
// reads one that starts with two slashes as another site's.
func TestTakingTheTokenOutLeadsNowhereElse(t *testing.T) {
	for given, want := range map[string]string{
		"/dashboard?token=x&project=shop": "/dashboard?project=shop",
		"//evil.example/a?token=x":        "/dashboard",
		"/%5Cevil.example?token=x":        "/%5Cevil.example",
	} {
		r := httptest.NewRequest("GET", "http://saarbar.example.org/", nil)
		var err error
		if r.URL, err = r.URL.Parse("http://saarbar.example.org" + given); err != nil {
			t.Fatal(err)
		}
		r.URL.Scheme, r.URL.Host = "", ""
		rec := httptest.NewRecorder()
		storeToken(rec, r, "x")
		if got := rec.Header().Get("Location"); rec.Code != http.StatusFound || got != want {
			t.Errorf("%s leads to %q (%d), want %q", given, got, rec.Code, want)
		}
	}
}
