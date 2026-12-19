package fetch

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

// A manifest of a repository names where the scanner asks for its packages, so the scanner
// is led to nothing inside, by the manifest's address or by a redirect from it, but for what
// whoever runs the server names.
func TestTheScannerIsLedNowhereInside(t *testing.T) {
	inside := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer inside.Close()
	address := inside.Listener.Addr().String()
	get := func(env map[string]string) error {
		res, err := (&http.Client{Transport: ScannerTransport(func(k string) string { return env[k] })}).Get(inside.URL)
		if err == nil {
			res.Body.Close()
		}
		return err
	}
	if err := get(nil); !errors.Is(err, ErrInside) {
		t.Errorf("an address inside = %v", err)
	}
	for _, env := range []map[string]string{
		{"SAARBAR_SCANNER_INSIDE": "nexus.example.org:443, " + address},
		{"HTTPS_PROXY": "http://" + address}, {"http_proxy": address},
	} {
		if err := get(env); err != nil {
			t.Errorf("with %v = %v", env, err)
		}
	}
	if err := get(map[string]string{"SAARBAR_SCANNER_INSIDE": "nexus.example.org:443"}); !errors.Is(err, ErrInside) {
		t.Errorf("an address not named = %v", err)
	}
}

func TestAProxysAddress(t *testing.T) {
	for given, want := range map[string]string{"": "", "http://proxy.example.org": "proxy.example.org:80",
		"https://proxy.example.org": "proxy.example.org:443", "proxy.example.org:3128": "proxy.example.org:3128",
		"socks5://proxy.example.org": "proxy.example.org:1080", "http://[::1]:8080": "[::1]:8080", "http://%zz": ""} {
		if got := proxyAddress(given); got != want {
			t.Errorf("proxyAddress(%q) = %q, want %q", given, got, want)
		}
	}
}
