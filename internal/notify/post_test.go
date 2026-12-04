package notify

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestReadAddress(t *testing.T) {
	for _, c := range []struct {
		raw      string
		fragment bool
		address  string
		problem  string
	}{
		{"  https://example.org/hook ", false, "https://example.org/hook", ""},
		{"https://example.org/hook#part", true, "https://example.org/hook#part", ""},
		{"   ", false, "", "is empty"},
		{"https://example.org/a b", false, "", "holds a blank, a control character, a backslash or a fragment"},
		{"https://example.org/hook#part", false, "", "holds a blank, a control character, a backslash or a fragment"},
		{`https://example.org\hook`, true, "", "holds a blank, a control character or a backslash"},
		{"https://[", false, "", "does not parse"},
	} {
		address, u, problem := readAddress(c.raw, c.fragment)
		if address != c.address || problem != c.problem || (u == nil) != (c.problem != "") {
			t.Errorf("readAddress(%q, %v) = %q, %v, %q", c.raw, c.fragment, address, u, problem)
		}
	}
}

// A redirect is not followed, so the message goes nowhere the address does not say.
func TestPostFollowsNoRedirect(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/elsewhere" {
			t.Error("the redirect was followed")
		}
		http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
	}))
	defer ts.Close()
	res, err := post(context.Background(), postingClient(), ts.URL, "the label", []byte(`{}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusTemporaryRedirect {
		t.Errorf("status = %d", res.StatusCode)
	}
}

func TestPostSendsItsHeaders(t *testing.T) {
	var got http.Header
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = r.Header }))
	defer ts.Close()
	res, err := post(context.Background(), postingClient(), ts.URL, "the label", []byte(`{}`),
		http.Header{"X-Saarbar-Event": {"check"}})
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if got.Get("Content-Type") != "application/json; charset=utf-8" || got.Get("X-Saarbar-Event") != "check" {
		t.Errorf("headers = %v", got)
	}
}

// What fails names the label and keeps the endpoint out, as it holds the target's secrets.
func TestPostKeepsTheEndpointOutOfItsErrors(t *testing.T) {
	ts := httptest.NewServer(http.NotFoundHandler())
	endpoint := ts.URL + "/hook?token=kept-out"
	ts.Close()
	for _, address := range []string{endpoint, "http://[/hook?token=kept-out"} {
		res, err := post(context.Background(), postingClient(), address, "the label", []byte(`{}`), nil)
		if err == nil {
			res.Body.Close()
			t.Fatalf("no error from %s", address)
		}
		if strings.Contains(err.Error(), "kept-out") || !strings.Contains(err.Error(), "posting to the label") {
			t.Errorf("err = %v", err)
		}
	}
}
