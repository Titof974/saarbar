package fetch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A failed GET tells a site turning a program away from a page that is not there: only
// the first may be let in through a browser.
func TestRefusedTellsATurnedAwayRequestFromAMissingPage(t *testing.T) {
	status := func(code int) error {
		return &StatusError{Address: "https://example.org/", Status: fmt.Sprint(code), Code: code}
	}
	for err, want := range map[error]bool{
		nil:                      false,
		status(401):              true,
		status(403):              true,
		status(429):              true,
		status(503):              true,
		status(522):              true,
		status(404):              false,
		status(410):              false,
		status(500):              false,
		ErrInside:                false,
		context.Canceled:         false,
		context.DeadlineExceeded: false,
		errors.New("stream error: stream ID 3; INTERNAL_ERROR; received from peer"): true,
	} {
		if got := Refused(err); got != want {
			t.Errorf("Refused(%v) = %v, want %v", err, got, want)
		}
	}
	var se *StatusError
	if _, err := Read(context.Background(), http.DefaultClient, "http://127.0.0.1:1/", 10); errors.As(err, &se) {
		t.Error("a connection refused reads as a status")
	}
}

// The browser service is asked for the address, and answers the page's bytes, bounded, or
// why it could not.
func TestTheBrowserReadsAPage(t *testing.T) {
	var asked string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct{ URL string }
		json.NewDecoder(r.Body).Decode(&body)
		asked = r.Method + " " + r.URL.Path + " " + body.URL
		if strings.Contains(body.URL, "inside") {
			w.WriteHeader(http.StatusUnprocessableEntity)
			w.Write([]byte("inside is an address of this network or of this machine\n"))
			return
		}
		w.Write([]byte("<rss>0123456789</rss>"))
	}))
	defer ts.Close()
	b := &Browser{URL: ts.URL + "/", HTTP: ts.Client()}
	got, err := b.Read(context.Background(), "https://example.org/feed", 10)
	if err != nil || string(got) != "<rss>01234" || asked != "POST /fetch https://example.org/feed" {
		t.Errorf("read %q, %v; asked %q", got, err, asked)
	}
	if _, err := b.Read(context.Background(), "http://inside/", 1<<10); err == nil ||
		!strings.Contains(err.Error(), "422") || !strings.Contains(err.Error(), "this network") {
		t.Errorf("a refusal = %v", err)
	}
	cut := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "100")
		w.Write([]byte("<rss>"))
	}))
	defer cut.Close()
	if _, err := (&Browser{URL: cut.URL, HTTP: cut.Client()}).Read(context.Background(), "https://example.org/", 1<<10); err == nil {
		t.Error("a page cut short was read")
	}
	ts.Close()
	if _, err := b.Read(context.Background(), "https://example.org/", 10); err == nil || !strings.Contains(err.Error(), "the browser") {
		t.Errorf("a service gone = %v", err)
	}
	if _, err := (&Browser{URL: "http://a b", HTTP: http.DefaultClient}).Read(context.Background(), "x", 1); err == nil {
		t.Error("an address that is none was asked")
	}
}
