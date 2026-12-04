package fetch

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/canarytech-io/saarbar/internal/logging"
)

func TestGetNamesTheServerAndSendsTheHeaders(t *testing.T) {
	var got http.Header
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header
		w.WriteHeader(http.StatusTeapot)
	}))
	defer ts.Close()
	// A caller's User-Agent gives way to the server's own name.
	res, err := Get(context.Background(), ts.Client(), ts.URL, http.Header{
		"Accept": {"application/json"}, "User-Agent": {"someone else"}})
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusTeapot {
		t.Errorf("status = %d: Get should answer whatever the status is", res.StatusCode)
	}
	if got.Get("User-Agent") != "saarbar/"+logging.Version || got.Get("Accept") != "application/json" {
		t.Errorf("headers = %v", got)
	}
}

func TestReadStopsAtItsLimit(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("0123456789"))
	}))
	defer ts.Close()
	body, err := Read(context.Background(), ts.Client(), ts.URL, 4)
	if err != nil || string(body) != "0123" {
		t.Errorf("Read = %q, %v", body, err)
	}
}

func TestReadRefusesAnyStatusButOK(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "gone", http.StatusGone)
	}))
	defer ts.Close()
	body, err := Read(context.Background(), ts.Client(), ts.URL+"/feed", 1<<10)
	if err == nil || body != nil || !strings.Contains(err.Error(), ts.URL+"/feed") ||
		!strings.Contains(err.Error(), "410") {
		t.Errorf("Read = %q, %v", body, err)
	}
}

func TestReadFailsOnAnAddressNoRequestCanBeMadeOf(t *testing.T) {
	if _, err := Read(context.Background(), http.DefaultClient, "http://[", 1); err == nil {
		t.Error("no error")
	}
}

func TestWithoutAddress(t *testing.T) {
	ts := httptest.NewServer(http.NotFoundHandler())
	address := ts.URL + "/search?key=kept-out"
	ts.Close() // so that the request fails with the address in its error
	res, err := Get(context.Background(), http.DefaultClient, address, nil)
	if err == nil {
		res.Body.Close()
		t.Fatal("no error from a closed server")
	}
	if !strings.Contains(err.Error(), "kept-out") {
		t.Fatalf("the error does not hold the address, so this shows nothing: %v", err)
	}
	if got := WithoutAddress(err); strings.Contains(got.Error(), "kept-out") {
		t.Errorf("WithoutAddress = %v", got)
	}
	plain := errors.New("no address here")
	if got := WithoutAddress(plain); got != plain {
		t.Errorf("WithoutAddress changed another error: %v", got)
	}
}
