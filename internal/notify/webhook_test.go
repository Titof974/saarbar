package notify

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/canarytech-io/saarbar/internal/fetch"
	"github.com/canarytech-io/saarbar/internal/store"
)

func TestOnlyAnAllowedHostIsAWebhook(t *testing.T) {
	hosts := []string{"hooks.example.org"}
	got, err := ParseWebhook(" HTTPS://Hooks.Example.org/in/abc?token=s3cret ", hosts)
	if err != nil || got != "https://hooks.example.org/in/abc?token=s3cret" {
		t.Errorf("got %q, %v", got, err)
	}
	for _, bad := range []string{"", "http://hooks.example.org/in", "https://other.example.org/in",
		"https://user:pw@hooks.example.org/in", "https://hooks.example.org/in#x",
		"https://hooks.example.org.evil.example/in", "https://hooks.example.org/a b"} {
		if _, err := ParseWebhook(bad, hosts); err == nil {
			t.Errorf("accepted %q", bad)
		} else if strings.Contains(err.Error(), "s3cret") {
			t.Errorf("the error quotes the URL: %v", err)
		}
	}
	if _, err := ParseWebhook("https://hooks.example.org/in", nil); err == nil ||
		!strings.Contains(err.Error(), "webhooks.hosts") {
		t.Errorf("no host allowed: %v", err)
	}
	if l := webhookLabel("https://hooks.example.org/in/abc?token=s3cret"); strings.Contains(l, "s3cr") || !strings.HasPrefix(l, "hooks.example.org") {
		t.Errorf("label %q", l)
	}
}

func TestAWebhookReceivesTheEventSigned(t *testing.T) {
	type received struct {
		header http.Header
		body   []byte
	}
	got := make(chan received, 1)
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got <- received{r.Header.Clone(), body}
	}))
	defer ts.Close()
	hook := NewWebhook([]string{"127.0.0.1"}, "shared-secret")
	hook.client = ts.Client()
	n, s, b := setup(t, &fake{}, "a@example.org")
	n.Transports[store.MediumWebhook] = hook
	s.AddTarget(b.ID, store.MediumWebhook, ts.URL+"/hook?token=s3cret")
	c := check(t, s, b, appeared...)
	if err := n.Notify(context.Background(), c, b, appeared); err != nil {
		t.Fatal(err)
	}
	r := <-got
	if r.header.Get("X-Saarbar-Event") != "check" || r.header.Get("X-Saarbar-Signature") != Sign("shared-secret", r.body) {
		t.Errorf("headers = %v", r.header)
	}
	var p struct {
		Subject string `json:"subject"`
		Event   Event  `json:"event"`
	}
	if err := json.Unmarshal(r.body, &p); err != nil {
		t.Fatal(err)
	}
	e := p.Event
	if e.Kind != "check" || e.Repository != "acme-api" || e.Branch != "main" || e.Check == nil ||
		len(e.Findings) != 2 || e.Findings[0].Severity != store.SeverityCritical ||
		!strings.HasPrefix(e.URL, "https://saarbar.example.org/dashboard/acme-api/main") ||
		!strings.Contains(p.Subject, "1 critical, 1 high") {
		t.Errorf("payload = %+v", p)
	}

	// A refused answer is the delivery's failure, naming the host but not the URL.
	ts.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusForbidden)
	})
	err := hook.Send(context.Background(), ts.URL+"/hook?token=s3cret", Message{Event: Event{Kind: "check"}})
	if err == nil || !strings.Contains(err.Error(), "403") || strings.Contains(err.Error(), "s3cret") {
		t.Errorf("err = %v", err)
	}
}

// The hosts and the secret are read as they are at each delivery, when the settings page
// keeps them: a host no longer allowed is refused, a secret changed signs from then on.
func TestAWebhookFollowsTheSettings(t *testing.T) {
	got := make(chan http.Header, 1)
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- r.Header.Clone()
	}))
	defer ts.Close()
	hosts, secret := []string{"127.0.0.1"}, "first-secret"
	hook := NewWebhook(nil, "")
	hook.Current = func() ([]string, string, bool, error) { return hosts, secret, false, nil }
	hook.client = ts.Client()
	m := Message{Event: Event{Kind: "test"}}
	if err := hook.Send(context.Background(), ts.URL+"/in", m); err != nil {
		t.Fatal(err)
	}
	if h := <-got; h.Get("X-Saarbar-Signature") == "" {
		t.Errorf("unsigned: %v", h)
	}
	secret = ""
	if err := hook.Send(context.Background(), ts.URL+"/in", m); err != nil {
		t.Fatal(err)
	}
	if h := <-got; h.Get("X-Saarbar-Signature") != "" {
		t.Errorf("signed with no secret: %v", h)
	}
	hosts = []string{"hooks.example.org"}
	if err := hook.Send(context.Background(), ts.URL+"/in", m); err == nil {
		t.Error("a host no longer allowed was posted to")
	}
	hook.Current = func() ([]string, string, bool, error) {
		return nil, "", false, errors.New("the settings cannot be read")
	}
	if err := hook.Send(context.Background(), ts.URL+"/in", m); err == nil {
		t.Error("posted without reading the settings")
	}
}

// Hosts the settings page set are posted to outside this network only, whatever a host's
// name resolves to; config.yaml's may lead inside, as its author chose.
func TestAWebhookTheSettingsSetPostsOutsideOnly(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer ts.Close()
	hook := NewWebhook(nil, "")
	m := Message{Event: Event{Kind: "test"}}
	hook.Current = func() ([]string, string, bool, error) { return []string{"127.0.0.1"}, "", true, nil }
	err := hook.Send(context.Background(), ts.URL+"/in?token=s3cret", m)
	if !errors.Is(err, fetch.ErrInside) || strings.Contains(err.Error(), "s3cret") {
		t.Errorf("a page's host inside = %v, want ErrInside", err)
	}
	hook.Current = func() ([]string, string, bool, error) { return []string{"127.0.0.1"}, "", false, nil }
	hook.client = ts.Client()
	if err := hook.Send(context.Background(), ts.URL+"/in", m); err != nil {
		t.Errorf("config.yaml's host inside = %v", err)
	}
}
