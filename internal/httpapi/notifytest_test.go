package httpapi

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/notify"
	"github.com/canarytech-io/saarbar/internal/store"
)

// sentTo records what a transport was asked to send, and to whom.
type sentTo struct{ to, subject, text, kind string }

type mailbox struct{ sent []sentTo }

func (r *mailbox) Send(_ context.Context, to string, m notify.Message) error {
	r.sent = append(r.sent, sentTo{to, m.Subject, m.Text, m.Event.Kind})
	return nil
}

// A branch's target is sent a test on request, which says it is one and names the branch;
// a target the branch does not notify, or a server that sends nothing, answers so.
func TestATargetIsSentATest(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	seed(t, s, "acme-api", "https://git.example.org/acme/api", "main")
	b := mustBranch(t, s, "acme-api", "main")
	if err := s.SetTargets(b.ID, store.MediumEmail, []string{"sec@example.org"}); err != nil {
		t.Fatal(err)
	}
	mail := &mailbox{}
	srv := &Server{Store: s, Token: token, DefaultPeriod: time.Hour, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Notifier: &notify.Notifier{Store: s, Transports: map[string]notify.Transport{store.MediumEmail: mail},
			BaseURL: "https://saarbar.example.org", Log: slog.New(slog.NewTextHandler(io.Discard, nil))}}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	path := ts.URL + "/v1/vulns/acme-api/main/notify/test"
	if res, body := send(t, "POST", path, token, `{"medium": "email", "address": "sec@example.org"}`); res.StatusCode != http.StatusOK {
		t.Fatalf("test = %d: %s", res.StatusCode, body)
	}
	if len(mail.sent) != 1 {
		t.Fatalf("sent %d messages", len(mail.sent))
	}
	got := mail.sent[0]
	if got.to != "sec@example.org" || got.kind != "test" || !strings.Contains(got.subject, "acme-api (main)") ||
		!strings.Contains(got.text, "https://saarbar.example.org/dashboard/acme-api/main") {
		t.Errorf("sent %+v", got)
	}
	if res, _ := send(t, "POST", path, token, `{"medium": "email", "address": "nobody@example.org"}`); res.StatusCode != http.StatusNotFound {
		t.Errorf("a target not notified = %d, want 404", res.StatusCode)
	}
	if res, _ := send(t, "POST", path, token, `{"medium": "google_chat", "id": 1}`); res.StatusCode != http.StatusNotFound {
		t.Errorf("a target of another medium = %d, want 404", res.StatusCode)
	}

	// The test server of the other tests sends nothing.
	plain, _, _ := setup(t)
	if res, _ := send(t, "POST", plain.URL+"/v1/vulns/acme-api/main/notify/test", token, `{"medium": "email", "address": "x@example.org"}`); res.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("a server sending nothing = %d, want 503", res.StatusCode)
	}
}
