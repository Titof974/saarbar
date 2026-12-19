package httpapi

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strconv"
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

// testable is a server that sends what it is asked to mail, its branches notifying the
// addresses given.
func testable(t *testing.T, mail notify.Transport, branches map[string][]string) (*httptest.Server, *store.Store) {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	for branch, addresses := range branches {
		seed(t, s, "acme-api", "https://git.example.org/acme/api", branch)
		if err := s.SetTargets(mustBranch(t, s, "acme-api", branch).ID, store.MediumEmail, addresses); err != nil {
			t.Fatal(err)
		}
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	transports := map[string]notify.Transport{}
	if mail != nil {
		transports[store.MediumEmail] = mail
	}
	srv := &Server{Store: s, Token: token, DefaultPeriod: time.Hour, Log: log,
		Notifier: &notify.Notifier{Store: s, Transports: transports, Log: log}}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, s
}

// A target is sent one test a minute, whichever branch asks and however its address is
// written, so that no one floods it from here; each test sent is in the audit log.
func TestATargetIsSentOneTestAMinute(t *testing.T) {
	mail := &mailbox{}
	ts, s := testable(t, mail, map[string][]string{"main": {"sec@example.org", "ops@example.org"}, "dev": {"SEC@example.org", "sec@example.org"}})
	ask := func(branch, address string) *http.Response {
		t.Helper()
		res, _ := send(t, "POST", ts.URL+"/v1/vulns/acme-api/"+branch+"/notify/test", token,
			`{"medium": "email", "address": "`+address+`"}`)
		return res
	}
	if res := ask("main", "sec@example.org"); res.StatusCode != http.StatusOK {
		t.Fatalf("the first = %d", res.StatusCode)
	}
	for _, c := range [][2]string{{"main", "sec@example.org"}, {"dev", "sec@example.org"}, {"dev", "SEC@example.org"}} {
		res := ask(c[0], c[1])
		if after, err := strconv.Atoi(res.Header.Get("Retry-After")); res.StatusCode != http.StatusTooManyRequests || err != nil || after < 1 || after > 60 {
			t.Errorf("%s of %s again = %d, Retry-After %q", c[1], c[0], res.StatusCode, res.Header.Get("Retry-After"))
		}
	}
	if len(mail.sent) != 1 {
		t.Errorf("sent %d messages, want 1", len(mail.sent))
	}
	if res := ask("main", "ops@example.org"); res.StatusCode != http.StatusOK {
		t.Errorf("another target = %d", res.StatusCode)
	}
	events, err := s.AuditEvents(10)
	if err != nil {
		t.Fatal(err)
	}
	var told []string
	for _, e := range events {
		if e.Kind == store.AuditNotifications {
			told = append(told, e.Detail)
		}
	}
	slices.Sort(told)
	if want := []string{"sent acme-api/main's email target ops@example.org a test",
		"sent acme-api/main's email target sec@example.org a test"}; !slices.Equal(told, want) {
		t.Errorf("audited %q, want %q", told, want)
	}
}

// Where nothing could be sent, nothing counts: the answer stays why, not to wait.
func TestATestThatCannotBeSentIsNotCounted(t *testing.T) {
	ts, s := testable(t, nil, map[string][]string{"main": {"sec@example.org"}})
	for range 2 {
		if res, body := send(t, "POST", ts.URL+"/v1/vulns/acme-api/main/notify/test", token,
			`{"medium": "email", "address": "sec@example.org"}`); res.StatusCode != http.StatusConflict {
			t.Errorf("no transport = %d: %s", res.StatusCode, body)
		}
	}
	if events, _ := s.AuditEvents(10); len(events) != 0 {
		t.Errorf("audited %+v", events)
	}
}

// One caller has a few tests sent a minute, whatever the targets, and another caller has
// their own; what is past is forgotten.
func TestACallerHasAFewTestsSentAMinute(t *testing.T) {
	var l testLimit
	now := time.Now()
	for i := range testsPerCaller {
		if wait := l.take("ana", strconv.Itoa(i), now.Add(time.Duration(i)*time.Second)); wait != 0 {
			t.Fatalf("test %d waits %s", i, wait)
		}
	}
	if wait := l.take("ana", "one more", now.Add(20*time.Second)); wait != testEvery-20*time.Second {
		t.Errorf("one too many waits %s", wait)
	}
	if wait := l.take("bob", "one more", now.Add(20*time.Second)); wait != 0 {
		t.Errorf("another caller waits %s", wait)
	}
	if wait := l.take("ana", "again", now.Add(testEvery)); wait != 0 {
		t.Errorf("once the first is a minute old, waits %s", wait)
	}
	l.take("cid", "last", now.Add(time.Hour))
	if len(l.sent) != 1 {
		t.Errorf("keeps %d tests an hour later, want the last", len(l.sent))
	}
}
