package notify

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/maturity"
	"github.com/canarytech-io/saarbar/internal/store"
)

// policyRig is a notifier under the default policy, its evidence never good enough for HIGH
// unless the test lowers the bar, with the reviews it runs at a time of its choosing.
type policyRig struct {
	t      *testing.T
	f      *fake
	n      *Notifier
	s      *store.Store
	b      store.Branch
	policy *Policy
	// early is tomorrow at eight, an hour before the digest is due.
	early time.Time
}

func newPolicyRig(t *testing.T) *policyRig {
	f := &fake{}
	n, s, b := setup(t, f, "dev@example.org")
	policy := DefaultPolicy()
	policy.HighQuality = 100
	policy.EscalateAfter = 0
	n.Policy = &policy
	tomorrow := time.Now().UTC().Add(24 * time.Hour)
	return &policyRig{t: t, f: f, n: n, s: s, b: b, policy: &policy,
		early: time.Date(tomorrow.Year(), tomorrow.Month(), tomorrow.Day(), 8, 0, 0, 0, time.UTC)}
}

func (r *policyRig) review(at time.Time) {
	r.t.Helper()
	assessed, err := maturity.All(r.s, r.policy.HighQuality, at)
	if err != nil {
		r.t.Fatal(err)
	}
	if err := r.n.Review(context.Background(), at, assessed); err != nil {
		r.t.Fatal(err)
	}
}

// checked records a check of the branch and notifies what it reports as appeared.
func (r *policyRig) checked(appear []store.Finding, findings ...store.Finding) {
	r.t.Helper()
	c := check(r.t, r.s, r.b, findings...)
	if len(appear) > 0 {
		if err := r.n.Notify(context.Background(), c, r.b, appear); err != nil {
			r.t.Fatal(err)
		}
	}
}

func (r *policyRig) lastNotice() store.ThreatNotice {
	r.t.Helper()
	targets, _ := r.s.Targets(r.b.ID)
	ledger, err := r.s.Notices(targets[0].ID)
	if err != nil || len(ledger) == 0 {
		r.t.Fatalf("ledger = %+v (%v)", ledger, err)
	}
	return ledger[len(ledger)-1]
}

// suppressedBy is a finding the checkout's configuration suppresses, until a date when one
// is given.
func suppressedBy(f store.Finding, until string) store.Finding {
	f.IgnoreReason, f.IgnoreUntil = "not reachable", until
	f.Ignored = until == "" || until > time.Now().UTC().Format(time.DateOnly)
	return f
}

// A threat waiting for the digest that the next check suppresses is not sent in it.
func TestASuppressionWithdrawsTheDigestLine(t *testing.T) {
	r := newPolicyRig(t)
	r.checked(appeared[:1], appeared[0])
	r.checked(nil, suppressedBy(appeared[0], ""))
	r.review(r.early)
	r.review(r.early.Add(2 * time.Hour))
	if len(r.f.messages) != 0 {
		t.Fatalf("a suppressed threat was told: %+v", r.f.messages)
	}
	if last := r.lastNotice(); last.Kind != store.NoticeSuppressed || last.PreviousID == 0 {
		t.Errorf("last notice = %+v, want the suppression recorded after the digest line", last)
	}
}

// An alert on a threat the next check suppresses is resolved, so it is not escalated.
func TestASuppressionResolvesTheAlert(t *testing.T) {
	r := newPolicyRig(t)
	r.policy.HighQuality = 1
	r.checked(appeared[:1], appeared[0])
	if len(r.f.messages) != 1 {
		t.Fatalf("messages = %d, want the HIGH threat alerted", len(r.f.messages))
	}
	r.checked(nil, suppressedBy(appeared[0], ""))
	r.review(time.Now())
	open, err := r.s.Alerts(store.Everywhere, store.AlertQuery{States: []string{store.AlertOpen}})
	if err != nil || len(open) != 0 {
		t.Fatalf("open alerts = %+v (%v), want the suppressed one resolved", open, err)
	}
	r.policy.EscalateAfter = time.Hour
	r.review(time.Now().Add(2 * time.Hour))
	if len(r.f.messages) != 1 {
		t.Errorf("a suppressed threat was escalated: %+v", r.f.messages[1:])
	}
}

// A threat suppressed since the branch was first checked reaches the digest once its
// suppression lapses, though its maturity is the one the ledger recorded while it held.
func TestALapsedSuppressionReachesTheDigest(t *testing.T) {
	r := newPolicyRig(t)
	r.checked(nil, suppressedBy(appeared[0], ""))
	r.review(time.Now())
	if last := r.lastNotice(); last.Kind != store.NoticeSuppressed {
		t.Fatalf("last notice = %+v, want the suppression recorded", last)
	}
	lapsed := suppressedBy(appeared[0], "2020-01-01")
	r.checked([]store.Finding{lapsed}, lapsed)
	r.review(r.early)
	r.review(r.early.Add(2 * time.Hour))
	if len(r.f.messages) != 1 || !strings.Contains(r.f.messages[0].Subject, "digest, 1 threat") ||
		!strings.Contains(r.f.messages[0].Text, "GHSA-1") {
		t.Fatalf("messages = %+v, want the lapsed suppression in the digest", r.f.messages)
	}
}

// A threat waiting for the digest that the next check no longer finds is not sent in it.
func TestADigestLeavesOutWhatWasFixed(t *testing.T) {
	r := newPolicyRig(t)
	r.checked(appeared[:1], appeared[0])
	r.checked(nil)
	r.review(r.early)
	r.review(r.early.Add(2 * time.Hour))
	if len(r.f.messages) != 0 {
		t.Fatalf("a fixed threat was sent in the digest: %+v", r.f.messages)
	}
}

// A threat waiting for the digest whose rise to an alert failed to send stays in the
// digest: the target hears of it one way or the other.
func TestADigestKeepsWhatAFailedAlertReplaced(t *testing.T) {
	r := newPolicyRig(t)
	r.checked(appeared[:1], appeared[0])
	r.policy.HighQuality = 1
	r.f.err = errors.New("the mail server is down")
	assessed, err := maturity.All(r.s, r.policy.HighQuality, r.early)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.n.Review(context.Background(), r.early, assessed); err == nil {
		t.Fatal("the failed change was not reported")
	}
	if last := r.lastNotice(); last.Kind != store.NoticeChange || last.Error == "" {
		t.Fatalf("last notice = %+v, want the failed change", last)
	}
	r.f.err = nil
	r.review(r.early.Add(2 * time.Hour))
	if len(r.f.messages) != 1 || !strings.Contains(r.f.messages[0].Subject, "digest, 1 threat") {
		t.Fatalf("messages = %+v, want the digest still sent", r.f.messages)
	}
}

// A threat waiting for the digest that the branch then fixes is withdrawn from it even when
// the message saying so fails: the digest would otherwise report it still affecting.
func TestADigestLeavesOutWhatAFailedResolutionReplaced(t *testing.T) {
	r := newPolicyRig(t)
	r.checked(appeared[:1], appeared[0])
	r.review(r.early.Add(2 * time.Hour))
	if len(r.f.messages) != 1 {
		t.Fatalf("messages = %d, want the first digest", len(r.f.messages))
	}
	// Suppressed, then lapsed: the threat waits for the digest again.
	r.checked(nil, suppressedBy(appeared[0], ""))
	r.review(r.early.Add(3 * time.Hour))
	lapsed := suppressedBy(appeared[0], "2020-01-01")
	r.checked([]store.Finding{lapsed}, lapsed)
	waiting := r.lastNotice()
	if waiting.Kind != store.NoticeDigest || waiting.SentAt != "" {
		t.Fatalf("last notice = %+v, want a digest line waiting", waiting)
	}
	// Fixed before the next digest, and the message saying so fails.
	r.checked(nil)
	r.f.err = errors.New("the mail server is down")
	assessed, err := maturity.All(r.s, r.policy.HighQuality, r.early.Add(4*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err := r.n.Review(context.Background(), r.early.Add(4*time.Hour), assessed); err == nil {
		t.Fatal("the failed resolution was not reported")
	}
	targets, _ := r.s.Targets(r.b.ID)
	ledger, _ := r.s.Notices(targets[0].ID)
	for _, n := range ledger {
		if n.ID == waiting.ID && n.Kind != store.NoticeWithdrawn {
			t.Errorf("waiting line = %+v, want it withdrawn", n)
		}
	}
}
