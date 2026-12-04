package notify

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/maturity"
	"github.com/canarytech-io/saarbar/internal/store"
)

func TestTheRouteOfAThreat(t *testing.T) {
	p := DefaultPolicy()
	threat := func(severity string, confirmed bool) store.Threat {
		return store.Threat{Severity: severity, Confirmed: confirmed}
	}
	// A suppression whose date has passed leaves the package active again.
	held := store.ThreatPackage{Ecosystem: "npm", Package: "atk", State: store.ThreatSuppressed}
	active := store.ThreatPackage{Ecosystem: "npm", Package: "atk", State: store.ThreatAffected}
	gone := store.ThreatPackage{Ecosystem: "npm", Package: "old", State: store.ThreatPast}
	for _, c := range []struct {
		name   string
		a      maturity.Assessed
		expect string
	}{
		{"HIGH alerts", maturity.Assessed{Threat: threat(store.SeverityLow, true),
			Assessment: maturity.Assessment{Impact: maturity.Affected, Maturity: maturity.High}}, store.NoticeAlert},
		{"MEDIUM goes to the digest", maturity.Assessed{Threat: threat(store.SeverityHigh, true),
			Assessment: maturity.Assessment{Impact: maturity.Affected, Maturity: maturity.Medium}}, store.NoticeDigest},
		{"LOW stays in the feed", maturity.Assessed{Threat: threat(store.SeverityHigh, true),
			Assessment: maturity.Assessment{Impact: maturity.PotentiallyAffected, Maturity: maturity.Low}}, store.NoticeFeed},
		{"an unconfirmed critical alerts early", maturity.Assessed{Threat: threat(store.SeverityCritical, false),
			Assessment: maturity.Assessment{Impact: maturity.PotentiallyAffected, Maturity: maturity.Medium}}, store.NoticePrecautionary},
		{"not affected tells no one", maturity.Assessed{Threat: threat(store.SeverityCritical, true),
			Assessment: maturity.Assessment{Impact: maturity.NotAffected, Maturity: maturity.OK}}, store.NoticeFeed},
		{"suppressed tells no one", maturity.Assessed{Threat: threat(store.SeverityCritical, true),
			Branch:     store.ThreatBranch{Packages: []store.ThreatPackage{held, gone}},
			Assessment: maturity.Assessment{Impact: maturity.Affected, Maturity: maturity.High}}, store.NoticeFeed},
		{"suppressed in one package only alerts", maturity.Assessed{Threat: threat(store.SeverityLow, true),
			Branch:     store.ThreatBranch{Packages: []store.ThreatPackage{held, active}},
			Assessment: maturity.Assessment{Impact: maturity.Affected, Maturity: maturity.High}}, store.NoticeAlert},
		{"a lapsed suppression alerts", maturity.Assessed{Threat: threat(store.SeverityLow, true),
			Branch:     store.ThreatBranch{Packages: []store.ThreatPackage{active}},
			Assessment: maturity.Assessment{Impact: maturity.Affected, Maturity: maturity.High}}, store.NoticeAlert},
	} {
		if got := p.Route(c.a); got != c.expect {
			t.Errorf("%s: route = %s, want %s", c.name, got, c.expect)
		}
	}
	if err := ParseRoutes(&p, map[string]string{"medium": "alert"}); err != nil || p.Routes[maturity.Medium] != RouteAlert {
		t.Errorf("routes = %v (%v)", p.Routes, err)
	}
	if err := ParseRoutes(&p, map[string]string{"HIGH": "shout"}); err == nil {
		t.Error("an unknown route was accepted")
	}
}

// A threat's life on a branch: held for the digest while its evidence is weak, sent in the
// day's digest, re-notified when its maturity rises, not told twice, and told when the
// branch no longer installs it.  A target added later starts from what stands.
func TestNotificationsFollowMaturity(t *testing.T) {
	f := &fake{}
	n, s, b := setup(t, f, "dev@example.org")
	policy := DefaultPolicy()
	policy.HighQuality = 100 // no evidence is good enough: a database's match is MEDIUM
	// Escalation runs on the clock, and this replays tomorrow's hours: it is tested apart.
	policy.EscalateAfter = 0
	n.Policy = &policy
	ctx := context.Background()

	c := check(t, s, b, appeared[0])
	if err := n.Notify(ctx, c, b, []store.Finding{appeared[0]}); err != nil {
		t.Fatal(err)
	}
	if len(f.messages) != 0 {
		t.Fatalf("a MEDIUM threat was alerted: %+v", f.messages)
	}
	targets, _ := s.Targets(b.ID)
	ledger, _ := s.Notices(targets[0].ID)
	if len(ledger) != 1 || ledger[0].Kind != store.NoticeDigest || ledger[0].SentAt != "" || ledger[0].Maturity != maturity.Medium {
		t.Fatalf("ledger = %+v", ledger)
	}

	// The digest goes once its hour has come, with what was recorded before it.
	review := func(at time.Time) {
		t.Helper()
		assessed, err := maturity.All(s, policy.HighQuality, at)
		if err != nil {
			t.Fatal(err)
		}
		if err := n.Review(ctx, at, assessed); err != nil {
			t.Fatal(err)
		}
	}
	tomorrow := time.Now().UTC().Add(24 * time.Hour)
	early := time.Date(tomorrow.Year(), tomorrow.Month(), tomorrow.Day(), 8, 0, 0, 0, time.UTC)
	review(early)
	if len(f.messages) != 0 {
		t.Fatalf("a digest went before its hour: %+v", f.messages)
	}
	review(early.Add(2 * time.Hour))
	if len(f.messages) != 1 || !strings.Contains(f.messages[0].Subject, "digest, 1 threat") ||
		!strings.Contains(f.messages[0].Text, "GHSA-1") || f.messages[0].Event.Kind != "digest" {
		t.Fatalf("digest = %+v", f.messages)
	}

	// Its evidence now suffices for HIGH: re-notified once, naming the digest.
	policy.HighQuality = 1
	review(early.Add(3 * time.Hour))
	review(early.Add(4 * time.Hour))
	if len(f.messages) != 2 {
		t.Fatalf("messages = %d, want the digest and one change", len(f.messages))
	}
	m := f.messages[1]
	if !strings.Contains(m.Subject, "1 threat more mature") || !strings.Contains(m.Text, "MEDIUM -> HIGH") ||
		!strings.Contains(m.Text, "in the digest of") || m.Event.Kind != "change" || m.Event.Notices[0].PreviousID == 0 {
		t.Fatalf("change = %s\n%s\n%+v", m.Subject, m.Text, m.Event.Notices)
	}

	// A target added now starts from the state it finds, told nothing.
	if _, err := s.AddTarget(b.ID, store.MediumEmail, "ops@example.org"); err != nil {
		t.Fatal(err)
	}
	review(early.Add(5 * time.Hour))
	if len(f.messages) != 2 {
		t.Fatalf("a new target was told the past: %+v", f.messages[2:])
	}
	var ops store.Target
	targets, _ = s.Targets(b.ID)
	for _, tg := range targets {
		if tg.Address == "ops@example.org" {
			ops = tg
		}
	}
	if ledger, _ := s.Notices(ops.ID); len(ledger) != 1 || ledger[0].Kind != store.NoticeBaseline {
		t.Errorf("new target's ledger = %+v", ledger)
	}

	// The package upgraded, the branch's check no longer finds it: the target that was
	// told of it is told it is over, the one that never was is not.
	check(t, s, b)
	review(early.Add(6 * time.Hour))
	if len(f.messages) != 3 || f.messages[2].to != "dev@example.org" ||
		!strings.Contains(f.messages[2].Subject, "no longer affecting it") ||
		!strings.Contains(f.messages[2].Text, "no longer finds it") {
		t.Fatalf("messages = %+v", f.messages[2:])
	}
	review(early.Add(7 * time.Hour))
	if len(f.messages) != 3 {
		t.Errorf("the end was told twice: %+v", f.messages[3:])
	}
}

// A HIGH threat a check finds is alerted at once, its state recorded, and not told again.
func TestAHighThreatIsAlertedOnce(t *testing.T) {
	f := &fake{}
	n, s, b := setup(t, f, "dev@example.org")
	policy := DefaultPolicy()
	policy.HighQuality = 1
	n.Policy = &policy
	ctx := context.Background()
	c := check(t, s, b, appeared[0])
	if err := n.Notify(ctx, c, b, []store.Finding{appeared[0]}); err != nil {
		t.Fatal(err)
	}
	if len(f.messages) != 1 {
		t.Fatalf("messages = %d, want the alert", len(f.messages))
	}
	assessed, _ := maturity.All(s, 1, time.Now())
	if err := n.Review(ctx, time.Now(), assessed); err != nil {
		t.Fatal(err)
	}
	if len(f.messages) != 1 {
		t.Errorf("the review told an unchanged threat again: %+v", f.messages[1:])
	}
	targets, _ := s.Targets(b.ID)
	if ledger, _ := s.Notices(targets[0].ID); len(ledger) != 1 || ledger[0].Kind != store.NoticeAlert || ledger[0].SentAt == "" {
		t.Errorf("ledger = %+v", ledger)
	}
}

// An alert told at once opens an alert; left unacknowledged past the policy's time it is
// told again, once; acknowledged it is not; and it resolves itself when the branch's check
// no longer finds the threat.
func TestAnAlertIsEscalatedThenResolved(t *testing.T) {
	f := &fake{}
	n, s, b := setup(t, f, "dev@example.org")
	policy := DefaultPolicy()
	policy.HighQuality = 1
	n.Policy = &policy
	ctx := context.Background()
	c := check(t, s, b, appeared[0])
	if err := n.Notify(ctx, c, b, []store.Finding{appeared[0]}); err != nil {
		t.Fatal(err)
	}
	open, _ := s.Alerts(store.Everywhere, store.AlertQuery{States: []string{store.AlertOpen}})
	if len(open) != 1 || open[0].Maturity != maturity.High {
		t.Fatalf("open alerts = %+v", open)
	}
	review := func(at time.Time) {
		t.Helper()
		assessed, _ := maturity.All(s, 1, at)
		if err := n.Review(ctx, at, assessed); err != nil {
			t.Fatal(err)
		}
	}
	review(time.Now().Add(time.Hour))
	if len(f.messages) != 1 {
		t.Fatalf("escalated too soon: %+v", f.messages[1:])
	}
	review(time.Now().Add(25 * time.Hour))
	review(time.Now().Add(26 * time.Hour))
	if len(f.messages) != 2 || !strings.Contains(f.messages[1].Subject, "1 HIGH alert unacknowledged for 24h") ||
		f.messages[1].Event.Kind != "escalation" {
		t.Fatalf("messages = %+v", f.messages[1:])
	}

	check(t, s, b)
	review(time.Now().Add(27 * time.Hour))
	a, _ := s.AlertByID(open[0].ID)
	if a.State != store.AlertResolved || a.ResolvedBy != store.System {
		t.Errorf("alert after the upgrade = %+v", a)
	}
	states := []string{}
	for _, e := range a.Events {
		states = append(states, e.State)
	}
	if strings.Join(states, " ") != "OPEN ESCALATED RESOLVED" {
		t.Errorf("events = %v", states)
	}
}

// An acknowledged alert is not escalated.
func TestAnAcknowledgedAlertIsNotEscalated(t *testing.T) {
	f := &fake{}
	n, s, b := setup(t, f, "dev@example.org")
	policy := DefaultPolicy()
	policy.HighQuality = 1
	n.Policy = &policy
	c := check(t, s, b, appeared[0])
	n.Notify(context.Background(), c, b, []store.Finding{appeared[0]})
	open, _ := s.Alerts(store.Everywhere, store.AlertQuery{States: []string{store.AlertOpen}})
	if _, err := s.SetAlert(open[0].ID, store.AlertAcknowledged, "ana", "on it"); err != nil {
		t.Fatal(err)
	}
	at := time.Now().Add(48 * time.Hour)
	assessed, _ := maturity.All(s, 1, at)
	n.Review(context.Background(), at, assessed)
	if len(f.messages) != 1 {
		t.Errorf("an acknowledged alert was escalated: %+v", f.messages[1:])
	}
}
