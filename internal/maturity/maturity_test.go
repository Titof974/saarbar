package maturity

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/quality"
	"github.com/canarytech-io/saarbar/internal/store"
)

func score(v int) quality.Score { return quality.Score{Value: &v, Band: quality.Band(v)} }

func TestTheRules(t *testing.T) {
	pkg := func(eco string, confirmed, undetermined bool, state, vex string) store.ThreatPackage {
		return store.ThreatPackage{Ecosystem: eco, Package: "p", Version: "1", Confirmed: confirmed,
			Undetermined: undetermined, State: state, VEX: vex}
	}
	db := pkg("npm", true, false, store.ThreatAffected, "")
	article := pkg("npm", false, false, store.ThreatAffected, "")
	vague := pkg("npm", false, true, store.ThreatAffected, "")
	dismissal := &store.Triage{ID: 4, Action: store.TriageDismiss, Reason: "not reachable"}
	confirm := &store.Triage{ID: 5, Action: store.TriageConfirm, Reason: "seen in prod"}
	falsePositive := &store.Triage{ID: 6, Action: store.TriageFalsePositive, Reason: "the jar is shaded"}
	lower := &store.Triage{ID: 7, Action: store.TriageOverride, Reason: "behind the gateway", Maturity: Low}
	toOK := &store.Triage{ID: 8, Action: store.TriageOverride, Reason: "unreachable", Maturity: OK}
	raise := &store.Triage{ID: 9, Action: store.TriageOverride, Reason: "we ship it", Maturity: High, Impact: Affected}
	exploited := &store.Triage{ID: 10, Action: store.TriageExploited, Reason: "seen in our logs"}
	for _, c := range []struct {
		name             string
		branch           store.ThreatBranch
		quality          int
		impact, maturity string
	}{
		{"dismissed", store.ThreatBranch{Packages: []store.ThreatPackage{db}, Decision: dismissal, Dismissed: true}, 90, NotAffected, OK},
		{"no longer installed", store.ThreatBranch{Packages: []store.ThreatPackage{pkg("npm", true, false, store.ThreatPast, "")}}, 90, NotAffected, OK},
		{"VEX not affected", store.ThreatBranch{Packages: []store.ThreatPackage{pkg("npm", true, false, store.ThreatSuppressed, "not_affected")}}, 90, NotAffected, OK},
		{"a database, good evidence", store.ThreatBranch{Packages: []store.ThreatPackage{db}}, 70, Affected, High},
		{"a database, weak evidence", store.ThreatBranch{Packages: []store.ThreatPackage{db}}, 40, Affected, Medium},
		{"articles only", store.ThreatBranch{Packages: []store.ThreatPackage{article}}, 90, PotentiallyAffected, Medium},
		{"version undetermined", store.ThreatBranch{Packages: []store.ThreatPackage{vague}}, 90, PotentiallyAffected, Low},
		{"a distribution's package", store.ThreatBranch{Packages: []store.ThreatPackage{pkg("Debian:11", false, false, store.ThreatAffected, "")}}, 90, PotentiallyAffected, Medium},
		{"confirmed by an analyst", store.ThreatBranch{Packages: []store.ThreatPackage{article}, Decision: confirm}, 30, PotentiallyAffected, High},
		{"no evidence", store.ThreatBranch{}, 90, ImpactUnknown, Unknown},
		{"a false positive", store.ThreatBranch{Packages: []store.ThreatPackage{db}, Decision: falsePositive, Dismissed: true}, 90, NotAffected, OK},
		{"overridden lower, the impact kept", store.ThreatBranch{Packages: []store.ThreatPackage{db}, Decision: lower}, 90, Affected, Low},
		{"overridden to OK", store.ThreatBranch{Packages: []store.ThreatPackage{db}, Decision: toOK}, 90, NotAffected, OK},
		{"overridden higher, the impact named", store.ThreatBranch{Packages: []store.ThreatPackage{vague}, Decision: raise}, 10, Affected, High},
		{"exploited changes no maturity", store.ThreatBranch{Packages: []store.ThreatPackage{db}, Decision: exploited}, 40, Affected, Medium},
	} {
		got := Assess(store.Threat{ID: "CVE-1", Branches: []store.ThreatBranch{c.branch}}, score(c.quality), DefaultHighQuality)[0]
		if got.Impact != c.impact || got.Maturity != c.maturity || got.Rule == "" {
			t.Errorf("%s: %s %s (%s), want %s %s", c.name, got.Impact, got.Maturity, got.Rule, c.impact, c.maturity)
		}
	}
}

func TestTheRecorderKeepsOnlyChanges(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	repo, _ := s.EnsureRepository(store.Unassigned, "shop", "https://git.example.org/shop")
	s.AddBranch(repo, "main", nil)
	b, _ := s.FindBranch("shop", "main")
	check, _ := s.QueueCheck(b.ID, store.TriggerSchedule)
	if err := s.CompleteCheck(check, store.Result{Findings: []store.Finding{{OSVID: "GHSA-1", Aliases: []string{"CVE-2026-1"},
		Ecosystem: "npm", Package: "lodash", Version: "4.17.20", FixedVersion: "4.17.21", Severity: store.SeverityHigh}}}); err != nil {
		t.Fatal(err)
	}
	r := &Recorder{Store: s, HighQuality: DefaultHighQuality}
	now := time.Date(2026, 10, 25, 12, 0, 0, 0, time.UTC)
	if n, err := r.Record(now); err != nil || n != 1 {
		t.Fatalf("first record: %d transitions (%v), want 1", n, err)
	}
	if n, _ := r.Record(now.Add(time.Minute)); n != 0 {
		t.Errorf("nothing changed, yet %d transitions", n)
	}
	if _, err := s.AddTriage(b.ID, store.Triage{IDs: []string{"CVE-2026-1", "GHSA-1"}, Action: store.TriageDismiss,
		Reason: "not reachable", By: "someone"}); err != nil {
		t.Fatal(err)
	}
	if n, _ := r.Record(now.Add(2 * time.Minute)); n != 1 {
		t.Errorf("a dismissal made %d transitions, want 1", n)
	}
	ts, _ := s.Transitions(store.Everywhere, b.ID)
	if len(ts) != 2 || ts[1].Maturity != OK || ts[1].PreviousMaturity != ts[0].Maturity || ts[1].Policy != Policy ||
		len(ts[1].Evidence) == 0 || ts[0].Threat != "CVE-2026-1" {
		t.Errorf("transitions = %+v", ts)
	}
}
