package store

import (
	"strings"
	"testing"
	"time"
)

func TestADecisionNeedsAnActionAndAReason(t *testing.T) {
	s := open(t)
	main, _, _, _ := threatBranch(t, s)
	for _, bad := range []Triage{
		{IDs: []string{"CVE-1"}, Action: "ignore", Reason: "x"},
		{IDs: []string{"CVE-1"}, Action: TriageDismiss, Reason: "  "},
		{IDs: []string{"CVE-1"}, Action: TriageConfirm, Reason: "x", Until: "2030-01-01"},
		{IDs: []string{"CVE-1"}, Action: TriageDismiss, Reason: "x", Until: "next week"},
		{Action: TriageDismiss, Reason: "x"},
	} {
		if _, err := s.AddTriage(main.ID, bad); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

func TestTheMostRecentDecisionHolds(t *testing.T) {
	s := open(t)
	main, _, _, _ := threatBranch(t, s)
	yesterday := time.Now().UTC().AddDate(0, 0, -1).Format(time.DateOnly)
	add := func(action, until string) {
		t.Helper()
		if _, err := s.AddTriage(main.ID, Triage{IDs: []string{"GHSA-jfh8-c2jp-5v3q", "CVE-2021-44228"},
			Action: action, Reason: action + " it", Until: until, By: "ana@example.org"}); err != nil {
			t.Fatal(err)
		}
	}
	add(TriageDismiss, "")
	decisions, _ := s.Triages(main.ID)
	// Named by an id it was not decided under, as long as one it was is among them.
	if d := decisions.Dismissal([]string{"cve-2021-44228", "GHSA-later"}); d == nil || d.By != "ana@example.org" {
		t.Errorf("dismissal = %+v", d)
	}
	add(TriageReopen, "")
	decisions, _ = s.Triages(main.ID)
	if d := decisions.Dismissal([]string{"CVE-2021-44228"}); d != nil || len(decisions.Of([]string{"CVE-2021-44228"})) != 2 {
		t.Errorf("after reopening: %+v, history %+v", d, decisions)
	}
	add(TriageDismiss, yesterday)
	decisions, _ = s.Triages(main.ID)
	if of := decisions.Of([]string{"CVE-2021-44228"}); !of[0].Lapsed || decisions.Dismissal([]string{"CVE-2021-44228"}) != nil {
		t.Errorf("a dismissal past its day holds: %+v", of[0])
	}
}

func TestADismissedThreatIsHiddenWithThePast(t *testing.T) {
	s := open(t)
	main, _, _, _ := threatBranch(t, s)
	threats, _ := s.Threats(Everywhere, ThreatQuery{BranchID: main.ID})
	log4j := threats[0]
	if !log4j.Named("cve-2021-44228") || !log4j.Named("GHSA-JFH8-C2JP-5V3Q") || log4j.Named("CVE-0") {
		t.Fatalf("names = %v", log4j.Names)
	}
	s.AddTriage(main.ID, Triage{IDs: log4j.Names, Action: TriageDismiss, Reason: "JNDI lookups disabled",
		By: "ana@example.org"})
	threats, _ = s.Threats(Everywhere, ThreatQuery{})
	// Still current on dev, where nobody dismissed it.
	if threats[0].ID != "CVE-2021-44228" || len(threats[0].Branches) != 2 {
		t.Fatalf("threats = %+v", threats)
	}
	for _, b := range threats[0].Branches {
		if b.Dismissed != (b.Branch == "main") {
			t.Errorf("%s dismissed = %v", b.Branch, b.Dismissed)
		}
	}
	ofMain, _ := s.Threats(Everywhere, ThreatQuery{BranchID: main.ID})
	for _, th := range ofMain {
		if th.ID == "CVE-2021-44228" {
			t.Errorf("a threat dismissed on the only branch asked of is listed: %+v", th)
		}
	}
	past, _ := s.Threats(Everywhere, ThreatQuery{BranchID: main.ID, Past: true})
	if !strings.Contains(past[0].Branches[0].Decision.Reason, "JNDI") {
		t.Errorf("with the past: %+v", past[0].Branches[0])
	}
}

// A decision reaches the branch it was made on, every branch of its repository, or every
// branch of its project, as its scope says; a later decision nearer to a branch takes it
// back there only.  No decision reaches another project's branches.
func TestADecisionReachesAsFarAsItsScope(t *testing.T) {
	s := open(t)
	main, dev, _, _ := threatBranch(t, s)
	other, _ := s.EnsureRepository(Unassigned, "billing", "https://git.example.org/billing")
	s.AddBranch(other, "main", nil)
	billing, _ := s.FindBranch("billing", "main")
	elsewhere, err := s.AddProject("acme", "Acme", "ana")
	if err != nil {
		t.Fatal(err)
	}
	third, _ := s.EnsureRepository(Unassigned, "acme-shop", "https://git.example.org/acme-shop")
	s.AddBranch(third, "main", nil)
	if err := s.MoveRepository(third, elsewhere.ID); err != nil {
		t.Fatal(err)
	}
	acme, _ := s.FindBranch("acme-shop", "main")
	log4shell := []string{"CVE-2021-44228"}
	dismissed := func(b Branch) bool {
		t.Helper()
		d, err := s.Triages(b.ID)
		if err != nil {
			t.Fatal(err)
		}
		return d.Dismissal(log4shell) != nil
	}
	add := func(b Branch, action, scope string) {
		t.Helper()
		if _, err := s.AddTriage(b.ID, Triage{IDs: log4shell, Action: action, Reason: action, Scope: scope, By: "ana"}); err != nil {
			t.Fatal(err)
		}
	}
	add(main, TriageDismiss, "")
	if !dismissed(main) || dismissed(dev) || dismissed(billing) {
		t.Errorf("a branch's dismissal: main %v dev %v billing %v", dismissed(main), dismissed(dev), dismissed(billing))
	}
	add(main, TriageFalsePositive, ScopeRepository)
	if !dismissed(dev) || dismissed(billing) {
		t.Errorf("a repository's false positive: dev %v billing %v", dismissed(dev), dismissed(billing))
	}
	// What the scope was called before projects is the project's.
	add(dev, TriageDismiss, ScopeOrganization)
	if !dismissed(billing) {
		t.Error("a project's dismissal does not reach another repository of the project")
	}
	if dismissed(acme) {
		t.Error("a project's dismissal reaches another project's repository")
	}
	add(billing, TriageReopen, "")
	if dismissed(billing) || !dismissed(main) {
		t.Errorf("reopened on billing: billing %v, main %v", dismissed(billing), dismissed(main))
	}
	d, _ := s.Triages(billing.ID)
	if of := d.Of(log4shell); len(of) != 2 || of[1].Scope != ScopeProject || of[1].Repository != "shop" || of[1].Branch != "dev" {
		t.Errorf("billing's decisions = %+v", of)
	}
}

func TestAnOverrideNamesAMaturity(t *testing.T) {
	s := open(t)
	main, _, _, _ := threatBranch(t, s)
	for _, bad := range []Triage{
		{IDs: []string{"CVE-1"}, Action: TriageOverride, Reason: "x"},
		{IDs: []string{"CVE-1"}, Action: TriageOverride, Reason: "x", Maturity: "SEVERE"},
		{IDs: []string{"CVE-1"}, Action: TriageOverride, Reason: "x", Maturity: "LOW", Impact: "MAYBE"},
		{IDs: []string{"CVE-1"}, Action: TriageConfirm, Reason: "x", Maturity: "HIGH"},
		{IDs: []string{"CVE-1"}, Action: TriageDismiss, Reason: "x", Scope: "galaxy"},
	} {
		if _, err := s.AddTriage(main.ID, bad); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	d, err := s.AddTriage(main.ID, Triage{IDs: []string{"CVE-1"}, Action: TriageOverride, Reason: "unreachable code",
		Maturity: "low", Impact: "potentially_affected"})
	if err != nil || d.Maturity != "LOW" || d.Impact != "POTENTIALLY_AFFECTED" || d.Scope != ScopeBranch {
		t.Errorf("override = %+v (%v)", d, err)
	}
}

func TestNotesAndMarks(t *testing.T) {
	s := open(t)
	if _, err := s.AddNote(Unassigned, []string{"CVE-1"}, "  ", "ana"); err == nil {
		t.Error("an empty note was kept")
	}
	s.AddNote(Unassigned, []string{"GHSA-1", "CVE-1"}, "checking with the vendor", "ana")
	if notes, _ := s.Notes(Everywhere, []string{"cve-1"}); len(notes) != 1 || notes[0].By != "ana" {
		t.Errorf("notes = %+v", notes)
	}
	s.MarkRead("ana", []string{"CVE-1", "GHSA-1"})
	s.Follow("ana", []string{"CVE-1"}, true)
	m, _ := s.MarksOf("ana")
	if read, followed := m.Of([]string{"ghsa-1"}); !read || followed {
		t.Errorf("by GHSA-1: read %v followed %v", read, followed)
	}
	if read, followed := m.Of([]string{"CVE-1"}); !read || !followed {
		t.Errorf("by CVE-1: read %v followed %v", read, followed)
	}
	if other, _ := s.MarksOf("bob"); len(other.Read) != 0 {
		t.Errorf("bob's marks = %+v", other)
	}
}
