package store

import (
	"strings"
	"testing"
)

func TestAProjectIsDescribedAndItsMembersCounted(t *testing.T) {
	s := open(t)
	p, err := s.AddProject("databridge", "Databridge", "ana")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DescribeProject(p.ID, "  The   analytics\nproduct "); err != nil {
		t.Fatal(err)
	}
	if err := s.DescribeProject(p.ID, strings.Repeat("x", MaxDescription+1)); err == nil {
		t.Error("a description too long was taken")
	}
	if err := s.DescribeProject(999, "none"); err != ErrNotFound {
		t.Errorf("describing no project: %v", err)
	}

	// Ana and Bo by themselves, Bo again and Cy through a group, Dee on every project.
	s.AddGrant("viewer", "ana@x", "", p.ID, "admin")
	s.AddGrant("analyst", "BO@x", "", p.ID, "admin")
	g, err := s.AddGroup("team", "", "admin")
	if err != nil {
		t.Fatal(err)
	}
	s.AddToGroup(g.ID, "bo@x", "admin")
	s.AddToGroup(g.ID, "cy@x", "admin")
	s.AddGrant("viewer", "", "team", p.ID, "admin")
	s.AddGrant("viewer", "dee@x", "", Unassigned, "admin")

	got, err := s.ProjectBySlug("databridge")
	if err != nil {
		t.Fatal(err)
	}
	if got.Description != "The analytics product" {
		t.Errorf("description %q", got.Description)
	}
	if got.Members != 3 {
		t.Errorf("%d members, want 3", got.Members)
	}
	other, _ := s.AddProject("acme", "Acme", "ana")
	all, err := s.Projects()
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range all {
		if q.ID == other.ID && q.Members != 0 {
			t.Errorf("acme has %d members", q.Members)
		}
		if q.ID == p.ID && q.Members != 3 {
			t.Errorf("listed, databridge has %d members", q.Members)
		}
	}
}

// What a branch holds follows its repository from one project to another at once: each query
// reads the project of the repository, and keeps no copy of it.
func TestWhatABranchHoldsMovesWithItsRepository(t *testing.T) {
	s := open(t)
	from, _ := s.AddProject("from", "From", "ana")
	to, _ := s.AddProject("to", "To", "ana")
	id, err := s.EnsureRepository(from.ID, "app", "https://git.example.org/app")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddBranch(id, "main", nil); err != nil {
		t.Fatal(err)
	}
	b, _ := s.FindBranch("app", "main")
	check, _ := s.QueueCheck(b.ID, TriggerSchedule)
	if err := s.CompleteCheck(check, Result{Revision: "abc",
		Findings: []Finding{{OSVID: "CVE-2026-1", Ecosystem: "npm", Package: "lodash", Version: "1.0.0", Severity: SeverityHigh}},
		Packages: []Package{{Ecosystem: "npm", Name: "lodash", Version: "1.0.0"}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.OpenAlert(b.ID, "CVE-2026-1", []string{"CVE-2026-1"}, SeverityHigh, "lodash", "HIGH", "told"); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceConnectorFindings("dt", b.ID, []ConnectorFinding{{Vulnerability: "CVE-2026-1", Component: "lodash"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.AddTransitions([]Transition{{BranchID: b.ID, Threat: "CVE-2026-1", Names: []string{"CVE-2026-1"}}}); err != nil {
		t.Fatal(err)
	}
	counts := func(scope Scope) map[string]int {
		t.Helper()
		out := map[string]int{}
		count := func(name string, n int, err error) {
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			out[name] = n
		}
		alerts, err := s.Alerts(scope, AlertQuery{})
		count("alerts", len(alerts), err)
		reported, err := s.ConnectorFindings(scope, 0)
		count("connector findings", len(reported), err)
		changes, err := s.Transitions(scope, b.ID)
		count("transitions", len(changes), err)
		threats, err := s.Threats(scope, ThreatQuery{})
		count("threats", len(threats), err)
		summaries, err := s.Summaries(scope, "")
		count("summaries", len(summaries), err)
		usages, err := s.Usages(scope, PackageQuery{Name: "lodash"})
		count("usages", len(usages), err)
		names, err := s.InventoryNames(scope)
		count("inventory names", len(names), err)
		return out
	}
	held := func(when string, in, out Scope) {
		t.Helper()
		for name, n := range counts(in) {
			if n != 1 {
				t.Errorf("%s, its project sees %d %s, want 1", when, n, name)
			}
		}
		for name, n := range counts(out) {
			if n != 0 {
				t.Errorf("%s, the other project sees %d %s", when, n, name)
			}
		}
	}
	held("before the move", Within(from.ID), Within(to.ID))
	if err := s.MoveRepository(id, to.ID); err != nil {
		t.Fatal(err)
	}
	held("after the move", Within(to.ID), Within(from.ID))
}
