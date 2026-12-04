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
