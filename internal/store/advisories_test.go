package store

import (
	"testing"
	"time"
)

func TestFeedPosition(t *testing.T) {
	s := open(t)
	if _, ok, err := s.FeedPosition("osv/npm"); err != nil || ok {
		t.Fatalf("unread feed = %v, %v", ok, err)
	}
	// A failed first reading records the failure, not a position.
	if err := s.FeedPolled("osv/npm", errString("unreachable")); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.FeedPosition("osv/npm"); ok {
		t.Error("a failed reading established a position")
	}
	if err := s.SetFeedPosition("osv/npm", "2026-10-23T02:45:05Z"); err != nil {
		t.Fatal(err)
	}
	s.FeedPolled("osv/npm", nil)
	position, ok, err := s.FeedPosition("osv/npm")
	if err != nil || !ok || position != "2026-10-23T02:45:05Z" {
		t.Errorf("position = %q, %v, %v", position, ok, err)
	}
	feeds, _ := s.Feeds()
	if len(feeds) != 1 || feeds[0].Error != "" || feeds[0].PolledAt == "" {
		t.Errorf("feeds = %+v, want the error cleared by the reading that succeeded", feeds)
	}
}

type errString string

func (e errString) Error() string { return string(e) }

func match(b Branch, id string) AdvisoryMatch {
	return AdvisoryMatch{BranchID: b.ID, Finding: Finding{OSVID: id, Aliases: []string{"CVE-2026-1"},
		Ecosystem: "npm", Package: "lodash", Version: "4.17.20", SourcePath: "package-lock.json",
		Severity: SeverityHigh, Summary: "first summary"}}
}

func TestRecordMatchOnce(t *testing.T) {
	s := open(t)
	seed(t, s, "p", "main")
	b, _ := s.FindBranch("p", "main")
	check := complete(t, s, b, pkg("npm", "lodash", "4.17.20"))

	m := match(b, "GHSA-aaaa")
	m.CheckID = check
	id, created, err := s.RecordMatch(m)
	if err != nil || !created {
		t.Fatalf("first record = %v, %v", created, err)
	}
	// The advisory is modified: the match is the same, and says what the advisory says now.
	m.Summary, m.Severity = "second summary", SeverityCritical
	again, created, err := s.RecordMatch(m)
	if err != nil || created || again != id {
		t.Fatalf("second record = %d, %v, %v; want %d, not created", again, created, err, id)
	}
	got, _ := s.Matches(Everywhere, MatchQuery{})
	if len(got) != 1 || got[0].Summary != "second summary" || got[0].Severity != SeverityCritical ||
		got[0].CheckID != check || got[0].Repository != "p" {
		t.Errorf("matches = %+v", got)
	}
	names, _ := s.MatchedNames(b.ID)
	if !names[PackageKey{"npm", "lodash"}]["CVE-2026-1"] {
		t.Errorf("matched names = %v, want the aliases", names)
	}
}

func TestMatchNotificationIsClaimedOnce(t *testing.T) {
	s := open(t)
	seed(t, s, "p", "main")
	b, _ := s.FindBranch("p", "main")
	s.SetTargets(b.ID, MediumEmail, []string{"a@example.org"})
	targets, _ := s.Targets(b.ID)
	id, _, _ := s.RecordMatch(match(b, "GHSA-aaaa"))
	if ok, err := s.ClaimMatchNotification(id, targets[0].ID); err != nil || !ok {
		t.Fatalf("first claim = %v, %v", ok, err)
	}
	if ok, _ := s.ClaimMatchNotification(id, targets[0].ID); ok {
		t.Error("claimed twice")
	}
	if err := s.FinishMatchNotification(id, targets[0].ID, nil); err != nil {
		t.Fatal(err)
	}
	// Removing the target, then the branch, takes what was recorded against them.
	if err := s.SetTargets(b.ID, MediumEmail, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteBranch(b.ID); err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, s, "advisory_match"); n != 0 {
		t.Errorf("matches = %d after deleting the branch", n)
	}
}

func TestPruneMatches(t *testing.T) {
	s := open(t)
	seed(t, s, "p", "main")
	b, _ := s.FindBranch("p", "main")
	old, _, _ := s.RecordMatch(match(b, "GHSA-old"))
	s.RecordMatch(match(b, "GHSA-new"))
	s.DB().Exec(`UPDATE advisory_match SET matched_at = ? WHERE id = ?`,
		Stamp(time.Now().Add(-400*24*time.Hour)), old)
	if n, err := s.PruneMatches(365); err != nil || n != 1 {
		t.Errorf("pruned = %d, %v", n, err)
	}
}
