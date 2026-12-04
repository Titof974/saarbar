package store

import "testing"

// Withdrawing takes a waiting digest line out of the digest, and leaves alone a line
// already sent and a notice of another kind.
func TestWithdrawingADigestLine(t *testing.T) {
	s := open(t)
	seed(t, s, "shop", "main")
	b, _ := s.FindBranch("shop", "main")
	if _, err := s.AddTarget(b.ID, MediumEmail, "a@example.org"); err != nil {
		t.Fatal(err)
	}
	targets, _ := s.Targets(b.ID)
	notice := func(kind, sent string) ThreatNotice {
		return ThreatNotice{TargetID: targets[0].ID, BranchID: b.ID, Threat: "GHSA-1", Names: []string{"GHSA-1"},
			Severity: SeverityHigh, Maturity: "MEDIUM", Impact: "AFFECTED", Kind: kind,
			CreatedAt: "2026-11-12T08:00:00Z", SentAt: sent}
	}
	if err := s.AddNotices([]ThreatNotice{notice(NoticeDigest, ""), notice(NoticeDigest, "2026-11-12T09:00:00Z"),
		notice(NoticeAlert, "2026-11-12T08:00:00Z")}); err != nil {
		t.Fatal(err)
	}
	ledger, _ := s.Notices(targets[0].ID)
	var ids []int64
	for _, n := range ledger {
		ids = append(ids, n.ID)
	}
	if err := s.WithdrawNotices(ids); err != nil {
		t.Fatal(err)
	}
	ledger, _ = s.Notices(targets[0].ID)
	var kinds []string
	for _, n := range ledger {
		kinds = append(kinds, n.Kind)
	}
	if len(kinds) != 3 || kinds[0] != NoticeWithdrawn || kinds[1] != NoticeDigest || kinds[2] != NoticeAlert {
		t.Errorf("kinds = %v, want only the waiting line withdrawn", kinds)
	}
	if pending, _ := s.PendingDigest("2026-11-13T00:00:00Z"); len(pending) != 0 {
		t.Errorf("pending = %+v, want none", pending)
	}
}
