package store

import "testing"

func TestAFindingKeepsWhatVEXStates(t *testing.T) {
	s := open(t)
	repo, _ := s.EnsureRepository(Unassigned, "shop", "u")
	s.AddBranch(repo, "main", nil)
	b, _ := s.FindBranch("shop", "main")
	id, _ := s.QueueCheck(b.ID, TriggerSchedule)
	if err := s.CompleteCheck(id, Result{Findings: []Finding{{OSVID: "GHSA-a", Ecosystem: "npm",
		Package: "lodash", Version: "4.17.20", Severity: SeverityHigh, Ignored: true,
		IgnoreReason: "not reachable", VEXStatus: "affected", VEXNote: "upgrade soon", VEXFile: "vex.json"}}}); err != nil {
		t.Fatal(err)
	}
	f, _ := s.Findings(id, "")
	if f[0].VEXStatus != "affected" || f[0].VEXNote != "upgrade soon" || f[0].VEXFile != "vex.json" || !f[0].VEXConflict() {
		t.Errorf("finding = %+v", f[0])
	}
}
