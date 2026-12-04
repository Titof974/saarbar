package store

import "testing"

func TestAnAlertsLife(t *testing.T) {
	s := open(t)
	main, dev, _, _ := threatBranch(t, s)
	names := []string{"CVE-2021-44228", "GHSA-jfh8-c2jp-5v3q"}
	opened, err := s.OpenAlert(main.ID, "CVE-2021-44228", names, SeverityCritical, "Log4Shell", "MEDIUM", "told at once")
	if err != nil || !opened {
		t.Fatalf("open = %v (%v)", opened, err)
	}
	// Told again while open: no second alert, its maturity brought up to date.
	if opened, _ := s.OpenAlert(main.ID, "CVE-2021-44228", names[1:], SeverityCritical, "Log4Shell", "HIGH", "risen"); opened {
		t.Error("a second alert opened beside the first")
	}
	alerts, _ := s.Alerts(Everywhere, AlertQuery{States: []string{AlertOpen}})
	if len(alerts) != 1 || alerts[0].Maturity != "HIGH" || alerts[0].Repository != "shop" || len(alerts[0].Events) != 1 {
		t.Fatalf("open alerts = %+v", alerts)
	}
	id := alerts[0].ID
	if _, err := s.SetAlert(id, AlertOpen, "ana", ""); err == nil {
		t.Error("an open alert was opened again")
	}
	a, err := s.SetAlert(id, AlertAcknowledged, "ana", "looking into it")
	if err != nil || a.State != AlertAcknowledged || a.AcknowledgedBy != "ana" {
		t.Fatalf("acknowledged = %+v (%v)", a, err)
	}
	if _, err := s.SetAlert(id, AlertAcknowledged, "bob", ""); err == nil {
		t.Error("an acknowledged alert was acknowledged again")
	}
	// The threat leaves the branch: the server resolves it.
	if err := s.ResolveThreatAlert(main.ID, []string{"cve-2021-44228"}, "no longer installed"); err != nil {
		t.Fatal(err)
	}
	a, _ = s.AlertByID(id)
	if a.State != AlertResolved || a.ResolvedBy != System || len(a.Events) != 3 || a.Events[2].Note != "no longer installed" {
		t.Errorf("resolved = %+v", a)
	}
	// It comes back: a new alert, naming the one before.
	s.OpenAlert(main.ID, "CVE-2021-44228", names, SeverityCritical, "Log4Shell", "HIGH", "back")
	alerts, _ = s.Alerts(Everywhere, AlertQuery{BranchID: main.ID})
	if len(alerts) != 2 || alerts[0].PreviousID != id || alerts[0].State != AlertOpen {
		t.Errorf("alerts = %+v", alerts)
	}
	if other, _ := s.Alerts(Everywhere, AlertQuery{BranchID: dev.ID}); len(other) != 0 {
		t.Errorf("dev's alerts = %+v", other)
	}
	if _, err := s.SetAlert(id, AlertOpen, "ana", "reopen the old one"); err == nil {
		t.Error("an old alert was reopened beside the open one")
	}
	if err := s.Escalated(alerts[0].ID, "unacknowledged for 24h"); err != nil {
		t.Fatal(err)
	}
	if a, _ := s.AlertByID(alerts[0].ID); a.EscalatedAt == "" || a.Events[len(a.Events)-1].State != AlertEscalated {
		t.Errorf("escalated = %+v", a)
	}
}
