package httpapi

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/maturity"
	"github.com/canarytech-io/saarbar/internal/store"
)

func TestPeriodsReadAsPeopleWriteThem(t *testing.T) {
	for d, want := range map[time.Duration]string{24 * time.Hour: "24h", 90 * time.Minute: "1h30m",
		15 * time.Minute: "15m", 45 * time.Second: "45s", time.Hour + 30*time.Second: "1h0m30s"} {
		if got := human(d); got != want {
			t.Errorf("human(%v) = %s, want %s", d, got, want)
		}
	}
}

func TestTheOverviewCountsTheThreats(t *testing.T) {
	branch := func(m, impact string, decided bool) store.ThreatBranch {
		b := store.ThreatBranch{Maturity: m, Impact: impact}
		if decided {
			b.Decision = &store.Triage{Action: store.TriageConfirm}
		}
		return b
	}
	threats := []ScoredThreat{
		{Threat: store.Threat{Severity: store.SeverityCritical, Confirmed: true,
			Exploitation: &store.Exploitation{KEV: &store.KEV{}},
			Branches:     []store.ThreatBranch{branch(maturity.High, maturity.Affected, false)}}},
		{Threat: store.Threat{Severity: store.SeverityHigh, Confirmed: true,
			Branches: []store.ThreatBranch{branch(maturity.High, maturity.Affected, true)}}},
		{Threat: store.Threat{Severity: store.SeverityHigh,
			Branches: []store.ThreatBranch{branch(maturity.Medium, maturity.PotentiallyAffected, false),
				branch(maturity.OK, maturity.NotAffected, false)}}},
	}
	o := overview(threats)
	if o.Threats != 3 || o.Exploited != 1 || o.High != 2 || o.Untriaged != 2 || o.Unconfirmed != 1 {
		t.Errorf("overview = %+v", o)
	}
	if o.Severities[0] != (SeverityCount{store.SeverityCritical, 1}) || o.Severities[1] != (SeverityCount{store.SeverityHigh, 2}) {
		t.Errorf("by severity = %+v", o.Severities)
	}

	ts, _, _ := setup(t)
	res, body := send(t, "GET", ts.URL+"/dashboard", token, "")
	if res.StatusCode != http.StatusOK || !strings.Contains(string(body), `class="overview"`) {
		t.Errorf("dashboard = %d, without its overview", res.StatusCode)
	}
}
