package scanner

import (
	"testing"

	"github.com/canarytech-io/saarbar/internal/store"
)

// advisory is an OSV record of an npm package, with the severity entries and the database
// label given.
func advisory(label string, severity ...string) []byte {
	entries := ""
	for i := 0; i+1 < len(severity); i += 2 {
		if entries != "" {
			entries += ","
		}
		entries += `{"type": "` + severity[i] + `", "score": "` + severity[i+1] + `"}`
	}
	db := ""
	if label != "" {
		db = `, "database_specific": {"severity": "` + label + `"}`
	}
	return []byte(`{"id": "GHSA-test", "summary": "a flaw", "severity": [` + entries + `],
		"affected": [{"package": {"ecosystem": "npm", "name": "left-pad"},
			"ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.3.0"}]}]}]` + db + `}`)
}

const (
	criticalV3 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	mediumV3   = "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:L/I:L/A:N"
)

// The watch rates an advisory as a check does: the database's label first, then the score
// of its v3 vector, which is kept with the finding.
func TestDescribeRatesAnAdvisory(t *testing.T) {
	for _, c := range []struct {
		name     string
		advisory []byte
		severity string
		vector   string
		scored   bool
	}{
		{"the label wins over the vector", advisory("MODERATE", "CVSS_V3", criticalV3), store.SeverityMedium, criticalV3, true},
		{"a v3 vector alone", advisory("", "CVSS_V3", mediumV3), store.SeverityMedium, mediumV3, true},
		{"nothing to go on", advisory(""), store.SeverityUnknown, "", false},
	} {
		f, err := Describe(c.advisory, "npm", "left-pad", "1.2.0")
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if f.Severity != c.severity || f.CVSSVector != c.vector || (f.CVSSScore > 0) != c.scored {
			t.Errorf("%s: severity %q, vector %q, score %v; want %q, %q, scored %v",
				c.name, f.Severity, f.CVSSVector, f.CVSSScore, c.severity, c.vector, c.scored)
		}
		if f.FixedVersion != "1.3.0" {
			t.Errorf("%s: fixed version = %q", c.name, f.FixedVersion)
		}
	}
}

// A record may carry several ratings.  The vector kept is one saarbar can score, a v3 one,
// whatever newer version stands beside it; a distribution's own rating, such as Ubuntu's
// priority, is no vector and rates the advisory only when nothing else does.
func TestDescribeKeepsAVectorItCanScore(t *testing.T) {
	const v4 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
	for _, c := range []struct {
		name     string
		advisory []byte
		severity string
		vector   string
		scored   bool
	}{
		{"v3 beside v4", advisory("", "CVSS_V3", mediumV3, "CVSS_V4", v4), store.SeverityMedium, mediumV3, true},
		{"v4 before v3", advisory("", "CVSS_V4", v4, "CVSS_V3", mediumV3), store.SeverityMedium, mediumV3, true},
		{"v3 beside Ubuntu's priority", advisory("", "CVSS_V3", mediumV3, "Ubuntu", "high"), store.SeverityMedium, mediumV3, true},
		{"Ubuntu's priority alone", advisory("", "Ubuntu", "high"), store.SeverityHigh, "", false},
		{"Ubuntu's negligible", advisory("", "Ubuntu", "negligible"), store.SeverityLow, "", false},
		{"v4 alone is kept, unscored", advisory("", "CVSS_V4", v4), store.SeverityUnknown, v4, false},
		{"v4 alone and Ubuntu's priority", advisory("", "CVSS_V4", v4, "Ubuntu", "medium"), store.SeverityMedium, v4, false},
	} {
		f, err := Describe(c.advisory, "npm", "left-pad", "1.2.0")
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if f.Severity != c.severity || f.CVSSVector != c.vector || (f.CVSSScore > 0) != c.scored {
			t.Errorf("%s: severity %q, vector %q, score %v; want %q, %q, scored %v",
				c.name, f.Severity, f.CVSSVector, f.CVSSScore, c.severity, c.vector, c.scored)
		}
	}
}
