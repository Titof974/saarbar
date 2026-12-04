package scanner

import (
	"strconv"
	"strings"

	"github.com/canarytech-io/saarbar/internal/store"
)

// severityOf resolves a finding's level from the advisory's own label when it carries
// one, else from the CVSS base score, else from a distribution's priority such as
// Ubuntu's, else reports it unknown.
func severityOf(label string, score float64, haveScore bool, priority string) string {
	if s := fromLabel(label); s != store.SeverityUnknown {
		return s
	}
	if haveScore {
		return fromScore(score)
	}
	// Ubuntu rates below low as negligible, which is still a known level.
	if strings.EqualFold(strings.TrimSpace(priority), "negligible") {
		return store.SeverityLow
	}
	return fromLabel(priority)
}

// fromLabel maps a database_specific severity.  GitHub writes MODERATE where CVSS says
// medium.
func fromLabel(label string) string {
	switch strings.ToUpper(strings.TrimSpace(label)) {
	case "CRITICAL":
		return store.SeverityCritical
	case "HIGH":
		return store.SeverityHigh
	case "MODERATE", "MEDIUM":
		return store.SeverityMedium
	case "LOW":
		return store.SeverityLow
	}
	return store.SeverityUnknown
}

// fromScore buckets a CVSS base score by the qualitative ratings of the CVSS
// specification.
func fromScore(score float64) string {
	switch {
	case score >= 9.0:
		return store.SeverityCritical
	case score >= 7.0:
		return store.SeverityHigh
	case score >= 4.0:
		return store.SeverityMedium
	case score > 0:
		return store.SeverityLow
	}
	return store.SeverityUnknown
}

// parseScore reads the numeric score osv-scanner puts in a group's max_severity.
func parseScore(s string) (float64, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, false
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}
