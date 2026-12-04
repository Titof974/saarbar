package evaluation

import (
	"fmt"
	"slices"
	"strings"

	"github.com/canarytech-io/saarbar/internal/maturity"
	"github.com/canarytech-io/saarbar/internal/quality"
	"github.com/canarytech-io/saarbar/internal/store"
	"github.com/canarytech-io/saarbar/internal/versions"
)

// ApplicabilityCorpus is labeled installed versions against an advisory's ranges.
type ApplicabilityCorpus struct {
	Version string              `json:"version"`
	Labeled string              `json:"labeled"`
	Cases   []ApplicabilityCase `json:"cases"`
}

// ApplicabilityCase is one installed package version, the evidence about it, and whether
// it is truly affected.
type ApplicabilityCase struct {
	Name      string              `json:"name"`
	Ecosystem string              `json:"ecosystem"`
	Package   string              `json:"package"`
	Installed string              `json:"installed"`
	Severity  string              `json:"severity"`
	Ranges    []versions.OSVRange `json:"ranges"`
	Versions  []string            `json:"versions"`
	// Evidence is what tells of it: a database's record of the ecosystem or distribution
	// (database), an upstream record applied to a distribution's package (upstream), or an
	// article (article).
	Evidence string `json:"evidence"`
	// VEX is a trusted statement about the package, if any.
	VEX   string `json:"vex"`
	Truth string `json:"truth"` // affected, not_affected
	Note  string `json:"note"`
}

// ApplicabilityResult is what the system made of a case.
type ApplicabilityResult struct {
	Case         ApplicabilityCase
	Matched      bool // the comparison put the version in the range, or could not tell
	Undetermined bool
	Impact       string
	Maturity     string
	Rule         string
	// Alerted is a confirmed impact: AFFECTED at HIGH maturity, told at once.  Flagged is any
	// impact other than none: AFFECTED or POTENTIALLY_AFFECTED, at least on the threats page.
	Alerted bool
	Flagged bool
}

// ApplicabilityReport is what the cases measured.
type ApplicabilityReport struct {
	Version string
	Results []ApplicabilityResult
	// Precision is the share of confirmed impacts that are truly affected; Recall the share
	// of truly affected high and critical cases that are flagged; AlertRecall the share of
	// every truly affected case alerted at once.
	Precision, Recall, AlertRecall float64
	// FalseAlerts are confirmed impacts not truly affected; FalseReassurance truly affected
	// cases not flagged at all; Missed truly affected high and critical cases not flagged.
	FalseAlerts, FalseReassurance, Missed []string
}

// The quality the evidence of each kind is given, as the scoring gives a threat of it.
var evidenceQuality = map[string]int{"database": 90, "upstream": 70, "article": 50}

// Applicability runs every case through the comparison of versions and the maturity rules.
func Applicability(c ApplicabilityCorpus, highQuality int) ApplicabilityReport {
	r := ApplicabilityReport{Version: c.Version}
	var alerted, trueAlerts, affected, affectedAlerted, severe, severeFlagged int
	for _, k := range c.Cases {
		res := ApplicabilityResult{Case: k, Impact: "none", Maturity: "none", Rule: "no match: no finding"}
		in, err := versions.Affected(k.Ecosystem, k.Installed, k.Ranges, k.Versions)
		res.Undetermined = err != nil
		res.Matched = in || res.Undetermined
		if res.Matched {
			p := store.ThreatPackage{Ecosystem: k.Ecosystem, Package: k.Package, Version: k.Installed,
				Confirmed: k.Evidence == "database", Undetermined: res.Undetermined, State: store.ThreatAffected, VEX: k.VEX}
			if k.VEX == "not_affected" || k.VEX == "fixed" {
				p.State = store.ThreatSuppressed
			}
			q := evidenceQuality[k.Evidence]
			score := quality.Score{Value: &q, Band: quality.Band(q)}
			t := store.Threat{ID: k.Name, Severity: k.Severity, Confirmed: p.Confirmed,
				Branches: []store.ThreatBranch{{Packages: []store.ThreatPackage{p}}}}
			a := maturity.Assess(t, score, highQuality)[0]
			res.Impact, res.Maturity, res.Rule = a.Impact, a.Maturity, a.Rule
		}
		res.Alerted = res.Impact == maturity.Affected && res.Maturity == maturity.High
		res.Flagged = res.Impact == maturity.Affected || res.Impact == maturity.PotentiallyAffected
		truly := k.Truth == "affected"
		if res.Alerted {
			alerted++
			if truly {
				trueAlerts++
			} else {
				r.FalseAlerts = append(r.FalseAlerts, k.Name)
			}
		}
		if truly {
			affected++
			if res.Alerted {
				affectedAlerted++
			}
			if !res.Flagged {
				r.FalseReassurance = append(r.FalseReassurance, k.Name)
			}
			if k.Severity == store.SeverityHigh || k.Severity == store.SeverityCritical {
				severe++
				if res.Flagged {
					severeFlagged++
				} else {
					r.Missed = append(r.Missed, k.Name)
				}
			}
		}
		r.Results = append(r.Results, res)
	}
	r.Precision, r.Recall, r.AlertRecall = ratio(trueAlerts, alerted), ratio(severeFlagged, severe), ratio(affectedAlerted, affected)
	return r
}

func (r ApplicabilityReport) write(b *strings.Builder) {
	fmt.Fprintf(b, "Applicability, corpus version %s, maturity policy %s: %d cases\n", r.Version, maturity.Policy, len(r.Results))
	for _, res := range r.Results {
		mark := "  "
		if slices.Contains(r.FalseAlerts, res.Case.Name) || slices.Contains(r.FalseReassurance, res.Case.Name) {
			mark = "✗ "
		}
		fmt.Fprintf(b, "%s%-34s truth %-12s → %s %s%s\n", mark, res.Case.Name, res.Case.Truth, res.Impact, res.Maturity,
			map[bool]string{true: " (version undetermined)"}[res.Undetermined])
	}
	fmt.Fprintf(b, "confirmed impact precision %s (target 95%%), high and critical recall %s (target 90%%), alerted at once %s of the affected\n",
		pct(r.Precision), pct(r.Recall), pct(r.AlertRecall))
	fmt.Fprintf(b, "false alerts %v, false reassurance %v, missed %v\n", r.FalseAlerts, r.FalseReassurance, r.Missed)
}
