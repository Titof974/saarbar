// Package maturity says, for each threat on each branch, what the evidence establishes:
// its impact, whether the branch is affected, and its maturity, how strongly the threat is
// connected to it.  The two are kept apart, and apart from severity, quality and the
// probability of exploitation: a HIGH maturity says the evidence ties the threat to the
// branch, not that anyone exploited it.
//
// The rules are documented and versioned, and every change of either state is recorded
// with the evidence that triggered it, the rule applied, the policy and the time.
package maturity

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/canarytech-io/saarbar/internal/periodic"
	"github.com/canarytech-io/saarbar/internal/quality"
	"github.com/canarytech-io/saarbar/internal/store"
)

// Policy is the version of the rules below.
const Policy = "m1"

// Impact states.
const (
	Affected            = "AFFECTED"
	PotentiallyAffected = "POTENTIALLY_AFFECTED"
	NotAffected         = "NOT_AFFECTED"
	ImpactUnknown       = "UNKNOWN"
)

// Maturity levels.
const (
	Unknown = "UNKNOWN"
	OK      = "OK"
	Low     = "LOW"
	Medium  = "MEDIUM"
	High    = "HIGH"
)

// DefaultHighQuality is the threat quality a HIGH maturity needs unless configured: GOOD.
const DefaultHighQuality = 60

// distributions are the ecosystems whose packages carry fixes backported under the
// upstream version, so that an upstream range does not settle them.
var distributions = []string{"Debian", "Ubuntu", "Alpine"}

// Assessment is what the evidence establishes of a threat on a branch.
type Assessment struct {
	Repository string `json:"repository"`
	Branch     string `json:"branch"`
	Impact     string `json:"impact"`
	Maturity   string `json:"maturity"`
	// Rule names the rule that set them, and Evidence what it read.
	Rule     string   `json:"rule"`
	Evidence []string `json:"evidence"`
}

// Assess applies the rules to a threat on each of its branches.  highQuality is the
// threat quality a HIGH maturity needs.
func Assess(t store.Threat, q quality.Score, highQuality int) []Assessment {
	out := make([]Assessment, 0, len(t.Branches))
	for _, b := range t.Branches {
		a := Assessment{Repository: b.Repository, Branch: b.Branch}
		a.Impact, a.Maturity, a.Rule, a.Evidence = assess(t, b, q, highQuality)
		out = append(out, a)
	}
	return out
}

func assess(t store.Threat, b store.ThreatBranch, q quality.Score, highQuality int) (impact, maturity, rule string, evidence []string) {
	impact, maturity, rule, evidence = derive(t, b, q, highQuality)
	// An analyst's override stands against what the rules derive, with its justification.
	// The impact it does not name follows from the maturity it sets, or from the evidence.
	d := b.Decision
	if d == nil || d.Action != store.TriageOverride || b.Dismissed {
		return impact, maturity, rule, evidence
	}
	derived := impact
	impact, maturity = d.Impact, d.Maturity
	if impact == "" {
		switch {
		case maturity == OK:
			impact = NotAffected
		case derived == Affected || derived == PotentiallyAffected:
			impact = derived
		default:
			impact = PotentiallyAffected
		}
	}
	return impact, maturity, "overridden by an analyst: " + d.Reason, append(evidence, fmt.Sprintf("triage:%d", d.ID))
}

// derive applies the rules to a threat on a branch.
func derive(t store.Threat, b store.ThreatBranch, q quality.Score, highQuality int) (impact, maturity, rule string, evidence []string) {
	decision := ""
	if d := b.Decision; d != nil {
		decision = fmt.Sprintf("triage:%d", d.ID)
	}
	// Affirmative evidence of non-applicability, first: an analyst's dismissal, a VEX
	// statement, or the affected version no longer installed.
	if b.Dismissed {
		if b.Decision.Action == store.TriageFalsePositive {
			return NotAffected, OK, "false positive: an analyst's attestation that the match is wrong",
				[]string{decision, "reason: " + b.Decision.Reason}
		}
		return NotAffected, OK, "dismissed: an analyst's attestation, with its reason",
			[]string{decision, "reason: " + b.Decision.Reason}
	}
	var active, compared, confirmed, backport []store.ThreatPackage
	allVEX := len(b.Packages) > 0
	for _, p := range b.Packages {
		if p.State == store.ThreatPast {
			continue
		}
		if p.VEX != "not_affected" && p.VEX != "fixed" {
			allVEX = false
		}
		active = append(active, p)
		if !p.Undetermined {
			compared = append(compared, p)
		}
		if p.Confirmed && !p.Undetermined {
			confirmed = append(confirmed, p)
		}
		if !p.Confirmed && slices.Contains(distributions, strings.SplitN(p.Ecosystem, ":", 2)[0]) {
			backport = append(backport, p)
		}
	}
	pkgs := func(ps []store.ThreatPackage) []string {
		var s []string
		for _, p := range ps {
			s = append(s, fmt.Sprintf("%s %s %s (%s)", p.Ecosystem, p.Package, p.Version, p.State))
		}
		return s
	}
	switch {
	case len(active) == 0 && len(b.Packages) > 0:
		return NotAffected, OK, "version exclusion: the last check no longer installs an affected version",
			pkgs(b.Packages)
	case len(active) == 0:
		return ImpactUnknown, Unknown, "no evidence evaluated", nil
	case allVEX:
		return NotAffected, OK, "VEX: a statement says not affected, or fixed", pkgs(active)
	}
	evidence = pkgs(active)
	if decision != "" {
		evidence = append(evidence, decision)
	}
	confirmedByAnalyst := b.Decision != nil && b.Decision.Action == store.TriageConfirm
	good := q.Value != nil && *q.Value >= highQuality

	// The impact: affected when a database's record matched an installed version; only
	// potentially when the comparison was undetermined, when only articles tell of it, or
	// when a distribution's package may carry a backported fix the range does not show.
	impact = PotentiallyAffected
	switch {
	case len(confirmed) > 0:
		impact = Affected
	case len(backport) > 0:
		return PotentiallyAffected, Medium, "backport uncertain: a distribution's package matched an upstream range; " +
			"its security tracker has not settled it", evidence
	}

	switch {
	case len(compared) == 0:
		return impact, Low, "product match: the package is installed, its version not confirmed affected", evidence
	case confirmedByAnalyst:
		return impact, High, "confirmed by an analyst, at a version-level match", evidence
	case len(confirmed) > 0 && good:
		return impact, High, fmt.Sprintf("version-level match, unrefuted, on evidence of quality %d (at least %d)",
			*q.Value, highQuality), evidence
	case len(confirmed) > 0:
		return impact, Medium, "version-level match; the evidence's quality is below what HIGH needs", evidence
	}
	return impact, Medium, "version-level match from articles only: no database confirms it yet", evidence
}

// Recorder records every change of what the evidence establishes, on a period and when
// asked, after a triage decision for one.  Between two passes the API's own assessment is
// current; the history may record a change up to a period late.
type Recorder struct {
	Store       *store.Store
	HighQuality int
	Period      time.Duration
	Log         *slog.Logger
	// Review, when set, is given every assessment after each pass of Run: the
	// notification policy, which re-notifies what changed materially and sends digests.
	Review func(ctx context.Context, now time.Time, assessed []Assessed) error

	mu sync.Mutex
}

// Run records at once, then on every period, until the context ends.
func (r *Recorder) Run(ctx context.Context) {
	periodic.Run(ctx, r.Period, func() {
		now := time.Now()
		n, assessed, err := r.record(now)
		if err != nil {
			r.Log.Error("recording threat maturity", "err", err)
			return
		}
		if n > 0 {
			r.Log.Info("threat maturity changed", "transitions", n)
		}
		if r.Review != nil {
			if err := r.Review(ctx, now, assessed); err != nil {
				r.Log.Error("reviewing the notifications", "err", err)
			}
		}
	})
}

// Record assesses every threat on every branch and records those whose impact or
// maturity changed since the last record, or that were never recorded.
func (r *Recorder) Record(now time.Time) (int, error) {
	n, _, err := r.record(now)
	return n, err
}

func (r *Recorder) record(now time.Time) (int, []Assessed, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	assessed, err := All(r.Store, r.HighQuality, now)
	if err != nil {
		return 0, nil, err
	}
	past, err := r.Store.Transitions(store.Everywhere, 0)
	if err != nil {
		return 0, nil, err
	}
	var add []store.Transition
	for _, as := range assessed {
		id := as.Branch.BranchID()
		last, ok := store.LatestTransition(past, id, as.Threat.Names)
		if ok && last.Impact == as.Impact && last.Maturity == as.Maturity {
			continue
		}
		tr := store.Transition{BranchID: id, Threat: as.Threat.ID, Names: as.Threat.Names, Impact: as.Impact,
			Maturity: as.Maturity, Rule: as.Rule, Evidence: as.Evidence, Policy: Policy, At: store.Stamp(now)}
		if ok {
			tr.PreviousImpact, tr.PreviousMaturity = last.Impact, last.Maturity
		}
		add = append(add, tr)
	}
	return len(add), assessed, r.Store.AddTransitions(add)
}

// Assessed is what the evidence establishes of a threat on one branch.
type Assessed struct {
	Threat store.Threat
	Branch store.ThreatBranch
	Assessment
}

// All assesses every threat on every branch now.
func All(st *store.Store, highQuality int, now time.Time) ([]Assessed, error) {
	a, err := quality.Assess(st, store.Everywhere, now)
	if err != nil {
		return nil, err
	}
	var out []Assessed
	for _, t := range a.Threats {
		for i, as := range Assess(t, a.Threat(t), highQuality) {
			out = append(out, Assessed{Threat: t, Branch: t.Branches[i], Assessment: as})
		}
	}
	return out, nil
}

// OnBranch assesses every threat on one branch now.
func OnBranch(st *store.Store, highQuality int, branchID int64, now time.Time) ([]Assessed, error) {
	all, err := All(st, highQuality, now)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(all, func(a Assessed) bool { return a.Branch.BranchID() != branchID }), nil
}

// Rank orders the maturity levels, UNKNOWN and OK lowest.
func Rank(level string) int {
	return map[string]int{Low: 1, Medium: 2, High: 3}[level]
}
