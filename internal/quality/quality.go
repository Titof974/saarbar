// Package quality scores the evidence the server holds, 0 to 100, three ways: a source by
// its record, an article by what it gives, a threat by the evidence gathered for it.  The
// scores are ordinal quality indicators, not probabilities.
//
// Each score is a weighted sum of components, each 0 to 100, with an explanation and the
// evidence it was computed from.  The scoring is deterministic: the same evidence under the
// same policy makes the same score, and no model takes part.  A component that cannot be
// evaluated, for want of what it reads, is left out and the others' weights are scaled up;
// a score none of whose components can be is NOT_EVALUATED.
package quality

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/canarytech-io/saarbar/internal/store"
)

// Policy is the version of the scoring below; a change of a weight or a rule changes it.
const Policy = "q1"

// The bands a score falls in.
const (
	Poor         = "POOR"
	Limited      = "LIMITED"
	Good         = "GOOD"
	Strong       = "STRONG"
	NotEvaluated = "NOT_EVALUATED"
)

// Band is the band of a score: 0–39 POOR, 40–59 LIMITED, 60–79 GOOD, 80–100 STRONG.
func Band(v int) string {
	switch {
	case v >= 80:
		return Strong
	case v >= 60:
		return Good
	case v >= 40:
		return Limited
	}
	return Poor
}

// Score is a quality score and what it was made of.
type Score struct {
	// Value is nil when the score is NOT_EVALUATED.
	Value *int   `json:"value,omitempty"`
	Band  string `json:"band"`
	// Provisional marks a source scored on too short a record: its influence on the
	// threats it reports is bounded.
	Provisional bool        `json:"provisional,omitempty"`
	Components  []Component `json:"components"`
	Explanation string      `json:"explanation"`
	// Evidence names what the score read: articles, advisories, decisions.
	Evidence    []string `json:"evidence,omitempty"`
	Policy      string   `json:"policy"`
	EvaluatedAt string   `json:"evaluated_at"`
}

// Component is one part of a score.
type Component struct {
	Name   string `json:"name"`
	Weight int    `json:"weight"`
	// Value is nil when the component could not be evaluated.
	Value *int   `json:"value,omitempty"`
	Note  string `json:"note"`
}

func component(name string, weight, value int, note string, args ...any) Component {
	v := min(max(value, 0), 100)
	return Component{Name: name, Weight: weight, Value: &v, Note: fmt.Sprintf(note, args...)}
}

func unevaluated(name string, weight int, note string) Component {
	return Component{Name: name, Weight: weight, Note: note}
}

// total sums the components evaluated, their weights scaled to 100.
func total(components []Component, evidence []string, at time.Time) Score {
	s := Score{Components: components, Evidence: evidence, Policy: Policy, EvaluatedAt: store.Stamp(at)}
	weight, sum := 0, 0
	var parts []string
	for _, c := range components {
		if c.Value == nil {
			continue
		}
		weight += c.Weight
		sum += c.Weight * *c.Value
		parts = append(parts, fmt.Sprintf("%s %d", c.Name, *c.Value))
	}
	if weight == 0 {
		s.Band = NotEvaluated
		s.Explanation = "nothing to evaluate it by"
		return s
	}
	v := (sum + weight/2) / weight
	s.Value = &v
	s.Band = Band(v)
	s.Explanation = strings.Join(parts, ", ")
	return s
}

// ArticleFacts is what is known of an article besides itself: whether a vulnerability
// database records what it reports, and whether a database's fix differs from its.
type ArticleFacts struct {
	Confirmed  bool
	Contradict bool
}

// Article scores what an article gives: how specific, traceable, complete and timely it
// is, and whether a database confirmed it.  An article reporting no vulnerability, or not
// read, is NOT_EVALUATED.
func Article(a store.Article, facts ArticleFacts, at time.Time) Score {
	evidence := []string{fmt.Sprintf("article:%d", a.ID)}
	if a.State != store.ArticleExtracted || !a.Vulnerability {
		return total(nil, evidence, at)
	}
	// Specificity: identifiers, packages with their ecosystem, the versions affected.
	spec, notes := 0, []string{}
	if len(a.IDs) > 0 {
		spec += 30
		notes = append(notes, "identifiers")
	}
	if len(a.Packages) > 0 {
		spec += 25
		withEco, withVersions := 0, 0
		for _, p := range a.Packages {
			if p.Ecosystem != "" {
				withEco++
			}
			if p.Introduced != "" || p.Fixed != "" || p.LastAffected != "" || len(p.Versions) > 0 {
				withVersions++
			}
		}
		spec += 15 * withEco / len(a.Packages)
		spec += 30 * withVersions / len(a.Packages)
		notes = append(notes, fmt.Sprintf("%d of %d packages with versions", withVersions, len(a.Packages)))
	}
	components := []Component{component("specificity", 35, spec, "%s", strings.Join(notes, ", "))}

	// Traceability: the sources it cites.  Known for the articles read since links are kept.
	if a.Fingerprint == "" && a.Links == nil {
		components = append(components, unevaluated("traceability", 20, "read before its links were kept"))
	} else {
		v := map[bool]int{true: 100, false: 0}[len(a.Links) >= 3]
		if n := len(a.Links); n > 0 && n < 3 {
			v = 60
		}
		components = append(components, component("traceability", 20, v, "%d links", len(a.Links)))
	}

	comp := 0
	if a.Summary != "" {
		comp += 40
	}
	if a.Severity != "" && a.Severity != store.SeverityUnknown {
		comp += 30
	}
	if slices.ContainsFunc(a.Packages, func(p store.ArticlePackage) bool { return p.Fixed != "" }) {
		comp += 30
	}
	components = append(components, component("completeness", 15, comp, "summary, severity, fix"))

	// Currency: dated, and seen soon after it was published.
	if a.Published == "" {
		components = append(components, component("currency", 10, 30, "undated"))
	} else {
		pub, err1 := store.ParseTime(a.Published)
		seen, err2 := store.ParseTime(a.SeenAt)
		v := 60
		if err1 == nil && err2 == nil && seen.Sub(pub) <= 72*time.Hour {
			v = 100
		}
		components = append(components, component("currency", 10, v, "published %s", a.Published))
	}

	// Accuracy: a database records what it reports, at the fix it gives.
	switch {
	case len(a.IDs) == 0:
		components = append(components, unevaluated("accuracy", 20, "no identifier to compare"))
	case facts.Contradict:
		components = append(components, component("accuracy", 20, 30, "a database gives another fix"))
	case facts.Confirmed:
		components = append(components, component("accuracy", 20, 100, "a database records it"))
	default:
		components = append(components, component("accuracy", 20, 50, "no database records it yet"))
	}
	return total(components, evidence, at)
}

// minRecord is how many articles reporting a vulnerability under an identifier a source
// needs for its score to be more than provisional.
const minRecord = 5

// SourceRecord is what a source has published, as the threats tell it.
type SourceRecord struct {
	Articles []store.Article
	// Confirmed and Dismissed hold the articles whose threat a database records, and
	// those whose threat was dismissed on every branch it concerns.
	Confirmed, Dismissed map[int64]bool
}

// Source scores a source by its record: how often a database confirmed what it reported,
// how often it was dismissed, and how specific and traceable its articles are.  A source
// with fewer than minRecord articles reporting a vulnerability under an identifier is
// provisional.
func Source(name string, r SourceRecord, at time.Time) Score {
	var reporting, identified, confirmed, dismissed, linked int
	specificity, evaluated := 0, 0
	var evidence []string
	for _, a := range r.Articles {
		if a.State != store.ArticleExtracted || !a.Vulnerability {
			continue
		}
		reporting++
		evidence = append(evidence, fmt.Sprintf("article:%d", a.ID))
		if len(a.IDs) > 0 {
			identified++
			if r.Confirmed[a.ID] {
				confirmed++
			}
		}
		if r.Dismissed[a.ID] {
			dismissed++
		}
		if len(a.Links) > 0 {
			linked++
		}
		s := Article(a, ArticleFacts{Confirmed: r.Confirmed[a.ID]}, at)
		if len(s.Components) > 0 && s.Components[0].Value != nil {
			specificity += *s.Components[0].Value
			evaluated++
		}
	}
	if reporting == 0 {
		return total(nil, nil, at)
	}
	var components []Component
	if identified > 0 {
		components = append(components, component("accuracy", 45, 100*confirmed/identified,
			"%d of %d identified reports recorded by a database", confirmed, identified))
	} else {
		components = append(components, unevaluated("accuracy", 45, "no report gives an identifier"))
	}
	components = append(components,
		component("false alarms", 15, 100-100*dismissed/reporting, "%d of %d reports dismissed", dismissed, reporting),
		component("specificity", 25, specificity/max(evaluated, 1), "the mean of its articles'"),
		component("transparency", 15, 100*linked/reporting, "%d of %d reports cite sources", linked, reporting))
	s := total(components, evidence, at)
	if identified < minRecord && s.Value != nil {
		s.Provisional = true
		s.Explanation += fmt.Sprintf("; provisional: %d identified reports, %d needed", identified, minRecord)
	}
	return s
}

// provisionalCap bounds what a provisional source can bring to a threat's score.
const provisionalCap = 60

// Threat scores the evidence gathered for a threat: how much of it is stated, how many
// independent lineages and how good the best of their sources, whether it contradicts
// itself, and how precisely it matches the installed versions.  It counts lineages, not
// articles, and takes the best source, not their mean.
func Threat(t store.Threat, sources map[string]Score, at time.Time) Score {
	var evidence []string
	for _, a := range t.Advisories {
		evidence = append(evidence, "advisory:"+a)
	}
	for _, a := range t.Articles {
		evidence = append(evidence, fmt.Sprintf("article:%d", a.ID))
	}

	// Coverage: identified, versions compared, a fix known.
	cov, packages, compared, fixed := 0, 0, 0, 0
	for _, b := range t.Branches {
		for _, p := range b.Packages {
			packages++
			if !p.Undetermined {
				compared++
			}
			if p.FixedVersion != "" {
				fixed++
			}
		}
	}
	if len(t.IDs) > 0 && !strings.HasPrefix(t.ID, "article:") {
		cov += 40
	}
	if packages > 0 {
		cov += 30 * compared / packages
		cov += 30 * fixed / packages
	}
	components := []Component{component("coverage", 25, cov, "identifiers, %d of %d packages compared, %d with a fix",
		compared, packages, fixed)}

	// Independence: a database's record is a lineage of its own; articles count by family.
	lineages := t.Lineages
	if lineages == 0 {
		lineages = t.Sources
	}
	ind := map[int]int{0: 0, 1: 40, 2: 70}[min(lineages, 2)]
	if lineages >= 3 {
		ind = 85
	}
	if t.Confirmed {
		ind = max(ind, 80) + min(lineages, 2)*10
	}
	note := fmt.Sprintf("%d article lineages", lineages)
	if t.Confirmed {
		note = "a database records it, and " + note
	}
	components = append(components, component("independence", 25, ind, "%s", note))

	// Source quality: the best source reporting it; a database counts as a strong one.
	best, from := -1, ""
	for _, a := range t.Articles {
		s, ok := sources[a.Source]
		if !ok || s.Value == nil {
			continue
		}
		v := *s.Value
		if s.Provisional {
			v = min(v, provisionalCap)
		}
		if v > best {
			best, from = v, a.Source
		}
	}
	switch {
	case t.Confirmed:
		components = append(components, component("source quality", 20, 90, "a vulnerability database"))
	case best >= 0:
		components = append(components, component("source quality", 20, best, "%s, the best of its sources", from))
	default:
		components = append(components, unevaluated("source quality", 20, "no source scored yet"))
	}

	components = append(components, component("consistency", 15, 100-50*len(t.Contradictions),
		"%d contradictions", len(t.Contradictions)))
	if packages > 0 {
		components = append(components, component("precision", 15, 100*compared/packages,
			"%d of %d installed versions compared with the affected ones", compared, packages))
	} else {
		components = append(components, unevaluated("precision", 15, "no installed package"))
	}
	return total(components, evidence, at)
}

// Sources scores every source of the articles given, by the threats they reported.
func Sources(articles []store.Article, threats []store.Threat, at time.Time) map[string]Score {
	confirmed, dismissed := map[int64]bool{}, map[int64]bool{}
	for _, t := range threats {
		allDismissed := len(t.Branches) > 0
		for _, b := range t.Branches {
			allDismissed = allDismissed && b.Dismissed
		}
		for _, a := range t.Articles {
			if t.Confirmed {
				confirmed[a.ID] = true
			}
			if allDismissed {
				dismissed[a.ID] = true
			}
		}
	}
	bySource := map[string][]store.Article{}
	for _, a := range articles {
		bySource[a.Source] = append(bySource[a.Source], a)
	}
	out := map[string]Score{}
	for name, list := range bySource {
		out[name] = Source(name, SourceRecord{Articles: list, Confirmed: confirmed, Dismissed: dismissed}, at)
	}
	return out
}

// Label is how a score reads in a list: its band and value, or that it is not evaluated.
func (s Score) Label() string {
	if s.Value == nil {
		return "not evaluated"
	}
	label := fmt.Sprintf("%s %d", strings.ToLower(s.Band), *s.Value)
	if s.Provisional {
		label += " (provisional)"
	}
	return label
}

// Detail is what a score was made of, one component a line.
func (s Score) Detail() string {
	var lines []string
	for _, c := range s.Components {
		v := "—"
		if c.Value != nil {
			v = fmt.Sprint(*c.Value)
		}
		lines = append(lines, fmt.Sprintf("%s (×%d): %s, %s", c.Name, c.Weight, v, c.Note))
	}
	lines = append(lines, "policy "+s.Policy+"; an ordinal indicator, not a probability")
	return strings.Join(lines, "\n")
}

// recordWindow is how far back a source's record is read.
const recordWindow = 365 * 24 * time.Hour

// Assessment is the quality of what the server holds, scored as of one moment.
type Assessment struct {
	Sources map[string]Score
	// Threats is every threat of the scope assessed for, past ones included; contradicted
	// holds the articles a database gives another fix than, and confirmed those a database
	// records.
	Threats      []store.Threat
	contradicted map[int64]bool
	confirmed    map[int64]bool
	at           time.Time
}

// Assess scores the sources by their record over the last year, as of a moment, for the
// threats of a scope and the articles to be scored by.  A source's record is public
// intelligence, and every project's threats make it, so that a threat is as mature whoever
// looks at it; the threats handed back are the scope's alone.
func Assess(s *store.Store, scope store.Scope, at time.Time) (*Assessment, error) {
	threats, err := s.Threats(store.Everywhere, store.ThreatQuery{Past: true})
	if err != nil {
		return nil, err
	}
	articles, err := s.Articles(store.ArticleQuery{Read: true, Since: store.Stamp(at.Add(-recordWindow)), Lean: true})
	if err != nil {
		return nil, err
	}
	a := &Assessment{Threats: threats, contradicted: map[int64]bool{}, confirmed: map[int64]bool{}, at: at}
	for _, t := range threats {
		for _, art := range t.Articles {
			if t.Confirmed {
				a.confirmed[art.ID] = true
			}
			mark := fmt.Sprintf("article %d", art.ID)
			if slices.ContainsFunc(t.Contradictions, func(c string) bool {
				return strings.HasPrefix(c, "the fix for") && strings.Contains(c, mark)
			}) {
				a.contradicted[art.ID] = true
			}
		}
	}
	a.Sources = Sources(articles, threats, a.at)
	if !scope.All() {
		if a.Threats, err = s.Threats(scope, store.ThreatQuery{Past: true}); err != nil {
			return nil, err
		}
	}
	return a, nil
}

// Threat scores a threat.
func (a *Assessment) Threat(t store.Threat) Score { return Threat(t, a.Sources, a.at) }

// Article scores an article.
func (a *Assessment) Article(art store.Article) Score {
	return Article(art, ArticleFacts{Confirmed: a.confirmed[art.ID],
		Contradict: a.contradicted[art.ID]}, a.at)
}
