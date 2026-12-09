package store

import (
	"cmp"
	"slices"
	"strings"
)

// Threat is one vulnerability, as every kind of evidence tells it: the checks that report
// it, the advisories the advisory watch matched, and the articles a model read.  A
// vulnerability is the set of ids it is known by, so two pieces of evidence sharing an id
// are the same threat.  An article that gives no id is a threat of its own: what it reports
// is never joined to another by its package or its wording alone.
type Threat struct {
	// ID is the name the threat is shown by: a CVE when it has one, else its first id,
	// else article:<id>.
	ID  string   `json:"id"`
	IDs []string `json:"ids,omitempty"`
	// Summary and Severity are a database's when one records the vulnerability, the
	// article's otherwise.  The severity is the most severe any of them gives.
	Summary  string `json:"summary,omitempty"`
	Severity string `json:"severity"`
	// Confirmed is set when a vulnerability database records it: a check or the advisory
	// watch reports it.  A threat only articles report is unconfirmed.
	Confirmed    bool          `json:"confirmed"`
	Exploitation *Exploitation `json:"exploitation,omitempty"`
	// FirstSeen is the earliest time any evidence of it was recorded.
	FirstSeen string         `json:"first_seen"`
	Branches  []ThreatBranch `json:"branches"`
	// Advisories are the database records naming it, and Articles the articles that
	// report it.  Articles of one source count once: a source repeating itself is not
	// another source.
	Advisories []string        `json:"advisories,omitempty"`
	Articles   []ThreatArticle `json:"articles,omitempty"`
	Sources    int             `json:"article_sources,omitempty"`
	// Lineages counts the source families among the articles: a story reposted by
	// several outlets is one lineage of evidence, however many sources carry it.
	Lineages int `json:"article_lineages,omitempty"`
	// Contradictions are where its evidence disagrees: on the version that fixes a
	// package, or a VEX statement against a suppression or an article.  They are kept,
	// not settled.
	Contradictions []string `json:"contradictions,omitempty"`
	// Conflicts are the same, with the records that disagree.
	Conflicts []Conflict `json:"conflicts,omitempty"`
	// Names are every name the threat is compared by, which a decision records.
	Names []string `json:"-"`
}

// Named reports whether the threat goes by a name, compared without case: one of its ids,
// or article:<id> for an article giving none.
func (t Threat) Named(name string) bool {
	return slices.Contains(t.Names, strings.ToUpper(strings.TrimSpace(name)))
}

// Threat states on a branch.
const (
	// ThreatAffected is installed now: the branch's last succeeded check reports it, or a
	// watch matched it against that check's packages.
	ThreatAffected = "affected"
	// ThreatSuppressed is reported by the last check and suppressed by the checkout's
	// scanner configuration.
	ThreatSuppressed = "suppressed"
	// ThreatPast was matched against an earlier check's packages, and the last check
	// neither reports it nor was matched with it.
	ThreatPast = "past"
)

// ThreatBranch is a branch a threat concerns, and the packages it concerns there.
type ThreatBranch struct {
	id         int64
	Repository string `json:"repository"`
	Branch     string `json:"branch"`
	// ProjectID is the project of the branch's repository, and Project its slug.
	ProjectID int64           `json:"-"`
	Project   string          `json:"project"`
	CheckID   int64           `json:"check_id,omitempty"`
	State     string          `json:"state"`
	Packages  []ThreatPackage `json:"packages"`
	// Decision is the most recent decision made of the threat on the branch, and History
	// those before it, most recent first.
	Decision *Triage  `json:"decision,omitempty"`
	History  []Triage `json:"history,omitempty"`
	// Dismissed is set while a dismissal holds.
	Dismissed bool `json:"dismissed,omitempty"`
	// Impact and Maturity are what the evidence says of the threat on the branch, and
	// Rule the rule that said it; set by an assessment, empty until one is made.
	Impact   string `json:"impact,omitempty"`
	Maturity string `json:"maturity,omitempty"`
	Rule     string `json:"maturity_rule,omitempty"`
}

// BranchID is the branch's id.
func (b ThreatBranch) BranchID() int64 { return b.id }

// ThreatPackage is an installed package a threat concerns.
type ThreatPackage struct {
	Ecosystem    string `json:"ecosystem"`
	Package      string `json:"package"`
	Version      string `json:"version"`
	SourcePath   string `json:"source_path,omitempty"`
	FixedVersion string `json:"fixed_version,omitempty"`
	// Undetermined is set when the installed version could not be compared with what the
	// evidence says is affected.
	Undetermined bool   `json:"undetermined,omitempty"`
	State        string `json:"state"`
	// Confirmed is set when a vulnerability database's record matched it, a check's or
	// the advisory watch's, and not only an article; VEX is what a VEX statement says of
	// it, a check's finding.
	Confirmed bool   `json:"confirmed,omitempty"`
	VEX       string `json:"vex_status,omitempty"`
	// Historical is set when an article matched it from the articles already read.
	Historical bool `json:"historical,omitempty"`
}

// ThreatArticle is an article reporting a threat.
type ThreatArticle struct {
	ID        int64  `json:"id"`
	Source    string `json:"source"`
	Title     string `json:"title,omitempty"`
	URL       string `json:"url,omitempty"`
	SeenAt    string `json:"seen_at"`
	Extractor string `json:"extractor,omitempty"`
	// Family is the source family it belongs to, named by its earliest article.
	Family int64 `json:"family,omitempty"`
}

// ThreatQuery selects threats.
type ThreatQuery struct {
	// BranchID keeps the threats concerning that branch, and only that branch of them.
	BranchID int64
	// Past keeps the threats no branch is affected by any more, or that were dismissed on
	// every branch they are current on.  Without it, a threat is kept when it is current
	// on some branch, affected or suppressed, and not dismissed there.
	Past bool
}

// evidence is one piece of evidence of a threat on a branch.
type evidence struct {
	// names are the ids as threats compare them, ids as the evidence writes them.
	names     []string
	ids       []string
	branch    Branch
	checkID   int64
	pkg       ThreatPackage
	osvID     string // the database record, for a check's or the advisory watch's
	summary   string
	severity  string
	article   *Article
	at        string
	confirmed bool
	// vex is what a VEX statement says of a check's finding, and vexConflict whether it
	// contradicts the checkout's suppression; vexContradiction is another statement
	// saying otherwise.
	vex              string
	vexConflict      bool
	vexContradiction string
}

// Threats returns the threats of the scope's branches checked on a period: what CISA lists
// first, then the most severe, then what FIRST scores likelier to be exploited, then the
// most recently seen.  A threat is made of the scope's evidence alone, so what it says, its
// severity and the branches it lists included, is all the scope's.
func (s *Store) Threats(scope Scope, q ThreatQuery) ([]Threat, error) {
	all, err := s.evidence(scope, q.BranchID)
	if err != nil {
		return nil, err
	}
	// Union-find over the ids: evidence sharing a name is one threat.
	parent := map[string]string{}
	var find func(string) string
	find = func(n string) string {
		if p, ok := parent[n]; ok && p != n {
			root := find(p)
			parent[n] = root
			return root
		}
		parent[n] = n
		return n
	}
	for _, e := range all {
		for _, n := range e.names[1:] {
			if a, b := find(e.names[0]), find(n); a != b {
				parent[b] = a
			}
		}
	}
	groups := map[string][]evidence{}
	var order []string
	for _, e := range all {
		root := find(e.names[0])
		if _, ok := groups[root]; !ok {
			order = append(order, root)
		}
		groups[root] = append(groups[root], e)
	}

	var names []string
	for _, e := range all {
		names = append(names, e.names...)
	}
	known, err := s.Exploitations(names)
	if err != nil {
		return nil, err
	}
	families, err := s.Families()
	if err != nil {
		return nil, err
	}
	decided := map[int64]Decisions{}
	var out []Threat
	for _, root := range order {
		t := threatOf(groups[root], known, families)
		for i := range t.Branches {
			b := &t.Branches[i]
			decisions, ok := decided[b.id]
			if !ok {
				if decisions, err = s.Triages(b.id); err != nil {
					return nil, err
				}
				decided[b.id] = decisions
			}
			if of := decisions.Of(t.Names); len(of) > 0 {
				b.Decision, b.History, b.Dismissed = &of[0], of[1:], of[0].Holds()
			}
		}
		if q.Past || slices.ContainsFunc(t.Branches, func(b ThreatBranch) bool {
			return b.State != ThreatPast && !b.Dismissed
		}) {
			out = append(out, t)
		}
	}
	slices.SortStableFunc(out, func(a, b Threat) int {
		return cmp.Or(
			-CompareBool(a.Exploitation.Known(), b.Exploitation.Known()),
			cmp.Compare(SeverityOrder(a.Severity), SeverityOrder(b.Severity)),
			-cmp.Compare(EPSSScore(a.Exploitation), EPSSScore(b.Exploitation)),
			-strings.Compare(a.FirstSeen, b.FirstSeen))
	})
	return out, nil
}

// evidence reads every piece of evidence of the scope's branches checked on a period, or of
// one of them.
func (s *Store) evidence(scope Scope, branchID int64) ([]evidence, error) {
	branches, err := s.EnabledBranches()
	if err != nil {
		return nil, err
	}
	latest := map[int64]int64{}
	byID := map[int64]Branch{}
	var out []evidence
	for _, b := range branches {
		if !b.Monitored() || !scope.Has(b.ProjectID) || (branchID != 0 && b.ID != branchID) {
			continue
		}
		byID[b.ID] = b
		checkID, err := s.LatestSucceeded(b.ID)
		if err != nil {
			return nil, err
		}
		latest[b.ID] = checkID
		if checkID == 0 {
			continue
		}
		check, err := s.Check(checkID)
		if err != nil {
			return nil, err
		}
		findings, err := s.Findings(checkID, "")
		if err != nil {
			return nil, err
		}
		for _, f := range findings {
			state := ThreatAffected
			if f.Ignored {
				state = ThreatSuppressed
			}
			out = append(out, evidence{names: keys(f.Names()), ids: f.Names(), branch: b, checkID: checkID,
				osvID: f.OSVID, summary: f.Summary, severity: f.Severity, confirmed: true,
				vex: effectiveVEX(f), vexConflict: f.VEXConflict(), vexContradiction: f.VEXContradiction,
				at: cmp.Or(Deref(check.FinishedAt), check.QueuedAt), pkg: ThreatPackage{
					Ecosystem: f.Ecosystem, Package: f.Package, Version: f.Version,
					SourcePath: f.SourcePath, FixedVersion: f.FixedVersion, State: state}})
		}
	}
	current := func(branch, check int64) string {
		if check != 0 && check == latest[branch] {
			return ThreatAffected
		}
		return ThreatPast
	}
	// The branches read above are the scope's, and a match of any other is left out.
	matches, err := s.Matches(Everywhere, MatchQuery{BranchID: branchID})
	if err != nil {
		return nil, err
	}
	for _, m := range matches {
		b, ok := byID[m.BranchID]
		if !ok {
			continue
		}
		out = append(out, evidence{names: keys(m.Names()), ids: m.Names(), branch: b, checkID: m.CheckID,
			osvID: m.OSVID, summary: m.Summary, severity: m.Severity, confirmed: true, at: m.MatchedAt,
			pkg: ThreatPackage{Ecosystem: m.Ecosystem, Package: m.Package, Version: m.Version,
				SourcePath: m.SourcePath, FixedVersion: m.FixedVersion, Undetermined: m.Undetermined,
				State: current(m.BranchID, m.CheckID)}})
	}
	read, err := s.ArticleMatches(Everywhere, ArticleMatchQuery{BranchID: branchID})
	if err != nil {
		return nil, err
	}
	for _, m := range read {
		b, ok := byID[m.BranchID]
		if !ok {
			continue
		}
		names := keys(ArticleNames(m.Article))
		out = append(out, evidence{names: names, ids: m.Article.IDs, branch: b, checkID: m.CheckID, article: m.Article,
			summary: m.Article.Summary, severity: m.Article.Severity, at: m.MatchedAt,
			pkg: ThreatPackage{Ecosystem: m.Ecosystem, Package: m.Package, Version: m.Version,
				SourcePath: m.SourcePath, FixedVersion: m.FixedVersion, Undetermined: m.Undetermined,
				State: current(m.BranchID, m.CheckID), Historical: m.Historical()}})
	}
	return out, nil
}

// threatOf gathers the evidence of one threat.
func threatOf(group []evidence, known map[string]Exploitation, families map[int64]int64) Threat {
	t := Threat{Severity: SeverityUnknown}
	for _, e := range group {
		t.Confirmed = t.Confirmed || e.confirmed
	}
	var ids, compared []string
	branches := map[int64]*ThreatBranch{}
	var branchOrder []int64
	sources := map[string]bool{}
	lineages := map[int64]bool{}
	seenArticle := map[int64]bool{}
	for _, e := range group {
		for _, n := range e.names {
			if !slices.Contains(t.Names, n) {
				t.Names = append(t.Names, n)
			}
		}
		for _, id := range e.ids {
			if key := strings.ToUpper(strings.TrimSpace(id)); key != "" && !slices.Contains(compared, key) {
				compared = append(compared, key)
				ids = append(ids, strings.TrimSpace(id))
			}
		}
		// A database's account outranks an article's, whichever came first.
		if e.confirmed == t.Confirmed {
			t.Summary = cmp.Or(t.Summary, e.summary)
			if e.severity != "" && SeverityOrder(e.severity) < SeverityOrder(t.Severity) {
				t.Severity = e.severity
			}
		}
		if t.FirstSeen == "" || e.at < t.FirstSeen {
			t.FirstSeen = e.at
		}
		if e.osvID != "" && !slices.Contains(t.Advisories, e.osvID) {
			t.Advisories = append(t.Advisories, e.osvID)
		}
		if a := e.article; a != nil && !seenArticle[a.ID] {
			seenArticle[a.ID] = true
			sources[a.Source] = true
			// An article not grouped yet is a lineage of its own.
			family := cmp.Or(families[a.ID], a.ID)
			lineages[family] = true
			t.Articles = append(t.Articles, ThreatArticle{ID: a.ID, Source: a.Source, Title: a.Title,
				URL: a.URL, SeenAt: a.SeenAt, Extractor: a.Extractor, Family: family})
		}
		tb, ok := branches[e.branch.ID]
		if !ok {
			tb = &ThreatBranch{id: e.branch.ID, ProjectID: e.branch.ProjectID, Project: e.branch.Project, Repository: e.branch.Repository, Branch: e.branch.Name, State: ThreatPast}
			branches[e.branch.ID] = tb
			branchOrder = append(branchOrder, e.branch.ID)
		}
		tb.add(e)
	}
	t.Sources = len(sources)
	t.Lineages = len(lineages)
	t.Conflicts = conflicts(group)
	for _, c := range t.Conflicts {
		t.Contradictions = append(t.Contradictions, c.Text)
	}
	t.IDs = ids
	t.Exploitation = strongest(known, ids)
	t.ID = displayID(ids, group[0])
	for _, id := range branchOrder {
		t.Branches = append(t.Branches, *branches[id])
	}
	slices.SortFunc(t.Branches, func(a, b ThreatBranch) int {
		return cmp.Or(cmp.Compare(stateOrder(a.State), stateOrder(b.State)),
			strings.Compare(a.Repository, b.Repository), strings.Compare(a.Branch, b.Branch))
	})
	return t
}

// effectiveVEX is what a finding's VEX statement establishes: nothing when its issuer is
// not taken at its word, or another statement contradicts it.
func effectiveVEX(f Finding) string {
	if f.VEXUnauthoritative || f.VEXContradiction != "" {
		return ""
	}
	return f.VEXStatus
}

// add records a piece of evidence on the branch.  The same package found by several
// pieces is listed once, at its most current state.
func (tb *ThreatBranch) add(e evidence) {
	if stateOrder(e.pkg.State) < stateOrder(tb.State) {
		tb.State = e.pkg.State
	}
	if e.pkg.State != ThreatPast && e.checkID != 0 {
		tb.CheckID = e.checkID
	}
	for i, p := range tb.Packages {
		if p.Ecosystem == e.pkg.Ecosystem && p.Package == e.pkg.Package && p.Version == e.pkg.Version &&
			p.SourcePath == e.pkg.SourcePath {
			if stateOrder(e.pkg.State) < stateOrder(p.State) {
				p.State = e.pkg.State
			}
			// A database's comparison outranks an article's.
			p.Undetermined = p.Undetermined && e.pkg.Undetermined
			p.FixedVersion = cmp.Or(p.FixedVersion, e.pkg.FixedVersion)
			p.Confirmed = p.Confirmed || e.confirmed
			p.Historical = p.Historical || e.pkg.Historical
			p.VEX = cmp.Or(p.VEX, e.vex)
			tb.Packages[i] = p
			return
		}
	}
	pkg := e.pkg
	pkg.Confirmed, pkg.VEX = e.confirmed, e.vex
	tb.Packages = append(tb.Packages, pkg)
}

// displayID is the name a threat is shown by.
func displayID(ids []string, first evidence) string {
	for _, id := range ids {
		if strings.HasPrefix(strings.ToUpper(id), "CVE-") {
			return strings.ToUpper(id)
		}
	}
	if len(ids) > 0 {
		return ids[0]
	}
	// An article giving no id: article:<id>, as its name is written.
	return strings.ToLower(first.names[0])
}

// keys are the ids as threats compare them: without case, which an article may not keep.
func keys(names []string) []string {
	var out []string
	for _, n := range names {
		n = strings.ToUpper(strings.TrimSpace(n))
		if n != "" && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

func stateOrder(s string) int {
	return slices.Index([]string{ThreatAffected, ThreatSuppressed, ThreatPast}, s)
}

// SeverityOrder ranks a severity, the most severe first and what is none of them last.
func SeverityOrder(s string) int {
	if i := slices.Index(Severities, s); i >= 0 {
		return i
	}
	return len(Severities)
}

// CompareBool orders false before true, as cmp.Compare orders numbers.
func CompareBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	}
	return -1
}

// Deref is what a nullable column holds, empty for null.
func Deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
