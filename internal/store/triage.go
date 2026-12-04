package store

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// Triage actions.
const (
	// TriageDismiss says a threat does not apply to the branch: a false positive, or an
	// installed package the vulnerability cannot reach.  It holds until its day, if given.
	TriageDismiss = "dismiss"
	// TriageConfirm says it does, which matters most of a threat only articles report.
	TriageConfirm = "confirm"
	// TriageReopen takes the decision before it back.
	TriageReopen = "reopen"
	// TriageFalsePositive says the match itself is wrong: the vulnerability is not in what
	// is installed.  It holds as a dismissal does, and counts against the source.
	TriageFalsePositive = "false_positive"
	// TriageOverride sets the threat's maturity, and optionally its impact, on the branch,
	// against what the rules derive, with the justification as its reason.
	TriageOverride = "override"
	// TriageExploited records an analyst's evidence that the vulnerability is exploited.  It
	// marks the threat exploited, and changes neither its maturity nor its impact.
	TriageExploited = "exploited"
)

// Scopes of a decision: how far it reaches from the branch it was made on.  A decision for
// the whole project reaches every branch of the branch's project, and no other: what one
// project decides of a threat says nothing of another's software.
const (
	ScopeBranch     = "branch"
	ScopeRepository = "repository"
	ScopeProject    = "project"
	// ScopeOrganization is what a project's scope was called when the server had one
	// organization, still accepted for it.
	ScopeOrganization = "organization"
)

// Triage is what someone decided of a threat on a branch, and why.
type Triage struct {
	ID int64 `json:"id"`
	// IDs are the ids the threat was known by when it was decided.  The decision names
	// the threat known by any of them, whatever other ids it gains later.
	IDs    []string `json:"ids"`
	Action string   `json:"action"`
	Reason string   `json:"reason"`
	// Until is the last day a dismissal holds, empty for no end.
	Until string `json:"until,omitempty"`
	// By is the login that decided, or "a token".
	By string `json:"by"`
	At string `json:"at"`
	// Lapsed is set on a dismissal whose last day has passed.
	Lapsed bool `json:"lapsed,omitempty"`
	// Scope is how far it reaches: the branch, the repository, or the project.
	Scope string `json:"scope"`
	// Maturity and Impact are what an override sets.
	Maturity string `json:"maturity,omitempty"`
	Impact   string `json:"impact,omitempty"`
	// Repository and Branch are where it was made.
	Repository string `json:"repository,omitempty"`
	Branch     string `json:"branch,omitempty"`
}

// Holds reports whether a decision dismisses its threat now: a dismissal not lapsed, or a
// false positive.
func (t *Triage) Holds() bool {
	return t != nil && (t.Action == TriageDismiss && !t.Lapsed || t.Action == TriageFalsePositive)
}

// AddTriage records a decision on a branch, and returns it as stored.
func (s *Store) AddTriage(branchID int64, t Triage) (Triage, error) {
	switch t.Action {
	case TriageDismiss, TriageConfirm, TriageReopen, TriageFalsePositive, TriageOverride, TriageExploited:
	default:
		return Triage{}, fmt.Errorf("action %q is none of dismiss, false_positive, confirm, override, exploited and reopen", t.Action)
	}
	switch t.Scope {
	case "":
		t.Scope = ScopeBranch
	case ScopeOrganization:
		t.Scope = ScopeProject
	case ScopeBranch, ScopeRepository, ScopeProject:
	default:
		return Triage{}, fmt.Errorf("scope %q is none of branch, repository and project", t.Scope)
	}
	if t.Action == TriageOverride {
		switch t.Maturity = strings.ToUpper(strings.TrimSpace(t.Maturity)); t.Maturity {
		case "HIGH", "MEDIUM", "LOW", "OK":
		default:
			return Triage{}, fmt.Errorf("an override sets a maturity: HIGH, MEDIUM, LOW or OK, not %q", t.Maturity)
		}
		switch t.Impact = strings.ToUpper(strings.TrimSpace(t.Impact)); t.Impact {
		case "", "AFFECTED", "POTENTIALLY_AFFECTED", "NOT_AFFECTED":
		default:
			return Triage{}, fmt.Errorf("impact %q is none of AFFECTED, POTENTIALLY_AFFECTED and NOT_AFFECTED", t.Impact)
		}
	} else if t.Maturity != "" || t.Impact != "" {
		return Triage{}, fmt.Errorf("only an override sets a maturity or an impact")
	}
	t.Reason = strings.TrimSpace(t.Reason)
	if t.Reason == "" {
		return Triage{}, fmt.Errorf("a reason is required: the decision is read later by others")
	}
	if t.Until != "" {
		if t.Action != TriageDismiss {
			return Triage{}, fmt.Errorf("only a dismissal takes an end day")
		}
		if _, err := time.Parse(time.DateOnly, t.Until); err != nil {
			return Triage{}, fmt.Errorf("until %q is not a day such as 2026-12-31", t.Until)
		}
	}
	t.IDs = keys(t.IDs)
	if len(t.IDs) == 0 {
		return Triage{}, fmt.Errorf("the decision names no threat")
	}
	ids, err := toJSON(t.IDs)
	if err != nil {
		return Triage{}, err
	}
	t.At = Now()
	res, err := s.db.Exec(`INSERT INTO triage (branch_id, ids, action, reason, until, by, at, scope, maturity, impact)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, branchID, ids, t.Action, t.Reason, nullable(t.Until), t.By, t.At,
		t.Scope, nullable(t.Maturity), nullable(t.Impact))
	if err != nil {
		return Triage{}, err
	}
	t.ID, err = res.LastInsertId()
	t.Lapsed = lapsed(t)
	return t, err
}

// Triages returns the decisions reaching a branch, most recent first: those made on it,
// those made on another branch of its repository for the whole repository, and those made
// on another branch of its project for the whole project.
func (s *Store) Triages(branchID int64) (Decisions, error) {
	return queryAll(s.db, func(row rowScanner) (Triage, error) {
		var t Triage
		var ids string
		if err := row.Scan(&t.ID, &ids, &t.Action, &t.Reason, &t.Until, &t.By, &t.At, &t.Scope,
			&t.Maturity, &t.Impact, &t.Repository, &t.Branch); err != nil {
			return t, err
		}
		FromJSON(ids, &t.IDs)
		t.Lapsed = lapsed(t)
		return t, nil
	}, `SELECT t.id, t.ids, t.action, t.reason, coalesce(t.until, ''), t.by, t.at, t.scope,
		coalesce(t.maturity, ''), coalesce(t.impact, ''), p.name, b.name
		FROM triage t JOIN branch b ON b.id = t.branch_id JOIN repository p ON p.id = b.repository_id
		WHERE t.branch_id = ?
		   OR (t.scope = 'repository' AND b.repository_id = (SELECT repository_id FROM branch WHERE id = ?))
		   OR (t.scope = 'project' AND p.project_id = (SELECT r.project_id FROM branch o
		       JOIN repository r ON r.id = o.repository_id WHERE o.id = ?))
		ORDER BY t.at DESC, t.id DESC`, branchID, branchID, branchID)
}

// lapsed reports whether a dismissal's last day has passed.
func lapsed(t Triage) bool {
	return t.Action == TriageDismiss && t.Until != "" && time.Now().UTC().Format(time.DateOnly) > t.Until
}

// Decisions are a branch's decisions, most recent first.
type Decisions []Triage

// Of returns the decisions naming a threat known by any of the names, most recent first.
func (d Decisions) Of(names []string) []Triage {
	wanted := keys(names)
	var out []Triage
	for _, t := range d {
		if slices.ContainsFunc(t.IDs, func(id string) bool { return slices.Contains(wanted, id) }) {
			out = append(out, t)
		}
	}
	return out
}

// Dismissal returns the dismissal holding for a threat known by any of the names: the most
// recent decision naming it, when that is a dismissal that has not lapsed.  Nil otherwise.
func (d Decisions) Dismissal(names []string) *Triage {
	of := d.Of(names)
	if len(of) == 0 || !of[0].Holds() {
		return nil
	}
	return &of[0]
}

// ArticleNames are the names an article's threat is known by: the ids it gives, or the
// article itself when it gives none.
func ArticleNames(a *Article) []string {
	if len(a.IDs) > 0 {
		return a.IDs
	}
	return []string{fmt.Sprintf("article:%d", a.ID)}
}
