package store

import (
	"database/sql"
	"errors"
	"slices"
)

// Transition is a change of what the evidence establishes of a threat on a branch.
type Transition struct {
	ID       int64  `json:"id"`
	BranchID int64  `json:"-"`
	Threat   string `json:"threat"`
	// Names are every name the threat went by then, by which a later name finds it.
	Names            []string `json:"names"`
	Impact           string   `json:"impact"`
	Maturity         string   `json:"maturity"`
	PreviousImpact   string   `json:"previous_impact,omitempty"`
	PreviousMaturity string   `json:"previous_maturity,omitempty"`
	Rule             string   `json:"rule"`
	Evidence         []string `json:"evidence"`
	Policy           string   `json:"policy"`
	At               string   `json:"at"`
}

// AddTransitions records changes of impact or maturity.
func (s *Store) AddTransitions(ts []Transition) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, t := range ts {
		names, err := toJSON(t.Names)
		if err != nil {
			return err
		}
		evidence := t.Evidence
		if evidence == nil {
			evidence = []string{}
		}
		ev, err := toJSON(evidence)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO maturity_transition (branch_id, threat, names, impact, maturity,
			previous_impact, previous_maturity, rule, evidence, policy, at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			t.BranchID, t.Threat, names, t.Impact, t.Maturity, nullable(t.PreviousImpact),
			nullable(t.PreviousMaturity), t.Rule, ev, t.Policy, t.At); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Transitions returns the changes recorded on a branch, or on every branch of the scope,
// oldest first.
func (s *Store) Transitions(scope Scope, branchID int64) ([]Transition, error) {
	where, args := scope.filter("p.project_id")
	q := `SELECT t.id, t.branch_id, t.threat, t.names, t.impact, t.maturity, coalesce(t.previous_impact, ''),
		coalesce(t.previous_maturity, ''), t.rule, t.evidence, t.policy, t.at FROM maturity_transition t
		JOIN branch b ON b.id = t.branch_id JOIN repository p ON p.id = b.repository_id
		WHERE 1 = 1` + where
	if branchID != 0 {
		q += ` AND t.branch_id = ?`
		args = append(args, branchID)
	}
	return queryAll(s.db, func(row rowScanner) (Transition, error) {
		var t Transition
		var names, evidence string
		if err := row.Scan(&t.ID, &t.BranchID, &t.Threat, &names, &t.Impact, &t.Maturity, &t.PreviousImpact,
			&t.PreviousMaturity, &t.Rule, &evidence, &t.Policy, &t.At); err != nil {
			return t, err
		}
		FromJSON(names, &t.Names)
		FromJSON(evidence, &t.Evidence)
		return t, nil
	}, q+` ORDER BY t.id`, args...)
}

// LatestTransition returns the last change recorded of a threat on a branch, the threat
// found by any of its names, and false when none was.
func LatestTransition(ts []Transition, branchID int64, names []string) (Transition, bool) {
	for i := len(ts) - 1; i >= 0; i-- {
		t := ts[i]
		if t.BranchID == branchID && slices.ContainsFunc(t.Names, func(n string) bool { return slices.Contains(names, n) }) {
			return t, true
		}
	}
	return Transition{}, false
}

// BranchByID returns a branch by its id.
func (s *Store) BranchByID(id int64) (Branch, error) {
	b, err := scanBranch(s.db.QueryRow(`SELECT `+branchCols+` FROM branch b JOIN repository p ON p.id = b.repository_id
		WHERE b.id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Branch{}, ErrNotFound
	}
	return b, err
}
