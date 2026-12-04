package store

import (
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Alert states.
const (
	AlertOpen         = "OPEN"
	AlertAcknowledged = "ACKNOWLEDGED"
	AlertResolved     = "RESOLVED"
	// AlertEscalated is an event, not a state: the alert was told again, unacknowledged.
	AlertEscalated = "ESCALATED"
)

// System is who the server's own changes of an alert are by.
const System = "saarbar"

// Alert is the life of an actionable notification of a threat on a branch.
type Alert struct {
	ID             int64        `json:"id"`
	BranchID       int64        `json:"-"`
	ProjectID      int64        `json:"-"`
	Repository     string       `json:"repository"`
	Branch         string       `json:"branch"`
	Threat         string       `json:"threat"`
	Names          []string     `json:"names"`
	Severity       string       `json:"severity"`
	Summary        string       `json:"summary,omitempty"`
	Maturity       string       `json:"maturity"`
	State          string       `json:"state"`
	OpenedAt       string       `json:"opened_at"`
	AcknowledgedBy string       `json:"acknowledged_by,omitempty"`
	AcknowledgedAt string       `json:"acknowledged_at,omitempty"`
	ResolvedBy     string       `json:"resolved_by,omitempty"`
	ResolvedAt     string       `json:"resolved_at,omitempty"`
	EscalatedAt    string       `json:"escalated_at,omitempty"`
	PreviousID     int64        `json:"previous_id,omitempty"`
	Events         []AlertEvent `json:"events,omitempty"`
}

// AlertEvent is one change of an alert.
type AlertEvent struct {
	State string `json:"state"`
	By    string `json:"by"`
	Note  string `json:"note,omitempty"`
	At    string `json:"at"`
}

// Of reports whether the alert is of the threat known by any of the names.
func (a Alert) Of(names []string) bool {
	wanted := keys(names)
	return slices.ContainsFunc(a.Names, func(n string) bool { return slices.Contains(wanted, n) })
}

const alertCols = `a.id, a.branch_id, p.project_id, p.name, b.name, a.threat, a.names, a.severity, a.summary, a.maturity, a.state,
	a.opened_at, coalesce(a.acknowledged_by, ''), coalesce(a.acknowledged_at, ''), coalesce(a.resolved_by, ''),
	coalesce(a.resolved_at, ''), coalesce(a.escalated_at, ''), coalesce(a.previous_id, 0)
	FROM threat_alert a JOIN branch b ON b.id = a.branch_id JOIN repository p ON p.id = b.repository_id`

func scanAlert(row interface{ Scan(...any) error }) (Alert, error) {
	var a Alert
	var names string
	err := row.Scan(&a.ID, &a.BranchID, &a.ProjectID, &a.Repository, &a.Branch, &a.Threat, &names, &a.Severity, &a.Summary,
		&a.Maturity, &a.State, &a.OpenedAt, &a.AcknowledgedBy, &a.AcknowledgedAt, &a.ResolvedBy, &a.ResolvedAt,
		&a.EscalatedAt, &a.PreviousID)
	if err != nil {
		return a, err
	}
	FromJSON(names, &a.Names)
	return a, nil
}

// AlertQuery selects alerts.
type AlertQuery struct {
	BranchID int64
	// States keeps those in these states; empty keeps every one.
	States []string
}

// Alerts returns the alerts of the scope's branches, the most recently opened first, with
// their events.
func (s *Store) Alerts(scope Scope, q AlertQuery) ([]Alert, error) {
	where, args := scope.filter("p.project_id")
	query := `SELECT ` + alertCols + ` WHERE 1 = 1` + where
	if q.BranchID != 0 {
		query += ` AND a.branch_id = ?`
		args = append(args, q.BranchID)
	}
	if len(q.States) > 0 {
		in, states := inList(q.States)
		query += ` AND a.state IN (` + in + `)`
		args = append(args, states...)
	}
	out, err := queryAll(s.db, scanAlert, query+` ORDER BY a.id DESC`, args...)
	if err != nil {
		return nil, err
	}
	for i := range out {
		if out[i].Events, err = s.alertEvents(out[i].ID); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// AlertByID returns an alert with its events.
func (s *Store) AlertByID(id int64) (Alert, error) {
	a, err := scanAlert(s.db.QueryRow(`SELECT `+alertCols+` WHERE a.id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Alert{}, ErrNotFound
	}
	if err != nil {
		return Alert{}, err
	}
	a.Events, err = s.alertEvents(id)
	return a, err
}

func (s *Store) alertEvents(id int64) ([]AlertEvent, error) {
	return queryAll(s.db, func(row rowScanner) (AlertEvent, error) {
		var e AlertEvent
		err := row.Scan(&e.State, &e.By, &e.Note, &e.At)
		return e, err
	}, `SELECT state, by, note, at FROM threat_alert_event WHERE alert_id = ? ORDER BY id`, id)
}

// unresolved returns the alert of a threat on a branch not yet resolved, if any, and the
// last resolved one otherwise.
func unresolved(tx *sql.Tx, branchID int64, names []string) (open, last *Alert, err error) {
	for rows, err := range eachRow(tx, `SELECT `+alertCols+` WHERE a.branch_id = ? ORDER BY a.id DESC`, branchID) {
		if err != nil {
			return nil, nil, err
		}
		a, err := scanAlert(rows)
		if err != nil {
			return nil, nil, err
		}
		if !a.Of(names) {
			continue
		}
		if a.State != AlertResolved {
			return &a, nil, nil
		}
		if last == nil {
			last = &a
		}
	}
	return nil, last, nil
}

func addEvent(tx *sql.Tx, id int64, state, by, note string) error {
	_, err := tx.Exec(`INSERT INTO threat_alert_event (alert_id, state, by, note, at) VALUES (?, ?, ?, ?, ?)`,
		id, state, by, note, Now())
	return err
}

// OpenAlert opens an alert of a threat told at once on a branch, unless one is open or
// acknowledged: then its maturity is brought up to date.  It reports whether it opened one.
func (s *Store) OpenAlert(branchID int64, threat string, names []string, severity, summary, maturity, note string) (bool, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	open, last, err := unresolved(tx, branchID, names)
	if err != nil {
		return false, err
	}
	if open != nil {
		if _, err := tx.Exec(`UPDATE threat_alert SET maturity = ? WHERE id = ?`, maturity, open.ID); err != nil {
			return false, err
		}
		return false, tx.Commit()
	}
	ns, err := toJSON(keys(names))
	if err != nil {
		return false, err
	}
	var previous any
	if last != nil {
		previous = last.ID
	}
	res, err := tx.Exec(`INSERT INTO threat_alert (branch_id, threat, names, severity, summary, maturity, state,
		opened_at, previous_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		branchID, threat, ns, severity, summary, maturity, AlertOpen, Now(), previous)
	if err != nil {
		return false, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return false, err
	}
	if err := addEvent(tx, id, AlertOpen, System, note); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// ResolveThreatAlert resolves the unresolved alert of a threat on a branch, if any, as the
// server: the threat no longer affects the branch.
func (s *Store) ResolveThreatAlert(branchID int64, names []string, why string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	open, _, err := unresolved(tx, branchID, names)
	if err != nil || open == nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE threat_alert SET state = ?, resolved_by = ?, resolved_at = ? WHERE id = ?`,
		AlertResolved, System, Now(), open.ID); err != nil {
		return err
	}
	if err := addEvent(tx, open.ID, AlertResolved, System, why); err != nil {
		return err
	}
	return tx.Commit()
}

// SetAlert moves an alert to a state, by someone, with an optional note: acknowledges an
// open one, resolves an open or acknowledged one, or reopens a resolved or acknowledged one.
func (s *Store) SetAlert(id int64, state, by, note string) (Alert, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return Alert{}, err
	}
	defer tx.Rollback()
	a, err := scanAlert(tx.QueryRow(`SELECT `+alertCols+` WHERE a.id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Alert{}, ErrNotFound
	}
	if err != nil {
		return Alert{}, err
	}
	now := Now()
	switch {
	case state == AlertAcknowledged && a.State == AlertOpen:
		_, err = tx.Exec(`UPDATE threat_alert SET state = ?, acknowledged_by = ?, acknowledged_at = ? WHERE id = ?`,
			state, by, now, id)
	case state == AlertResolved && a.State != AlertResolved:
		_, err = tx.Exec(`UPDATE threat_alert SET state = ?, resolved_by = ?, resolved_at = ? WHERE id = ?`,
			state, by, now, id)
	case state == AlertOpen && a.State != AlertOpen:
		var other *Alert
		if other, _, err = unresolved(tx, a.BranchID, a.Names); err != nil {
			return Alert{}, err
		}
		if other != nil && other.ID != id {
			return Alert{}, fmt.Errorf("alert %d is already open for this threat on this branch", other.ID)
		}
		_, err = tx.Exec(`UPDATE threat_alert SET state = ?, resolved_by = NULL, resolved_at = NULL,
			acknowledged_by = NULL, acknowledged_at = NULL, escalated_at = NULL WHERE id = ?`, state, id)
	default:
		return Alert{}, fmt.Errorf("an alert %s cannot become %s", strings.ToLower(a.State), strings.ToLower(state))
	}
	if err != nil {
		return Alert{}, err
	}
	if err := addEvent(tx, id, state, by, strings.TrimSpace(note)); err != nil {
		return Alert{}, err
	}
	if err := tx.Commit(); err != nil {
		return Alert{}, err
	}
	return s.AlertByID(id)
}

// Escalated records that an open alert was told again, unacknowledged.
func (s *Store) Escalated(id int64, note string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE threat_alert SET escalated_at = ? WHERE id = ?`, Now(), id); err != nil {
		return err
	}
	if err := addEvent(tx, id, AlertEscalated, System, note); err != nil {
		return err
	}
	return tx.Commit()
}
