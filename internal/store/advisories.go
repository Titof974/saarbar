package store

import (
	"database/sql"
	"errors"
	"time"
)

// FeedPosition returns how far a feed has been read.  It reports false for a feed never
// read, whose first reading establishes the position rather than going through its history.
func (s *Store) FeedPosition(name string) (string, bool, error) {
	var position sql.NullString
	err := s.db.QueryRow(`SELECT position FROM feed WHERE name = ?`, name).Scan(&position)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return position.String, position.Valid, nil
}

// SetFeedPosition records how far a feed has been read.
func (s *Store) SetFeedPosition(name, position string) error {
	_, err := s.db.Exec(`INSERT INTO feed (name, position) VALUES (?, ?)
		ON CONFLICT(name) DO UPDATE SET position = excluded.position`, name, position)
	return err
}

// FeedPolled records the outcome of a reading of a feed.  A reading that failed keeps the
// position it reached, and the next one starts from there.
func (s *Store) FeedPolled(name string, cause error) error {
	var errText any
	if cause != nil {
		errText = cause.Error()
	}
	_, err := s.db.Exec(`INSERT INTO feed (name, polled_at, error) VALUES (?, ?, ?)
		ON CONFLICT(name) DO UPDATE SET polled_at = excluded.polled_at, error = excluded.error`,
		name, Now(), errText)
	return err
}

// Feeds lists every feed read so far, by name.
func (s *Store) Feeds() ([]Feed, error) {
	return queryAll(s.db, func(row rowScanner) (Feed, error) {
		var f Feed
		err := row.Scan(&f.Name, &f.Position, &f.PolledAt, &f.Error)
		return f, err
	}, `SELECT name, coalesce(position, ''), coalesce(polled_at, ''), coalesce(error, '') FROM feed ORDER BY name`)
}

// RecordMatch stores an advisory found to affect a package of a branch, and reports whether
// it is new.  A match already recorded keeps its id and the time it was first made, and
// takes what the advisory says now: its severity, its summary, its fix.
func (s *Store) RecordMatch(m AdvisoryMatch) (int64, bool, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, false, err
	}
	defer tx.Rollback()

	var score, check any
	aliases, err := listToJSON(m.Aliases)
	if err != nil {
		return 0, false, err
	}
	if m.CVSSScore > 0 {
		score = m.CVSSScore
	}
	if m.CheckID != 0 {
		check = m.CheckID
	}
	var id int64
	err = tx.QueryRow(`SELECT id FROM advisory_match WHERE branch_id = ? AND osv_id = ?
		AND ecosystem = ? AND package = ? AND version = ? AND source_path = ?`,
		m.BranchID, m.OSVID, m.Ecosystem, m.Package, m.Version, m.SourcePath).Scan(&id)
	switch {
	case err == nil:
		if _, err := tx.Exec(`UPDATE advisory_match SET aliases = ?, modified = ?,
			fixed_version = ?, severity = ?, cvss_score = ?, cvss_vector = ?, summary = ?,
			undetermined = ? WHERE id = ?`,
			aliases, nullable(m.Modified), nullable(m.FixedVersion), m.Severity, score,
			nullable(m.CVSSVector), nullable(m.Summary), m.Undetermined, id); err != nil {
			return 0, false, err
		}
		return id, false, tx.Commit()
	case !errors.Is(err, sql.ErrNoRows):
		return 0, false, err
	}
	res, err := tx.Exec(`INSERT INTO advisory_match
		(branch_id, check_run_id, osv_id, aliases, modified, ecosystem, package, version,
		 source_path, fixed_version, severity, cvss_score, cvss_vector, summary,
		 undetermined, matched_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		m.BranchID, check, m.OSVID, aliases, nullable(m.Modified), m.Ecosystem, m.Package,
		m.Version, m.SourcePath, nullable(m.FixedVersion), m.Severity, score,
		nullable(m.CVSSVector), nullable(m.Summary), m.Undetermined, Now())
	if err != nil {
		return 0, false, err
	}
	if id, err = res.LastInsertId(); err != nil {
		return 0, false, err
	}
	return id, true, tx.Commit()
}

// MatchQuery selects advisory matches.
type MatchQuery struct {
	// BranchID restricts the answer to one branch, every branch when zero.
	BranchID int64
	// Since keeps the matches made at or after it, a stored timestamp.
	Since string
	Limit int
}

// Matches returns the advisory matches of the scope's branches, most recent first.
func (s *Store) Matches(scope Scope, q MatchQuery) ([]AdvisoryMatch, error) {
	query := `SELECT m.id, m.branch_id, p.name, b.name, coalesce(m.check_run_id, 0), m.osv_id,
		m.aliases, coalesce(m.modified, ''), m.ecosystem, m.package, m.version, m.source_path,
		coalesce(m.fixed_version, ''), m.severity, coalesce(m.cvss_score, 0),
		coalesce(m.cvss_vector, ''), coalesce(m.summary, ''), m.undetermined, m.matched_at
		FROM advisory_match m
		JOIN branch b ON b.id = m.branch_id
		JOIN repository p ON p.id = b.repository_id
		WHERE 1 = 1`
	where, args := scope.filter("p.project_id")
	query += where
	if q.BranchID != 0 {
		query += ` AND m.branch_id = ?`
		args = append(args, q.BranchID)
	}
	if q.Since != "" {
		query += ` AND m.matched_at >= ?`
		args = append(args, q.Since)
	}
	query += ` ORDER BY m.matched_at DESC, m.id DESC`
	if q.Limit > 0 {
		query += ` LIMIT ?`
		args = append(args, q.Limit)
	}
	out, err := queryAll(s.db, func(row rowScanner) (AdvisoryMatch, error) {
		var m AdvisoryMatch
		var aliases sql.NullString
		if err := row.Scan(&m.ID, &m.BranchID, &m.Repository, &m.Branch, &m.CheckID,
			&m.OSVID, &aliases, &m.Modified, &m.Ecosystem, &m.Package, &m.Version,
			&m.SourcePath, &m.FixedVersion, &m.Severity, &m.CVSSScore, &m.CVSSVector,
			&m.Summary, &m.Undetermined, &m.MatchedAt); err != nil {
			return m, err
		}
		FromJSON(aliases.String, &m.Aliases)
		return m, nil
	}, query, args...)
	if err != nil {
		return nil, err
	}
	findings := make([]Finding, len(out))
	for i := range out {
		findings[i] = out[i].Finding
	}
	if err := s.AnnotateFindings(findings); err != nil {
		return nil, err
	}
	for i := range out {
		out[i].Exploitation = findings[i].Exploitation
	}
	return out, nil
}

// MatchedNames returns, per package, every id of the advisories matched on a branch.  A
// check that later reports one of them has nothing new to notify about it.
func (s *Store) MatchedNames(branchID int64) (map[PackageKey]map[string]bool, error) {
	matches, err := s.Matches(Everywhere, MatchQuery{BranchID: branchID})
	if err != nil {
		return nil, err
	}
	out := map[PackageKey]map[string]bool{}
	for _, m := range matches {
		key := m.PackageKey()
		if out[key] == nil {
			out[key] = map[string]bool{}
		}
		for _, name := range m.Names() {
			out[key][name] = true
		}
	}
	return out, nil
}

// ClaimMatchNotification reserves the notification of a target about a match.  It reports
// false when it is already recorded, so a match is sent to a target once.
func (s *Store) ClaimMatchNotification(matchID, targetID int64) (bool, error) {
	return s.claim(`INSERT INTO advisory_notification (match_id, target_id)
		VALUES (?, ?) ON CONFLICT DO NOTHING`, matchID, targetID)
}

// FinishMatchNotification records the outcome of a claimed notification about a match.
func (s *Store) FinishMatchNotification(matchID, targetID int64, cause error) error {
	return s.finishSend(`UPDATE advisory_notification SET sent_at = ?, error = ?
		WHERE match_id = ? AND target_id = ?`, cause, matchID, targetID)
}

// PruneMatches drops the advisory matches made before keepDays.  An advisory modified
// after that is matched, and notified, again.
func (s *Store) PruneMatches(keepDays int) (int64, error) {
	cutoff := Stamp(time.Now().Add(-time.Duration(keepDays) * 24 * time.Hour))
	res, err := s.db.Exec(`DELETE FROM advisory_match WHERE matched_at < ?`, cutoff)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
