package store

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// Findings returns the findings of a check, most severe first.  An ecosystem restricts
// the result to that ecosystem.
func (s *Store) Findings(checkID int64, ecosystem string) ([]Finding, error) {
	q := `SELECT osv_id, aliases, ecosystem, package, version, fixed_version, severity,
		coalesce(cvss_score, 0), coalesce(cvss_vector, ''), coalesce(summary, ''),
		coalesce(source_path, ''), ignored, coalesce(ignore_reason, ''),
		coalesce(ignore_until, ''), new, lapsed, coalesce(vex_status, ''),
		coalesce(vex_note, ''), coalesce(vex_file, ''), coalesce(vex_issuer, ''),
		vex_unauthoritative, coalesce(vex_contradiction, '')
		FROM finding WHERE check_run_id = ?`
	args := []any{checkID}
	if ecosystem != "" {
		q += ` AND ecosystem = ?`
		args = append(args, ecosystem)
	}
	q += ` ORDER BY ignored, CASE severity ` + severityRank + ` END, package, osv_id`

	out, err := queryAll(s.db, scanFinding, q, args...)
	if err != nil {
		return nil, err
	}
	return out, s.AnnotateFindings(out)
}

func scanFinding(row rowScanner) (Finding, error) {
	var f Finding
	var aliases, fixed sql.NullString
	var isNew, lapsed sql.NullBool
	if err := row.Scan(&f.OSVID, &aliases, &f.Ecosystem, &f.Package, &f.Version,
		&fixed, &f.Severity, &f.CVSSScore, &f.CVSSVector, &f.Summary, &f.SourcePath,
		&f.Ignored, &f.IgnoreReason, &f.IgnoreUntil, &isNew, &lapsed,
		&f.VEXStatus, &f.VEXNote, &f.VEXFile, &f.VEXIssuer, &f.VEXUnauthoritative,
		&f.VEXContradiction); err != nil {
		return f, err
	}
	f.FixedVersion = fixed.String
	if isNew.Valid {
		f.New = &isNew.Bool
	}
	if lapsed.Valid {
		f.Lapsed = &lapsed.Bool
	}
	FromJSON(aliases.String, &f.Aliases)
	return f, nil
}

var severityRank = func() string {
	var b strings.Builder
	for i, s := range Severities {
		fmt.Fprintf(&b, "WHEN '%s' THEN %d ", s, i)
	}
	b.WriteString("ELSE 99")
	return b.String()
}()

// Ecosystems lists the ecosystems a check reported findings for.
func (s *Store) Ecosystems(checkID int64) ([]string, error) {
	return queryAll(s.db, scanColumn[string], `SELECT DISTINCT ecosystem FROM finding WHERE check_run_id = ?
		ORDER BY ecosystem`, checkID)
}

// KnownNames returns, per affected package, every id the check's vulnerabilities are
// known by, and whether the check counted one as active rather than suppressed.  A later
// check compares against it by intersection rather than by a single id, so a
// vulnerability that gains an id is not taken as new, and a suppression that has lapsed
// is told from a vulnerability never seen before.
func (s *Store) KnownNames(q queryer, checkID int64) (map[PackageKey]map[string]bool, error) {
	out := map[PackageKey]map[string]bool{}
	for rows, err := range eachRow(q, `SELECT ecosystem, package, osv_id, aliases, ignored FROM finding
		WHERE check_run_id = ?`, checkID) {
		if err != nil {
			return nil, err
		}
		var f Finding
		var aliases sql.NullString
		if err := rows.Scan(&f.Ecosystem, &f.Package, &f.OSVID, &aliases, &f.Ignored); err != nil {
			return nil, err
		}
		FromJSON(aliases.String, &f.Aliases)
		key := f.PackageKey()
		if out[key] == nil {
			out[key] = map[string]bool{}
		}
		for _, name := range f.Names() {
			// A name reported active by any finding of the package counts as active.
			out[key][name] = out[key][name] || !f.Ignored
		}
	}
	return out, nil
}

// baseline reads what the previous succeeded check of the same branch reported, against
// which a check's findings are compared as they are stored.  It reports whether there is
// such a check: the first check of a branch establishes the baseline and is compared
// against nothing.
func (s *Store) baseline(q queryer, checkID int64) (map[PackageKey]map[string]bool, bool, error) {
	var branchID int64
	if err := q.QueryRow(`SELECT branch_id FROM check_run WHERE id = ?`, checkID).
		Scan(&branchID); err != nil {
		return nil, false, err
	}
	previous, err := s.PreviousSucceeded(q, branchID, checkID)
	if errors.Is(err, ErrNotFound) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	known, err := s.KnownNames(q, previous.ID)
	if err != nil {
		return nil, false, err
	}
	return known, true, nil
}

// reported tells whether a check knew this vulnerability of this package, under any of
// the names either check knows it by, and whether it counted it as active.
func reported(known map[string]bool, f Finding) (seen, active bool) {
	for _, name := range f.Names() {
		if wasActive, ok := known[name]; ok {
			seen = true
			active = active || wasActive
		}
	}
	return seen, active
}

// RawOutput returns the scanner output stored with a check.
func (s *Store) RawOutput(checkID int64) ([]byte, error) {
	var raw []byte
	err := s.db.QueryRow(`SELECT raw_output FROM check_run WHERE id = ?`, checkID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return raw, err
}
