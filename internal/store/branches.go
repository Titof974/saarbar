package store

import (
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// RepositoryByAddress finds the enabled repository at the address named, whatever
// spelling either uses.  The comparison is made here rather than in the query because the
// stored addresses have to be normalised too.
func (s *Store) RepositoryByAddress(address string) (int64, string, error) {
	want := NormaliseRepository(address)
	if want == "" {
		return 0, "", ErrNotFound
	}
	for rows, err := range eachRow(s.db, `SELECT id, name, repo_url FROM repository WHERE disabled_at IS NULL`) {
		if err != nil {
			return 0, "", err
		}
		var id int64
		var name, url string
		if err := rows.Scan(&id, &name, &url); err != nil {
			return 0, "", err
		}
		if NormaliseRepository(url) == want {
			return id, name, nil
		}
	}
	return 0, "", ErrNotFound
}

// ValidBranchName reports whether git takes a name for a branch, by the rules of
// git check-ref-format --branch: no control character, space or ~^:?*[\, no "..", "@{" or
// "//", no part starting with a dot or ending in .lock, no slash or dot at the end.  Nor may
// it start with a dash, so that git never reads a branch for an option.
func ValidBranchName(name string) bool {
	if name == "" || len(name) > 255 || name == "@" || strings.HasPrefix(name, "-") ||
		strings.HasSuffix(name, ".") || strings.Contains(name, "..") || strings.Contains(name, "@{") {
		return false
	}
	for _, part := range strings.Split(name, "/") {
		if part == "" || strings.HasPrefix(part, ".") || strings.HasSuffix(part, ".lock") {
			return false
		}
	}
	return !strings.ContainsFunc(name, func(r rune) bool {
		return r < 0x20 || r == 0x7f || strings.ContainsRune(" ~^:?*[\\", r)
	})
}

// EnsureBranch returns the named branch of a repository, creating it when absent.  A branch
// created here is a request's, which the scheduler leaves alone; one the dashboard already
// added keeps the source it has.  A disabled branch stays disabled: whoever disabled it
// meant its checks to stop, and a pipeline asking is not the one to undo that.
func (s *Store) EnsureBranch(repositoryID int64, name string) (Branch, error) {
	if _, err := s.db.Exec(`INSERT INTO branch (repository_id, name, source) VALUES (?, ?, ?)
		ON CONFLICT(repository_id, name) DO NOTHING`,
		repositoryID, name, SourceRequest); err != nil {
		return Branch{}, err
	}
	row := s.db.QueryRow(`SELECT `+branchCols+` FROM branch b JOIN repository p ON p.id = b.repository_id
		WHERE b.repository_id = ? AND b.name = ?`, repositoryID, name)
	return scanBranch(row)
}

// AddTarget records where a branch's findings are sent, and reports whether it was not
// already recorded.
func (s *Store) AddTarget(branchID int64, medium, address string) (bool, error) {
	res, err := s.db.Exec(`INSERT INTO notification_target (branch_id, medium, address)
		VALUES (?, ?, ?) ON CONFLICT(branch_id, medium, address) DO NOTHING`,
		branchID, medium, address)
	if err != nil {
		return false, err
	}
	return affected(res)
}

// EnsureRepository returns the id of the repository at address, creating it when the store
// does not hold it.  address is what git clones, and decides which repository this is
// whatever spelling it carries; name is what the API paths and the dashboards call it.
// Both come from the organization rather than from a caller, and a name another repository
// already carries is refused.  A repository created is the project's given; one held stays
// in its own.
func (s *Store) EnsureRepository(project int64, name, address string) (int64, error) {
	id, _, err := s.RepositoryByAddress(address)
	if err == nil {
		return id, nil
	}
	if !errors.Is(err, ErrNotFound) {
		return 0, err
	}
	res, err := s.db.Exec(`INSERT INTO repository (name, repo_url, project_id) VALUES (?, ?, ?)`, name, address, project)
	if err != nil {
		return 0, fmt.Errorf("repository %q: %w", name, err)
	}
	return res.LastInsertId()
}

// AddBranch records a branch the dashboard chose and reports whether it was not already
// monitored.  The scheduler checks it on a period.  A disabled branch is monitored again
// from here.
//
// The targets are recorded for the branch when this call adds it, and are ignored when it
// was already monitored.
func (s *Store) AddBranch(repositoryID int64, name string, targets []Target) (bool, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`INSERT INTO branch (repository_id, name, source) VALUES (?, ?, ?)
		ON CONFLICT(repository_id, name) DO UPDATE SET disabled_at = NULL, source = excluded.source
		WHERE branch.disabled_at IS NOT NULL`, repositoryID, name, SourceDashboard)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if n == 0 {
		return false, nil
	}
	var branchID int64
	if err := tx.QueryRow(`SELECT id FROM branch WHERE repository_id = ? AND name = ?`,
		repositoryID, name).Scan(&branchID); err != nil {
		return false, err
	}
	for _, t := range targets {
		if _, err := tx.Exec(`INSERT INTO notification_target (branch_id, medium, address)
			VALUES (?, ?, ?) ON CONFLICT(branch_id, medium, address) DO NOTHING`,
			branchID, t.Medium, t.Address); err != nil {
			return false, err
		}
	}
	return true, tx.Commit()
}

// SetTargets replaces the targets of one medium of a branch with the addresses.  A target
// removed takes the record of the notifications sent to it.
func (s *Store) SetTargets(branchID int64, medium string, addresses []string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var removed []int64
	for rows, err := range eachRow(tx, `SELECT id, address FROM notification_target
		WHERE branch_id = ? AND medium = ?`, branchID, medium) {
		if err != nil {
			return err
		}
		var id int64
		var address string
		if err := rows.Scan(&id, &address); err != nil {
			return err
		}
		if !slices.Contains(addresses, address) {
			removed = append(removed, id)
		}
	}
	for _, id := range removed {
		if err := deleteTarget(tx, id); err != nil {
			return err
		}
	}
	for _, address := range addresses {
		if _, err := tx.Exec(`INSERT INTO notification_target (branch_id, medium, address)
			VALUES (?, ?, ?) ON CONFLICT(branch_id, medium, address) DO NOTHING`,
			branchID, medium, address); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// RemoveTarget removes one target of a branch and the record of the notifications sent to
// it.  A target of another branch is not found.
func (s *Store) RemoveTarget(branchID, targetID int64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var found bool
	if err := tx.QueryRow(`SELECT EXISTS (SELECT 1 FROM notification_target
		WHERE id = ? AND branch_id = ?)`, targetID, branchID).Scan(&found); err != nil {
		return err
	}
	if !found {
		return ErrNotFound
	}
	if err := deleteTarget(tx, targetID); err != nil {
		return err
	}
	return tx.Commit()
}

// deleteTarget removes a target and the record of what it was sent.
func deleteTarget(tx *sql.Tx, id int64) error {
	for _, statement := range []string{
		`DELETE FROM notification WHERE target_id = ?`,
		`DELETE FROM threat_notice WHERE target_id = ?`,
		`DELETE FROM notification_target WHERE id = ?`,
	} {
		if _, err := tx.Exec(statement, id); err != nil {
			return err
		}
	}
	return nil
}

// SetBranchDisabled stops or resumes the checks of a branch.  Everything recorded against
// it is kept, and it keeps its place in the listings, which is what offers to resume it.
func (s *Store) SetBranchDisabled(branchID int64, disabled bool) error {
	var at any
	if disabled {
		at = Now()
	}
	res, err := s.db.Exec(`UPDATE branch SET disabled_at = ? WHERE id = ?`, at, branchID)
	if err != nil {
		return err
	}
	return changed(res)
}

// DeleteBranch removes a branch and everything recorded against it.  The repository goes
// with its last branch, nothing naming it afterwards; whether it did is reported, the
// checkouts on disk being the caller's to drop.  A repository added by hand stays, with its
// key or its credentials, until it is removed itself: it can be given branches again.  So
// does an image watched, or a repository whose tags are watched, whose next reading of the
// tags adds the branch again while the watch follows its tag.
func (s *Store) DeleteBranch(branchID int64) (repositoryRemoved bool, err error) {
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	repositoryID, err := deleteBranch(tx, branchID)
	if err != nil {
		return false, err
	}
	dropped, err := dropOrphanRepository(tx, repositoryID)
	if err != nil {
		return false, err
	}
	return dropped, tx.Commit()
}

// dropOrphanRepository deletes a repository that has no branch left and that nothing else
// holds: no key or credentials of its own, no image watch, no watch of its tags.  It reports
// whether it did.
func dropOrphanRepository(tx *sql.Tx, repositoryID int64) (bool, error) {
	res, err := tx.Exec(`DELETE FROM repository WHERE id = ?
		AND NOT EXISTS (SELECT 1 FROM branch WHERE repository_id = ?)
		AND NOT EXISTS (SELECT 1 FROM repository_access WHERE repository_id = ?)
		AND NOT EXISTS (SELECT 1 FROM image_watch WHERE repository_id = ?)
		AND NOT EXISTS (SELECT 1 FROM tag_watch WHERE repository_id = ?)`,
		repositoryID, repositoryID, repositoryID, repositoryID, repositoryID)
	if err != nil {
		return false, err
	}
	dropped, err := res.RowsAffected()
	return dropped > 0, err
}

// deleteBranch removes a branch and everything recorded against it, and returns its
// repository's id.
func deleteBranch(tx *sql.Tx, branchID int64) (int64, error) {
	var repositoryID int64
	err := tx.QueryRow(`SELECT repository_id FROM branch WHERE id = ?`, branchID).Scan(&repositoryID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, err
	}
	for _, statement := range []string{
		`DELETE FROM finding WHERE check_run_id IN (SELECT id FROM check_run WHERE branch_id = ?)`,
		`DELETE FROM notification WHERE check_run_id IN (SELECT id FROM check_run WHERE branch_id = ?)`,
		`DELETE FROM check_run WHERE branch_id = ?`,
		`DELETE FROM threat_notice WHERE branch_id = ?`,
		`DELETE FROM threat_alert_event WHERE alert_id IN (SELECT id FROM threat_alert WHERE branch_id = ?)`,
		`DELETE FROM threat_alert WHERE branch_id = ?`,
		`DELETE FROM connector_finding WHERE branch_id = ?`,
		`DELETE FROM notification_target WHERE branch_id = ?`,
		`DELETE FROM branch WHERE id = ?`,
	} {
		if _, err := tx.Exec(statement, branchID); err != nil {
			return 0, err
		}
	}
	if err := dropUnreferencedInventories(tx); err != nil {
		return 0, err
	}
	return repositoryID, nil
}

// PruneBranches drops the branches a request created that have no checks left, which is
// what keeps a branch per merge request from accumulating once retention has taken their
// checks.  A branch the dashboard added is left alone however empty it is.
func (s *Store) PruneBranches() (int64, error) {
	res, err := s.db.Exec(`DELETE FROM branch WHERE source = ? AND id NOT IN (
		SELECT DISTINCT branch_id FROM check_run)`, SourceRequest)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
