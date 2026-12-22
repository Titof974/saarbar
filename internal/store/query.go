package store

import (
	"database/sql"
	"errors"
	"fmt"
	"time"
)

const branchCols = `b.id, b.repository_id, p.name, p.repo_url, b.name, coalesce(b.check_period_s, 0),
	b.disabled_at IS NOT NULL OR p.disabled_at IS NOT NULL, b.source,
	p.project_id, coalesce((SELECT slug FROM project WHERE id = p.project_id), '')`

func scanBranch(sc interface{ Scan(...any) error }) (Branch, error) {
	var b Branch
	err := sc.Scan(&b.ID, &b.RepositoryID, &b.Repository, &b.RepoURL, &b.Name, &b.PeriodS,
		&b.Disabled, &b.Source, &b.ProjectID, &b.Project)
	return b, err
}

// EnabledBranches lists the branches the scheduler checks, ordered by repository then branch.
func (s *Store) EnabledBranches() ([]Branch, error) {
	return queryAll(s.db, scanBranch, `SELECT `+branchCols+` FROM branch b JOIN repository p ON p.id = b.repository_id
		WHERE b.disabled_at IS NULL AND p.disabled_at IS NULL ORDER BY p.name, b.name`)
}

// FindBranch resolves a repository and branch name.  An empty branch name resolves to the
// repository's only enabled branch, and reports ErrAmbiguous when there are several.
func (s *Store) FindBranch(repository, branch string) (Branch, error) {
	if branch != "" {
		row := s.db.QueryRow(`SELECT `+branchCols+` FROM branch b JOIN repository p ON p.id = b.repository_id
			WHERE p.name = ? AND b.name = ?`, repository, branch)
		b, err := scanBranch(row)
		if errors.Is(err, sql.ErrNoRows) {
			return Branch{}, ErrNotFound
		}
		return b, err
	}
	found, err := queryAll(s.db, scanBranch, `SELECT `+branchCols+` FROM branch b JOIN repository p ON p.id = b.repository_id
		WHERE p.name = ? AND b.disabled_at IS NULL AND p.disabled_at IS NULL ORDER BY b.name`, repository)
	if err != nil {
		return Branch{}, err
	}
	switch len(found) {
	case 0:
		return Branch{}, ErrNotFound
	case 1:
		return found[0], nil
	}
	names := make([]string, len(found))
	for i, b := range found {
		names[i] = b.Name
	}
	return Branch{}, &ErrAmbiguous{Branches: names}
}

// Targets lists the notification targets of a branch.
func (s *Store) Targets(branchID int64) ([]Target, error) {
	return queryAll(s.db, func(row rowScanner) (Target, error) {
		var t Target
		err := row.Scan(&t.ID, &t.Medium, &t.Address)
		return t, err
	}, `SELECT id, medium, address FROM notification_target WHERE branch_id = ? ORDER BY address`, branchID)
}

// QueueCheck records a queued check and returns its id.
func (s *Store) QueueCheck(branchID int64, trigger string) (int64, error) {
	res, err := s.db.Exec(`INSERT INTO check_run (branch_id, status, trigger, queued_at)
		VALUES (?, ?, ?, ?)`, branchID, StatusQueued, trigger, Now())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// SetPullRequest records what asked for a check.  It is written beside the queued row
// rather than with the result, so a check that fails still says where it came from.
func (s *Store) SetPullRequest(checkID int64, url string) error {
	_, err := s.db.Exec(`UPDATE check_run SET pull_request_url = ? WHERE id = ?`,
		nullable(url), checkID)
	return err
}

// StartCheck moves a check to running.
func (s *Store) StartCheck(id int64) error {
	_, err := s.db.Exec(`UPDATE check_run SET status = ?, started_at = ? WHERE id = ?`,
		StatusRunning, Now(), id)
	return err
}

// FailCheck records why a check did not produce a result.
func (s *Store) FailCheck(id int64, cause error) error {
	_, err := s.db.Exec(`UPDATE check_run SET status = ?, finished_at = ?, error = ? WHERE id = ?`,
		StatusFailed, Now(), cause.Error(), id)
	return err
}

// Result is what a completed scan produced.
type Result struct {
	Revision       string
	CommitTags     []string
	ScannerVersion string
	Findings       []Finding
	Packages       []Package
	RawOutput      []byte
	// Kernel is set when the scan left the kernels among Packages out.
	Kernel *KernelScan
}

// CompleteCheck stores the findings of a succeeded check together with its counts, and
// with what each of them was against the check before: a completed check keeps the answer
// it had when it ran, whatever is pruned after it.
func (s *Store) CompleteCheck(id int64, r Result) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	// Read through the transaction that stores the answer, so the check it is compared
	// against cannot change between the two.
	known, compared, err := s.baseline(tx, id)
	if err != nil {
		return err
	}

	// A check's findings are what this scan found and nothing else.  Rows already
	// carrying this id are stale: SQLite reuses the rowid of a deleted check, and the
	// insert below would keep them under ON CONFLICT.
	if _, err := tx.Exec(`DELETE FROM finding WHERE check_run_id = ?`, id); err != nil {
		return err
	}

	insert, err := tx.Prepare(`INSERT INTO finding
		(check_run_id, osv_id, aliases, ecosystem, package, version, fixed_version,
		 severity, cvss_score, cvss_vector, summary, source_path,
		 ignored, ignore_reason, ignore_until, new, lapsed, vex_status, vex_note, vex_file,
		 vex_issuer, vex_unauthoritative, vex_contradiction)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT DO NOTHING`)
	if err != nil {
		return err
	}
	defer insert.Close()

	var counts Counts
	for _, f := range r.Findings {
		aliases, err := listToJSON(f.Aliases)
		if err != nil {
			return err
		}
		var score any
		if f.CVSSScore > 0 {
			score = f.CVSSScore
		}
		// Null where the comparison has no answer: the branch's first check has nothing
		// to compare against, and a finding this check suppresses is not compared, the
		// suppression being a decision already taken about it.
		var isNew, isLapsed any
		if compared && !f.Ignored {
			seen, wasActive := reported(known[f.PackageKey()], f)
			isNew, isLapsed = !seen || !wasActive, seen && !wasActive
		}
		if _, err := insert.Exec(id, f.OSVID, aliases, f.Ecosystem, f.Package, f.Version,
			nullable(f.FixedVersion), f.Severity, score, nullable(f.CVSSVector),
			nullable(f.Summary), nullable(f.SourcePath), f.Ignored,
			nullable(f.IgnoreReason), nullable(f.IgnoreUntil), isNew, isLapsed,
			nullable(f.VEXStatus), nullable(f.VEXNote), nullable(f.VEXFile),
			nullable(f.VEXIssuer), f.VEXUnauthoritative, nullable(f.VEXContradiction)); err != nil {
			return fmt.Errorf("finding %s/%s: %w", f.Package, f.OSVID, err)
		}
		if f.Ignored {
			counts.Ignored++
		} else {
			counts.Add(f.Severity)
		}
	}

	if err := putKernelScan(tx, id, r.Kernel); err != nil {
		return err
	}
	inventoryID, err := storeInventory(tx, r.Packages)
	if err != nil {
		return err
	}

	tags, err := listToJSON(r.CommitTags)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE check_run SET status = ?, finished_at = ?, revision = ?,
		commit_tags = ?, scanner_version = ?, n_critical = ?, n_high = ?, n_medium = ?,
		n_low = ?, n_unknown = ?, n_ignored = ?, raw_output = ?, inventory_id = ? WHERE id = ?`,
		StatusSucceeded, Now(), nullable(r.Revision), tags, nullable(r.ScannerVersion),
		counts.Critical, counts.High, counts.Medium, counts.Low, counts.Unknown,
		counts.Ignored, r.RawOutput, inventoryID, id); err != nil {
		return err
	}
	// A check whose id was reused may have left the inventory it referenced unreferenced.
	if err := dropUnreferencedInventories(tx); err != nil {
		return err
	}
	return tx.Commit()
}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

const checkCols = `c.id, c.branch_id, p.name, b.name, c.status, c.trigger, c.queued_at,
	c.started_at, c.finished_at, c.revision, c.commit_tags, c.scanner_version, c.error,
	c.n_critical, c.n_high, c.n_medium, c.n_low, c.n_unknown, c.n_ignored,
	coalesce(c.pull_request_url, '')`

const checkFrom = ` FROM check_run c
	JOIN branch b ON b.id = c.branch_id
	JOIN repository p ON p.id = b.repository_id`

func scanCheck(sc interface{ Scan(...any) error }) (Check, error) {
	var c Check
	var tags sql.NullString
	err := sc.Scan(&c.ID, &c.BranchID, &c.Repository, &c.Branch, &c.Status, &c.Trigger,
		&c.QueuedAt, &c.StartedAt, &c.FinishedAt, &c.Revision, &tags, &c.ScannerVersion, &c.Error,
		&c.Counts.Critical, &c.Counts.High, &c.Counts.Medium, &c.Counts.Low, &c.Counts.Unknown,
		&c.Counts.Ignored, &c.PullRequestURL)
	FromJSON(tags.String, &c.CommitTags)
	return c, err
}

// ListChecks returns a branch's checks, most recent first.  before restricts the page to
// checks queued strictly earlier, which is how the timeline pages backwards.
func (s *Store) ListChecks(branchID int64, before string, limit int) ([]Check, error) {
	q := `SELECT ` + checkCols + checkFrom + ` WHERE c.branch_id = ?`
	args := []any{branchID}
	if before != "" {
		q += ` AND c.queued_at < ?`
		args = append(args, before)
	}
	q += ` ORDER BY c.queued_at DESC, c.id DESC LIMIT ?`
	args = append(args, limit)

	return queryAll(s.db, scanCheck, q, args...)
}

// Check returns one check by id.
func (s *Store) Check(id int64) (Check, error) {
	c, err := scanCheck(s.db.QueryRow(`SELECT `+checkCols+checkFrom+` WHERE c.id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Check{}, ErrNotFound
	}
	return c, err
}

// LatestCheck returns a branch's most recent check whatever its status.
func (s *Store) LatestCheck(branchID int64) (Check, error) {
	c, err := scanCheck(s.db.QueryRow(`SELECT `+checkCols+checkFrom+`
		WHERE c.branch_id = ? ORDER BY c.queued_at DESC, c.id DESC LIMIT 1`, branchID))
	if errors.Is(err, sql.ErrNoRows) {
		return Check{}, ErrNotFound
	}
	return c, err
}

// queryer is the store or a transaction on it.  A read a write depends on takes one, so
// that it runs in the same transaction as the write: one connection serves the store, and
// a read made through the store while a transaction holds it waits for itself.
type queryer interface {
	Query(string, ...any) (*sql.Rows, error)
	QueryRow(string, ...any) *sql.Row
}

// PreviousSucceeded returns the succeeded check of the same branch that precedes the
// given one.  It is the baseline the diff compares against.
func (s *Store) PreviousSucceeded(q queryer, branchID, beforeID int64) (Check, error) {
	c, err := scanCheck(q.QueryRow(`SELECT `+checkCols+checkFrom+`
		WHERE c.branch_id = ? AND c.id < ? AND c.status = ?
		ORDER BY c.id DESC LIMIT 1`, branchID, beforeID, StatusSucceeded))
	if errors.Is(err, sql.ErrNoRows) {
		return Check{}, ErrNotFound
	}
	return c, err
}

// ClaimNotification reserves the notification of a target for a check.  It reports false
// when the notification is already recorded, so a restart does not send it twice.
func (s *Store) ClaimNotification(checkID, targetID int64, newFindings int) (bool, error) {
	return s.claim(`INSERT INTO notification (check_run_id, target_id, new_findings)
		VALUES (?, ?, ?) ON CONFLICT DO NOTHING`, checkID, targetID, newFindings)
}

// FinishNotification records the outcome of a claimed notification.
func (s *Store) FinishNotification(checkID, targetID int64, cause error) error {
	return s.finishSend(`UPDATE notification SET sent_at = ?, error = ?
		WHERE check_run_id = ? AND target_id = ?`, cause, checkID, targetID)
}

// Prune drops the checks of every branch beyond the most recent keepChecks that are also
// older than keepDays.  Findings and notifications cascade, and an inventory goes with the
// last check that referenced it.
func (s *Store) Prune(keepChecks, keepDays int) (int64, error) {
	cutoff := Stamp(time.Now().Add(-time.Duration(keepDays) * 24 * time.Hour))
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`DELETE FROM check_run WHERE queued_at < ? AND id NOT IN (
		SELECT id FROM (
			SELECT id, row_number() OVER (PARTITION BY branch_id ORDER BY queued_at DESC, id DESC) AS rn
			FROM check_run
		) WHERE rn <= ?)`, cutoff, keepChecks)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if err := dropUnreferencedInventories(tx); err != nil {
		return 0, err
	}
	return n, tx.Commit()
}

// Summary is a branch together with its most recent check, which is what both the global
// dashboard and the scheduler need.
type Summary struct {
	Branch Branch `json:"branch"`
	Latest *Check `json:"latest,omitempty"`
	// Failures is the number of checks that have failed in a row, which sets how long
	// the branch waits before the next attempt.
	Failures int `json:"failures"`
}

// Summaries returns every branch with its most recent check, ordered by repository then
// branch.  A source restricts it to the branches of that kind.  A disabled branch is
// listed and says so: it keeps its place in the dashboard, which is what offers to resume
// it, and the scheduler is what leaves it alone.  Only the branches of the scope's projects
// are listed.
func (s *Store) Summaries(scope Scope, source string) ([]Summary, error) {
	where, args := sourceFilter(source)
	inScope, scopeArgs := scope.filter("p.project_id")
	where += inScope
	args = append(args, scopeArgs...)
	return queryAll(s.db, scanSummary, `SELECT `+branchCols+`, `+checkCols+`,
		(SELECT count(*) FROM check_run f
		 WHERE f.branch_id = b.id AND f.status = 'failed' AND f.id > coalesce(
			(SELECT max(id) FROM check_run
			 WHERE branch_id = b.id AND status <> 'failed'), 0))
		FROM branch b
		JOIN repository p ON p.id = b.repository_id
		LEFT JOIN check_run c ON c.id = (
			SELECT id FROM check_run WHERE branch_id = b.id
			ORDER BY queued_at DESC, id DESC LIMIT 1)
		WHERE 1 = 1`+where+`
		ORDER BY p.name, b.name`, args...)
}

func scanSummary(row rowScanner) (Summary, error) {
	var b Branch
	var c Check
	var id sql.NullInt64
	var branchID sql.NullInt64
	var repository, branch, status, trigger, queuedAt, tags sql.NullString
	var critical, high, medium, low, unknown, ignored sql.NullInt64
	var failures int
	if err := row.Scan(
		&b.ID, &b.RepositoryID, &b.Repository, &b.RepoURL, &b.Name, &b.PeriodS, &b.Disabled, &b.Source,
		&b.ProjectID, &b.Project,
		&id, &branchID, &repository, &branch, &status, &trigger, &queuedAt,
		&c.StartedAt, &c.FinishedAt, &c.Revision, &tags, &c.ScannerVersion, &c.Error,
		&critical, &high, &medium, &low, &unknown, &ignored, &c.PullRequestURL, &failures); err != nil {
		return Summary{}, err
	}
	sum := Summary{Branch: b, Failures: failures}
	FromJSON(tags.String, &c.CommitTags)
	if id.Valid {
		c.ID, c.BranchID = id.Int64, branchID.Int64
		c.Repository, c.Branch = repository.String, branch.String
		c.Status, c.Trigger, c.QueuedAt = status.String, trigger.String, queuedAt.String
		c.Counts = Counts{
			Critical: int(critical.Int64),
			High:     int(high.Int64),
			Medium:   int(medium.Int64),
			Low:      int(low.Int64),
			Unknown:  int(unknown.Int64),
			Ignored:  int(ignored.Int64),
		}
		sum.Latest = &c
	}
	return sum, nil
}

// FailInterrupted marks the checks a previous process left queued or running as failed.
// Without it those checks stay in progress forever and their branch is never checked
// again.
func (s *Store) FailInterrupted() (int64, error) {
	res, err := s.db.Exec(`UPDATE check_run SET status = ?, finished_at = ?, error = ?
		WHERE status IN (?, ?)`, StatusFailed, Now(), "interrupted by a server restart",
		StatusQueued, StatusRunning)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
