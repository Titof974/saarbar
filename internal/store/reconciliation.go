package store

import (
	"database/sql"
	"errors"
)

// Reconciliation is what a branch's inventory was last matched against the articles already
// read: the check, its inventory's digest and the highest package of the index matched.
type Reconciliation struct {
	CheckID      int64
	Digest       string
	Mark         int64
	ReconciledAt string
}

// BranchReconciliation returns what the branch's inventory was last matched against, the
// zero value for a branch never matched.
func (s *Store) BranchReconciliation(branchID int64) (Reconciliation, error) {
	var r Reconciliation
	err := s.db.QueryRow(`SELECT check_run_id, inventory_digest, package_mark, reconciled_at
		FROM branch_reconciliation WHERE branch_id = ?`, branchID).Scan(&r.CheckID, &r.Digest, &r.Mark, &r.ReconciledAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Reconciliation{}, nil
	}
	return r, err
}

// SetBranchReconciliation records that the branch's inventory was matched against the
// articles already read.
func (s *Store) SetBranchReconciliation(branchID int64, r Reconciliation) error {
	_, err := s.db.Exec(`INSERT INTO branch_reconciliation
		(branch_id, check_run_id, inventory_digest, package_mark, reconciled_at) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (branch_id) DO UPDATE SET check_run_id = excluded.check_run_id,
			inventory_digest = excluded.inventory_digest, package_mark = excluded.package_mark,
			reconciled_at = excluded.reconciled_at`,
		branchID, r.CheckID, r.Digest, r.Mark, Now())
	return err
}

// InventoryDigest returns the digest of the inventory a check recorded, empty for one that
// recorded none.
func (s *Store) InventoryDigest(checkID int64) (string, error) {
	var digest sql.NullString
	err := s.db.QueryRow(`SELECT i.digest FROM check_run c LEFT JOIN inventory i ON i.id = c.inventory_id
		WHERE c.id = ?`, checkID).Scan(&digest)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return digest.String, err
}

// InventoryRow is a package of a check's inventory, and whether the inventory compared with
// lacks it: a package added, changed, or found in another lockfile.
type InventoryRow struct {
	Package
	Fresh bool
}

// InventoryPage returns at most limit packages of a check's inventory, in order, after the
// one given, which the zero package starts before.  Each says whether the inventory of the
// digest given lacks it; an empty digest, or one no inventory has any longer, lacks all.
func (s *Store) InventoryPage(checkID int64, previous string, after Package, limit int) ([]InventoryRow, error) {
	return queryAll(s.db, func(row rowScanner) (InventoryRow, error) {
		var r InventoryRow
		var groups, licenses sql.NullString
		if err := row.Scan(&r.Ecosystem, &r.Name, &r.Version, &r.SourcePath, &groups, &licenses, &r.Fresh); err != nil {
			return r, err
		}
		scanPackage(groups, licenses, &r.Package)
		return r, nil
	}, `SELECT `+packageCols+`, NOT EXISTS (SELECT 1 FROM inventory prev
			JOIN inventory_package pp ON pp.inventory_id = prev.id
			WHERE prev.digest = ? AND pp.ecosystem = ip.ecosystem AND pp.name = ip.name
				AND pp.version = ip.version AND pp.source_path = ip.source_path)
		FROM check_run c
		JOIN inventory_package ip ON ip.inventory_id = c.inventory_id
		WHERE c.id = ? AND (ip.ecosystem, ip.name, ip.version, ip.source_path) > (?, ?, ?, ?)
		ORDER BY ip.ecosystem, ip.name, ip.version, ip.source_path LIMIT ?`,
		previous, checkID, after.Ecosystem, after.Name, after.Version, after.SourcePath, limit)
}

// IndexedPackage is a package an article read reports affected, as the index holds it, with
// the ids the article gives the vulnerability.
type IndexedPackage struct {
	ID        int64
	ArticleID int64
	IDs       []string
	ArticlePackage
}

// ArticlePackagesNamed returns the packages of the index named one of the names, without
// case, up to a mark, in the order they were indexed.  Only the articles read as reporting a
// vulnerability are indexed, whatever the prefilter let the model read.
func (s *Store) ArticlePackagesNamed(names []string, upTo int64) ([]IndexedPackage, error) {
	if len(names) == 0 {
		return nil, nil
	}
	in, args := inList(names)
	return queryAll(s.db, func(row rowScanner) (IndexedPackage, error) {
		var p IndexedPackage
		var ids, versions sql.NullString
		if err := row.Scan(&p.ID, &p.ArticleID, &ids, &p.Ecosystem, &p.Name, &p.Introduced, &p.Fixed,
			&p.LastAffected, &versions); err != nil {
			return p, err
		}
		FromJSON(ids.String, &p.IDs)
		FromJSON(versions.String, &p.Versions)
		return p, nil
	}, `SELECT ap.id, ap.article_id, a.ids, ap.ecosystem, ap.name, ap.introduced, ap.fixed,
			ap.last_affected, ap.versions
		FROM article_package ap JOIN article a ON a.id = ap.article_id
		WHERE ap.name IN (`+in+`) AND ap.id <= ? AND a.state = ? AND a.vulnerability = 1
		ORDER BY ap.id`, append(args, upTo, ArticleExtracted)...)
}

// RefreshArticleMatches moves the branch's article matches that a check's inventory still
// installs onto that check, which keeps them current; those it no longer installs keep the
// check they were last installed in, and are history.  It answers how many it moved.
func (s *Store) RefreshArticleMatches(branchID, checkID int64) (int64, error) {
	res, err := s.db.Exec(`UPDATE article_match SET check_run_id = ?
		WHERE branch_id = ? AND coalesce(check_run_id, 0) != ? AND EXISTS (SELECT 1 FROM check_run c
			JOIN inventory_package ip ON ip.inventory_id = c.inventory_id
			WHERE c.id = ? AND ip.ecosystem = article_match.ecosystem AND ip.name = article_match.package
				AND ip.version = article_match.version AND ip.source_path = article_match.source_path)`,
		checkID, branchID, checkID, checkID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// Stale is a branch whose inventory has yet to be matched against the articles already
// read, and the check whose inventory it is.
type Stale struct {
	BranchID, CheckID int64
}

// StaleBranches returns, by branch, at most limit of the branches checked on a period and
// not disabled whose last succeeded check's inventory was not matched against the index up
// to the mark: never matched, matched as another check's, or against fewer packages.  Only
// the branches after the one given are answered.
func (s *Store) StaleBranches(mark, after int64, limit int) ([]Stale, error) {
	where, args := sourceFilter(Monitored)
	return queryAll(s.db, func(row rowScanner) (Stale, error) {
		var st Stale
		err := row.Scan(&st.BranchID, &st.CheckID)
		return st, err
	}, `SELECT b.id, c.id FROM branch b
		JOIN repository p ON p.id = b.repository_id
		JOIN check_run c ON c.id = `+latestSucceeded+`
		LEFT JOIN branch_reconciliation r ON r.branch_id = b.id
		WHERE b.id > ? AND b.disabled_at IS NULL AND p.disabled_at IS NULL AND c.inventory_id IS NOT NULL
			AND (r.branch_id IS NULL OR r.check_run_id != c.id OR r.package_mark < ?)`+where+`
		ORDER BY b.id LIMIT ?`, append(append([]any{after, mark}, args...), limit)...)
}

// RetrospectiveState is how the reconciliation of the inventories with the articles already
// read last went.
type RetrospectiveState struct {
	BootstrappedAt string `json:"bootstrapped_at,omitempty"`
	LastSuccessAt  string `json:"last_success_at,omitempty"`
	LastRunAt      string `json:"last_run_at,omitempty"`
	LastError      string `json:"last_error,omitempty"`
}

// Retrospective returns how the reconciliation last went, the zero value before any.
func (s *Store) Retrospective() (RetrospectiveState, error) {
	var st RetrospectiveState
	var boot, success, run sql.NullString
	err := s.db.QueryRow(`SELECT bootstrapped_at, last_success_at, last_run_at, last_error
		FROM retrospective_state WHERE id = 1`).Scan(&boot, &success, &run, &st.LastError)
	if errors.Is(err, sql.ErrNoRows) {
		return RetrospectiveState{}, nil
	}
	st.BootstrappedAt, st.LastSuccessAt, st.LastRunAt = boot.String, success.String, run.String
	return st, err
}

// RecordReconciliation records a reconciliation that ended: one that completed is the
// first, when none did before, and the last success; one that failed says why.
func (s *Store) RecordReconciliation(cause error) error {
	now := Now()
	if cause != nil {
		_, err := s.db.Exec(`INSERT INTO retrospective_state (id, last_run_at, last_error) VALUES (1, ?, ?)
			ON CONFLICT (id) DO UPDATE SET last_run_at = excluded.last_run_at, last_error = excluded.last_error`,
			now, cause.Error())
		return err
	}
	_, err := s.db.Exec(`INSERT INTO retrospective_state (id, bootstrapped_at, last_success_at, last_run_at, last_error)
		VALUES (1, ?, ?, ?, '')
		ON CONFLICT (id) DO UPDATE SET bootstrapped_at = coalesce(bootstrapped_at, excluded.bootstrapped_at),
			last_success_at = excluded.last_success_at, last_run_at = excluded.last_run_at, last_error = ''`,
		now, now, now)
	return err
}

// RetrospectiveSettings is how the settings page has the inventories matched against the
// articles already read.
type RetrospectiveSettings struct {
	Enabled   bool   `json:"enabled"`
	Notify    bool   `json:"notify"`
	PeriodS   int64  `json:"period_s"`
	UpdatedBy string `json:"updated_by,omitempty"`
	UpdatedAt string `json:"updated_at,omitempty"`
}

// RetrospectiveSettingsKept answers the settings the page saved, and false before it
// saved any.
func (s *Store) RetrospectiveSettingsKept() (RetrospectiveSettings, bool, error) {
	var r RetrospectiveSettings
	err := s.db.QueryRow(`SELECT enabled, notify, period_s, updated_by, updated_at FROM retrospective_settings
		WHERE id = 1`).Scan(&r.Enabled, &r.Notify, &r.PeriodS, &r.UpdatedBy, &r.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return r, false, nil
	}
	return r, err == nil, err
}

// SetRetrospectiveSettings keeps the settings the page saves.
func (s *Store) SetRetrospectiveSettings(r RetrospectiveSettings) error {
	_, err := s.db.Exec(`INSERT INTO retrospective_settings (id, enabled, notify, period_s, updated_by, updated_at)
		VALUES (1, ?, ?, ?, ?, ?) ON CONFLICT (id) DO UPDATE SET enabled = excluded.enabled,
		notify = excluded.notify, period_s = excluded.period_s, updated_by = excluded.updated_by,
		updated_at = excluded.updated_at`, r.Enabled, r.Notify, r.PeriodS, r.UpdatedBy, Now())
	return err
}
