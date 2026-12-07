package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
)

// execer is a transaction, which the writes of an inventory run in.
type execer interface {
	queryer
	Exec(string, ...any) (sql.Result, error)
}

// digest identifies an inventory by its content, whatever order the packages come in.
func digest(packages []Package) string {
	lines := make([]string, 0, len(packages))
	for _, p := range packages {
		// The unit separator cannot occur in a name, a version or a path a lockfile gives.
		fields := []string{p.Ecosystem, p.Name, p.Version, p.SourcePath, strings.Join(p.Groups, ",")}
		// Licences count only where there are some, so that an inventory recorded without
		// them keeps its digest, and one found again with them is stored anew rather than
		// taken for it.
		if len(p.Licenses) > 0 {
			fields = append(fields, strings.Join(p.Licenses, ","))
		}
		lines = append(lines, strings.Join(fields, "\x1f"))
	}
	slices.Sort(lines)
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return hex.EncodeToString(sum[:])
}

// storeInventory returns the id of the inventory holding exactly these packages, storing
// it when no check found them before.
func storeInventory(tx execer, packages []Package) (int64, error) {
	d := digest(packages)
	var id int64
	err := tx.QueryRow(`SELECT id FROM inventory WHERE digest = ?`, d).Scan(&id)
	if err == nil {
		return id, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	res, err := tx.Exec(`INSERT INTO inventory (digest) VALUES (?)`, d)
	if err != nil {
		return 0, err
	}
	if id, err = res.LastInsertId(); err != nil {
		return 0, err
	}
	for _, p := range packages {
		groups, err := listToJSON(p.Groups)
		if err != nil {
			return 0, err
		}
		licenses, err := listToJSON(p.Licenses)
		if err != nil {
			return 0, err
		}
		// The same package listed twice in one lockfile is one package.
		if _, err := tx.Exec(`INSERT INTO inventory_package
			(inventory_id, ecosystem, name, version, source_path, dependency_groups, licenses)
			VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING`,
			id, p.Ecosystem, p.Name, p.Version, p.SourcePath, groups, licenses); err != nil {
			return 0, err
		}
	}
	return id, nil
}

// dropUnreferencedInventories removes the inventories no check references any longer.
// Their packages cascade.
func dropUnreferencedInventories(tx execer) error {
	_, err := tx.Exec(`DELETE FROM inventory WHERE id NOT IN (
		SELECT inventory_id FROM check_run WHERE inventory_id IS NOT NULL)`)
	return err
}

const packageCols = `ip.ecosystem, ip.name, ip.version, ip.source_path, ip.dependency_groups, ip.licenses`

func scanPackage(groups, licenses sql.NullString, p *Package) {
	FromJSON(groups.String, &p.Groups)
	FromJSON(licenses.String, &p.Licenses)
}

// Packages returns the inventory of a check, ordered by ecosystem, name and version.  It
// is empty for a check that recorded none: one that failed, or that was made before the
// inventory was recorded.
func (s *Store) Packages(checkID int64) ([]Package, error) {
	return queryAll(s.db, func(row rowScanner) (Package, error) {
		var p Package
		var groups, licenses sql.NullString
		if err := row.Scan(&p.Ecosystem, &p.Name, &p.Version, &p.SourcePath, &groups, &licenses); err != nil {
			return p, err
		}
		scanPackage(groups, licenses, &p)
		return p, nil
	}, `SELECT `+packageCols+` FROM check_run c
		JOIN inventory_package ip ON ip.inventory_id = c.inventory_id
		WHERE c.id = ?
		ORDER BY ip.ecosystem, ip.name, ip.version, ip.source_path`, checkID)
}

// HasInventory reports whether a check recorded its packages.
func (s *Store) HasInventory(checkID int64) (bool, error) {
	var has bool
	err := s.db.QueryRow(`SELECT inventory_id IS NOT NULL FROM check_run WHERE id = ?`,
		checkID).Scan(&has)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrNotFound
	}
	return has, err
}

// PackageQuery selects packages from the current inventory of every branch.
type PackageQuery struct {
	// Name is the package name, compared without case.  With Contains it is a part of the
	// name rather than all of it.
	Name     string
	Contains bool
	// Ecosystem restricts the answer to one ecosystem, as the scanner names it.
	Ecosystem string
	// Source restricts the answer to the branches of one kind, or the monitored ones;
	// every branch when empty.
	Source string
}

// latestSucceeded selects the most recent succeeded check of the branch b.
const latestSucceeded = `(SELECT id FROM check_run WHERE branch_id = b.id AND status = 'succeeded'
	ORDER BY queued_at DESC, id DESC LIMIT 1)`

// Usages returns where the packages the query selects are installed: in the inventory of
// the most recent succeeded check of each branch, ordered by repository, branch, then
// package.  A branch whose most recent succeeded check recorded no inventory is absent,
// and Uninventoried names it.  Only the scope's branches are answered for.
func (s *Store) Usages(scope Scope, q PackageQuery) ([]Usage, error) {
	query := `SELECT b.id, p.name, b.name, b.source, b.disabled_at IS NOT NULL OR p.disabled_at IS NOT NULL, c.id,
		coalesce(c.revision, ''), coalesce(c.finished_at, ''), ` + packageCols + `
		FROM branch b
		JOIN repository p ON p.id = b.repository_id
		JOIN check_run c ON c.id = ` + latestSucceeded + `
		JOIN inventory_package ip ON ip.inventory_id = c.inventory_id
		WHERE `
	var args []any
	if q.Contains {
		query += `ip.name LIKE ? ESCAPE '\'`
		args = append(args, "%"+escapeLike(q.Name)+"%")
	} else {
		query += `ip.name = ? COLLATE NOCASE`
		args = append(args, q.Name)
	}
	if q.Ecosystem != "" {
		query += ` AND ip.ecosystem = ? COLLATE NOCASE`
		args = append(args, q.Ecosystem)
	}
	where, sourceArgs := sourceFilter(q.Source)
	query += where
	args = append(args, sourceArgs...)
	inScope, scopeArgs := scope.filter("p.project_id")
	query += inScope
	args = append(args, scopeArgs...)
	query += ` ORDER BY p.name, b.name, ip.ecosystem, ip.name, ip.version, ip.source_path`

	return queryAll(s.db, func(row rowScanner) (Usage, error) {
		var u Usage
		var groups, licenses sql.NullString
		if err := row.Scan(&u.BranchID, &u.Repository, &u.Branch, &u.Source, &u.Disabled, &u.CheckID,
			&u.Revision, &u.CheckedAt, &u.Ecosystem, &u.Name, &u.Version, &u.SourcePath,
			&groups, &licenses); err != nil {
			return u, err
		}
		scanPackage(groups, licenses, &u.Package)
		return u, nil
	}, query, args...)
}

// Uninventoried lists the branches Usages cannot answer for: those with no succeeded
// check, and those whose most recent succeeded check recorded no inventory.  A source
// restricts it to the branches of that kind.  Only the scope's branches are listed.
func (s *Store) Uninventoried(scope Scope, source string) ([]Branch, error) {
	where, args := scope.filter("p.project_id")
	bySource, sourceArgs := sourceFilter(source)
	query := `SELECT ` + branchCols + ` FROM branch b
		JOIN repository p ON p.id = b.repository_id
		LEFT JOIN check_run c ON c.id = ` + latestSucceeded + `
		WHERE c.inventory_id IS NULL` + where + bySource + ` ORDER BY p.name, b.name`
	args = append(args, sourceArgs...)
	return queryAll(s.db, scanBranch, query, args...)
}

// Spread is a package installed in more than one version across the branches.
type Spread struct {
	Ecosystem, Name string
	// Versions is how many versions of it are installed, Branches in how many branches.
	Versions, Branches int
}

// Spreads lists the packages installed in the most versions across the scope's branches, at
// most limit of them: the most versions first, then the most branches.  A package
// installed in one version alone is left out.  It reads the inventory of each branch's most
// recent succeeded check, as Usages does.
func (s *Store) Spreads(scope Scope, limit int) ([]Spread, error) {
	inScope, args := scope.filter("p.project_id")
	query := `SELECT ip.ecosystem, ip.name, count(DISTINCT ip.version), count(DISTINCT b.id)
		FROM branch b
		JOIN repository p ON p.id = b.repository_id
		JOIN check_run c ON c.id = ` + latestSucceeded + `
		JOIN inventory_package ip ON ip.inventory_id = c.inventory_id
		WHERE ip.version != ''` + inScope + `
		GROUP BY ip.ecosystem, ip.name HAVING count(DISTINCT ip.version) > 1
		ORDER BY 3 DESC, 4 DESC, ip.name, ip.ecosystem LIMIT ?`
	return queryAll(s.db, func(row rowScanner) (Spread, error) {
		var sp Spread
		err := row.Scan(&sp.Ecosystem, &sp.Name, &sp.Versions, &sp.Branches)
		return sp, err
	}, query, append(args, limit)...)
}

// escapeLike makes s match itself in a LIKE pattern escaped with a backslash.
func escapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// InventoryEcosystems lists the ecosystems the stored inventories hold packages of.
func (s *Store) InventoryEcosystems() ([]string, error) {
	return queryAll(s.db, scanColumn[string], `SELECT DISTINCT ecosystem FROM inventory_package ORDER BY ecosystem`)
}

// ReportedNames returns, per package, every id of the vulnerabilities a check reported,
// suppressed or not.
func (s *Store) ReportedNames(checkID int64) (map[PackageKey]map[string]bool, error) {
	return s.KnownNames(s.db, checkID)
}
