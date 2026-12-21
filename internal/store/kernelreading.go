package store

import (
	"database/sql"
	"encoding/json"
	"errors"
)

// KernelReading is what is known of every flaw of one version of a kernel, read apart from
// the checks, which leave the kernel out of their scan.
type KernelReading struct {
	Ecosystem string `json:"ecosystem"`
	Package   string `json:"package"`
	Version   string `json:"version"`
	// Flaws is how many the version has, and Read how many of their advisories are read.
	Flaws int `json:"flaws"`
	Read  int `json:"read"`
	// Fixable counts those a later version fixes, and Unfixed those nothing fixes yet, as of
	// ReadAt, which is empty until the first reading is over.
	Fixable Counts `json:"fixable"`
	Unfixed Counts `json:"unfixed"`
	ReadAt  string `json:"read_at,omitempty"`
	// StartedAt is when the last reading started, and Error why it stopped short.
	StartedAt string `json:"-"`
	Error     string `json:"error,omitempty"`
}

// KernelAdvisory is what is kept of an advisory of a kernel.  Fixed is the versions that fix
// it, separated by spaces.
type KernelAdvisory struct {
	ID, Modified, Severity, Fixed string
}

// KernelScanChecks are the last succeeded checks of the branches whose kernels are to be read,
// those that left a kernel out of their scan.  A branch whose checks are disabled is left.
func (s *Store) KernelScanChecks() ([]int64, error) {
	return queryAll(s.db, scanColumn[int64], `SELECT k.check_run_id FROM branch b
		JOIN repository p ON p.id = b.repository_id
		JOIN check_kernel k ON k.check_run_id =
			(SELECT max(c.id) FROM check_run c WHERE c.branch_id = b.id AND c.status = ?)
		WHERE b.disabled_at IS NULL AND p.disabled_at IS NULL ORDER BY k.check_run_id`, StatusSucceeded)
}

// KernelReadingOf is what is known of a kernel, ErrNotFound for one never read.
func (s *Store) KernelReadingOf(k Package) (KernelReading, error) {
	r := KernelReading{Ecosystem: k.Ecosystem, Package: k.Name, Version: k.Version}
	var fixable, unfixed []byte
	err := s.db.QueryRow(`SELECT flaws, read, fixable, unfixed, started_at, read_at, error FROM kernel_reading
		WHERE ecosystem = ? AND package = ? AND version = ?`, k.Ecosystem, k.Name, k.Version).
		Scan(&r.Flaws, &r.Read, &fixable, &unfixed, &r.StartedAt, &r.ReadAt, &r.Error)
	if errors.Is(err, sql.ErrNoRows) {
		return r, ErrNotFound
	}
	if err != nil {
		return r, err
	}
	return r, errors.Join(json.Unmarshal(fixable, &r.Fixable), json.Unmarshal(unfixed, &r.Unfixed))
}

// PutKernelReading records what is known of a kernel, in place of what was.
func (s *Store) PutKernelReading(r KernelReading) error {
	fixable, err := json.Marshal(r.Fixable)
	if err != nil {
		return err
	}
	unfixed, err := json.Marshal(r.Unfixed)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT OR REPLACE INTO kernel_reading
		(ecosystem, package, version, flaws, read, fixable, unfixed, started_at, read_at, error)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, r.Ecosystem, r.Package, r.Version, r.Flaws, r.Read,
		string(fixable), string(unfixed), r.StartedAt, r.ReadAt, r.Error)
	return err
}

// KernelAdvisories are the advisories kept of a kernel's source package, by id.
func (s *Store) KernelAdvisories(ecosystem, name string) (map[string]KernelAdvisory, error) {
	list, err := queryAll(s.db, func(row rowScanner) (KernelAdvisory, error) {
		var a KernelAdvisory
		err := row.Scan(&a.ID, &a.Modified, &a.Severity, &a.Fixed)
		return a, err
	}, `SELECT id, modified, severity, fixed FROM kernel_advisory WHERE ecosystem = ? AND package = ?`, ecosystem, name)
	out := make(map[string]KernelAdvisory, len(list))
	for _, a := range list {
		out[a.ID] = a
	}
	return out, err
}

// PutKernelAdvisories keeps advisories of a kernel's source package, in one transaction.
func (s *Store) PutKernelAdvisories(ecosystem, name string, list []KernelAdvisory) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, a := range list {
		if _, err := tx.Exec(`INSERT OR REPLACE INTO kernel_advisory (ecosystem, package, id, modified, severity, fixed)
			VALUES (?, ?, ?, ?, ?, ?)`, ecosystem, name, a.ID, a.Modified, a.Severity, a.Fixed); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// PruneKernelReadings forgets the kernels no reading started on since a time, and the
// advisories of the packages left with none.
func (s *Store) PruneKernelReadings(before string) error {
	if _, err := s.db.Exec(`DELETE FROM kernel_reading WHERE started_at < ?`, before); err != nil {
		return err
	}
	_, err := s.db.Exec(`DELETE FROM kernel_advisory WHERE NOT EXISTS (SELECT 1 FROM kernel_reading r
		WHERE r.ecosystem = kernel_advisory.ecosystem AND r.package = kernel_advisory.package)`)
	return err
}
