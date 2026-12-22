package store

import (
	"database/sql"
	"errors"
)

// KernelScan is what a check did of the kernels it left out of its scan: how many flaws of
// the kernel known to be exploited it looked up on them.
type KernelScan struct {
	Exploited int
}

// putKernelScan records that a check left the kernel out, or that it did not.  A row already
// carrying its id is stale, as its findings would be.
func putKernelScan(tx *sql.Tx, checkID int64, scan *KernelScan) error {
	if _, err := tx.Exec(`DELETE FROM check_kernel WHERE check_run_id = ?`, checkID); err != nil || scan == nil {
		return err
	}
	_, err := tx.Exec(`INSERT INTO check_kernel (check_run_id, exploited) VALUES (?, ?)`, checkID, scan.Exploited)
	return err
}

// KernelScanOf is what a check did of the kernels it left out, nil for one that left none.
func (s *Store) KernelScanOf(checkID int64) (*KernelScan, error) {
	var scan KernelScan
	err := s.db.QueryRow(`SELECT exploited FROM check_kernel WHERE check_run_id = ?`, checkID).Scan(&scan.Exploited)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &scan, err
}

// ExploitedKernelCVEs are the flaws of the Linux kernel in the stored catalog of those known
// to be exploited, most recent first.  Android's kernel is Linux: the catalog lists under it
// flaws that a distribution's kernel has too.  Another vendor's product with a kernel in its
// name, a driver or a system of its own, is none.
func (s *Store) ExploitedKernelCVEs() ([]string, error) {
	return queryAll(s.db, scanColumn[string], `SELECT cve FROM kev
		WHERE vendor IN ('Linux', 'Android', 'Google') AND product LIKE '%kernel%' ORDER BY cve DESC`)
}
