package store

import (
	"database/sql"
	"errors"
)

// PackageDatabase is rpm's database as an RPM machine last reported it, which the machine is
// scanned from: the scanner matches no rpm purl an SBOM names, but reads the database in an
// image built of it and of OSRelease.  Body is the database compressed with gzip, Size and
// Digest what it holds uncompressed.  SBOMDigest is the digest of the SBOM written from the
// same report.
type PackageDatabase struct {
	Path       string
	Body       []byte
	Size       int64
	Digest     string
	OSRelease  string
	SBOMDigest string
	ReceivedAt string
}

// PutMachineReport records what a machine reported, at once: the SBOM written from it, and
// rpm's database it is scanned from, or none for a machine whose SBOM the scanner matches, and
// its kernel with the modules of it, nil for none.
func (s *Store) PutMachineReport(branchID int64, doc SBOM, db *PackageDatabase, kernel MachineKernel,
	modules *MachineModules) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := putSBOM(tx, branchID, doc); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE machine SET running_kernel = ?, newest_kernel = ? WHERE branch_id = ?`,
		kernel.Running, kernel.Newest, branchID); err != nil {
		return err
	}
	if err := putMachineModules(tx, branchID, modules); err != nil {
		return err
	}
	if db == nil {
		_, err = tx.Exec(`DELETE FROM machine_package_database WHERE branch_id = ?`, branchID)
	} else {
		_, err = tx.Exec(`INSERT INTO machine_package_database (branch_id, path, body, size, digest, os_release,
			sbom_digest, received_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(branch_id) DO UPDATE SET path = excluded.path, body = excluded.body, size = excluded.size,
			digest = excluded.digest, os_release = excluded.os_release, sbom_digest = excluded.sbom_digest,
			received_at = excluded.received_at`,
			branchID, db.Path, db.Body, db.Size, db.Digest, db.OSRelease, doc.Digest, doc.UploadedAt)
	}
	if err != nil {
		return err
	}
	return tx.Commit()
}

// PackageDatabaseOf answers the database a machine is scanned from with the SBOM of the
// digest given.  ErrNotFound answers a machine that reported none, and an SBOM other than
// the one written from the same report: one uploaded in its place since is scanned as any.
func (s *Store) PackageDatabaseOf(branchID int64, sbomDigest string) (PackageDatabase, error) {
	var db PackageDatabase
	err := s.db.QueryRow(`SELECT path, body, size, digest, os_release, sbom_digest, received_at
		FROM machine_package_database WHERE branch_id = ? AND sbom_digest = ?`, branchID, sbomDigest).Scan(
		&db.Path, &db.Body, &db.Size, &db.Digest, &db.OSRelease, &db.SBOMDigest, &db.ReceivedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return PackageDatabase{}, ErrNotFound
	}
	return db, err
}
