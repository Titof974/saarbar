package store

import (
	"bytes"
	"errors"
	"path/filepath"
	"testing"
)

// An RPM machine's database is kept with the SBOM written from the same report, and read
// only with that SBOM: a report without one, or an SBOM uploaded in its place, leaves none.
func TestAMachinesPackageDatabase(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	b, err := s.CreateMachine(0, "db-01", "production", "hash-1", "sbrm_abcd", "sam@example.org")
	if err != nil {
		t.Fatal(err)
	}
	doc := SBOM{Format: "cyclonedx", SpecVersion: "1.6", Name: "Rocky Linux", Components: 1, Digest: "sha256:one",
		UploadedAt: Now(), UploadedBy: "machine db-01", Body: []byte(`{}`)}
	db := &PackageDatabase{Path: "/var/lib/rpm/rpmdb.sqlite", Body: []byte("gzip"), Size: 10, Digest: "abc",
		OSRelease: "ID=\"rocky\"\n"}
	if err := s.PutMachineReport(b.ID, doc, db, MachineKernel{}, nil); err != nil {
		t.Fatal(err)
	}
	got, err := s.PackageDatabaseOf(b.ID, "sha256:one")
	if err != nil || got.Path != db.Path || !bytes.Equal(got.Body, db.Body) || got.Size != 10 || got.Digest != "abc" ||
		got.OSRelease != db.OSRelease || got.SBOMDigest != "sha256:one" || got.ReceivedAt != doc.UploadedAt {
		t.Errorf("database = %+v, %v", got, err)
	}
	if stored, err := s.SBOMOf(b.ID, false); err != nil || stored.Digest != "sha256:one" {
		t.Errorf("SBOM = %+v, %v", stored, err)
	}
	// Another SBOM, uploaded in the report's place, is scanned as any.
	if err := s.PutSBOM(b.ID, SBOM{Format: "cyclonedx", SpecVersion: "1.6", Digest: "sha256:two", UploadedAt: Now(),
		Body: []byte(`{}`)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PackageDatabaseOf(b.ID, "sha256:two"); !errors.Is(err, ErrNotFound) {
		t.Errorf("with an uploaded SBOM: err = %v, want ErrNotFound", err)
	}
	// A report of a machine whose SBOM the scanner matches keeps no database.
	doc.Digest = "sha256:three"
	if err := s.PutMachineReport(b.ID, doc, nil, MachineKernel{}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PackageDatabaseOf(b.ID, "sha256:three"); !errors.Is(err, ErrNotFound) {
		t.Errorf("after a report without one: err = %v, want ErrNotFound", err)
	}
	count := func() int {
		var n int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM machine_package_database`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := count(); n != 0 {
		t.Errorf("%d databases kept", n)
	}
	// Removing the machine removes its database.
	doc.Digest = "sha256:four"
	if err := s.PutMachineReport(b.ID, doc, db, MachineKernel{}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteBranch(b.ID); err != nil {
		t.Fatal(err)
	}
	if n := count(); n != 0 {
		t.Errorf("%d databases kept after the machine was removed", n)
	}
}
