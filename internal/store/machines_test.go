package store

import (
	"errors"
	"path/filepath"
	"testing"
)

func TestMachines(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	shop, err := s.AddProject("shop", "Shop", "owner@example.org")
	if err != nil {
		t.Fatal(err)
	}
	other, err := s.AddProject("other", "Other", "owner@example.org")
	if err != nil {
		t.Fatal(err)
	}

	b, err := s.CreateMachine(shop.ID, "web-01", "production", "hash-1", "sbrm_abcd", "sam@example.org")
	if err != nil {
		t.Fatal(err)
	}
	if b.Source != SourceSBOM || b.RepoURL != "" || b.ProjectID != shop.ID || !b.Monitored() {
		t.Errorf("branch = %+v, want a monitored SBOM subject of the shop", b)
	}
	if hash, err := s.MachineTokenHash(b.ID); err != nil || hash != "hash-1" {
		t.Errorf("hash = %q, %v", hash, err)
	}

	// A branch that exists is no machine to make, a machine's or an upload's.
	if _, err := s.CreateMachine(shop.ID, "web-01", "production", "hash-2", "sbrm_efgh", "sam@example.org"); !errors.Is(err, ErrExists) {
		t.Errorf("the same machine again: err = %v, want ErrExists", err)
	}
	uploaded, err := s.EnsureSBOMBranch(shop.ID, "api-image", "production")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateMachine(shop.ID, "api-image", "production", "hash-2", "sbrm_efgh", "sam@example.org"); !errors.Is(err, ErrExists) {
		t.Errorf("a machine over an uploaded subject: err = %v, want ErrExists", err)
	}
	if _, err := s.MachineTokenHash(uploaded.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("an uploaded subject's token: err = %v, want ErrNotFound", err)
	}
	// Nor is a repository git clones.
	if _, err := s.EnsureRepository(shop.ID, "widgets", "https://git.example.org/widgets"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateMachine(shop.ID, "widgets", "host", "hash-2", "sbrm_efgh", "sam@example.org"); !errors.Is(err, ErrNotSBOMSubject) {
		t.Errorf("a machine in a git repository: err = %v, want ErrNotSBOMSubject", err)
	}
	// A second machine of the same name, in another environment, joins the repository it has,
	// in its project whatever the one asked for.
	staging, err := s.CreateMachine(other.ID, "web-01", "staging", "hash-3", "sbrm_ijkl", "sam@example.org")
	if err != nil || staging.ProjectID != shop.ID {
		t.Errorf("staging = %+v, %v", staging, err)
	}
	if _, err := s.CreateMachine(other.ID, "db-01", "production", "hash-4", "sbrm_mnop", "olga@example.org"); err != nil {
		t.Fatal(err)
	}

	// The list shows what is in the scope, with what each last reported.
	if err := s.PutSBOM(b.ID, SBOM{Format: "cyclonedx", SpecVersion: "1.6", Name: "Debian GNU/Linux",
		Version: "12", Components: 400, Identified: 400, Digest: "d1", UploadedAt: Now(),
		UploadedBy: "web-01.example.org", Body: []byte(`{}`)}); err != nil {
		t.Fatal(err)
	}
	listed, err := s.Machines(Within(shop.ID))
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) != 2 || listed[0].Branch.Name != "production" || listed[1].Branch.Name != "staging" {
		t.Fatalf("the shop's machines = %+v", listed)
	}
	if r := listed[0].Report; r == nil || r.Name != "Debian GNU/Linux" || r.Components != 400 || r.UploadedBy != "web-01.example.org" {
		t.Errorf("report = %+v", r)
	}
	if listed[1].Report != nil || listed[0].TokenHint != "sbrm_abcd" || listed[0].CreatedBy != "sam@example.org" {
		t.Errorf("listed = %+v", listed)
	}
	if all, _ := s.Machines(Everywhere); len(all) != 3 {
		t.Errorf("every machine = %d, want 3", len(all))
	}
	if none, err := s.Machines(Scope{}); err != nil || none == nil || len(none) != 0 {
		t.Errorf("no scope = %v, %v; want an empty list", none, err)
	}

	// A new token replaces the one before.
	if err := s.ReplaceMachineToken(b.ID, "hash-5", "sbrm_qrst", "pat@example.org"); err != nil {
		t.Fatal(err)
	}
	if hash, _ := s.MachineTokenHash(b.ID); hash != "hash-5" {
		t.Errorf("hash after the new token = %q", hash)
	}
	if err := s.ReplaceMachineToken(uploaded.ID, "hash-6", "sbrm_uvwx", "pat@example.org"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a token for no machine: err = %v, want ErrNotFound", err)
	}

	// Deleting the branch deletes the machine.
	if _, err := s.DeleteBranch(b.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.MachineTokenHash(b.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("the deleted machine's token: err = %v, want ErrNotFound", err)
	}
}
