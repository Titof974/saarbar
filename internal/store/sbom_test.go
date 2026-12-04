package store

import (
	"errors"
	"path/filepath"
	"testing"
)

func TestSBOMSubjects(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	b, err := s.EnsureSBOMBranch(Unassigned, "api-image", "production")
	if err != nil {
		t.Fatal(err)
	}
	if b.Source != SourceSBOM || b.RepoURL != "" || !b.Monitored() {
		t.Errorf("branch = %+v, want a monitored SBOM subject without an address", b)
	}
	// Uploading again finds the same subject.
	if again, err := s.EnsureSBOMBranch(Unassigned, "api-image", "production"); err != nil || again.ID != b.ID {
		t.Errorf("again = %+v, %v", again, err)
	}
	if _, err := s.SBOMOf(b.ID, false); !errors.Is(err, ErrNotFound) {
		t.Errorf("SBOM before an upload: err = %v", err)
	}

	for _, body := range []string{`{"first":1}`, `{"second":2}`} {
		if err := s.PutSBOM(b.ID, SBOM{Format: "cyclonedx", SpecVersion: "1.6", Name: "api",
			Components: 3, Identified: 2, Digest: Digest([]byte(body)), UploadedAt: Now(),
			UploadedBy: "a token", Body: []byte(body)}); err != nil {
			t.Fatal(err)
		}
	}
	doc, err := s.SBOMOf(b.ID, true)
	if err != nil {
		t.Fatal(err)
	}
	if string(doc.Body) != `{"second":2}` || doc.Digest != Digest(doc.Body) || doc.Version != "" || doc.UploadedBy != "a token" {
		t.Errorf("doc = %+v, want the second upload", doc)
	}
	if doc, _ := s.SBOMOf(b.ID, false); doc.Body != nil {
		t.Errorf("body read when not asked for")
	}

	// A VEX goes beside the SBOM, outlives the next SBOM, and can be removed.
	if err := s.PutVEX(b.ID+100, &VEXUpload{Digest: "d", UploadedAt: Now(), Body: []byte("{}")}); !errors.Is(err, ErrNotFound) {
		t.Errorf("VEX without an SBOM: err = %v", err)
	}
	if err := s.PutVEX(b.ID, &VEXUpload{Statements: 2, Digest: "d", UploadedAt: Now(), Body: []byte(`{"vex":1}`)}); err != nil {
		t.Fatal(err)
	}
	if err := s.PutSBOM(b.ID, SBOM{Format: "cyclonedx", SpecVersion: "1.6", Digest: "e", UploadedAt: Now(),
		Body: []byte(`{"third":3}`)}); err != nil {
		t.Fatal(err)
	}
	if doc, _ := s.SBOMOf(b.ID, true); doc.VEX == nil || doc.VEX.Statements != 2 || string(doc.VEX.Body) != `{"vex":1}` {
		t.Errorf("VEX after a new SBOM = %+v", doc.VEX)
	}
	if doc, _ := s.SBOMOf(b.ID, false); doc.VEX == nil || doc.VEX.Body != nil {
		t.Errorf("VEX read without its body = %+v", doc.VEX)
	}
	if err := s.PutVEX(b.ID, nil); err != nil {
		t.Fatal(err)
	}
	if doc, _ := s.SBOMOf(b.ID, false); doc.VEX != nil {
		t.Errorf("VEX after its removal = %+v", doc.VEX)
	}

	// A git repository, and a branch of another source, are no SBOM subject.
	id, err := s.EnsureRepository(Unassigned, "widgets", "git@github.com:acme/widgets.git")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddBranch(id, "main", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.EnsureSBOMBranch(Unassigned, "widgets", "main"); !errors.Is(err, ErrNotSBOMSubject) {
		t.Errorf("git repository: err = %v", err)
	}

	// The monitored branches are the dashboard's and the SBOM subjects.
	monitored, err := s.Summaries(Everywhere, Monitored)
	if err != nil {
		t.Fatal(err)
	}
	if len(monitored) != 2 {
		t.Errorf("monitored = %d branches, want 2", len(monitored))
	}
	only, err := s.Summaries(Everywhere, SourceSBOM)
	if err != nil || len(only) != 1 || only[0].Branch.ID != b.ID {
		t.Errorf("SBOM subjects = %+v, %v", only, err)
	}

	// Deleting the subject takes its SBOM and its repository with it.
	gone, err := s.DeleteBranch(b.ID)
	if err != nil || !gone {
		t.Fatalf("delete: %v, repository removed %v", err, gone)
	}
	if _, err := s.SBOMOf(b.ID, false); !errors.Is(err, ErrNotFound) {
		t.Errorf("SBOM after the delete: err = %v", err)
	}
}
