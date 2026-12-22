package store

import (
	"path/filepath"
	"reflect"
	"testing"
)

// The modules a machine reports go with its last report, and are forgotten with a report that
// lists none.
func TestAMachinesModules(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	b, err := s.CreateMachine(Unassigned, "web-01", "production", "hash-1", "sbrm_abcd", "sam@example.org")
	if err != nil {
		t.Fatal(err)
	}
	doc := SBOM{Format: "cyclonedx", SpecVersion: "1.6", Digest: "sha256:one", UploadedAt: Now(), Body: []byte(`{}`)}
	for _, said := range []*MachineModules{nil,
		{Loaded: []string{"overlay", "tls"}, Installed: []string{"overlay", "rds", "tls"}, Builtin: []string{"ipv6"}, Blocked: []string{"rds"}},
		{Loaded: []string{"tls"}, Installed: []string{"tls"}, Builtin: []string{}, Blocked: []string{}}, nil} {
		if err := s.PutMachineReport(b.ID, doc, nil, MachineKernel{}, said); err != nil {
			t.Fatal(err)
		}
		if got, err := s.MachineModulesOf(b.ID); err != nil || !reflect.DeepEqual(got, said) {
			t.Errorf("modules = %+v, %v, want %+v", got, err, said)
		}
	}
	if got, err := s.MachineModulesOf(b.ID + 1); got != nil || err != nil {
		t.Errorf("a branch that is no machine: %+v, %v", got, err)
	}
	s.Close()
	if _, err := s.MachineModulesOf(b.ID); err == nil {
		t.Error("a closed database is no error")
	}
}
