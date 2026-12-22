package store

import (
	"path/filepath"
	"testing"
)

// What a machine says of its kernel goes with its last report, and a reboot is due when a
// newer kernel is installed than the one that runs.
func TestAMachinesKernel(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	b, err := s.CreateMachine(0, "web-01", "production", "hash-1", "sbrm_abcd", "sam@example.org")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		said MachineKernel
		want *MachineKernel
	}{
		{MachineKernel{}, nil},
		{MachineKernel{Running: "6.8.0-99-generic", Newest: "6.8.0-155-generic"},
			&MachineKernel{Running: "6.8.0-99-generic", Newest: "6.8.0-155-generic", RebootDue: true}},
		{MachineKernel{Running: "6.8.0-155-generic", Newest: "6.8.0-155-generic"},
			&MachineKernel{Running: "6.8.0-155-generic", Newest: "6.8.0-155-generic"}},
		{MachineKernel{Running: "6.12.4-custom"}, &MachineKernel{Running: "6.12.4-custom"}},
		// A script that says nothing of it, installed again: nothing is known any more.
		{MachineKernel{}, nil},
	} {
		doc := SBOM{Format: "cyclonedx", SpecVersion: "1.6", Digest: "sha256:one", UploadedAt: Now(), Body: []byte(`{}`)}
		if err := s.PutMachineReport(b.ID, doc, nil, c.said, nil); err != nil {
			t.Fatal(err)
		}
		got, err := s.KernelOfMachine(b.ID)
		if err != nil || (got == nil) != (c.want == nil) || got != nil && *got != *c.want {
			t.Errorf("said %+v: kernel = %+v, %v, want %+v", c.said, got, err, c.want)
		}
		list, err := s.Machines(Everywhere)
		if err != nil || len(list) != 1 || (list[0].Kernel == nil) != (c.want == nil) ||
			c.want != nil && *list[0].Kernel != *c.want {
			t.Errorf("said %+v: machines = %+v, %v", c.said, list, err)
		}
	}
	if got, err := s.KernelOfMachine(b.ID + 1); got != nil || err != nil {
		t.Errorf("a branch that is no machine: %+v, %v", got, err)
	}
}
