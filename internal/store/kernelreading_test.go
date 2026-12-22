package store

import (
	"errors"
	"path/filepath"
	"slices"
	"testing"
)

// The kernels to read are those the last check that succeeded left out, of a machine as of an
// SBOM uploaded, where neither the branch nor its repository is disabled.
func TestTheChecksWhoseKernelsAreRead(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	b, err := s.CreateMachine(Unassigned, "web-01", "production", "hash", "sbrm_", "someone")
	if err != nil {
		t.Fatal(err)
	}
	check := func(b Branch, kernel *KernelScan) int64 {
		t.Helper()
		id, err := s.QueueCheck(b.ID, TriggerManual)
		if err == nil {
			err = s.CompleteCheck(id, Result{Revision: "r", Kernel: kernel})
		}
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	want := func(when string, ids ...int64) {
		t.Helper()
		if got, err := s.KernelScanChecks(); err != nil || !slices.Equal(got, ids) {
			t.Errorf("%s: checks = %v, %v, want %v", when, got, err, ids)
		}
	}
	check(b, &KernelScan{})
	last := check(b, &KernelScan{})
	want("the last check", last)
	if err := s.SetBranchDisabled(b.ID, true); err != nil {
		t.Fatal(err)
	}
	want("a machine disabled")
	if err := s.SetBranchDisabled(b.ID, false); err != nil {
		t.Fatal(err)
	}
	want("enabled again", last)
	check(b, nil)
	want("a last check that left no kernel out")
	sbom, err := s.EnsureSBOMBranch(Unassigned, "an-sbom", "main")
	if err != nil {
		t.Fatal(err)
	}
	want("an SBOM uploaded", check(sbom, &KernelScan{}))
}

// What is known of a kernel is kept as written, and the advisories by the package they are
// of, until no reading of that package is left.
func TestAKernelsReadingIsKept(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	k := Package{Ecosystem: "Ubuntu:24.04:LTS", Name: "linux", Version: "6.8.0-124.124"}
	if _, err := s.KernelReadingOf(k); !errors.Is(err, ErrNotFound) {
		t.Errorf("a kernel never read: %v", err)
	}
	old := KernelReading{Ecosystem: k.Ecosystem, Package: k.Name, Version: k.Version, Flaws: 3, Read: 3,
		Fixable: Counts{High: 1}, Unfixed: Counts{Medium: 2}, StartedAt: "2026-01-01T00:00:00Z", ReadAt: "2026-01-01T00:10:00Z"}
	aws := old
	aws.Package, aws.StartedAt, aws.Error = "linux-aws", "2026-03-01T00:00:00Z", "refused"
	for _, r := range []KernelReading{{Ecosystem: k.Ecosystem, Package: k.Name, Version: k.Version, StartedAt: "x"}, old, aws} {
		if err := s.PutKernelReading(r); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := s.KernelReadingOf(k); err != nil || got != old {
		t.Errorf("reading = %+v, %v, want %+v", got, err, old)
	}
	for _, name := range []string{"linux", "linux-aws"} {
		for _, a := range []KernelAdvisory{{ID: "A", Modified: "1", Severity: "low"}, {ID: "A", Modified: "2", Severity: "high", Fixed: "6.8.0-146.146"}} {
			if err := s.PutKernelAdvisories(k.Ecosystem, name, []KernelAdvisory{a}); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := s.PruneKernelReadings("2026-02-01T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.KernelReadingOf(k); !errors.Is(err, ErrNotFound) {
		t.Errorf("a kernel read long ago: %v", err)
	}
	if kept, err := s.KernelAdvisories(k.Ecosystem, "linux"); err != nil || len(kept) != 0 {
		t.Errorf("its advisories = %v, %v", kept, err)
	}
	kept, err := s.KernelAdvisories(k.Ecosystem, "linux-aws")
	if err != nil || len(kept) != 1 || kept["A"].Severity != "high" || kept["A"].Fixed != "6.8.0-146.146" {
		t.Errorf("the other package's = %v, %v", kept, err)
	}

	// A database that cannot be written fails each of them.
	s.Close()
	_, reading := s.KernelReadingOf(k)
	_, advisories := s.KernelAdvisories(k.Ecosystem, k.Name)
	_, checks := s.KernelScanChecks()
	for what, err := range map[string]error{"a reading": reading, "the advisories": advisories, "the checks": checks,
		"putting a reading":  s.PutKernelReading(old),
		"putting advisories": s.PutKernelAdvisories(k.Ecosystem, k.Name, nil), "pruning": s.PruneKernelReadings("x")} {
		if err == nil {
			t.Errorf("%s of a closed database is no error", what)
		}
	}
}
