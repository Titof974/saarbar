package store

import (
	"path/filepath"
	"slices"
	"testing"
)

func TestTheKernelsAnExploitedFlawIsIn(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	entry := func(cve, vendor, product string) KEVEntry {
		return KEVEntry{CVE: cve, KEV: KEV{Vendor: vendor, Product: product, DateAdded: "2024-05-30"}}
	}
	if err := s.ReplaceKEV([]KEVEntry{entry("CVE-2022-0847", "Linux", "Kernel"), entry("CVE-2024-1086", "Linux", "Kernel"),
		entry("CVE-2024-36971", "Android", "Kernel"), entry("CVE-2023-0001", "Android", "Framework"),
		entry("CVE-2023-4211", "Arm", "Mali GPU Kernel Driver"), entry("CVE-2025-30400", "Microsoft", "DirectX Graphics Kernel"),
		entry("CVE-2025-53521", "F5", "BIG-IP Traffic Management Microkernel")}); err != nil {
		t.Fatal(err)
	}
	got, err := s.ExploitedKernelCVEs()
	if err != nil || !slices.Equal(got, []string{"CVE-2024-36971", "CVE-2024-1086", "CVE-2022-0847"}) {
		t.Errorf("CVEs = %v, %v", got, err)
	}
}

// What a check did of the kernel goes with the check: stored once it succeeded, and deleted
// with it.
func TestTheKernelScanOfACheck(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	b, err := s.EnsureSBOMBranch(Unassigned, "web-01", "production")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []*KernelScan{{Exploited: 38}, {}, nil} {
		id, err := s.QueueCheck(b.ID, TriggerManual)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.CompleteCheck(id, Result{Kernel: want}); err != nil {
			t.Fatal(err)
		}
		if got, err := s.KernelScanOf(id); err != nil || (got == nil) != (want == nil) || got != nil && *got != *want {
			t.Errorf("kernel = %+v, %v, want %+v", got, err, want)
		}
	}
	if _, err := s.DeleteBranch(b.ID); err != nil {
		t.Fatal(err)
	}
	var left int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM check_kernel`).Scan(&left); err != nil || left != 0 {
		t.Errorf("%d rows kept, %v", left, err)
	}
}
