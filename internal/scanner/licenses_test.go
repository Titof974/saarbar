package scanner

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/canarytech-io/saarbar/internal/store"
)

// The licences the scanner lists with --licenses are each package's, once whatever the
// results that list it, deps.dev's UNKNOWN being none.
func TestInventoryReadsTheLicences(t *testing.T) {
	raw := []byte(`{"results": [
		{"source": {"path": "/checkout/Cargo.lock"},
		 "packages": [
			{"package": {"name": "anyhow", "version": "1.0.105", "ecosystem": "crates.io"}, "licenses": ["Apache-2.0 OR MIT"]},
			{"package": {"name": "paste", "version": "1.0.15", "ecosystem": "crates.io"}, "licenses": ["UNKNOWN"]}]},
		{"source": {"path": "/checkout/Cargo.lock"},
		 "packages": [{"package": {"name": "anyhow", "version": "1.0.105", "ecosystem": "crates.io"},
			"licenses": ["Apache-2.0 OR MIT", "MIT"]}]}],
		"license_summary": [{"name": "MIT", "count": 1}]}`)
	got, err := Inventory(raw, checkout)
	if err != nil {
		t.Fatal(err)
	}
	want := []store.Package{
		{Ecosystem: "crates.io", Name: "anyhow", Version: "1.0.105", SourcePath: "Cargo.lock", Licenses: []string{"Apache-2.0 OR MIT", "MIT"}},
		{Ecosystem: "crates.io", Name: "paste", Version: "1.0.15", SourcePath: "Cargo.lock"},
	}
	if !slices.EqualFunc(got, want, equalPackage) {
		t.Errorf("inventory = %+v\nwant %+v", got, want)
	}
}

// fakeScanner is an osv-scanner that answers as the script says, and records how it was run.
func fakeScanner(t *testing.T, script string) (path, calls string) {
	t.Helper()
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	dir := t.TempDir()
	calls = filepath.Join(dir, "calls")
	path = filepath.Join(dir, "osv-scanner")
	body := "#!/bin/sh\necho \"$*\" >> " + calls + "\n" + script
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return path, calls
}

const onePackage = `{"results": [{"source": {"path": "Cargo.lock"}, "packages": [` +
	`{"package": {"name": "anyhow", "version": "1.0.105", "ecosystem": "crates.io"}, "licenses": ["MIT"]}]}]}`

func TestAScanReadsTheLicencesWhenAsked(t *testing.T) {
	path, calls := fakeScanner(t, "echo '"+onePackage+"'\n")
	report, err := (&Scanner{Path: path, Licenses: true}).Scan(context.Background(), t.TempDir())
	if err != nil || report.LicensesError != nil {
		t.Fatalf("scan: %v, licences: %v", err, report.LicensesError)
	}
	if len(report.Packages) != 1 || !slices.Equal(report.Packages[0].Licenses, []string{"MIT"}) {
		t.Errorf("packages = %+v", report.Packages)
	}
	if ran, _ := os.ReadFile(calls); !strings.Contains(string(ran), "--licenses") {
		t.Errorf("ran %s", ran)
	}
	// Not asked, it does not ask the scanner either.
	path, calls = fakeScanner(t, "echo '"+onePackage+"'\n")
	if _, err := (&Scanner{Path: path}).Scan(context.Background(), t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if ran, _ := os.ReadFile(calls); strings.Contains(string(ran), "--licenses") {
		t.Errorf("ran %s", ran)
	}
}

// deps.dev out of reach costs the licences, not the check: the scan is made again without.
func TestAScanThatCannotReadTheLicencesIsMadeWithout(t *testing.T) {
	path, calls := fakeScanner(t, `case "$*" in *--licenses*) echo "deps.dev: connection refused" >&2; exit 127;; esac
echo '`+onePackage+`'
`)
	report, err := (&Scanner{Path: path, Licenses: true}).Scan(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if report.LicensesError == nil || !strings.Contains(report.LicensesError.Error(), "connection refused") {
		t.Errorf("licences error = %v", report.LicensesError)
	}
	if len(report.Packages) != 1 {
		t.Errorf("packages = %+v", report.Packages)
	}
	if ran, _ := os.ReadFile(calls); strings.Count(string(ran), "\n") != 2 {
		t.Errorf("ran %q, want twice", ran)
	}
}

// A checkout with nothing to scan has nothing to scan without the licences either.
func TestNothingToScanIsNotScannedAgain(t *testing.T) {
	path, calls := fakeScanner(t, "exit 128\n")
	if _, err := (&Scanner{Path: path, Licenses: true}).Scan(context.Background(), t.TempDir()); !errors.Is(err, ErrNothingToScan) {
		t.Errorf("err = %v", err)
	}
	if ran, _ := os.ReadFile(calls); strings.Count(string(ran), "\n") != 1 {
		t.Errorf("ran %q, want once", ran)
	}
}
