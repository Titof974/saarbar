package scanner

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
)

const imageOutput = `{"results": [{"source": {"path": "/lib/apk/db/installed", "type": "os"}, "packages": [
	{"package": {"name": "busybox", "version": "1.36.1-r15", "ecosystem": "Alpine:v3.19"},
	 "vulnerabilities": [{"id": "ALPINE-CVE-2023-42363", "aliases": ["CVE-2023-42363"]}],
	 "groups": [{"ids": ["ALPINE-CVE-2023-42363"], "aliases": ["ALPINE-CVE-2023-42363", "CVE-2023-42363"], "max_severity": "5.5"}]},
	{"package": {"name": "musl", "version": "1.2.4-r2", "ecosystem": "Alpine:v3.19"}}]}]}`

// An image is scanned from its tarball, and what it finds keeps the image's own paths.
func TestAnImageIsScannedFromItsArchive(t *testing.T) {
	path, calls := fakeScanner(t, "echo '"+imageOutput+"'\nexit 1\n")
	archive := "/var/lib/saarbar/images/7/image.tar"
	report, err := (&Scanner{Path: path, EmptyConfig: "/etc/empty.toml"}).ScanImage(context.Background(), archive)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Findings) != 1 || report.Findings[0].SourcePath != "/lib/apk/db/installed" ||
		report.Findings[0].Package != "busybox" {
		t.Errorf("findings = %+v", report.Findings)
	}
	if len(report.Packages) != 2 {
		t.Errorf("packages = %+v", report.Packages)
	}
	ran, _ := os.ReadFile(calls)
	for _, want := range []string{"scan image --archive", "--all-packages", "--config /etc/empty.toml", "--format json"} {
		if !strings.Contains(string(ran), want) {
			t.Errorf("ran %q, without %q", ran, want)
		}
	}
	if !strings.HasSuffix(strings.TrimSpace(string(ran)), archive) {
		t.Errorf("ran %q, not ending with the archive", ran)
	}
}

// An image the scanner finds nothing in has nothing to scan, and is not scanned again
// without the licences.
func TestAnImageWithNothingToScan(t *testing.T) {
	path, calls := fakeScanner(t, "exit 128\n")
	_, err := (&Scanner{Path: path, Licenses: true}).ScanImage(context.Background(), "/tmp/image.tar")
	if !errors.Is(err, ErrNothingToScan) {
		t.Errorf("err = %v", err)
	}
	if ran, _ := os.ReadFile(calls); strings.Count(string(ran), "\n") != 1 {
		t.Errorf("ran %q, want once", ran)
	}
}
