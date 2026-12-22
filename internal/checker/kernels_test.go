package checker

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/kernel"
	"github.com/canarytech-io/saarbar/internal/scanner"
	"github.com/canarytech-io/saarbar/internal/store"
)

// recordingScanner answers a scan with one vulnerable package, npm's lodash, and keeps the
// SBOM it was given at the path answered.  It finds nothing to scan in one without lodash.
func recordingScanner(t *testing.T) (path, given string) {
	t.Helper()
	dir := t.TempDir()
	path, given = filepath.Join(dir, "osv-scanner"), filepath.Join(dir, "given.json")
	script := `#!/bin/sh
case "$1" in
--version) echo "osv-scanner version: 2.5.1" ;;
scan)
	cp bom.cdx.json '` + given + `'
	grep -q lodash bom.cdx.json || { echo "No package sources found" >&2; exit 128; }
	cat <<JSON
{"results":[{"source":{"path":"$(pwd -P)/bom.cdx.json","type":"sbom"},"packages":[
 {"package":{"name":"lodash","version":"4.17.15","ecosystem":"npm"},
  "vulnerabilities":[{"id":"CVE-2020-28500","summary":"slow"}],"groups":[{"ids":["CVE-2020-28500"]}]}]}]}
JSON
	exit 1 ;;
esac
`
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path, given
}

const linux = `{"bom-ref":"k","name":"linux","version":"6.8.0-124.124","purl":"pkg:deb/ubuntu/linux@6.8.0-124.124?distro=ubuntu-24.04"}`

// The kernel of an SBOM never reaches the scanner, and is in the inventory all the same.
func TestTheKernelIsLeftOutOfTheScan(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	b, err := s.EnsureSBOMBranch(store.Unassigned, "web-01", "production")
	if err != nil {
		t.Fatal(err)
	}
	path, given := recordingScanner(t)
	c := &Checker{Store: s, Scanner: scanner.New(path), Workdir: t.TempDir(),
		Timeout: 30 * time.Second, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	check := func(components, rest string) int64 {
		t.Helper()
		body := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[` + components + `]` + rest + `}`)
		if err := s.PutSBOM(b.ID, store.SBOM{Format: "cyclonedx", SpecVersion: "1.6",
			Digest: store.Digest(body), UploadedAt: store.Now(), Body: body}); err != nil {
			t.Fatal(err)
		}
		id, _ := s.QueueCheck(b.ID, store.TriggerManual)
		if err := c.Run(context.Background(), id, b); err != nil {
			t.Fatal(err)
		}
		return id
	}

	// The kernel is listed twice, as a machine's SBOM made by another tool may.  What the
	// document states of its vulnerabilities is still read from it whole.
	id := check(linux+`,`+linux+`,{"bom-ref":"l","name":"lodash","purl":"pkg:npm/lodash@4.17.15"}`,
		`,"vulnerabilities":[{"id":"CVE-2020-28500","affects":[{"ref":"l"}],"analysis":{"state":"not_affected","justification":"code_not_reachable"}}]`)
	raw, err := os.ReadFile(given)
	if err != nil || strings.Contains(string(raw), "linux") || !strings.Contains(string(raw), "lodash") {
		t.Errorf("the scanner was given %s, %v", raw, err)
	}
	packages, err := s.Packages(id)
	if err != nil || len(packages) != 2 || packages[0].Ecosystem != "Ubuntu:24.04:LTS" || packages[0].Name != "linux" ||
		packages[0].Version != "6.8.0-124.124" || packages[0].SourcePath != "bom.cdx.json" || packages[1].Name != "lodash" {
		t.Errorf("packages = %+v, %v, want the kernel once, and lodash", packages, err)
	}
	if findings, _ := s.Findings(id, ""); len(findings) != 1 || !findings[0].Ignored {
		t.Errorf("findings = %+v, want the SBOM's own analysis applied", findings)
	}

	// An SBOM that lists the kernel alone is checked, and finds nothing.
	id = check(linux, "")
	if packages, _ := s.Packages(id); len(packages) != 1 || packages[0].Name != "linux" {
		t.Errorf("packages = %+v, want the kernel alone", packages)
	}
	if findings, _ := s.Findings(id, ""); len(findings) != 0 {
		t.Errorf("findings = %+v", findings)
	}
	if left, err := s.KernelScanOf(id); err != nil || left == nil || left.Exploited != 0 {
		t.Errorf("kernel = %+v, %v, want it left out and nothing looked up", left, err)
	}

	// The flaws known to be exploited are looked up on it, and reported as any finding is.
	down := false
	osv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if down {
			http.Error(w, "unavailable", http.StatusBadGateway)
			return
		}
		io.WriteString(w, `{"id":"UBUNTU-CVE-2024-1086","upstream":["CVE-2024-1086"],"affected":[{"package":
			{"ecosystem":"Ubuntu:24.04:LTS","name":"linux"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]}]}`)
	}))
	defer osv.Close()
	c.Kernels = &kernel.Lookup{Exploited: func() ([]string, error) { return []string{"CVE-2024-1086"}, nil },
		API: osv.URL, HTTP: osv.Client()}
	id = check(linux, "")
	if findings, _ := s.Findings(id, ""); len(findings) != 1 || findings[0].OSVID != "UBUNTU-CVE-2024-1086" ||
		findings[0].Package != "linux" || findings[0].SourcePath != "bom.cdx.json" {
		t.Errorf("findings = %+v, want the exploited flaw", findings)
	}
	if left, _ := s.KernelScanOf(id); left == nil || left.Exploited != 1 {
		t.Errorf("kernel = %+v, want one flaw looked up", left)
	}
	// A subject that lists no kernel left none out.
	id = check(`{"name":"lodash","purl":"pkg:npm/lodash@4.17.15"}`, "")
	if left, err := s.KernelScanOf(id); left != nil || err != nil {
		t.Errorf("kernel = %+v, %v, want none", left, err)
	}

	// A lookup that fails fails the check: without its findings, they would seem fixed.
	down = true
	body := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[` + linux + `]}`)
	if err := s.PutSBOM(b.ID, store.SBOM{Format: "cyclonedx", SpecVersion: "1.6", Digest: store.Digest(body),
		UploadedAt: store.Now(), Body: body}); err != nil {
		t.Fatal(err)
	}
	id, _ = s.QueueCheck(b.ID, store.TriggerManual)
	if err := c.Run(context.Background(), id, b); err == nil || !strings.Contains(err.Error(), "UBUNTU-CVE-2024-1086") {
		t.Errorf("err = %v, want the check failed, naming the advisory", err)
	}
}
