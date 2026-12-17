package machines

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
)

// The reports in testdata are what the script sent from old images of each distribution,
// trimmed to a few source packages with known vulnerabilities.  The scanner, given the SBOM
// each makes as the server scans it, finds them under the distribution's own ecosystem:
// Ubuntu's are kept as "Ubuntu:24.04:LTS" and Alpine's as "Alpine:v3.20", which the purls'
// distro qualifier must lead the scanner to.  It runs only where osv-scanner is installed,
// and reads the advisories from osv.dev.
func TestTheScannerMatchesTheDistributions(t *testing.T) {
	path, err := exec.LookPath("osv-scanner")
	if err != nil {
		t.Skip("osv-scanner not installed")
	}
	for file, want := range map[string]struct{ ecosystem, advisory string }{
		"debian-12.txt":    {"Debian:12", "DSA-5678-1"},
		"ubuntu-22.04.txt": {"Ubuntu:22.04:LTS", "USN-8611-1"},
		"ubuntu-24.04.txt": {"Ubuntu:24.04:LTS", "USN-8611-1"},
		"alpine-3.20.txt":  {"Alpine:v3.20", "ALPINE-CVE-2024-12797"},
	} {
		t.Run(file, func(t *testing.T) {
			body, err := os.ReadFile(filepath.Join("testdata", file))
			if err != nil {
				t.Fatal(err)
			}
			r, err := Read(body)
			if err != nil {
				t.Fatal(err)
			}
			doc, err := r.SBOM()
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "bom.cdx.json"), doc, 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(path, "scan", "source", "--recursive", ".", "--format", "json")
			cmd.Dir = dir
			out, err := cmd.Output()
			// The scanner exits 1 when it finds a vulnerability, which is what is looked for.
			var exit *exec.ExitError
			if err != nil && !(errors.As(err, &exit) && exit.ExitCode() == 1) {
				t.Fatalf("osv-scanner: %v", err)
			}
			var found struct {
				Results []struct {
					Packages []struct {
						Package struct {
							Ecosystem string `json:"ecosystem"`
						} `json:"package"`
						Vulnerabilities []struct {
							ID string `json:"id"`
						} `json:"vulnerabilities"`
					} `json:"packages"`
				} `json:"results"`
			}
			if err := json.Unmarshal(out, &found); err != nil {
				t.Fatalf("the scanner's output: %v", err)
			}
			var ecosystems, advisories []string
			for _, result := range found.Results {
				for _, p := range result.Packages {
					ecosystems = append(ecosystems, p.Package.Ecosystem)
					for _, v := range p.Vulnerabilities {
						advisories = append(advisories, v.ID)
					}
				}
			}
			if !slices.Contains(ecosystems, want.ecosystem) || !slices.Contains(advisories, want.advisory) {
				t.Errorf("found %d advisories in %q, want %s in %s", len(advisories), slices.Compact(slices.Sorted(slices.Values(ecosystems))),
					want.advisory, want.ecosystem)
			}
		})
	}
}
