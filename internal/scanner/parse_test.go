package scanner

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/canarytech-io/saarbar/internal/store"
)

// checkout is the directory the fixtures were captured under; findings name their
// lockfile relative to it.
const checkout = "/checkout"

func load(t *testing.T, name string) []store.Finding {
	t.Helper()
	raw, err := os.ReadFile("../../testdata/osv/" + name)
	if err != nil {
		t.Fatal(err)
	}
	f, err := Parse(raw, checkout)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func find(fs []store.Finding, id string) (store.Finding, bool) {
	for _, f := range fs {
		if f.OSVID == id {
			return f, true
		}
	}
	return store.Finding{}, false
}

func TestParseNpm(t *testing.T) {
	fs := load(t, "npm.json")
	if len(fs) == 0 {
		t.Fatal("no findings")
	}
	f, ok := find(fs, "GHSA-35jh-r3h4-6jhm")
	if !ok {
		t.Fatal("GHSA-35jh-r3h4-6jhm missing")
	}
	if f.Ecosystem != "npm" || f.Package != "lodash" || f.Version != "4.17.15" {
		t.Errorf("finding = %+v", f)
	}
	if f.FixedVersion != "4.17.21" {
		t.Errorf("fixed version = %q, want 4.17.21", f.FixedVersion)
	}
	if f.Severity != store.SeverityHigh {
		t.Errorf("severity = %q, want high from the HIGH label", f.Severity)
	}
	if f.CVSSVector == "" || f.CVSSScore < 7 || f.CVSSScore >= 9 {
		t.Errorf("score = %v vector = %q", f.CVSSScore, f.CVSSVector)
	}
	if f.SourcePath != "package-lock.json" {
		t.Errorf("source path = %q, want it relative to the checkout", f.SourcePath)
	}
	if len(f.Aliases) == 0 {
		t.Error("aliases missing")
	}
	if _, ok := find(fs, "GHSA-29mw-wpgm-hmr9"); !ok {
		t.Error("the MODERATE advisory is missing")
	}
	moderate, _ := find(fs, "GHSA-29mw-wpgm-hmr9")
	if moderate.Severity != store.SeverityMedium {
		t.Errorf("MODERATE mapped to %q, want medium", moderate.Severity)
	}
}

func TestParseGo(t *testing.T) {
	fs := load(t, "gomod.json")
	if len(fs) == 0 {
		t.Fatal("no findings")
	}
	for _, f := range fs {
		if f.Ecosystem != "Go" || f.Package != "gopkg.in/yaml.v2" {
			t.Errorf("finding = %+v", f)
		}
		if f.Severity == "" {
			t.Errorf("%s has no severity", f.OSVID)
		}
	}
}

func TestParseClean(t *testing.T) {
	if fs := load(t, "empty.json"); len(fs) != 0 {
		t.Errorf("findings on a clean scan = %+v", fs)
	}
}

func TestParseWithoutSeverity(t *testing.T) {
	fs := load(t, "nosev.json")
	if len(fs) != 2 {
		t.Fatalf("findings = %d, want 2", len(fs))
	}
	bare, _ := find(fs, "RUSTSEC-2020-0071")
	if bare.Severity != store.SeverityUnknown {
		t.Errorf("severity without a label or vector = %q, want unknown", bare.Severity)
	}
	if bare.FixedVersion != "0.2.23" {
		t.Errorf("fixed version = %q", bare.FixedVersion)
	}
	if bare.Ecosystem != "crates.io" || bare.SourcePath != "/w/Cargo.lock" {
		t.Errorf("finding = %+v, want the absolute path kept when outside the checkout", bare)
	}
	labelled, _ := find(fs, "GHSA-only-db")
	if labelled.Severity != store.SeverityCritical {
		t.Errorf("severity from the label alone = %q, want critical", labelled.Severity)
	}
}

// A version introduced after a fix reopens the vulnerability, so only the later fix holds,
// whether the installed version is above the earlier fix or below it.  Pre-releases neither
// reopen a fix nor are one.
func TestParseFixAfterReintroduction(t *testing.T) {
	fs := load(t, "reintroduced.json")
	if len(fs) != 3 {
		t.Fatalf("findings = %d, want 3", len(fs))
	}
	for _, f := range fs {
		want := "1.0.10"
		if f.Package == "rustls-webpki" {
			want = "0.103.16"
		}
		if f.FixedVersion != want {
			t.Errorf("fixed version for %s %s = %q, want %s", f.Package, f.Version, f.FixedVersion, want)
		}
	}
}

func TestParseRejectsGarbage(t *testing.T) {
	if _, err := Parse([]byte("not json"), ""); err == nil {
		t.Error("accepted output that is not JSON")
	}
}

func TestBaseScoreV3(t *testing.T) {
	cases := []struct {
		vector string
		want   float64
	}{
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8},
		{"CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", 7.2},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L", 5.3},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1},
		{"CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H", 5.5},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0},
	}
	for _, tc := range cases {
		got, ok := baseScoreV3(tc.vector)
		if !ok {
			t.Errorf("%s: not scored", tc.vector)
			continue
		}
		if got != tc.want {
			t.Errorf("%s = %v, want %v", tc.vector, got, tc.want)
		}
	}
	for _, bad := range []string{"", "CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P", "CVSS:4.0/AV:N/AC:L", "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"} {
		if _, ok := baseScoreV3(bad); ok {
			t.Errorf("%q was scored, want it rejected", bad)
		}
	}
}

func TestScanAgainstRealBinary(t *testing.T) {
	path, err := exec.LookPath("osv-scanner")
	if err != nil {
		t.Skip("osv-scanner not installed")
	}
	s := New(path)
	version, err := s.Version(context.Background())
	if err != nil || version == "" {
		t.Fatalf("version = %q, %v", version, err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(dir+"/package-lock.json", []byte(
		`{"name":"t","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{`+
			`"":{"name":"t","version":"1.0.0","dependencies":{"minimist":"1.2.0"}},`+
			`"node_modules/minimist":{"version":"1.2.0"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	report, err := s.Scan(context.Background(), dir)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(report.Raw) == 0 {
		t.Error("raw output is empty")
	}
	if len(report.Packages) != 1 || report.Packages[0].Name != "minimist" {
		t.Errorf("packages = %+v, want minimist alone", report.Packages)
	}
	if len(report.Findings) == 0 {
		t.Fatal("no findings for a known-vulnerable minimist")
	}
	for _, f := range report.Findings {
		if f.Package != "minimist" || f.SourcePath != "package-lock.json" {
			t.Errorf("finding = %+v", f)
		}
	}
}

func TestScanReportsNothingToScan(t *testing.T) {
	path, err := exec.LookPath("osv-scanner")
	if err != nil {
		t.Skip("osv-scanner not installed")
	}
	dir := t.TempDir()
	if err := os.WriteFile(dir+"/README.md", []byte("# nothing to scan\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = New(path).Scan(context.Background(), dir)
	if !errors.Is(err, ErrNothingToScan) {
		t.Fatalf("scan of a checkout without a lockfile = %v, want ErrNothingToScan", err)
	}
}

// A scanner that cannot reach the vulnerability database prints an empty result and exits
// with a status of its own, so an exit status that is neither a result nor an empty
// checkout fails the check rather than recording it as clean.
func TestScanReadsTheExitStatus(t *testing.T) {
	for _, c := range []struct {
		name    string
		status  int
		wantErr error
		clean   bool // no error: the output is a result
	}{
		{name: "nothing found", status: 0, clean: true},
		{name: "vulnerabilities found", status: 1, clean: true},
		{name: "nothing to scan", status: 128, wantErr: ErrNothingToScan},
		{name: "database unreachable", status: 127},
		{name: "unknown failure", status: 2},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			fake := filepath.Join(dir, "osv-scanner")
			script := fmt.Sprintf("#!/bin/sh\necho '{\"results\": []}'\n"+
				"echo 'request failed: api.osv.dev' >&2\nexit %d\n", c.status)
			if err := os.WriteFile(fake, []byte(script), 0o700); err != nil {
				t.Fatal(err)
			}
			report, err := New(fake).Scan(context.Background(), dir)
			findings, raw := report.Findings, report.Raw
			switch {
			case c.clean:
				if err != nil {
					t.Fatalf("exit %d = %v, want a result", c.status, err)
				}
				if len(findings) != 0 || len(raw) == 0 {
					t.Errorf("findings = %d, raw = %d bytes", len(findings), len(raw))
				}
			case c.wantErr != nil:
				if !errors.Is(err, c.wantErr) {
					t.Fatalf("exit %d = %v, want %v", c.status, err, c.wantErr)
				}
			default:
				if err == nil {
					t.Fatalf("exit %d was taken for a successful scan", c.status)
				}
				if errors.Is(err, ErrNothingToScan) {
					t.Errorf("exit %d = %v, want a failure rather than an empty checkout", c.status, err)
				}
				// The failure carries what the scanner said, which is what names the cause.
				if !strings.Contains(err.Error(), "api.osv.dev") {
					t.Errorf("err = %v, want it to carry the scanner's own message", err)
				}
			}
		})
	}
}

func TestParseMergesAliasGroups(t *testing.T) {
	fs := load(t, "gomod.json")
	// The fixture lists each vulnerability twice, as a GO record and as its GHSA alias.
	if len(fs) != 3 {
		t.Fatalf("findings = %d, want one per vulnerability: %v", len(fs), ids(fs))
	}
	f, ok := find(fs, "GHSA-wxc4-f4m6-wwqv")
	if !ok {
		t.Fatalf("findings = %v, want the lowest id to name the vulnerability", ids(fs))
	}
	if !slices.Contains(f.Aliases, "GO-2020-0036") || !slices.Contains(f.Aliases, "CVE-2019-11254") {
		t.Errorf("aliases = %v, want the other names kept", f.Aliases)
	}
	// The Go record carries no severity; the score comes from the group.
	if f.Severity != store.SeverityMedium || f.CVSSScore != 6.5 {
		t.Errorf("severity = %q score = %v, want medium 6.5 from the group", f.Severity, f.CVSSScore)
	}
	high, ok := find(fs, "GHSA-6q6q-88xp-6f2r")
	if !ok || high.Severity != store.SeverityHigh {
		t.Errorf("GHSA-6q6q-88xp-6f2r = %+v, want high", high)
	}
}

// The ratings of one vulnerability may lie on different records of its group: a v3 vector
// on a record that does not name it is still the one kept and scored over the v4 vector of
// the record that does, and Ubuntu's priority rates the group only when no record is scored.
func TestParseRatesAGroupFromAnyOfItsRecords(t *testing.T) {
	fs := load(t, "grouped-ratings.json")
	if len(fs) != 2 {
		t.Fatalf("findings = %v, want one per group", ids(fs))
	}
	scored, ok := find(fs, "CVE-2026-1001")
	wantScore, _ := baseScoreV3("CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:L/I:L/A:N")
	if !ok || scored.CVSSVector != "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:L/I:L/A:N" ||
		scored.CVSSScore != wantScore || scored.Severity != store.SeverityMedium {
		t.Errorf("CVE-2026-1001 = %+v, want medium %v from the other record's v3 vector", scored, wantScore)
	}
	rated, ok := find(fs, "CVE-2026-1002")
	if !ok || rated.CVSSVector != "CVSS:4.0/AV:L/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N" ||
		rated.CVSSScore != 0 || rated.Severity != store.SeverityLow {
		t.Errorf("CVE-2026-1002 = %+v, want low from Ubuntu's negligible, its v4 vector kept unscored", rated)
	}
}

func TestParseMergesNpmAliasGroups(t *testing.T) {
	fs := load(t, "npm.json")
	// lodash reports four groups, so four findings however many records back them.
	var lodash []store.Finding
	for _, f := range fs {
		if f.Package == "lodash" {
			lodash = append(lodash, f)
		}
	}
	if len(lodash) != 4 {
		t.Fatalf("lodash findings = %d, want 4: %v", len(lodash), ids(lodash))
	}
	f, ok := find(fs, "GHSA-35jh-r3h4-6jhm")
	if !ok {
		t.Fatalf("findings = %v", ids(fs))
	}
	if !slices.Contains(f.Aliases, "GHSA-r5fr-rjxr-66jc") {
		t.Errorf("aliases = %v, want the grouped id kept", f.Aliases)
	}
	if _, ok := find(fs, "GHSA-r5fr-rjxr-66jc"); ok {
		t.Error("the grouped id is reported as a separate vulnerability")
	}
}

func ids(fs []store.Finding) []string {
	out := make([]string, len(fs))
	for i, f := range fs {
		out[i] = f.OSVID
	}
	return out
}

// A distribution's advisory names the CVEs it fixes as upstream, its aliases being empty;
// they are its ids all the same.
func TestParseADistributionsAdvisory(t *testing.T) {
	fs := load(t, "debian.json")
	if len(fs) != 1 {
		t.Fatalf("findings = %d, want 1", len(fs))
	}
	f := fs[0]
	if f.OSVID != "DSA-5417-1" || f.Ecosystem != "Debian:11" || f.Version != "1.1.1k-1" {
		t.Errorf("finding = %+v", f)
	}
	for _, cve := range []string{"CVE-2023-0464", "CVE-2023-0465", "CVE-2023-0466", "CVE-2023-2650"} {
		if !slices.Contains(f.Aliases, cve) {
			t.Errorf("aliases %v lack %s", f.Aliases, cve)
		}
	}
}

// A scanner that read lockfiles and found nothing in them says which on its standard error
// and exits as when there is nothing to scan; the scan reports the files, relative to the
// checkout, and still counts as nothing to scan for a caller who asks only that.
func TestScanTellsAnEmptyLockfileFromNone(t *testing.T) {
	for _, c := range []struct {
		name   string
		stderr string
		want   []string
	}{
		{"no lockfile", "Scanning dir .\nNo package sources found, --help for usage information.", nil},
		{"one empty lockfile", "Scanning dir .\nScanned $PWD/ios/Package.resolved file and found 0 packages\n" +
			"No package sources found, --help for usage information.", []string{"ios/Package.resolved"}},
		{"two empty lockfiles", "Scanned $PWD/a/gradle.lockfile file and found 0 packages\n" +
			"Scanned $PWD/b/package-lock.json file and found 0 packages", []string{"a/gradle.lockfile", "b/package-lock.json"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			fake := filepath.Join(t.TempDir(), "osv-scanner")
			script := "#!/bin/sh\ncat >&2 <<END\n" + c.stderr + "\nEND\nexit 128\n"
			if err := os.WriteFile(fake, []byte(script), 0o700); err != nil {
				t.Fatal(err)
			}
			_, err := New(fake).Scan(context.Background(), dir)
			if !errors.Is(err, ErrNothingToScan) {
				t.Fatalf("err = %v, want it to be nothing to scan", err)
			}
			var none *NoDependencies
			switch {
			case c.want == nil && errors.As(err, &none):
				t.Errorf("err = %v, want no lockfile named", err)
			case c.want != nil && !errors.As(err, &none):
				t.Errorf("err = %v, want the empty lockfiles named", err)
			case c.want != nil && !slices.Equal(none.Lockfiles, c.want):
				t.Errorf("lockfiles = %v, want %v", none.Lockfiles, c.want)
			case c.want != nil && !strings.Contains(err.Error(), c.want[0]):
				t.Errorf("err = %q, want it to name %s", err, c.want[0])
			}
		})
	}
}

// The real scanner reads a Package.resolved that pins nothing and says so.
func TestScanReportsAnEmptyLockfileWithTheRealBinary(t *testing.T) {
	path, err := exec.LookPath("osv-scanner")
	if err != nil {
		t.Skip("osv-scanner not installed")
	}
	dir := t.TempDir()
	if err := os.WriteFile(dir+"/Package.resolved",
		[]byte(`{"originHash":"0","pins":[],"version":2}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = New(path).Scan(context.Background(), dir)
	var none *NoDependencies
	if !errors.As(err, &none) || !slices.Equal(none.Lockfiles, []string{"Package.resolved"}) {
		t.Fatalf("scan of an empty Package.resolved = %v, want it named as listing nothing", err)
	}
}
