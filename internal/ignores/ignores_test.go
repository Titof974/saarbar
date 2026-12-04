package ignores

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func write(t *testing.T, root, rel, body string) {
	t.Helper()
	path := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestLookupCoversTheDirectoriesBeneath(t *testing.T) {
	root := t.TempDir()
	// One at the root, as a checkout that scans several roots carries.
	write(t, root, FileName, `
[[IgnoredVulns]]
id = "RUSTSEC-2024-0413"
reason = "atk unmaintained"
ignoreUntil = 2027-03-01
`)
	// One deeper, covering only what is under it.
	write(t, root, "web/"+FileName, `
[[IgnoredVulns]]
id = "GHSA-web-only"
reason = "reachable only from a local file"
`)
	set, err := Load(root)
	if err != nil {
		t.Fatal(err)
	}

	// The root configuration reaches a lockfile in a subdirectory, which is what the
	// scanner's own discovery does not do.
	s, ok := set.Lookup("src-tauri/Cargo.lock", "crates.io", "atk", "0.18.2", "RUSTSEC-2024-0413", nil)
	if !ok || s.Reason != "atk unmaintained" || s.Until != "2027-03-01" {
		t.Errorf("root config over a subdirectory = %+v, %v", s, ok)
	}
	// The deeper one does not reach outside its directory.
	if _, ok := set.Lookup("src-tauri/Cargo.lock", "npm", "x", "1", "GHSA-web-only", nil); ok {
		t.Error("a configuration suppressed a finding outside its directory")
	}
	if _, ok := set.Lookup("web/package-lock.json", "npm", "x", "1", "GHSA-web-only", nil); !ok {
		t.Error("a configuration did not suppress a finding beneath it")
	}
	// An id nothing names stays active.
	if _, ok := set.Lookup("src-tauri/Cargo.lock", "crates.io", "x", "1", "RUSTSEC-9999-0001", nil); ok {
		t.Error("an unlisted advisory was suppressed")
	}
}

func TestLookupMatchesAnAlias(t *testing.T) {
	root := t.TempDir()
	write(t, root, FileName, `
[[IgnoredVulns]]
id = "CVE-2023-49092"
reason = "named by its CVE here"
`)
	set, _ := Load(root)
	// The finding is named by its RustSec id and knows the CVE as an alias.
	s, ok := set.Lookup("Cargo.lock", "crates.io", "rsa", "0.9.10", "RUSTSEC-2023-0071",
		[]string{"CVE-2023-49092"})
	if !ok || s.Reason != "named by its CVE here" {
		t.Errorf("alias lookup = %+v, %v", s, ok)
	}
}

func TestLookupPackageOverride(t *testing.T) {
	root := t.TempDir()
	write(t, root, FileName, `
[[PackageOverrides]]
name = "minimist"
ecosystem = "npm"
ignore = true
reason = "whole package"
effectiveUntil = 2027-03-01

[[PackageOverrides]]
name = "lodash"
ecosystem = "npm"
ignore = false
reason = "listed but not ignored"
`)
	set, _ := Load(root)
	s, ok := set.Lookup("package-lock.json", "npm", "minimist", "1.2.0", "GHSA-anything", nil)
	if !ok || s.Reason != "whole package" || s.Until != "2027-03-01" {
		t.Errorf("override = %+v, %v", s, ok)
	}
	// An override that does not ignore suppresses nothing.
	if _, ok := set.Lookup("package-lock.json", "npm", "lodash", "4.0.0", "GHSA-x", nil); ok {
		t.Error("an override with ignore unset suppressed a finding")
	}
	// The ecosystem has to match.
	if _, ok := set.Lookup("Cargo.lock", "crates.io", "minimist", "1.2.0", "GHSA-x", nil); ok {
		t.Error("an override matched another ecosystem")
	}
}

func TestLookupPackageOverrideVersion(t *testing.T) {
	root := t.TempDir()
	write(t, root, FileName, `
[[PackageOverrides]]
name = "tar"
version = "4.4.0"
ecosystem = "npm"
ignore = true
reason = "this version only"
`)
	set, _ := Load(root)
	if _, ok := set.Lookup("package-lock.json", "npm", "tar", "4.4.0", "GHSA-x", nil); !ok {
		t.Error("the named version was not suppressed")
	}
	if _, ok := set.Lookup("package-lock.json", "npm", "tar", "7.0.0", "GHSA-x", nil); ok {
		t.Error("another version was suppressed")
	}
}

func TestLoadWithoutAnyConfiguration(t *testing.T) {
	set, err := Load(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := set.Lookup("package-lock.json", "npm", "x", "1", "GHSA-x", nil); ok {
		t.Error("a checkout without a configuration suppressed something")
	}
}

func TestLoadReportsAnUnreadableConfiguration(t *testing.T) {
	root := t.TempDir()
	write(t, root, FileName, "this is not toml = = =\n")
	if _, err := Load(root); err == nil {
		t.Fatal("a malformed configuration was accepted")
	}
}

func TestLapsed(t *testing.T) {
	at := time.Date(2026, 9, 4, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		until string
		want  bool
	}{
		{"", false},           // no date never lapses
		{"2027-03-01", false}, // still ahead
		{"2026-09-05", false}, // tomorrow still suppresses
		{"2026-09-04", true},  // the scanner lapses at the start of the named day
		{"2026-09-03", true},  // past
		{"2020-01-01", true},  // long past
		{"not-a-date", false}, // unreadable, so not treated as lapsed
	}
	for _, tc := range cases {
		if got := Lapsed(tc.until, at); got != tc.want {
			t.Errorf("Lapsed(%q) = %v, want %v", tc.until, got, tc.want)
		}
	}
}

// A configuration is read only from a regular file of the checkout, and up to a bound: a
// link could point anywhere on the server's machine, /dev/zero among it.
func TestOnlyRegularConfigurationsAreRead(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("links need privileges there")
	}
	root := t.TempDir()
	write(t, root, FileName, "[[IgnoredVulns]]\nid = \"GHSA-1\"\nreason = \"kept\"\n")
	outside := filepath.Join(t.TempDir(), FileName)
	if err := os.WriteFile(outside, []byte("[[IgnoredVulns]]\nid = \"GHSA-9\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A link to a file outside stands for every link: to /dev/zero, should the guard ever
	// go, the test would exhaust the machine's memory rather than fail.
	if err := os.MkdirAll(filepath.Join(root, "linked"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "linked", FileName)); err != nil {
		t.Fatal(err)
	}
	set, err := Load(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(set.configs) != 1 || set.configs[0].Dir != root {
		t.Errorf("configurations read: %+v", set.configs)
	}

	big := t.TempDir()
	write(t, big, FileName, "# "+strings.Repeat("x", maxConfig)+"\n")
	var parse *ParseError
	if _, err := Load(big); !errors.As(err, &parse) || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("an oversized configuration: %v", err)
	}
}
