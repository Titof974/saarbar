package sbom

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/canarytech-io/saarbar/internal/store"
)

func TestPurls(t *testing.T) {
	for _, tc := range []struct{ ecosystem, name, version, purl, group string }{
		{"npm", "lodash", "4.17.20", "pkg:npm/lodash@4.17.20", ""},
		{"npm", "@x402/core", "2.22.0", "pkg:npm/%40x402/core@2.22.0", "@x402"},
		{"PyPI", "Some_Package", "1.0", "pkg:pypi/some-package@1.0", ""},
		{"Go", "github.com/acme/frob/v2", "v2.3.0", "pkg:golang/github.com/acme/frob/v2@v2.3.0", ""},
		{"Maven", "org.apache.logging.log4j:log4j-core", "2.14.1",
			"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "org.apache.logging.log4j"},
		{"crates.io", "quinn-proto", "0.11.17", "pkg:cargo/quinn-proto@0.11.17", ""},
		{"Packagist", "laravel/framework", "12.0.0", "pkg:composer/laravel/framework@12.0.0", "laravel"},
		{"Debian:12", "openssl", "3.0.15-1~deb12u1", "pkg:deb/debian/openssl@3.0.15-1~deb12u1?distro=debian-12", ""},
		{"Ubuntu:22.04:LTS", "libc6", "2.35-0ubuntu3", "pkg:deb/ubuntu/libc6@2.35-0ubuntu3?distro=ubuntu-22.04", ""},
		{"Alpine:v3.18", "musl", "1.2.4-r2", "pkg:apk/alpine/musl@1.2.4-r2?distro=alpine-3.18", ""},
		{"Red Hat", "openssl", "3.0", "", ""},
	} {
		purl, group := Purl(tc.ecosystem, tc.name, tc.version)
		if purl != tc.purl || group != tc.group {
			t.Errorf("%s %s = %q, %q; want %q, %q", tc.ecosystem, tc.name, purl, group, tc.purl, tc.group)
		}
	}
}

func TestABOMOfACheck(t *testing.T) {
	revision, finished, scanner := "0123456789abcdef", "2026-10-25T10:00:00Z", "2.2.0"
	check := store.Check{ID: 42, Status: store.StatusSucceeded, Revision: &revision, FinishedAt: &finished,
		ScannerVersion: &scanner, CommitTags: []string{"v1.2.0"}}
	packages := []store.Package{
		{Ecosystem: "npm", Name: "lodash", Version: "4.17.20", SourcePath: "package-lock.json"},
		{Ecosystem: "npm", Name: "lodash", Version: "4.17.20", SourcePath: "web/package-lock.json"},
		{Ecosystem: "npm", Name: "jest", Version: "29.0.0", SourcePath: "package-lock.json", Groups: []string{"dev"}},
		{Ecosystem: "Maven", Name: "org.apache.logging.log4j:log4j-core", Version: "2.14.1", SourcePath: "pom.xml"},
	}
	findings := []store.Finding{
		{OSVID: "GHSA-jfh8-c2jp-5v3q", Aliases: []string{"CVE-2021-44228"}, Ecosystem: "Maven",
			Package: "org.apache.logging.log4j:log4j-core", Version: "2.14.1", FixedVersion: "2.15.0",
			Severity: store.SeverityCritical, CVSSScore: 10, CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
			Summary: "Log4Shell", Ignored: true, IgnoreReason: "VEX not affected: vulnerable code not in execute path: JNDI off",
			VEXStatus: "not_affected", VEXNote: "vulnerable code not in execute path: JNDI off", VEXFile: "openvex.json",
			Exploitation: &store.Exploitation{CVE: "CVE-2021-44228", KEV: &store.KEV{DateAdded: "2021-12-10"},
				EPSS: &store.EPSS{Score: 0.94, Percentile: 0.999}}},
		// One vulnerability found in two lockfiles is one entry for the package.
		{OSVID: "GHSA-lodash", Ecosystem: "npm", Package: "lodash", Version: "4.17.20", Severity: store.SeverityHigh,
			SourcePath: "package-lock.json", Ignored: true, IgnoreReason: "not reachable", IgnoreUntil: "2099-01-01"},
		{OSVID: "GHSA-lodash", Ecosystem: "npm", Package: "lodash", Version: "4.17.20", Severity: store.SeverityHigh,
			SourcePath: "web/package-lock.json", Ignored: true, IgnoreReason: "not reachable", IgnoreUntil: "2099-01-01"},
		{OSVID: "GHSA-jest", Ecosystem: "npm", Package: "jest", Version: "29.0.0", Severity: "moderate"},
	}
	bom := Write(Subject{Repository: "shop", RepoURL: "https://github.com/acme/shop.git", Branch: "main",
		Check: check, Tool: "abc1234"}, packages, findings)
	again := Write(Subject{Repository: "shop", Branch: "main", Check: check}, nil, nil)
	if bom.SerialNumber != again.SerialNumber || !strings.HasPrefix(bom.SerialNumber, "urn:uuid:") ||
		bom.SerialNumber[23:24] != "5" {
		t.Errorf("serial %q is not the same version 5 UUID for the same check (%q)", bom.SerialNumber, again.SerialNumber)
	}
	app := bom.Metadata.Component
	if app.BOMRef != "shop" || app.Version != revision || app.External[0].Type != "vcs" ||
		!strings.Contains(asJSON(app.Properties), `"saarbar:tag","value":"v1.2.0"`) {
		t.Errorf("root = %+v", app)
	}
	if len(bom.Components) != 3 {
		t.Fatalf("components = %+v", bom.Components)
	}
	lodash, jest, log4j := bom.Components[0], bom.Components[1], bom.Components[2]
	if lodash.Purl != "pkg:npm/lodash@4.17.20" || lodash.Scope != "" ||
		strings.Count(asJSON(lodash.Properties), "saarbar:lockfile") != 2 {
		t.Errorf("lodash = %+v", lodash)
	}
	if jest.Scope != "excluded" {
		t.Errorf("a dev dependency's scope = %q", jest.Scope)
	}
	if log4j.Group != "org.apache.logging.log4j" || log4j.Name != "log4j-core" {
		t.Errorf("log4j = %+v", log4j)
	}
	if len(bom.Dependencies) != 1 || len(bom.Dependencies[0].DependsOn) != 3 {
		t.Errorf("dependencies = %+v", bom.Dependencies)
	}
	if len(bom.Vulnerabilities) != 3 {
		t.Fatalf("vulnerabilities = %+v", bom.Vulnerabilities)
	}
	v := bom.Vulnerabilities[0]
	if v.ID != "GHSA-jfh8-c2jp-5v3q" || v.Affects[0].Ref != log4j.BOMRef || v.Ratings[0].Method != "CVSSv31" ||
		v.Ratings[0].Score != 10 || v.References[0].ID != "CVE-2021-44228" ||
		v.Recommendation != "Upgrade org.apache.logging.log4j:log4j-core to 2.15.0 or later." {
		t.Errorf("log4shell = %+v", v)
	}
	if a := v.Analysis; a.State != "not_affected" || a.Justification != "code_not_reachable" {
		t.Errorf("a VEX not_affected = %+v", a)
	}
	if p := asJSON(v.Properties); !strings.Contains(p, "cisa_kev_date_added") || !strings.Contains(p, "epss_percentile") {
		t.Errorf("exploitation = %s", p)
	}
	// A suppression of the configuration claims nothing of the vulnerability: it is a
	// decision not to act, with its reason.
	if a := bom.Vulnerabilities[1].Analysis; a.State != "" || a.Response[0] != "will_not_fix" ||
		a.Detail != "suppressed in osv-scanner.toml: not reachable (until 2099-01-01)" {
		t.Errorf("a suppression = %+v", a)
	}
	if r := bom.Vulnerabilities[2].Ratings[0]; r.Severity != "unknown" || bom.Vulnerabilities[2].Analysis != nil {
		t.Errorf("jest = %+v", bom.Vulnerabilities[2])
	}
}

func asJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestAnUntrustedOrContradictedStatementIsNoPosition(t *testing.T) {
	untrusted := analysis(store.Finding{VEXStatus: "not_affected", VEXIssuer: "a reseller", VEXUnauthoritative: true})
	if untrusted == nil || untrusted.State != "" || !strings.Contains(untrusted.Detail, "a reseller says not affected") {
		t.Errorf("untrusted = %+v", untrusted)
	}
	disputed := analysis(store.Finding{VEXStatus: "not_affected", VEXFile: "vex.json",
		VEXContradiction: "openvex.json (shop team) says affected"})
	if disputed == nil || disputed.State != "in_triage" || !strings.Contains(disputed.Detail, "shop team") {
		t.Errorf("disputed = %+v", disputed)
	}
}
