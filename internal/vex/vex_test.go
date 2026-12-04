package vex

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, root, path, body string) {
	t.Helper()
	full := filepath.Join(root, path)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

const current = `{"@context": "https://openvex.dev/ns/v0.2.0", "@id": "https://example.org/vex/1",
  "author": "shop team", "timestamp": "2026-10-01T00:00:00Z", "version": 1, "statements": [
  {"vulnerability": {"name": "CVE-2021-44228", "aliases": ["GHSA-jfh8-c2jp-5v3q"]},
   "products": [{"@id": "pkg:github/acme/shop", "subcomponents": [
      {"@id": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}]}],
   "status": "not_affected", "justification": "vulnerable_code_not_in_execute_path",
   "impact_statement": "JNDI lookups are disabled"},
  {"vulnerability": {"name": "CVE-2026-1"},
   "products": [{"@id": "pkg:pypi/Some_Package"}],
   "status": "under_investigation", "timestamp": "2026-10-02T00:00:00Z"},
  {"vulnerability": {"name": "CVE-2026-1"},
   "products": [{"@id": "pkg:pypi/some-package@1.0"}],
   "status": "fixed", "timestamp": "2026-10-03T00:00:00Z"},
  {"vulnerability": {"name": "CVE-2026-2"}, "status": "affected",
   "action_statement": "upgrade by the end of the month"}
]}`

// The 0.0.1 form: a vulnerability and a product are strings.
const early = `{"@context": "https://openvex.dev/ns", "timestamp": "2023-01-01T00:00:00Z", "statements": [
  {"vulnerability": "CVE-2022-1", "products": ["pkg:golang/github.com/acme/frob/v2@v2.3.0"],
   "status": "not_affected", "justification": "inline_mitigations_already_exist"}]}`

func TestStatementsAreFoundByIdAndPackage(t *testing.T) {
	root := t.TempDir()
	write(t, root, "openvex.json", current)
	write(t, root, "services/api/.vex/frob.json", early)
	// A dependency's own VEX speaks for it, not for this repository.
	write(t, root, "node_modules/lodash/vex.json", strings.ReplaceAll(early, "CVE-2022-1", "CVE-2022-2"))
	set, err := Load(root)
	if err != nil {
		t.Fatal(err)
	}

	st, ok := set.Lookup("Maven", "org.apache.logging.log4j:log4j-core", "2.14.1", "GHSA-JFH8-C2JP-5V3Q", nil)
	if !ok || st.Status != NotAffected || st.File != "openvex.json" ||
		st.Note != "vulnerable code not in execute path: JNDI lookups are disabled" {
		t.Errorf("log4j = %+v, %v", st, ok)
	}
	if _, ok := set.Lookup("Maven", "org.apache.logging.log4j:log4j-core", "2.17.0", "CVE-2021-44228", nil); ok {
		t.Error("a statement about 2.14.1 covered 2.17.0")
	}
	// PyPI names compare normalised; the more recent statement holds.
	if st, _ := set.Lookup("PyPI", "some_package", "1.0", "CVE-2026-1", nil); st.Status != Fixed {
		t.Errorf("some-package 1.0 = %+v", st)
	}
	if st, _ := set.Lookup("PyPI", "Some-Package", "0.9", "CVE-2026-1", nil); st.Status != UnderInvestigation {
		t.Errorf("some-package 0.9 = %+v", st)
	}
	// A statement naming no product is about the repository: every package.
	if st, _ := set.Lookup("npm", "anything", "1", "CVE-2026-2", nil); st.Status != Affected ||
		st.Note != "upgrade by the end of the month" {
		t.Errorf("repository-wide = %+v", st)
	}
	if st, ok := set.Lookup("Go", "github.com/acme/frob/v2", "v2.3.0", "CVE-2022-1", nil); !ok ||
		st.File != filepath.Join("services", "api", ".vex", "frob.json") {
		t.Errorf("0.0.1 = %+v, %v", st, ok)
	}
	if _, ok := set.Lookup("Go", "github.com/acme/frob/v2", "v2.3.0", "CVE-2022-2", nil); ok {
		t.Error("node_modules was read")
	}
}

func TestABrokenDocumentIsAnError(t *testing.T) {
	for name, body := range map[string]string{
		"not json":         "{",
		"not openvex":      `{"@context": "https://cyclonedx.org", "statements": []}`,
		"unknown status":   `{"@context": "https://openvex.dev/ns/v0.2.0", "statements": [{"vulnerability": {"name": "CVE-1"}, "status": "ignored"}]}`,
		"no vulnerability": `{"@context": "https://openvex.dev/ns/v0.2.0", "statements": [{"status": "affected"}]}`,
	} {
		root := t.TempDir()
		write(t, root, "vex.json", body)
		if _, err := Load(root); err == nil || !strings.Contains(err.Error(), "vex.json") {
			t.Errorf("%s: err = %v, want one naming the file", name, err)
		}
	}
	if !IsDocument("a/b.openvex.json") || !IsDocument(".vex/x.json") || IsDocument("package.json") {
		t.Error("IsDocument")
	}
}

const cdxVEX = `{"bomFormat": "CycloneDX", "specVersion": "1.6",
  "metadata": {"timestamp": "2026-10-20T00:00:00Z",
    "component": {"bom-ref": "image", "type": "container", "name": "api"}},
  "components": [
    {"bom-ref": "c1", "name": "log4j-core", "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"},
    {"bom-ref": "layer", "name": "base", "components": [
      {"bom-ref": "c2", "name": "openssl", "purl": "pkg:deb/debian/openssl@1.1.1k-1?distro=debian-11"}]},
    {"bom-ref": "c3", "name": "vendored"}],
  "vulnerabilities": [
    {"id": "CVE-2021-44228", "references": [{"id": "GHSA-jfh8-c2jp-5v3q"}], "affects": [{"ref": "c1"}],
     "analysis": {"state": "not_affected", "justification": "code_not_reachable", "detail": "JNDI off"}},
    {"id": "CVE-2026-10", "affects": [{"ref": "c2"}],
     "analysis": {"state": "false_positive", "lastUpdated": "2026-10-21T00:00:00Z"}},
    {"id": "CVE-2026-11", "affects": [{"ref": "image"}], "analysis": {"state": "exploitable"}},
    {"id": "CVE-2026-12", "affects": [{"ref": "pkg:npm/lodash@4.17.15"}], "analysis": {"state": "resolved"}},
    {"id": "CVE-2026-13", "affects": [{"ref": "c3"}], "analysis": {"state": "not_affected"}},
    {"id": "CVE-2026-14", "affects": [{"ref": "c1"}]}
  ]}`

func TestCycloneDXAnalysesAreStatements(t *testing.T) {
	root := t.TempDir()
	write(t, root, "bom.cdx.json", cdxVEX)
	// The same analyses elsewhere are a test's or an example's, not the repository's.
	write(t, root, "testdata/example.cdx.json", strings.ReplaceAll(cdxVEX, "CVE-2026-11", "CVE-2026-99"))
	write(t, root, ".vex/extra.cdx.json", strings.ReplaceAll(cdxVEX, "CVE-2026-12", "CVE-2026-20"))
	set, err := Load(root)
	if err != nil {
		t.Fatal(err)
	}
	if st, ok := set.Lookup("Maven", "org.apache.logging.log4j:log4j-core", "2.14.1", "GHSA-jfh8-c2jp-5v3q", nil); !ok ||
		st.Status != NotAffected || st.Note != "code not reachable: JNDI off" || st.File != "bom.cdx.json" {
		t.Errorf("log4j = %+v, %v", st, ok)
	}
	// A distribution's package, named through its component's bom-ref; a false positive
	// does not affect it.
	if st, _ := set.Lookup("Debian:11", "openssl", "1.1.1k-1", "CVE-2026-10", nil); st.Status != NotAffected ||
		st.Timestamp != "2026-10-21T00:00:00Z" {
		t.Errorf("openssl = %+v", st)
	}
	if _, ok := set.Lookup("Debian:11", "libssl", "1.1.1k-1", "CVE-2026-10", nil); ok {
		t.Error("a statement about openssl covered libssl")
	}
	// The image's own component is the product: every package.
	if st, _ := set.Lookup("npm", "anything", "1", "CVE-2026-11", nil); st.Status != Affected {
		t.Errorf("product-wide = %+v", st)
	}
	if st, _ := set.Lookup("npm", "lodash", "4.17.15", "CVE-2026-12", nil); st.Status != Fixed {
		t.Errorf("purl reference = %+v", st)
	}
	// A component without a purl matches nothing; a vulnerability without an analysis
	// states nothing.
	if _, ok := set.Lookup("npm", "vendored", "", "CVE-2026-13", nil); ok {
		t.Error("a component without a purl was matched")
	}
	if _, ok := set.Lookup("Maven", "org.apache.logging.log4j:log4j-core", "2.14.1", "CVE-2026-14", nil); ok {
		t.Error("a vulnerability without an analysis made a statement")
	}
	if _, ok := set.Lookup("npm", "anything", "1", "CVE-2026-99", nil); ok {
		t.Error("testdata was read")
	}
	if _, ok := set.Lookup("npm", "lodash", "4.17.15", "CVE-2026-20", nil); !ok {
		t.Error(".vex/extra.cdx.json was not read")
	}
}

func TestABrokenCycloneDXAnalysisIsAnError(t *testing.T) {
	for name, body := range map[string]string{
		"not CycloneDX": `{"bomFormat": "SPDX"}`,
		"unknown state": `{"bomFormat": "CycloneDX", "vulnerabilities": [{"id": "CVE-1", "analysis": {"state": "ignored"}}]}`,
	} {
		root := t.TempDir()
		write(t, root, "vex.cdx.json", body)
		if _, err := Load(root); err == nil || !strings.Contains(err.Error(), "vex.cdx.json") {
			t.Errorf("%s: err = %v, want one naming the file", name, err)
		}
	}
}

func TestPurlsNameWhatTheyCover(t *testing.T) {
	for _, c := range []struct {
		purl      string
		any, none bool
		ecosystem string
	}{
		{"pkg:oci/api@sha256%3Aabc", true, false, ""},
		{"pkg:github/acme/shop", true, false, ""},
		{"not a purl", true, false, ""},
		{"pkg:apk/alpine/musl@1.2.4-r2?distro=alpine-3.18", false, false, "Alpine"},
		// A package of an ecosystem not known here names no package it can be compared
		// with, and covers none rather than every one.
		{"pkg:rpm/redhat/openssl@3.0", false, true, ""},
	} {
		p := productOf(c.purl)
		if p.any != c.any || p.none != c.none || p.ecosystem != c.ecosystem {
			t.Errorf("%s = %+v", c.purl, p)
		}
	}
}

func TestAStatementAboutOneBundledCVELeavesTheAdvisory(t *testing.T) {
	statement := func(vuln, status string) string {
		return `{"vulnerability": {"name": "` + vuln + `"}, "status": "` + status + `",
		  "justification": "vulnerable_code_not_present",
		  "products": [{"@id": "pkg:deb/debian/openssl@1.1.1k-1"}]}`
	}
	document := func(statements ...string) string {
		return `{"@context": "https://openvex.dev/ns/v0.2.0", "statements": [` + strings.Join(statements, ",") + `]}`
	}
	// DLA-3942-1 bundles two CVEs here, each also known by Debian's record of it.
	id, aliases := "DLA-3942-1", []string{"CVE-2024-5535", "CVE-2024-9143", "DEBIAN-CVE-2024-5535", "DEBIAN-CVE-2024-9143"}
	lookup := func(statements ...string) (Statement, bool) {
		root := t.TempDir()
		write(t, root, "openvex.json", document(statements...))
		set, err := Load(root)
		if err != nil {
			t.Fatal(err)
		}
		return set.Lookup("Debian:11", "openssl", "1.1.1k-1", id, aliases)
	}

	if st, ok := lookup(statement("CVE-2024-5535", "not_affected")); ok {
		t.Errorf("one CVE of two settled the advisory: %+v", st)
	}
	if st, ok := lookup(statement("CVE-2024-5535", "not_affected"), statement("DEBIAN-CVE-2024-9143", "fixed")); !ok ||
		!Suppresses(st.Status) || !strings.HasPrefix(st.Note, "every CVE it bundles: ") {
		t.Errorf("every CVE stated = %+v, %v", st, ok)
	}
	if st, ok := lookup(statement("CVE-2024-5535", "not_affected"), statement("CVE-2024-9143", "affected")); !ok ||
		st.Status != Affected {
		t.Errorf("one CVE affecting = %+v, %v", st, ok)
	}
	if st, ok := lookup(statement("DLA-3942-1", "not_affected")); !ok || st.Status != NotAffected ||
		strings.HasPrefix(st.Note, "every") {
		t.Errorf("the advisory itself = %+v, %v", st, ok)
	}
}
