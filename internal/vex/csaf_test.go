package vex

import (
	"strings"
	"testing"
)

// csafDoc is shaped like a vendor's CSAF VEX: products in a branch tree, a component named
// as part of a product, and each status group.
const csafDoc = `{
 "document": {"category": "csaf_vex", "csaf_version": "2.0", "title": "openssl in the appliance",
   "publisher": {"category": "vendor", "name": "Acme Product Security", "namespace": "https://acme.example"},
   "tracking": {"id": "ACME-2026-1", "current_release_date": "2026-10-20T00:00:00Z", "initial_release_date": "2026-10-01T00:00:00Z",
     "revision_history": [], "status": "final", "version": "2"}},
 "product_tree": {
   "branches": [{"category": "vendor", "name": "Acme", "branches": [
     {"category": "product_name", "name": "appliance", "product": {"product_id": "APPLIANCE-4.2", "name": "Appliance 4.2"}},
     {"category": "product_version", "name": "openssl 1.1.1k-1", "product": {"product_id": "OPENSSL-1.1.1K",
       "name": "openssl 1.1.1k-1", "product_identification_helper": {"purl": "pkg:deb/debian/openssl@1.1.1k-1?distro=debian-11"}}},
     {"category": "product_version", "name": "zlib", "product": {"product_id": "ZLIB", "name": "zlib",
       "product_identification_helper": {"purl": "pkg:deb/debian/zlib1g@1.2.11"}}}]}],
   "relationships": [{"category": "default_component_of", "product_reference": "OPENSSL-1.1.1K",
     "relates_to_product_reference": "APPLIANCE-4.2",
     "full_product_name": {"product_id": "APPLIANCE-4.2:OPENSSL", "name": "openssl in Appliance 4.2"}}]},
 "vulnerabilities": [
   {"cve": "CVE-2024-5535", "product_status": {"known_not_affected": ["APPLIANCE-4.2:OPENSSL"]},
    "flags": [{"label": "vulnerable_code_not_in_execute_path", "product_ids": ["APPLIANCE-4.2:OPENSSL"]}],
    "threats": [{"category": "impact", "details": "the appliance never negotiates NPN", "product_ids": ["APPLIANCE-4.2:OPENSSL"]}]},
   {"cve": "CVE-2024-0727", "product_status": {"fixed": ["APPLIANCE-4.2:OPENSSL"], "known_affected": ["ZLIB"],
    "under_investigation": ["APPLIANCE-4.2"]},
    "remediations": [{"category": "vendor_fix", "details": "update to 4.2.1", "product_ids": ["ZLIB"]}]}]}`

func TestCSAFStatementsAreRead(t *testing.T) {
	if !IsCSAF([]byte(csafDoc)) || IsCSAF([]byte(current)) {
		t.Fatal("IsCSAF")
	}
	root := t.TempDir()
	write(t, root, "acme.csaf.json", csafDoc)
	set, err := Load(root)
	if err != nil {
		t.Fatal(err)
	}
	st, ok := set.Lookup("Debian:11", "openssl", "1.1.1k-1", "CVE-2024-5535", nil)
	if !ok || st.Status != NotAffected || st.Issuer != "Acme Product Security" || st.File != "acme.csaf.json" ||
		st.Note != "vulnerable code not in execute path: the appliance never negotiates NPN" || st.Timestamp != "2026-10-20T00:00:00Z" {
		t.Errorf("openssl = %+v, %v", st, ok)
	}
	if st, _ := set.Lookup("Debian:11", "openssl", "1.1.1k-1", "CVE-2024-0727", nil); st.Status != Fixed {
		t.Errorf("fixed = %+v", st)
	}
	if st, _ := set.Lookup("Debian:11", "zlib1g", "1.2.11", "CVE-2024-0727", nil); st.Status != Affected ||
		!strings.Contains(st.Note, "vendor_fix: update to 4.2.1") {
		t.Errorf("zlib = %+v", st)
	}
	// The appliance itself names no package: its statement covers none.
	if _, ok := set.Lookup("npm", "anything", "1", "CVE-2024-0727", nil); ok {
		t.Error("a product with no purl covered a package")
	}
	if n, issuer, err := Read([]byte(csafDoc)); err != nil || n != 4 || issuer != "Acme Product Security" {
		t.Errorf("Read = %d %q %v", n, issuer, err)
	}
}

func TestIssuersAuthorityAndContradictions(t *testing.T) {
	root := t.TempDir()
	write(t, root, "openvex.json", current) // authored by "shop team"
	write(t, root, ".vex/vendor.json", `{"@context": "https://openvex.dev/ns/v0.2.0", "author": "a reseller",
	  "timestamp": "2026-10-10T00:00:00Z", "statements": [
	  {"vulnerability": {"name": "CVE-2026-2"}, "status": "not_affected", "justification": "component_not_present"},
	  {"vulnerability": {"name": "CVE-2026-77"}, "products": [{"@id": "pkg:npm/left-pad"}], "status": "not_affected"}]}`)
	set, err := Load(root)
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := set.Lookup("Maven", "org.apache.logging.log4j:log4j-core", "2.14.1", "CVE-2021-44228", nil); st.Issuer != "shop team" {
		t.Errorf("issuer = %q", st.Issuer)
	}
	// Everyone trusted: the two statements of CVE-2026-2 disagree, and it says so.
	st, _ := set.Lookup("npm", "anything", "1", "CVE-2026-2", nil)
	if st.Status != NotAffected || st.Issuer != "a reseller" || st.Contradiction != "openvex.json (shop team) says affected" {
		t.Errorf("contradicted = %+v", st)
	}
	// Only the team trusted: its statement holds, uncontradicted; the reseller's alone is
	// kept, unauthoritative.
	set.Trust = func(s Statement) bool { return s.Issuer == "shop team" }
	if st, _ := set.Lookup("npm", "anything", "1", "CVE-2026-2", nil); st.Status != Affected || st.Contradiction != "" || st.Unauthoritative {
		t.Errorf("trusted = %+v", st)
	}
	if st, ok := set.Lookup("npm", "left-pad", "1", "CVE-2026-77", nil); !ok || !st.Unauthoritative || st.Status != NotAffected {
		t.Errorf("unauthoritative = %+v, %v", st, ok)
	}
}
