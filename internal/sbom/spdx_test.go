package sbom

import (
	"strings"
	"testing"

	"github.com/canarytech-io/saarbar/internal/store"
)

func TestAnSPDXDocumentOfACheck(t *testing.T) {
	revision, finished, scanner := "0123456789abcdef", "2026-10-25T10:00:00.123Z", "2.5.1"
	check := store.Check{ID: 42, Status: store.StatusSucceeded, Revision: &revision, FinishedAt: &finished,
		ScannerVersion: &scanner, CommitTags: []string{"v1.2.0"}}
	packages := []store.Package{
		{Ecosystem: "npm", Name: "lodash", Version: "4.17.20", SourcePath: "package-lock.json"},
		{Ecosystem: "npm", Name: "lodash", Version: "4.17.20", SourcePath: "web/package-lock.json"},
		{Ecosystem: "npm", Name: "jest", Version: "29.0.0", SourcePath: "package-lock.json", Groups: []string{"dev"}},
		{Ecosystem: "Maven", Name: "org.apache.logging.log4j:log4j-core", Version: "2.14.1", SourcePath: "pom.xml"},
	}
	findings := []store.Finding{
		// The repository states log4j unaffected: no advisory reference.
		{OSVID: "GHSA-jfh8-c2jp-5v3q", Ecosystem: "Maven", Package: "org.apache.logging.log4j:log4j-core",
			Version: "2.14.1", Severity: store.SeverityCritical, Ignored: true,
			VEXStatus: "not_affected", VEXNote: "vulnerable code not in execute path"},
		// Found in two lockfiles, referenced once.
		{OSVID: "GHSA-lodash", Ecosystem: "npm", Package: "lodash", Version: "4.17.20",
			Severity: store.SeverityHigh, SourcePath: "package-lock.json"},
		{OSVID: "GHSA-lodash", Ecosystem: "npm", Package: "lodash", Version: "4.17.20",
			Severity: store.SeverityHigh, SourcePath: "web/package-lock.json"},
	}
	subject := Subject{Repository: "shop", RepoURL: "git@github.com:acme/shop.git", Branch: "main",
		Check: check, Tool: "abc1234"}
	bom := Write(subject, packages, findings)
	doc := WriteSPDX(subject, bom)

	if doc.SPDXVersion != "SPDX-2.3" || doc.DataLicense != "CC0-1.0" || doc.SPDXID != "SPDXRef-DOCUMENT" {
		t.Errorf("header = %+v", doc)
	}
	if doc.DocumentNamespace == bom.SerialNumber || doc.DocumentNamespace != WriteSPDX(subject, bom).DocumentNamespace ||
		!strings.HasPrefix(doc.DocumentNamespace, "urn:uuid:") {
		t.Errorf("namespace %q is not a stable name of its own", doc.DocumentNamespace)
	}
	if doc.CreationInfo.Created != "2026-10-25T10:00:00Z" ||
		strings.Join(doc.CreationInfo.Creators, ",") != "Tool: saarbar-abc1234,Tool: osv-scanner-2.5.1" {
		t.Errorf("creation = %+v", doc.CreationInfo)
	}
	if len(doc.Packages) != 4 {
		t.Fatalf("packages = %+v", doc.Packages)
	}
	root, lodash, jest, log4j := doc.Packages[0], doc.Packages[1], doc.Packages[2], doc.Packages[3]
	if root.Name != "shop" || root.VersionInfo != revision ||
		root.DownloadLocation != "git+https://github.com/acme/shop@0123456789abcdef" ||
		root.Comment != "branch main, check 42, tagged v1.2.0" {
		t.Errorf("root = %+v", root)
	}
	if lodash.Comment != "found in package-lock.json, web/package-lock.json" || len(lodash.ExternalRefs) != 2 ||
		lodash.ExternalRefs[0].Locator != "pkg:npm/lodash@4.17.20" ||
		lodash.ExternalRefs[1] != (SPDXExtRef{Category: "SECURITY", Type: "advisory",
			Locator: "https://osv.dev/vulnerability/GHSA-lodash", Comment: "severity high"}) {
		t.Errorf("lodash = %+v", lodash)
	}
	if log4j.Name != "org.apache.logging.log4j:log4j-core" || len(log4j.ExternalRefs) != 1 {
		t.Errorf("log4j = %+v, want its purl and no advisory", log4j)
	}
	want := []SPDXRelationship{
		{"SPDXRef-DOCUMENT", "DESCRIBES", root.SPDXID},
		{root.SPDXID, "DEPENDS_ON", lodash.SPDXID},
		{jest.SPDXID, "DEV_DEPENDENCY_OF", root.SPDXID},
		{root.SPDXID, "DEPENDS_ON", log4j.SPDXID},
	}
	if asJSON(doc.Relationships) != asJSON(want) {
		t.Errorf("relationships = %+v", doc.Relationships)
	}

	// An SBOM subject has no address to fetch it from.
	if got := WriteSPDX(Subject{Repository: "api-image", Branch: "production", Check: check}, bom); got.Packages[0].DownloadLocation != "NOASSERTION" {
		t.Errorf("download location = %q", got.Packages[0].DownloadLocation)
	}
}
