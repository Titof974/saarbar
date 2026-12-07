package sbom

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/canarytech-io/saarbar/internal/store"
)

// An image's SBOM as syft writes it: the image, its OS packages within it, an npm package
// beside them, the graph, and what the SBOM states of a vulnerability.
const imageCycloneDX = `{
  "bomFormat": "CycloneDX", "specVersion": "1.6",
  "metadata": {
    "timestamp": "2026-12-01T10:00:00Z",
    "tools": {"components": [{"type": "application", "name": "syft", "version": "1.18.0"}]},
    "authors": [{"name": "Ana"}],
    "component": {"bom-ref": "image", "type": "container", "name": "api", "version": "4.2",
      "components": [
        {"bom-ref": "deb-openssl", "type": "library", "name": "openssl", "version": "3.0.11-1",
         "purl": "pkg:deb/debian/openssl@3.0.11-1?arch=amd64&distro=debian-12",
         "licenses": [{"license": {"id": "Apache-2.0"}}],
         "hashes": [{"alg": "SHA-256", "content": "aa11"}]}
      ]}
  },
  "components": [
    {"bom-ref": "npm-lodash", "type": "library", "name": "lodash", "version": "4.17.20",
     "purl": "pkg:npm/lodash@4.17.20", "supplier": {"name": "OpenJS"},
     "licenses": [{"expression": "MIT OR Apache-2.0"}]},
    {"type": "library", "group": "@acme", "name": "util", "version": "1.0.0", "scope": "excluded"},
    {"bom-ref": "file-1", "type": "file", "name": "/usr/lib/libssl.so.3", "hashes": [{"alg": "SHA-1", "content": "bb22"}]}
  ],
  "dependencies": [
    {"ref": "image", "dependsOn": ["deb-openssl", "npm-lodash"]},
    {"ref": "npm-lodash", "dependsOn": ["@acme/util@1.0.0"]}
  ],
  "vulnerabilities": [
    {"id": "CVE-2021-23337", "ratings": [{"severity": "medium"}, {"severity": "high"}],
     "affects": [{"ref": "npm-lodash"}],
     "analysis": {"state": "not_affected", "justification": "code_not_reachable", "detail": "template is not used"}}
  ]
}`

func TestTheContentsOfACycloneDXDocument(t *testing.T) {
	c, err := ReadContents([]byte(imageCycloneDX))
	if err != nil {
		t.Fatal(err)
	}
	if c.Format != CycloneDX || c.SpecVersion != "1.6" || c.Name != "api" || c.Version != "4.2" || c.Root != "image" ||
		c.Timestamp != "2026-12-01T10:00:00Z" || !slices.Equal(c.Tools, []string{"syft 1.18.0"}) ||
		!slices.Equal(c.Authors, []string{"Ana"}) {
		t.Errorf("metadata = %+v", c)
	}
	refs := []string{}
	for _, it := range c.Components {
		refs = append(refs, it.Ref)
	}
	if !slices.Equal(refs, []string{"image", "deb-openssl", "npm-lodash", "@acme/util@1.0.0", "file-1"}) {
		t.Fatalf("components = %v", refs)
	}
	image, openssl, lodash, util := c.Components[0], c.Components[1], c.Components[2], c.Components[3]
	if image.Type != "container" || !slices.Equal(image.DependsOn, []string{"deb-openssl", "npm-lodash"}) {
		t.Errorf("image = %+v", image)
	}
	if openssl.Parent != "image" || openssl.Ecosystem != "deb" || !slices.Equal(openssl.Licences, []string{"Apache-2.0"}) ||
		len(openssl.Hashes) != 1 || openssl.Hashes[0] != (Hash{Alg: "SHA-256", Value: "aa11"}) {
		t.Errorf("openssl = %+v", openssl)
	}
	if lodash.Supplier != "OpenJS" || !slices.Equal(lodash.Licences, []string{"MIT OR Apache-2.0"}) ||
		!slices.Equal(lodash.DependsOn, []string{"@acme/util@1.0.0"}) {
		t.Errorf("lodash = %+v", lodash)
	}
	if util.Group != "@acme" || util.Scope != "excluded" || util.Ecosystem != "" {
		t.Errorf("util = %+v", util)
	}
	if len(c.Stated) != 1 || jsonText(c.Stated[0]) != jsonText(Stated{ID: "CVE-2021-23337", Severity: "high",
		State: "not_affected", Justification: "code_not_reachable", Detail: "template is not used",
		Affects: []string{"npm-lodash"}}) {
		t.Errorf("stated = %+v", c.Stated)
	}
	// The file counts among the types, and not among the licences or the ecosystems.
	if !slices.Contains(c.Licences, Count{Name: "none stated", N: 2}) || !slices.Contains(c.Ecosystems, Count{Name: "npm", N: 1}) ||
		!slices.Contains(c.Ecosystems, Count{Name: "no purl", N: 2}) || c.Types[0] != (Count{Name: "library", N: 3}) ||
		!slices.Contains(c.Types, Count{Name: "file", N: 1}) {
		t.Errorf("licences %v, types %v, ecosystems %v", c.Licences, c.Types, c.Ecosystems)
	}
}

func jsonText(v any) string {
	raw, _ := json.Marshal(v)
	return string(raw)
}

// Up to 1.4, CycloneDX lists its tools as an array.
func TestTheToolsOfAnOlderCycloneDX(t *testing.T) {
	c, err := ReadContents([]byte(`{"bomFormat": "CycloneDX", "specVersion": "1.4",
		"metadata": {"tools": [{"vendor": "anchore", "name": "syft", "version": "0.90"}, {"name": ""}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(c.Tools, []string{"syft 0.90"}) || c.Components == nil || c.Found == nil || c.Stated == nil {
		t.Errorf("contents = %+v", c)
	}
	// Every list is one in JSON, never null, which the page reads without a check.
	raw, _ := json.Marshal(c)
	if strings.Contains(string(raw), "null") {
		t.Errorf("JSON holds a null: %s", raw)
	}
}

const imageSPDX = `{
  "spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "name": "api-4.2",
  "creationInfo": {"created": "2026-12-01T10:00:00Z", "creators": ["Tool: syft-1.18.0", "Organization: Acme", "Person: "]},
  "packages": [
    {"SPDXID": "SPDXRef-image", "name": "api", "versionInfo": "4.2", "primaryPackagePurpose": "CONTAINER",
     "licenseConcluded": "NOASSERTION", "licenseDeclared": "NONE", "supplier": "NOASSERTION"},
    {"SPDXID": "SPDXRef-openssl", "name": "openssl", "versionInfo": "3.0.11-1", "supplier": "Organization: Debian",
     "licenseConcluded": "NOASSERTION", "licenseDeclared": "Apache-2.0",
     "checksums": [{"algorithm": "SHA256", "checksumValue": "aa11"}],
     "externalRefs": [{"referenceType": "cpe23Type", "referenceLocator": "cpe:2.3:a:openssl"},
       {"referenceType": "purl", "referenceLocator": "pkg:deb/debian/openssl@3.0.11-1?distro=debian-12"}]},
    {"SPDXID": "SPDXRef-lodash", "name": "lodash", "versionInfo": "4.17.20", "licenseConcluded": "MIT",
     "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:npm/lodash@4.17.20"}]},
    {"SPDXID": "SPDXRef-jest", "name": "jest", "versionInfo": "29.0.0"}
  ],
  "relationships": [
    {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-image"},
    {"spdxElementId": "SPDXRef-image", "relationshipType": "CONTAINS", "relatedSpdxElement": "SPDXRef-openssl"},
    {"spdxElementId": "SPDXRef-lodash", "relationshipType": "DEPENDENCY_OF", "relatedSpdxElement": "SPDXRef-image"},
    {"spdxElementId": "SPDXRef-jest", "relationshipType": "DEV_DEPENDENCY_OF", "relatedSpdxElement": "SPDXRef-lodash"},
    {"spdxElementId": "SPDXRef-image", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-elsewhere"},
    {"spdxElementId": "SPDXRef-image", "relationshipType": "OTHER", "relatedSpdxElement": "SPDXRef-jest"}
  ]
}`

func TestTheContentsOfAnSPDXDocument(t *testing.T) {
	c, err := ReadContents([]byte(imageSPDX))
	if err != nil {
		t.Fatal(err)
	}
	if c.Format != SPDX || c.SpecVersion != "SPDX-2.3" || c.Root != "SPDXRef-image" || c.Name != "api" ||
		c.Version != "4.2" || !slices.Equal(c.Tools, []string{"syft-1.18.0"}) || !slices.Equal(c.Authors, []string{"Acme"}) {
		t.Errorf("metadata = %+v", c)
	}
	image, openssl, lodash, jest := c.Components[0], c.Components[1], c.Components[2], c.Components[3]
	if image.Type != "container" || len(image.Licences) != 0 || image.Supplier != "" ||
		!slices.Equal(image.DependsOn, []string{"SPDXRef-openssl", "SPDXRef-lodash"}) {
		t.Errorf("image = %+v", image)
	}
	if openssl.Supplier != "Debian" || !slices.Equal(openssl.Licences, []string{"Apache-2.0"}) ||
		openssl.Purl != "pkg:deb/debian/openssl@3.0.11-1?distro=debian-12" || openssl.Hashes[0].Alg != "SHA256" {
		t.Errorf("openssl = %+v", openssl)
	}
	if !slices.Equal(lodash.Licences, []string{"MIT"}) || !slices.Equal(lodash.DependsOn, []string{"SPDXRef-jest"}) ||
		jest.Ecosystem != "" {
		t.Errorf("lodash = %+v, jest = %+v", lodash, jest)
	}
}

// What a check found is put on the component it is in, by purl, else by name and version.
func TestFindingsJoinTheirComponents(t *testing.T) {
	c, err := ReadContents([]byte(imageCycloneDX))
	if err != nil {
		t.Fatal(err)
	}
	c.Join([]store.Finding{
		{OSVID: "DSA-1", Ecosystem: "Debian:12", Package: "openssl", Version: "3.0.11-1", Severity: store.SeverityMedium},
		{OSVID: "GHSA-1", Ecosystem: "npm", Package: "lodash", Version: "4.17.20", Severity: store.SeverityHigh, FixedVersion: "4.17.21"},
		{OSVID: "GHSA-2", Ecosystem: "npm", Package: "lodash", Version: "4.17.20", Severity: store.SeverityCritical, Ignored: true},
		{OSVID: "GHSA-3", Ecosystem: "npm", Package: "@acme/util", Version: "1.0.0", Severity: store.SeverityLow},
		{OSVID: "GHSA-4", Ecosystem: "npm", Package: "left-pad", Version: "1.0.0", Severity: store.SeverityLow},
	})
	byRef := map[string]Item{}
	for _, it := range c.Components {
		byRef[it.Ref] = it
	}
	if it := byRef["deb-openssl"]; !slices.Equal(it.Found, []string{"DSA-1"}) || it.Worst != store.SeverityMedium {
		t.Errorf("openssl = %v %q", it.Found, it.Worst)
	}
	// An ignored finding is listed, and leaves the component's colour to the others.
	if it := byRef["npm-lodash"]; !slices.Equal(it.Found, []string{"GHSA-1", "GHSA-2"}) || it.Worst != store.SeverityHigh {
		t.Errorf("lodash = %v %q", it.Found, it.Worst)
	}
	if it := byRef["@acme/util@1.0.0"]; !slices.Equal(it.Found, []string{"GHSA-3"}) {
		t.Errorf("util = %v", it.Found)
	}
	if len(c.Found) != 5 || c.Found[1].Ref != "npm-lodash" || c.Found[1].Fixed != "4.17.21" || c.Found[4].Ref != "" {
		t.Errorf("found = %+v", c.Found)
	}
}

// What a check writes reads back as its contents: the server's own SBOM is one like another.
func TestACheckSBOMReadsBack(t *testing.T) {
	bom := Write(Subject{Repository: "acme-api", Branch: "main", Check: store.Check{ID: 7}},
		[]store.Package{{Ecosystem: "npm", Name: "lodash", Version: "4.17.20", SourcePath: "package-lock.json"}}, nil)
	raw, err := json.Marshal(bom)
	if err != nil {
		t.Fatal(err)
	}
	c, err := ReadContents(raw)
	if err != nil {
		t.Fatal(err)
	}
	if c.Root != "acme-api" || len(c.Components) != 2 || c.Components[1].Purl != "pkg:npm/lodash@4.17.20" ||
		!slices.Equal(c.Components[0].DependsOn, []string{"pkg:npm/lodash@4.17.20"}) || !slices.Equal(c.Tools, []string{"saarbar"}) {
		t.Errorf("contents = %+v", c)
	}
}

func TestReadingContentsRefusesWhatReadRefuses(t *testing.T) {
	for _, body := range []string{"", "<bom/>", `{"spdxVersion": "SPDX-3.0"}`, `{"bomFormat": "CycloneDX", "components": 1}`,
		`{"spdxVersion": "SPDX-2.3", "packages": 1}`} {
		if _, err := ReadContents([]byte(body)); err == nil {
			t.Errorf("%q was read", body)
		}
	}
}
