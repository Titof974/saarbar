package sbom

import (
	"strings"
	"testing"
)

func TestReadCycloneDX(t *testing.T) {
	d, err := Read([]byte(`  {"bomFormat":"CycloneDX","specVersion":"1.5",
	  "metadata":{"component":{"type":"container","group":"acme","name":"api","version":"4.2"}},
	  "components":[
	    {"name":"lodash","version":"4.17.15","purl":"pkg:npm/lodash@4.17.15"},
	    {"name":"layer","components":[
	      {"name":"openssl","purl":"pkg:deb/debian/openssl@1.1.1k-1"},
	      {"name":"unnamed"}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	want := Document{Format: CycloneDX, SpecVersion: "1.5", Name: "acme/api", Version: "4.2",
		Components: 4, Identified: 2}
	if d != want {
		t.Errorf("= %+v, want %+v", d, want)
	}
	if d.FileName() != "bom.cdx.json" {
		t.Errorf("file name = %q", d.FileName())
	}
}

func TestReadSPDX(t *testing.T) {
	// SPDX 2.3 may name what it describes by a relationship rather than documentDescribes.
	d, err := Read([]byte(`{"spdxVersion":"SPDX-2.3","name":"acme-api-sbom",
	  "packages":[
	    {"SPDXID":"SPDXRef-dep","name":"requests","versionInfo":"2.19.0","externalRefs":[
	      {"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"pkg:pypi/requests@2.19.0"}]},
	    {"SPDXID":"SPDXRef-root","name":"acme-api","versionInfo":"4.2"}],
	  "relationships":[{"spdxElementId":"SPDXRef-DOCUMENT","relationshipType":"DESCRIBES","relatedSpdxElement":"SPDXRef-root"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	want := Document{Format: SPDX, SpecVersion: "SPDX-2.3", Name: "acme-api", Version: "4.2",
		Components: 2, Identified: 1}
	if d != want {
		t.Errorf("= %+v, want %+v", d, want)
	}
	if d.FileName() != "bom.spdx.json" {
		t.Errorf("file name = %q", d.FileName())
	}
}

func TestReadRefusesWhatIsNoSBOMItReads(t *testing.T) {
	for _, c := range []struct{ name, body, says string }{
		{"empty", "  ", "empty"},
		{"XML", `<?xml version="1.0"?><bom xmlns="http://cyclonedx.org/schema/bom/1.6"/>`, "XML"},
		{"not JSON", `{"bomFormat":`, "not JSON"},
		{"SPDX 3", `{"@context":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld","@graph":[]}`, "SPDX 3"},
		{"OpenVEX", `{"@context":"https://openvex.dev/ns/v0.2.0","statements":[]}`, "not an SBOM"},
		{"anything else", `{"name":"x"}`, "not an SBOM"},
	} {
		if _, err := Read([]byte(c.body)); err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: err = %v, want one saying %q", c.name, err, c.says)
		}
	}
}
