package sbom

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// The formats an uploaded SBOM may be in, both in their JSON form.
const (
	CycloneDX = "cyclonedx"
	SPDX      = "spdx"
)

// Document is what an uploaded SBOM says of itself: its format, what it describes, and how
// many of the packages it lists a scanner can match.
type Document struct {
	Format string `json:"format"`
	// SpecVersion is the version of the format, "1.6" or "SPDX-2.3".
	SpecVersion string `json:"spec_version"`
	// Name and Version are what the SBOM describes: its metadata component, or the
	// package an SPDX document describes.  Either may be empty.
	Name    string `json:"name,omitempty"`
	Version string `json:"version,omitempty"`
	// Components counts the packages listed, and Identified those of them a purl names:
	// a package without one is something no advisory database can match.
	Components int `json:"components"`
	Identified int `json:"identified"`
}

// FileName is the name the document is scanned under, which is how the scanner tells an
// SBOM, and its format, from any other JSON file.
func (d Document) FileName() string {
	if d.Format == SPDX {
		return "bom.spdx.json"
	}
	return "bom.cdx.json"
}

// Read tells what an uploaded SBOM is: CycloneDX or SPDX 2, in JSON.  Anything else,
// another format or a form the scanner does not read, is an error that says so.
func Read(body []byte) (Document, error) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return Document{}, errors.New("the SBOM is empty")
	}
	if trimmed[0] == '<' {
		return Document{}, errors.New("an XML SBOM is not read: send the JSON form of CycloneDX or SPDX")
	}
	var probe struct {
		BOMFormat   string          `json:"bomFormat"`
		SpecVersion string          `json:"specVersion"`
		SPDXVersion string          `json:"spdxVersion"`
		Context     json.RawMessage `json:"@context"`
	}
	if err := json.Unmarshal(trimmed, &probe); err != nil {
		return Document{}, fmt.Errorf("the SBOM is not JSON: %w", err)
	}
	switch {
	case probe.BOMFormat == "CycloneDX":
		return readCycloneDX(trimmed, probe.SpecVersion)
	case strings.HasPrefix(probe.SPDXVersion, "SPDX-2."):
		return readSPDX(trimmed, probe.SPDXVersion)
	case probe.SPDXVersion != "" || bytes.Contains(bytes.ToLower(probe.Context), []byte("spdx")):
		return Document{}, errors.New("only SPDX 2 is read: SPDX 3 is not yet one the scanner matches")
	}
	return Document{}, errors.New("not an SBOM: neither bomFormat CycloneDX nor an spdxVersion")
}

type cdxComponent struct {
	Name       string         `json:"name"`
	Version    string         `json:"version"`
	Group      string         `json:"group"`
	Purl       string         `json:"purl"`
	Components []cdxComponent `json:"components"`
}

func readCycloneDX(body []byte, spec string) (Document, error) {
	var bom struct {
		Metadata struct {
			Component *cdxComponent `json:"component"`
		} `json:"metadata"`
		Components []cdxComponent `json:"components"`
	}
	if err := json.Unmarshal(body, &bom); err != nil {
		return Document{}, fmt.Errorf("the CycloneDX document does not parse: %w", err)
	}
	d := Document{Format: CycloneDX, SpecVersion: spec}
	if c := bom.Metadata.Component; c != nil {
		d.Name, d.Version = c.Name, c.Version
		if c.Group != "" {
			d.Name = c.Group + "/" + c.Name
		}
	}
	// A component may hold others, as an image holds its layers' packages.
	var count func([]cdxComponent)
	count = func(cs []cdxComponent) {
		for _, c := range cs {
			d.Components++
			if strings.HasPrefix(c.Purl, "pkg:") {
				d.Identified++
			}
			count(c.Components)
		}
	}
	count(bom.Components)
	return d, nil
}

func readSPDX(body []byte, spec string) (Document, error) {
	var doc struct {
		Name      string   `json:"name"`
		Describes []string `json:"documentDescribes"`
		Packages  []struct {
			ID           string `json:"SPDXID"`
			Name         string `json:"name"`
			Version      string `json:"versionInfo"`
			ExternalRefs []struct {
				Type    string `json:"referenceType"`
				Locator string `json:"referenceLocator"`
			} `json:"externalRefs"`
		} `json:"packages"`
		Relationships []struct {
			Element string `json:"spdxElementId"`
			Type    string `json:"relationshipType"`
			Related string `json:"relatedSpdxElement"`
		} `json:"relationships"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return Document{}, fmt.Errorf("the SPDX document does not parse: %w", err)
	}
	d := Document{Format: SPDX, SpecVersion: spec, Name: doc.Name}
	// What the document describes is named by documentDescribes, or since SPDX 2.3 by a
	// DESCRIBES relationship of the document.
	described := map[string]bool{}
	for _, id := range doc.Describes {
		described[id] = true
	}
	for _, r := range doc.Relationships {
		if r.Element == "SPDXRef-DOCUMENT" && r.Type == "DESCRIBES" {
			described[r.Related] = true
		}
	}
	named := false
	for _, p := range doc.Packages {
		// The first described package names the subject; it is a package too.
		if described[p.ID] && !named {
			d.Name, d.Version, named = p.Name, p.Version, true
		}
		d.Components++
		for _, ref := range p.ExternalRefs {
			if ref.Type == "purl" && strings.HasPrefix(ref.Locator, "pkg:") {
				d.Identified++
				break
			}
		}
	}
	return d, nil
}
