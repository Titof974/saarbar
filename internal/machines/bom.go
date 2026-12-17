package machines

import (
	"cmp"
	"encoding/json"
	"net/url"
	"slices"
	"strings"

	"github.com/canarytech-io/saarbar/internal/sbom"
)

// bom is the part of a CycloneDX 1.6 document a machine's SBOM holds.
type bom struct {
	Format      string           `json:"bomFormat"`
	SpecVersion string           `json:"specVersion"`
	Version     int              `json:"version"`
	Metadata    sbom.Metadata    `json:"metadata"`
	Components  []sbom.Component `json:"components"`
}

// SBOM writes the report as the CycloneDX SBOM the machine is checked from: what it
// describes, its operating system, then a component per source package, named by the purl
// the scanner matches the distribution's advisories by.  The binary packages built from each
// are its properties.  It holds no time, so that a machine reporting the same packages
// writes the same SBOM, and its checks the same revision.
func (r Report) SBOM() ([]byte, error) {
	d, err := r.distro()
	if err != nil {
		return nil, err
	}
	doc := bom{Format: "CycloneDX", SpecVersion: "1.6", Version: 1}
	doc.Metadata.Tools.Components = []sbom.Component{{Type: "application", Name: "saarbar machine report"}}
	system := sbom.Component{Type: "operating-system", BOMRef: "machine",
		Name: cmp.Or(r.OS["NAME"], r.OS["ID"]), Version: r.OS["VERSION_ID"]}
	if r.Hostname != "" {
		system.Properties = append(system.Properties, sbom.Property{Name: "saarbar:hostname", Value: r.Hostname})
	}
	if pretty := r.OS["PRETTY_NAME"]; pretty != "" {
		system.Properties = append(system.Properties, sbom.Property{Name: "saarbar:pretty-name", Value: pretty})
	}
	if as := r.MatchedAs(); as != "" {
		system.Properties = append(system.Properties, sbom.Property{Name: "saarbar:matched-as", Value: as})
	}
	// An RPM machine is scanned from rpm's database: its digest makes another SBOM, and so
	// another check, whenever the database changes.
	if r.Database != nil {
		system.Properties = append(system.Properties, sbom.Property{Name: "saarbar:package-database",
			Value: r.Database.Path + " sha256:" + r.Database.Digest})
	}
	doc.Metadata.Component = system

	// A source package builds several binary packages, libssl3 and openssl from openssl,
	// and the advisories name the source: it is listed once, with the binaries it built.
	bySource := map[[2]string]*sbom.Component{}
	for _, p := range r.Packages {
		key := [2]string{p.Source, p.SourceVersion}
		c, ok := bySource[key]
		if !ok {
			purl := d.purl(p.Source, p.SourceVersion)
			c = &sbom.Component{Type: "library", BOMRef: purl, Name: p.Source, Version: p.SourceVersion, Purl: purl}
			bySource[key] = c
		}
		binary := p.Name
		if p.Version != p.SourceVersion {
			binary += " " + p.Version
		}
		if !slices.ContainsFunc(c.Properties, func(q sbom.Property) bool { return q.Value == binary }) {
			c.Properties = append(c.Properties, sbom.Property{Name: "saarbar:binary", Value: binary})
		}
	}
	for _, c := range bySource {
		slices.SortFunc(c.Properties, func(a, b sbom.Property) int { return strings.Compare(a.Value, b.Value) })
		doc.Components = append(doc.Components, *c)
	}
	slices.SortFunc(doc.Components, func(a, b sbom.Component) int {
		return cmp.Or(strings.Compare(a.Name, b.Name), strings.Compare(a.Version, b.Version))
	})
	return json.MarshalIndent(doc, "", " ")
}

// purl is the package URL of a source package of the distribution, its release in the
// distro qualifier as SBOM generators write it: pkg:deb/debian/openssl@3.0.11-1?distro=debian-12.
// An rpm version's epoch is a qualifier of its own, as the purl specification has it, and a
// rolling distribution names no release.
func (d Distro) purl(name, version string) string {
	var qualifiers []string
	if epoch, rest, ok := strings.Cut(version, ":"); ok && d.Type == "rpm" {
		qualifiers, version = append(qualifiers, "epoch="+url.QueryEscape(epoch)), rest
	}
	if d.Release != "" {
		qualifiers = append(qualifiers, "distro="+url.QueryEscape(d.Namespace+"-"+d.Release))
	}
	purl := "pkg:" + d.Type + "/" + d.Namespace + "/" + escape(name) + "@" + escape(version)
	if len(qualifiers) > 0 {
		purl += "?" + strings.Join(qualifiers, "&")
	}
	return purl
}

// escape percent-encodes a purl segment.
func escape(s string) string {
	return strings.ReplaceAll(url.PathEscape(s), "@", "%40")
}
