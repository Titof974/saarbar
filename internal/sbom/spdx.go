package sbom

import (
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/canarytech-io/saarbar/internal/store"
)

// The SPDX version written, and what an answer carrying one says it is.
const (
	SPDXVersion   = "SPDX-2.3"
	SPDXMediaType = "application/spdx+json"
)

// SPDXDocument is the part of an SPDX 2.3 document written.
type SPDXDocument struct {
	SPDXVersion       string             `json:"spdxVersion"`
	DataLicense       string             `json:"dataLicense"`
	SPDXID            string             `json:"SPDXID"`
	Name              string             `json:"name"`
	DocumentNamespace string             `json:"documentNamespace"`
	CreationInfo      SPDXCreationInfo   `json:"creationInfo"`
	Packages          []SPDXPackage      `json:"packages"`
	Relationships     []SPDXRelationship `json:"relationships"`
}

type SPDXCreationInfo struct {
	Created  string   `json:"created"`
	Creators []string `json:"creators"`
}

type SPDXPackage struct {
	SPDXID           string        `json:"SPDXID"`
	Name             string        `json:"name"`
	VersionInfo      string        `json:"versionInfo,omitempty"`
	DownloadLocation string        `json:"downloadLocation"`
	FilesAnalyzed    bool          `json:"filesAnalyzed"`
	Purpose          string        `json:"primaryPackagePurpose,omitempty"`
	LicenseDeclared  string        `json:"licenseDeclared,omitempty"`
	Comment          string        `json:"comment,omitempty"`
	ExternalRefs     []SPDXExtRef  `json:"externalRefs,omitempty"`
	Annotations      []SPDXComment `json:"annotations,omitempty"`
}

type SPDXExtRef struct {
	Category string `json:"referenceCategory"`
	Type     string `json:"referenceType"`
	Locator  string `json:"referenceLocator"`
	Comment  string `json:"comment,omitempty"`
}

type SPDXComment struct {
	Type      string `json:"annotationType"`
	Annotator string `json:"annotator"`
	Date      string `json:"annotationDate"`
	Comment   string `json:"comment"`
}

type SPDXRelationship struct {
	Element string `json:"spdxElementId"`
	Type    string `json:"relationshipType"`
	Related string `json:"relatedSpdxElement"`
}

// WriteSPDX turns the CycloneDX BOM of a check into an SPDX 2.3 document: the same packages
// under the repository at the commit checked, a dev-only one as a development dependency.
// SPDX 2 has no place for an analysis, so each vulnerability the repository has not said
// leaves the package unaffected is an advisory reference of the package, and the rest are
// left to the CycloneDX document and the VEX.
func WriteSPDX(s Subject, bom BOM) SPDXDocument {
	created := bom.Metadata.Timestamp
	if created == "" {
		created = "1970-01-01T00:00:00Z"
	}
	// The SPDX form of a timestamp has no fraction of a second.
	if i := strings.IndexByte(created, '.'); i > 0 {
		created = created[:i] + "Z"
	}
	creators := []string{"Tool: saarbar-" + s.Tool}
	if scanner := store.Deref(s.Check.ScannerVersion); scanner != "" {
		creators = append(creators, "Tool: osv-scanner-"+scanner)
	}
	doc := SPDXDocument{SPDXVersion: SPDXVersion, DataLicense: "CC0-1.0", SPDXID: "SPDXRef-DOCUMENT",
		Name: fmt.Sprintf("%s %s check %d", s.Repository, s.Branch, s.Check.ID),
		// Another document than the CycloneDX one, of the same check: another name, as
		// stable.
		DocumentNamespace: serial("spdx:" + bom.SerialNumber),
		CreationInfo:      SPDXCreationInfo{Created: created, Creators: creators}}

	app := bom.Metadata.Component
	root := SPDXPackage{SPDXID: "SPDXRef-Subject", Name: s.Repository, VersionInfo: app.Version,
		DownloadLocation: downloadLocation(s.RepoURL, store.Deref(s.Check.Revision)), Purpose: "APPLICATION",
		Comment: fmt.Sprintf("branch %s, check %d", s.Branch, s.Check.ID)}
	if len(s.Check.CommitTags) > 0 {
		root.Comment += ", tagged " + strings.Join(s.Check.CommitTags, ", ")
	}
	doc.Packages = append(doc.Packages, root)
	doc.Relationships = append(doc.Relationships,
		SPDXRelationship{Element: "SPDXRef-DOCUMENT", Type: "DESCRIBES", Related: root.SPDXID})

	advisories := map[string][]SPDXExtRef{}
	for _, v := range bom.Vulnerabilities {
		if v.Analysis != nil && (v.Analysis.State == "not_affected" || v.Analysis.State == "resolved") {
			continue
		}
		ref := SPDXExtRef{Category: "SECURITY", Type: "advisory",
			Locator: "https://osv.dev/vulnerability/" + url.PathEscape(v.ID)}
		for _, r := range v.Ratings {
			ref.Comment = "severity " + r.Severity
		}
		for _, a := range v.Affects {
			if !slices.ContainsFunc(advisories[a.Ref], func(r SPDXExtRef) bool { return r.Locator == ref.Locator }) {
				advisories[a.Ref] = append(advisories[a.Ref], ref)
			}
		}
	}

	for i, c := range bom.Components {
		p := SPDXPackage{SPDXID: fmt.Sprintf("SPDXRef-Package-%d", i+1), Name: fullName(c),
			VersionInfo: c.Version, DownloadLocation: "NOASSERTION", Purpose: "LIBRARY", LicenseDeclared: "NOASSERTION"}
		// SPDX takes an expression alone; a licence that is none is not asserted.
		for _, l := range c.Licenses {
			if l.Expression != "" {
				p.LicenseDeclared = l.Expression
			}
		}
		if c.Purl != "" {
			p.ExternalRefs = append(p.ExternalRefs, SPDXExtRef{Category: "PACKAGE-MANAGER", Type: "purl", Locator: c.Purl})
		}
		p.ExternalRefs = append(p.ExternalRefs, advisories[c.BOMRef]...)
		var found []string
		for _, prop := range c.Properties {
			if prop.Name == "saarbar:lockfile" {
				found = append(found, prop.Value)
			}
		}
		if len(found) > 0 {
			p.Comment = "found in " + strings.Join(found, ", ")
		}
		doc.Packages = append(doc.Packages, p)
		relationship := SPDXRelationship{Element: root.SPDXID, Type: "DEPENDS_ON", Related: p.SPDXID}
		if c.Scope == "excluded" {
			relationship = SPDXRelationship{Element: p.SPDXID, Type: "DEV_DEPENDENCY_OF", Related: root.SPDXID}
		}
		doc.Relationships = append(doc.Relationships, relationship)
	}
	return doc
}

// fullName is a package's name as its ecosystem writes it, the group put back.
func fullName(c Component) string {
	switch {
	case c.Group == "":
		return c.Name
	case strings.HasPrefix(c.Purl, "pkg:maven/"):
		return c.Group + ":" + c.Name
	}
	return c.Group + "/" + c.Name
}

// downloadLocation is where the repository at the commit checked is fetched from, in
// SPDX's VCS form (git+https://host/path@commit), or NOASSERTION where no address says.
func downloadLocation(repoURL, revision string) string {
	path := store.NormaliseRepository(repoURL)
	if !strings.Contains(path, "/") {
		return "NOASSERTION"
	}
	location := "git+https://" + path
	if revision != "" {
		location += "@" + revision
	}
	return location
}
