// Package sbom writes what a check found as a CycloneDX software bill of materials: the
// repository at the commit checked, every package it installs, and the vulnerabilities the
// check reports with what the repository's VEX and configuration say of them.  It also
// reads an SBOM uploaded to be monitored, for what it is and what it describes.
package sbom

import (
	"cmp"
	"crypto/sha1"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/canarytech-io/saarbar/internal/store"
)

// SpecVersion is the CycloneDX version written, and MediaType what an answer carrying one
// says it is.
const (
	SpecVersion = "1.6"
	MediaType   = "application/vnd.cyclonedx+json; version=1.6"
)

// purlTypes maps an ecosystem, as OSV and the scanner name it, to its purl type.
var purlTypes = map[string]string{
	"npm": "npm", "PyPI": "pypi", "Go": "golang", "Maven": "maven", "crates.io": "cargo",
	"RubyGems": "gem", "Packagist": "composer", "NuGet": "nuget", "Hex": "hex", "Pub": "pub",
	"Hackage": "hackage", "CRAN": "cran", "SwiftURL": "swift", "GitHub Actions": "githubactions",
}

// Purl is the package URL of an installed package, and its group: an npm scope, a Maven
// group, a Packagist vendor.  Empty for an ecosystem with no purl type.
func Purl(ecosystem, name, version string) (purl, group string) {
	if purl, ok := distroPurl(ecosystem, name, version); ok {
		return purl, ""
	}
	kind, ok := purlTypes[strings.SplitN(ecosystem, ":", 2)[0]]
	if !ok || name == "" {
		return "", ""
	}
	var namespace []string
	short := name
	switch kind {
	case "maven":
		if g, a, ok := strings.Cut(name, ":"); ok {
			group, short = g, a
			namespace = []string{g}
		}
	case "npm", "composer", "githubactions":
		if i := strings.LastIndex(name, "/"); i > 0 {
			group, short = name[:i], name[i+1:]
			namespace = []string{group}
		}
	case "golang":
		if i := strings.LastIndex(name, "/"); i > 0 {
			namespace, short = strings.Split(name[:i], "/"), name[i+1:]
		}
	case "pypi":
		short = strings.ReplaceAll(strings.ToLower(name), "_", "-")
	}
	var b strings.Builder
	b.WriteString("pkg:" + kind + "/")
	for _, n := range namespace {
		for _, part := range strings.Split(n, "/") {
			b.WriteString(escape(part) + "/")
		}
	}
	b.WriteString(escape(short))
	if version != "" {
		b.WriteString("@" + escape(version))
	}
	return b.String(), group
}

// distros maps a distribution, as OSV names its ecosystem ("Debian:11", "Ubuntu:22.04:LTS",
// "Alpine:v3.18"), to its purl type and namespace.  An image's SBOM brings their packages.
var distros = map[string][2]string{
	"Debian": {"deb", "debian"}, "Ubuntu": {"deb", "ubuntu"}, "Alpine": {"apk", "alpine"},
}

// distroPurl is the package URL of a distribution's package, its release in the distro
// qualifier as SBOM generators write it: pkg:deb/debian/openssl@1.1.1k-1?distro=debian-11.
func distroPurl(ecosystem, name, version string) (string, bool) {
	distro, release, _ := strings.Cut(ecosystem, ":")
	kind, ok := distros[distro]
	if !ok || name == "" {
		return "", false
	}
	purl := "pkg:" + kind[0] + "/" + kind[1] + "/" + escape(name)
	if version != "" {
		purl += "@" + escape(version)
	}
	release, _, _ = strings.Cut(release, ":")
	if release = strings.TrimPrefix(release, "v"); release != "" {
		purl += "?distro=" + url.QueryEscape(kind[1]+"-"+release)
	}
	return purl, true
}

// escape percent-encodes a purl segment: an npm scope's @ included, a slash too.
func escape(s string) string {
	return strings.ReplaceAll(url.PathEscape(s), "@", "%40")
}

// Subject is what the BOM describes: a check of a branch.
type Subject struct {
	Repository string
	RepoURL    string
	Branch     string
	Check      store.Check
	// Tool is the version of the server writing it.
	Tool string
}

// BOM is the part of a CycloneDX 1.6 document written.
type BOM struct {
	Format          string          `json:"bomFormat"`
	SpecVersion     string          `json:"specVersion"`
	SerialNumber    string          `json:"serialNumber"`
	Version         int             `json:"version"`
	Metadata        Metadata        `json:"metadata"`
	Components      []Component     `json:"components"`
	Dependencies    []Dependency    `json:"dependencies"`
	Vulnerabilities []Vulnerability `json:"vulnerabilities"`
}

type Metadata struct {
	Timestamp string `json:"timestamp,omitempty"`
	Tools     struct {
		Components []Component `json:"components"`
	} `json:"tools"`
	Component Component `json:"component"`
}

type Component struct {
	Type       string     `json:"type"`
	BOMRef     string     `json:"bom-ref,omitempty"`
	Group      string     `json:"group,omitempty"`
	Name       string     `json:"name"`
	Version    string     `json:"version,omitempty"`
	Purl       string     `json:"purl,omitempty"`
	Scope      string     `json:"scope,omitempty"`
	Licenses   []Licence  `json:"licenses,omitempty"`
	External   []Link     `json:"externalReferences,omitempty"`
	Properties []Property `json:"properties,omitempty"`
}

// Licence is one entry of a component's licences: a licence by name, or one SPDX expression
// standing for them all, which CycloneDX allows alone in the list.
type Licence struct {
	License    *NamedLicence `json:"license,omitempty"`
	Expression string        `json:"expression,omitempty"`
}

type NamedLicence struct {
	Name string `json:"name"`
}

// licenceID is an SPDX licence id, or a LicenseRef, as an expression names them.
var licenceID = regexp.MustCompile(`^[A-Za-z0-9.+:-]+$`)

// isExpression reports whether s reads as an SPDX licence expression: ids joined by AND, OR
// or WITH, in balanced parentheses.  "Apache 2.0", two ids side by side, is none.
func isExpression(s string) bool {
	tokens := strings.Fields(strings.NewReplacer("(", " ( ", ")", " ) ").Replace(s))
	depth, wantID := 0, true
	for _, t := range tokens {
		switch {
		case t == "(" && wantID:
			depth++
		case t == ")" && !wantID && depth > 0:
			depth--
		case (t == "AND" || t == "OR" || t == "WITH") && !wantID:
			wantID = true
		case wantID && licenceID.MatchString(t):
			wantID = false
		default:
			return false
		}
	}
	return len(tokens) > 0 && depth == 0 && !wantID
}

// Expression joins a package's licences into one SPDX expression, empty when one of them is
// no expression, which is then given by name.
func Expression(licences []string) string {
	if len(licences) == 0 {
		return ""
	}
	for _, l := range licences {
		if !isExpression(l) {
			return ""
		}
	}
	if len(licences) == 1 {
		return licences[0]
	}
	parts := make([]string, len(licences))
	for i, l := range licences {
		parts[i] = "(" + l + ")"
	}
	return strings.Join(parts, " AND ")
}

// licencesOf is how a component lists a package's licences.
func licencesOf(licences []string) []Licence {
	if e := Expression(licences); e != "" {
		return []Licence{{Expression: e}}
	}
	out := make([]Licence, len(licences))
	for i, l := range licences {
		out[i] = Licence{License: &NamedLicence{Name: l}}
	}
	return out
}

type Link struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

type Property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type Dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn,omitempty"`
}

type Vulnerability struct {
	BOMRef         string      `json:"bom-ref"`
	ID             string      `json:"id"`
	Source         *Source     `json:"source,omitempty"`
	References     []Reference `json:"references,omitempty"`
	Ratings        []Rating    `json:"ratings,omitempty"`
	Description    string      `json:"description,omitempty"`
	Recommendation string      `json:"recommendation,omitempty"`
	Affects        []Affect    `json:"affects"`
	Analysis       *Analysis   `json:"analysis,omitempty"`
	Properties     []Property  `json:"properties,omitempty"`
}

type Source struct {
	Name string `json:"name"`
	URL  string `json:"url,omitempty"`
}

type Reference struct {
	ID     string `json:"id"`
	Source Source `json:"source"`
}

type Rating struct {
	Source   *Source `json:"source,omitempty"`
	Score    float64 `json:"score,omitempty"`
	Severity string  `json:"severity"`
	Method   string  `json:"method,omitempty"`
	Vector   string  `json:"vector,omitempty"`
}

type Affect struct {
	Ref string `json:"ref"`
}

// Analysis is what the repository says of a vulnerability: its state, why, and what it does.
type Analysis struct {
	State         string   `json:"state,omitempty"`
	Justification string   `json:"justification,omitempty"`
	Response      []string `json:"response,omitempty"`
	Detail        string   `json:"detail,omitempty"`
}

// Write builds the BOM of a check from its packages and findings.
func Write(s Subject, packages []store.Package, findings []store.Finding) BOM {
	root := s.Repository
	bom := BOM{Format: "CycloneDX", SpecVersion: SpecVersion, Version: 1,
		SerialNumber: serial(fmt.Sprintf("saarbar:%s/%s#%d@%s", s.Repository, s.Branch, s.Check.ID, store.Deref(s.Check.Revision)))}
	if s.Check.FinishedAt != nil {
		bom.Metadata.Timestamp = *s.Check.FinishedAt
	}
	bom.Metadata.Tools.Components = []Component{{Type: "application", Name: "saarbar", Version: s.Tool,
		Properties: []Property{{Name: "saarbar:scanner", Value: store.Deref(s.Check.ScannerVersion)}}}}
	app := Component{Type: "application", BOMRef: root, Name: s.Repository, Version: store.Deref(s.Check.Revision),
		Properties: []Property{{Name: "saarbar:branch", Value: s.Branch},
			{Name: "saarbar:check", Value: fmt.Sprint(s.Check.ID)}}}
	if s.RepoURL != "" {
		app.External = []Link{{Type: "vcs", URL: s.RepoURL}}
	}
	for _, tag := range s.Check.CommitTags {
		app.Properties = append(app.Properties, Property{Name: "saarbar:tag", Value: tag})
	}
	bom.Metadata.Component = app

	// One component per package and version, whatever lockfiles hold it.
	refs := map[string]int{}
	devOnly := map[string]bool{}
	for _, p := range packages {
		purl, group := Purl(p.Ecosystem, p.Name, p.Version)
		ref := purl
		if ref == "" {
			ref = fmt.Sprintf("saarbar:%s/%s@%s", p.Ecosystem, p.Name, p.Version)
		}
		dev := slices.Contains(p.Groups, "dev")
		i, seen := refs[ref]
		if !seen {
			name := p.Name
			if group != "" {
				name = strings.TrimPrefix(strings.TrimPrefix(p.Name, group), "/")
				name = strings.TrimPrefix(name, ":")
			}
			refs[ref] = len(bom.Components)
			devOnly[ref] = dev
			bom.Components = append(bom.Components, Component{Type: "library", BOMRef: ref, Group: group,
				Name: name, Version: p.Version, Purl: purl,
				Properties: []Property{{Name: "saarbar:ecosystem", Value: p.Ecosystem}}})
			i = refs[ref]
		}
		devOnly[ref] = devOnly[ref] && dev
		c := &bom.Components[i]
		if len(c.Licenses) == 0 && len(p.Licenses) > 0 {
			c.Licenses = licencesOf(p.Licenses)
		}
		if p.SourcePath != "" && !slices.Contains(c.Properties, Property{Name: "saarbar:lockfile", Value: p.SourcePath}) {
			c.Properties = append(c.Properties, Property{Name: "saarbar:lockfile", Value: p.SourcePath})
		}
		for _, g := range p.Groups {
			if !slices.Contains(c.Properties, Property{Name: "saarbar:dependency_group", Value: g}) {
				c.Properties = append(c.Properties, Property{Name: "saarbar:dependency_group", Value: g})
			}
		}
	}
	all := make([]string, 0, len(bom.Components))
	for i := range bom.Components {
		c := &bom.Components[i]
		if devOnly[c.BOMRef] {
			// Installed to build or test it, not shipped with it.
			c.Scope = "excluded"
		}
		all = append(all, c.BOMRef)
	}
	bom.Dependencies = []Dependency{{Ref: root, DependsOn: all}}
	bom.Vulnerabilities = vulnerabilities(findings, refs)
	return bom
}

// vulnerabilities writes one entry per vulnerability and package, which is what the
// repository's statements apply to.
func vulnerabilities(findings []store.Finding, refs map[string]int) []Vulnerability {
	out := []Vulnerability{}
	seen := map[string]bool{}
	for _, f := range findings {
		purl, _ := Purl(f.Ecosystem, f.Package, f.Version)
		ref := purl
		if ref == "" {
			ref = fmt.Sprintf("saarbar:%s/%s@%s", f.Ecosystem, f.Package, f.Version)
		}
		key := f.OSVID + " " + ref
		if seen[key] {
			continue
		}
		seen[key] = true
		v := Vulnerability{BOMRef: key, ID: f.OSVID, Description: f.Summary,
			Source:  &Source{Name: "OSV", URL: "https://osv.dev/vulnerability/" + url.PathEscape(f.OSVID)},
			Affects: []Affect{{Ref: ref}}}
		for _, a := range f.Aliases {
			v.References = append(v.References, Reference{ID: a, Source: Source{Name: "OSV",
				URL: "https://osv.dev/vulnerability/" + url.PathEscape(a)}})
		}
		rating := Rating{Source: &Source{Name: "OSV"}, Severity: severity(f.Severity), Score: f.CVSSScore,
			Vector: f.CVSSVector, Method: method(f.CVSSVector)}
		v.Ratings = []Rating{rating}
		if f.FixedVersion != "" {
			v.Recommendation = "Upgrade " + f.Package + " to " + f.FixedVersion + " or later."
		}
		v.Analysis = analysis(f)
		if e := f.Exploitation; e != nil {
			if e.KEV != nil {
				v.Properties = append(v.Properties, Property{Name: "saarbar:cisa_kev_date_added", Value: e.KEV.DateAdded})
			}
			if e.EPSS != nil {
				v.Properties = append(v.Properties,
					Property{Name: "saarbar:epss", Value: fmt.Sprint(e.EPSS.Score)},
					Property{Name: "saarbar:epss_percentile", Value: fmt.Sprint(e.EPSS.Percentile)})
			}
		}
		if _, ok := refs[ref]; !ok {
			// The check reported a package its inventory does not hold, as a check made
			// before inventories were recorded does: named all the same.
			v.Properties = append(v.Properties, Property{Name: "saarbar:package", Value: f.Ecosystem + " " + f.Package + " " + f.Version})
		}
		out = append(out, v)
	}
	return out
}

// analysis says what the repository says of a finding.  Its VEX statement maps to CycloneDX's
// states; a suppression in osv-scanner.toml with no statement is a decision not to act, with
// its reason, and claims nothing of the vulnerability being reachable.
func analysis(f store.Finding) *Analysis {
	switch {
	case f.VEXStatus != "" && f.VEXUnauthoritative:
		// The statement is evidence, not the repository's position.
		return &Analysis{Detail: fmt.Sprintf("%s says %s, an issuer not taken at its word here",
			cmp.Or(f.VEXIssuer, f.VEXFile), strings.ReplaceAll(f.VEXStatus, "_", " "))}
	case f.VEXContradiction != "":
		return &Analysis{State: "in_triage", Detail: fmt.Sprintf("VEX statements disagree: %s says %s; %s",
			f.VEXFile, strings.ReplaceAll(f.VEXStatus, "_", " "), f.VEXContradiction)}
	}
	switch f.VEXStatus {
	case "not_affected":
		a := &Analysis{State: "not_affected", Detail: f.VEXNote}
		for openvex, cdx := range justifications {
			if strings.HasPrefix(f.VEXNote, openvex) {
				a.Justification = cdx
			}
		}
		return a
	case "fixed":
		return &Analysis{State: "resolved", Detail: f.VEXNote}
	case "affected":
		return &Analysis{State: "exploitable", Detail: f.VEXNote}
	case "under_investigation":
		return &Analysis{State: "in_triage", Detail: f.VEXNote}
	}
	if f.Ignored || f.IgnoreReason != "" {
		detail := "suppressed in osv-scanner.toml"
		if f.IgnoreReason != "" {
			detail += ": " + f.IgnoreReason
		}
		if f.IgnoreUntil != "" {
			detail += " (until " + f.IgnoreUntil + ")"
		}
		if !f.Ignored {
			detail += ", which has lapsed"
			return &Analysis{Detail: detail}
		}
		return &Analysis{Response: []string{"will_not_fix"}, Detail: detail}
	}
	return nil
}

// justifications maps the justifications a finding's VEX note starts with, OpenVEX's or
// CycloneDX's, to CycloneDX's.
var justifications = map[string]string{
	"component not present":                             "code_not_present",
	"vulnerable code not present":                       "code_not_present",
	"vulnerable code not in execute path":               "code_not_reachable",
	"vulnerable code cannot be controlled by adversary": "protected_by_mitigating_control",
	"inline mitigations already exist":                  "protected_by_mitigating_control",
	// An SBOM's own analysis gives CycloneDX's, which come back as they went.
	"code not present":                "code_not_present",
	"code not reachable":              "code_not_reachable",
	"requires configuration":          "requires_configuration",
	"requires dependency":             "requires_dependency",
	"requires environment":            "requires_environment",
	"protected by compiler":           "protected_by_compiler",
	"protected at runtime":            "protected_at_runtime",
	"protected at perimeter":          "protected_at_perimeter",
	"protected by mitigating control": "protected_by_mitigating_control",
}

func severity(s string) string {
	switch s {
	case store.SeverityCritical, store.SeverityHigh, store.SeverityMedium, store.SeverityLow:
		return s
	}
	return "unknown"
}

// method names the CVSS version of a vector, as CycloneDX names it.
func method(vector string) string {
	switch {
	case strings.HasPrefix(vector, "CVSS:4.0/"):
		return "CVSSv4"
	case strings.HasPrefix(vector, "CVSS:3.1/"):
		return "CVSSv31"
	case strings.HasPrefix(vector, "CVSS:3.0/"):
		return "CVSSv3"
	case strings.HasPrefix(vector, "AV:"):
		return "CVSSv2"
	case vector == "":
		return ""
	}
	return "other"
}

// serial is the BOM's serial number: a version 5 UUID of the check, so that the BOM of one
// check is the same BOM however often it is asked for.
func serial(name string) string {
	namespace := []byte{0x6b, 0xa7, 0xb8, 0x11, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8}
	h := sha1.New()
	h.Write(namespace)
	h.Write([]byte(name))
	u := h.Sum(nil)[:16]
	u[6] = (u[6] & 0x0f) | 0x50
	u[8] = (u[8] & 0x3f) | 0x80
	return fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
}
