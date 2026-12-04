// Package vex reads the OpenVEX documents a checkout carries, and the analyses of its
// CycloneDX ones, and says what they state of a finding: that the vulnerability does not
// affect the package there, that it does, that the version installed fixes it, or that it
// is under investigation.
//
// The documents read are the repository's own: its team's statements about its product.
// A dependency's VEX, under node_modules or vendor, speaks for that dependency and is left
// alone, as is .git.
package vex

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
)

// Statuses, as OpenVEX names them.
const (
	NotAffected        = "not_affected"
	Affected           = "affected"
	Fixed              = "fixed"
	UnderInvestigation = "under_investigation"
)

// Suppresses reports whether a status says the finding does not apply: the vulnerability
// does not affect the package, or the installed version fixes it.
func Suppresses(status string) bool { return status == NotAffected || status == Fixed }

// Statement is what a document states of a vulnerability in a package.
type Statement struct {
	Status string
	// Note is what the statement gives to explain itself: the justification and the
	// impact statement of a not_affected one, the action statement of an affected one.
	Note string
	// File is the document, relative to the checkout.
	File string
	// Timestamp orders statements about the same thing: the most recent holds.
	Timestamp string
	// Issuer is who made the statement: an OpenVEX document's author, a CSAF document's
	// publisher, a CycloneDX document's supplier or manufacturer.
	Issuer string
	// Unauthoritative is set on a statement from an issuer whose word the configuration
	// does not take: kept as evidence, it suppresses nothing.
	Unauthoritative bool
	// Contradiction is another authoritative statement about the same finding saying
	// otherwise, which leaves the finding active.
	Contradiction string
}

// IsCycloneDX reports whether a path, relative to the checkout, is one read as a CycloneDX
// document for the analysis it gives of its vulnerabilities, which is CycloneDX's own form
// of VEX: vex.cdx.json, *.vex.cdx.json, a .cdx.json file under .vex/, and the checkout's own
// SBOM, bom.cdx.json at its root.  An SBOM uploaded to be monitored is scanned under that
// last name, so what it states is read too.  Any other CycloneDX file, a test's or an
// example's, is left alone.
func IsCycloneDX(rel string) bool {
	name := filepath.Base(rel)
	switch {
	case rel == "bom.cdx.json" || name == "vex.cdx.json" || strings.HasSuffix(name, ".vex.cdx.json"):
		return true
	case strings.HasSuffix(name, ".cdx.json") && filepath.Base(filepath.Dir(rel)) == ".vex":
		return true
	}
	return false
}

// IsDocument reports whether a file name is one read as a VEX document, OpenVEX or CSAF,
// told apart by their content.
func IsDocument(path string) bool {
	name := filepath.Base(path)
	switch {
	case name == "openvex.json" || name == "vex.json" || strings.HasSuffix(name, ".openvex.json"),
		strings.HasSuffix(name, ".vex.json") || strings.HasSuffix(name, ".csaf.json"):
		return true
	case strings.HasSuffix(name, ".json") && filepath.Base(filepath.Dir(path)) == ".vex":
		return true
	}
	return false
}

// Set is the statements found in one checkout.
type Set struct {
	statements []parsed
	// Trust says whose statements are authoritative; nil trusts every one.
	Trust func(Statement) bool
}

type parsed struct {
	Statement
	names    []string // the vulnerability's name and aliases, upper-cased
	products []product
}

// product is what a statement applies to: a package, by its purl, or the repository's own
// product, which names no package and so covers every one.
type product struct {
	ecosystem, name, version string
	any, none                bool
}

// Load reads every OpenVEX document of the checkout under root.  A file that is not one is
// an error naming it, as a broken osv-scanner.toml is.
func Load(root string) (*Set, error) {
	set := &Set{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "vendor":
				return fs.SkipDir
			}
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		read := readDocument
		switch {
		case IsCycloneDX(rel):
			read = parseCycloneDX
		case !IsDocument(path):
			return nil
		}
		body, ok, err := readDocumentFile(path, d)
		if err != nil {
			return fmt.Errorf("%s: %w", rel, err)
		}
		if !ok {
			return nil
		}
		statements, err := read(body, rel)
		if err != nil {
			return fmt.Errorf("%s: %w", rel, err)
		}
		set.statements = append(set.statements, statements...)
		return nil
	})
	return set, err
}

// UploadName is the name a VEX document uploaded for an SBOM subject is read under,
// beside the SBOM, which is what the findings it suppresses say they came from.
const UploadName = "uploaded.vex.json"

// Read reads a VEX document, OpenVEX or CSAF, as Load would, and says how many statements
// it makes and who issued it.
func Read(body []byte) (int, string, error) {
	statements, err := readDocument(body, UploadName)
	issuer := ""
	if len(statements) > 0 {
		issuer = statements[0].Issuer
	}
	return len(statements), issuer, err
}

// readDocument reads a VEX document in whichever form it is.
func readDocument(body []byte, file string) ([]parsed, error) {
	if IsCSAF(body) {
		return parseCSAF(body, file)
	}
	return parse(body, file)
}

// The parts of an OpenVEX document read, in its 0.2.0 form and the 0.0.1 one, where a
// vulnerability and a product are plain strings.
type document struct {
	Context    string            `json:"@context"`
	Author     string            `json:"author"`
	Timestamp  string            `json:"timestamp"`
	Statements []json.RawMessage `json:"statements"`
}

type statement struct {
	Vulnerability   json.RawMessage   `json:"vulnerability"`
	Products        []json.RawMessage `json:"products"`
	Status          string            `json:"status"`
	Justification   string            `json:"justification"`
	ImpactStatement string            `json:"impact_statement"`
	ActionStatement string            `json:"action_statement"`
	StatusNotes     string            `json:"status_notes"`
	Timestamp       string            `json:"timestamp"`
}

func parse(body []byte, file string) ([]parsed, error) {
	var doc document
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	if !strings.Contains(doc.Context, "openvex") {
		return nil, fmt.Errorf("not an OpenVEX document: @context is %q", doc.Context)
	}
	var out []parsed
	for i, raw := range doc.Statements {
		var s statement
		if err := json.Unmarshal(raw, &s); err != nil {
			return nil, fmt.Errorf("statement %d: %w", i+1, err)
		}
		switch s.Status {
		case NotAffected, Affected, Fixed, UnderInvestigation:
		default:
			return nil, fmt.Errorf("statement %d: status %q is none of OpenVEX's", i+1, s.Status)
		}
		names, err := vulnerabilityNames(s.Vulnerability)
		if err != nil || len(names) == 0 {
			return nil, fmt.Errorf("statement %d names no vulnerability", i+1)
		}
		p := parsed{names: names, Statement: Statement{Status: s.Status, File: file, Issuer: doc.Author,
			Timestamp: cmp.Or(s.Timestamp, doc.Timestamp), Note: note(s)}}
		for _, raw := range s.Products {
			p.products = append(p.products, products(raw)...)
		}
		if len(p.products) == 0 {
			// A statement naming no product is about the repository's.
			p.products = []product{{any: true}}
		}
		out = append(out, p)
	}
	return out, nil
}

// vulnerabilityNames reads a vulnerability: its name and aliases, or a plain string.
func vulnerabilityNames(raw json.RawMessage) ([]string, error) {
	var name string
	if json.Unmarshal(raw, &name) == nil {
		return upper(name), nil
	}
	var v struct {
		ID      string   `json:"@id"`
		Name    string   `json:"name"`
		Aliases []string `json:"aliases"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, err
	}
	return upper(append([]string{v.Name}, v.Aliases...)...), nil
}

// products reads a product: its @id and identifiers, and its subcomponents.  A product
// with subcomponents is the repository's, and the statement is about those components; one
// without is matched itself, and a product no purl of a registry names covers every package.
func products(raw json.RawMessage) []product {
	var id string
	if json.Unmarshal(raw, &id) == nil {
		return []product{productOf(id)}
	}
	var p struct {
		ID          string            `json:"@id"`
		Identifiers map[string]string `json:"identifiers"`
		Sub         []struct {
			ID          string            `json:"@id"`
			Identifiers map[string]string `json:"identifiers"`
		} `json:"subcomponents"`
	}
	if json.Unmarshal(raw, &p) != nil {
		return nil
	}
	if len(p.Sub) > 0 {
		var out []product
		for _, s := range p.Sub {
			out = append(out, productOf(cmp.Or(s.Identifiers["purl"], s.ID)))
		}
		return out
	}
	return []product{productOf(cmp.Or(p.Identifiers["purl"], p.ID))}
}

// purlTypes maps a purl type to the ecosystem OSV and the scanner name.
var purlTypes = map[string]string{
	"npm": "npm", "pypi": "PyPI", "golang": "Go", "maven": "Maven", "cargo": "crates.io",
	"gem": "RubyGems", "composer": "Packagist", "nuget": "NuGet", "hex": "Hex", "pub": "Pub",
	"hackage": "Hackage", "cran": "CRAN", "swift": "SwiftURL", "githubactions": "GitHub Actions",
}

// distros maps the namespace of a distribution's purl, pkg:deb/debian/openssl, to the
// ecosystem OSV names it by, less its release: "Debian:11" is Debian's.
var distros = map[string]string{"debian": "Debian", "ubuntu": "Ubuntu", "alpine": "Alpine"}

// productTypes are the purl types that name a product rather than a package: an image, a
// repository, anything generic.  Such a product is the repository's or the image's own.
var productTypes = map[string]bool{"oci": true, "docker": true, "generic": true, "github": true, "bitbucket": true}

// productOf reads a purl, pkg:type/namespace/name@version.  Anything that is no purl, or
// the purl of a product, is the repository's product: it covers every package.  The purl
// of a package of no ecosystem known here covers none, rather than every one.
func productOf(id string) product {
	rest, ok := strings.CutPrefix(strings.TrimSpace(id), "pkg:")
	if !ok {
		return product{any: true}
	}
	rest, _, _ = strings.Cut(rest, "#")
	rest, _, _ = strings.Cut(rest, "?")
	kind, path, ok := strings.Cut(rest, "/")
	kind = strings.ToLower(kind)
	if !ok || productTypes[kind] {
		return product{any: true}
	}
	ecosystem, known := purlTypes[kind]
	if kind == "deb" || kind == "apk" {
		namespace, name, _ := strings.Cut(path, "/")
		ecosystem, known = distros[strings.ToLower(namespace)]
		path = name
	}
	if !known {
		return product{none: true}
	}
	path, version, _ := strings.Cut(path, "@")
	path, _ = url.PathUnescape(path)
	version, _ = url.PathUnescape(version)
	name := path
	switch ecosystem {
	case "Maven":
		// pkg:maven/group/artifact is group:artifact.
		if group, artifact, ok := strings.Cut(path, "/"); ok {
			name = group + ":" + artifact
		}
	case "PyPI":
		name = strings.ReplaceAll(strings.ToLower(path), "_", "-")
	}
	return product{ecosystem: ecosystem, name: name, version: version}
}

// Lookup returns what the checkout's documents state of a vulnerability, known by its id
// and aliases, in an installed package: the most recent statement that names one of the
// ids and covers the package.
//
// A distribution's advisory bundles several CVEs, all of them among its aliases
// (DLA-3942-1 fixes six).  A statement about one of them says nothing of the others, so it
// does not settle the advisory: only a statement naming the advisory itself does, or
// statements about every CVE it bundles, all of them suppressing.  Short of that, a
// statement that one of them affects the package is still told, being worth knowing.
func (s *Set) Lookup(ecosystem, pkg, version, id string, aliases []string) (Statement, bool) {
	names := upper(append([]string{id}, aliases...)...)
	bundled := cves(names)
	if len(bundled) <= 1 {
		return s.latest(names, ecosystem, pkg, version)
	}
	var others []string
	for _, n := range names {
		if cve(n) == "" {
			others = append(others, n)
		}
	}
	if st, ok := s.latest(others, ecosystem, pkg, version); ok {
		return st, true
	}
	var newest Statement
	all := true
	for _, c := range bundled {
		st, ok := s.latest([]string{c, "DEBIAN-" + c, "UBUNTU-" + c}, ecosystem, pkg, version)
		switch {
		case ok && !Suppresses(st.Status):
			return st, true
		case !ok:
			all = false
		case st.Timestamp >= newest.Timestamp:
			newest = st
		}
	}
	if !all {
		return Statement{}, false
	}
	newest.Note = strings.TrimSuffix("every CVE it bundles: "+newest.Note, ": ")
	return newest, true
}

// latest returns the most recent authoritative statement that names one of the names and
// covers the package, with the most recent other authoritative one saying otherwise, if
// any; failing an authoritative one, the most recent other, marked unauthoritative.  With
// no time to tell two apart, the one read last.
func (s *Set) latest(names []string, ecosystem, pkg, version string) (Statement, bool) {
	var found, other *parsed
	for i := range s.statements {
		st := &s.statements[i]
		if !slices.ContainsFunc(st.names, func(n string) bool { return slices.Contains(names, n) }) {
			continue
		}
		if !slices.ContainsFunc(st.products, func(p product) bool { return p.covers(ecosystem, pkg, version) }) {
			continue
		}
		pick := &found
		if s.Trust != nil && !s.Trust(st.Statement) {
			pick = &other
		}
		if *pick == nil || st.Timestamp >= (*pick).Timestamp {
			*pick = st
		}
	}
	if found == nil {
		if other == nil {
			return Statement{}, false
		}
		st := other.Statement
		st.Unauthoritative = true
		return st, true
	}
	st := found.Statement
	var against *parsed
	for i := range s.statements {
		o := &s.statements[i]
		if o == found || (s.Trust != nil && !s.Trust(o.Statement)) || Suppresses(o.Status) == Suppresses(found.Status) {
			continue
		}
		if !slices.ContainsFunc(o.names, func(n string) bool { return slices.Contains(names, n) }) ||
			!slices.ContainsFunc(o.products, func(p product) bool { return p.covers(ecosystem, pkg, version) }) {
			continue
		}
		if against == nil || o.Timestamp >= against.Timestamp {
			against = o
		}
	}
	if against != nil {
		st.Contradiction = fmt.Sprintf("%s%s says %s", against.File, issuerOf(against.Statement),
			strings.ReplaceAll(against.Status, "_", " "))
	}
	return st, true
}

func issuerOf(st Statement) string {
	if st.Issuer == "" {
		return ""
	}
	return " (" + st.Issuer + ")"
}

// cve is the CVE a name is of, a distribution's record of one (DEBIAN-CVE-2024-5535)
// included, and empty for any other name.
func cve(name string) string {
	if i := strings.Index(name, "CVE-"); i == 0 || (i > 0 && name[i-1] == '-') {
		return name[i:]
	}
	return ""
}

// cves are the distinct CVEs among names.
func cves(names []string) []string {
	var out []string
	for _, n := range names {
		if c := cve(n); c != "" && !slices.Contains(out, c) {
			out = append(out, c)
		}
	}
	return out
}

func (p product) covers(ecosystem, pkg, version string) bool {
	if p.any || p.none {
		return p.any
	}
	base, _, _ := strings.Cut(ecosystem, ":")
	if p.ecosystem != base {
		return false
	}
	name := pkg
	if base == "PyPI" {
		name = strings.ReplaceAll(strings.ToLower(pkg), "_", "-")
	}
	if p.name != name && !(base == "Go" && strings.EqualFold(p.name, name)) {
		return false
	}
	return p.version == "" || strings.TrimPrefix(p.version, "v") == strings.TrimPrefix(version, "v")
}

func note(s statement) string {
	var parts []string
	for _, p := range []string{strings.ReplaceAll(s.Justification, "_", " "), s.ImpactStatement,
		s.ActionStatement, s.StatusNotes} {
		if p = strings.TrimSpace(p); p != "" {
			parts = append(parts, p)
		}
	}
	return strings.Join(parts, ": ")
}

func upper(names ...string) []string {
	var out []string
	for _, n := range names {
		if n = strings.ToUpper(strings.TrimSpace(n)); n != "" && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}
