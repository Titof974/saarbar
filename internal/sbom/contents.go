package sbom

import (
	"net/url"
	"slices"
	"sort"
	"strings"

	"github.com/canarytech-io/saarbar/internal/store"
)

// Contents is what an SBOM holds, CycloneDX or SPDX alike, in the one shape the SBOM page
// draws: what it describes, who made it, every component with what is known of it, how they
// depend on each other, the vulnerabilities it states, and those a check of it found.
type Contents struct {
	Format      string `json:"format"`
	SpecVersion string `json:"spec_version"`
	// Name and Version are what the SBOM describes; Root is that component's ref, empty
	// when it lists it as no component.
	Name      string   `json:"name,omitempty"`
	Version   string   `json:"version,omitempty"`
	Root      string   `json:"root,omitempty"`
	Timestamp string   `json:"timestamp,omitempty"`
	Tools     []string `json:"tools"`
	Authors   []string `json:"authors"`
	// Components are every component listed, one held within another included.
	Components []Item `json:"components"`
	// Stated are the vulnerabilities the SBOM itself states, with what it says of each.
	Stated []Stated `json:"stated"`
	// Found are those the check found, each on the component it matched where one did.
	Found []Found `json:"found"`
	// Licences, Types and Ecosystems count the components by each, the most used first;
	// files count among the types alone.
	Licences   []Count `json:"licences"`
	Types      []Count `json:"types"`
	Ecosystems []Count `json:"ecosystems"`
}

// Item is one component of an SBOM.
type Item struct {
	// Ref is what the SBOM names it by: a CycloneDX bom-ref, an SPDX id.
	Ref     string `json:"ref"`
	Type    string `json:"type,omitempty"`
	Group   string `json:"group,omitempty"`
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	Purl    string `json:"purl,omitempty"`
	// Ecosystem is the purl's type: npm, golang, deb.  Empty without a purl.
	Ecosystem string   `json:"ecosystem,omitempty"`
	Supplier  string   `json:"supplier,omitempty"`
	Scope     string   `json:"scope,omitempty"`
	Licences  []string `json:"licences"`
	Hashes    []Hash   `json:"hashes"`
	// Parent is the component this one is listed within, as an image holds its layers'.
	Parent    string   `json:"parent,omitempty"`
	DependsOn []string `json:"depends_on"`
	// Found names the vulnerabilities the check found in it, and Worst the gravest of their
	// severities, empty for none.
	Found []string `json:"found"`
	Worst string   `json:"worst,omitempty"`
}

// Hash is a digest of a component, by its algorithm.
type Hash struct {
	Alg   string `json:"alg"`
	Value string `json:"value"`
}

// Stated is a vulnerability the SBOM states, with its own analysis.
type Stated struct {
	ID            string   `json:"id"`
	Severity      string   `json:"severity,omitempty"`
	State         string   `json:"state,omitempty"`
	Justification string   `json:"justification,omitempty"`
	Detail        string   `json:"detail,omitempty"`
	Affects       []string `json:"affects"`
}

// Found is a vulnerability a check found, and the component of the SBOM it is in.
type Found struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	Package  string `json:"package"`
	Version  string `json:"version"`
	Fixed    string `json:"fixed,omitempty"`
	Summary  string `json:"summary,omitempty"`
	Ignored  bool   `json:"ignored,omitempty"`
	// Ref is the component it matched, empty where none did.
	Ref string `json:"ref,omitempty"`
}

// Count is how many components carry a value.
type Count struct {
	Name string `json:"name"`
	N    int    `json:"n"`
}

// ReadContents reads what an SBOM holds: CycloneDX or SPDX 2, in JSON, as Read accepts.
func ReadContents(body []byte) (Contents, error) {
	d, err := Read(body)
	if err != nil {
		return Contents{}, err
	}
	var c Contents
	if d.Format == SPDX {
		c, err = readSPDXContents(body)
	} else {
		c, err = readCycloneDXContents(body)
	}
	if err != nil {
		return Contents{}, err
	}
	c.Format, c.SpecVersion = d.Format, d.SpecVersion
	if c.Name == "" {
		c.Name, c.Version = d.Name, d.Version
	}
	c.tally()
	return c, nil
}

// tally fills the empty lists and counts the components by licence, type and ecosystem.
func (c *Contents) tally() {
	licences, types, ecosystems := map[string]int{}, map[string]int{}, map[string]int{}
	for i := range c.Components {
		it := &c.Components[i]
		if it.Purl != "" {
			it.Ecosystem = purlType(it.Purl)
		}
		types[or(it.Type, "unknown")]++
		// A file an image's SBOM lists, with its digest, is no package: it has neither a
		// licence nor an ecosystem to count, and would outnumber the packages that do.
		if it.Type != "file" {
			for _, l := range it.Licences {
				licences[l]++
			}
			if len(it.Licences) == 0 {
				licences["none stated"]++
			}
			ecosystems[or(it.Ecosystem, "no purl")]++
		}
		it.Licences, it.Hashes = orEmpty(it.Licences), orEmpty(it.Hashes)
		it.DependsOn, it.Found = orEmpty(it.DependsOn), orEmpty(it.Found)
	}
	c.Licences, c.Types, c.Ecosystems = counts(licences), counts(types), counts(ecosystems)
	c.Tools, c.Authors = orEmpty(c.Tools), orEmpty(c.Authors)
	c.Components, c.Stated, c.Found = orEmpty(c.Components), orEmpty(c.Stated), orEmpty(c.Found)
	for i := range c.Stated {
		c.Stated[i].Affects = orEmpty(c.Stated[i].Affects)
	}
}

// Join puts a check's findings on the components they are in.  A finding is matched by its
// package's purl, then by its name and version, which is how an SBOM without purls still
// shows what was found in it.
func (c *Contents) Join(findings []store.Finding) {
	byPurl, byName := map[string]int{}, map[string]int{}
	for i, it := range c.Components {
		if it.Purl != "" {
			byPurl[purlKey(it.Purl)] = i
		}
		byName[strings.ToLower(it.Name)+"@"+it.Version] = i
		if it.Group != "" {
			byName[strings.ToLower(it.Group+"/"+it.Name)+"@"+it.Version] = i
		}
	}
	for _, f := range findings {
		found := Found{ID: f.OSVID, Severity: f.Severity, Package: f.Package, Version: f.Version,
			Fixed: f.FixedVersion, Summary: f.Summary, Ignored: f.Ignored}
		i, ok := -1, false
		if purl, _ := Purl(f.Ecosystem, f.Package, f.Version); purl != "" {
			i, ok = byPurl[purlKey(purl)]
		}
		if !ok {
			i, ok = byName[strings.ToLower(f.Package)+"@"+f.Version]
		}
		if ok {
			it := &c.Components[i]
			found.Ref = it.Ref
			if !slices.Contains(it.Found, f.OSVID) {
				it.Found = append(it.Found, f.OSVID)
			}
			if !f.Ignored && graver(f.Severity, it.Worst) {
				it.Worst = f.Severity
			}
		}
		c.Found = append(c.Found, found)
	}
	c.Found = orEmpty(c.Found)
}

// graver reports whether severity a is graver than b, an empty b being none.
func graver(a, b string) bool {
	rank := func(s string) int {
		if i := slices.Index(store.Severities, s); i >= 0 {
			return i
		}
		return len(store.Severities)
	}
	return b == "" || rank(a) < rank(b)
}

// purlKey is what two spellings of one package's purl share: its type, namespace, name and
// version, without the qualifiers and subpath a generator may add, decoded and in one case.
func purlKey(purl string) string {
	purl, _, _ = strings.Cut(purl, "#")
	purl, _, _ = strings.Cut(purl, "?")
	if decoded, err := url.PathUnescape(purl); err == nil {
		purl = decoded
	}
	return strings.ToLower(purl)
}

// purlType is the type of a purl, pkg:<type>/…
func purlType(purl string) string {
	rest, ok := strings.CutPrefix(purl, "pkg:")
	if !ok {
		return ""
	}
	kind, _, _ := strings.Cut(rest, "/")
	return strings.ToLower(kind)
}

func counts(m map[string]int) []Count {
	out := make([]Count, 0, len(m))
	for name, n := range m {
		out = append(out, Count{Name: name, N: n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].N != out[j].N {
			return out[i].N > out[j].N
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func or(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}

// orEmpty is a nil list as an empty one, which JSON gives as [] rather than null.
func orEmpty[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}
