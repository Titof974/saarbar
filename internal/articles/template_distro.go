package articles

import (
	"cmp"
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/canarytech-io/saarbar/internal/store"
)

var (
	// usnNamed is an Ubuntu security notice, USN-9763-1.
	usnNamed = regexp.MustCompile(`\bUSN-\d+-\d+\b`)
	// glsaNamed is a Gentoo advisory, "GLSA 202611-17" in a title, glsa/202611-17 in an
	// address.
	glsaNamed = regexp.MustCompile(`(?i)\bGLSA[ /-]?(\d{6}-\d{2})\b`)
)

// usnNotice is what a template reads of an Ubuntu security notice.
type usnNotice struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Summary     string   `json:"summary"`
	Description string   `json:"description"`
	CVEIDs      []string `json:"cves_ids"`
	Releases    []struct {
		Codename string `json:"codename"`
		Version  string `json:"version"`
	} `json:"releases"`
	ReleasePackages map[string][]struct {
		Name     string `json:"name"`
		Version  string `json:"version"`
		IsSource bool   `json:"is_source"`
	} `json:"release_packages"`
}

// readUSN reads an Ubuntu security notice from its JSON record.
func readUSN(ctx context.Context, r records, item Item) (store.Extraction, error) {
	id := firstMatch(usnNamed, item.Title, item.URL, item.GUID)
	if id == "" {
		return store.Extraction{}, errNoRecord
	}
	body, err := r.get(ctx, at(r.Ubuntu, ubuntuAddress)+"/"+id+".json")
	if err != nil {
		return store.Extraction{}, fmt.Errorf("reading %s: %w", id, err)
	}
	var n usnNotice
	if err := json.Unmarshal(body, &n); err != nil {
		return store.Extraction{}, fmt.Errorf("reading %s: %w", id, err)
	}
	e := store.Extraction{Vulnerability: true, Severity: store.SeverityUnknown, Vendor: "Canonical",
		IDs:     addUnique([]string{cmp.Or(n.ID, id)}, n.CVEIDs...),
		Summary: cmp.Or(summaryOf(n.Summary), summaryOf(n.Description), n.Title)}
	versions := map[string]string{}
	for _, r := range n.Releases {
		versions[r.Codename] = r.Version
	}
	// The releases in a steady order, so that a notice read twice reads the same.
	releases := make([]string, 0, len(n.ReleasePackages))
	for release := range n.ReleasePackages {
		releases = append(releases, release)
	}
	sort.Strings(releases)
	for _, release := range releases {
		for _, p := range n.ReleasePackages[release] {
			if !p.IsSource {
				continue
			}
			// Each release has its own fix, which the products say: the matcher tells the
			// releases apart no more than "Ubuntu", so the package is given none.
			e.Products = addUnique(e.Products, fmt.Sprintf("Ubuntu %s: %s %s", cmp.Or(versions[release], release), p.Name, p.Version))
			if !containsPackage(e.Packages, store.ArticlePackage{Ecosystem: "Ubuntu", Name: p.Name}) {
				e.Packages = append(e.Packages, store.ArticlePackage{Ecosystem: "Ubuntu", Name: p.Name})
			}
		}
	}
	e.Affects = store.AffectsProduct
	if len(e.Packages) > 0 {
		e.Affects = store.AffectsPackage
	}
	return e, nil
}

// glsaAdvisory is what a template reads of a Gentoo advisory.
type glsaAdvisory struct {
	ID       string `xml:"id,attr"`
	Title    string `xml:"title"`
	Synopsis string `xml:"synopsis"`
	Impact   struct {
		Type string `xml:"type,attr"`
	} `xml:"impact"`
	Packages []struct {
		Name       string `xml:"name,attr"`
		Unaffected []struct {
			Range   string `xml:"range,attr"`
			Version string `xml:",chardata"`
		} `xml:"unaffected"`
		Vulnerable []struct {
			Range   string `xml:"range,attr"`
			Version string `xml:",chardata"`
		} `xml:"vulnerable"`
	} `xml:"affected>package"`
	References []string `xml:"references>uri"`
}

// readGLSA reads a Gentoo advisory from its XML record.
func readGLSA(ctx context.Context, r records, item Item) (store.Extraction, error) {
	m := glsaNamed.FindStringSubmatch(item.Title + " " + item.URL + " " + item.GUID)
	if m == nil {
		return store.Extraction{}, errNoRecord
	}
	id := m[1]
	body, err := r.get(ctx, at(r.Gentoo, gentooAddress)+"/"+id+".xml")
	if err != nil {
		return store.Extraction{}, fmt.Errorf("reading GLSA %s: %w", id, err)
	}
	var g glsaAdvisory
	if err := xml.Unmarshal(body, &g); err != nil {
		return store.Extraction{}, fmt.Errorf("reading GLSA %s: %w", id, err)
	}
	e := store.Extraction{Vulnerability: true, Vendor: "Gentoo", IDs: []string{"GLSA-" + id},
		Summary: cmp.Or(summaryOf(g.Synopsis), g.Title), Severity: store.SeverityUnknown}
	// Gentoo rates an advisory's impact high, normal or low.
	switch strings.ToLower(g.Impact.Type) {
	case "high":
		e.Severity = store.SeverityHigh
	case "normal":
		e.Severity = store.SeverityMedium
	case "low":
		e.Severity = store.SeverityLow
	}
	for _, ref := range g.References {
		if validIdentifier(ref) {
			e.IDs = addUnique(e.IDs, strings.TrimSpace(ref))
		}
	}
	for _, p := range g.Packages {
		pkg := store.ArticlePackage{Ecosystem: "Gentoo", Name: p.Name}
		for _, u := range p.Unaffected {
			if u.Range == "ge" {
				pkg.Fixed = strings.TrimSpace(u.Version)
			}
		}
		for _, v := range p.Vulnerable {
			if v.Range == "le" {
				pkg.LastAffected = strings.TrimSpace(v.Version)
			}
		}
		e.Packages = append(e.Packages, pkg)
	}
	e.Affects = store.AffectsProduct
	if len(e.Packages) > 0 {
		e.Affects = store.AffectsPackage
	}
	return e, nil
}

// validIdentifier reports whether a reference names a CVE or a GHSA.
func validIdentifier(ref string) bool {
	ref = strings.TrimSpace(ref)
	return cveNamed.MatchString(ref) && cveNamed.FindString(ref) == ref ||
		osvNamed.MatchString(ref) && osvNamed.FindString(ref) == ref
}
