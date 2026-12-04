package vex

import (
	"cmp"
	"encoding/json"
	"fmt"
	"strings"
)

// The parts of a CycloneDX document read: its components, by bom-ref, and the analysis of
// each vulnerability, which is its VEX.
type cdxComponent struct {
	BOMRef     string         `json:"bom-ref"`
	Purl       string         `json:"purl"`
	Components []cdxComponent `json:"components"`
}

type cdxDocument struct {
	BOMFormat string `json:"bomFormat"`
	Metadata  struct {
		Timestamp    string        `json:"timestamp"`
		Component    *cdxComponent `json:"component"`
		Manufacturer *cdxEntity    `json:"manufacturer"`
		Supplier     *cdxEntity    `json:"supplier"`
		Authors      []cdxEntity   `json:"authors"`
	} `json:"metadata"`
	Components      []cdxComponent `json:"components"`
	Vulnerabilities []struct {
		ID         string `json:"id"`
		References []struct {
			ID string `json:"id"`
		} `json:"references"`
		Analysis *struct {
			State         string   `json:"state"`
			Justification string   `json:"justification"`
			Response      []string `json:"response"`
			Detail        string   `json:"detail"`
			LastUpdated   string   `json:"lastUpdated"`
		} `json:"analysis"`
		Updated string `json:"updated"`
		Affects []struct {
			Ref string `json:"ref"`
		} `json:"affects"`
	} `json:"vulnerabilities"`
}

type cdxEntity struct {
	Name string `json:"name"`
}

// issuer is who a CycloneDX document says made it: its supplier, its manufacturer, or its
// first author.
func (d cdxDocument) issuer() string {
	for _, e := range []*cdxEntity{d.Metadata.Supplier, d.Metadata.Manufacturer} {
		if e != nil && e.Name != "" {
			return e.Name
		}
	}
	if len(d.Metadata.Authors) > 0 {
		return d.Metadata.Authors[0].Name
	}
	return ""
}

// cdxStates maps CycloneDX's analysis states to OpenVEX's statuses.  A false positive does
// not affect the package; a fix carried as a patch of the package's pedigree fixes it.
var cdxStates = map[string]string{
	"not_affected": NotAffected, "false_positive": NotAffected,
	"resolved": Fixed, "resolved_with_pedigree": Fixed,
	"exploitable": Affected, "in_triage": UnderInvestigation,
}

// parseCycloneDX reads the statements a CycloneDX document makes: one per vulnerability it
// gives a state of, about the components it affects.  A vulnerability listed without an
// analysis, as an SBOM generator lists what it found, states nothing.
func parseCycloneDX(body []byte, file string) ([]parsed, error) {
	var doc cdxDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	if doc.BOMFormat != "CycloneDX" {
		return nil, fmt.Errorf("not a CycloneDX document: bomFormat is %q", doc.BOMFormat)
	}
	// An affected component is named by its bom-ref, which leads to its purl; the
	// document's own component is the product, which covers every package.
	purls := map[string]string{}
	var walk func([]cdxComponent)
	walk = func(cs []cdxComponent) {
		for _, c := range cs {
			if c.BOMRef != "" {
				purls[c.BOMRef] = c.Purl
			}
			walk(c.Components)
		}
	}
	walk(doc.Components)
	self := ""
	if c := doc.Metadata.Component; c != nil {
		self = c.BOMRef
	}
	var out []parsed
	for _, v := range doc.Vulnerabilities {
		if v.Analysis == nil || v.Analysis.State == "" {
			continue
		}
		status, ok := cdxStates[v.Analysis.State]
		if !ok {
			return nil, fmt.Errorf("vulnerability %s: state %q is none of CycloneDX's", v.ID, v.Analysis.State)
		}
		names := []string{v.ID}
		for _, r := range v.References {
			names = append(names, r.ID)
		}
		var parts []string
		for _, part := range []string{strings.ReplaceAll(v.Analysis.Justification, "_", " "), v.Analysis.Detail} {
			if part = strings.TrimSpace(part); part != "" {
				parts = append(parts, part)
			}
		}
		p := parsed{names: upper(names...), Statement: Statement{Status: status, File: file, Issuer: doc.issuer(),
			Timestamp: cmp.Or(v.Analysis.LastUpdated, v.Updated, doc.Metadata.Timestamp),
			Note:      strings.Join(parts, ": ")}}
		if len(p.names) == 0 {
			return nil, fmt.Errorf("a vulnerability with an analysis names no id")
		}
		for _, a := range v.Affects {
			switch purl, known := purls[a.Ref]; {
			case a.Ref == self && self != "":
				p.products = append(p.products, product{any: true})
			case known && purl != "":
				p.products = append(p.products, productOf(purl))
			case strings.HasPrefix(a.Ref, "pkg:"):
				p.products = append(p.products, productOf(a.Ref))
			default:
				// A component without a purl, or a reference to none: nothing to match.
				p.products = append(p.products, product{none: true})
			}
		}
		if len(p.products) == 0 {
			p.products = []product{{any: true}}
		}
		out = append(out, p)
	}
	return out, nil
}
