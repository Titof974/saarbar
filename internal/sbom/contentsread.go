package sbom

import (
	"encoding/json"
	"fmt"
	"strings"
)

// cdxItem is a CycloneDX component, with what the SBOM page shows of it.
type cdxItem struct {
	Ref      string `json:"bom-ref"`
	Type     string `json:"type"`
	Group    string `json:"group"`
	Name     string `json:"name"`
	Version  string `json:"version"`
	Purl     string `json:"purl"`
	Scope    string `json:"scope"`
	Supplier *struct {
		Name string `json:"name"`
	} `json:"supplier"`
	Publisher string `json:"publisher"`
	Licenses  []struct {
		License *struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"license"`
		Expression string `json:"expression"`
	} `json:"licenses"`
	Hashes []struct {
		Alg     string `json:"alg"`
		Content string `json:"content"`
	} `json:"hashes"`
	Components []cdxItem `json:"components"`
}

// ref is what a component is named by: its bom-ref, else its purl, else its name.
func (c cdxItem) ref() string {
	switch {
	case c.Ref != "":
		return c.Ref
	case c.Purl != "":
		return c.Purl
	}
	name := c.Name
	if c.Group != "" {
		name = c.Group + "/" + name
	}
	return name + "@" + c.Version
}

func (c cdxItem) item(parent string) Item {
	it := Item{Ref: c.ref(), Type: c.Type, Group: c.Group, Name: c.Name, Version: c.Version, Purl: c.Purl,
		Scope: c.Scope, Supplier: c.Publisher, Parent: parent}
	if c.Supplier != nil && c.Supplier.Name != "" {
		it.Supplier = c.Supplier.Name
	}
	for _, l := range c.Licenses {
		switch {
		case l.Expression != "":
			it.Licences = append(it.Licences, l.Expression)
		case l.License != nil && l.License.ID != "":
			it.Licences = append(it.Licences, l.License.ID)
		case l.License != nil && l.License.Name != "":
			it.Licences = append(it.Licences, l.License.Name)
		}
	}
	for _, h := range c.Hashes {
		it.Hashes = append(it.Hashes, Hash{Alg: h.Alg, Value: h.Content})
	}
	return it
}

func readCycloneDXContents(body []byte) (Contents, error) {
	var bom struct {
		Metadata struct {
			Timestamp string          `json:"timestamp"`
			Tools     json.RawMessage `json:"tools"`
			Authors   []struct {
				Name string `json:"name"`
			} `json:"authors"`
			Component *cdxItem `json:"component"`
		} `json:"metadata"`
		Components   []cdxItem `json:"components"`
		Dependencies []struct {
			Ref       string   `json:"ref"`
			DependsOn []string `json:"dependsOn"`
		} `json:"dependencies"`
		Vulnerabilities []struct {
			ID      string `json:"id"`
			Ratings []struct {
				Severity string `json:"severity"`
			} `json:"ratings"`
			Affects []struct {
				Ref string `json:"ref"`
			} `json:"affects"`
			Analysis *struct {
				State         string `json:"state"`
				Justification string `json:"justification"`
				Detail        string `json:"detail"`
			} `json:"analysis"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(body, &bom); err != nil {
		return Contents{}, fmt.Errorf("the CycloneDX document does not parse: %w", err)
	}
	c := Contents{Timestamp: bom.Metadata.Timestamp, Tools: cdxTools(bom.Metadata.Tools)}
	for _, a := range bom.Metadata.Authors {
		if a.Name != "" {
			c.Authors = append(c.Authors, a.Name)
		}
	}
	index := map[string]int{}
	var add func(cs []cdxItem, parent string)
	add = func(cs []cdxItem, parent string) {
		for _, comp := range cs {
			it := comp.item(parent)
			// A ref met again names the component already listed.
			if _, seen := index[it.Ref]; !seen {
				index[it.Ref] = len(c.Components)
				c.Components = append(c.Components, it)
			}
			add(comp.Components, it.Ref)
		}
	}
	if m := bom.Metadata.Component; m != nil {
		c.Root, c.Name, c.Version = m.ref(), m.Name, m.Version
		if m.Group != "" {
			c.Name = m.Group + "/" + m.Name
		}
		add([]cdxItem{*m}, "")
	}
	add(bom.Components, "")
	for _, d := range bom.Dependencies {
		if i, ok := index[d.Ref]; ok {
			c.Components[i].DependsOn = append(c.Components[i].DependsOn, d.DependsOn...)
		}
	}
	for _, v := range bom.Vulnerabilities {
		s := Stated{ID: v.ID}
		for _, r := range v.Ratings {
			if graver(strings.ToLower(r.Severity), s.Severity) {
				s.Severity = strings.ToLower(r.Severity)
			}
		}
		for _, a := range v.Affects {
			s.Affects = append(s.Affects, a.Ref)
		}
		if v.Analysis != nil {
			s.State, s.Justification, s.Detail = v.Analysis.State, v.Analysis.Justification, v.Analysis.Detail
		}
		c.Stated = append(c.Stated, s)
	}
	return c, nil
}

// cdxTools names the tools that made a CycloneDX document: a list of them up to 1.4, and
// since 1.5 an object listing them as components or services.
func cdxTools(raw json.RawMessage) []string {
	type tool struct {
		Vendor  string `json:"vendor"`
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	var list []tool
	if json.Unmarshal(raw, &list) != nil {
		var since15 struct {
			Components []tool `json:"components"`
			Services   []tool `json:"services"`
		}
		if json.Unmarshal(raw, &since15) != nil {
			return nil
		}
		list = append(since15.Components, since15.Services...)
	}
	var out []string
	for _, t := range list {
		if t.Name != "" {
			out = append(out, strings.TrimSpace(t.Name+" "+t.Version))
		}
	}
	return out
}

func readSPDXContents(body []byte) (Contents, error) {
	var doc struct {
		Name         string `json:"name"`
		CreationInfo struct {
			Created  string   `json:"created"`
			Creators []string `json:"creators"`
		} `json:"creationInfo"`
		Describes []string `json:"documentDescribes"`
		Packages  []struct {
			ID               string `json:"SPDXID"`
			Name             string `json:"name"`
			Version          string `json:"versionInfo"`
			Supplier         string `json:"supplier"`
			LicenseConcluded string `json:"licenseConcluded"`
			LicenseDeclared  string `json:"licenseDeclared"`
			Purpose          string `json:"primaryPackagePurpose"`
			Checksums        []struct {
				Algorithm string `json:"algorithm"`
				Value     string `json:"checksumValue"`
			} `json:"checksums"`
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
		return Contents{}, fmt.Errorf("the SPDX document does not parse: %w", err)
	}
	c := Contents{Timestamp: doc.CreationInfo.Created}
	// A creator is "Tool: syft-1.4", "Organization: Acme" or "Person: Ana".
	for _, who := range doc.CreationInfo.Creators {
		kind, name, _ := strings.Cut(who, ":")
		if name = strings.TrimSpace(name); name == "" {
			continue
		}
		if kind == "Tool" {
			c.Tools = append(c.Tools, name)
		} else {
			c.Authors = append(c.Authors, name)
		}
	}
	index := map[string]int{}
	for _, p := range doc.Packages {
		it := Item{Ref: p.ID, Name: p.Name, Version: p.Version, Type: strings.ToLower(p.Purpose),
			Supplier: spdxValue(p.Supplier)}
		if _, who, ok := strings.Cut(it.Supplier, ":"); ok {
			it.Supplier = strings.TrimSpace(who)
		}
		if l := spdxValue(p.LicenseConcluded); l != "" {
			it.Licences = []string{l}
		} else if l := spdxValue(p.LicenseDeclared); l != "" {
			it.Licences = []string{l}
		}
		for _, h := range p.Checksums {
			it.Hashes = append(it.Hashes, Hash{Alg: h.Algorithm, Value: h.Value})
		}
		for _, ref := range p.ExternalRefs {
			if ref.Type == "purl" && it.Purl == "" {
				it.Purl = ref.Locator
			}
		}
		index[p.ID] = len(c.Components)
		c.Components = append(c.Components, it)
	}
	described := doc.Describes
	for _, r := range doc.Relationships {
		element, related := r.Element, r.Related
		switch r.Type {
		case "DESCRIBES":
			if element == "SPDXRef-DOCUMENT" {
				described = append(described, related)
			}
			continue
		case "DEPENDS_ON", "CONTAINS", "DEV_DEPENDENCY_OF", "BUILD_DEPENDENCY_OF", "RUNTIME_DEPENDENCY_OF":
			// The first names what holds or needs the second, the "…_OF" ones the other way.
			if strings.HasSuffix(r.Type, "_OF") {
				element, related = related, element
			}
		case "DEPENDENCY_OF", "CONTAINED_BY":
			element, related = related, element
		default:
			continue
		}
		if i, ok := index[element]; ok {
			if _, known := index[related]; known {
				c.Components[i].DependsOn = append(c.Components[i].DependsOn, related)
			}
		}
	}
	for _, id := range described {
		if i, ok := index[id]; ok {
			c.Root, c.Name, c.Version = id, c.Components[i].Name, c.Components[i].Version
			break
		}
	}
	if c.Name == "" {
		c.Name = doc.Name
	}
	return c, nil
}

// spdxValue is a field's value, empty for SPDX's "nothing said": NOASSERTION, NONE.
func spdxValue(s string) string {
	s = strings.TrimSpace(s)
	if s == "NOASSERTION" || s == "NONE" {
		return ""
	}
	return s
}
