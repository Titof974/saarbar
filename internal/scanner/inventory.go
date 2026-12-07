package scanner

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/canarytech-io/saarbar/internal/store"
)

// The subset of the output the inventory reads: every package, whether or not it carries
// vulnerabilities.
type inventoryOutput struct {
	Results []struct {
		Source struct {
			Path string `json:"path"`
		} `json:"source"`
		Packages []struct {
			Package struct {
				Name      string `json:"name"`
				Version   string `json:"version"`
				Ecosystem string `json:"ecosystem"`
			} `json:"package"`
			DependencyGroups []string `json:"dependency_groups"`
			// Licenses are listed when the scan was asked for them, --licenses.
			Licenses []string `json:"licenses"`
		} `json:"packages"`
	} `json:"results"`
}

// Inventory returns every package the scanner output lists, once per lockfile, ordered by
// ecosystem, name, version and lockfile.  The scanner may list a package of one lockfile
// under two results, the lockfile's own and the dependencies it resolved; the two are one
// package, in every dependency group either places it.
//
// relTo is stripped from the reported lockfile paths, as Parse does.
func Inventory(raw []byte, relTo string) ([]store.Package, error) {
	var out inventoryOutput
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("parsing scanner output: %w", err)
	}
	type key struct{ ecosystem, name, version, source string }
	seen := map[key]int{}
	var packages []store.Package
	for _, res := range out.Results {
		source := relativize(res.Source.Path, relTo)
		for _, p := range res.Packages {
			k := key{p.Package.Ecosystem, p.Package.Name, p.Package.Version, source}
			i, ok := seen[k]
			if !ok {
				i = len(packages)
				seen[k] = i
				packages = append(packages, store.Package{
					Ecosystem:  p.Package.Ecosystem,
					Name:       p.Package.Name,
					Version:    p.Package.Version,
					SourcePath: source,
				})
			}
			for _, g := range p.DependencyGroups {
				if !slices.Contains(packages[i].Groups, g) {
					packages[i].Groups = append(packages[i].Groups, g)
				}
			}
			// UNKNOWN is deps.dev's word for having none to give, which is no licence.
			for _, l := range p.Licenses {
				if l != "" && l != "UNKNOWN" && !slices.Contains(packages[i].Licenses, l) {
					packages[i].Licenses = append(packages[i].Licenses, l)
				}
			}
		}
	}
	for i := range packages {
		slices.Sort(packages[i].Groups)
	}
	slices.SortFunc(packages, func(a, b store.Package) int {
		for _, c := range []int{
			strings.Compare(a.Ecosystem, b.Ecosystem),
			strings.Compare(a.Name, b.Name),
			strings.Compare(a.Version, b.Version),
			strings.Compare(a.SourcePath, b.SourcePath),
		} {
			if c != 0 {
				return c
			}
		}
		return 0
	})
	return packages, nil
}

// withoutCleanPackages drops from the scanner output the packages that carry no
// vulnerability, and the results left with none.  What remains is what the scanner prints
// without --all-packages, which keeps the output stored with every check from growing with
// the size of the dependency tree; the inventory holds the rest.  Every other field is
// kept as the scanner wrote it.
func withoutCleanPackages(raw []byte) ([]byte, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parsing scanner output: %w", err)
	}
	encoded, ok := doc["results"]
	if !ok {
		return raw, nil
	}
	var results []map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &results); err != nil {
		return nil, fmt.Errorf("parsing scanner output: %w", err)
	}
	kept := []map[string]json.RawMessage{}
	for _, res := range results {
		var packages []map[string]json.RawMessage
		if p, ok := res["packages"]; ok {
			if err := json.Unmarshal(p, &packages); err != nil {
				return nil, fmt.Errorf("parsing scanner output: %w", err)
			}
		}
		vulnerable := []map[string]json.RawMessage{}
		for _, p := range packages {
			var vulns []json.RawMessage
			if v, ok := p["vulnerabilities"]; ok {
				if err := json.Unmarshal(v, &vulns); err != nil {
					return nil, fmt.Errorf("parsing scanner output: %w", err)
				}
			}
			if len(vulns) > 0 {
				vulnerable = append(vulnerable, p)
			}
		}
		if len(vulnerable) == 0 {
			continue
		}
		b, err := json.Marshal(vulnerable)
		if err != nil {
			return nil, err
		}
		res["packages"] = b
		kept = append(kept, res)
	}
	b, err := json.Marshal(kept)
	if err != nil {
		return nil, err
	}
	doc["results"] = b
	return json.Marshal(doc)
}
