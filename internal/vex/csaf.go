package vex

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// The parts of a CSAF 2.0 VEX document read: its publisher and date, its product tree,
// whose products name packages by purl, and each vulnerability's status of each product.
type csafDocument struct {
	Document struct {
		Category  string `json:"category"`
		Publisher struct {
			Name      string `json:"name"`
			Namespace string `json:"namespace"`
		} `json:"publisher"`
		Tracking struct {
			CurrentReleaseDate string `json:"current_release_date"`
		} `json:"tracking"`
	} `json:"document"`
	ProductTree struct {
		Branches         []csafBranch   `json:"branches"`
		FullProductNames []csafProduct  `json:"full_product_names"`
		Relationships    []csafRelation `json:"relationships"`
	} `json:"product_tree"`
	Vulnerabilities []struct {
		CVE string `json:"cve"`
		IDs []struct {
			Text string `json:"text"`
		} `json:"ids"`
		ProductStatus map[string][]string `json:"product_status"`
		Flags         []struct {
			Label      string   `json:"label"`
			ProductIDs []string `json:"product_ids"`
		} `json:"flags"`
		Threats []struct {
			Category   string   `json:"category"`
			Details    string   `json:"details"`
			ProductIDs []string `json:"product_ids"`
		} `json:"threats"`
		Remediations []struct {
			Category   string   `json:"category"`
			Details    string   `json:"details"`
			ProductIDs []string `json:"product_ids"`
		} `json:"remediations"`
	} `json:"vulnerabilities"`
}

type csafProduct struct {
	ProductID string `json:"product_id"`
	Name      string `json:"name"`
	Helper    struct {
		Purl string `json:"purl"`
	} `json:"product_identification_helper"`
}

type csafBranch struct {
	Product  *csafProduct `json:"product"`
	Branches []csafBranch `json:"branches"`
}

type csafRelation struct {
	// A component that is part of a product: the statement is about the component in it.
	ProductReference string      `json:"product_reference"`
	FullProductName  csafProduct `json:"full_product_name"`
}

// csafStatuses maps CSAF's product status groups to OpenVEX's statuses.
var csafStatuses = map[string]string{
	"known_not_affected": NotAffected,
	"fixed":              Fixed, "first_fixed": Fixed,
	"known_affected": Affected, "first_affected": Affected, "last_affected": Affected,
	"under_investigation": UnderInvestigation,
}

// IsCSAF reports whether a JSON document is a CSAF one.
func IsCSAF(body []byte) bool {
	var probe struct {
		Document *struct {
			CSAFVersion string `json:"csaf_version"`
			Category    string `json:"category"`
		} `json:"document"`
	}
	return json.Unmarshal(body, &probe) == nil && probe.Document != nil &&
		(probe.Document.CSAFVersion != "" || strings.HasPrefix(probe.Document.Category, "csaf_"))
}

// parseCSAF reads the statements a CSAF document makes: one per vulnerability, status and
// product, the product named by its purl.  A product with none names no package this
// server can compare, and covers none.
func parseCSAF(body []byte, file string) ([]parsed, error) {
	var doc csafDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	issuer := doc.Document.Publisher.Name
	purls := map[string]string{}
	var walk func([]csafBranch)
	walk = func(bs []csafBranch) {
		for _, b := range bs {
			if p := b.Product; p != nil && p.ProductID != "" {
				purls[p.ProductID] = p.Helper.Purl
			}
			walk(b.Branches)
		}
	}
	walk(doc.ProductTree.Branches)
	for _, p := range doc.ProductTree.FullProductNames {
		purls[p.ProductID] = p.Helper.Purl
	}
	for _, r := range doc.ProductTree.Relationships {
		purl := r.FullProductName.Helper.Purl
		if purl == "" {
			purl = purls[r.ProductReference]
		}
		purls[r.FullProductName.ProductID] = purl
	}
	productByID := func(id string) product {
		if purl := purls[id]; purl != "" {
			return productOf(purl)
		}
		return product{none: true}
	}
	var out []parsed
	for i, v := range doc.Vulnerabilities {
		names := []string{v.CVE}
		for _, id := range v.IDs {
			names = append(names, id.Text)
		}
		if len(upper(names...)) == 0 {
			return nil, fmt.Errorf("vulnerability %d names no identifier", i+1)
		}
		notes := func(id string) string {
			var parts []string
			for _, f := range v.Flags {
				if slices.Contains(f.ProductIDs, id) {
					parts = append(parts, strings.ReplaceAll(f.Label, "_", " "))
				}
			}
			for _, t := range v.Threats {
				if t.Category == "impact" && slices.Contains(t.ProductIDs, id) {
					parts = append(parts, strings.TrimSpace(t.Details))
				}
			}
			for _, r := range v.Remediations {
				if slices.Contains(r.ProductIDs, id) && r.Details != "" {
					parts = append(parts, r.Category+": "+strings.TrimSpace(r.Details))
				}
			}
			return strings.Join(parts, ": ")
		}
		for group, ids := range v.ProductStatus {
			status, ok := csafStatuses[group]
			if !ok {
				continue // recommended, known_affected's kin the server does not compare
			}
			for _, id := range ids {
				out = append(out, parsed{names: upper(names...), products: []product{productByID(id)},
					Statement: Statement{Status: status, File: file, Issuer: issuer,
						Timestamp: doc.Document.Tracking.CurrentReleaseDate, Note: notes(id)}})
			}
		}
	}
	return out, nil
}
