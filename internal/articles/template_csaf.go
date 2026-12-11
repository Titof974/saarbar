package articles

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/canarytech-io/saarbar/internal/store"
)

var (
	// rhsaNamed is a Red Hat advisory, RHSA-2026:112930.
	rhsaNamed = regexp.MustCompile(`\bRHSA-(\d{4}):(\d+)\b`)
	// icsaNamed is a CISA ICS advisory, icsa-26-232-01, or a medical one, icsma-.
	icsaNamed = regexp.MustCompile(`(?i)\bicsm?a-(\d{2})-\d{3}-\d{2}\b`)
	// rpmName is a package of a Red Hat product, name-epoch:version-release.arch.
	rpmName = regexp.MustCompile(`^(.+)-(\d+:[^-]+-[^-]+)\.([A-Za-z0-9_]+)$`)
)

// csafDocument is what a template reads of a CSAF 2.0 advisory.
type csafDocument struct {
	Document struct {
		Title     string `json:"title"`
		Aggregate struct {
			Text string `json:"text"`
		} `json:"aggregate_severity"`
		Notes []struct {
			Category string `json:"category"`
			Text     string `json:"text"`
		} `json:"notes"`
		Tracking struct {
			ID string `json:"id"`
		} `json:"tracking"`
	} `json:"document"`
	ProductTree struct {
		Branches []csafBranch `json:"branches"`
	} `json:"product_tree"`
	Vulnerabilities []struct {
		CVE    string `json:"cve"`
		Scores []struct {
			V3 *cveScore `json:"cvss_v3"`
			V4 *cveScore `json:"cvss_v4"`
		} `json:"scores"`
		Threats []struct {
			Category string `json:"category"`
			Details  string `json:"details"`
		} `json:"threats"`
		ProductStatus struct {
			Fixed         []string `json:"fixed"`
			KnownAffected []string `json:"known_affected"`
		} `json:"product_status"`
		Notes []struct {
			Category string `json:"category"`
			Text     string `json:"text"`
		} `json:"notes"`
	} `json:"vulnerabilities"`
}

type csafBranch struct {
	Category string       `json:"category"`
	Name     string       `json:"name"`
	Branches []csafBranch `json:"branches"`
}

// readRedHat reads a Red Hat advisory from its CSAF document.
func readRedHat(ctx context.Context, r records, item Item) (store.Extraction, error) {
	m := rhsaNamed.FindStringSubmatch(item.Title + " " + item.URL + " " + item.GUID)
	if m == nil {
		return store.Extraction{}, errNoRecord
	}
	doc, err := readCSAF(ctx, r, fmt.Sprintf("%s/%s/rhsa-%s_%s.json", at(r.RedHat, redHatAddress), m[1], m[1], m[2]))
	if err != nil {
		return store.Extraction{}, fmt.Errorf("reading %s: %w", m[0], err)
	}
	e := doc.extraction()
	e.IDs = append([]string{m[0]}, e.IDs...)
	// The packages fixed are its sources' packages: one for each, every architecture's
	// builds of it being the same fix.
	for _, v := range doc.Vulnerabilities {
		for _, id := range v.ProductStatus.Fixed {
			_, pkg, _ := strings.Cut(id, ":")
			p := rpmName.FindStringSubmatch(pkg)
			if p == nil || p[3] != "src" {
				continue
			}
			fixed := store.ArticlePackage{Ecosystem: "Red Hat", Name: p[1], Fixed: p[2]}
			if !containsPackage(e.Packages, fixed) {
				e.Packages = append(e.Packages, fixed)
			}
		}
	}
	e.Packages = oneFixEach(e.Packages)
	if len(e.Packages) > 0 {
		e.Affects = store.AffectsPackage
	}
	return e, nil
}

// oneFixEach keeps a package fixed in several streams, each its own way, once and with no
// fix: the matcher tells the streams apart no more than the distribution's name, and a
// match left undetermined is better than one compared with another stream's fix.
func oneFixEach(packages []store.ArticlePackage) []store.ArticlePackage {
	fixes := map[string]int{}
	for _, p := range packages {
		fixes[p.Ecosystem+"\x00"+p.Name]++
	}
	var out []store.ArticlePackage
	for _, p := range packages {
		if fixes[p.Ecosystem+"\x00"+p.Name] > 1 {
			p = store.ArticlePackage{Ecosystem: p.Ecosystem, Name: p.Name}
			if containsPackage(out, p) {
				continue
			}
		}
		out = append(out, p)
	}
	return out
}

// readCISA reads a CISA ICS advisory from its CSAF document, which CISA publishes beside
// the page.
func readCISA(ctx context.Context, r records, item Item) (store.Extraction, error) {
	id := strings.ToLower(firstMatch(icsaNamed, item.URL, item.GUID, item.Title))
	if id == "" {
		return store.Extraction{}, errNoRecord
	}
	year := "20" + icsaNamed.FindStringSubmatch(id)[1]
	doc, err := readCSAF(ctx, r, fmt.Sprintf("%s/%s/%s.json", at(r.CISA, cisaAddress), year, id))
	if err != nil {
		return store.Extraction{}, fmt.Errorf("reading %s: %w", strings.ToUpper(id), err)
	}
	e := doc.extraction()
	e.IDs = append([]string{strings.ToUpper(id)}, e.IDs...)
	return e, nil
}

func readCSAF(ctx context.Context, r records, address string) (csafDocument, error) {
	var doc csafDocument
	body, err := r.get(ctx, address)
	if err != nil {
		return doc, err
	}
	return doc, json.Unmarshal(body, &doc)
}

// extraction is what a CSAF advisory reports: its CVEs, its worst severity, its summary,
// and the products of its tree, by vendor.
func (doc csafDocument) extraction() store.Extraction {
	e := store.Extraction{Vulnerability: true, Affects: store.AffectsProduct,
		Severity: severityOf(doc.Document.Aggregate.Text)}
	for _, n := range doc.Document.Notes {
		if n.Category == "summary" {
			e.Summary = summaryOf(n.Text)
			break
		}
	}
	for _, v := range doc.Vulnerabilities {
		e.IDs = addUnique(e.IDs, v.CVE)
		for _, s := range v.Scores {
			for _, score := range []*cveScore{s.V4, s.V3} {
				if score != nil {
					e.Severity = worse(e.Severity, worse(severityOfScore(score.BaseScore), severityOf(score.BaseSeverity)))
				}
			}
		}
		for _, t := range v.Threats {
			if t.Category == "impact" {
				e.Severity = worse(e.Severity, severityOf(t.Details))
			}
			if t.Category == "exploit_status" && strings.Contains(strings.ToLower(t.Details), "exploited") {
				e.Exploited = true
			}
		}
		if e.Summary == "" {
			for _, n := range v.Notes {
				if n.Category == "summary" || n.Category == "description" {
					e.Summary = summaryOf(n.Text)
					break
				}
			}
		}
	}
	e.Summary = cmp.Or(e.Summary, doc.Document.Title)
	walkProducts(doc.ProductTree.Branches, "", "", &e)
	return e
}

// walkProducts names the products of a CSAF tree, with the version a branch under it gives,
// and the first vendor.
func walkProducts(branches []csafBranch, vendor, product string, e *store.Extraction) {
	for _, b := range branches {
		switch b.Category {
		case "vendor":
			e.Vendor = cmp.Or(e.Vendor, b.Name)
			walkProducts(b.Branches, b.Name, product, e)
		case "product_name":
			if len(b.Branches) == 0 && len(e.Products) < maxProducts {
				e.Products = addUnique(e.Products, b.Name)
			}
			walkProducts(b.Branches, vendor, b.Name, e)
		case "product_version", "product_version_range":
			// A Red Hat tree lists every build of every package here, which its packages
			// say better; another tree, a product's versions.
			if product != "" && !rpmName.MatchString(b.Name) && len(e.Products) < maxProducts {
				e.Products = addUnique(e.Products, product+" "+b.Name)
			}
		default:
			walkProducts(b.Branches, vendor, product, e)
		}
	}
}

// containsPackage reports whether a package is listed with the same fix already.
func containsPackage(list []store.ArticlePackage, p store.ArticlePackage) bool {
	for _, q := range list {
		if q.Ecosystem == p.Ecosystem && q.Name == p.Name && q.Fixed == p.Fixed {
			return true
		}
	}
	return false
}
