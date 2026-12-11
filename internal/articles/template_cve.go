package articles

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/canarytech-io/saarbar/internal/store"
)

var (
	cveNamed = regexp.MustCompile(`\bCVE-(\d{4})-(\d{4,})\b`)
	// newCVEs is the line of a commit of the CVE program's list naming the records it adds;
	// those it updates are on another, and were read when they were new.
	newCVEs = regexp.MustCompile(`(?m)\bnew CVEs?:[^\n]*`)
)

// registries are the ecosystems of the registries a CVE record's collection address names.
var registries = []struct{ host, ecosystem string }{
	{"npmjs", "npm"}, {"pypi.org", "PyPI"}, {"maven", "Maven"}, {"pkg.go.dev", "Go"}, {"proxy.golang.org", "Go"},
	{"crates.io", "crates.io"}, {"rubygems.org", "RubyGems"}, {"packagist.org", "Packagist"}, {"nuget.org", "NuGet"},
	{"hex.pm", "Hex"}, {"pub.dev", "Pub"}, {"hackage.haskell.org", "Hackage"}, {"cran.r-project.org", "CRAN"},
}

// cveRecord is what a template reads of a record in the CVE program's format, 5.
type cveRecord struct {
	Metadata struct {
		ID string `json:"cveId"`
	} `json:"cveMetadata"`
	Containers struct {
		CNA struct {
			Title        string `json:"title"`
			Descriptions []struct {
				Lang  string `json:"lang"`
				Value string `json:"value"`
			} `json:"descriptions"`
			Affected []cveAffected `json:"affected"`
			Metrics  []cveMetric   `json:"metrics"`
		} `json:"cna"`
		ADP []struct {
			Metrics []cveMetric `json:"metrics"`
		} `json:"adp"`
	} `json:"containers"`
}

type cveAffected struct {
	Vendor        string       `json:"vendor"`
	Product       string       `json:"product"`
	PackageName   string       `json:"packageName"`
	CollectionURL string       `json:"collectionURL"`
	Versions      []cveVersion `json:"versions"`
}

// cveVersion is a version, or a span of them, a CVE record says is affected or not.
type cveVersion struct {
	Version         string `json:"version"`
	Status          string `json:"status"`
	LessThan        string `json:"lessThan"`
	LessThanOrEqual string `json:"lessThanOrEqual"`
}

type cveScore struct {
	BaseScore    float64 `json:"baseScore"`
	BaseSeverity string  `json:"baseSeverity"`
}

type cveMetric struct {
	V40   *cveScore `json:"cvssV4_0"`
	V31   *cveScore `json:"cvssV3_1"`
	V30   *cveScore `json:"cvssV3_0"`
	Other *struct {
		Type string `json:"type"`
	} `json:"other"`
}

// readCVE reads the CVE records an item names: the one a title names, as cvefeed's do, or
// those a commit of the CVE program's list adds.
func readCVE(ctx context.Context, r records, item Item) (store.Extraction, error) {
	var ids []string
	if id := cveNamed.FindString(item.Title); id != "" {
		ids = []string{id}
	} else if line := newCVEs.FindString(item.Text); line != "" {
		ids = addUnique(ids, cveNamed.FindAllString(line, -1)...)
	} else if id := firstMatch(cveNamed, item.GUID, item.URL); id != "" {
		ids = []string{id}
	}
	if len(ids) == 0 {
		return store.Extraction{}, errNoRecord
	}
	e := store.Extraction{Vulnerability: true, Severity: store.SeverityUnknown}
	for i, id := range ids {
		if i == maxRecords {
			e.IDs = addUnique(e.IDs, ids[i:]...)
			break
		}
		body, err := r.get(ctx, at(r.CVE, cveAddress)+"/"+cvePath(id))
		if err != nil {
			return store.Extraction{}, fmt.Errorf("reading %s from the CVE list: %w", id, err)
		}
		var rec cveRecord
		if err := json.Unmarshal(body, &rec); err != nil {
			return store.Extraction{}, fmt.Errorf("reading %s from the CVE list: %w", id, err)
		}
		merge(&e, rec.extraction(id))
	}
	return e, nil
}

// cvePath is where the CVE program's list keeps a record: CVE-2026-149822 under
// cves/2026/149xxx.
func cvePath(id string) string {
	m := cveNamed.FindStringSubmatch(id)
	n, _ := strconv.Atoi(m[2])
	return fmt.Sprintf("cves/%s/%dxxx/%s.json", m[1], n/1000, id)
}

// extraction is what a CVE record reports.
func (rec cveRecord) extraction(id string) store.Extraction {
	cna := rec.Containers.CNA
	e := store.Extraction{Vulnerability: true, IDs: []string{cmp.Or(rec.Metadata.ID, id)}, Severity: store.SeverityUnknown}
	for _, d := range cna.Descriptions {
		if strings.HasPrefix(d.Lang, "en") {
			e.Summary = summaryOf(d.Value)
			break
		}
	}
	e.Summary = cmp.Or(e.Summary, cna.Title)
	metrics := cna.Metrics
	for _, adp := range rec.Containers.ADP {
		metrics = append(metrics, adp.Metrics...)
	}
	for _, m := range metrics {
		for _, s := range []*cveScore{m.V40, m.V31, m.V30} {
			if s != nil {
				e.Severity = worse(e.Severity, worse(severityOfScore(s.BaseScore), severityOf(s.BaseSeverity)))
			}
		}
		// CISA's container says so when the flaw is in its catalogue of those exploited.
		if m.Other != nil && strings.EqualFold(m.Other.Type, "kev") {
			e.Exploited = true
		}
	}
	for _, a := range cna.Affected {
		e.Vendor = cmp.Or(e.Vendor, a.Vendor)
		if ecosystem := registryOf(a.CollectionURL); ecosystem != "" && a.PackageName != "" {
			e.Packages = append(e.Packages, a.packages(ecosystem)...)
			continue
		}
		e.Products = addUnique(e.Products, a.products()...)
	}
	e.Affects = store.AffectsProduct
	if len(e.Packages) > 0 {
		e.Affects = store.AffectsPackage
	}
	return e
}

// registryOf is the ecosystem of the registry an address names, empty for none known.
func registryOf(address string) string {
	for _, r := range registries {
		if strings.Contains(strings.ToLower(address), r.host) {
			return r.ecosystem
		}
	}
	return ""
}

// unstated are the versions a record writes for none in particular.
func unstated(v string) bool {
	return v == "" || v == "0" || v == "*" || strings.EqualFold(v, "n/a") || strings.EqualFold(v, "unspecified")
}

// packages are the affected spans of a package a registry publishes.
func (a cveAffected) packages(ecosystem string) []store.ArticlePackage {
	var out []store.ArticlePackage
	var listed []string
	for _, v := range a.Versions {
		if v.Status != "affected" {
			continue
		}
		p := store.ArticlePackage{Ecosystem: ecosystem, Name: a.PackageName, Fixed: v.LessThan, LastAffected: v.LessThanOrEqual}
		if !unstated(v.Version) {
			p.Introduced = v.Version
		}
		if p.Fixed == "" && p.LastAffected == "" {
			// A version affected alone, not the start of a span.
			listed = addUnique(listed, p.Introduced)
			continue
		}
		out = append(out, p)
	}
	if len(listed) > 0 || len(out) == 0 {
		out = append(out, store.ArticlePackage{Ecosystem: ecosystem, Name: a.PackageName, Versions: listed})
	}
	return out
}

// products are what is affected that no registry publishes, as "OpenNMS Meridian 2024.1.0
// before 2024.3.16".
func (a cveAffected) products() []string {
	name := strings.TrimSpace(a.Vendor + " " + cmp.Or(a.Product, a.PackageName))
	if unstated(a.Product) && unstated(a.PackageName) {
		return nil
	}
	var out []string
	for _, v := range a.Versions {
		if v.Status != "affected" {
			continue
		}
		span := ""
		switch {
		case v.LessThan != "" && !unstated(v.Version):
			span = v.Version + " before " + v.LessThan
		case v.LessThan != "":
			span = "before " + v.LessThan
		case v.LessThanOrEqual != "" && !unstated(v.Version):
			span = v.Version + " through " + v.LessThanOrEqual
		case v.LessThanOrEqual != "":
			span = "through " + v.LessThanOrEqual
		case !unstated(v.Version):
			span = v.Version
		}
		out = append(out, strings.TrimSpace(name+" "+span))
	}
	if len(out) == 0 {
		out = []string{name}
	}
	return out
}
