package articles

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/canarytech-io/saarbar/internal/store"
)

// osvNamed are the identifiers of the advisories OSV publishes that a feed's item names:
// Debian's security and long-term advisories, and GitHub's.
var osvNamed = regexp.MustCompile(`\b(DSA-\d+-\d+|DLA-\d+-\d+|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3})\b`)

// maxRecords bounds the records one item is read from: a commit publishing advisories
// names a few, a bulletin of the CVE program now and then hundreds.
const maxRecords = 20

// osvRecord is what a template reads of an OSV entry.
type osvRecord struct {
	ID       string   `json:"id"`
	Summary  string   `json:"summary"`
	Details  string   `json:"details"`
	Aliases  []string `json:"aliases"`
	Upstream []string `json:"upstream"`
	Affected []struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		Ranges []struct {
			Type   string              `json:"type"`
			Events []map[string]string `json:"events"`
		} `json:"ranges"`
		Versions []string `json:"versions"`
	} `json:"affected"`
	DatabaseSpecific struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
}

// readOSV reads the OSV entries of the advisories an item names.
func readOSV(ctx context.Context, r records, item Item) (store.Extraction, error) {
	var ids []string
	for _, text := range []string{item.Title, item.GUID, item.URL, item.Text} {
		ids = addUnique(ids, osvNamed.FindAllString(text, -1)...)
	}
	if len(ids) == 0 {
		return store.Extraction{}, errNoRecord
	}
	e := store.Extraction{Vulnerability: true, Severity: store.SeverityUnknown}
	for i, id := range ids {
		if i == maxRecords {
			// The rest are named, not read.
			e.IDs = addUnique(e.IDs, ids[i:]...)
			break
		}
		body, err := r.get(ctx, at(r.OSV, osvAddress)+"/v1/vulns/"+url.PathEscape(id))
		if err != nil {
			return store.Extraction{}, fmt.Errorf("reading %s from OSV: %w", id, err)
		}
		var rec osvRecord
		if err := json.Unmarshal(body, &rec); err != nil {
			return store.Extraction{}, fmt.Errorf("reading %s from OSV: %w", id, err)
		}
		merge(&e, rec.extraction())
	}
	return e, nil
}

// extraction is what an OSV entry reports.
func (rec osvRecord) extraction() store.Extraction {
	e := store.Extraction{Vulnerability: true, Severity: severityOf(rec.DatabaseSpecific.Severity),
		Summary: cmp.Or(summaryOf(rec.Summary), summaryOf(rec.Details))}
	e.IDs = addUnique(e.IDs, rec.ID)
	e.IDs = addUnique(e.IDs, rec.Aliases...)
	for _, u := range rec.Upstream {
		// Debian names its own records of each CVE beside the CVE, which says no more.
		if !strings.HasPrefix(u, "DEBIAN-") {
			e.IDs = addUnique(e.IDs, u)
		}
	}
	// The matcher tells a distribution's releases apart no more than its name: a package
	// fixed in several releases, each its own way, is given no versions, which leaves its
	// match undetermined rather than wrong.
	releases := map[string]map[string]bool{}
	for _, a := range rec.Affected {
		ecosystem, _, _ := strings.Cut(a.Package.Ecosystem, ":")
		key := ecosystem + "\x00" + a.Package.Name
		if releases[key] == nil {
			releases[key] = map[string]bool{}
		}
		releases[key][a.Package.Ecosystem] = true
	}
	for _, a := range rec.Affected {
		ecosystem, _, _ := strings.Cut(a.Package.Ecosystem, ":")
		if a.Package.Name == "" {
			continue
		}
		if len(releases[ecosystem+"\x00"+a.Package.Name]) > 1 {
			bare := store.ArticlePackage{Ecosystem: ecosystem, Name: a.Package.Name}
			if !containsPackage(e.Packages, bare) {
				e.Packages = append(e.Packages, bare)
			}
			continue
		}
		added := false
		for _, rg := range a.Ranges {
			if rg.Type == "GIT" {
				continue
			}
			for _, p := range spans(rg.Events) {
				p.Ecosystem, p.Name = ecosystem, a.Package.Name
				e.Packages = append(e.Packages, p)
				added = true
			}
		}
		if !added {
			e.Packages = append(e.Packages, store.ArticlePackage{Ecosystem: ecosystem, Name: a.Package.Name,
				Versions: a.Versions})
		}
	}
	if len(e.Packages) > 0 {
		e.Affects = store.AffectsPackage
	}
	return e
}

// spans are the affected spans of a range's events, in order: each introduced version up to
// the fix or the last affected version that follows it.  "0", every version, introduces
// nothing worth saying.
func spans(events []map[string]string) []store.ArticlePackage {
	var out []store.ArticlePackage
	var open *store.ArticlePackage
	for _, ev := range events {
		switch {
		case ev["introduced"] != "":
			if open != nil {
				out = append(out, *open)
			}
			open = &store.ArticlePackage{}
			if v := ev["introduced"]; v != "0" {
				open.Introduced = v
			}
		case ev["fixed"] != "" || ev["last_affected"] != "":
			if open == nil {
				open = &store.ArticlePackage{}
			}
			open.Fixed, open.LastAffected = ev["fixed"], ev["last_affected"]
			out = append(out, *open)
			open = nil
		}
	}
	if open != nil {
		out = append(out, *open)
	}
	return out
}

// merge adds what one record reports to what the others of the item did: every identifier,
// package and product, the worst severity, and the first summary and vendor.
func merge(into *store.Extraction, e store.Extraction) {
	into.IDs = addUnique(into.IDs, e.IDs...)
	into.Products = addUnique(into.Products, e.Products...)
	into.Packages = append(into.Packages, e.Packages...)
	into.Severity = worse(cmp.Or(into.Severity, store.SeverityUnknown), cmp.Or(e.Severity, store.SeverityUnknown))
	into.Summary = cmp.Or(into.Summary, e.Summary)
	into.Vendor = cmp.Or(into.Vendor, e.Vendor)
	into.Exploited = into.Exploited || e.Exploited
	if into.Affects != store.AffectsPackage {
		into.Affects = cmp.Or(e.Affects, into.Affects)
	}
}
