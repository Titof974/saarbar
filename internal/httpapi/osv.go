package httpapi

import (
	"archive/zip"
	"cmp"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/canarytech-io/saarbar/internal/store"
)

// osvPrefix begins the id of every record the server exports, so that a record of its
// never stands for the database's own record of the same flaw: what it says was read by a
// model in prose, not published by those who maintain the package.
const osvPrefix = "SAARBAR-"

var errNoRecord = errors.New("no vulnerability the articles report has that id")

// OSV is a vulnerability the articles report, in the OSV schema
// (https://ossf.github.io/osv-schema/), for osv-scanner and the tools that read it.
type OSV struct {
	SchemaVersion string        `json:"schema_version"`
	ID            string        `json:"id"`
	Modified      string        `json:"modified"`
	Published     string        `json:"published"`
	Aliases       []string      `json:"aliases,omitempty"`
	Summary       string        `json:"summary,omitempty"`
	Affected      []OSVAffected `json:"affected,omitempty"`
	References    []OSVRef      `json:"references,omitempty"`
	// DatabaseSpecific says what OSV has no field for: that a model read it in prose and no
	// database confirms it, the worst severity the articles give, how many independent
	// accounts there are, whether CISA lists it exploited or an article says it is, and
	// the products it is in when they are not packages, which OSV's affected cannot name.
	DatabaseSpecific OSVSpecific `json:"database_specific"`
}

// OSVAffected is a package a record affects, by ranges of versions or a list of them.
type OSVAffected struct {
	Package  OSVPackage `json:"package"`
	Ranges   []OSVRange `json:"ranges,omitempty"`
	Versions []string   `json:"versions,omitempty"`
}

// OSVPackage names a package in its ecosystem.
type OSVPackage struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
}

// OSVRange is a range of an ecosystem's versions, by its events.
type OSVRange struct {
	Type   string     `json:"type"`
	Events []OSVEvent `json:"events"`
}

// OSVEvent is where a range begins or ends: one field set.
type OSVEvent struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
}

// OSVRef is an address telling of the vulnerability.
type OSVRef struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

// OSVSpecific is the server's own part of a record.
type OSVSpecific struct {
	Source      string  `json:"source"`
	Unconfirmed bool    `json:"unconfirmed"`
	Severity    string  `json:"severity"`
	Lineages    int     `json:"lineages"`
	Exploited   bool    `json:"exploited,omitempty"`
	EPSS        float64 `json:"epss,omitempty"`
	// ExploitedReported is set when an article says it is exploited.
	ExploitedReported bool     `json:"exploited_reported,omitempty"`
	Products          []string `json:"products,omitempty"`
}

// osvRecord makes the record of one group of articles.  It is named by the CVE, or the
// identifier a database gives, its articles give, else by its earliest article.
func osvRecord(group []*store.Article) OSV {
	// The earliest article first, so that a record says the same whatever order the
	// articles were read in.
	group = slices.SortedFunc(slices.Values(group), func(a, b *store.Article) int { return cmp.Compare(a.ID, b.ID) })
	v := weekVulnerability(group, nil)
	o := OSV{SchemaVersion: "1.6.0", Summary: v.Summary, Published: v.Reported, Modified: v.Found,
		DatabaseSpecific: OSVSpecific{Source: "saarbar", Unconfirmed: true, Severity: v.Severity,
			Lineages: v.Lineages, Exploited: v.Exploited, EPSS: v.EPSS,
			ExploitedReported: v.ExploitedReported, Products: v.Products}}
	o.ID = osvPrefix + "ARTICLE-" + strconv.FormatInt(group[0].ID, 10)
	if len(v.IDs) > 0 {
		o.ID, o.Aliases = osvPrefix+v.IDs[0], v.IDs
	}
	affected := map[OSVPackage]*OSVAffected{}
	var order []OSVPackage
	for _, a := range group {
		// The record changes when an article of it is seen later.
		o.Modified = max(o.Modified, a.SeenAt)
		if a.URL != "" && !slices.ContainsFunc(o.References, func(r OSVRef) bool { return r.URL == a.URL }) {
			o.References = append(o.References, OSVRef{Type: "ARTICLE", URL: a.URL})
		}
		for _, p := range a.Packages {
			key := OSVPackage{Ecosystem: p.Ecosystem, Name: strings.TrimSpace(p.Name)}
			// OSV names a package in its ecosystem; one the article leaves unclear is no
			// package a scanner could match.
			if key.Ecosystem == "" || key.Name == "" {
				continue
			}
			af, ok := affected[key]
			if !ok {
				af = &OSVAffected{Package: key}
				affected[key] = af
				order = append(order, key)
			}
			if r, ok := osvRange(p); ok && !slices.ContainsFunc(af.Ranges, func(x OSVRange) bool { return slices.Equal(x.Events, r.Events) }) {
				af.Ranges = append(af.Ranges, r)
			}
			for _, version := range p.Versions {
				if version != "" && !slices.Contains(af.Versions, version) {
					af.Versions = append(af.Versions, version)
				}
			}
		}
	}
	for _, key := range order {
		o.Affected = append(o.Affected, *affected[key])
	}
	return o
}

// osvRange is the range of versions an article gives a package: from the version it was
// introduced in, the first unless given, to the one that fixes it or the last affected.
// An article giving neither end gives no range.
func osvRange(p store.ArticlePackage) (OSVRange, bool) {
	end := OSVEvent{Fixed: p.Fixed}
	if p.Fixed == "" {
		end = OSVEvent{LastAffected: p.LastAffected}
	}
	if end == (OSVEvent{}) && p.Introduced == "" {
		return OSVRange{}, false
	}
	events := []OSVEvent{{Introduced: cmp.Or(p.Introduced, "0")}}
	if end != (OSVEvent{}) {
		events = append(events, end)
	}
	return OSVRange{Type: "ECOSYSTEM", Events: events}, true
}

// osvRecords makes a record of every vulnerability the articles kept report.
func (s *Server) osvRecords() ([]OSV, error) {
	articles, err := s.Store.Articles(store.ArticleQuery{})
	if err != nil {
		return nil, err
	}
	groups := joinArticles(articles)
	out := make([]OSV, 0, len(groups))
	for _, group := range groups {
		out = append(out, osvRecord(group))
	}
	slices.SortFunc(out, func(a, b OSV) int { return cmp.Compare(a.ID, b.ID) })
	return out, nil
}

// handleOSVArchive answers the records as osv-scanner reads a database offline, a zip of
// one JSON file per record: GET /v1/feed/osv/all.zip for all of them, and
// GET /v1/feed/osv/{ecosystem}/all.zip for those affecting a package of one ecosystem.
func (s *Server) handleOSVArchive(w http.ResponseWriter, r *http.Request) {
	records, err := s.osvRecords()
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	if ecosystem := r.PathValue("ecosystem"); ecosystem != "" {
		records = slices.DeleteFunc(records, func(o OSV) bool {
			return !slices.ContainsFunc(o.Affected, func(a OSVAffected) bool { return a.Package.Ecosystem == ecosystem })
		})
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="all.zip"`)
	z := zip.NewWriter(w)
	for _, o := range records {
		f, err := z.Create(o.ID + ".json")
		if err != nil {
			s.Log.Warn("osv archive", "error", err)
			return
		}
		if err := json.NewEncoder(f).Encode(o); err != nil {
			s.Log.Warn("osv archive", "error", err)
			return
		}
	}
	if err := z.Close(); err != nil {
		s.Log.Warn("osv archive", "error", err)
	}
}

// handleOSVRecord answers one record, by its id or any of its aliases:
// GET /v1/feed/osv/{id}.
func (s *Server) handleOSVRecord(w http.ResponseWriter, r *http.Request) {
	records, err := s.osvRecords()
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	id := strings.TrimSuffix(r.PathValue("id"), ".json")
	for _, o := range records {
		if strings.EqualFold(o.ID, id) || slices.ContainsFunc(o.Aliases, func(a string) bool { return strings.EqualFold(a, id) }) {
			writeJSON(w, http.StatusOK, o)
			return
		}
	}
	s.fail(w, http.StatusNotFound, errNoRecord)
}
