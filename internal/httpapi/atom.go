package httpapi

import (
	"cmp"
	"encoding/xml"
	"net/http"
	"net/url"
	"strings"
)

// atomEntries bounds the vulnerabilities the Atom feed gives: the most recently found.
const atomEntries = 50

type atomFeed struct {
	XMLName xml.Name    `xml:"http://www.w3.org/2005/Atom feed"`
	ID      string      `xml:"id"`
	Title   string      `xml:"title"`
	Updated string      `xml:"updated"`
	Links   []atomLink  `xml:"link"`
	Author  atomAuthor  `xml:"author"`
	Entries []atomEntry `xml:"entry"`
}

type atomLink struct {
	Rel  string `xml:"rel,attr,omitempty"`
	Type string `xml:"type,attr,omitempty"`
	Href string `xml:"href,attr"`
}

type atomAuthor struct {
	Name string `xml:"name"`
}

type atomEntry struct {
	ID         string         `xml:"id"`
	Title      string         `xml:"title"`
	Updated    string         `xml:"updated"`
	Published  string         `xml:"published"`
	Links      []atomLink     `xml:"link"`
	Categories []atomCategory `xml:"category"`
	Summary    string         `xml:"summary"`
}

type atomCategory struct {
	Term string `xml:"term,attr"`
}

// handleAtomFeed gives the vulnerabilities the articles report as an Atom feed, the most
// recently found first, for a feed reader or a chat's integration: GET /v1/feed/atom.  Each
// links to its OSV record and to its articles.
func (s *Server) handleAtomFeed(w http.ResponseWriter, r *http.Request) {
	from, err := s.feedFor(r)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	base := s.feedAddress(r)
	feed := atomFeed{ID: base + "/v1/feed/atom", Title: "Vulnerabilities the articles report",
		Updated: "1970-01-01T00:00:00Z", Author: atomAuthor{Name: "saarbar"},
		Links: []atomLink{{Rel: "self", Type: "application/atom+xml", Href: base + "/v1/feed/atom"}}}
	for _, o := range from.newest {
		feed.Updated = max(feed.Updated, o.Modified)
		record := base + "/v1/feed/osv/" + url.PathEscape(o.ID)
		e := atomEntry{ID: record, Title: atomTitle(o), Updated: o.Modified, Published: o.Published,
			Links:      []atomLink{{Rel: "alternate", Type: "application/json", Href: record}},
			Categories: []atomCategory{{Term: o.DatabaseSpecific.Severity}},
			Summary:    cmp.Or(o.Summary, "No summary was read in the articles.")}
		for _, ref := range o.References {
			e.Links = append(e.Links, atomLink{Rel: "related", Type: "text/html", Href: ref.URL})
		}
		feed.Entries = append(feed.Entries, e)
	}
	w.Header().Set("Content-Type", "application/atom+xml; charset=utf-8")
	if _, err := w.Write([]byte(xml.Header)); err != nil {
		return
	}
	enc := xml.NewEncoder(w)
	enc.Indent("", "  ")
	if err := enc.Encode(feed); err != nil {
		s.Log.Warn("atom feed", "error", err)
	}
}

// feedAddress is what a feed's links are built on: the address the configuration gives the
// server, the public one or else the one the notifications link to.  A feed is kept by what
// reads it, and by any cache between, so the host a request claims, which anyone may choose,
// serves only where the configuration names none.
func (s *Server) feedAddress(r *http.Request) string {
	if s.Public == nil && s.Notifier != nil && s.Notifier.BaseURL != "" {
		return strings.TrimRight(s.Notifier.BaseURL, "/")
	}
	return s.machineAddress(r)
}

// atomTitle names an entry: its identifier, or what it is known by when it has none, and
// the packages it affects.
func atomTitle(o OSV) string {
	name := strings.TrimPrefix(o.ID, osvPrefix)
	if len(o.Aliases) == 0 {
		name = "Unnamed vulnerability"
	}
	var packages []string
	for _, a := range o.Affected {
		packages = append(packages, a.Package.Name)
	}
	if len(packages) > 0 {
		name += " in " + strings.Join(packages, ", ")
	}
	return name
}
