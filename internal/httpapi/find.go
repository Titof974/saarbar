package httpapi

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/canarytech-io/saarbar/internal/store"
)

// found is one answer of the finder: what it is, its name, a line about it, and the page
// it opens.
type found struct {
	Kind   string `json:"kind"`
	Label  string `json:"label"`
	Detail string `json:"detail,omitempty"`
	Href   string `json:"href"`
}

// findPerKind is how many answers of each kind the finder gives at most.
const findPerKind = 6

// handleFind answers what the pages' finder lists for a few letters: the pages, the
// projects, the branches, the threats and the packages whose names hold them, without
// case, each kind as far as findPerKind and within what the caller sees.  It reads names
// alone: GET /v1/search, where an embedding model is configured, reads meaning.
func (s *Server) handleFind(w http.ResponseWriter, r *http.Request) {
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	if len([]rune(q)) < 2 {
		s.fail(w, http.StatusBadRequest, errors.New("give q, two letters or more"))
		return
	}
	has := func(s string) bool { return strings.Contains(strings.ToLower(s), q) }
	c := callerOf(r)
	out := []found{}
	add := func(f found, of string) bool {
		if countKind(out, of) >= findPerKind {
			return false
		}
		out = append(out, f)
		return true
	}

	pages := append(slices.Clone(navSections), navSection{"manage", []navItem{navProjects}})
	for _, sec := range pages {
		for _, p := range sec.Items {
			if (p.Path == "/access" || p.Path == "/settings") && !c.admin {
				continue
			}
			if has(p.Label) || has(p.Title) {
				add(found{Kind: "page", Label: p.Label, Detail: sec.Name, Href: p.Path}, "page")
			}
		}
	}

	projects, err := s.projectsWith(c, store.PermRead)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	for _, p := range projects {
		if has(p.Name) || has(p.Slug) {
			add(found{Kind: "project", Label: p.Name, Detail: p.Slug, Href: "/dashboard?project=" + url.QueryEscape(p.Slug)}, "project")
		}
	}

	summaries, err := s.Store.Summaries(c.scope(), "")
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	for _, sum := range summaries {
		b := sum.Branch
		if has(b.Repository + "/" + b.Name) {
			add(found{Kind: "branch", Label: b.Repository + "/" + b.Name, Detail: b.Source,
				Href: "/dashboard/" + url.PathEscape(b.Repository) + "/" + url.PathEscape(b.Name)}, "branch")
		}
	}

	threats, err := s.Store.Threats(c.scope(), store.ThreatQuery{})
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	for _, t := range threats {
		if slices.ContainsFunc(t.IDs, has) || has(t.ID) || has(t.Summary) {
			if !add(found{Kind: "threat", Label: t.ID, Detail: t.Summary, Href: threatPath(t.ID)}, "threat") {
				break
			}
		}
	}

	usages, err := s.Store.Usages(c.scope(), store.PackageQuery{Name: q, Contains: true})
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	seen := map[string]bool{}
	for _, u := range usages {
		key := u.Ecosystem + "\x00" + u.Name
		if seen[key] {
			continue
		}
		seen[key] = true
		if !add(found{Kind: "package", Label: u.Name, Detail: u.Ecosystem, Href: "/inventory?package=" + url.QueryEscape(u.Name)}, "package") {
			break
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"query": q, "results": out})
}

// countKind is how many answers of a kind are already found.
func countKind(out []found, kind string) int {
	n := 0
	for _, f := range out {
		if f.Kind == kind {
			n++
		}
	}
	return n
}
