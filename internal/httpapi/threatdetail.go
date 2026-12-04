package httpapi

import (
	"cmp"
	"net/http"
	"slices"
	"strings"
)

// threatDetailView is what a threat's line on the threats page unfolds: its branches, their
// packages and triage, and what told of it.
type threatDetailView struct {
	T            ScoredThreat
	ProjectMarks map[string]ProjectMark
}

// handleThreatDetail answers what a threat's line on the threats page unfolds, as a part of
// the page: GET /threats/{id}/detail, with the query the page was opened with, so that a
// page of one project or branch unfolds what it lists.  The page holds a line per threat
// alone, the detail of a thousand threats being most of what it would otherwise weigh.
func (s *Server) handleThreatDetail(w http.ResponseWriter, r *http.Request) {
	answer, ok := s.threats(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	i := slices.IndexFunc(answer.Threats, func(t ScoredThreat) bool { return t.ID == id || t.Named(id) })
	if i < 0 {
		s.fail(w, http.StatusNotFound, errNoThreat(id))
		return
	}
	s.render(w, r, "threatDetail", threatDetailView{T: answer.Threats[i], ProjectMarks: s.projectMarks()})
}

// errNoThreat is a threat the caller does not see in the page asked for.
type errNoThreat string

func (e errNoThreat) Error() string { return "no threat " + string(e) + " is listed here" }

// threatSearch is what the threats page's search matches a threat by, in lower case: its
// ids and summary, the branches and packages it concerns, and what told of it, which the
// line shows only in part and its detail, fetched when unfolded, in full.
func threatSearch(t ScoredThreat) string {
	parts := append([]string{t.Summary}, t.IDs...)
	for _, b := range t.Branches {
		parts = append(parts, b.Repository+"/"+b.Branch)
		for _, p := range b.Packages {
			parts = append(parts, p.Ecosystem+" "+p.Package+" "+p.Version)
		}
	}
	parts = append(parts, t.Advisories...)
	for _, a := range t.Articles {
		parts = append(parts, a.Title, a.Source)
	}
	return strings.ToLower(strings.Join(parts, "\n"))
}

// threatAliases are a threat's ids but the one it is shown by, for the export.
func threatAliases(t ScoredThreat) string {
	var out []string
	for _, id := range t.IDs {
		if id != t.ID {
			out = append(out, id)
		}
	}
	return strings.Join(out, " ")
}

// threatTold is what told of a threat, for the export: the advisories, then the articles
// by their title or, without one, their address.
func threatTold(t ScoredThreat) string {
	out := slices.Clone(t.Advisories)
	for _, a := range t.Articles {
		out = append(out, cmp.Or(a.Title, a.URL))
	}
	return strings.Join(out, " ")
}
