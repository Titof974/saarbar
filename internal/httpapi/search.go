package httpapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/canarytech-io/saarbar/internal/embed"
	"github.com/canarytech-io/saarbar/internal/store"
)

// Embeddings searches the articles and the threats by meaning.
type Embeddings interface {
	Search(ctx context.Context, query string, kinds []string, limit int) ([]store.Hit, error)
	Similar(kind, ref string, kinds []string, limit int) ([]store.Hit, error)
	State() embed.State
	// Counts returns how many chunks are indexed, by kind.
	Counts() (map[string]int, error)
}

// SearchHit is an object a search found, with what the dashboard and a client show of it.
type SearchHit struct {
	store.Hit
	Title    string `json:"title,omitempty"`
	URL      string `json:"url,omitempty"`
	Source   string `json:"source,omitempty"`
	Summary  string `json:"summary,omitempty"`
	Severity string `json:"severity,omitempty"`
}

const maxSearch = 50

// handleSearch answers the articles and threats closest in meaning to a query, q, or to an
// object already indexed, like=article:<id> or like=threat:<name>.  kind keeps one kind of
// object; limit bounds the answer.  Articles are public intelligence; a threat is answered
// only where a branch of the caller's projects has it, and as those branches tell it.
func (s *Server) handleSearch(w http.ResponseWriter, r *http.Request) {
	if s.Embeddings == nil {
		s.fail(w, http.StatusNotFound, errors.New("no embedding model is configured: set embeddings"))
		return
	}
	q := r.URL.Query()
	query, like := strings.TrimSpace(q.Get("q")), strings.TrimSpace(q.Get("like"))
	if (query == "") == (like == "") {
		s.fail(w, http.StatusBadRequest, errors.New("give q, what to search for, or like, kind:ref of an object"))
		return
	}
	var kinds []string
	for _, k := range strings.Split(q.Get("kind"), ",") {
		switch k = strings.TrimSpace(k); k {
		case "":
		case embed.KindArticle, embed.KindThreat:
			kinds = append(kinds, k)
		default:
			s.fail(w, http.StatusBadRequest, fmt.Errorf("kind %q is neither article nor threat", k))
			return
		}
	}
	limit := 10
	if raw := q.Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			s.fail(w, http.StatusBadRequest, fmt.Errorf("limit %q is not a positive integer", raw))
			return
		}
		limit = min(n, maxSearch)
	}
	scope := callerOf(r).scope()
	threats, err := s.Store.Threats(scope, store.ThreatQuery{Past: true})
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	// The index holds every project's threats, so more are asked for than answered where
	// some may be left out.
	asked := limit
	if !scope.All() {
		asked = min(limit*3, maxSearch*3)
	}
	var hits []store.Hit
	if query != "" {
		hits, err = s.Embeddings.Search(r.Context(), query, kinds, asked)
	} else {
		kind, ref, ok := strings.Cut(like, ":")
		if !ok || (kind != embed.KindArticle && kind != embed.KindThreat) || ref == "" {
			s.fail(w, http.StatusBadRequest, errors.New("like is article:<id> or threat:<name>"))
			return
		}
		if kind == embed.KindThreat && !slices.ContainsFunc(threats, func(t store.Threat) bool { return t.ID == ref }) {
			s.fail(w, http.StatusNotFound, fmt.Errorf("%s is not indexed", like))
			return
		}
		hits, err = s.Embeddings.Similar(kind, ref, kinds, asked)
	}
	switch {
	case errors.Is(err, embed.ErrNotReady), errors.Is(err, embed.ErrNoModel):
		s.fail(w, http.StatusServiceUnavailable, err)
		return
	case errors.Is(err, store.ErrNotFound):
		s.fail(w, http.StatusNotFound, fmt.Errorf("%s is not indexed", like))
		return
	case err != nil:
		s.fail(w, http.StatusBadGateway, err)
		return
	}
	out, err := s.describe(threats, hits)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	out = out[:min(len(out), limit)]
	writeJSON(w, http.StatusOK, map[string]any{"hits": out, "index": s.Embeddings.State()})
}

// describe adds to each hit what it is: an article's title and address, a threat's
// summary and severity.  A threat not among those given is left out.
func (s *Server) describe(threats []store.Threat, hits []store.Hit) ([]SearchHit, error) {
	out := make([]SearchHit, 0, len(hits))
	for _, h := range hits {
		d := SearchHit{Hit: h}
		switch h.Kind {
		case embed.KindArticle:
			id, err := strconv.ParseInt(h.Ref, 10, 64)
			if err != nil {
				continue
			}
			a, err := s.Store.Article(id)
			if errors.Is(err, store.ErrNotFound) {
				continue // gone since it was indexed
			}
			if err != nil {
				return nil, err
			}
			d.Title, d.URL, d.Source, d.Summary, d.Severity = a.Title, a.URL, a.Source, a.Summary, a.Severity
		case embed.KindThreat:
			i := slices.IndexFunc(threats, func(t store.Threat) bool { return t.ID == h.Ref })
			if i < 0 {
				continue
			}
			d.Title, d.Summary, d.Severity = threats[i].ID, threats[i].Summary, threats[i].Severity
		}
		out = append(out, d)
	}
	return out, nil
}
