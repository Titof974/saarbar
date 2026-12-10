package httpapi

import (
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/canarytech-io/saarbar/internal/quality"
	"github.com/canarytech-io/saarbar/internal/store"
)

// ScoredThreat is a threat with the quality of its evidence.
type ScoredThreat struct {
	store.Threat
	Quality quality.Score `json:"quality"`
}

// ScoredArticle is an article with the quality of what it gives.
type ScoredArticle struct {
	store.Article
	Quality quality.Score `json:"quality"`
}

// SourceScore is a source and its quality.
type SourceScore struct {
	Source  string        `json:"source"`
	Quality quality.Score `json:"quality"`
}

// sourceScores lists the scores of the sources, best first.
func sourceScores(scores map[string]quality.Score) []SourceScore {
	out := make([]SourceScore, 0, len(scores))
	for name, q := range scores {
		out = append(out, SourceScore{Source: name, Quality: q})
	}
	value := func(q quality.Score) int {
		if q.Value == nil {
			return -1
		}
		return *q.Value
	}
	slices.SortFunc(out, func(a, b SourceScore) int {
		if d := value(b.Quality) - value(a.Quality); d != 0 {
			return d
		}
		return strings.Compare(a.Source, b.Source)
	})
	return out
}

// handleSources answers the quality of every source the article watch read: GET
// /v1/sources.
func (s *Server) handleSources(w http.ResponseWriter, r *http.Request) {
	a, err := s.assess(callerOf(r).scope(), time.Now())
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sources": sourceScores(a.Sources), "policy": quality.Policy})
}

// assess is the quality of what the server holds for a scope, from the assessment kept a
// while where the server keeps one.
func (s *Server) assess(scope store.Scope, at time.Time) (*quality.Assessment, error) {
	return s.Quality.Assess(s.Store, scope, at)
}
