package httpapi

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/canarytech-io/saarbar/internal/articles"
	"github.com/canarytech-io/saarbar/internal/store"
)

// failArticleEngine answers a change of an engine refused, by why.
func (s *Server) failArticleEngine(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, articles.ErrInvalid):
		s.fail(w, http.StatusBadRequest, err)
	case errors.Is(err, store.ErrNotFound):
		s.fail(w, http.StatusNotFound, errors.New("no such engine"))
	case errors.Is(err, store.ErrExists):
		s.fail(w, http.StatusConflict, errors.New("an engine already has that name"))
	default:
		s.fail(w, http.StatusInternalServerError, err)
	}
}

// handleAddArticleEngine keeps a new engine, another saarbar whose article feed is taken,
// once its feed answers to the token given: POST /v1/settings/articles/engines.  The watch
// takes from it at once.  The token is sealed, and never answered.
func (s *Server) handleAddArticleEngine(w http.ResponseWriter, r *http.Request) {
	if !s.articleSettingsOnly(w, r) {
		return
	}
	var in articles.EngineInput
	if !s.decode(w, r, &in) {
		return
	}
	if err := s.ArticleWatch.Kept.AddEngine(r.Context(), in, s.who(r)); err != nil {
		s.failArticleEngine(w, err)
		return
	}
	s.Log.Info("article engine added", "engine", in.Name, "url", in.URL, "by", s.who(r))
	s.audit(store.AuditArticles, s.who(r), r, fmt.Sprintf("engine %s added at %s", in.Name, in.URL))
	s.answerArticleSettings(w, http.StatusCreated)
}

// handleChangeArticleEngine gives an engine another address or token, or pauses or resumes
// it: PATCH /v1/settings/articles/engines/{name}.
func (s *Server) handleChangeArticleEngine(w http.ResponseWriter, r *http.Request) {
	if !s.articleSettingsOnly(w, r) {
		return
	}
	var in articles.EngineInput
	if !s.decode(w, r, &in) {
		return
	}
	name := r.PathValue("name")
	if err := s.ArticleWatch.Kept.ChangeEngine(r.Context(), name, in, s.who(r)); err != nil {
		s.failArticleEngine(w, err)
		return
	}
	// The log, like the audit, names only what the request changed, and by its value: a
	// pointer logged as it is shows an address, or <nil> for what was left alone.  A token
	// is logged as given, never as itself.
	var done []string
	logged := []any{"engine", name}
	if in.URL != "" {
		done = append(done, "now at "+in.URL)
		logged = append(logged, "url", in.URL)
	}
	if in.Token != nil {
		done = append(done, "given another token")
		logged = append(logged, "token", "another")
	}
	if in.Paused != nil {
		done = append(done, map[bool]string{true: "paused", false: "resumed"}[*in.Paused])
		logged = append(logged, "paused", *in.Paused)
	}
	s.Log.Info("article engine changed", append(logged, "by", s.who(r))...)
	s.audit(store.AuditArticles, s.who(r), r, fmt.Sprintf("engine %s %s", name, joinAll(done)))
	s.answerArticleSettings(w, http.StatusOK)
}

// handleRemoveArticleEngine stops keeping an engine: DELETE
// /v1/settings/articles/engines/{name}.  The articles taken from it stay.
func (s *Server) handleRemoveArticleEngine(w http.ResponseWriter, r *http.Request) {
	if !s.articleSettingsOnly(w, r) {
		return
	}
	name := r.PathValue("name")
	if err := s.ArticleWatch.Kept.RemoveEngine(name); err != nil {
		s.failArticleEngine(w, err)
		return
	}
	s.Log.Info("article engine removed", "engine", name, "by", s.who(r))
	s.audit(store.AuditArticles, s.who(r), r, "engine "+name+" removed")
	w.WriteHeader(http.StatusNoContent)
}

// joinAll joins changes with commas and a last "and".
func joinAll(parts []string) string {
	if len(parts) > 2 {
		return parts[0] + ", " + joinAll(parts[1:])
	}
	return joinAnd(parts)
}
