package httpapi

import (
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/canarytech-io/saarbar/internal/articles"
	"github.com/canarytech-io/saarbar/internal/quality"
	"github.com/canarytech-io/saarbar/internal/store"
)

var errNoArticleWatch = errors.New("this server runs no article watch")

// articleSettingsOnly answers a request an admin did not make, or one to a server without
// an article watch, and reports whether it may go on.
func (s *Server) articleSettingsOnly(w http.ResponseWriter, r *http.Request) bool {
	if !s.adminOnly(w, r) {
		return false
	}
	if s.ArticleWatch == nil || s.ArticleWatch.Kept == nil {
		s.fail(w, http.StatusNotFound, errNoArticleWatch)
		return false
	}
	return true
}

// failArticleSettings answers a change of the article watch refused, by why.
func (s *Server) failArticleSettings(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, articles.ErrInvalid):
		s.fail(w, http.StatusBadRequest, err)
	case errors.Is(err, store.ErrNotFound):
		s.fail(w, http.StatusNotFound, errors.New("no such source"))
	case errors.Is(err, store.ErrExists):
		s.fail(w, http.StatusConflict, errors.New("a source already has that name"))
	default:
		s.fail(w, http.StatusInternalServerError, err)
	}
}

// handleArticleSettings answers how the article watch reads, and every source with its last
// reading: GET /v1/settings/articles, for an admin.
func (s *Server) handleArticleSettings(w http.ResponseWriter, r *http.Request) {
	if !s.articleSettingsOnly(w, r) {
		return
	}
	s.answerArticleSettings(w, http.StatusOK)
}

// answerArticleSettings answers the watch's settings and sources, with the status given.
func (s *Server) answerArticleSettings(w http.ResponseWriter, status int) {
	overview, err := s.ArticleWatch.Kept.Overview()
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	if overview.Sources == nil {
		overview.Sources = []store.ArticleSource{}
	}
	writeJSON(w, status, overview)
}

// handleSetArticleSettings changes how the watch reads: PUT /v1/settings/articles.  It
// applies from the next reading.
func (s *Server) handleSetArticleSettings(w http.ResponseWriter, r *http.Request) {
	if !s.articleSettingsOnly(w, r) {
		return
	}
	var in articles.SettingsInput
	if !s.decode(w, r, &in) {
		return
	}
	if err := s.ArticleWatch.Kept.SetSettings(in, s.who(r)); err != nil {
		s.failArticleSettings(w, err)
		return
	}
	s.Log.Info("article watch changed", "period", in.Period, "prefilter", in.Prefilter,
		"budget_articles", in.BudgetArticles, "budget_tokens", in.BudgetTokens, "by", s.who(r))
	s.audit(store.AuditArticles, s.who(r), r, fmt.Sprintf("the article watch reads every %s, %s, at most %s and %s per reading",
		in.Period, map[bool]string{true: "prefiltered", false: "not prefiltered"}[in.Prefilter],
		bound(in.BudgetArticles, "articles"), bound(in.BudgetTokens, "tokens")))
	s.answerArticleSettings(w, http.StatusOK)
}

// bound says a budget's bound in the audit log.
func bound(n int, what string) string {
	if n == 0 {
		return "no bound of " + what
	}
	return fmt.Sprintf("%d %s", n, what)
}

// handleAddArticleSource keeps a new source once its address answers a feed: POST
// /v1/settings/articles/sources.  The watch reads it at once.
func (s *Server) handleAddArticleSource(w http.ResponseWriter, r *http.Request) {
	if !s.articleSettingsOnly(w, r) {
		return
	}
	var in articles.SourceInput
	if !s.decode(w, r, &in) {
		return
	}
	if err := s.ArticleWatch.Kept.AddSource(r.Context(), in, s.who(r)); err != nil {
		s.failArticleSettings(w, err)
		return
	}
	s.Log.Info("article source added", "source", in.Name, "url", in.URL, "by", s.who(r))
	s.audit(store.AuditArticles, s.who(r), r, fmt.Sprintf("source %s added at %s", in.Name, in.URL))
	s.answerArticleSettings(w, http.StatusCreated)
}

// handleChangeArticleSource changes a source's address, or pauses or resumes it: PATCH
// /v1/settings/articles/sources/{name}.
func (s *Server) handleChangeArticleSource(w http.ResponseWriter, r *http.Request) {
	if !s.articleSettingsOnly(w, r) {
		return
	}
	var in articles.SourceInput
	if !s.decode(w, r, &in) {
		return
	}
	name := r.PathValue("name")
	if err := s.ArticleWatch.Kept.ChangeSource(r.Context(), name, in, s.who(r)); err != nil {
		s.failArticleSettings(w, err)
		return
	}
	var done []string
	if in.URL != "" {
		done = append(done, "now at "+in.URL)
	}
	if in.Paused != nil {
		done = append(done, map[bool]string{true: "paused", false: "resumed"}[*in.Paused])
	}
	s.Log.Info("article source changed", "source", name, "url", in.URL, "paused", in.Paused, "by", s.who(r))
	s.audit(store.AuditArticles, s.who(r), r, fmt.Sprintf("source %s %s", name, joinAnd(done)))
	s.answerArticleSettings(w, http.StatusOK)
}

// handleRemoveArticleSource stops keeping a source: DELETE
// /v1/settings/articles/sources/{name}.  Its articles and their record stay.
func (s *Server) handleRemoveArticleSource(w http.ResponseWriter, r *http.Request) {
	if !s.articleSettingsOnly(w, r) {
		return
	}
	name := r.PathValue("name")
	if err := s.ArticleWatch.Kept.RemoveSource(name); err != nil {
		s.failArticleSettings(w, err)
		return
	}
	s.Log.Info("article source removed", "source", name, "by", s.who(r))
	s.audit(store.AuditArticles, s.who(r), r, "source "+name+" removed")
	w.WriteHeader(http.StatusNoContent)
}

// joinAnd joins two changes with "and".
func joinAnd(parts []string) string {
	if len(parts) == 2 {
		return parts[0] + " and " + parts[1]
	}
	if len(parts) == 1 {
		return parts[0]
	}
	return ""
}

// articleSettingsView is the settings page's article section.
type articleSettingsView struct {
	articles.Overview
	// Periods are the periods offered, the kept one among them.
	Periods []periodChoice
	Drift   []string
	// Quality is each source's record, by name.
	Quality map[string]quality.Score
}

type periodChoice struct {
	Value, Label string
	Selected     bool
}

// offeredPeriods are the periods the page's menu offers, with the kept one if it is
// another.
var offeredPeriods = []time.Duration{15 * time.Minute, 30 * time.Minute, time.Hour, 2 * time.Hour, 6 * time.Hour,
	12 * time.Hour, 24 * time.Hour}

// articleSettings is the settings page's article section, nil where the server runs no
// article watch.
func (s *Server) articleSettings() (*articleSettingsView, error) {
	if s.ArticleWatch == nil || s.ArticleWatch.Kept == nil {
		return nil, nil
	}
	overview, err := s.ArticleWatch.Kept.Overview()
	if err != nil {
		return nil, err
	}
	assessed, err := quality.Assess(s.Store, store.Everywhere, time.Now())
	if err != nil {
		return nil, err
	}
	view := &articleSettingsView{Overview: overview, Drift: s.ArticleWatch.Drift, Quality: assessed.Sources}
	kept := time.Duration(overview.Settings.PeriodS) * time.Second
	periods := offeredPeriods
	found := false
	for _, p := range periods {
		found = found || p == kept
	}
	if !found {
		periods = append([]time.Duration{kept}, periods...)
	}
	for _, p := range periods {
		view.Periods = append(view.Periods, periodChoice{Value: p.String(), Label: human(p), Selected: p == kept})
	}
	return view, nil
}
