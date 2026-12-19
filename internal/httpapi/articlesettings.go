package httpapi

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/canarytech-io/saarbar/internal/articles"
	"github.com/canarytech-io/saarbar/internal/quality"
	"github.com/canarytech-io/saarbar/internal/store"
)

var errNoArticleWatch = errors.New("this server runs no article watch")

var errNoArticle = errors.New("no such article")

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
		"budget_articles", in.BudgetArticles, "budget_tokens", in.BudgetTokens,
		"rate_per_minute", in.RatePerMinute, "by", s.who(r))
	s.audit(store.AuditArticles, s.who(r), r, fmt.Sprintf("the article watch reads every %s, %s, at most %s and %s per reading, %s a minute",
		in.Period, map[bool]string{true: "prefiltered", false: "not prefiltered"}[in.Prefilter],
		bound(in.BudgetArticles, "articles"), bound(in.BudgetTokens, "tokens"), bound(in.RatePerMinute, "requests")))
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
	template := ""
	if in.Template != nil {
		template = *in.Template
	}
	s.Log.Info("article source added", "source", in.Name, "url", in.URL, "template", template, "by", s.who(r))
	s.audit(store.AuditArticles, s.who(r), r, fmt.Sprintf("source %s added at %s, read by %s", in.Name, in.URL, readBy(template)))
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
	// The log, like the audit, names only what the request changed, and by its value: a
	// pointer logged as it is shows an address, or <nil> for what was left alone.
	var done []string
	logged := []any{"source", name}
	if in.URL != "" {
		done = append(done, "now at "+in.URL)
		logged = append(logged, "url", in.URL)
	}
	if in.Paused != nil {
		done = append(done, map[bool]string{true: "paused", false: "resumed"}[*in.Paused])
		logged = append(logged, "paused", *in.Paused)
	}
	if in.Template != nil {
		done = append(done, "read by "+readBy(*in.Template))
		logged = append(logged, "template", *in.Template)
	}
	s.Log.Info("article source changed", append(logged, "by", s.who(r))...)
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

// joinAnd joins changes, the last with "and".
func joinAnd(parts []string) string {
	if len(parts) < 2 {
		return strings.Join(parts, "")
	}
	return strings.Join(parts[:len(parts)-1], ", ") + " and " + parts[len(parts)-1]
}

// readBy says what reads a source's articles: its template, or the model.
func readBy(template string) string {
	if template == "" {
		return "the model"
	}
	return "the template " + template
}

// articleSettingsView is the settings page's article section.
type articleSettingsView struct {
	articles.Overview
	// Periods are the periods offered, the kept one among them.
	Periods []periodChoice
	Drift   []string
	// Quality is each source's record, by name.
	Quality map[string]quality.Score
	// Retrospective is how new inventories are matched against the articles already read,
	// nil where they are not.
	Retrospective *retrospectiveView
	// Templates are those a source may name; SourceGroups the sources, those a template
	// reads apart from those the model reads.
	Templates    []articles.Template
	SourceGroups []sourceGroup
	// LibrarySize is the room the articles take, in words.
	LibrarySize string
}

// knownTemplate reports whether this binary has the template a source names, for the page.
func knownTemplate(name string) bool {
	_, ok := articles.TemplateNamed(name)
	return ok
}

// sourceGroup is the sources of one kind of reading, with what the page says of it.
type sourceGroup struct {
	Title, Note, Empty string
	Sources            []store.ArticleSource
}

// sourceGroups parts the sources into those a template this binary has reads, and those the
// model reads, a template it does not know among them.
func sourceGroups(sources []store.ArticleSource, engines bool) []sourceGroup {
	templated := sourceGroup{Title: "Sources read by a template",
		Note:  "advisories whose own record says what they report; no model asked, no token spent",
		Empty: "No source is read by a template.  Take one from the catalog, or give a source one below."}
	modelled := sourceGroup{Title: "Sources read by the model",
		Note:  "articles in prose, which the model reading articles reads; a change applies at the next reading",
		Empty: "No source is read by the model."}
	if len(sources) == 0 {
		modelled.Empty = "The article watch is off: no source is read.  Add one below, or an engine, to start it, without a restart."
		if engines {
			modelled.Empty = "No source: only the engines below read for this server."
		}
	}
	for _, s := range sources {
		if _, ok := articles.TemplateNamed(s.Template); ok {
			templated.Sources = append(templated.Sources, s)
		} else {
			modelled.Sources = append(modelled.Sources, s)
		}
	}
	return []sourceGroup{templated, modelled}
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
	assessed, err := s.assess(store.Everywhere, time.Now())
	if err != nil {
		return nil, err
	}
	view := &articleSettingsView{Overview: overview, Drift: s.ArticleWatch.Drift, Quality: assessed.Sources,
		Templates: articles.Templates(), SourceGroups: sourceGroups(overview.Sources, len(overview.Engines) > 0),
		LibrarySize: megabytes(overview.Library.Bytes)}
	if view.Retrospective, err = s.retrospectiveSettings(); err != nil {
		return nil, err
	}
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

// handleReadArticle has the model read one article at once, a pending one or one whose
// readings failed, rather than at the next reading of the sources: POST
// /v1/articles/{id}/read.  Only an admin may, since it spends the model's requests outside
// the budget.  It answers the article as it then stands, 409 when the model has already
// read it or none is set, and 502 when its page or the model fails.
func (s *Server) handleReadArticle(w http.ResponseWriter, r *http.Request) {
	if !s.articleSettingsOnly(w, r) {
		return
	}
	if s.ArticleWatch.Reader == nil {
		s.fail(w, http.StatusNotFound, errNoArticleWatch)
		return
	}
	id, ok := pathID(r)
	if !ok {
		s.fail(w, http.StatusNotFound, errNoArticle)
		return
	}
	err := s.ArticleWatch.Reader.ReadArticle(r.Context(), id)
	switch {
	case errors.Is(err, store.ErrNotFound):
		s.fail(w, http.StatusNotFound, errNoArticle)
		return
	case errors.Is(err, articles.ErrAlreadyRead), errors.Is(err, articles.ErrNoModel):
		s.fail(w, http.StatusConflict, err)
		return
	}
	s.audit(store.AuditArticles, s.who(r), r, fmt.Sprintf("had the model read article %d at once", id))
	if err != nil {
		s.Log.Warn("reading an article at once", "article", id, "err", err, "by", s.who(r))
		s.fail(w, http.StatusBadGateway, err)
		return
	}
	a, err := s.Store.Article(id)
	if !s.found(w, err, errNoArticle) {
		return
	}
	writeJSON(w, http.StatusOK, a)
}
