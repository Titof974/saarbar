package main

import (
	"fmt"
	"log/slog"
	"time"

	"github.com/canarytech-io/saarbar/internal/articles"
	"github.com/canarytech-io/saarbar/internal/config"
	"github.com/canarytech-io/saarbar/internal/httpapi"
	"github.com/canarytech-io/saarbar/internal/metrics"
	"github.com/canarytech-io/saarbar/internal/notify"
	"github.com/canarytech-io/saarbar/internal/store"
)

// seedArticleSources takes config.yaml's articles section into the settings the first time
// it names a source: from then on the settings page rules, and the section is only compared
// with them.  It answers whether it took it.
func seedArticleSources(db *store.Store, cfg *config.Config) (bool, error) {
	a := cfg.Articles
	if !a.Enabled() {
		// Nothing to take: a section that names sources later is taken then.
		return false, nil
	}
	settings := store.ArticleSettings{PeriodS: int64(a.Period / time.Second), Prefilter: a.Prefiltered(),
		BudgetArticles: a.Budget.Articles, BudgetTokens: a.Budget.Tokens, UpdatedBy: seededBy}
	var sources []store.ArticleSource
	for _, src := range a.Sources {
		sources = append(sources, store.ArticleSource{Name: src.Name, URL: src.URL, Template: src.Template,
			Origin: store.OriginConfig, AddedBy: seededBy})
	}
	return db.SeedArticleSources(settings, sources)
}

// readBy says what reads a source: its template, or the model.
func readBy(template string) string {
	if template == "" {
		return "the model"
	}
	return "the template " + template
}

// seededBy is who the first start records as having set what it took from the configuration.
const seededBy = "config.yaml"

// articleDrift says where config.yaml's articles section differs from the settings, once
// they rule: the settings apply, and the section is only out of date.
func articleDrift(cfg *config.Config, kept articles.Settings, sources []store.ArticleSource) []string {
	a := cfg.Articles
	if !a.Enabled() {
		return nil
	}
	var out []string
	byName := map[string]store.ArticleSource{}
	for _, s := range sources {
		byName[s.Name] = s
	}
	for _, src := range a.Sources {
		s, ok := byName[src.Name]
		switch {
		case !ok:
			out = append(out, fmt.Sprintf("config.yaml's articles.sources names %s, which the settings do not keep: the settings apply", src.Name))
		case s.URL != src.URL:
			out = append(out, fmt.Sprintf("config.yaml's articles.sources reads %s at %s, and the settings at %s: the settings apply",
				src.Name, src.URL, s.URL))
		case s.Template != src.Template:
			out = append(out, fmt.Sprintf("config.yaml's articles.sources has %s read by %s, and the settings by %s: the settings apply",
				src.Name, readBy(src.Template), readBy(s.Template)))
		}
	}
	if a.Period != kept.Period {
		out = append(out, fmt.Sprintf("config.yaml's articles.period is %s, and the settings read every %s: the settings apply",
			a.Period, kept.Period))
	}
	return out
}

// newMatcher builds what matches the articles read with the inventories, both ways: as the
// settings page keeps it, or as articles.retrospective configures it before the page saves.
func newMatcher(cfg *config.Config, db *store.Store, notifier *notify.Notifier, counted *metrics.Set,
	log *slog.Logger) *articles.Matcher {
	r := cfg.Articles.Retrospective
	m := &articles.Matcher{Store: db, Notifier: notifier, BatchSize: r.BatchSize,
		ReconcileOnStart: r.OnStartup(), Log: log, Metrics: counted}
	m.Settings = retrospectiveKept(cfg, db, m).Settings
	return m
}

// retrospectiveKept keeps how the matcher matches inventories against the articles read.
func retrospectiveKept(cfg *config.Config, db *store.Store, m *articles.Matcher) articles.RetrospectiveKept {
	r := cfg.Articles.Retrospective
	return articles.RetrospectiveKept{Store: db, Matcher: m,
		Configured: articles.Retrospective{Enabled: r.On(), Notify: r.Notified(), Period: r.Period()}}
}

// retrospectiveDrift says where config.yaml's articles.retrospective, when it sets what the
// settings page keeps, differs from what the page saved, which applies.
func retrospectiveDrift(cfg *config.Config, kept articles.RetrospectiveKept) ([]string, error) {
	r := cfg.Articles.Retrospective
	if r.Enabled == nil && r.Notify == nil && r.ReconcilePeriod == 0 {
		return nil, nil
	}
	saved, ok, err := kept.Store.RetrospectiveSettingsKept()
	if err != nil || !ok {
		return nil, err
	}
	c := kept.Configured
	if saved.Enabled != c.Enabled || saved.Notify != c.Notify || time.Duration(saved.PeriodS)*time.Second != c.Period {
		return []string{"config.yaml's articles.retrospective differs from how the settings page matches new inventories against the articles read: the settings apply"}, nil
	}
	return nil, nil
}

// buildArticleWatch builds the article watch, which reads what the settings keep at each
// reading, so that it runs, idle, while they keep no source, and a source added starts it.
func (s *subsystems) buildArticleWatch() error {
	cfg := s.cfg
	seeded, err := seedArticleSources(s.db, cfg)
	if err != nil {
		return fmt.Errorf("taking the configuration's article sources: %w", err)
	}
	if seeded {
		s.log.Info("the configuration's article sources are now the settings' own: change them on the settings page")
	}
	s.articleWatch = newArticleWatch(cfg, s.db, s.notifier, s.counted, s.log, s.models.Reader())
	s.articleWatch.Matcher = s.matcher
	kept := articles.Kept{Store: s.db, Watch: s.articleWatch, Prefilter: cfg.Articles.Prefiltered()}
	if s.models.Sealer != nil {
		// Only a key the server holds seals an engine's token: a nil one would seal nothing.
		kept.Sealer = s.models.Sealer
	}
	s.articleWatch.Load = kept.Load
	loaded, err := kept.Load()
	if err != nil {
		return fmt.Errorf("reading the article sources: %w", err)
	}
	sources, err := s.db.ArticleSources()
	if err != nil {
		return fmt.Errorf("reading the article sources: %w", err)
	}
	drift := articleDrift(cfg, loaded, sources)
	retrospective := retrospectiveKept(cfg, s.db, s.matcher)
	more, err := retrospectiveDrift(cfg, retrospective)
	if err != nil {
		return fmt.Errorf("reading how inventories are matched against the articles: %w", err)
	}
	drift = append(drift, more...)
	for _, d := range drift {
		s.log.Warn(d)
	}
	s.api.ArticleWatch = &httpapi.ArticleWatch{Extractor: s.articleWatch.Extractor, Kept: kept,
		Reader: s.articleWatch, Drift: drift}
	s.api.Retrospective = retrospective
	return nil
}
