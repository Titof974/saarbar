package main

import (
	"bytes"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/articles"
	"github.com/canarytech-io/saarbar/internal/config"
	"github.com/canarytech-io/saarbar/internal/httpapi"
	"github.com/canarytech-io/saarbar/internal/metrics"
	"github.com/canarytech-io/saarbar/internal/notify"
	"github.com/canarytech-io/saarbar/internal/store"
)

// watchBuilt builds the article watch as the server does, logging to the buffer.
func watchBuilt(t *testing.T, cfg *config.Config, db *store.Store, logged *bytes.Buffer) (*subsystems, error) {
	t.Helper()
	log := slog.New(slog.NewTextHandler(logged, nil))
	s := &subsystems{cfg: cfg, db: db, log: log, counted: metrics.New(), api: &httpapi.Server{},
		notifier: &notify.Notifier{Store: db, Log: log}}
	if err := s.buildModels(); err != nil {
		t.Fatal(err)
	}
	return s, s.buildArticleWatch()
}

func TestTheConfigurationsArticleSourcesBecomeTheSettings(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	cfg := &config.Config{}
	cfg.Articles.Period = time.Hour
	cfg.Articles.Budget.Articles = 3
	cfg.Articles.Sources = []config.Source{{Name: "a", URL: "https://news.example.com/a.xml", Template: "osv"},
		{Name: "b", URL: "https://news.example.com/b.xml"}}
	var logged bytes.Buffer
	s, err := watchBuilt(t, cfg, db, &logged)
	if err != nil {
		t.Fatal(err)
	}
	kept, err := db.ArticleSources()
	if err != nil || len(kept) != 2 || kept[0].Origin != store.OriginConfig || kept[0].AddedBy != "config.yaml" {
		t.Fatalf("sources kept = %+v, %v", kept, err)
	}
	loaded, err := s.api.ArticleWatch.Kept.Load()
	if err != nil || len(loaded.Sources) != 2 || loaded.Period != time.Hour || loaded.Prefilter || loaded.Budget.Articles != 3 ||
		loaded.Sources[0].Template != "osv" {
		t.Errorf("what the watch reads = %+v, %v", loaded, err)
	}
	if s.articleWatch.Load == nil || !strings.Contains(logged.String(), "now the settings' own") {
		t.Errorf("the watch reads its fields, or the start said nothing: %s", logged.String())
	}

	// Changed in the configuration afterwards, the section is drift: the settings apply,
	// and the start and the page say so.
	cfg.Articles.Period = 2 * time.Hour
	cfg.Articles.Sources = []config.Source{{Name: "a", URL: "https://news.example.com/a.xml"},
		{Name: "b", URL: "https://news.example.com/b2.xml"}, {Name: "c", URL: "https://news.example.com/c.xml"}}
	logged.Reset()
	again, err := watchBuilt(t, cfg, db, &logged)
	if err != nil {
		t.Fatal(err)
	}
	drift := again.api.ArticleWatch.Drift
	if len(drift) != 4 || !strings.Contains(drift[0], "a read by the model, and the settings by the template osv") ||
		!strings.Contains(drift[1], "b2.xml") || !strings.Contains(drift[2], "names c") ||
		!strings.Contains(drift[3], "articles.period is 2h0m0s") || strings.Count(logged.String(), "level=WARN") != 4 {
		t.Errorf("drift = %q, logged %s", drift, logged.String())
	}
	if loaded, _ := again.api.ArticleWatch.Kept.Load(); loaded.Period != time.Hour || len(loaded.Sources) != 2 {
		t.Errorf("the settings changed with the configuration: %+v", loaded)
	}
}

func TestAnArticleWatchRunsWithNoSourceConfigured(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var logged bytes.Buffer
	s, err := watchBuilt(t, &config.Config{}, db, &logged)
	if err != nil {
		t.Fatal(err)
	}
	if _, kept, _ := db.ArticleSettingsKept(); kept {
		t.Error("a configuration naming no source was taken, and would keep a later one from being")
	}
	if s.articleWatch == nil || s.api.ArticleWatch == nil || len(s.api.ArticleWatch.Drift) != 0 {
		t.Fatalf("watch = %v, api = %+v", s.articleWatch, s.api.ArticleWatch)
	}
	if loaded, err := s.api.ArticleWatch.Kept.Load(); err != nil || len(loaded.Sources) != 0 || loaded.Period != 30*time.Minute {
		t.Errorf("what the watch reads = %+v, %v", loaded, err)
	}

	closed, err := store.Open(filepath.Join(t.TempDir(), "closed"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Articles.Sources = []config.Source{{Name: "a", URL: "https://news.example.com/a.xml"}}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	broken := &subsystems{cfg: cfg, db: closed, log: log, counted: metrics.New(), api: &httpapi.Server{},
		notifier: &notify.Notifier{Store: closed, Log: log}}
	if err := broken.buildModels(); err != nil {
		t.Fatal(err)
	}
	closed.Close()
	if err := broken.buildArticleWatch(); err == nil {
		t.Error("the watch was built from a database that does not answer")
	}
}

func TestTheMatcherIsBuiltAsTheConfigurationSays(t *testing.T) {
	off := false
	cfg := &config.Config{Articles: config.Articles{Retrospective: config.Retrospective{Notify: &off,
		ReconcileOnStartup: &off, ReconcilePeriod: 6 * time.Hour, BatchSize: 50}}}
	db, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	m := newMatcher(cfg, db, nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	got := m.Settings()
	if !got.Enabled || got.Notify || got.Period != 6*time.Hour || m.BatchSize != 50 || m.ReconcileOnStart {
		t.Errorf("matcher = %+v, settings %+v", m, got)
	}
}

func TestTheSettingsPageRulesHowInventoriesAreMatched(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	off := false
	cfg := &config.Config{Articles: config.Articles{Retrospective: config.Retrospective{Notify: &off}}}
	var logged bytes.Buffer
	s, err := watchBuilt(t, cfg, db, &logged)
	if err != nil || s.api.Retrospective == nil {
		t.Fatalf("built %v, %v", s.api.Retrospective, err)
	}
	if strings.Contains(logged.String(), "articles.retrospective") {
		t.Errorf("drift before the page saved:\n%s", logged.String())
	}
	if err := s.api.Retrospective.SetRetrospective(articles.RetrospectiveInput{Enabled: true, Notify: true,
		Period: "24h"}, "admin"); err != nil {
		t.Fatal(err)
	}
	logged.Reset()
	if _, err := watchBuilt(t, cfg, db, &logged); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logged.String(), "articles.retrospective differs") {
		t.Errorf("no drift said:\n%s", logged.String())
	}
	m := newMatcher(cfg, db, nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if got := m.Settings(); !got.Notify {
		t.Errorf("the matcher reads %+v, not the page's", got)
	}
}

// The engines' tokens are sealed under the server's secret key, and none is kept without one.
func TestTheEnginesTokensTakeTheSecretKey(t *testing.T) {
	for _, key := range []string{"", "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc="} {
		db, err := store.Open(filepath.Join(t.TempDir(), "db"))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		cfg := &config.Config{}
		cfg.Secrets.Key = key
		s, err := watchBuilt(t, cfg, db, &bytes.Buffer{})
		if err != nil {
			t.Fatal(err)
		}
		if sealer := s.api.ArticleWatch.Kept.(articles.Kept).Sealer; (sealer != nil) != (key != "") {
			t.Errorf("with the key %q, the sealer = %v", key, sealer)
		}
	}
}
