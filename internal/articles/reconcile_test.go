package articles

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/metrics"
	"github.com/canarytech-io/saarbar/internal/store"
)

// fresh is a matcher over a database as an upgrade leaves it: branches checked and articles
// read, never reconciled.  Each branch named installs left-pad 1.2.0.
func fresh(t *testing.T, branches ...string) (*Matcher, *store.Store, *recorder) {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	for _, name := range branches {
		repo, _ := s.EnsureRepository(store.Unassigned, name, "https://git.example.org/"+name)
		s.AddBranch(repo, "main", nil)
		b, _ := s.FindBranch(name, "main")
		check, _ := s.QueueCheck(b.ID, store.TriggerSchedule)
		if err := s.CompleteCheck(check, store.Result{Packages: []store.Package{npm("left-pad", "1.2.0")}}); err != nil {
			t.Fatal(err)
		}
	}
	rec := &recorder{}
	return &Matcher{Store: s, Notifier: rec, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, s, rec
}

func TestTheFirstReconciliationRecordsTheHistoryQuietly(t *testing.T) {
	m, s, rec := fresh(t, "shop", "blog", "wiki")
	m.BatchSize = 2
	readArticle(t, s, "left-pad flaw", store.Extraction{Vulnerability: true,
		Packages: []store.ArticlePackage{{Ecosystem: "npm", Name: "left-pad", Fixed: "1.3.0"}}})
	// A check made before the first reconciliation records quietly too.
	shop, _ := s.FindBranch("shop", "main")
	check, _ := s.QueueCheck(shop.ID, store.TriggerSchedule)
	s.CompleteCheck(check, store.Result{Packages: []store.Package{npm("left-pad", "1.2.0")}})
	if err := m.MatchInventory(context.Background(), check, shop); err != nil {
		t.Fatal(err)
	}
	if err := m.Reconcile(context.Background(), "start"); err != nil {
		t.Fatal(err)
	}
	all := matches(t, s)
	if len(all) != 3 || len(rec.calls) != 0 {
		t.Fatalf("%d matches, notified %d times, want three recorded quietly", len(all), len(rec.calls))
	}
	state, _ := s.Retrospective()
	if state.BootstrappedAt == "" || state.LastSuccessAt == "" || state.LastError != "" {
		t.Errorf("state = %+v", state)
	}

	// From then on, what a reconciliation finds is news: an article read while the article
	// watch's own matching failed, say.
	readArticle(t, s, "left-pad again", store.Extraction{Vulnerability: true,
		Packages: []store.ArticlePackage{{Ecosystem: "npm", Name: "left-pad", Introduced: "1.0.0"}}})
	if err := m.Reconcile(context.Background(), "period"); err != nil {
		t.Fatal(err)
	}
	if len(matches(t, s)) != 6 || len(rec.calls) != 3 {
		t.Errorf("%d matches, notified %d times", len(matches(t, s)), len(rec.calls))
	}
	for _, c := range rec.calls {
		if c.matches[0].Origin != store.OriginReconcile {
			t.Errorf("origin = %q", c.matches[0].Origin)
		}
	}
	// Nothing left to reconcile: nothing more is matched or notified.
	if err := m.Reconcile(context.Background(), "period"); err != nil {
		t.Fatal(err)
	}
	if len(matches(t, s)) != 6 || len(rec.calls) != 3 {
		t.Errorf("reconciled twice: %d matches, notified %d times", len(matches(t, s)), len(rec.calls))
	}
}

func TestAnInterruptedReconciliationGoesOnWithoutRepeating(t *testing.T) {
	m, s, _ := fresh(t, "shop", "blog", "wiki")
	m.BatchSize = 1
	readArticle(t, s, "left-pad flaw", store.Extraction{Vulnerability: true,
		Packages: []store.ArticlePackage{{Ecosystem: "npm", Name: "left-pad"}}})
	ctx, cancel := context.WithCancel(context.Background())
	counting := &counted{}
	m.Notifier = counting
	// Stopped once the first branch is matched, as a server is stopped during an upgrade.
	m.Log = slog.New(&stopAfter{n: 1, cancel: cancel})
	if err := m.Reconcile(ctx, "start"); !errors.Is(err, context.Canceled) {
		t.Fatalf("reconcile = %v, want it cancelled", err)
	}
	if n := len(matches(t, s)); n == 0 || n == 3 {
		t.Fatalf("%d matches after the interruption, want some", n)
	}
	if state, _ := s.Retrospective(); state.BootstrappedAt != "" {
		t.Error("an interrupted reconciliation counts as the first completed")
	}
	m.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	if err := m.Reconcile(context.Background(), "start"); err != nil {
		t.Fatal(err)
	}
	if n := len(matches(t, s)); n != 3 || counting.calls != 0 {
		t.Errorf("%d matches, notified %d times, want three, quietly", n, counting.calls)
	}
}

// counted counts the notifications.
type counted struct{ calls int }

func (c *counted) NotifyArticleMatches(context.Context, store.Branch, store.Article, []store.ArticleMatch) error {
	c.calls++
	return nil
}

// stopAfter is a log handler that cancels once n matches were logged.
type stopAfter struct {
	n      int
	cancel func()
}

func (h *stopAfter) Enabled(context.Context, slog.Level) bool { return true }
func (h *stopAfter) Handle(_ context.Context, r slog.Record) error {
	if r.Message == "inventory matched against the articles read" {
		if h.n--; h.n == 0 {
			h.cancel()
		}
	}
	return nil
}
func (h *stopAfter) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *stopAfter) WithGroup(string) slog.Handler      { return h }

func TestReconcilingMayBeTurnedOff(t *testing.T) {
	m, s, _ := fresh(t, "shop")
	readArticle(t, s, "left-pad flaw", store.Extraction{Vulnerability: true,
		Packages: []store.ArticlePackage{{Ecosystem: "npm", Name: "left-pad"}}})
	m.Settings = func() Retrospective { return Retrospective{} }
	if err := m.Reconcile(context.Background(), "start"); err != nil || len(matches(t, s)) != 0 {
		t.Errorf("reconciled while turned off: %v", err)
	}
}

func TestRunReconcilesOnStartAndWhenWoken(t *testing.T) {
	m, s, _ := fresh(t, "shop")
	m.ReconcileOnStart = true
	m.Settings = func() Retrospective { return Retrospective{Enabled: true, Notify: true, Period: time.Hour} }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { m.Run(ctx); close(done) }()
	waitFor(t, func() bool { st, _ := s.Retrospective(); return st.LastSuccessAt != "" })
	first, _ := s.Retrospective()

	readArticle(t, s, "left-pad flaw", store.Extraction{Vulnerability: true,
		Packages: []store.ArticlePackage{{Ecosystem: "npm", Name: "left-pad"}}})
	time.Sleep(1100 * time.Millisecond) // the stored times count seconds
	m.Wake()
	waitFor(t, func() bool { st, _ := s.Retrospective(); return st.LastRunAt != first.LastRunAt })
	if len(matches(t, s)) != 1 {
		t.Errorf("woken, %d matches", len(matches(t, s)))
	}
	cancel()
	<-done
}

func TestMatchingIsCountedAndAFailingStoreIsReported(t *testing.T) {
	m, s, _ := fresh(t, "shop")
	m.Metrics = metrics.New()
	m.Settings = RetrospectiveKept{Store: s, Matcher: m, Configured: DefaultRetrospective}.Settings
	readArticle(t, s, "left-pad flaw", store.Extraction{Vulnerability: true,
		Packages: []store.ArticlePackage{{Ecosystem: "npm", Name: "left-pad"}}})
	if err := m.Reconcile(context.Background(), "start"); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	w := metrics.NewWriter(&b)
	m.Metrics.Write(w)
	for _, want := range []string{`saarbar_article_retrospective_runs_total{trigger="start",result="ok"} 1`,
		`saarbar_article_retrospective_matches_total{origin="reconcile"} 1`,
		"saarbar_article_retrospective_packages_total 1"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("metrics lack %s:\n%s", want, b.String())
		}
	}

	// A store that cannot be read: the reconciliation fails, and the settings fall back on
	// the configuration's.
	s.Close()
	if err := m.Reconcile(context.Background(), "period"); err == nil {
		t.Error("a reconciliation over a closed store succeeded")
	}
	if got := m.Settings(); got != DefaultRetrospective {
		t.Errorf("settings = %+v, want the configuration's", got)
	}
	if _, err := (RetrospectiveKept{Store: s}).Overview(); err == nil {
		t.Error("an overview over a closed store succeeded")
	}
}
