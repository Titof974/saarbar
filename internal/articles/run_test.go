package articles

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/store"
)

func TestTheWatchReadsItsSettingsAtEachReading(t *testing.T) {
	w, s, f, x, _ := setup(t)
	url := w.Sources[0].URL
	if err := s.AddArticleSource(store.ArticleSource{Name: "oss", URL: url, AddedBy: "admin@example.org"}); err != nil {
		t.Fatal(err)
	}
	// What the fields say is not read once Load gives the settings: at first, no source.
	var settings atomic.Value
	settings.Store(Settings{})
	w.Load = func() (Settings, error) { return settings.Load().(Settings), nil }
	f.add("1", "lodash flaw", "lodash is affected", time.Now())
	x.answers["lodash flaw"] = store.Extraction{}
	if err := w.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if seen, _ := s.SourceSeen("oss"); seen {
		t.Error("a source the settings do not give was read")
	}

	settings.Store(Settings{Sources: []Source{{Name: "oss", URL: url}}, Prefilter: true, Budget: Budget{Articles: 1}})
	if err := w.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if strings.Join(x.read, ",") != "lodash flaw" {
		t.Errorf("read %v; want the article, once the settings give its source", x.read)
	}
	kept, _ := s.ArticleSources()
	if kept[0].ReadItems != 1 || kept[0].ReadOKAt == "" || kept[0].ReadError != "" {
		t.Errorf("the reading recorded = %+v", kept[0])
	}

	// A source that fails is recorded with why, and the others are read.
	settings.Store(Settings{Sources: []Source{{Name: "oss", URL: url + "/none"}}})
	if err := w.Poll(context.Background()); err == nil {
		t.Error("a failing source reported nothing")
	}
	if kept, _ := s.ArticleSources(); kept[0].ReadError == "" || kept[0].ReadItems != 1 {
		t.Errorf("the failed reading recorded = %+v", kept[0])
	}

	// Settings that cannot be read leave the fields to read, and a period of none is the
	// default.
	w.Load = func() (Settings, error) { return Settings{}, errors.New("database gone") }
	if got := w.settings(); len(got.Sources) != 1 || got.Sources[0].Name != "oss" || got.Period != defaultPeriod {
		t.Errorf("settings without Load = %+v", got)
	}
}

func TestWakeReadsTheSourcesBeforeThePeriodEnds(t *testing.T) {
	w, s, f, _, _ := setup(t)
	w.Period = time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { w.Run(ctx); close(done) }()
	// The first reading records the feed's one article; a wake reads the second.
	f.add("1", "Nothing", "nothing installed", time.Now())
	waitFor(t, func() bool { seen, _ := s.SourceSeen("oss"); return seen })
	f.add("2", "Also nothing", "nothing installed either", time.Now())
	w.Wake()
	w.Wake() // a second before it reads is the same wake
	waitFor(t, func() bool { _, _, _, seen, _ := s.ArticleState("oss", "2"); return seen })
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the watch did not stop with its context")
	}
}

// waitFor waits for a condition, failing the test after a few seconds.
func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatal("timed out")
}

func TestFeedReadsAnAddressItems(t *testing.T) {
	w, _, f, _, _ := setup(t)
	f.add("1", "One", "one", time.Now())
	items, err := w.Feed(context.Background(), w.Sources[0].URL)
	if err != nil || len(items) != 1 || items[0].Title != "One" {
		t.Errorf("feed = %+v, %v", items, err)
	}
	if _, err := w.Feed(context.Background(), w.Sources[0].URL+"/none"); err == nil {
		t.Error("a page that is no feed was read as one")
	}
}
