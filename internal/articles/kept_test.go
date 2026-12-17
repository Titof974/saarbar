package articles

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/fetch"
	"github.com/canarytech-io/saarbar/internal/store"
)

// A source is read from outside the server's network: an admin who adds one does not
// thereby read what the server alone reaches.
func TestASourceInsideIsRefused(t *testing.T) {
	w, s, f, _, _ := setup(t)
	f.add("1", "One", "one", time.Now())
	w.HTTP = &http.Client{Transport: fetch.Outward()}
	k := Kept{Store: s, Watch: w}
	err := k.AddSource(context.Background(), SourceInput{Name: "inside", URL: w.Sources[0].URL}, "admin@example.org")
	if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "own network") {
		t.Errorf("AddSource of an address inside = %v", err)
	}
}

func TestKeptSourcesAreCheckedAndGivenToTheWatch(t *testing.T) {
	w, s, f, _, _ := setup(t)
	f.add("1", "One", "one", time.Now())
	feed := w.Sources[0].URL
	k := Kept{Store: s, Watch: w}
	ctx := context.Background()

	// Never kept, the settings are the defaults, with no source and no prefilter, so that
	// the model reads every article, as with articles.prefilter left out of the
	// configuration.
	o, err := k.Overview()
	if err != nil || o.Period != "30m0s" || o.Settings.Prefilter || len(o.Sources) != 0 {
		t.Errorf("the defaults = %+v, %v", o, err)
	}
	if got, err := k.Load(); err != nil || got.Period != defaultPeriod || got.Prefilter || len(got.Sources) != 0 {
		t.Errorf("what the watch reads by default = %+v, %v", got, err)
	}
	if got, err := (Kept{Store: s, Watch: w, Prefilter: true}).Load(); err != nil || !got.Prefilter {
		t.Errorf("with the configuration's prefilter, the watch reads %+v, %v", got, err)
	}

	for _, bad := range []SourceInput{
		{Name: "", URL: feed},
		{Name: "a/b", URL: feed},
		{Name: "ok", URL: "ftp://example.org/feed"},
		{Name: "ok", URL: feed + "/none"},
	} {
		if err := k.AddSource(ctx, bad, "admin@example.org"); !errors.Is(err, ErrInvalid) {
			t.Errorf("AddSource(%+v) = %v; want ErrInvalid", bad, err)
		}
	}
	if err := k.AddSource(ctx, SourceInput{Name: "oss", URL: feed}, "admin@example.org"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-w.wakeup():
	default:
		t.Error("a source added did not wake the watch")
	}
	if err := k.AddSource(ctx, SourceInput{Name: "oss", URL: feed}, "admin@example.org"); !errors.Is(err, store.ErrExists) {
		t.Errorf("adding the name again = %v", err)
	}
	if err := k.AddSource(ctx, SourceInput{Name: "other", URL: feed}, "admin@example.org"); err != nil {
		t.Fatal(err)
	}

	paused := true
	if err := k.ChangeSource(ctx, "other", SourceInput{Paused: &paused}, "admin@example.org"); err != nil {
		t.Fatal(err)
	}
	got, err := k.Load()
	if err != nil || len(got.Sources) != 1 || got.Sources[0] != (Source{Name: "oss", URL: feed}) {
		t.Errorf("what the watch reads, one source paused = %+v, %v", got.Sources, err)
	}
	if err := k.ChangeSource(ctx, "oss", SourceInput{}, "admin@example.org"); !errors.Is(err, ErrInvalid) {
		t.Errorf("a change of nothing = %v", err)
	}
	if err := k.ChangeSource(ctx, "oss", SourceInput{URL: feed + "/none"}, "admin@example.org"); !errors.Is(err, ErrInvalid) ||
		err.Error() != feed+"/none answers no RSS or Atom feed" {
		t.Errorf("an address that is no feed = %v", err)
	}
	if err := k.ChangeSource(ctx, "none", SourceInput{URL: feed}, "admin@example.org"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("a change of no source = %v", err)
	}
	resumed := false
	if err := k.ChangeSource(ctx, "other", SourceInput{URL: feed + "?v=2", Paused: &resumed}, "admin@example.org"); err != nil {
		t.Fatal(err)
	}
	if got, _ := k.Load(); len(got.Sources) != 2 || got.Sources[1].URL != feed+"?v=2" {
		t.Errorf("resumed and moved = %+v", got.Sources)
	}
	if err := k.RemoveSource("other"); err != nil {
		t.Fatal(err)
	}

	for _, bad := range []SettingsInput{{Period: "soon"}, {Period: "30s"}, {Period: "200h"}, {Period: "1h", BudgetTokens: -1}} {
		if err := k.SetSettings(bad, "admin@example.org"); !errors.Is(err, ErrInvalid) {
			t.Errorf("SetSettings(%+v) = %v; want ErrInvalid", bad, err)
		}
	}
	if err := k.SetSettings(SettingsInput{Period: "2h", BudgetArticles: 5}, "admin@example.org"); err != nil {
		t.Fatal(err)
	}
	if got, _ := k.Load(); got.Period != 2*time.Hour || got.Prefilter || got.Budget.Articles != 5 {
		t.Errorf("the settings set = %+v", got)
	}

	// Without a watch, an address is only checked for being one.
	bare := Kept{Store: s}
	if err := bare.AddSource(ctx, SourceInput{Name: "unread", URL: "https://example.org/feed.xml"}, "admin@example.org"); err != nil {
		t.Errorf("a source kept without a watch = %v", err)
	}
}
