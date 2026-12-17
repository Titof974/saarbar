package articles

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/store"
)

// The cleanup's bounds are positive numbers, or none, within reason; the overview says them
// with how many articles are kept and the room they take.
func TestTheCleanupIsKeptWithinItsBounds(t *testing.T) {
	_, s, _, _, _ := setup(t)
	k := Kept{Store: s}
	for _, bad := range []CleanupInput{{KeepDays: -1}, {KeepArticles: -1}, {KeepMB: -1}, {KeepDays: MaxKeepDays + 1},
		{KeepArticles: MaxKeepArticles + 1}, {KeepMB: MaxKeepMB + 1}} {
		if err := k.SetCleanup(bad, "admin@example.org"); !errors.Is(err, ErrInvalid) {
			t.Errorf("SetCleanup(%+v) = %v, want refused", bad, err)
		}
	}
	if err := k.SetCleanup(CleanupInput{KeepDays: 90, KeepMB: 500}, "admin@example.org"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddArticle(store.Article{Source: "oss", GUID: "1", State: store.ArticleUnrelated}); err != nil {
		t.Fatal(err)
	}
	o, err := k.Overview()
	if err != nil || o.Cleanup.KeepDays != 90 || o.Cleanup.KeepMB != 500 || o.Cleanup.KeepArticles != 0 ||
		o.Library.Articles != 1 || o.Library.Bytes <= 0 {
		t.Errorf("overview = %+v %+v, %v", o.Cleanup, o.Library, err)
	}
	// Cleaned up now, an article past the age is taken away, the room given back.
	old, err := s.TakeArticle(store.Article{Source: "oss", GUID: "2", SeenAt: store.Stamp(time.Now().AddDate(-1, 0, 0))})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ArticleExtracted(old, "test:model", PromptVersion, store.Extraction{}); err != nil {
		t.Fatal(err)
	}
	if n, err := k.CleanUp(); err != nil || n != 1 {
		t.Errorf("cleaned up %d, %v; want the year-old article", n, err)
	}
}

// Each reading cleans the articles up as kept.  An article it took away that its feed still
// lists is not recorded, nor read, again.
func TestAReadingCleansTheArticlesUp(t *testing.T) {
	w, s, f, x, _ := setup(t)
	ctx := context.Background()
	w.Prefilter = false
	w.Poll(ctx) // the first reading of an empty feed
	old, err := s.TakeArticle(store.Article{Source: "oss", GUID: "1", Title: "lodash long ago",
		SeenAt: store.Stamp(time.Now().AddDate(0, 0, -40))})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ArticleExtracted(old, "test:model", PromptVersion, store.Extraction{}); err != nil {
		t.Fatal(err)
	}
	f.add("1", "lodash long ago", "lodash before 4.17.21 is affected", time.Now().AddDate(0, 0, -40))
	x.answers["lodash long ago"] = store.Extraction{}
	k := Kept{Store: s, Watch: w}
	if n, err := k.CleanUp(); err != nil || n != 0 {
		t.Errorf("a cleanup with no bound took %d away, %v", n, err)
	}
	if err := k.SetCleanup(CleanupInput{KeepDays: 30}, "admin@example.org"); err != nil {
		t.Fatal(err)
	}
	if err := w.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Article(old); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("an article past the cleanup's age = %v, want taken away", err)
	}
	if err := w.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	if _, state, _, seen, _ := s.ArticleState("oss", "1"); !seen || state != store.ArticlePruned || len(x.read) != 0 {
		t.Errorf("listed again, the article is %q (seen %v), read %v; want left taken away", state, seen, x.read)
	}
	if n, err := k.CleanUp(); err != nil || n != 0 {
		t.Errorf("a cleanup with nothing left to take away took %d, %v", n, err)
	}
}

// A store that cannot be read fails the overview and the cleanup rather than answering
// nothing.
func TestACleanupOfAStoreClosedFails(t *testing.T) {
	w, s, _, _, _ := setup(t)
	k := Kept{Store: s, Watch: w}
	s.Close()
	if _, err := k.Overview(); err == nil {
		t.Error("the overview of a closed store succeeded")
	}
	if _, err := k.CleanUp(); err == nil {
		t.Error("cleaning up a closed store succeeded")
	}
	if err := w.cleanUp(); err == nil {
		t.Error("a reading's cleanup of a closed store succeeded")
	}
}
