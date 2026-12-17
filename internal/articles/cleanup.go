package articles

import (
	"time"

	"github.com/canarytech-io/saarbar/internal/store"
)

// The cleanup's bounds: past ten years, a hundred million articles or a terabyte, a bound
// is a mistake rather than a wish.
const (
	MaxKeepDays     = 3650
	MaxKeepArticles = 100_000_000
	MaxKeepMB       = 1_000_000
)

// cleanupFloor is how recently seen an article must be for no cleanup to take it away: the
// backlog still reads it, and its feed most likely lists it.
const cleanupFloor = backlogWindow

// CleanupInput is how the articles are to be cleaned up: past an age in days, a number of
// articles and a size in megabytes, zero for no bound.
type CleanupInput struct {
	KeepDays     int `json:"keep_days"`
	KeepArticles int `json:"keep_articles"`
	KeepMB       int `json:"keep_mb"`
}

// SetCleanup changes how the articles are cleaned up, from the next reading.
func (k Kept) SetCleanup(in CleanupInput, by string) error {
	if in.KeepDays < 0 || in.KeepArticles < 0 || in.KeepMB < 0 {
		return refuse("a bound is a positive number, or 0 for none")
	}
	if in.KeepDays > MaxKeepDays || in.KeepArticles > MaxKeepArticles || in.KeepMB > MaxKeepMB {
		return refuse("the bounds are at most %d days, %d articles and %d MB", MaxKeepDays, MaxKeepArticles, MaxKeepMB)
	}
	return k.Store.SetArticleCleanup(store.ArticleCleanup{KeepDays: in.KeepDays, KeepArticles: in.KeepArticles,
		KeepMB: in.KeepMB, UpdatedBy: by})
}

// CleanUp cleans the articles up now, as kept, and gives the room it freed back to the
// disk.  It answers how many it took away.
func (k Kept) CleanUp() (int, error) {
	c, err := k.Store.ArticleCleanupKept()
	if err != nil || !c.On() {
		return 0, err
	}
	now := time.Now()
	n, err := k.Store.CleanUpArticles(c, now, now.Add(-cleanupFloor))
	if err != nil || n == 0 {
		return n, err
	}
	return n, k.Store.Vacuum()
}

// cleanUp takes away the articles past the cleanup's bounds after a reading.  The room
// freed is left to the articles read next rather than given back to the disk: writing the
// whole database again at each reading would cost more than the room is worth.
func (w *Watcher) cleanUp() error {
	c, err := w.Store.ArticleCleanupKept()
	if err != nil || !c.On() {
		return err
	}
	now := time.Now()
	n, err := w.Store.CleanUpArticles(c, now, now.Add(-cleanupFloor))
	if n > 0 {
		w.Log.Info("articles cleaned up", "articles", n, "keep_days", c.KeepDays, "keep_articles", c.KeepArticles,
			"keep_mb", c.KeepMB)
	}
	return err
}
