package articles

import (
	"cmp"
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/canarytech-io/saarbar/internal/store"
)

// backlog reads the pending articles no feed listed this cycle: those a spent budget left,
// or a failed reading, once their feed has moved on.  The page is what is read, the feed
// no longer carrying the article.
func (w *Watcher) backlog(ctx context.Context, sources []Source, c *cycle) error {
	pending, err := w.Store.PendingArticles(time.Now().Add(-backlogWindow))
	if err != nil {
		return err
	}
	byName := map[string]Source{}
	for _, s := range sources {
		byName[s.Name] = s
	}
	for _, a := range pending {
		if c.handled[a.ID] {
			continue
		}
		item := Item{GUID: a.GUID, URL: a.URL, Title: a.Title}
		if t, err := store.ParseTime(a.Published); err == nil {
			item.Published = t
		}
		src := cmp.Or(byName[a.Source], Source{Name: a.Source})
		// A template reads the advisory's records, not its page, and asks no model.
		if t, ok := TemplateNamed(src.Template); ok {
			c.handled[a.ID] = true
			if err := w.templated(ctx, src, t, item, a.ID, c); err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				c.fail(src.Name, err)
			}
			continue
		}
		// The page other articles of its source link to as well is a listing, not this
		// article, and the feed that carried its own text no longer lists it: there is
		// nothing of it to read, now or later, so it is given up rather than left pending
		// for good.
		if shared, err := w.Store.SharedAddress(a.Source, a.URL); err != nil {
			return err
		} else if shared {
			c.handled[a.ID] = true
			w.Log.Warn("a pending article's feed no longer lists it, and its page lists others: it is marked failed",
				"source", a.Source, "url", a.URL, "title", a.Title)
			if err := w.Store.ArticleFailed(a.ID, ErrSharedPage, 1); err != nil {
				return err
			}
			continue
		}
		if err := c.room(ctx); err != nil {
			return err
		}
		if !w.afford(c, a.ID) {
			c.free()
			continue
		}
		// The page is fetched in the reading's own place, so that as many are fetched at
		// once as are read: fetched in turn, a page that takes long, or the browser service
		// reading one at a time, left the model's other places idle.
		id := a.ID
		c.read(src.Name, func() error {
			text, links, err := w.text(ctx, item)
			if err != nil {
				// Too slow to answer, or failing for now: skipped, the attempt counted, so that
				// a page that never answers ends the article failed.  A page gone ends it at once.
				if err := w.pageFailed(id, err); err != nil {
					return err
				}
				return fmt.Errorf("%s: %w", item.URL, err)
			}
			if strings.TrimSpace(text) == "" {
				// Its feed no longer carries it, and its page gives no text: a page a script
				// builds, or one gone.  Read again, it would give none again, so it is given up
				// rather than left pending for good.
				w.Log.Warn("a pending article's page gave no text: it is marked failed", "source", src.Name,
					"url", item.URL)
				return w.Store.ArticleFailed(id, ErrNothingToRead, 1)
			}
			if err := w.evidence(id, text, links); err != nil {
				return err
			}
			return w.extract(ctx, src, item, id, text, c)
		})
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	return nil
}
