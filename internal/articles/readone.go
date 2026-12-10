package articles

import (
	"context"
	"errors"
	"strings"

	"github.com/canarytech-io/saarbar/internal/store"
)

// ErrAlreadyRead answers a request to read an article the model has already read.
var ErrAlreadyRead = errors.New("the model has already read this article")

// ErrRefused answers a request to read an article the model server refused for now, or
// could not answer while it answered nothing else: it stays pending, no attempt counted.
var ErrRefused = errors.New("the model server cannot read it for now: the article stays pending, to be read later")

// ErrNothingToRead answers a request to read an article whose page gave no text.
var ErrNothingToRead = errors.New("the article's page gave nothing to read: it stays pending")

// ReadArticle has the model read one article now, rather than at the next reading of the
// sources: a pending one, or one whose readings all failed, which is given one more.  The
// budget does not bound it, since someone asked for it, but the rate does.  It goes on
// beside a cycle under way rather than waiting for it.  Its page is what is read, the feed
// having moved on.  It answers
// store.ErrNotFound for no such article, ErrAlreadyRead, ErrNoModel, ErrNothingToRead, or
// the model's failure, which counts against the article's attempts as any other.
func (w *Watcher) ReadArticle(ctx context.Context, id int64) error {
	a, err := w.Store.Article(id)
	if err != nil {
		return err
	}
	if a.State == store.ArticleExtracted {
		return ErrAlreadyRead
	}
	settings := w.settings()
	item := Item{GUID: a.GUID, URL: a.URL, Title: a.Title}
	if t, err := store.ParseTime(a.Published); err == nil {
		item.Published = t
	}
	text, links := w.text(ctx, item)
	if strings.TrimSpace(text) == "" {
		return ErrNothingToRead
	}
	if err := w.evidence(a.ID, text, links); err != nil {
		return err
	}
	c := &cycle{gap: gap(settings.RatePerMinute), handled: map[int64]bool{a.ID: true}}
	if err := w.extract(ctx, Source{Name: a.Source}, item, a.ID, text, c); err != nil {
		return err
	}
	if c.unread > 0 {
		return ErrNoModel
	}
	if c.refused > 0 {
		return ErrRefused
	}
	return nil
}
