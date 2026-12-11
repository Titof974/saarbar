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

// ErrSharedPage marks failed a pending article its feed no longer lists, whose page is a
// listing other articles of its source link to as well: nothing of its own is left to read.
var ErrSharedPage = errors.New("its feed no longer lists it, and its page lists other articles: there is nothing of its own to read")

// ErrNothingToRead answers a request to read an article whose page gave no text, which is
// then marked failed: read again, it would give none again.
var ErrNothingToRead = errors.New("the article's page gave nothing to read: it is marked failed")

// ReadArticle has the model read one article now, rather than at the next reading of the
// sources: a pending one, or one whose readings all failed, which is given one more.  The
// budget does not bound it, since someone asked for it, but the rate does.  It goes on
// beside a cycle under way rather than waiting for it.  Its page is what is read, the feed
// having moved on, or, when its source has a template, its records, no model asked.  It
// answers store.ErrNotFound for no such article, ErrAlreadyRead, ErrNoModel,
// ErrNothingToRead, or the failure of the model or the template, which counts against the
// article's attempts as any other.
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
	c := &cycle{gap: gap(settings.RatePerMinute), handled: map[int64]bool{a.ID: true}}
	for _, src := range settings.Sources {
		if t, ok := TemplateNamed(src.Template); ok && src.Name == a.Source {
			return w.templated(ctx, src, t, item, a.ID, c)
		}
	}
	text, links, err := w.text(ctx, item)
	if err != nil {
		if ferr := w.Store.ArticleFailed(a.ID, err, maxAttempts); ferr != nil {
			return ferr
		}
		return err
	}
	if strings.TrimSpace(text) == "" {
		if err := w.Store.ArticleFailed(a.ID, ErrNothingToRead, 1); err != nil {
			return err
		}
		return ErrNothingToRead
	}
	if err := w.evidence(a.ID, text, links); err != nil {
		return err
	}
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
