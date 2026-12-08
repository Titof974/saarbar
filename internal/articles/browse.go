package articles

import (
	"context"
	"errors"
	"fmt"

	"github.com/canarytech-io/saarbar/internal/fetch"
)

// Feed reads a feed's items, as they come: what a source's address is checked with before
// it is kept.  A document that is no RSS, RDF or Atom feed, such as the page a moved feed
// sends to, is an error rather than a feed of nothing.  A site that turns the request away,
// or answers a challenge page in place of the feed, is read through the browser, when
// there is one.
func (w *Watcher) Feed(ctx context.Context, url string) ([]Item, error) {
	const limit = 16 << 20
	body, err := fetch.Read(ctx, w.HTTP, url, limit)
	if w.Browser != nil && ctx.Err() == nil && (fetch.Refused(err) || (err == nil && !IsFeed(body))) {
		through, berr := w.Browser.Read(ctx, url, limit)
		switch {
		case berr == nil:
			w.Log.Info("a feed refused a plain request, and was read through the browser", "url", url)
			body, err = through, nil
		case err != nil:
			err = fmt.Errorf("%w; through the browser: %v", err, berr)
		}
	}
	if err != nil {
		return nil, err
	}
	if !IsFeed(body) {
		return nil, ErrNoFeed
	}
	return ParseFeed(body)
}

// get reads a page, through the browser when the site turns the plain request away and
// there is one.
func (w *Watcher) get(ctx context.Context, address string, limit int64) ([]byte, error) {
	body, err := fetch.Read(ctx, w.HTTP, address, limit)
	if err == nil || w.Browser == nil || ctx.Err() != nil || !fetch.Refused(err) {
		return body, err
	}
	through, berr := w.Browser.Read(ctx, address, limit)
	if berr != nil {
		return nil, errors.Join(err, fmt.Errorf("through the browser: %w", berr))
	}
	w.Log.Info("a page refused a plain request, and was read through the browser", "url", address)
	return through, nil
}
