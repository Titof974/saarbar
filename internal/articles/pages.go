package articles

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/canarytech-io/saarbar/internal/families"
	"github.com/canarytech-io/saarbar/internal/fetch"
)

// ownText marks the items that link to the same page as another as carrying the whole of
// their text.  Such a page is a listing of them all, an index of upcoming advisories, not
// any one of them: read for each, it would give the model every item but the one it reads,
// at many times the length, past what the model takes at once.
func ownText(items []Item) []Item {
	linked := map[string]int{}
	for _, it := range items {
		linked[it.URL]++
	}
	out := slices.Clone(items)
	for i, it := range out {
		if it.URL != "" && linked[it.URL] > 1 {
			out[i].Full = true
		}
	}
	return out
}

// slowPage answers an article whose page did not answer within readTimeout.
func slowPage() error {
	return fmt.Errorf("its page took longer than %s to answer: skipped", readTimeout)
}

// ErrPageGone is in the error of an article whose page answered that it is not there, 404
// or 410: read again, it would answer the same, so the article is given up at once.
var ErrPageGone = errors.New("its page is gone")

type goneError struct{ error }

func (e goneError) Unwrap() []error { return []error{e.error, ErrPageGone} }

// unreadPage is why an article's page gave none of its text: gone, or failing for now, a
// rate limit, a server down or a connection cut, which counts an attempt as any failure.
func unreadPage(err error) error {
	var status *fetch.StatusError
	if errors.As(err, &status) && (status.Code == http.StatusNotFound || status.Code == http.StatusGone) {
		return goneError{fmt.Errorf("its page is gone: %w", err)}
	}
	return fmt.Errorf("its page could not be read: %w", err)
}

// pageFailed records an article whose page could not be read: given up at once when the
// page is gone, counted as one failed attempt otherwise.
func (w *Watcher) pageFailed(id int64, err error) error {
	attempts := maxAttempts
	if errors.Is(err, ErrPageGone) {
		attempts = 1
	}
	return w.Store.ArticleFailed(id, err, attempts)
}

// text is the article as plain text: what the feed carries, or the article's page when
// that is only a summary; and the addresses whichever was read links to.  It answers
// slowPage's error when the page did not answer in time, which skips the article: a page held up
// does not hold up the reading.  A page that fails otherwise leaves the feed's summary to be
// read; with no summary to fall back on, it answers why the page gave nothing, which
// pageFailed records.
func (w *Watcher) text(ctx context.Context, item Item) (string, []string, error) {
	text, links := item.Text, item.Links
	if !item.Full && len(text) < shortText && strings.HasPrefix(item.URL, "http") {
		reading, cancel := context.WithTimeout(ctx, readTimeout)
		page, err := w.get(reading, item.URL, 8<<20)
		cancel()
		if err != nil {
			w.Log.Warn("reading an article's page", "url", item.URL, "err", err)
			if ctx.Err() == nil && errors.Is(err, context.DeadlineExceeded) {
				return text, links, slowPage()
			}
			if ctx.Err() == nil && strings.TrimSpace(text) == "" {
				return text, links, unreadPage(err)
			}
		} else if t := Text(string(page)); len(t) > len(text) {
			text = t
			links = Links(string(page), item.URL)
		}
	}
	if len(text) > maxText {
		text = strings.ToValidUTF8(text[:maxText], "") + "\n[the rest of the page is left out]"
	}
	return text, links, nil
}

// evidence records what tells the article derived from another, before it is read.
func (w *Watcher) evidence(id int64, text string, links []string) error {
	fp := ""
	if f := families.Fingerprint(text); f != 0 {
		fp = fmt.Sprintf("%016x", f)
	}
	return w.Store.ArticleEvidence(id, fp, families.Sketch(text), links)
}
