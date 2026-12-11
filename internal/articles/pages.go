package articles

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/canarytech-io/saarbar/internal/families"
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

// text is the article as plain text: what the feed carries, or the article's page when
// that is only a summary; and the addresses whichever was read links to.  It answers
// slowPage's error when the page did not answer in time, which skips the article: a page held up
// does not hold up the reading.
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
