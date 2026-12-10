package articles

import (
	"context"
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

// text is the article as plain text: what the feed carries, or the article's page when
// that is only a summary; and the addresses whichever was read links to.
func (w *Watcher) text(ctx context.Context, item Item) (string, []string) {
	text, links := item.Text, item.Links
	if !item.Full && len(text) < shortText && strings.HasPrefix(item.URL, "http") {
		page, err := w.get(ctx, item.URL, 8<<20)
		if err != nil {
			w.Log.Warn("reading an article's page", "url", item.URL, "err", err)
		} else if t := Text(string(page)); len(t) > len(text) {
			text = t
			links = Links(string(page), item.URL)
		}
	}
	if len(text) > maxText {
		text = strings.ToValidUTF8(text[:maxText], "") + "\n[the rest of the page is left out]"
	}
	return text, links
}

// evidence records what tells the article derived from another, before it is read.
func (w *Watcher) evidence(id int64, text string, links []string) error {
	fp := ""
	if f := families.Fingerprint(text); f != 0 {
		fp = fmt.Sprintf("%016x", f)
	}
	return w.Store.ArticleEvidence(id, fp, families.Sketch(text), links)
}
