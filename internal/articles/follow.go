package articles

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/canarytech-io/saarbar/internal/fetch"
	"github.com/canarytech-io/saarbar/internal/store"
)

// FeedArticle is an article as another server's article feed gives it: where it was found,
// what that server's model read in it, and what tells it derived from another, so that the
// server taking it joins it to the others as the first did.  Its text is not given.
type FeedArticle struct {
	// Seq numbers the reading: the feed is followed by the last one taken.
	Seq       int64  `json:"seq"`
	Source    string `json:"source"`
	GUID      string `json:"guid"`
	URL       string `json:"url,omitempty"`
	Title     string `json:"title,omitempty"`
	Published string `json:"published,omitempty"`
	SeenAt    string `json:"seen_at"`
	Extractor string `json:"extractor,omitempty"`
	Prompt    string `json:"prompt,omitempty"`
	store.Extraction
	Fingerprint string   `json:"fingerprint,omitempty"`
	Sketch      []uint32 `json:"sketch,omitempty"`
	Links       []string `json:"links,omitempty"`
}

// FeedPage is one page of the feed: the articles read after the number asked, Next the
// number to ask for next, and More whether more were read already.
type FeedPage struct {
	Articles []FeedArticle `json:"articles"`
	Next     int64         `json:"next"`
	More     bool          `json:"more"`
}

// Engine is another saarbar whose article feed the watch takes, beside reading the sources
// with its own model: its name, its address, the token of an integration it accepts on
// GET /v1/feed/articles, and the number of the last reading taken.  Broken says why its
// token could not be opened, which its taking then reports.
type Engine struct {
	Name   string
	URL    string
	Token  string
	After  int64
	Broken error
}

// maxFeedPage bounds what one page of a feed may weigh, articles with their sketches.
const maxFeedPage = 32 << 20

// follow takes what an engine read since the last reading taken, page by page: each article
// is recorded as read by the model that read it there, and matched to the branches.  One the
// engine saw before backlogWindow is recorded without being matched, so that an engine added
// does not notify of the whole of its history.  How it went is kept on the engine.  The
// caller holds the watch's lock, and groups the articles after.
func (w *Watcher) follow(ctx context.Context, e Engine) error {
	if e.Broken != nil {
		err := fmt.Errorf("its token: %w", e.Broken)
		return errors.Join(err, w.Store.RecordEngineTaking(e.Name, e.After, 0, err))
	}
	after := e.After
	since := store.Stamp(time.Now().Add(-backlogWindow))
	var taken, matched int
	var failures []error
	for {
		page, err := w.feedPage(ctx, e, after)
		if err != nil {
			failures = append(failures, err)
			break
		}
		for _, a := range page.Articles {
			id, err := w.take(a)
			if err != nil {
				failures = append(failures, fmt.Errorf("taking %s: %w", a.URL, err))
				break
			}
			taken++
			if a.Vulnerability && a.SeenAt >= since {
				matched++
				if err := w.matcher().MatchArticle(ctx, id, a.Extraction); err != nil {
					failures = append(failures, fmt.Errorf("matching %s: %w", a.URL, err))
				}
			}
		}
		if len(failures) > 0 {
			break
		}
		// The number is kept page by page, so that a page failing later costs only itself.
		after = max(after, page.Next)
		if err := w.Store.RecordEngineTaking(e.Name, after, taken, nil); err != nil {
			return err
		}
		if !page.More || len(page.Articles) == 0 || ctx.Err() != nil {
			break
		}
	}
	err := errors.Join(failures...)
	if err != nil {
		if rerr := w.Store.RecordEngineTaking(e.Name, after, taken, err); rerr != nil {
			err = errors.Join(err, rerr)
		}
	}
	if taken > 0 {
		w.Log.Info("articles taken", "engine", e.Name, "url", e.URL, "articles", taken, "matched", matched, "next", after)
	}
	return err
}

// take records an article of the feed as read, with what tells it derived from another.
func (w *Watcher) take(a FeedArticle) (int64, error) {
	seen := a.SeenAt
	if _, err := store.ParseTime(seen); err != nil {
		seen = store.Now()
	}
	id, err := w.Store.TakeArticle(store.Article{Source: a.Source, GUID: a.GUID, URL: a.URL, Title: a.Title,
		Published: a.Published, SeenAt: seen})
	if err != nil {
		return 0, err
	}
	if err := w.Store.ArticleExtracted(id, a.Extractor, a.Prompt, a.Extraction); err != nil {
		return 0, err
	}
	if a.Fingerprint != "" || len(a.Sketch) > 0 || len(a.Links) > 0 {
		if err := w.Store.ArticleEvidence(id, a.Fingerprint, a.Sketch, a.Links); err != nil {
			return 0, err
		}
	}
	return id, nil
}

// feedPage asks the followed server for the articles read after a number.
func (w *Watcher) feedPage(ctx context.Context, e Engine, after int64) (FeedPage, error) {
	return feedPage(ctx, w.EngineHTTP, e, after, 0)
}

// feedPage asks an engine for the articles read after a number, at most limit of them, or
// as many as it gives unless limit is set.
func feedPage(ctx context.Context, client *http.Client, e Engine, after int64, limit int) (FeedPage, error) {
	address := strings.TrimRight(e.URL, "/") + "/v1/feed/articles?after=" + url.QueryEscape(strconv.FormatInt(after, 10))
	if limit > 0 {
		address += "&limit=" + strconv.Itoa(limit)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return FeedPage{}, err
	}
	if e.Token != "" {
		req.Header.Set("Authorization", "Bearer "+e.Token)
	}
	req.Header.Set("Accept", "application/json")
	if client == nil {
		client = fetch.ServiceClient(2 * time.Minute)
	}
	res, err := client.Do(req)
	if err != nil {
		return FeedPage{}, fmt.Errorf("reading the feed of %s: %w", e.URL, err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return FeedPage{}, fmt.Errorf("reading the feed of %s: it answered %s", e.URL, res.Status)
	}
	var page FeedPage
	if err := json.NewDecoder(io.LimitReader(res.Body, maxFeedPage)).Decode(&page); err != nil {
		return FeedPage{}, fmt.Errorf("reading the feed of %s: %w", e.URL, err)
	}
	return page, nil
}
