package httpapi

import (
	"fmt"
	"net/http"
	"strconv"

	"github.com/canarytech-io/saarbar/internal/store"
)

// feedLimit and maxFeedLimit bound how many articles one request of the feed answers.
const (
	feedLimit    = 100
	maxFeedLimit = 500
)

// FeedArticle is an article as the feed gives it: where it was found, what the model read
// in it, and what tells it derived from another, so that the server that takes it joins it
// to the others as this one does.  Its text is not given.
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

// ArticleFeed is one page of the feed: the articles read after the number asked, Next the
// number to ask for next, and More whether more were read already.
type ArticleFeed struct {
	Articles []FeedArticle `json:"articles"`
	Next     int64         `json:"next"`
	More     bool          `json:"more"`
}

// feedNumber reads a whole number of the query, def when it is not given.
func feedNumber(r *http.Request, name string, def, least, most int64) (int64, error) {
	raw := r.URL.Query().Get(name)
	if raw == "" {
		return def, nil
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n < least || n > most {
		return 0, fmt.Errorf("%s must be a whole number from %d to %d", name, least, most)
	}
	return n, nil
}

// handleArticleFeed answers the articles the model read after a reading, in the order it
// read them: GET /v1/feed/articles?after=<seq>&limit=<n>.  Another server follows it to
// take what this one reads rather than read the articles itself.  The articles are
// everyone's, as the weekly report's are.
func (s *Server) handleArticleFeed(w http.ResponseWriter, r *http.Request) {
	after, err := feedNumber(r, "after", 0, 0, 1<<62)
	if err != nil {
		s.fail(w, http.StatusBadRequest, err)
		return
	}
	limit, err := feedNumber(r, "limit", feedLimit, 1, maxFeedLimit)
	if err != nil {
		s.fail(w, http.StatusBadRequest, err)
		return
	}
	// One more than asked tells whether more are waiting.
	read, err := s.Store.ReadArticles(after, int(limit)+1)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	feed := ArticleFeed{Articles: []FeedArticle{}, Next: after, More: len(read) > int(limit)}
	if feed.More {
		read = read[:limit]
	}
	for _, a := range read {
		feed.Articles = append(feed.Articles, FeedArticle{Seq: a.ReadSeq, Source: a.Source, GUID: a.GUID,
			URL: a.URL, Title: a.Title, Published: a.Published, SeenAt: a.SeenAt, Extractor: a.Extractor,
			Prompt: a.Prompt, Extraction: a.Extraction, Fingerprint: a.Fingerprint, Sketch: a.Sketch, Links: a.Links})
		feed.Next = a.ReadSeq
	}
	writeJSON(w, http.StatusOK, feed)
}
