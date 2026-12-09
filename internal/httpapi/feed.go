package httpapi

import (
	"fmt"
	"net/http"
	"strconv"

	"github.com/canarytech-io/saarbar/internal/articles"
)

// feedLimit and maxFeedLimit bound how many articles one request of the feed answers.
const (
	feedLimit    = 100
	maxFeedLimit = 500
)

// FeedArticle and ArticleFeed are the feed's article and page, as the server following
// it reads them.
type (
	FeedArticle = articles.FeedArticle
	ArticleFeed = articles.FeedPage
)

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
