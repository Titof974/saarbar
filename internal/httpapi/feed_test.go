package httpapi

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/store"
)

// readArticle records an article a model read, and returns its id.
func readArticle(t *testing.T, s *store.Store, guid string, e store.Extraction) int64 {
	t.Helper()
	id, err := s.AddArticle(store.Article{Source: "oss", GUID: guid, URL: "https://example.org/" + guid,
		Title: "about " + guid, State: store.ArticlePending})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ArticleExtracted(id, "test:model", "p1", e); err != nil {
		t.Fatal(err)
	}
	return id
}

func getFeed(t *testing.T, url, bearer string) ArticleFeed {
	t.Helper()
	res, raw := send(t, "GET", url, bearer, "")
	var feed ArticleFeed
	if res.StatusCode != http.StatusOK || json.Unmarshal(raw, &feed) != nil {
		t.Fatalf("GET %s = %d %s", url, res.StatusCode, raw)
	}
	return feed
}

// The feed gives what the model read, page by page in the order it read it, with what a
// server taking it needs to match and join it; a reading done again comes again.
func TestTheArticleFeedIsFollowedPageByPage(t *testing.T) {
	ts, s, _ := setup(t)
	if feed := getFeed(t, ts.URL+"/v1/feed/articles", token); len(feed.Articles) != 0 || feed.Next != 0 || feed.More {
		t.Errorf("an empty feed = %+v", feed)
	}
	flaw := store.Extraction{Vulnerability: true, Summary: "prototype pollution", Severity: "high",
		IDs: []string{"CVE-2026-10007"}, Packages: []store.ArticlePackage{{Ecosystem: "npm", Name: "lodash", Fixed: "4.17.21"}}}
	first := readArticle(t, s, "1", flaw)
	if err := s.ArticleEvidence(first, "00ff00ff00ff00ff", []uint32{1, 2, 3}, []string{"https://example.org/advisory"}); err != nil {
		t.Fatal(err)
	}
	readArticle(t, s, "2", store.Extraction{})
	readArticle(t, s, "3", flaw)
	if _, err := s.AddArticle(store.Article{Source: "oss", GUID: "4", State: store.ArticlePending}); err != nil {
		t.Fatal(err)
	}

	page := getFeed(t, ts.URL+"/v1/feed/articles?limit=2", token)
	if len(page.Articles) != 2 || !page.More || page.Next != page.Articles[1].Seq {
		t.Fatalf("the first page = %+v", page)
	}
	a := page.Articles[0]
	if a.GUID != "1" || a.Source != "oss" || a.URL != "https://example.org/1" || a.Extractor != "test:model" ||
		a.Prompt != "p1" || !a.Vulnerability || a.Packages[0].Fixed != "4.17.21" || a.IDs[0] != "CVE-2026-10007" ||
		a.Fingerprint != "00ff00ff00ff00ff" || len(a.Sketch) != 3 || len(a.Links) != 1 || a.SeenAt == "" {
		t.Errorf("an article of the feed = %+v", a)
	}
	rest := getFeed(t, ts.URL+"/v1/feed/articles?limit=2&after="+strconv.FormatInt(page.Next, 10), token)
	if len(rest.Articles) != 1 || rest.More || rest.Articles[0].GUID != "3" {
		t.Errorf("the second page = %+v", rest)
	}
	if err := s.ArticleExtracted(first, "test:model", "p2", flaw); err != nil {
		t.Fatal(err)
	}
	again := getFeed(t, ts.URL+"/v1/feed/articles?after="+strconv.FormatInt(rest.Next, 10), token)
	if len(again.Articles) != 1 || again.Articles[0].GUID != "1" || again.Articles[0].Prompt != "p2" {
		t.Errorf("after a second reading = %+v", again)
	}
	if idle := getFeed(t, ts.URL+"/v1/feed/articles?after="+strconv.FormatInt(again.Next, 10), token); idle.Next != again.Next ||
		len(idle.Articles) != 0 {
		t.Errorf("nothing new = %+v, want the same number back", idle)
	}
	for _, query := range []string{"after=-1", "after=x", "limit=0", "limit=501"} {
		if res, _ := send(t, "GET", ts.URL+"/v1/feed/articles?"+query, token, ""); res.StatusCode != http.StatusBadRequest {
			t.Errorf("?%s = %d, want 400", query, res.StatusCode)
		}
	}
}

// A server following the feed holds an integration's token accepted on it alone.
func TestAnIntegrationFollowsTheFeed(t *testing.T) {
	_, s, _ := setup(t)
	readArticle(t, s, "1", store.Extraction{Vulnerability: true})
	srv := &Server{Store: s, Trigger: &trigger{}, Token: token, DefaultPeriod: time.Hour, Timezone: "UTC",
		Integrations: []Integration{{Name: "follower", Token: verifierToken, Routes: []string{"GET /v1/feed/articles"}}},
		Log:          slog.New(slog.NewTextHandler(io.Discard, nil))}
	if err := srv.CheckIntegrations(); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	if feed := getFeed(t, ts.URL+"/v1/feed/articles", verifierToken); len(feed.Articles) != 1 {
		t.Errorf("the integration's feed = %+v", feed)
	}
	if res, _ := send(t, "GET", ts.URL+"/v1/articles", verifierToken, ""); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("another route = %d, want 401", res.StatusCode)
	}
}
