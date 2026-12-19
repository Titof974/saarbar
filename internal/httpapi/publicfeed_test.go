package httpapi

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/store"
)

// publicFeeds is a server whose feeds are open to anyone, holding one vulnerability.
func publicFeeds(t *testing.T) (*Server, *httptest.Server) {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	reportLodash(t, s, "1", "CVE-2026-10007")
	srv := &Server{Store: s, Token: token, PublicReport: true, DefaultPeriod: time.Hour,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return srv, ts
}

func reportLodash(t *testing.T, s *store.Store, guid, id string) {
	t.Helper()
	readArticle(t, s, guid, store.Extraction{Vulnerability: true, Severity: "high", IDs: []string{id},
		Packages: []store.ArticlePackage{{Ecosystem: "npm", Name: "lodash", Fixed: "4.17.21"}}})
}

func entriesOf(t *testing.T, raw []byte) int {
	t.Helper()
	z, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	return len(z.File)
}

// However many requests visitors send, at once or in turn, and whichever feed or record they
// ask for, there or not, the articles are read once.
func TestVisitorsHaveTheArticlesReadOnce(t *testing.T) {
	srv, ts := publicFeeds(t)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if res, err := http.Get(ts.URL + "/v1/feed/osv/all.zip"); err != nil || res.StatusCode != http.StatusOK {
				t.Errorf("the archive = %v, %v", res, err)
			} else {
				res.Body.Close()
			}
		})
	}
	wg.Wait()
	for path, want := range map[string]int{
		"/v1/feed/osv/all.zip": 200, "/v1/feed/osv/npm/all.zip": 200, "/v1/feed/osv/Go/all.zip": 200,
		"/v1/feed/atom": 200, "/v1/feed/osv/cve-2026-10007": 200, "/v1/feed/osv/SAARBAR-CVE-2026-10007.json": 200,
		"/v1/feed/osv/CVE-2026-1": 404,
	} {
		for range 2 {
			if res, raw := send(t, "GET", ts.URL+path, "", ""); res.StatusCode != want {
				t.Errorf("GET %s = %d, want %d: %s", path, res.StatusCode, want, raw)
			}
		}
	}
	if got := srv.publicFeed.builds; got != 1 {
		t.Errorf("the articles were read %d times, want once", got)
	}
}

// One feed does not change what another gives: each is made of the same records kept.
func TestTheFeedsKeptForVisitorsAreLeftWhole(t *testing.T) {
	srv, ts := publicFeeds(t)
	reportLodash(t, srv.Store, "2", "CVE-2026-10008")
	readArticle(t, srv.Store, "3", store.Extraction{Vulnerability: true, IDs: []string{"CVE-2026-10009"},
		Packages: []store.ArticlePackage{{Ecosystem: "PyPI", Name: "colourama", Versions: []string{"0.4.7"}}}})
	for range 2 {
		for path, want := range map[string]int{"/v1/feed/osv/PyPI/all.zip": 1, "/v1/feed/osv/all.zip": 3,
			"/v1/feed/osv/Go/all.zip": 0, "/v1/feed/osv/npm/all.zip": 2} {
			if _, raw := send(t, "GET", ts.URL+path, "", ""); entriesOf(t, raw) != want {
				t.Errorf("%s holds %d records, want %d", path, entriesOf(t, raw), want)
			}
		}
		var feed atomFeed
		if _, raw := send(t, "GET", ts.URL+"/v1/feed/atom", "", ""); xml.Unmarshal(raw, &feed) != nil || len(feed.Entries) != 3 {
			t.Errorf("the Atom feed = %s", raw)
		}
	}
}

// What visitors read is kept a few minutes; a caller let in reads the articles as they are.
func TestAVisitorsFeedIsKeptAWhileAndACallersIsNot(t *testing.T) {
	srv, ts := publicFeeds(t)
	now := time.Now()
	if f, err := srv.visitorsFeed(now); err != nil || len(f.records) != 1 {
		t.Fatalf("the feed = %+v, %v", f, err)
	}
	reportLodash(t, srv.Store, "2", "CVE-2026-10008")
	if f, _ := srv.visitorsFeed(now.Add(publicFor - time.Second)); len(f.records) != 1 {
		t.Errorf("read again within its time: %d records", len(f.records))
	}
	if _, raw := send(t, "GET", ts.URL+"/v1/feed/osv/all.zip", token, ""); entriesOf(t, raw) != 2 {
		t.Errorf("a caller's archive holds %d records, want 2", entriesOf(t, raw))
	}
	if f, _ := srv.visitorsFeed(now.Add(publicFor + time.Second)); len(f.records) != 2 {
		t.Errorf("past its time: %d records, want 2", len(f.records))
	}
	// A reading that fails is not kept in place of one that would succeed.
	srv.Store.Close()
	if _, err := srv.visitorsFeed(now.Add(time.Hour)); err == nil {
		t.Error("a closed store gave a feed")
	}
	if res, _ := send(t, "GET", ts.URL+"/v1/feed/osv/all.zip", token, ""); res.StatusCode != http.StatusInternalServerError {
		t.Errorf("a closed store = %d", res.StatusCode)
	}
}

// A record says whether CISA lists its vulnerability exploited, and its EPSS score.
func TestAnOSVRecordTellsOfExploitation(t *testing.T) {
	srv, ts := publicFeeds(t)
	if err := srv.Store.ReplaceKEV([]store.KEVEntry{{CVE: "CVE-2026-10007", DateAdded: "2026-12-10"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.Store.ReplaceEPSS(func(add func(string, store.EPSS) error) error {
		return add("CVE-2026-10007", store.EPSS{Score: 0.94, Percentile: 0.99})
	}); err != nil {
		t.Fatal(err)
	}
	var o OSV
	_, raw := send(t, "GET", ts.URL+"/v1/feed/osv/CVE-2026-10007", "", "")
	if err := json.Unmarshal(raw, &o); err != nil || !o.DatabaseSpecific.Exploited || o.DatabaseSpecific.EPSS != 0.94 {
		t.Errorf("the record = %s, %v", raw, err)
	}
}

// feedBudget is the most the feed may take to make from a library of 10,000 articles, some
// way above what a small machine takes: past it, the five minutes it is kept are too few.
const feedBudget = 10 * time.Second

// BenchmarkVisitorsFeed measures the reading the open feeds keep for visitors, and fails past
// feedBudget: go test ./internal/httpapi -run '^$' -bench VisitorsFeed
func BenchmarkVisitorsFeed(b *testing.B) {
	s, err := store.Open(filepath.Join(b.TempDir(), "db"))
	if err != nil {
		b.Fatal(err)
	}
	defer s.Close()
	for i := range 10000 {
		guid := fmt.Sprint(i)
		id, err := s.AddArticle(store.Article{Source: "oss", GUID: guid, URL: "https://example.org/" + guid,
			Title: "about " + guid, State: store.ArticlePending})
		if err != nil {
			b.Fatal(err)
		}
		if err := s.ArticleExtracted(id, "test:model", "p1", store.Extraction{Vulnerability: true, Severity: "high",
			IDs:      []string{fmt.Sprintf("CVE-2026-%d", 10000+i)},
			Packages: []store.ArticlePackage{{Ecosystem: "npm", Name: "lib" + guid, Fixed: "1.2.3"}}}); err != nil {
			b.Fatal(err)
		}
	}
	srv := &Server{Store: s, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	for b.Loop() {
		feed, err := srv.newFeed()
		if err != nil || len(feed.records) != 10000 {
			b.Fatalf("%d records, %v", len(feed.records), err)
		}
	}
	if each := b.Elapsed() / time.Duration(b.N); each > feedBudget {
		b.Errorf("a reading took %s, over %s", each, feedBudget)
	}
}
