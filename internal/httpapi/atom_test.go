package httpapi

import (
	"encoding/xml"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/canarytech-io/saarbar/internal/notify"
	"github.com/canarytech-io/saarbar/internal/store"
)

// The Atom feed gives the vulnerabilities the most recently found first, each linking to its
// OSV record and its articles; one that no database names says so in its title.
func TestTheVulnerabilitiesComeAsAnAtomFeed(t *testing.T) {
	ts, s, _ := setup(t)
	res, raw := send(t, "GET", ts.URL+"/v1/feed/atom", token, "")
	var feed atomFeed
	if res.StatusCode != http.StatusOK || xml.Unmarshal(raw, &feed) != nil || len(feed.Entries) != 0 ||
		feed.Updated != "1970-01-01T00:00:00Z" {
		t.Fatalf("an empty feed = %d %s", res.StatusCode, raw)
	}
	readArticle(t, s, "1", store.Extraction{Vulnerability: true, Summary: "prototype pollution", Severity: "high",
		IDs: []string{"CVE-2026-10007"}, Packages: []store.ArticlePackage{{Ecosystem: "npm", Name: "lodash"}}})
	readArticle(t, s, "2", store.Extraction{Vulnerability: true, Severity: "low"})

	res, raw = send(t, "GET", ts.URL+"/v1/feed/atom", token, "")
	if res.StatusCode != http.StatusOK || !strings.HasPrefix(res.Header.Get("Content-Type"), "application/atom+xml") ||
		!strings.HasPrefix(string(raw), "<?xml") || xml.Unmarshal(raw, &feed) != nil {
		t.Fatalf("the feed = %d %s", res.StatusCode, raw)
	}
	if len(feed.Entries) != 2 || feed.Updated == "1970-01-01T00:00:00Z" || feed.Links[0].Href != ts.URL+"/v1/feed/atom" {
		t.Fatalf("the feed = %+v", feed)
	}
	var named atomEntry
	for _, e := range feed.Entries {
		if strings.HasPrefix(e.Title, "CVE-") {
			named = e
		} else if e.Title != "Unnamed vulnerability" || e.Summary != "No summary was read in the articles." {
			t.Errorf("the unnamed entry = %+v", e)
		}
	}
	if named.Title != "CVE-2026-10007 in lodash" || named.ID != ts.URL+"/v1/feed/osv/SAARBAR-CVE-2026-10007" ||
		named.Summary != "prototype pollution" || named.Categories[0].Term != "high" || len(named.Links) != 2 ||
		named.Links[1].Href != "https://example.org/1" {
		t.Errorf("the named entry = %+v", named)
	}
}

// A feed is kept by whatever reads it, a cache between included, so its links are built on
// the address the configuration gives the server and not on the one a request claims.
func TestTheAtomFeedsLinksAreTheServersOwn(t *testing.T) {
	_, s, _ := setup(t)
	readArticle(t, s, "1", store.Extraction{Vulnerability: true, IDs: []string{"CVE-2026-10007"}})
	public := &Public{URL: &url.URL{Scheme: "https", Host: "saarbar.example.org"}}
	mailed := &notify.Notifier{BaseURL: "https://reports.example.org/"}
	for name, c := range map[string]struct {
		srv  *Server
		want string
	}{
		"the public address":           {&Server{Public: public, Notifier: mailed}, "https://saarbar.example.org"},
		"the notifications' address":   {&Server{Notifier: mailed}, "https://reports.example.org"},
		"none, the one it was read at": {&Server{Notifier: &notify.Notifier{}}, "http://elsewhere.example.com"},
	} {
		c.srv.Store, c.srv.Token, c.srv.PublicReport = s, token, true
		c.srv.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
		r := httptest.NewRequest("GET", "http://elsewhere.example.com/v1/feed/atom", nil)
		w := httptest.NewRecorder()
		c.srv.Handler().ServeHTTP(w, r)
		var feed atomFeed
		if err := xml.Unmarshal(w.Body.Bytes(), &feed); err != nil || len(feed.Entries) != 1 {
			t.Fatalf("%s: %v: %s", name, err, w.Body)
		}
		if feed.ID != c.want+"/v1/feed/atom" || feed.Links[0].Href != feed.ID ||
			feed.Entries[0].ID != c.want+"/v1/feed/osv/SAARBAR-CVE-2026-10007" {
			t.Errorf("%s: the feed is %s, its entry %s; want them under %s", name, feed.ID, feed.Entries[0].ID, c.want)
		}
	}
}

// The commands a page gives someone signed in name the public address, whatever host the
// request that asked for the page claims.
func TestThePagesOfSomeoneSignedInNameThePublicAddress(t *testing.T) {
	ts, who := peopleSetup(t)
	who.user = as(owner)
	for _, path := range []string{"/api", "/settings"} {
		code, body := visit(t, ts, "GET", path, nil)
		if code != http.StatusOK || strings.Contains(body, ts.Listener.Addr().String()) ||
			!strings.Contains(body, "https://saarbar.example.org</span>/mcp") {
			t.Errorf("%s = %d, naming the request's host: %v", path, code, strings.Contains(body, ts.Listener.Addr().String()))
		}
	}
}
