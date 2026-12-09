package httpapi

import (
	"encoding/xml"
	"net/http"
	"strings"
	"testing"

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
