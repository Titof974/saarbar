package articles

import (
	"strings"
	"testing"
	"time"
)

func TestParseRSS(t *testing.T) {
	items, err := ParseFeed([]byte(`<?xml version="1.0" encoding="ISO-8859-1"?>
<rss version="2.0" xmlns:content="http://purl.org/rss/1.0/modules/content/"><channel>
<item><title>CVE-2026-1 &amp; lodash</title><link>https://example.org/a</link>
<guid isPermaLink="false">a-1</guid><pubDate>Thu, 22 Oct 2026 17:15:04 +0000</pubDate>
<description>short</description>
<content:encoded><![CDATA[<p>lodash <b>4.17.20</b> is affected.</p><script>x()</script><p>Fixed in 4.17.21&nbsp;.</p>]]></content:encoded></item>
<item><title>no guid</title><link>https://example.org/b</link></item>
</channel></rss>`))
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 {
		t.Fatalf("items = %+v", items)
	}
	a := items[0]
	if a.GUID != "a-1" || a.Title != "CVE-2026-1 & lodash" || a.URL != "https://example.org/a" ||
		!a.Published.Equal(time.Date(2026, 10, 22, 17, 15, 4, 0, time.UTC)) {
		t.Errorf("item = %+v", a)
	}
	if a.Text != "lodash 4.17.20 is affected.\n\nFixed in 4.17.21 ." {
		t.Errorf("text = %q", a.Text)
	}
	if items[1].GUID != "https://example.org/b" {
		t.Errorf("an item without a guid is named %q, want its link", items[1].GUID)
	}
}

func TestParseAtomAndRDF(t *testing.T) {
	items, err := ParseFeed([]byte(`<feed xmlns="http://www.w3.org/2005/Atom">
<entry><title type="html">Nuxt flaw</title><id>tag:x,2026:1</id>
<link rel="replies" href="https://example.org/comments"/><link href="https://example.org/nuxt"/>
<updated>2026-10-22T17:00:00Z</updated><content type="html">&lt;p&gt;nuxt before 4.6.2&lt;/p&gt;</content></entry>
</feed>`))
	if err != nil || len(items) != 1 {
		t.Fatalf("atom = %+v, %v", items, err)
	}
	if e := items[0]; e.URL != "https://example.org/nuxt" || e.Text != "nuxt before 4.6.2" || e.Published.IsZero() {
		t.Errorf("entry = %+v", e)
	}
	items, err = ParseFeed([]byte(`<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"
xmlns="http://purl.org/rss/1.0/" xmlns:dc="http://purl.org/dc/elements/1.1/">
<channel rdf:about="https://example.org/"><title>list</title></channel>
<item rdf:about="https://example.org/m/1"><title>Re: xz</title><link>https://example.org/m/1</link>
<dc:date>2026-10-22T09:00:00+02:00</dc:date></item></rdf:RDF>`))
	if err != nil || len(items) != 1 || items[0].GUID != "https://example.org/m/1" ||
		!strings.HasPrefix(items[0].Published.String(), "2026-10-22 07:00:00") {
		t.Errorf("rdf = %+v, %v", items, err)
	}
}

func TestLinksAreReadCanonicalAndResolved(t *testing.T) {
	items, err := ParseFeed([]byte(`<rss><channel><item><guid>1</guid>
		<link>https://news.example.org/2026/flaw</link>
		<description><![CDATA[As <a href="https://seclists.org/oss-sec/2026/q4/1?utm_source=rss">disclosed</a>,
		see <a href='/2026/earlier/'>our earlier note</a>, <a href="#comments">comments</a>,
		<a href="https://news.example.org/2026/flaw">this page</a> and <a href="mailto:x@y">mail</a>.]]></description>
		</item></channel></rss>`))
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(items[0].Links, " ")
	if got != "seclists.org/oss-sec/2026/q4/1 news.example.org/2026/earlier" {
		t.Errorf("links = %q", got)
	}
}

func TestIsFeedTellsAFeedFromAPage(t *testing.T) {
	for doc, want := range map[string]bool{
		`<?xml version="1.0"?><rss version="2.0"><channel></channel></rss>`:           true,
		`<feed xmlns="http://www.w3.org/2005/Atom"></feed>`:                           true,
		`<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"></rdf:RDF>`: true,
		`<!doctype html><html><body>Moved to https://example.org/blog</body></html>`:  false,
		`{"items": []}`: false,
		``:              false,
	} {
		if got := IsFeed([]byte(doc)); got != want {
			t.Errorf("IsFeed(%.40q) = %v; want %v", doc, got, want)
		}
	}
}
