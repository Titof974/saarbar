// Package articles watches sources of security articles, has a model read the ones that
// name an installed package, and matches what it reads against the inventories, so a
// branch hears of a vulnerability when it is written about rather than when a database
// records it.
package articles

import (
	"bytes"
	"cmp"
	"encoding/xml"
	"errors"
	"fmt"
	"html"
	"io"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/canarytech-io/saarbar/internal/families"
)

// Item is one article as a feed lists it.
type Item struct {
	GUID      string
	URL       string
	Title     string
	Published time.Time // zero when the feed gives no date it can be read from
	Text      string    // the content the feed carries, as plain text
	// Links are the canonical addresses the content links to.
	Links []string
	// Full says the item carries the whole of its text, a record rather than a summary:
	// its page is not read.
	Full bool
}

// The elements of RSS 2.0, RSS 1.0 and Atom the parser reads.  Element names are matched
// whatever their namespace, so content:encoded and dc:date are read as encoded and date.
type feedDocument struct {
	Channel struct {
		Items []rssItem `xml:"item"`
	} `xml:"channel"`
	Items   []rssItem   `xml:"item"` // RSS 1.0 places the items beside the channel
	Entries []atomEntry `xml:"entry"`
}

type rssItem struct {
	Title       string `xml:"title"`
	Link        string `xml:"link"`
	GUID        string `xml:"guid"`
	About       string `xml:"about,attr"`
	PubDate     string `xml:"pubDate"`
	Date        string `xml:"date"`
	Description string `xml:"description"`
	Encoded     string `xml:"encoded"`
}

type atomEntry struct {
	Title string `xml:"title"`
	ID    string `xml:"id"`
	Links []struct {
		Href string `xml:"href,attr"`
		Rel  string `xml:"rel,attr"`
	} `xml:"link"`
	Published string `xml:"published"`
	Updated   string `xml:"updated"`
	Summary   string `xml:"summary"`
	Content   string `xml:"content"`
}

// ErrNoFeed is a document that is no RSS, RDF or Atom feed.
var ErrNoFeed = errors.New("the address answers no RSS or Atom feed")

// IsFeed reports whether a document's root element is a feed's: rss, RDF or feed.
func IsFeed(body []byte) bool {
	dec := xml.NewDecoder(bytes.NewReader(body))
	dec.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }
	dec.Strict = false
	for {
		tok, err := dec.Token()
		if err != nil {
			return false
		}
		if start, ok := tok.(xml.StartElement); ok {
			switch strings.ToLower(start.Name.Local) {
			case "rss", "rdf", "feed":
				return true
			}
			return false
		}
	}
}

// ParseFeed reads an RSS or Atom document.
func ParseFeed(body []byte) ([]Item, error) {
	var doc feedDocument
	dec := xml.NewDecoder(bytes.NewReader(body))
	// Feeds declare all sorts of encodings; the content is read as it comes.
	dec.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }
	dec.Strict = false
	dec.Entity = xml.HTMLEntity
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("parsing the feed: %w", err)
	}
	var items []Item
	for _, i := range append(doc.Channel.Items, doc.Items...) {
		item := Item{
			GUID:  firstOf(i.GUID, i.About, i.Link),
			URL:   strings.TrimSpace(i.Link),
			Title: Text(i.Title),
			Text:  Text(firstOf(i.Encoded, i.Description)),
		}
		item.Links = Links(firstOf(i.Encoded, i.Description), item.URL)
		item.Published = parseDate(firstOf(i.PubDate, i.Date))
		items = append(items, item)
	}
	for _, e := range doc.Entries {
		item := Item{GUID: strings.TrimSpace(e.ID), Title: Text(e.Title),
			Text: Text(firstOf(e.Content, e.Summary))}
		for _, l := range e.Links {
			if l.Rel == "" || l.Rel == "alternate" {
				item.URL = strings.TrimSpace(l.Href)
				break
			}
		}
		item.GUID = firstOf(item.GUID, item.URL)
		item.Links = Links(firstOf(e.Content, e.Summary), item.URL)
		item.Published = parseDate(firstOf(e.Published, e.Updated))
		items = append(items, item)
	}
	kept := items[:0]
	for _, i := range items {
		if i.GUID != "" {
			kept = append(kept, i)
		}
	}
	return kept, nil
}

// firstOf is the first of a feed's fields to hold anything but blanks, trimmed.
func firstOf(values ...string) string {
	for i, v := range values {
		values[i] = strings.TrimSpace(v)
	}
	return cmp.Or(values...)
}

// parseDate reads the date formats feeds use: RFC 1123 in RSS 2.0, RFC 3339 in Atom and
// Dublin Core.
func parseDate(s string) time.Time {
	s = strings.TrimSpace(s)
	for _, layout := range []string{time.RFC1123Z, time.RFC1123, time.RFC3339,
		"Mon, 2 Jan 2006 15:04:05 -0700", "Mon, 2 Jan 2006 15:04:05 MST", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

var (
	invisible = regexp.MustCompile(`(?is)<(script|style|noscript|svg|head)\b.*?</(script|style|noscript|svg|head)\s*>`)
	comment   = regexp.MustCompile(`(?s)<!--.*?-->`)
	block     = regexp.MustCompile(`(?i)<\s*/?\s*(p|div|br|li|ul|ol|tr|table|h[1-6]|pre|section|article|blockquote)\b[^>]*>`)
	tag       = regexp.MustCompile(`(?s)<[^>]*>`)
	blanks    = regexp.MustCompile(`[ \t\r\f\v]+`)
	lines     = regexp.MustCompile(`\n\s*\n\s*(\n\s*)+`)
)

// Text turns HTML into plain text: what a reader sees, one block per line.  Plain text is
// returned as it is but for its entities and blanks.
func Text(s string) string {
	s = invisible.ReplaceAllString(s, " ")
	s = comment.ReplaceAllString(s, " ")
	s = block.ReplaceAllString(s, "\n")
	s = tag.ReplaceAllString(s, " ")
	s = strings.ReplaceAll(html.UnescapeString(s), "\u00a0", " ")
	s = blanks.ReplaceAllString(s, " ")
	s = lines.ReplaceAllString(s, "\n\n")
	var out []string
	for _, l := range strings.Split(s, "\n") {
		out = append(out, strings.TrimSpace(l))
	}
	return strings.TrimSpace(strings.Join(out, "\n"))
}

var href = regexp.MustCompile(`(?i)<a\b[^>]*\bhref\s*=\s*["']([^"'#][^"']*)["']`)

// Links returns the canonical addresses an HTML text links to, relative ones resolved
// against the page's own address, the page itself left out.
func Links(s, base string) []string {
	b, _ := url.Parse(strings.TrimSpace(base))
	self := families.Canonical(base)
	var out []string
	for _, m := range href.FindAllStringSubmatch(s, -1) {
		raw := html.UnescapeString(strings.TrimSpace(m[1]))
		if b != nil {
			if u, err := url.Parse(raw); err == nil {
				raw = b.ResolveReference(u).String()
			}
		}
		if c := families.Canonical(raw); c != "" && c != self && !slices.Contains(out, c) {
			out = append(out, c)
		}
	}
	return out
}
