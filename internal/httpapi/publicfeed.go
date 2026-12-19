package httpapi

import (
	"archive/zip"
	"bytes"
	"cmp"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

// osvFeed is the records the Atom feed and the OSV routes give, made together from one
// reading of the articles.  Several requests may hold it at once, so its records are read
// and never changed.
type osvFeed struct {
	// records are ordered by id, newest holds those the Atom feed gives, and named finds a
	// record by its id or an alias, in lower case.
	records, newest []OSV
	named           map[string]int

	mu sync.Mutex
	// archives are the zips made so far, by ecosystem, the empty one's being all of them.
	archives map[string][]byte
}

// feedCache keeps the feed visitors read.  Builds counts the readings of the articles, for
// the tests.
type feedCache struct {
	mu     sync.Mutex
	feed   *osvFeed
	at     time.Time
	builds int
}

// feedFor is the feed a request reads: made anew for a caller let in, and for a visitor,
// when the configuration opens it to anyone, the one kept for them all.
func (s *Server) feedFor(r *http.Request) (*osvFeed, error) {
	if callerOf(r).anonymous() {
		return s.visitorsFeed(time.Now())
	}
	return s.newFeed()
}

// visitorsFeed is the feed kept for visitors, made again once publicFor old.  Those who ask
// while it is made wait for it, rather than each have the whole library read.
func (s *Server) visitorsFeed(now time.Time) (*osvFeed, error) {
	c := &s.publicFeed
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.feed != nil && now.Sub(c.at) < publicFor {
		return c.feed, nil
	}
	c.builds++
	feed, err := s.newFeed()
	if err != nil {
		return nil, err
	}
	c.feed, c.at = feed, now
	return feed, nil
}

// newFeed makes the feed from the articles kept.
func (s *Server) newFeed() (*osvFeed, error) {
	records, err := s.osvRecords()
	if err != nil {
		return nil, err
	}
	f := &osvFeed{records: records, named: map[string]int{}, archives: map[string][]byte{}}
	for i, o := range records {
		for _, name := range append([]string{o.ID}, o.Aliases...) {
			name = strings.ToLower(name)
			if _, taken := f.named[name]; !taken {
				f.named[name] = i
			}
		}
	}
	f.newest = slices.SortedStableFunc(slices.Values(records), func(a, b OSV) int {
		return cmp.Or(cmp.Compare(b.Modified, a.Modified), cmp.Compare(a.ID, b.ID))
	})
	f.newest = slices.Clone(f.newest[:min(len(f.newest), atomEntries)])
	return f, nil
}

// record finds a record by its id or any of its aliases, whatever their case.
func (f *osvFeed) record(name string) (OSV, bool) {
	i, ok := f.named[strings.ToLower(name)]
	if !ok {
		return OSV{}, false
	}
	return f.records[i], true
}

// archive is the zip of the records affecting a package of an ecosystem, or of them all
// when it is empty.  It is kept with the feed, unless it holds nothing: anyone may name an
// ecosystem there is not, and those are without number.
func (f *osvFeed) archive(ecosystem string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if kept, ok := f.archives[ecosystem]; ok {
		return kept, nil
	}
	var out bytes.Buffer
	z := zip.NewWriter(&out)
	held := 0
	for _, o := range f.records {
		if ecosystem != "" && !slices.ContainsFunc(o.Affected, func(a OSVAffected) bool { return a.Package.Ecosystem == ecosystem }) {
			continue
		}
		held++
		w, err := z.Create(o.ID + ".json")
		if err != nil {
			return nil, err
		}
		if err := json.NewEncoder(w).Encode(o); err != nil {
			return nil, err
		}
	}
	if err := z.Close(); err != nil {
		return nil, err
	}
	if held > 0 {
		f.archives[ecosystem] = out.Bytes()
	}
	return out.Bytes(), nil
}
