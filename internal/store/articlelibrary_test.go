package store

import (
	"testing"
	"time"
)

// A vulnerability an article reports in no package is kept as read, but indexes nothing:
// no inventory can be matched against it.
func TestAVulnerabilityInNoPackageIndexesNothing(t *testing.T) {
	s := open(t)
	id, _ := s.AddArticle(Article{Source: "vendor", GUID: "g", State: ArticlePending})
	e := Extraction{Vulnerability: true, Summary: "an appliance's admin interface lets anyone in",
		Severity: SeverityCritical, IDs: []string{"CVE-2026-1"}}
	if err := s.ArticleExtracted(id, "test:model", "", e); err != nil {
		t.Fatal(err)
	}
	a, err := s.Article(id)
	if err != nil || a.State != ArticleExtracted || !a.Vulnerability || len(a.Packages) != 0 {
		t.Errorf("article = %+v, %v", a, err)
	}
	if got := indexed(t, s, id); len(got) != 0 {
		t.Errorf("indexed %v", got)
	}
}

// The backlog reads the pending articles seen within its window, and leaves the older.
func TestPendingArticlesKeepToTheirWindow(t *testing.T) {
	s := open(t)
	recent, _ := s.AddArticle(Article{Source: "oss", GUID: "recent", State: ArticlePending})
	old, _ := s.AddArticle(Article{Source: "oss", GUID: "old", State: ArticlePending})
	if _, err := s.db.Exec(`UPDATE article SET seen_at = ? WHERE id = ?`,
		Stamp(time.Now().Add(-10*24*time.Hour)), old); err != nil {
		t.Fatal(err)
	}
	pending, err := s.PendingArticles(time.Now().Add(-7 * 24 * time.Hour))
	if err != nil || len(pending) != 1 || pending[0].ID != recent {
		t.Errorf("pending = %+v, %v", pending, err)
	}
}

// What an article says of a vulnerability that is not in a package is kept with it.
func TestAnArticleKeepsWhatTheVulnerabilityIsIn(t *testing.T) {
	s := open(t)
	id, _ := s.AddArticle(Article{Source: "vendor", GUID: "g", State: ArticlePending})
	e := Extraction{Vulnerability: true, Affects: AffectsProduct, Vendor: "Example Networks",
		Products: []string{"Example Manager 8.0.2"}, Exploited: true}
	if err := s.ArticleExtracted(id, "test:model", "p2", e); err != nil {
		t.Fatal(err)
	}
	a, err := s.Article(id)
	if err != nil || a.Affects != AffectsProduct || a.Vendor != "Example Networks" || !a.Exploited ||
		len(a.Products) != 1 || a.Products[0] != "Example Manager 8.0.2" {
		t.Errorf("article = %+v, %v", a, err)
	}
}

// The articles the library may lack go back to be read, and the backlog's window for them
// runs from then: those read as no vulnerability under other instructions, and those the
// prefilter kept from the model, within the days asked.  The others stay as they are, and
// so do those taken from an engine, which no source of this server reads.
func TestArticlesAreRequeuedToBeReadAgain(t *testing.T) {
	s := open(t)
	if err := s.AddArticleSource(ArticleSource{Name: "oss", URL: "https://example.org/feed", AddedBy: "admin@example.org"}); err != nil {
		t.Fatal(err)
	}
	taken, err := s.TakeArticle(Article{Source: "elsewhere", GUID: "taken", SeenAt: Now()})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ArticleExtracted(taken, "other:model", "old", Extraction{}); err != nil {
		t.Fatal(err)
	}
	read := func(guid, prompt string, vulnerability bool) int64 {
		id, _ := s.AddArticle(Article{Source: "oss", GUID: guid, State: ArticlePending})
		if err := s.ArticleExtracted(id, "test:model", prompt, Extraction{Vulnerability: vulnerability}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	narrow := read("narrow", "old", false)
	flaw := read("flaw", "old", true)
	current := read("current", "new", false)
	unrelated, _ := s.AddArticle(Article{Source: "oss", GUID: "unrelated", State: ArticleUnrelated})
	long := read("long ago", "old", false)
	if _, err := s.db.Exec(`UPDATE article SET seen_at = ? WHERE id = ?`,
		Stamp(time.Now().Add(-40*24*time.Hour)), long); err != nil {
		t.Fatal(err)
	}

	n, err := s.RequeueArticles(time.Now().Add(-30*24*time.Hour), "new")
	if err != nil || n != 2 {
		t.Fatalf("requeued %d, %v; want 2", n, err)
	}
	for id, want := range map[int64]string{narrow: ArticlePending, unrelated: ArticlePending,
		flaw: ArticleExtracted, current: ArticleExtracted, long: ArticleExtracted, taken: ArticleExtracted} {
		if a, _ := s.Article(id); a.State != want || (want == ArticlePending && a.Attempts != 0) {
			t.Errorf("article %d is %s after %d attempts, want %s", id, a.State, a.Attempts, want)
		}
	}

	// Seen long before the backlog's window, a requeued article is read from its page all
	// the same.
	if _, err := s.db.Exec(`UPDATE article SET seen_at = ? WHERE id = ?`,
		Stamp(time.Now().Add(-20*24*time.Hour)), narrow); err != nil {
		t.Fatal(err)
	}
	pending, err := s.PendingArticles(time.Now().Add(-7 * 24 * time.Hour))
	if err != nil || len(pending) != 2 {
		t.Errorf("pending = %+v, %v", pending, err)
	}
}

// Articles are answered a page at a time, most recently seen first; a lean reading leaves
// out the sketch and keeps the links a source is scored by.
func TestArticlesComeAPageAtATime(t *testing.T) {
	s := open(t)
	for i := range 5 {
		id, _ := s.AddArticle(Article{Source: "oss", GUID: string(rune('a' + i)), State: ArticlePending})
		if err := s.ArticleEvidence(id, "00ff", []uint32{1, 2, 3}, []string{"https://example.org/x"}); err != nil {
			t.Fatal(err)
		}
	}
	first, err := s.Articles(ArticleQuery{Read: true, Limit: 2})
	if err != nil || len(first) != 2 {
		t.Fatalf("first page = %d, %v", len(first), err)
	}
	second, _ := s.Articles(ArticleQuery{Read: true, Limit: 2, Offset: 2})
	last, _ := s.Articles(ArticleQuery{Read: true, Limit: 2, Offset: 4})
	if len(second) != 2 || len(last) != 1 || second[0].ID >= first[1].ID || last[0].ID >= second[1].ID {
		t.Errorf("pages = %v %v %v", first, second, last)
	}
	lean, err := s.Articles(ArticleQuery{Read: true, Lean: true})
	if err != nil || len(lean) != 5 || lean[0].Sketch != nil || len(lean[0].Links) != 1 {
		t.Errorf("lean = %+v, %v", lean, err)
	}
	if full, _ := s.Articles(ArticleQuery{Read: true, Limit: 1}); len(full[0].Sketch) != 3 {
		t.Errorf("full = %+v", full)
	}
}
