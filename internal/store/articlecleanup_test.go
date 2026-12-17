package store

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// cleanupArticle records an article of the state given, seen the days given ago.
func cleanupArticle(t *testing.T, s *Store, guid, state string, daysAgo int) int64 {
	t.Helper()
	id, err := s.AddArticle(Article{Source: "oss", GUID: guid, Title: guid, State: state})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE article SET seen_at = ? WHERE id = ?`,
		Stamp(time.Now().AddDate(0, 0, -daysAgo)), id); err != nil {
		t.Fatal(err)
	}
	return id
}

// The cleanup is kept as the settings page saves it, and none is set until it does.
func TestTheArticleCleanupIsKept(t *testing.T) {
	s := open(t)
	if c, err := s.ArticleCleanupKept(); err != nil || c.On() {
		t.Fatalf("never kept = %+v, %v; want no bound", c, err)
	}
	want := ArticleCleanup{KeepDays: 90, KeepArticles: 5000, KeepMB: 200, UpdatedBy: "admin@example.org"}
	if err := s.SetArticleCleanup(want); err != nil {
		t.Fatal(err)
	}
	c, err := s.ArticleCleanupKept()
	if err != nil || c.KeepDays != 90 || c.KeepArticles != 5000 || c.KeepMB != 200 || c.UpdatedBy != want.UpdatedBy ||
		c.UpdatedAt == "" || !c.On() {
		t.Errorf("kept = %+v, %v", c, err)
	}
}

// Past its age, an article is taken away, and only its source and guid are left, so that
// its feed does not have it recorded again.  One still to be read, one matched to a
// branch's packages, and one seen within the days the watch still reads stay, whatever
// the bound.
func TestACleanupTakesAwayTheArticlesPastTheirAge(t *testing.T) {
	s := open(t)
	old := cleanupArticle(t, s, "old", ArticleExtracted, 40)
	baseline := cleanupArticle(t, s, "baseline", ArticleBaseline, 400)
	pending := cleanupArticle(t, s, "pending", ArticlePending, 40)
	matched := cleanupArticle(t, s, "matched", ArticleExtracted, 40)
	seed(t, s, "p", "main")
	b, _ := s.FindBranch("p", "main")
	if _, _, err := s.RecordArticleMatch(ArticleMatch{ArticleID: matched, BranchID: b.ID, Ecosystem: "npm",
		Package: "lodash", Version: "4.17.20"}); err != nil {
		t.Fatal(err)
	}
	recent := cleanupArticle(t, s, "recent", ArticleExtracted, 3)

	now := time.Now()
	n, err := s.CleanUpArticles(ArticleCleanup{KeepDays: 1}, now, now.AddDate(0, 0, -7))
	if err != nil || n != 2 {
		t.Fatalf("pruned %d, %v; want 2", n, err)
	}
	for id, want := range map[int64]bool{old: false, baseline: false, pending: true, matched: true, recent: true} {
		if _, err := s.Article(id); (err == nil) != want {
			t.Errorf("article %d kept = %v, want %v", id, err == nil, want)
		}
	}
	if id, state, _, seen, err := s.ArticleState("oss", "old"); err != nil || !seen || state != ArticlePruned || id != 0 {
		t.Errorf("a pruned article = %d %q seen %v, %v; want seen, pruned", id, state, seen, err)
	}
	if _, _, _, seen, _ := s.ArticleState("oss", "never"); seen {
		t.Error("an article never seen is seen")
	}
}

// Past a number of articles, the oldest the cleanup may take away go first.
func TestACleanupKeepsANumberOfArticles(t *testing.T) {
	s := open(t)
	var ids []int64
	for i := range 5 {
		ids = append(ids, cleanupArticle(t, s, fmt.Sprint("a", i), ArticleExtracted, 50-i))
	}
	cleanupArticle(t, s, "pending", ArticlePending, 100)
	now := time.Now()
	n, err := s.CleanUpArticles(ArticleCleanup{KeepArticles: 3}, now, now.AddDate(0, 0, -7))
	if err != nil || n != 3 {
		t.Fatalf("pruned %d, %v; want 3", n, err)
	}
	l, err := s.ArticleLibrarySize()
	if err != nil || l.Articles != 3 || l.Bytes <= 0 {
		t.Errorf("library = %+v, %v; want 3 articles", l, err)
	}
	for i, id := range ids {
		if _, err := s.Article(id); (err == nil) != (i >= 3) {
			t.Errorf("article a%d kept = %v", i, err == nil)
		}
	}
}

// Past a size, the oldest articles go until the articles' tables fit it.
func TestACleanupKeepsTheArticlesWithinASize(t *testing.T) {
	s := open(t)
	for i := range 400 {
		cleanupArticle(t, s, fmt.Sprint("a", i), ArticleExtracted, 400-i)
	}
	if _, err := s.db.Exec(`UPDATE article SET summary = ?`, strings.Repeat("an advisory's long text ", 400)); err != nil {
		t.Fatal(err)
	}
	before, _ := s.ArticleLibrarySize()
	if before.Bytes < 2<<20 {
		t.Fatalf("the articles take %d bytes, want more than 2 MB to begin with", before.Bytes)
	}
	now := time.Now()
	n, err := s.CleanUpArticles(ArticleCleanup{KeepMB: 1}, now, now.AddDate(0, 0, -7))
	after, _ := s.ArticleLibrarySize()
	if err != nil || n == 0 || after.Bytes > 1<<20 || after.Articles != before.Articles-n {
		t.Errorf("pruned %d, %v: %d bytes in %d articles, want 1 MB at most", n, err, after.Bytes, after.Articles)
	}
	if err := s.Vacuum(); err != nil {
		t.Errorf("vacuum: %v", err)
	}
}
