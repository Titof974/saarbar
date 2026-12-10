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
