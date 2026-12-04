package store

import (
	"errors"
	"testing"
)

func TestArticleLifecycle(t *testing.T) {
	s := open(t)
	if seen, _ := s.SourceSeen("oss"); seen {
		t.Fatal("a source never read is seen")
	}
	id, err := s.AddArticle(Article{Source: "oss", GUID: "g1", URL: "https://x/1",
		Title: "lodash flaw", State: ArticlePending})
	if err != nil {
		t.Fatal(err)
	}
	if seen, _ := s.SourceSeen("oss"); !seen {
		t.Error("the source is not seen after an article")
	}
	// Two failures keep it pending, the third gives up.
	for i, want := range []string{ArticlePending, ArticlePending, ArticleFailed} {
		if err := s.ArticleFailed(id, errors.New("model unreachable"), 3); err != nil {
			t.Fatal(err)
		}
		_, state, attempts, _, _ := s.ArticleState("oss", "g1")
		if state != want || attempts != i+1 {
			t.Errorf("after failure %d: %s, %d attempts", i+1, state, attempts)
		}
	}

	other, _ := s.AddArticle(Article{Source: "oss", GUID: "g2", State: ArticlePending})
	e := Extraction{Vulnerability: true, Summary: "prototype pollution", Severity: "high",
		IDs: []string{"CVE-2026-1"}, Packages: []ArticlePackage{{Ecosystem: "npm", Name: "lodash", Fixed: "4.17.21"}}}
	if err := s.ArticleExtracted(other, "ollama:gpt-oss:20b", "", e); err != nil {
		t.Fatal(err)
	}
	a, err := s.Article(other)
	if err != nil || a.State != ArticleExtracted || a.Packages[0].Fixed != "4.17.21" || a.IDs[0] != "CVE-2026-1" ||
		a.Extractor != "ollama:gpt-oss:20b" {
		t.Errorf("article = %+v, %v", a, err)
	}
	if read, _ := s.Articles(ArticleQuery{Read: true}); len(read) != 2 {
		t.Errorf("read articles = %d, want 2", len(read))
	}

	seed(t, s, "p", "main")
	b, _ := s.FindBranch("p", "main")
	m := ArticleMatch{ArticleID: other, BranchID: b.ID, Ecosystem: "npm", Package: "lodash",
		Version: "4.17.20", SourcePath: "package-lock.json", FixedVersion: "4.17.21"}
	if _, created, err := s.RecordArticleMatch(m); err != nil || !created {
		t.Fatalf("first match = %v, %v", created, err)
	}
	if _, created, _ := s.RecordArticleMatch(m); created {
		t.Error("matched twice")
	}
	matches, err := s.ArticleMatches(Everywhere, ArticleMatchQuery{BranchID: b.ID})
	if err != nil || len(matches) != 1 || matches[0].Article == nil || matches[0].Article.Title != "" ||
		matches[0].Repository != "p" {
		t.Errorf("matches = %+v, %v", matches, err)
	}
	if _, err := s.DeleteBranch(b.ID); err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, s, "article_match"); n != 0 {
		t.Errorf("matches = %d after deleting the branch", n)
	}
}

func TestAnArticlesSketchIsKept(t *testing.T) {
	s := open(t)
	id, _ := s.AddArticle(Article{Source: "news", GUID: "g", URL: "https://news.example/a", State: ArticlePending})
	if err := s.ArticleEvidence(id, "00ff", []uint32{3, 7, 42}, []string{"x.example/b"}); err != nil {
		t.Fatal(err)
	}
	read, _ := s.Articles(ArticleQuery{})
	if len(read) != 1 || len(read[0].Sketch) != 3 || read[0].Sketch[2] != 42 || read[0].Fingerprint != "00ff" {
		t.Errorf("article = %+v", read)
	}
}
