package store

import (
	"errors"
	"strings"
	"testing"
	"time"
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

// The feed gives the articles read in the order the model read them, from the number
// given; one read again comes again, under a new number, and one not read never.
func TestReadArticlesFollowTheReadings(t *testing.T) {
	s := open(t)
	add := func(guid string) int64 {
		id, err := s.AddArticle(Article{Source: "oss", GUID: guid, State: ArticlePending})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	first, second := add("g1"), add("g2")
	add("g3") // never read
	readNow := func(id int64, summary string) {
		if err := s.ArticleExtracted(id, "test:model", "p1", Extraction{Vulnerability: true, Summary: summary}); err != nil {
			t.Fatal(err)
		}
	}
	readNow(second, "read first")
	readNow(first, "read second")
	got, err := s.ReadArticles(0, 10)
	if err != nil || len(got) != 2 || got[0].ID != second || got[1].ID != first || got[0].ReadSeq >= got[1].ReadSeq {
		t.Fatalf("read articles = %+v, %v", got, err)
	}
	if more, _ := s.ReadArticles(got[0].ReadSeq, 10); len(more) != 1 || more[0].ID != first {
		t.Errorf("after the first = %+v, want the second alone", more)
	}
	if one, _ := s.ReadArticles(0, 1); len(one) != 1 || one[0].ID != second {
		t.Errorf("limited to one = %+v", one)
	}
	readNow(second, "read again")
	again, _ := s.ReadArticles(got[1].ReadSeq, 10)
	if len(again) != 1 || again[0].ID != second || again[0].Summary != "read again" {
		t.Errorf("after a second reading = %+v, want it again", again)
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

// Articles and their matches are read within a span of time, its end excluded, as a week's
// report reads them.
func TestArticlesAreReadWithinASpan(t *testing.T) {
	s := open(t)
	id, err := s.AddArticle(Article{Source: "oss", GUID: "g1", Title: "lodash flaw", State: ArticlePending})
	if err != nil {
		t.Fatal(err)
	}
	seed(t, s, "p", "main")
	b, _ := s.FindBranch("p", "main")
	if _, _, err := s.RecordArticleMatch(ArticleMatch{ArticleID: id, BranchID: b.ID, Ecosystem: "npm",
		Package: "lodash", Version: "4.17.20"}); err != nil {
		t.Fatal(err)
	}
	hour := func(h int) string { return Stamp(time.Now().Add(time.Duration(h) * time.Hour)) }
	for name, c := range map[string]struct {
		since, until string
		want         int
	}{
		"around it":     {hour(-1), hour(1), 1},
		"ending before": {hour(-2), hour(-1), 0},
		"from after":    {hour(1), "", 0},
		"unbounded":     {"", "", 1},
	} {
		articles, err := s.Articles(ArticleQuery{Since: c.since, Until: c.until})
		if err != nil || len(articles) != c.want {
			t.Errorf("articles %s = %d, %v; want %d", name, len(articles), err, c.want)
		}
		matches, err := s.ArticleMatches(Everywhere, ArticleMatchQuery{Since: c.since, Until: c.until})
		if err != nil || len(matches) != c.want {
			t.Errorf("matches %s = %d, %v; want %d", name, len(matches), err, c.want)
		}
	}
}

// A refusal for now keeps why, and leaves the article pending with no attempt counted.
func TestARefusedArticleStaysPending(t *testing.T) {
	s := open(t)
	id, err := s.AddArticle(Article{Source: "oss", GUID: "g1", State: ArticlePending})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ArticleRefused(id, errors.New("the model server answered 429 Too Many Requests")); err != nil {
		t.Fatal(err)
	}
	a, err := s.Article(id)
	if err != nil || a.State != ArticlePending || a.Attempts != 0 || !strings.Contains(a.Error, "429") {
		t.Errorf("refused article = %+v, %v", a, err)
	}
}

func TestArticleMatchesKeepToTheScope(t *testing.T) {
	s := open(t)
	shop, err := s.AddProject("shop", "Shop", "admin")
	if err != nil {
		t.Fatal(err)
	}
	mine, _ := s.EnsureRepository(shop.ID, "web", "https://git.example.org/web")
	s.AddBranch(mine, "main", nil)
	seed(t, s, "other", "main")
	article, _ := s.AddArticle(Article{Source: "oss", GUID: "g", State: ArticlePending})
	for _, repo := range []string{"web", "other"} {
		b, _ := s.FindBranch(repo, "main")
		if _, _, err := s.RecordArticleMatch(ArticleMatch{ArticleID: article, BranchID: b.ID,
			Ecosystem: "npm", Package: "lodash", Version: "1.0.0"}); err != nil {
			t.Fatal(err)
		}
	}
	// A person holding a role on the shop project alone sees its match, and nobody's
	// forgotten scope sees any.
	seen, err := s.ArticleMatches(Within(shop.ID), ArticleMatchQuery{})
	if err != nil || len(seen) != 1 || seen[0].Repository != "web" {
		t.Errorf("matches within the project = %+v, %v", seen, err)
	}
	if none, _ := s.ArticleMatches(Scope{}, ArticleMatchQuery{}); len(none) != 0 {
		t.Errorf("the zero scope sees %d matches", len(none))
	}
}

// An article another server read is recorded once, keeping its id and when it was seen.
func TestArticlesTakenFromAnEngine(t *testing.T) {
	s := open(t)
	a := Article{Source: "oss", GUID: "g1", URL: "https://example.org/1", Title: "first", SeenAt: "2026-12-01T10:00:00Z"}
	id, err := s.TakeArticle(a)
	if err != nil {
		t.Fatal(err)
	}
	a.Title, a.SeenAt = "renamed", "2026-12-08T10:00:00Z"
	again, err := s.TakeArticle(a)
	if err != nil || again != id {
		t.Fatalf("taken again = %d, %v; want %d", again, err, id)
	}
	if got, _ := s.Article(id); got.Title != "renamed" || got.SeenAt != "2026-12-01T10:00:00Z" || got.State != ArticlePending {
		t.Errorf("the article = %+v", got)
	}
}

// An engine is kept, changed, paused and removed; its number goes on with each taking, and
// starts again when its address changes, the numbers being another server's.
func TestAnArticleEngineIsKept(t *testing.T) {
	s := open(t)
	e := ArticleEngine{Name: "central", URL: "https://a.example.org", Token: "v1:k:sealed", TokenHint: "…abcd", AddedBy: "ana@example.org"}
	if err := s.AddArticleEngine(e); err != nil {
		t.Fatal(err)
	}
	if err := s.AddArticleEngine(e); !errors.Is(err, ErrExists) {
		t.Errorf("added twice = %v", err)
	}
	if err := s.RecordEngineTaking("central", 12, 3, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordEngineTaking("central", 5, 0, errors.New("it answered 502")); err != nil {
		t.Fatal(err)
	}
	got, _ := s.ArticleEngines()
	if len(got) != 1 || got[0].After != 12 || got[0].TakenError != "it answered 502" || got[0].TakenOKAt == "" ||
		got[0].Token != "v1:k:sealed" || got[0].TokenHint != "…abcd" {
		t.Fatalf("engines = %+v", got)
	}
	if err := s.ChangeArticleEngine("central", "", "v1:k:other", "…wxyz"); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.ArticleEngines(); got[0].After != 12 || got[0].Token != "v1:k:other" || got[0].URL != "https://a.example.org" {
		t.Errorf("a token changed = %+v", got[0])
	}
	if err := s.ChangeArticleEngine("central", "https://a.example.org", "", ""); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.ArticleEngines(); got[0].After != 12 {
		t.Errorf("the same address = %+v, want the number kept", got[0])
	}
	if err := s.ChangeArticleEngine("central", "https://b.example.org", "", ""); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.ArticleEngines(); got[0].After != 0 || got[0].URL != "https://b.example.org" || got[0].Token != "v1:k:other" {
		t.Errorf("another address = %+v, want the number from none", got[0])
	}
	if err := s.PauseArticleEngine("central", "ana@example.org"); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.ArticleEngines(); got[0].PausedAt == "" || got[0].PausedBy != "ana@example.org" {
		t.Errorf("paused = %+v", got[0])
	}
	if err := s.ResumeArticleEngine("central"); err != nil {
		t.Fatal(err)
	}
	if err := s.RemoveArticleEngine("central"); err != nil {
		t.Fatal(err)
	}
	if err := s.RemoveArticleEngine("central"); !errors.Is(err, ErrNotFound) {
		t.Errorf("removed twice = %v", err)
	}
}
