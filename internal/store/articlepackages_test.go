package store

import (
	"path/filepath"
	"testing"
)

// indexed lists the index of an article's packages as name/ecosystem/fixed/versions.
func indexed(t *testing.T, s *Store, articleID int64) []string {
	t.Helper()
	out, err := queryAll(s.db, scanColumn[string], `SELECT name || '/' || ecosystem || '/' || fixed || '/' ||
		coalesce(versions, '') FROM article_package WHERE article_id = ? ORDER BY id`, articleID)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestAnExtractionIndexesItsPackages(t *testing.T) {
	s := open(t)
	id, _ := s.AddArticle(Article{Source: "oss", GUID: "g", State: ArticlePending})
	e := Extraction{Vulnerability: true, Packages: []ArticlePackage{
		{Ecosystem: "npm", Name: "lodash", Fixed: "4.17.21"},
		{Ecosystem: "npm", Name: "lodash", Introduced: "5.0.0", Fixed: "5.0.2"},
		{Name: "frob", Versions: []string{"1.0.0", "1.0.1"}},
		{Ecosystem: "npm"},
	}}
	if err := s.ArticleExtracted(id, "test:model", "", e); err != nil {
		t.Fatal(err)
	}
	// Both ranges of lodash are kept, and a package without a name is not indexed.
	got := indexed(t, s, id)
	want := []string{"lodash/npm/4.17.21/", "lodash/npm/5.0.2/", `frob///["1.0.0","1.0.1"]`}
	if len(got) != len(want) {
		t.Fatalf("indexed %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("indexed %v, want %v", got, want)
		}
	}
	mark, err := s.PackageMark()
	if err != nil || mark < 3 {
		t.Errorf("mark = %d, %v", mark, err)
	}

	// Read again as no vulnerability, it leaves the index.
	if err := s.ArticleExtracted(id, "test:model", "", Extraction{Packages: e.Packages}); err != nil {
		t.Fatal(err)
	}
	if got := indexed(t, s, id); len(got) != 0 {
		t.Errorf("an article reporting no vulnerability is indexed: %v", got)
	}
	if after, _ := s.PackageMark(); after != mark {
		t.Errorf("mark = %d after emptying the index, want %d kept", after, mark)
	}
	if n, _ := s.IndexedPackages(); n != 0 {
		t.Errorf("indexed packages = %d", n)
	}
}

func TestTheIndexIsRebuiltFromTheArticles(t *testing.T) {
	s := open(t)
	id, _ := s.AddArticle(Article{Source: "oss", GUID: "g", State: ArticlePending})
	if err := s.ArticleExtracted(id, "test:model", "", Extraction{Vulnerability: true,
		Packages: []ArticlePackage{{Ecosystem: "PyPI", Name: "requests", LastAffected: "2.31.0"}}}); err != nil {
		t.Fatal(err)
	}
	// As an older binary leaves it, reading an article without indexing it.
	if _, err := s.db.Exec(`DELETE FROM article_package`); err != nil {
		t.Fatal(err)
	}
	n, err := s.ReindexArticlePackages()
	if err != nil || n != 1 {
		t.Fatalf("reindexed %d, %v", n, err)
	}
	if n, _ := s.ReindexArticlePackages(); n != 0 {
		t.Errorf("reindexed %d again", n)
	}
	var last string
	s.db.QueryRow(`SELECT last_affected FROM article_package WHERE article_id = ?`, id).Scan(&last)
	if last != "2.31.0" {
		t.Errorf("last affected = %q", last)
	}
}

func TestTheMigrationIndexesTheArticlesAlreadyRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "saarbar.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	read, _ := s.AddArticle(Article{Source: "oss", GUID: "read", State: ArticlePending})
	unrelated, _ := s.AddArticle(Article{Source: "oss", GUID: "unrelated", State: ArticleUnrelated})
	// The database as it was before the index: the articles' packages in JSON alone.
	for _, stmt := range []string{
		`UPDATE article SET state = 'extracted', vulnerability = 1,
			packages = '[{"ecosystem":"npm","name":"lodash","introduced":"","fixed":"4.17.21","last_affected":"","versions":null},
				{"ecosystem":"","name":"frob","introduced":"","fixed":"","last_affected":"","versions":["1.0.0"]}]'
			WHERE guid = 'read'`,
		`UPDATE article SET packages = '[{"name":"lodash"}]' WHERE guid = 'unrelated'`,
		`DROP TABLE article_package`,
		`DELETE FROM schema_migration WHERE version = 34`,
	} {
		if _, err := s.db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	s.Close()
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if got := indexed(t, s, read); len(got) != 2 || got[0] != "lodash/npm/4.17.21/" || got[1] != `frob///["1.0.0"]` {
		t.Errorf("indexed %v", got)
	}
	if got := indexed(t, s, unrelated); len(got) != 0 {
		t.Errorf("an article never read is indexed: %v", got)
	}
}
