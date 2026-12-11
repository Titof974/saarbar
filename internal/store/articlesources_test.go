package store

import (
	"errors"
	"testing"
)

func TestTheArticleSourcesAreSeededOnceThenKept(t *testing.T) {
	s := open(t)
	if _, kept, err := s.ArticleSettingsKept(); err != nil || kept {
		t.Fatalf("kept before any seed = %v, %v", kept, err)
	}
	settings := ArticleSettings{PeriodS: 1800, Prefilter: true, BudgetArticles: 20, UpdatedBy: "config.yaml"}
	sources := []ArticleSource{{Name: "oss-security", URL: "https://example.org/oss.rss", Origin: "config", AddedBy: "config.yaml"}}
	if seeded, err := s.SeedArticleSources(settings, sources); err != nil || !seeded {
		t.Fatalf("first seed = %v, %v", seeded, err)
	}
	// Removing every source does not bring the configuration's back.
	if err := s.RemoveArticleSource("oss-security"); err != nil {
		t.Fatal(err)
	}
	if seeded, err := s.SeedArticleSources(settings, sources); err != nil || seeded {
		t.Errorf("second seed = %v, %v; want nothing done", seeded, err)
	}
	if kept, _ := s.ArticleSources(); len(kept) != 0 {
		t.Errorf("sources = %+v; want none", kept)
	}
	got, kept, err := s.ArticleSettingsKept()
	if err != nil || !kept || got.PeriodS != 1800 || !got.Prefilter || got.BudgetArticles != 20 || got.UpdatedBy != "config.yaml" {
		t.Errorf("settings = %+v, %v, %v", got, kept, err)
	}
	if err := s.SetArticleSettings(ArticleSettings{PeriodS: 3600, BudgetTokens: 1000, UpdatedBy: "admin@example.org"}); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := s.ArticleSettingsKept(); got.PeriodS != 3600 || got.Prefilter || got.BudgetTokens != 1000 || got.UpdatedAt == "" {
		t.Errorf("changed settings = %+v", got)
	}
}

func TestAnArticleSourceIsChangedPausedAndRemoved(t *testing.T) {
	s := open(t)
	src := ArticleSource{Name: "feed", URL: "https://example.org/a.rss", AddedBy: "admin@example.org"}
	if err := s.AddArticleSource(src); err != nil {
		t.Fatal(err)
	}
	if err := s.AddArticleSource(src); !errors.Is(err, ErrExists) {
		t.Errorf("adding the name again = %v; want ErrExists", err)
	}
	if _, err := s.AddArticle(Article{Source: "feed", GUID: "g1", Title: "One", Published: "2026-11-10T08:00:00Z", State: ArticleUnrelated}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddArticle(Article{Source: "feed", GUID: "g2", Title: "Two", Published: "2026-11-12T08:00:00Z", State: ArticleUnrelated}); err != nil {
		t.Fatal(err)
	}
	if err := s.ChangeArticleSource("feed", "https://example.org/b.rss"); err != nil {
		t.Fatal(err)
	}
	if err := s.PauseArticleSource("feed", "admin@example.org"); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordSourceReading("feed", 0, errors.New("the feed answered 404")); err != nil {
		t.Fatal(err)
	}
	got, err := s.ArticleSources()
	if err != nil || len(got) != 1 {
		t.Fatalf("sources = %+v, %v", got, err)
	}
	a := got[0]
	if a.URL != "https://example.org/b.rss" || a.PausedBy != "admin@example.org" || a.PausedAt == "" ||
		a.ReadError != "the feed answered 404" || a.ReadOKAt != "" || a.Articles != 2 || a.Newest != "2026-11-12T08:00:00Z" {
		t.Errorf("source = %+v", a)
	}
	if err := s.ResumeArticleSource("feed"); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordSourceReading("feed", 12, nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.ArticleSources(); got[0].PausedAt != "" || got[0].ReadError != "" || got[0].ReadItems != 12 || got[0].ReadOKAt == "" {
		t.Errorf("resumed and read = %+v", got[0])
	}

	for _, change := range []func() error{
		func() error { return s.ChangeArticleSource("none", "https://example.org") },
		func() error { return s.PauseArticleSource("none", "x") },
		func() error { return s.ResumeArticleSource("none") },
		func() error { return s.RemoveArticleSource("none") },
	} {
		if err := change(); !errors.Is(err, ErrNotFound) {
			t.Errorf("a change of no source = %v; want ErrNotFound", err)
		}
	}
	// A source no longer kept is not recorded, and its articles stay.
	if err := s.RemoveArticleSource("feed"); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordSourceReading("feed", 3, nil); err != nil {
		t.Errorf("recording a removed source = %v", err)
	}
	if seen, err := s.SourceSeen("feed"); err != nil || !seen {
		t.Errorf("the removed source's articles = %v, %v; want kept", seen, err)
	}
}

func TestAnArticleSourceKeepsTheTemplateThatReadsIt(t *testing.T) {
	s := open(t)
	if err := s.AddArticleSource(ArticleSource{Name: "dsa", URL: "https://example.org/dsa.rdf", Template: "osv",
		AddedBy: "admin@example.org"}); err != nil {
		t.Fatal(err)
	}
	if err := s.AddArticleSource(ArticleSource{Name: "blog", URL: "https://example.org/blog.rss", AddedBy: "admin@example.org"}); err != nil {
		t.Fatal(err)
	}
	kept, err := s.ArticleSources()
	if err != nil || len(kept) != 2 || kept[0].Name != "blog" || kept[0].Template != "" || kept[1].Template != "osv" {
		t.Fatalf("sources = %+v, %v", kept, err)
	}
	if err := s.SetArticleSourceTemplate("dsa", ""); err != nil {
		t.Fatal(err)
	}
	if err := s.SetArticleSourceTemplate("blog", "cve"); err != nil {
		t.Fatal(err)
	}
	if kept, _ := s.ArticleSources(); kept[0].Template != "cve" || kept[1].Template != "" {
		t.Errorf("changed sources = %+v", kept)
	}
	if err := s.SetArticleSourceTemplate("gone", "osv"); !errors.Is(err, ErrNotFound) {
		t.Errorf("changing a source not kept = %v; want ErrNotFound", err)
	}
}

func TestAnArticleRepeatsOneAtItsAddressUnderItsTitle(t *testing.T) {
	s := open(t)
	if _, err := s.AddArticle(Article{Source: "blog", GUID: "?p=1", URL: "https://example.org/post", Title: "A post",
		State: ArticleExtracted}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		source, url, title string
		want               bool
	}{
		{"blog", "https://example.org/post", "A post", true},
		{"blog", "https://example.org/post", "Another post", false},
		{"other", "https://example.org/post", "A post", false},
		{"blog", "", "A post", false},
		{"blog", "https://example.org/post", "", false},
	} {
		if got, err := s.ArticleRepeats(c.source, c.url, c.title); err != nil || got != c.want {
			t.Errorf("ArticleRepeats(%q, %q, %q) = %v, %v; want %v", c.source, c.url, c.title, got, err, c.want)
		}
	}
}
