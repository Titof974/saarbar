package articles

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/store"
)

func TestTheCatalogNamesEachSourceOnceWithATemplateThisServerHas(t *testing.T) {
	catalog := Catalog()
	if len(catalog) < 60 {
		t.Fatalf("the catalog holds %d sources", len(catalog))
	}
	seen := map[string]bool{}
	templated := 0
	for _, s := range catalog {
		if seen[s.Name] || !sourceName.MatchString(s.Name) || !httpAddress(s.URL) || s.Paused {
			t.Errorf("source %+v is named twice, misnamed, or paused", s)
		}
		seen[s.Name] = true
		if s.Template != "" {
			templated++
			if _, ok := TemplateNamed(s.Template); !ok {
				t.Errorf("source %s names no template of this server: %q", s.Name, s.Template)
			}
		}
	}
	if templated == 0 {
		t.Error("no source of the catalog is read by a template")
	}
}

// The sources are exported, and imported by another server: those kept already, or not
// fit to be kept, are said why and left out, the others added as they were.
func TestSourcesAreExportedAndImported(t *testing.T) {
	w, s, f, _, _ := setup(t)
	f.add("1", "One", "one", time.Now())
	k := Kept{Store: s, Watch: w}
	ctx := context.Background()
	osv, paused := "osv", true
	if err := k.AddSource(ctx, SourceInput{Name: "dsa", URL: w.Sources[0].URL, Template: &osv}, "admin@example.org"); err != nil {
		t.Fatal(err)
	}
	if err := k.ChangeSource(ctx, "dsa", SourceInput{Paused: &paused}, "admin@example.org"); err != nil {
		t.Fatal(err)
	}
	exported, err := k.Export()
	if err != nil || exported.Format != SourcesFormat || len(exported.Sources) != 1 {
		t.Fatalf("export = %+v, %v", exported, err)
	}
	if got := exported.Sources[0]; got.Name != "dsa" || got.Template != "osv" || !got.Paused {
		t.Errorf("exported %+v", got)
	}

	// Another server, empty, takes the file with more sources beside it.
	other := Kept{Store: openStore(t), Watch: w}
	file := exported
	file.Sources = append(file.Sources,
		SourceEntry{Name: "blog", URL: "https://example.org/blog.rss"},
		SourceEntry{Name: "dsa", URL: "https://example.org/again.rss"},
		SourceEntry{Name: "bad name", URL: "https://example.org/a.rss"},
		SourceEntry{Name: "ftp", URL: "ftp://example.org/a.rss"},
		SourceEntry{Name: "future", URL: "https://example.org/b.rss", Template: "csaf-of-the-future"})
	got, err := other.Import(file, "admin@example.org")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.Added, []string{"dsa", "blog"}) {
		t.Errorf("added %v", got.Added)
	}
	var skipped []string
	for _, sk := range got.Skipped {
		skipped = append(skipped, sk.Name+": "+sk.Why)
	}
	want := []string{"has that name already", "name is up to", "not an http address", "no template"}
	if len(skipped) != len(want) {
		t.Fatalf("skipped %v", skipped)
	}
	for i, why := range want {
		if !strings.Contains(skipped[i], why) {
			t.Errorf("skipped %q, want %q", skipped[i], why)
		}
	}
	kept, _ := other.Store.ArticleSources()
	if len(kept) != 2 || kept[1].Name != "dsa" || kept[1].Template != "osv" || kept[1].PausedAt == "" ||
		kept[0].Name != "blog" || kept[0].Template != "" {
		t.Errorf("kept %+v", kept)
	}
	if loaded, _ := other.Load(); len(loaded.Sources) != 1 || loaded.Sources[0].Name != "blog" {
		t.Errorf("the watch reads %+v, want the source not paused", loaded.Sources)
	}

	// A file of another format, or too long, is refused whole.
	if _, err := other.Import(SourceFile{Format: 2}, "admin@example.org"); !errors.Is(err, ErrInvalid) {
		t.Errorf("another format = %v", err)
	}
	if _, err := other.Import(SourceFile{Format: SourcesFormat, Sources: make([]SourceEntry, maxImport+1)}, "admin@example.org"); !errors.Is(err, ErrInvalid) {
		t.Errorf("too many = %v", err)
	}
	// The catalog imports whole into a server that keeps none of it.
	all, err := Kept{Store: openStore(t)}.Import(SourceFile{Format: SourcesFormat, Sources: Catalog()}, "admin@example.org")
	if err != nil || len(all.Added) != len(Catalog()) || len(all.Skipped) != 0 {
		t.Errorf("importing the catalog = %d added, %v, %v", len(all.Added), all.Skipped, err)
	}
}

func TestASourcesTemplateIsChangedAndRefusedWhenUnknown(t *testing.T) {
	w, s, f, _, _ := setup(t)
	f.add("1", "One", "one", time.Now())
	k := Kept{Store: s, Watch: w}
	ctx := context.Background()
	unknown, cve, none := "nope", "cve", ""
	if err := k.AddSource(ctx, SourceInput{Name: "x", URL: w.Sources[0].URL, Template: &unknown}, "admin@example.org"); !errors.Is(err, ErrInvalid) {
		t.Errorf("adding with an unknown template = %v", err)
	}
	if err := k.AddSource(ctx, SourceInput{Name: "x", URL: w.Sources[0].URL}, "admin@example.org"); err != nil {
		t.Fatal(err)
	}
	if err := k.ChangeSource(ctx, "x", SourceInput{Template: &unknown}, "admin@example.org"); !errors.Is(err, ErrInvalid) {
		t.Errorf("changing to an unknown template = %v", err)
	}
	if err := k.ChangeSource(ctx, "x", SourceInput{Template: &cve}, "admin@example.org"); err != nil {
		t.Fatal(err)
	}
	if loaded, _ := k.Load(); loaded.Sources[0].Template != "cve" {
		t.Errorf("the watch reads %+v", loaded.Sources)
	}
	if err := k.ChangeSource(ctx, "x", SourceInput{Template: &none}, "admin@example.org"); err != nil {
		t.Fatal(err)
	}
	if loaded, _ := k.Load(); loaded.Sources[0].Template != "" {
		t.Errorf("back to the model, the watch reads %+v", loaded.Sources)
	}
}

// openStore opens an empty store, as another server's.
func openStore(t *testing.T) *store.Store {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}
