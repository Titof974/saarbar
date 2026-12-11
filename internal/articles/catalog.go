package articles

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"

	"github.com/canarytech-io/saarbar/internal/store"
)

// SourcesFormat is the version of the file the sources are exported to and imported from.
const SourcesFormat = 1

// SourceFile is the sources of a server, as exported, as imported, and as the catalog keeps
// them: each a name, a feed address, and the template that reads it, empty for the model.
type SourceFile struct {
	Format  int           `json:"saarbar_sources"`
	Sources []SourceEntry `json:"sources"`
}

// SourceEntry is one source of a SourceFile.  Paused is kept by an export, so that an
// import carries it over.
type SourceEntry struct {
	Name     string `json:"name"`
	URL      string `json:"url"`
	Template string `json:"template,omitempty"`
	Paused   bool   `json:"paused,omitempty"`
}

//go:embed catalog.json
var catalogFile []byte

// Catalog is the sources a server may take without writing them: advisory feeds and
// security news, those whose format a template reads marked with it.
func Catalog() []SourceEntry {
	var f SourceFile
	if err := json.Unmarshal(catalogFile, &f); err != nil {
		// The file is the binary's own, which a test reads: it cannot be wrong at run time.
		panic(fmt.Sprintf("the catalog of sources: %v", err))
	}
	return f.Sources
}

// Imported is what an import did: the sources added, and those left out, with why.
type Imported struct {
	Added   []string      `json:"added"`
	Skipped []SkipReasons `json:"skipped"`
}

// SkipReasons says why a source was not imported.
type SkipReasons struct {
	Name string `json:"name"`
	Why  string `json:"why"`
}

// maxImport bounds the sources one import adds.
const maxImport = 500

// Export is the sources kept, as a file another server imports.
func (k Kept) Export() (SourceFile, error) {
	sources, err := k.Store.ArticleSources()
	out := SourceFile{Format: SourcesFormat, Sources: []SourceEntry{}}
	for _, s := range sources {
		out.Sources = append(out.Sources, SourceEntry{Name: s.Name, URL: s.URL, Template: s.Template, Paused: s.PausedAt != ""})
	}
	return out, err
}

// Import keeps the sources of a file that are not kept already, and has the watch read
// them.  Their feeds are not read first, as adding one does: a catalog of seventy would take
// minutes, and the next reading says which fails.  A source whose name is kept, whose
// address is no http address, or whose template this server does not know, is left out
// and said why; the others are added all the same.
func (k Kept) Import(f SourceFile, by string) (Imported, error) {
	if f.Format != SourcesFormat {
		return Imported{}, refuse("the file is no export of saarbar's sources, format %d", SourcesFormat)
	}
	if len(f.Sources) > maxImport {
		return Imported{}, refuse("a file imports at most %d sources", maxImport)
	}
	kept, err := k.Store.ArticleSources()
	if err != nil {
		return Imported{}, err
	}
	out := Imported{Added: []string{}, Skipped: []SkipReasons{}}
	skip := func(name, why string) { out.Skipped = append(out.Skipped, SkipReasons{Name: name, Why: why}) }
	for _, s := range f.Sources {
		switch {
		case !sourceName.MatchString(s.Name):
			skip(s.Name, "a source's name is up to 60 letters, digits, dots, dashes and underscores")
			continue
		case slices.ContainsFunc(kept, func(a store.ArticleSource) bool { return a.Name == s.Name }):
			skip(s.Name, "a source has that name already")
			continue
		case !httpAddress(s.URL):
			skip(s.Name, fmt.Sprintf("%q is not an http address", s.URL))
			continue
		case s.Template != "":
			if _, ok := TemplateNamed(s.Template); !ok {
				skip(s.Name, fmt.Sprintf("this server has no template %q", s.Template))
				continue
			}
		}
		err := k.Store.AddArticleSource(store.ArticleSource{Name: s.Name, URL: s.URL, Template: s.Template, AddedBy: by})
		if errors.Is(err, store.ErrExists) {
			skip(s.Name, "a source has that name already")
			continue
		}
		if err != nil {
			return out, err
		}
		if s.Paused {
			if err := k.Store.PauseArticleSource(s.Name, by); err != nil {
				return out, err
			}
		}
		out.Added = append(out.Added, s.Name)
	}
	if len(out.Added) > 0 {
		k.wake()
	}
	return out, nil
}

// httpAddress reports whether an address is an http one.
func httpAddress(address string) bool {
	u, err := url.Parse(address)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != ""
}
