package httpapi

import (
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/canarytech-io/saarbar/internal/articles"
	"github.com/canarytech-io/saarbar/internal/store"
)

// maxSourcesFile bounds a file of sources imported: five hundred sources run to some fifty
// kilobytes.
const maxSourcesFile = 256 << 10

// catalogEntry is a source of the catalog, and whether a source of its name is kept.
type catalogEntry struct {
	articles.SourceEntry
	Kept bool `json:"kept"`
}

// sourceCatalog is what the settings page offers to take: the templates a source may name,
// and the catalog's sources.
type sourceCatalog struct {
	Templates []articles.Template `json:"templates"`
	Sources   []catalogEntry      `json:"sources"`
}

// catalog is the catalog, each source marked kept when one of its name is.
func (s *Server) catalog() (sourceCatalog, error) {
	kept, err := s.Store.ArticleSources()
	if err != nil {
		return sourceCatalog{}, err
	}
	out := sourceCatalog{Templates: articles.Templates()}
	for _, c := range articles.Catalog() {
		out.Sources = append(out.Sources, catalogEntry{SourceEntry: c,
			Kept: slices.ContainsFunc(kept, func(a store.ArticleSource) bool { return a.Name == c.Name })})
	}
	return out, nil
}

// handleArticleCatalog answers the templates a source may name, and the catalog's sources
// with whether each is kept: GET /v1/settings/articles/catalog, for an admin.
func (s *Server) handleArticleCatalog(w http.ResponseWriter, r *http.Request) {
	if !s.articleSettingsOnly(w, r) {
		return
	}
	c, err := s.catalog()
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, c)
}

// handleExportArticleSources gives the sources kept as a file another server imports: GET
// /v1/settings/articles/sources/export.
func (s *Server) handleExportArticleSources(w http.ResponseWriter, r *http.Request) {
	if !s.articleSettingsOnly(w, r) {
		return
	}
	f, err := s.ArticleWatch.Kept.Export()
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	w.Header().Set("Content-Disposition", `attachment; filename="saarbar-sources.json"`)
	writeJSON(w, http.StatusOK, f)
}

// handleImportArticleSources keeps the sources of a file, or of the catalog, that are not
// kept already: POST /v1/settings/articles/sources/import.  It answers what it added and
// what it left out, with why.
func (s *Server) handleImportArticleSources(w http.ResponseWriter, r *http.Request) {
	if !s.articleSettingsOnly(w, r) {
		return
	}
	var f articles.SourceFile
	if !s.decodeUpTo(w, r, &f, maxSourcesFile) {
		return
	}
	got, err := s.ArticleWatch.Kept.Import(f, s.who(r))
	if err != nil {
		s.failArticleSettings(w, err)
		return
	}
	s.Log.Info("article sources imported", "added", len(got.Added), "skipped", len(got.Skipped), "by", s.who(r))
	if len(got.Added) > 0 {
		s.audit(store.AuditArticles, s.who(r), r, fmt.Sprintf("sources imported: %s", strings.Join(got.Added, ", ")))
	}
	writeJSON(w, http.StatusOK, got)
}
