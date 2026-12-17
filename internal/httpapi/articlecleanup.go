package httpapi

import (
	"fmt"
	"net/http"

	"github.com/canarytech-io/saarbar/internal/articles"
	"github.com/canarytech-io/saarbar/internal/store"
)

// CleanupAnswer is how many articles a cleanup took away, and what is left.
type CleanupAnswer struct {
	Removed int                  `json:"removed"`
	Library store.ArticleLibrary `json:"library"`
}

// handleSetArticleCleanup changes how the articles are cleaned up: PUT
// /v1/settings/articles/cleanup {"keep_days", "keep_articles", "keep_mb"}, zero for no bound,
// from the next reading.  An admin's.  It answers the article watch's settings.
func (s *Server) handleSetArticleCleanup(w http.ResponseWriter, r *http.Request) {
	if !s.articleSettingsOnly(w, r) {
		return
	}
	var in articles.CleanupInput
	if !s.decode(w, r, &in) {
		return
	}
	if err := s.ArticleWatch.Kept.SetCleanup(in, s.who(r)); err != nil {
		s.failArticleSettings(w, err)
		return
	}
	s.Log.Info("article cleanup changed", "keep_days", in.KeepDays, "keep_articles", in.KeepArticles,
		"keep_mb", in.KeepMB, "by", s.who(r))
	s.audit(store.AuditArticles, s.who(r), r, fmt.Sprintf("the articles are cleaned up past %s, %s and %s",
		bound(in.KeepDays, "days"), bound(in.KeepArticles, "articles"), bound(in.KeepMB, "MB")))
	s.answerArticleSettings(w, http.StatusOK)
}

// handleCleanUpArticles cleans the articles up now, as kept, and gives the room freed back
// to the disk: POST /v1/articles/cleanup.  An admin's.
func (s *Server) handleCleanUpArticles(w http.ResponseWriter, r *http.Request) {
	if !s.articleSettingsOnly(w, r) {
		return
	}
	n, err := s.ArticleWatch.Kept.CleanUp()
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	library, err := s.Store.ArticleLibrarySize()
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	s.audit(store.AuditArticles, s.who(r), r, fmt.Sprintf("cleaned up %d articles", n))
	writeJSON(w, http.StatusOK, CleanupAnswer{Removed: n, Library: library})
}

// megabytes says a size in megabytes, as the cleanup's bound counts them.
func megabytes(bytes int64) string {
	return fmt.Sprintf("%.1f MB", float64(bytes)/(1<<20))
}
