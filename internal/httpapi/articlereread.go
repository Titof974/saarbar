package httpapi

import (
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/canarytech-io/saarbar/internal/articles"
	"github.com/canarytech-io/saarbar/internal/store"
)

// maxRereadDays bounds how far back the articles are put back to be read: each one is a
// page fetched again and a reading by the model, within the budget.
const maxRereadDays = 90

// RereadAnswer is how many articles were put back to be read.
type RereadAnswer struct {
	Days     int   `json:"days"`
	Requeued int64 `json:"requeued"`
}

// handleRereadArticles puts back to be read, under the current instructions, the articles
// of the last days the library may lack: those read as no vulnerability under earlier
// instructions, and those the prefilter kept from the model.  They are read from their
// pages by the next readings, within the budget.  An admin's.
func (s *Server) handleRereadArticles(w http.ResponseWriter, r *http.Request) {
	if !s.articleSettingsOnly(w, r) {
		return
	}
	in := struct {
		Days int `json:"days"`
	}{}
	if !s.decode(w, r, &in) {
		return
	}
	if in.Days < 1 || in.Days > maxRereadDays {
		s.fail(w, http.StatusBadRequest, errors.New("days is from 1 to 90"))
		return
	}
	n, err := s.Store.RequeueArticles(time.Now().AddDate(0, 0, -in.Days), articles.PromptVersion)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	s.audit(store.AuditArticles, s.who(r), r,
		fmt.Sprintf("put %d articles of the last %d days back to be read", n, in.Days))
	writeJSON(w, http.StatusAccepted, RereadAnswer{Days: in.Days, Requeued: n})
}
