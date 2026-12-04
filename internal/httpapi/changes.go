package httpapi

import (
	"fmt"
	"net/http"

	"github.com/canarytech-io/saarbar/internal/store"
)

// handleChanges answers what changed between a check and an earlier one of the branch:
// the packages added, removed and changed, and the vulnerabilities that appeared and went.
// The earlier is the one since names, or by default the last that scanned another
// revision: the previous upload of an SBOM subject, the previous commit of a branch.
func (s *Server) handleChanges(w http.ResponseWriter, r *http.Request) {
	b, to, ok := s.checkOf(w, r)
	if !ok {
		return
	}
	var from store.Check
	var err error
	if since := r.URL.Query().Get("since"); since != "" {
		from, err = s.resolveCheck(b, since)
		if !s.found(w, err, fmt.Errorf("since: no check %s of %s/%s", since, b.Repository, b.Name)) {
			return
		}
	} else {
		from, err = s.Store.PreviousRevision(to)
		if !s.found(w, err, fmt.Errorf(
			"check %d: no earlier check of %s/%s scanned another revision", to.ID, b.Repository, b.Name)) {
			return
		}
	}
	for _, c := range []store.Check{from, to} {
		if c.Status != store.StatusSucceeded {
			s.fail(w, http.StatusConflict, fmt.Errorf("check %d %s: only a succeeded check has packages to compare", c.ID, c.Status))
			return
		}
	}
	changes, err := s.Store.ChangesBetween(from, to)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, changes)
}
