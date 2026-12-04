package httpapi

import (
	"errors"
	"net/http"
	"strings"

	"github.com/canarytech-io/saarbar/internal/dependencytrack"
	"github.com/canarytech-io/saarbar/internal/store"
)

// handleAlerts answers the alerts, the most recently opened first: GET /v1/alerts, of
// one branch with repository and branch, in some states with state=open,acknowledged.
func (s *Server) handleAlerts(w http.ResponseWriter, r *http.Request) {
	v := r.URL.Query()
	var q store.AlertQuery
	if repository := v.Get("repository"); repository != "" {
		b, ok := s.branch(w, r, repository, v.Get("branch"))
		if !ok {
			return
		}
		q.BranchID = b.ID
	}
	for _, st := range strings.Split(v.Get("state"), ",") {
		switch st = strings.ToUpper(strings.TrimSpace(st)); st {
		case "":
		case store.AlertOpen, store.AlertAcknowledged, store.AlertResolved:
			q.States = append(q.States, st)
		default:
			s.fail(w, http.StatusBadRequest, errors.New("state "+st+" is none of open, acknowledged and resolved"))
			return
		}
	}
	alerts, err := s.Store.Alerts(callerOf(r).scope(), q)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	if alerts == nil {
		alerts = []store.Alert{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"alerts": alerts})
}

// handleAlertState moves an alert: POST /v1/alerts/{id}/acknowledge, /resolve or /reopen,
// with an optional {"note": "…"}, which whoever may deal with alerts in its branch's
// project may do.  It answers the alert as it now stands.
func (s *Server) handleAlertState(state string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		missing := errors.New("no alert " + r.PathValue("id"))
		id, ok := pathID(r)
		if !ok {
			s.fail(w, http.StatusNotFound, missing)
			return
		}
		var body struct {
			Note string `json:"note"`
		}
		if r.ContentLength != 0 && !s.decode(w, r, &body) {
			return
		}
		was, err := s.Store.AlertByID(id)
		if !s.found(w, err, missing) {
			return
		}
		if !s.allow(w, r, was.ProjectID, store.PermAlerts, missing) {
			return
		}
		a, err := s.Store.SetAlert(id, state, s.who(r), body.Note)
		switch {
		case errors.Is(err, store.ErrNotFound):
			s.fail(w, http.StatusNotFound, missing)
			return
		case err != nil:
			s.fail(w, http.StatusConflict, err)
			return
		}
		s.Log.Info("alert "+strings.ToLower(state), "alert", a.ID, "threat", a.Threat, "repository", a.Repository,
			"branch", a.Branch, "by", s.who(r))
		writeJSON(w, http.StatusOK, a)
	}
}

// handleConnectors answers the connectors configured: what each can do, the version it
// talks to, how fresh what it holds is, what failed, and, for Dependency-Track, what it
// and the server's checks find of each subject: GET /v1/connectors.  The connectors are the
// platform's, and what they report spans every project: admins alone read it.
func (s *Server) handleConnectors(w http.ResponseWriter, r *http.Request) {
	if !s.adminOnly(w, r) {
		return
	}
	connectors := []dependencytrack.Status{}
	if s.DependencyTrack != nil {
		connectors = append(connectors, s.DependencyTrack.Status())
	}
	writeJSON(w, http.StatusOK, map[string]any{"connectors": connectors})
}
