package httpapi

import (
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/canarytech-io/saarbar/internal/articles"
	"github.com/canarytech-io/saarbar/internal/store"
)

// RetrospectiveKeeper keeps how the inventories are matched against the articles already
// read, and has them reconciled when asked.
type RetrospectiveKeeper interface {
	Overview() (articles.RetrospectiveOverview, error)
	SetRetrospective(in articles.RetrospectiveInput, by string) error
	Reconcile()
}

var errNoRetrospective = errors.New("this server does not match inventories against the articles read")

// retrospectiveOnly answers a request an admin did not make, or one to a server that does
// not match inventories against the articles, and reports whether it may go on.
func (s *Server) retrospectiveOnly(w http.ResponseWriter, r *http.Request) bool {
	if !s.adminOnly(w, r) {
		return false
	}
	if s.Retrospective == nil {
		s.fail(w, http.StatusNotFound, errNoRetrospective)
		return false
	}
	return true
}

// answerRetrospective answers the settings that apply and how the last reconciliation went.
func (s *Server) answerRetrospective(w http.ResponseWriter, status int) {
	overview, err := s.Retrospective.Overview()
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, status, overview)
}

// handleRetrospectiveSettings answers how the inventories are matched against the articles
// already read: GET /v1/settings/articles/retrospective, for an admin.
func (s *Server) handleRetrospectiveSettings(w http.ResponseWriter, r *http.Request) {
	if s.retrospectiveOnly(w, r) {
		s.answerRetrospective(w, http.StatusOK)
	}
}

// handleSetRetrospectiveSettings changes it: PUT /v1/settings/articles/retrospective, from
// the next matching.
func (s *Server) handleSetRetrospectiveSettings(w http.ResponseWriter, r *http.Request) {
	if !s.retrospectiveOnly(w, r) {
		return
	}
	var in articles.RetrospectiveInput
	if !s.decode(w, r, &in) {
		return
	}
	if err := s.Retrospective.SetRetrospective(in, s.who(r)); err != nil {
		s.failArticleSettings(w, err)
		return
	}
	s.Log.Info("matching inventories against the articles changed", "enabled", in.Enabled, "notify", in.Notify,
		"period", in.Period, "by", s.who(r))
	s.audit(store.AuditArticles, s.who(r), r, fmt.Sprintf("new inventories are %s against the articles read, %s, reconciled every %s",
		map[bool]string{true: "matched", false: "not matched"}[in.Enabled],
		map[bool]string{true: "notified", false: "not notified"}[in.Notify], in.Period))
	s.answerRetrospective(w, http.StatusOK)
}

// handleReconcile has every inventory not yet matched against the whole index of the
// articles reconciled now: POST /v1/articles/reconcile, an admin's.  It answers 202 at
// once, the reconciliation running on its own; GET /v1/settings/articles/retrospective
// says how it went.
func (s *Server) handleReconcile(w http.ResponseWriter, r *http.Request) {
	if !s.retrospectiveOnly(w, r) {
		return
	}
	s.Retrospective.Reconcile()
	s.audit(store.AuditArticles, s.who(r), r, "had the inventories reconciled with the articles read")
	s.answerRetrospective(w, http.StatusAccepted)
}

// offeredReconcilePeriods are the periods the settings page offers between reconciliations.
var offeredReconcilePeriods = []time.Duration{time.Hour, 6 * time.Hour, 12 * time.Hour, 24 * time.Hour,
	48 * time.Hour, 7 * 24 * time.Hour}

// retrospectiveView is the settings page's block on matching inventories against the
// articles already read.
type retrospectiveView struct {
	articles.RetrospectiveOverview
	Periods []periodChoice
}

// retrospectiveSettings is that block, nil where the server does not match inventories.
func (s *Server) retrospectiveSettings() (*retrospectiveView, error) {
	if s.Retrospective == nil {
		return nil, nil
	}
	overview, err := s.Retrospective.Overview()
	if err != nil {
		return nil, err
	}
	view := &retrospectiveView{RetrospectiveOverview: overview}
	kept, _ := time.ParseDuration(overview.Period)
	periods := offeredReconcilePeriods
	found := false
	for _, p := range periods {
		found = found || p == kept
	}
	if !found && kept > 0 {
		periods = append([]time.Duration{kept}, periods...)
	}
	for _, p := range periods {
		view.Periods = append(view.Periods, periodChoice{Value: p.String(), Label: human(p), Selected: p == kept})
	}
	return view, nil
}
