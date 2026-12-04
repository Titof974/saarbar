package httpapi

import (
	"cmp"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/canarytech-io/saarbar/internal/maturity"
	"github.com/canarytech-io/saarbar/internal/quality"
	"github.com/canarytech-io/saarbar/internal/store"
)

// ThreatsAnswer is every vulnerability the evidence tells of, one threat each.
type ThreatsAnswer struct {
	Threats []ScoredThreat `json:"threats"`
	// Past says whether the threats no branch is affected by any more are included.
	Past bool `json:"past"`
}

// threats reads the threats a request asks for: of one branch when it names a repository,
// of every branch otherwise, and those of the past only when it says past=1.  It answers
// the request itself when that fails.
func (s *Server) threats(w http.ResponseWriter, r *http.Request) (ThreatsAnswer, bool) {
	v := r.URL.Query()
	q := store.ThreatQuery{Past: v.Get("past") == "1" || v.Get("past") == "true"}
	if repository := v.Get("repository"); repository != "" {
		b, ok := s.branch(w, r, repository, v.Get("branch"))
		if !ok {
			return ThreatsAnswer{}, false
		}
		q.BranchID = b.ID
	}
	scope, _, ok := s.shownProject(w, r)
	if !ok {
		return ThreatsAnswer{}, false
	}
	scored, err := s.assessed(scope, q)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return ThreatsAnswer{}, false
	}
	return ThreatsAnswer{Threats: scored, Past: q.Past}, true
}

// assessed reads the scope's threats with the quality of their evidence, and their impact
// and maturity on each branch.
func (s *Server) assessed(scope store.Scope, q store.ThreatQuery) ([]ScoredThreat, error) {
	threats, err := s.Store.Threats(scope, q)
	if err != nil {
		return nil, err
	}
	a, err := quality.Assess(s.Store, scope, time.Now())
	if err != nil {
		return nil, err
	}
	scored := make([]ScoredThreat, len(threats))
	for i, t := range threats {
		scored[i] = s.score(a, t)
	}
	return scored, nil
}

// score gives a threat the quality of its evidence, and its impact and maturity on each
// branch.
func (s *Server) score(a *quality.Assessment, t store.Threat) ScoredThreat {
	q := a.Threat(t)
	for j, as := range maturity.Assess(t, q, s.highQuality()) {
		t.Branches[j].Impact, t.Branches[j].Maturity, t.Branches[j].Rule = as.Impact, as.Maturity, as.Rule
	}
	return ScoredThreat{Threat: t, Quality: q}
}

// Overview is what the dashboard leads with: the threats affecting the branches now, by
// severity, and how many are known exploited, of high maturity somewhere, not yet triaged
// on a branch they concern, and told of by articles only.
type Overview struct {
	Threats     int
	Severities  []SeverityCount
	Exploited   int
	High        int
	Untriaged   int
	Unconfirmed int
	// OpenAlerts counts the alerts told and not acknowledged yet.
	OpenAlerts int
	// Project is the slug of the one project counted, empty when they all are: the links
	// to the threats keep to it.
	Project string
}

// SeverityCount is how many threats are of a severity.
type SeverityCount struct {
	Level string
	N     int
}

// overview counts the threats affecting the branches now.  A threat is untriaged while a
// branch it may affect has no decision about it.
func overview(threats []ScoredThreat) Overview {
	o := Overview{Threats: len(threats)}
	by := map[string]int{}
	for _, t := range threats {
		by[t.Severity]++
		if exploited(t.Threat) {
			o.Exploited++
		}
		if !t.Confirmed {
			o.Unconfirmed++
		}
		high, open := false, false
		for _, b := range t.Branches {
			high = high || b.Maturity == maturity.High
			open = open || (b.Decision == nil && b.Impact != maturity.NotAffected)
		}
		if high {
			o.High++
		}
		if open {
			o.Untriaged++
		}
	}
	for _, level := range store.Severities {
		o.Severities = append(o.Severities, SeverityCount{level, by[level]})
	}
	return o
}

// handleThreats answers every vulnerability the evidence tells of: GET /v1/threats.
func (s *Server) handleThreats(w http.ResponseWriter, r *http.Request) {
	if answer, ok := s.threats(w, r); ok {
		writeJSON(w, http.StatusOK, answer)
	}
}

type threatsView struct {
	ThreatsAnswer
	Marks      store.Marks   // the reader's
	OpenAlerts []store.Alert // told and not acknowledged
	Project    store.Project // the one project shown, the zero value when they all are
	Repository string
	Branch     string
	// ProjectMarks are the projects' marks, which Marks above has nothing to do with.
	ProjectMarks map[string]ProjectMark
	pageHead
}

// handleThreatsDashboard shows what GET /v1/threats answers, in a page.
func (s *Server) handleThreatsDashboard(w http.ResponseWriter, r *http.Request) {
	answer, ok := s.threats(w, r)
	if !ok {
		return
	}
	marks, err := s.Store.MarksOf(s.who(r))
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	scope, project, _ := s.shownProject(w, r) // s.threats has answered a project not shown
	open, err := s.Store.Alerts(scope, store.AlertQuery{States: []string{store.AlertOpen}})
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	s.render(w, r, "threats.html", threatsView{ThreatsAnswer: answer, Marks: marks, OpenAlerts: open,
		Project:    project,
		Repository: r.URL.Query().Get("repository"), Branch: r.URL.Query().Get("branch"),
		ProjectMarks: s.projectMarks(), pageHead: s.pageHead()})
}

// TriageRequest is a decision about a threat on a branch.
type TriageRequest struct {
	Repository string `json:"repository"`
	Branch     string `json:"branch"`
	// Threat names it by any of its ids, or article:<id> for an article giving none.
	Threat string `json:"threat"`
	Action string `json:"action"`
	Reason string `json:"reason"`
	// Until is the last day a dismissal holds, such as 2026-12-31; empty for no end.
	Until string `json:"until,omitempty"`
	// Scope is how far the decision reaches: branch (the default), repository or project.
	Scope string `json:"scope,omitempty"`
	// Maturity and Impact are what an override sets.
	Maturity string `json:"maturity,omitempty"`
	Impact   string `json:"impact,omitempty"`
}

// handleTriage records a decision about a threat on a branch: POST /v1/threats/triage.  It
// answers 201 with the decision as stored, who made it and when.
func (s *Server) handleTriage(w http.ResponseWriter, r *http.Request) {
	var body TriageRequest
	if !s.decode(w, r, &body) {
		return
	}
	if body.Repository == "" || body.Threat == "" {
		s.fail(w, http.StatusBadRequest, errors.New("repository and threat are required"))
		return
	}
	b, ok := s.branchAs(w, r, body.Repository, body.Branch, store.PermTriage)
	if !ok {
		return
	}
	threats, err := s.Store.Threats(store.Within(b.ProjectID), store.ThreatQuery{BranchID: b.ID, Past: true})
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	i := slices.IndexFunc(threats, func(t store.Threat) bool { return t.Named(body.Threat) })
	if i < 0 {
		s.fail(w, http.StatusNotFound, fmt.Errorf("no threat %s concerns %s/%s", body.Threat, b.Repository, b.Name))
		return
	}
	// A token holder is no one in particular, so the record says a token decided; a server
	// asking for none knows no one.
	by := s.who(r)
	d, err := s.Store.AddTriage(b.ID, store.Triage{IDs: threats[i].Names, Action: body.Action,
		Reason: body.Reason, Until: body.Until, By: by, Scope: body.Scope, Maturity: body.Maturity, Impact: body.Impact})
	if err != nil {
		s.fail(w, http.StatusBadRequest, err)
		return
	}
	s.Log.Info("threat triaged", "repository", b.Repository, "branch", b.Name, "threat", threats[i].ID,
		"action", d.Action, "scope", d.Scope, "until", d.Until, "by", by)
	// A decision is evidence: what it changes is recorded at once, not at the next pass.
	if s.Maturity != nil {
		if _, err := s.Maturity.Record(time.Now()); err != nil {
			s.Log.Error("recording threat maturity after a decision", "err", err)
		}
	}
	writeJSON(w, http.StatusCreated, map[string]any{"threat": threats[i].ID, "decision": d})
}

// highQuality is the threat quality a HIGH maturity needs.
func (s *Server) highQuality() int { return cmp.Or(s.HighQuality, maturity.DefaultHighQuality) }

// handleTransitions answers how what the evidence establishes of the threats changed:
// GET /v1/threats/history, of one branch when it names a repository, of one threat when
// it names one by any of its ids.
func (s *Server) handleTransitions(w http.ResponseWriter, r *http.Request) {
	v := r.URL.Query()
	var branchID int64
	if repository := v.Get("repository"); repository != "" {
		b, ok := s.branch(w, r, repository, v.Get("branch"))
		if !ok {
			return
		}
		branchID = b.ID
	}
	ts, err := s.Store.Transitions(callerOf(r).scope(), branchID)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	branches := map[int64]store.Branch{}
	out := []TransitionAnswer{}
	for _, t := range ts {
		if name := strings.ToUpper(strings.TrimSpace(v.Get("threat"))); name != "" && !slices.Contains(t.Names, name) {
			continue
		}
		b, ok := branches[t.BranchID]
		if !ok {
			if b, err = s.Store.BranchByID(t.BranchID); err != nil {
				continue
			}
			branches[t.BranchID] = b
		}
		out = append(out, TransitionAnswer{Transition: t, Repository: b.Repository, Branch: b.Name})
	}
	writeJSON(w, http.StatusOK, map[string]any{"transitions": out, "policy": maturity.Policy})
}

// TransitionAnswer is a change of maturity, with the branch it happened on.
type TransitionAnswer struct {
	store.Transition
	Repository string `json:"repository"`
	Branch     string `json:"branch"`
}
