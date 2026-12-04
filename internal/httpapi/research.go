package httpapi

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/canarytech-io/saarbar/internal/research"
	"github.com/canarytech-io/saarbar/internal/store"
)

// Researcher plans research campaigns.
type Researcher interface {
	NewPlan(scope store.Scope, sel research.Selector, searches []string, windowDays int, budget research.Budget) (research.Plan, error)
}

// maxResearchBody bounds a campaign's plan, whose lists of packages and searches run longer
// than the bodies of the other routes.
const maxResearchBody = 16 << 10

// handleNewResearch plans a campaign and has it run: POST /v1/research with the assets to
// research, the searches, the window in days, the budget and how often to repeat it.
func (s *Server) handleNewResearch(w http.ResponseWriter, r *http.Request) {
	if s.Research == nil {
		s.fail(w, http.StatusNotFound, errors.New("research needs the article watch's model, and is not enabled"))
		return
	}
	var body struct {
		Name string `json:"name"`
		// Project is the project whose assets to research, which can go unsaid where the
		// caller may run research in one project only.
		Project    string            `json:"project"`
		Assets     research.Selector `json:"assets"`
		Searches   []string          `json:"searches"`
		WindowDays int               `json:"window_days"`
		Budget     research.Budget   `json:"budget"`
		Every      string            `json:"every"`
	}
	if !s.decodeUpTo(w, r, &body, maxResearchBody) {
		return
	}
	var every time.Duration
	if body.Every != "" {
		d, err := time.ParseDuration(body.Every)
		if err != nil || d < time.Hour {
			s.fail(w, http.StatusBadRequest, errors.New("every is a duration of an hour or more, such as 168h"))
			return
		}
		every = d
	}
	project, ok := s.projectFor(w, r, body.Project, store.PermResearch)
	if !ok {
		return
	}
	plan, err := s.Research.NewPlan(store.Within(project.ID), body.Assets, body.Searches, cmp.Or(body.WindowDays, 30), body.Budget)
	if errors.Is(err, research.ErrNoAsset) {
		s.fail(w, http.StatusNotFound, err)
		return
	}
	if err != nil {
		s.fail(w, http.StatusBadRequest, err)
		return
	}
	raw, err := json.Marshal(plan)
	if err != nil {
		s.Log.Error("encoding a research plan", "err", err)
	}
	name := strings.TrimSpace(body.Name)
	if name == "" {
		name = fmt.Sprintf("%s, %d packages", strings.Join(plan.Assets, ", "), len(plan.Packages))
	}
	id, err := s.Store.AddCampaign(store.Campaign{Name: name, ProjectID: project.ID, Plan: raw, EveryS: int64(every.Seconds()), CreatedBy: s.who(r)})
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	c, err := s.Store.CampaignByID(id)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	s.Log.Info("research campaign planned", "campaign", id, "packages", len(plan.Packages), "by", c.CreatedBy)
	writeJSON(w, http.StatusAccepted, c)
}

// handleResearch lists the campaigns: GET /v1/research.
func (s *Server) handleResearch(w http.ResponseWriter, r *http.Request) {
	cs, err := s.Store.Campaigns(callerOf(r).scope())
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	if cs == nil {
		cs = []store.Campaign{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"campaigns": cs, "enabled": s.Research != nil})
}

// DiscoveryAnswer is an article a campaign found, as it stands.
type DiscoveryAnswer struct {
	store.Discovery
	Title         string `json:"title"`
	URL           string `json:"url,omitempty"`
	State         string `json:"state"`
	Vulnerability bool   `json:"vulnerability"`
	Summary       string `json:"summary,omitempty"`
}

// handleCampaign answers a campaign, its plan, what it found and the articles: GET
// /v1/research/{id}.  What research found is an observation, not a verified threat.
func (s *Server) handleCampaign(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r)
	if !ok {
		s.fail(w, http.StatusNotFound, errors.New("no such campaign"))
		return
	}
	c, err := s.Store.CampaignByID(id)
	if err == nil && !callerOf(r).sees(c.ProjectID) {
		err = store.ErrNotFound
	}
	if !s.found(w, err, errors.New("no such campaign")) {
		return
	}
	ds, err := s.Store.Discoveries(id)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	out := []DiscoveryAnswer{}
	for _, d := range ds {
		a, err := s.Store.Article(d.ArticleID)
		if err != nil {
			continue
		}
		out = append(out, DiscoveryAnswer{Discovery: d, Title: a.Title, URL: a.URL, State: a.State,
			Vulnerability: a.Vulnerability, Summary: a.Summary})
	}
	writeJSON(w, http.StatusOK, map[string]any{"campaign": c, "discoveries": out})
}

// handleRunCampaign has a campaign run again: POST /v1/research/{id}/run, which whoever may
// run research in its project may do.
func (s *Server) handleRunCampaign(w http.ResponseWriter, r *http.Request) {
	missing := errors.New("no such campaign, or it is running")
	id, ok := pathID(r)
	if !ok {
		s.fail(w, http.StatusConflict, missing)
		return
	}
	c, err := s.Store.CampaignByID(id)
	if errors.Is(err, store.ErrNotFound) {
		s.fail(w, http.StatusConflict, missing)
		return
	}
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	if !s.allow(w, r, c.ProjectID, store.PermResearch, missing) {
		return
	}
	if err := s.Store.PlanCampaign(id); err != nil {
		s.fail(w, http.StatusConflict, missing)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"campaign": id, "state": store.CampaignPlanned})
}

type researchView struct {
	Branches []store.Summary
	Enabled  bool
	pageHead
}

// handleResearchDashboard is the research workspace: the campaigns, and a form to plan one.
func (s *Server) handleResearchDashboard(w http.ResponseWriter, r *http.Request) {
	sums, err := s.Store.Summaries(callerOf(r).scope(), store.Monitored)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	view := researchView{Branches: sums, Enabled: s.Research != nil, pageHead: s.pageHead()}
	if s.Research == nil {
		view.Warning = "Research needs the article watch's model, and is not enabled."
	}
	s.render(w, r, "research.html", view)
}
