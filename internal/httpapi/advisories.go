package httpapi

import (
	"fmt"
	"net/http"

	"github.com/canarytech-io/saarbar/internal/store"
)

// AdvisoriesAnswer is what the advisory watch found, and how it reads the feeds.  The
// feeds include those of the exploitation watch, which marks what is known exploited.
type AdvisoriesAnswer struct {
	Watch        Watch                 `json:"watch"`
	Exploitation Watch                 `json:"exploitation"`
	Feeds        []store.Feed          `json:"feeds"`
	Matches      []store.AdvisoryMatch `json:"matches"`
}

// Watch says whether the advisory watch runs, and how often it reads the feeds.
type Watch struct {
	Enabled bool   `json:"enabled"`
	Period  string `json:"period,omitempty"`
}

// advisories reads the matches a request asks for: of one branch when it names a
// repository, of every branch otherwise.  It answers the request itself when that fails.
func (s *Server) advisories(w http.ResponseWriter, r *http.Request) (AdvisoriesAnswer, bool) {
	v := r.URL.Query()
	limit, err := limitOf(r)
	if err != nil {
		s.fail(w, http.StatusBadRequest, err)
		return AdvisoriesAnswer{}, false
	}
	q := store.MatchQuery{Since: v.Get("since"), Limit: limit}
	if q.Since != "" {
		if _, err := store.ParseTime(q.Since); err != nil {
			s.fail(w, http.StatusBadRequest, fmt.Errorf("since %q is not an ISO-8601 UTC time", q.Since))
			return AdvisoriesAnswer{}, false
		}
	}
	if repository := v.Get("repository"); repository != "" {
		b, ok := s.branch(w, r, repository, v.Get("branch"))
		if !ok {
			return AdvisoriesAnswer{}, false
		}
		q.BranchID = b.ID
	}
	matches, err := s.Store.Matches(callerOf(r).scope(), q)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return AdvisoriesAnswer{}, false
	}
	feeds, err := s.Store.Feeds()
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return AdvisoriesAnswer{}, false
	}
	if matches == nil {
		matches = []store.AdvisoryMatch{}
	}
	if feeds == nil {
		feeds = []store.Feed{}
	}
	answer := AdvisoriesAnswer{Watch: Watch{Enabled: s.AdvisoryPeriod > 0},
		Feeds: feeds, Matches: matches}
	if answer.Watch.Enabled {
		answer.Watch.Period = s.AdvisoryPeriod.String()
	}
	if s.ExploitationPeriod > 0 {
		answer.Exploitation = Watch{Enabled: true, Period: s.ExploitationPeriod.String()}
	}
	return answer, true
}

// handleAdvisories answers what the advisory watch found: GET /v1/advisories.
func (s *Server) handleAdvisories(w http.ResponseWriter, r *http.Request) {
	if answer, ok := s.advisories(w, r); ok {
		writeJSON(w, http.StatusOK, answer)
	}
}

type advisoriesView struct {
	AdvisoriesAnswer
	Repository string
	Branch     string
	pageHead
}

// handleAdvisoriesDashboard shows what GET /v1/advisories answers, in a page.
func (s *Server) handleAdvisoriesDashboard(w http.ResponseWriter, r *http.Request) {
	answer, ok := s.advisories(w, r)
	if !ok {
		return
	}
	view := advisoriesView{AdvisoriesAnswer: answer, Repository: r.URL.Query().Get("repository"),
		Branch: r.URL.Query().Get("branch"), pageHead: s.pageHead()}
	if !answer.Watch.Enabled {
		view.Warning = "The advisory watch is disabled: an advisory is reported at the next " +
			"check of a branch only."
	}
	s.render(w, r, "advisories.html", view)
}
