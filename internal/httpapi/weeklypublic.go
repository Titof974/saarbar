package httpapi

import (
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/canarytech-io/saarbar/internal/store"
)

// publicFor is how long a visitor's report is kept before it is built again.
const publicFor = 5 * time.Minute

// openToAnyone reports whether a request that brought no credentials may go on all the
// same: the weekly report's page, when the configuration opens it, the stylesheets and
// scripts it loads, and the Atom feed and OSV records of the vulnerabilities it lists,
// which a feed reader or a scanner asks for without a token.  It goes on as no one, whose
// scope shows nothing.
func (s *Server) openToAnyone(r *http.Request) bool {
	if !s.PublicReport || r.Method != http.MethodGet {
		return false
	}
	p := r.URL.Path
	return p == "/reports/weekly" || p == "/v1/feed/atom" || strings.HasPrefix(p, "/v1/feed/osv/") ||
		strings.HasPrefix(p, "/static/")
}

// anonymous reports whether a request comes from no one: no person, no token, no server
// that lets everyone in.
func (c caller) anonymous() bool {
	return c.login == "" && !c.owner && !c.admin && !c.request && !c.integration
}

// reportCache keeps the reports built for visitors, by week.
type reportCache struct {
	mu      sync.Mutex
	reports map[string]cachedReport
}

type cachedReport struct {
	report WeeklyReport
	at     time.Time
}

// publicReport is the report of the week that starts on from, as a visitor sees it: the
// articles alone, read with a scope that shows no branch, the counts left out.
func (s *Server) publicReport(from, now time.Time) (WeeklyReport, error) {
	week := weekName(from)
	c := &s.publicReports
	c.mu.Lock()
	defer c.mu.Unlock()
	if kept, ok := c.reports[week]; ok && now.Sub(kept.at) < publicFor {
		return kept.report, nil
	}
	report, err := weeklyReport(s.Store, store.Scope{}, from, now)
	if err != nil {
		return report, err
	}
	report.Counts, report.Before, report.Matches = WeekCounts{}, WeekCounts{}, nil
	if c.reports == nil {
		c.reports = map[string]cachedReport{}
	}
	for w, kept := range c.reports {
		if now.Sub(kept.at) >= publicFor {
			delete(c.reports, w)
		}
	}
	c.reports[week] = cachedReport{report: report, at: now}
	return report, nil
}

// handlePublicWeeklyReport shows a visitor, or someone signed in who asks to see what a
// visitor sees with ?view=public, the week's report without the counts and what reached
// the branches.
func (s *Server) handlePublicWeeklyReport(w http.ResponseWriter, r *http.Request, preview bool) {
	now := time.Now()
	from, err := weekStart(r.URL.Query().Get("week"), now)
	if err != nil {
		s.fail(w, http.StatusBadRequest, err)
		return
	}
	if from.After(now) {
		s.fail(w, http.StatusBadRequest, errFutureWeek)
		return
	}
	report, err := s.publicReport(from, now)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	view := weeklyView{WeeklyReport: report, Days: weekDays(from), Public: true, Preview: preview,
		pageHead: s.pageHead()}
	s.render(w, r, "weekly-public.html", view)
}
