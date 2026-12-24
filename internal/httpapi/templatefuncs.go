package httpapi

import (
	"fmt"
	"html/template"
	"math"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/canarytech-io/saarbar/internal/logging"
	"github.com/canarytech-io/saarbar/internal/store"
)

// funcs are the functions every page's template may call.  They are kept apart from the
// handlers that render the pages, since each page reads only a few of them.
var funcs = template.FuncMap{
	"short": func(s *string) string {
		if s == nil || len(*s) < 8 {
			return ""
		}
		return (*s)[:8]
	},
	"period": func(seconds int64, fallback string) string {
		if seconds <= 0 {
			return fallback
		}
		return human(time.Duration(seconds * int64(time.Second)))
	},
	"severities": func() []string { return store.Severities },
	// kev and epss mark what is known of a vulnerability being exploited, the first when
	// CISA lists it, the second as FIRST's score.
	"kev": func(e *store.Exploitation) bool { return e.Known() },
	// epssScore is FIRST's score as a number, for sorting; empty without one.
	"epssScore": func(e *store.Exploitation) string {
		if e == nil || e.EPSS == nil {
			return ""
		}
		return strconv.FormatFloat(e.EPSS.Score, 'f', -1, 64)
	},
	"epss": func(e *store.Exploitation) string {
		if e == nil || e.EPSS == nil {
			return ""
		}
		return store.Percent(e.EPSS.Score)
	},
	// day is the date of a stored time.
	"day": store.Day,
	"osvPage": func(id string) string {
		return "https://osv.dev/vulnerability/" + url.PathEscape(id)
	},
	"requested": func(b store.Branch) bool { return b.Source == store.SourceRequest },
	"fromSBOM":  func(b store.Branch) bool { return b.Source == store.SourceSBOM },
	"fromImage": func(b store.Branch) bool { return b.Source == store.SourceImage },
	"fromTag":   func(b store.Branch) bool { return b.Source == store.SourceTag },
	// inprogress says whether a branch's last check is queued or running.  A branch
	// never checked has none.
	"inprogress": func(c *store.Check) bool {
		return c != nil && (c.Status == store.StatusQueued || c.Status == store.StatusRunning)
	},
	// dashboardPath is the path of a branch's dashboard.  Each name is escaped as one path
	// segment, since a branch name may hold a slash.
	"dashboardPath": func(repository, branch string) string {
		return "/dashboard/" + url.PathEscape(repository) + "/" + url.PathEscape(branch)
	},
	"sbomPath": func(repository, branch string) string {
		return "/v1/vulns/" + url.PathEscape(repository) + "/" + url.PathEscape(branch) + "/sbom"
	},
	"vexPath": func(repository, branch string) string {
		return "/v1/vulns/" + url.PathEscape(repository) + "/" + url.PathEscape(branch) + "/vex"
	},
	"filter": func(action, source string) branchFilter {
		return branchFilter{Action: action, Source: source}
	},
	// page is what the head of a dashboard needs: what to call it, the zone it opens on
	// until a reader chooses another, and the warning shown under the header, if any.
	"page": func(title, timezone, warning string) map[string]string {
		return map[string]string{"Title": title, "Timezone": timezone, "Warning": warning}
	},
	"version": func() string { return logging.Version },
	// term links a word to its glossary entry; nav is what the sidebar links to.
	"term":          termLink,
	"knownTemplate": knownTemplate,
	"codeSpans":     codeSpans,
	"triageFor": func(threat string, b store.ThreatBranch) triageView {
		return triageView{Threat: threat, Branch: b}
	},
	"noticeLabel": noticeLabel,
	// alertOn is the latest alert of a threat on a branch, nil without one.
	"alertOn": func(alerts []store.Alert, repository, branch string) *store.Alert {
		for i := range alerts {
			if alerts[i].Repository == repository && alerts[i].Branch == branch {
				return &alerts[i]
			}
		}
		return nil
	},
	// alerted reports whether a threat has an open alert among those given.
	"alerted": func(alerts []store.Alert, names []string) bool {
		for _, a := range alerts {
			if a.Of(names) {
				return true
			}
		}
		return false
	},
	"exploited": exploited,
	"marked": func(m store.Marks, names []string) map[string]bool {
		read, followed := m.Of(names)
		return map[string]bool{"Read": read, "Followed": followed}
	},
	"threatPath": threatPath,
	// threatSearch, threatAliases and threatTold are what a threat's line carries for the
	// search and the export, its detail being fetched when unfolded.
	"threatSearch":  threatSearch,
	"threatAliases": threatAliases,
	"threatTold":    threatTold,
	"pct": func(v *int) string {
		if v == nil {
			return "—"
		}
		return strconv.Itoa(*v)
	},
	// every writes a period the API gives as Go writes it (15m0s) as people do (15m).
	"every": func(period string) string {
		if d, err := time.ParseDuration(period); err == nil {
			return human(d)
		}
		return period
	},
	"termShort": func(id string) (string, error) {
		t, ok := glossaryTerms[id]
		if !ok {
			return "", fmt.Errorf("no glossary term %q", id)
		}
		return t.Short, nil
	},
	"nav":         func() []navSection { return navSections },
	"themes":      func() []string { return themeNames },
	"navProjects": func() navItem { return navProjects },
	"ignored":     func(c store.Counts) int { return c.Ignored },
	// epssWidth and barWidth size a bar, as the percentage layout.js gives it from data-width:
	// FIRST's score, and a score out of 100.
	"epssWidth": func(e *store.Exploitation) float64 {
		if e == nil || e.EPSS == nil {
			return 0
		}
		return math.Round(e.EPSS.Score*1000) / 10
	},
	"barWidth": func(v *int) int {
		if v == nil {
			return 0
		}
		return min(max(*v, 0), 100)
	},
	"count":       countOf,
	"findingsBar": findingsBar,
	"failure":     failureOf,
	// findingsTotal is a check's findings at every level, the suppressed ones left out.
	"findingsTotal": findingsTotal,
	"readingLine":   readingLine,
	"projectColour": projectColour,
	// initial is the first letter of a name, as a project's mark shows it.
	"initial": func(name string) string {
		for _, r := range name {
			return strings.ToUpper(string(r))
		}
		return "?"
	},
	// mark is a project's mark for a page that knows the project by its slug; noMark is the
	// tile of the tray of what is in no project.
	"mark":   markIn,
	"noMark": func() ProjectMark { return ProjectMark{Big: true} },
}

// countOf is a level's number of findings.
func countOf(c store.Counts, level string) int {
	switch level {
	case store.SeverityCritical:
		return c.Critical
	case store.SeverityHigh:
		return c.High
	case store.SeverityMedium:
		return c.Medium
	case store.SeverityLow:
		return c.Low
	}
	return c.Unknown
}

// human writes a period as people do: 24h, 1h30m, 15m, not 24h0m0s.
func human(d time.Duration) string {
	out := d.String()
	if strings.HasSuffix(out, "m0s") {
		out = strings.TrimSuffix(out, "0s")
	}
	if strings.HasSuffix(out, "h0m") {
		out = strings.TrimSuffix(out, "0m")
	}
	return out
}

// codeSpans escapes a text and sets each span between backticks as code, without the
// backticks.  A backtick left without its pair stays as it is.
func codeSpans(text string) template.HTML {
	parts := strings.Split(text, "`")
	var b strings.Builder
	for i, part := range parts {
		switch {
		case i%2 == 0:
			b.WriteString(template.HTMLEscapeString(part))
		case i == len(parts)-1:
			b.WriteString("`" + template.HTMLEscapeString(part))
		default:
			b.WriteString("<code>" + template.HTMLEscapeString(part) + "</code>")
		}
	}
	return template.HTML(b.String())
}

// findingsTotal is how many findings counts hold, those suppressed left out.
func findingsTotal(c store.Counts) int { return c.Critical + c.High + c.Medium + c.Low + c.Unknown }
