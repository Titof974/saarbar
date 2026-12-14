package httpapi

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/canarytech-io/saarbar/internal/gitaccess"
	"github.com/canarytech-io/saarbar/internal/logging"
	"github.com/canarytech-io/saarbar/internal/store"
)

//go:embed all:web
var web embed.FS

// embedded holds the web assets built into the executable: the templates and the static
// files, at the paths a watched directory holds them.
var embedded = must(fs.Sub(web, "web"))

// static is the asset subtree, so the dashboards reference /static/app.css rather than
// the path the assets have inside the module.
var static = must(fs.Sub(embedded, "static"))

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// themeNames are the themes a reader may choose, each a file under static/themes, in the order
// the picker offers them.  light comes first: its rule also holds a root that names no theme,
// so every file after it overrides it.  The pages link the files and list the picker's options
// from this one list, so that a theme is added in one place.
var themeNames = []string{"light", "dark", "light-slate", "dark-slate", "light-liquid", "light-skill",
	"dark-blue", "dark-green", "light-green", "saarbar"}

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
	"findingsTotal": func(c store.Counts) int { return c.Critical + c.High + c.Medium + c.Low + c.Unknown },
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

var templates = must(parseTemplates(embedded))

// parseTemplates parses the dashboard templates of a tree of web assets.
func parseTemplates(assets fs.FS) (*template.Template, error) {
	return template.New("").Funcs(funcs).ParseFS(assets, "templates/*.html")
}

// assetTags holds an entity tag per embedded asset, derived from its content.  Embedded
// files carry no modification time, so without these the response has nothing a browser
// can revalidate against and a deployment leaves it serving the previous dashboard.
var assetTags = func() map[string]string {
	tags := map[string]string{}
	err := fs.WalkDir(static, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		body, err := fs.ReadFile(static, path)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(body)
		tags[path] = fmt.Sprintf("%q", hex.EncodeToString(sum[:8]))
		return nil
	})
	if err != nil {
		panic(err)
	}
	return tags
}()

// staticHandler serves the static assets, revalidated on every load.  The entity tag
// answers an unchanged embedded asset with 304, so revalidating costs a header exchange.
//
// With s.Assets set, the assets are read from it on each request, and their modification
// time stands in for the entity tag.
func (s *Server) staticHandler() http.Handler {
	files := http.StripPrefix("/static/", http.FileServerFS(static))
	if s.Assets != nil {
		files = http.StripPrefix("/static/", http.FileServerFS(must(fs.Sub(s.Assets, "static"))))
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if tag, ok := assetTags[strings.TrimPrefix(r.URL.Path, "/static/")]; ok && s.Assets == nil {
			w.Header().Set("ETag", tag)
		}
		w.Header().Set("Cache-Control", "no-cache")
		files.ServeHTTP(w, r)
	})
}

// zone is the timezone the dashboards open on.  Unset is UTC, which is what the dates are
// served in whatever a reader chooses.
func (s *Server) zone() string {
	if s.Timezone == "" {
		return "UTC"
	}
	return s.Timezone
}

// warning is shown under the header of both dashboards, empty when there is nothing to
// report.
func (s *Server) warning() string {
	if s.Org != nil && !s.Org.Authenticated() {
		return fmt.Sprintf("No GitHub token is configured: adding a branch offers only "+
			"the public repositories of %s.", s.Org.Name())
	}
	return ""
}

// pageHead is what the layout of every dashboard page reads from its view.
type pageHead struct {
	Timezone string
	Warning  string
}

func (s *Server) pageHead() pageHead {
	return pageHead{Timezone: s.zone(), Warning: s.warning()}
}

func (s *Server) routeDashboards(mux *router) {
	mux.Handle("GET /static/", s.staticHandler())
	// Registered without a method so it does not conflict with the methodless
	// dispatcher on the vulnerability endpoints.
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			s.fail(w, http.StatusMethodNotAllowed, errors.New("use GET"))
			return
		}
		http.Redirect(w, r, "/dashboard", http.StatusFound)
	})
	// The global view is the dashboard itself, so no name is reserved under it and a
	// repository may be called anything its forge accepts.
	mux.HandleFunc("GET /dashboard", s.handleGlobalDashboard)
	mux.HandleFunc("GET /dashboard/{$}", s.handleGlobalDashboard)
	mux.HandleFunc("GET /dashboard/{repository}", s.handleRepositoryDashboard)
	mux.HandleFunc("GET /dashboard/{repository}/{branch}", s.handleRepositoryDashboard)
	mux.HandleFunc("GET /dashboard/{repository}/{branch}/sbom", s.handleSBOMDashboard)
	// Outside /dashboard, where every name is a repository's.
	mux.HandleFunc("GET /inventory", s.handleInventoryDashboard)
	mux.HandleFunc("GET /machines", s.handleMachinesDashboard)
	mux.HandleFunc("GET /advisories", s.handleAdvisoriesDashboard)
	mux.HandleFunc("GET /articles", s.handleArticlesDashboard)
	mux.HandleFunc("GET /reports/weekly", s.handleWeeklyReportDashboard)
	mux.HandleFunc("GET /threats", s.handleThreatsDashboard)
	mux.HandleFunc("GET /threats/{id}", s.handleThreatDashboard)
	mux.HandleFunc("GET /threats/{id}/detail", s.handleThreatDetail)
	mux.HandleFunc("GET /graph", s.handleGraphDashboard)
	mux.HandleFunc("GET /ask", s.handleAskDashboard)
	mux.HandleFunc("GET /research", s.handleResearchDashboard)
	mux.HandleFunc("GET /projects", s.handleProjectsDashboard)
	mux.HandleFunc("GET /users", s.handleUsersDashboard)
	mux.HandleFunc("GET /access", s.handleAccessDashboard)
	mux.HandleFunc("GET /settings", s.handleSettingsDashboard)
	mux.HandleFunc("GET /glossary", s.handleGlossaryDashboard)
	mux.HandleFunc("GET /api", s.handleAPIDashboard)
}

type repositoryView struct {
	Repository string
	Branch     string
	Branches   []store.Summary
	Requested  bool // whether the branch shown is one a request created
	Source     string
	pageHead
	// CommitBase is what a commit number is appended to to link the commit on the
	// repository's host, and BranchLink is the branch's page there; each is empty where
	// the host or the address gives no page to link to.
	CommitBase, BranchLink string
	// SBOM is what an SBOM subject is checked from, nil for a branch of a repository.
	SBOM *store.SBOM
	// Current is the branch shown, with its last check, which the figures over the
	// timeline read; Project is the project it is in, the zero value for none.
	Current       store.Summary
	Project       store.Project
	DefaultPeriod string
	ProjectMarks  map[string]ProjectMark
}

// commitBase is where the commit pages of a repository of the organization sit: the
// repository's own page on GitHub.  It is empty for an address that names no page.
func commitBase(repoURL string) string {
	return gitaccess.LinksOf(gitaccess.GitHub, repoURL).Commit
}

// linksOf is where the pages of a branch's repository sit: on GitHub for one of the
// organization, and on its own host for one added by hand, which names the kind of host.
// A read that fails costs the links and nothing else.
func (s *Server) linksOf(b store.Branch) gitaccess.Links {
	a, err := s.Store.RepositoryAccessNamed(b.Repository)
	switch {
	case err == nil:
		return gitaccess.LinksOf(gitaccess.Host(a.Host), b.RepoURL)
	case !errors.Is(err, store.ErrNotFound):
		s.Log.Error("reading how a repository is reached", "repository", b.Repository, "err", err)
		return gitaccess.Links{}
	}
	return gitaccess.LinksOf(gitaccess.GitHub, b.RepoURL)
}

// branchLink is a branch's page on its repository's host, empty where there is none.  Each
// part of the name is escaped, its slashes being the host's path too.
func branchLink(links gitaccess.Links, b store.Branch) string {
	if links.Branch == "" || b.Source == store.SourceSBOM {
		return ""
	}
	parts := strings.Split(b.Name, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return links.Branch + strings.Join(parts, "/")
}

func (s *Server) handleRepositoryDashboard(w http.ResponseWriter, r *http.Request) {
	b, ok := s.branch(w, r, r.PathValue("repository"), r.PathValue("branch"))
	if !ok {
		return
	}
	summaries, err := s.Store.Summaries(callerOf(r).scope(), "")
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	source, err := sourceOf(r)
	if err != nil {
		s.fail(w, http.StatusBadRequest, err)
		return
	}
	var siblings []store.Summary
	current := store.Summary{Branch: b}
	for _, sum := range summaries {
		if sum.Branch.Repository != b.Repository {
			continue
		}
		if sum.Branch.Name == b.Name {
			current = sum
		}
		if !sum.Branch.Of(source) {
			continue
		}
		siblings = append(siblings, sum)
	}
	links := s.linksOf(b)
	view := repositoryView{
		Repository:    b.Repository,
		Branch:        b.Name,
		Branches:      siblings,
		Requested:     b.Source == store.SourceRequest,
		Source:        source,
		pageHead:      s.pageHead(),
		CommitBase:    links.Commit,
		BranchLink:    branchLink(links, b),
		Current:       current,
		DefaultPeriod: human(s.DefaultPeriod),
		ProjectMarks:  s.projectMarks(),
	}
	if b.ProjectID != store.Unassigned {
		if view.Project, err = s.Store.ProjectByID(b.ProjectID); err != nil {
			s.fail(w, http.StatusInternalServerError, err)
			return
		}
	}
	if b.Source == store.SourceSBOM {
		doc, err := s.Store.SBOMOf(b.ID, false)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			s.fail(w, http.StatusInternalServerError, err)
			return
		}
		if err == nil {
			view.SBOM = &doc
		}
	}
	s.render(w, r, "repository.html", view)
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, name string, data any) {
	t := templates
	if s.Assets != nil {
		var err error
		if t, err = parseTemplates(s.Assets); err != nil {
			s.fail(w, http.StatusInternalServerError, err)
			return
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := t.ExecuteTemplate(w, name, data); err != nil {
		noteError(w, err.Error())
		s.Log.Error("rendering dashboard", "template", name, "path", r.URL.Path, "err", err)
	}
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
