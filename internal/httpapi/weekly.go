package httpapi

import (
	"cmp"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/canarytech-io/saarbar/internal/store"
)

// maxWeekVulnerabilities bounds the vulnerabilities a week's report lists; the rest are
// counted.  A week of busy feeds reports a few hundred.
const maxWeekVulnerabilities = 100

// maxJoiningIDs is the most identifiers an article may give and still join others by them.
// A bulletin listing thirty CVEs would otherwise join every article naming any one of them
// into one line; it stands alone instead.
const maxJoiningIDs = 3

// maxWeekPackages bounds the packages a week's report lists by how often they were reported.
const maxWeekPackages = 25

// WeeklyReport is what the article watch saw in one ISO week, Monday to Monday in UTC: how
// many articles it saw and read, what affects the caller's branches, the vulnerabilities
// the most sources reported, the packages most named, and what each source gave.
type WeeklyReport struct {
	// Week is the ISO week, "2026-W49"; From and Until its bounds, Until excluded.
	Week  string `json:"week"`
	From  string `json:"from"`
	Until string `json:"until"`
	// Previous and Next are the weeks either side, Next empty while this one runs.
	Previous string     `json:"previous"`
	Next     string     `json:"next,omitempty"`
	Counts   WeekCounts `json:"counts"`
	// Before is the week before's counts, to compare with.
	Before          WeekCounts          `json:"before"`
	Matches         []WeekMatch         `json:"matches"`
	Vulnerabilities []WeekVulnerability `json:"vulnerabilities"`
	// MoreVulnerabilities counts those past the bound, left out.
	MoreVulnerabilities int           `json:"more_vulnerabilities,omitempty"`
	Packages            []WeekPackage `json:"packages"`
	Sources             []WeekSource  `json:"sources"`
}

// WeekCounts are a week's articles: seen, read by the model, reporting a vulnerability,
// waiting to be read, and given up on; and the packages they were matched to on a branch.
type WeekCounts struct {
	Seen            int `json:"seen"`
	Read            int `json:"read"`
	Vulnerabilities int `json:"vulnerabilities"`
	Pending         int `json:"pending"`
	Failed          int `json:"failed"`
	Matched         int `json:"matched"`
}

// WeekArticle names an article a line of the report rests on.
type WeekArticle struct {
	ID     int64  `json:"id"`
	Title  string `json:"title"`
	URL    string `json:"url,omitempty"`
	Source string `json:"source"`
}

// WeekMatch is a package an article of the week reports affected, installed on the
// caller's branches: each "repository/branch version", the fix the articles give, the
// worst severity they give, and whether CISA lists it exploited.
type WeekMatch struct {
	Ecosystem string        `json:"ecosystem"`
	Package   string        `json:"package"`
	Fixed     string        `json:"fixed,omitempty"`
	Severity  string        `json:"severity"`
	Exploited bool          `json:"exploited,omitempty"`
	Branches  []string      `json:"branches"`
	Articles  []WeekArticle `json:"articles"`
}

// WeekVulnerability is one vulnerability the week's articles report, its articles joined
// by any identifier they share or by the story they tell: Lineages counts the independent
// accounts, as a threat does.
type WeekVulnerability struct {
	Name      string   `json:"name"`
	IDs       []string `json:"ids,omitempty"`
	Summary   string   `json:"summary,omitempty"`
	Severity  string   `json:"severity"`
	Exploited bool     `json:"exploited,omitempty"`
	EPSS      float64  `json:"epss,omitempty"`
	Lineages  int      `json:"lineages"`
	// Reported is when it was first told of: the earliest an article of it was published,
	// or seen when it gives no date.
	Reported string        `json:"reported"`
	Packages []string      `json:"packages,omitempty"`
	Articles []WeekArticle `json:"articles"`
	// Installed is set when it was matched to one of the caller's branches.
	Installed bool `json:"installed,omitempty"`
}

// EPSSPercent is the EPSS score as the pages show it, "12.5%".
func (v WeekVulnerability) EPSSPercent() string {
	return strconv.FormatFloat(v.EPSS*100, 'f', 1, 64) + "%"
}

// WeekPackage is a package the week's articles report affected, how many reported it, and
// whether it was matched to one of the caller's branches.
type WeekPackage struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Articles  int    `json:"articles"`
	Matched   bool   `json:"matched,omitempty"`
}

// WeekSource is what one source gave in the week.
type WeekSource struct {
	Source          string `json:"source"`
	Seen            int    `json:"seen"`
	Vulnerabilities int    `json:"vulnerabilities"`
}

var isoWeek = regexp.MustCompile(`^(\d{4})-W(\d{2})$`)

// vulnerabilityID is an identifier a vulnerability database gives, the forms the lookup of a
// question reads.  A model reading an article may put a product's name, a score or a
// placeholder where an identifier goes; joining articles on one of those would join
// unrelated flaws, so it is left out.
var vulnerabilityID = regexp.MustCompile(`(?i)^(CVE-\d{4}-\d{4,}|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}|PYSEC-\d{4}-\d+|RUSTSEC-\d{4}-\d{4}|GO-\d{4}-\d{4}|DSA-\d{4,}-\d+|DLA-\d{4,}-\d+|USN-\d+-\d+|OSV-\d{4}-\d+)$`)

// validIDs keeps the identifiers a database gives, written as it writes them: upper case,
// but for a GHSA's lower-case groups.
func validIDs(ids []string) []string {
	var out []string
	for _, id := range ids {
		id = strings.ToUpper(strings.TrimSpace(id))
		if !vulnerabilityID.MatchString(id) {
			continue
		}
		if rest, ok := strings.CutPrefix(id, "GHSA-"); ok {
			id = "GHSA-" + strings.ToLower(rest)
		}
		if !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return out
}

// Shown is what a line of the page lists of something: the first few Items, and how many
// More are left out.
type Shown[T any] struct {
	Items []T
	More  int
}

func shown[T any](list []T, n int) Shown[T] {
	if len(list) <= n {
		return Shown[T]{Items: list}
	}
	return Shown[T]{Items: list[:n], More: len(list) - n}
}

// ShownIDs, ShownPackages and ShownArticles are what the page lists of a vulnerability,
// the rest counted; the API answers them all.
func (v WeekVulnerability) ShownIDs() Shown[string]           { return shown(v.IDs, 6) }
func (v WeekVulnerability) ShownPackages() Shown[string]      { return shown(v.Packages, 6) }
func (v WeekVulnerability) ShownArticles() Shown[WeekArticle] { return shown(v.Articles, 5) }

// weekStart is the Monday a week begins, from "2026-W49", or the current week's for "".
func weekStart(week string, now time.Time) (time.Time, error) {
	if week == "" {
		now = now.UTC()
		day := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
		return day.AddDate(0, 0, -((int(day.Weekday()) + 6) % 7)), nil
	}
	m := isoWeek.FindStringSubmatch(week)
	if m == nil {
		return time.Time{}, fmt.Errorf("week %q is not an ISO week such as 2026-W49", week)
	}
	year, _ := strconv.Atoi(m[1])
	n, _ := strconv.Atoi(m[2])
	// The fourth of January is always in the first week.
	jan4 := time.Date(year, time.January, 4, 0, 0, 0, 0, time.UTC)
	start := jan4.AddDate(0, 0, -((int(jan4.Weekday())+6)%7)+(n-1)*7)
	if y, w := start.ISOWeek(); n < 1 || y != year || w != n {
		return time.Time{}, fmt.Errorf("%s has no week %d", m[1], n)
	}
	return start, nil
}

// weekName is a Monday's ISO week, "2026-W49".
func weekName(t time.Time) string {
	y, w := t.ISOWeek()
	return fmt.Sprintf("%d-W%02d", y, w)
}

var errFutureWeek = errors.New("that week has not begun")

// weeklyReport reads the week that starts on from: the articles are everyone's, the
// matches the scope's.
func weeklyReport(s *store.Store, scope store.Scope, from, now time.Time) (WeeklyReport, error) {
	if from.After(now) {
		return WeeklyReport{}, errFutureWeek
	}
	until := from.AddDate(0, 0, 7)
	r := WeeklyReport{Week: weekName(from), From: store.Stamp(from), Until: store.Stamp(until),
		Previous: weekName(from.AddDate(0, 0, -7))}
	if !until.After(now) {
		r.Next = weekName(until)
	}
	articles, err := s.Articles(store.ArticleQuery{Since: r.From, Until: r.Until})
	if err != nil {
		return r, err
	}
	matches, err := s.ArticleMatches(scope, store.ArticleMatchQuery{Since: r.From, Until: r.Until})
	if err != nil {
		return r, err
	}
	before, err := s.Articles(store.ArticleQuery{Since: store.Stamp(from.AddDate(0, 0, -7)), Until: r.From})
	if err != nil {
		return r, err
	}
	beforeMatches, err := s.ArticleMatches(scope, store.ArticleMatchQuery{Since: store.Stamp(from.AddDate(0, 0, -7)), Until: r.From})
	if err != nil {
		return r, err
	}
	r.Counts, r.Before = countWeek(articles, len(matches)), countWeek(before, len(beforeMatches))
	r.Matches = weekMatches(matches)
	matched := map[string]bool{}
	installedIDs := map[string]bool{}
	for _, m := range matches {
		matched[m.Ecosystem+"\x00"+m.Package] = true
		if m.Article != nil {
			for _, id := range validIDs(m.Article.IDs) {
				installedIDs[id] = true
			}
			installedIDs[articleKey(m.Article.ID)] = true
		}
	}
	r.Vulnerabilities = weekVulnerabilities(articles, installedIDs)
	if len(r.Vulnerabilities) > maxWeekVulnerabilities {
		r.MoreVulnerabilities = len(r.Vulnerabilities) - maxWeekVulnerabilities
		r.Vulnerabilities = r.Vulnerabilities[:maxWeekVulnerabilities]
	}
	r.Packages = weekPackages(articles, matched)
	r.Sources = weekSources(articles)
	return r, nil
}

func countWeek(articles []store.Article, matched int) WeekCounts {
	c := WeekCounts{Seen: len(articles), Matched: matched}
	for _, a := range articles {
		switch a.State {
		case store.ArticleExtracted:
			c.Read++
			if a.Vulnerability {
				c.Vulnerabilities++
			}
		case store.ArticlePending:
			c.Pending++
		case store.ArticleFailed:
			c.Failed++
		}
	}
	return c
}

func weekArticle(a *store.Article) WeekArticle {
	return WeekArticle{ID: a.ID, Title: cmp.Or(a.Title, a.URL), URL: a.URL, Source: a.Source}
}

// addArticle adds an article to a list once.
func addArticle(list []WeekArticle, a *store.Article) []WeekArticle {
	if slices.ContainsFunc(list, func(w WeekArticle) bool { return w.ID == a.ID }) {
		return list
	}
	return append(list, weekArticle(a))
}

// weekMatches joins the matches by package: the branches it is installed on, and the
// articles that reported it.  Exploited and the worst severity come first.
func weekMatches(matches []store.ArticleMatch) []WeekMatch {
	by := map[string]*WeekMatch{}
	var order []string
	for _, m := range matches {
		key := m.Ecosystem + "\x00" + m.Package
		w, ok := by[key]
		if !ok {
			w = &WeekMatch{Ecosystem: m.Ecosystem, Package: m.Package, Severity: "unknown"}
			by[key] = w
			order = append(order, key)
		}
		w.Fixed = cmp.Or(w.Fixed, m.FixedVersion)
		branch := m.Repository + "/" + m.Branch + " " + m.Version
		if !slices.Contains(w.Branches, branch) {
			w.Branches = append(w.Branches, branch)
		}
		if a := m.Article; a != nil {
			w.Severity = worse(w.Severity, a.Severity)
			w.Exploited = w.Exploited || a.Exploitation.Known()
			w.Articles = addArticle(w.Articles, a)
		}
	}
	out := make([]WeekMatch, 0, len(order))
	for _, key := range order {
		slices.Sort(by[key].Branches)
		out = append(out, *by[key])
	}
	slices.SortStableFunc(out, func(a, b WeekMatch) int {
		if a.Exploited != b.Exploited {
			return boolFirst(a.Exploited)
		}
		return cmp.Or(cmp.Compare(levelRank(a.Severity), levelRank(b.Severity)),
			cmp.Compare(a.Ecosystem+a.Package, b.Ecosystem+b.Package))
	})
	return out
}

// reportedAt is when an article told of what it reports: its publication, or when it was
// seen when it gives none that reads as a time.  Both are stamps, which sort as text.
func reportedAt(a *store.Article) string {
	if _, err := store.ParseTime(a.Published); err == nil {
		return a.Published
	}
	return a.SeenAt
}

// articleKey names an article that gives no identifier, for the joining.
func articleKey(id int64) string { return "article:" + strconv.FormatInt(id, 10) }

// weekVulnerabilities joins the articles reporting a vulnerability into one line per
// vulnerability: two articles are one when they share an identifier, a CVE and a GHSA of
// one flaw included, or belong to one family, which tells one story.  Those installed on a
// branch come first, then those known exploited, then by severity and by how many
// independent accounts there are.
func weekVulnerabilities(articles []store.Article, installed map[string]bool) []WeekVulnerability {
	parent := map[string]string{}
	var find func(string) string
	find = func(x string) string {
		if p, ok := parent[x]; ok && p != x {
			parent[x] = find(p)
			return parent[x]
		}
		parent[x] = x
		return x
	}
	union := func(a, b string) { parent[find(a)] = find(b) }
	var read []*store.Article
	for i := range articles {
		a := &articles[i]
		if a.State != store.ArticleExtracted || !a.Vulnerability {
			continue
		}
		read = append(read, a)
		self := articleKey(a.ID)
		find(self)
		if ids := validIDs(a.IDs); len(ids) <= maxJoiningIDs {
			for _, id := range ids {
				union(self, "id:"+id)
			}
		}
		union(self, "family:"+strconv.FormatInt(cmp.Or(a.Family, a.ID), 10))
	}
	by := map[string]*WeekVulnerability{}
	lineages := map[string]map[int64]bool{}
	var order []string
	for _, a := range read {
		root := find(articleKey(a.ID))
		v, ok := by[root]
		if !ok {
			v = &WeekVulnerability{Severity: "unknown"}
			by[root], lineages[root] = v, map[int64]bool{}
			order = append(order, root)
		}
		lineages[root][cmp.Or(a.Family, a.ID)] = true
		for _, id := range validIDs(a.IDs) {
			if !slices.Contains(v.IDs, id) {
				v.IDs = append(v.IDs, id)
			}
			v.Installed = v.Installed || installed[id]
		}
		v.Installed = v.Installed || installed[articleKey(a.ID)]
		v.Summary = cmp.Or(v.Summary, a.Summary)
		if at := reportedAt(a); v.Reported == "" || at < v.Reported {
			v.Reported = at
		}
		v.Severity = worse(v.Severity, a.Severity)
		if e := a.Exploitation; e != nil {
			v.Exploited = v.Exploited || e.Known()
			if e.EPSS != nil && e.EPSS.Score > v.EPSS {
				v.EPSS = e.EPSS.Score
			}
		}
		for _, p := range a.Packages {
			name := strings.TrimSpace(p.Ecosystem + " " + p.Name)
			if name != "" && !slices.Contains(v.Packages, name) {
				v.Packages = append(v.Packages, name)
			}
		}
		v.Articles = addArticle(v.Articles, a)
	}
	out := make([]WeekVulnerability, 0, len(order))
	for _, root := range order {
		v := by[root]
		v.Lineages = len(lineages[root])
		// A CVE names it best, as the threats do; an article that gives no id, by its title.
		slices.SortFunc(v.IDs, func(a, b string) int {
			return cmp.Or(boolCompare(strings.HasPrefix(b, "CVE-"), strings.HasPrefix(a, "CVE-")), cmp.Compare(a, b))
		})
		v.Name = v.Articles[0].Title
		if len(v.IDs) > 0 {
			v.Name = v.IDs[0]
		}
		out = append(out, *v)
	}
	slices.SortStableFunc(out, func(a, b WeekVulnerability) int {
		return cmp.Or(boolCompare(b.Installed, a.Installed), boolCompare(b.Exploited, a.Exploited),
			cmp.Compare(levelRank(a.Severity), levelRank(b.Severity)), cmp.Compare(b.Lineages, a.Lineages),
			cmp.Compare(a.Name, b.Name))
	})
	return out
}

// report reads the week a request names, ?week=, the current one otherwise.  It answers the
// request itself when that fails.
func (s *Server) report(w http.ResponseWriter, r *http.Request) (WeeklyReport, bool) {
	now := time.Now()
	from, err := weekStart(r.URL.Query().Get("week"), now)
	if err != nil {
		s.fail(w, http.StatusBadRequest, err)
		return WeeklyReport{}, false
	}
	report, err := weeklyReport(s.Store, callerOf(r).scope(), from, now)
	switch {
	case errors.Is(err, errFutureWeek):
		s.fail(w, http.StatusBadRequest, err)
		return WeeklyReport{}, false
	case err != nil:
		s.fail(w, http.StatusInternalServerError, err)
		return WeeklyReport{}, false
	}
	return report, true
}

// handleWeeklyReport answers what the article watch saw in a week: GET /v1/reports/weekly.
func (s *Server) handleWeeklyReport(w http.ResponseWriter, r *http.Request) {
	if report, ok := s.report(w, r); ok {
		writeJSON(w, http.StatusOK, report)
	}
}

type weeklyView struct {
	WeeklyReport
	// Days is the week's span in words, "1 to 7 December 2026".
	Days string
	// Public is the report as anyone sees it: no counts, nothing of the branches, and the
	// vulnerabilities linked to OSV rather than to the server's own pages.  Preview is
	// someone signed in looking at it, whose links to other weeks stay on it.  Open says the
	// configuration opens it to anyone, for the page of someone signed in to link to it.
	Public, Preview, Open bool
	pageHead
}

// handleWeeklyReportDashboard shows what GET /v1/reports/weekly answers, in a page.
func (s *Server) handleWeeklyReportDashboard(w http.ResponseWriter, r *http.Request) {
	switch c := callerOf(r); {
	case c.anonymous():
		s.handlePublicWeeklyReport(w, r, false)
		return
	case s.PublicReport && r.URL.Query().Get("view") == "public":
		s.handlePublicWeeklyReport(w, r, true)
		return
	}
	report, ok := s.report(w, r)
	if !ok {
		return
	}
	from, _ := store.ParseTime(report.From)
	view := weeklyView{WeeklyReport: report, Days: weekDays(from), Open: s.PublicReport, pageHead: s.pageHead()}
	if s.ArticleWatch == nil {
		view.Warning = "The article watch is off: no source is read.  An admin adds one on the settings page."
	}
	s.render(w, r, "weekly.html", view)
}

// weekDays says a week's span: "1 to 7 December 2026", "29 December 2026 to 4 January 2027".
func weekDays(from time.Time) string {
	to := from.AddDate(0, 0, 6)
	switch {
	case from.Year() != to.Year():
		return from.Format("2 January 2006") + " to " + to.Format("2 January 2006")
	case from.Month() != to.Month():
		return from.Format("2 January") + " to " + to.Format("2 January 2006")
	}
	return from.Format("2") + " to " + to.Format("2 January 2006")
}
