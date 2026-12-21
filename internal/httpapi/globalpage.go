package httpapi

import (
	"hash/fnv"
	"net/http"
	"net/url"
	"slices"

	"github.com/canarytech-io/saarbar/internal/scheduler"
	"github.com/canarytech-io/saarbar/internal/store"
)

type globalView struct {
	// Groups holds the branches by project, in the order of the projects' names, with
	// what is unassigned last.  Listed together, they are one group of no project.
	Groups []globalGroup
	// Grouped is whether the branches are listed under their projects, rather than
	// together with each marked with its project.
	Grouped bool
	// Sources and Groupings are the choices of which branches are listed and how, each a
	// link that keeps the other choices.
	Sources, Groupings []choice
	// Overview is nil when the threats could not be read: the branches are shown without.
	Overview      *Overview
	DefaultPeriod string
	Source        string // which kind is shown, empty for both
	// Organization is what a branch may be added from, empty where none is configured.
	// The control that adds one is offered only when there is something to list.
	Organization string
	// Start is whether the reader sees no branch at all, with no choice hiding any, so
	// that the page says what would list one rather than only that it lists nothing.
	// MayAddBranches and MayUploadSBOM say which of those the reader may do somewhere.
	Start                         bool
	MayAddBranches, MayUploadSBOM bool
	// WatchesImages offers to watch a container image, to those who may add branches, on
	// a server that watches them; WatchesTags, to watch a git repository's tags.
	WatchesImages, WatchesTags bool
	// TagRepositories are the git repositories whose tags the reader may watch, by name, which
	// the tag watch offers to choose from when it is opened from the bar.
	TagRepositories []string
	pageHead
}

// globalGroup is the branches of a project, with the findings of their last checks added
// up and the number whose last check failed.
type globalGroup struct {
	Project store.Project
	// Mark is the tile at the head of its card.
	Mark   ProjectMark
	Rows   []globalRow
	Totals store.Counts
	Failed int
	// AddBranch and UploadSBOM are what the caller may do to the project, which decide the
	// controls on its row.
	AddBranch, UploadSBOM bool
}

// choice is one of the links that choose what a page lists: what it says, where it goes,
// and whether it is the one chosen.
type choice struct {
	Label, Href string
	On          bool
}

// branchFilter is what the control choosing which branches a page lists needs: where it
// goes, and what is chosen.
type branchFilter struct {
	Action string
	Source string
}

// barPart is a level's share of a bar of findings: its findings, which the part grows by.
type barPart struct {
	Level string
	N     int
}

// findingsBar is the parts of a bar of findings, the levels with none left out.
func findingsBar(c store.Counts) []barPart {
	var parts []barPart
	for _, level := range store.Severities {
		if n := countOf(c, level); n > 0 {
			parts = append(parts, barPart{level, n})
		}
	}
	return parts
}

// projectColour is which of the theme's eight project colours marks a project: its slug's
// 32-bit FNV-1a hash, modulo eight, as the sidebar picks it.
func projectColour(slug string) uint32 {
	h := fnv.New32a()
	h.Write([]byte(slug))
	return h.Sum32() % 8
}

// globalRow is a branch's summary together with when its next check comes due.  The time
// is computed here rather than in the template, which has neither the period nor the
// retry delay.
type globalRow struct {
	store.Summary
	// Next is empty when no check is scheduled: a branch a request created is checked
	// when it is asked for, and one never checked is taken on the scheduler's next pass.
	Next string
	// Pending marks a branch the scheduler checks but has never checked: its first check
	// is queued on the scheduler's next pass, and the page follows it.
	Pending bool
	// Mark is that of the project the branch is in, which marks it when the branches are
	// listed together.
	Mark ProjectMark
}

func (s *Server) handleGlobalDashboard(w http.ResponseWriter, r *http.Request) {
	source, err := sourceOf(r)
	if err != nil {
		s.fail(w, http.StatusBadRequest, err)
		return
	}
	scope, shown, ok := s.shownProject(w, r)
	if !ok {
		return
	}
	summaries, err := s.Store.Summaries(scope, source)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	c := callerOf(r)
	projects, err := s.projectsWith(c, store.PermRead)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	if c.sees(store.Unassigned) {
		projects = append(projects, store.Project{ID: store.Unassigned, Slug: "unassigned", Name: "Unassigned"})
	}
	icons := s.iconInfos()
	groups := make([]globalGroup, len(projects))
	at := map[int64]int{}
	for i, p := range projects {
		groups[i].Project = p
		groups[i].Mark = markOf(p, icons)
		groups[i].Mark.Big = true
		groups[i].AddBranch = c.may(p.ID, store.PermBranches)
		groups[i].UploadSBOM = c.may(p.ID, store.PermSBOM)
		at[p.ID] = i
	}
	for _, sum := range summaries {
		i, ok := at[sum.Branch.ProjectID]
		if !ok {
			continue
		}
		row := globalRow{Summary: sum, Mark: markOf(projects[i], icons)}
		row.Mark.Named = true
		if !sum.Branch.Disabled && sum.Branch.Source != store.SourceRequest {
			if sum.Latest != nil {
				row.Next = store.Stamp(scheduler.NextAt(sum, s.DefaultPeriod, s.RetryDelay))
			} else {
				row.Pending = true
			}
		}
		g := &groups[i]
		g.Rows = append(g.Rows, row)
		if c := sum.Latest; c != nil && c.Status == store.StatusFailed {
			g.Failed++
		} else if c != nil && c.Status == store.StatusSucceeded {
			g.Totals.Critical += c.Counts.Critical
			g.Totals.High += c.Counts.High
			g.Totals.Medium += c.Counts.Medium
			g.Totals.Low += c.Counts.Low
			g.Totals.Unknown += c.Counts.Unknown
			g.Totals.Ignored += c.Counts.Ignored
		}
	}
	s.renderGlobal(w, r, scope, shown, source, groups)
}

// renderGlobal shows the groups of branches, with the choices of what the page lists and
// the overview of the threats.
func (s *Server) renderGlobal(w http.ResponseWriter, r *http.Request, scope store.Scope, shown store.Project, source string, groups []globalGroup) {
	// Nothing listed where nothing narrows the list is a server, or a reader, just
	// starting, who is told how to begin.
	start := shown.Slug == "" && source == "" &&
		!slices.ContainsFunc(groups, func(g globalGroup) bool { return len(g.Rows) > 0 })
	// A project shown alone is shown even when empty, so the page says so; otherwise only
	// the projects holding a branch listed are.
	groups = slices.DeleteFunc(groups, func(g globalGroup) bool {
		return len(g.Rows) == 0 && (shown.Slug == "" || g.Project.ID != shown.ID)
	})
	grouped := r.URL.Query().Get("group") != "none"
	if !grouped && !start {
		var all globalGroup
		for _, g := range groups {
			all.Rows = append(all.Rows, g.Rows...)
		}
		groups = []globalGroup{all}
	}
	// Each choice keeps the others: the project shown, the kind of branches, the grouping.
	link := func(source string, grouped bool) string {
		q := url.Values{}
		if shown.Slug != "" {
			q.Set("project", shown.Slug)
		}
		if source != "" {
			q.Set("source", source)
		}
		if !grouped {
			q.Set("group", "none")
		}
		if len(q) == 0 {
			return "/dashboard"
		}
		return "/dashboard?" + q.Encode()
	}
	var sources []choice
	for _, k := range []struct{ source, label string }{
		{"", "all"}, {store.SourceDashboard, "added"}, {store.SourceRequest, "requested"}, {store.SourceSBOM, "SBOMs"},
		{store.SourceImage, "images"}, {store.SourceTag, "tags"},
	} {
		sources = append(sources, choice{k.label, link(k.source, grouped), k.source == source})
	}
	view := globalView{
		Groups:  groups,
		Grouped: grouped,
		Sources: sources,
		Groupings: []choice{
			{"by project", link(source, true), grouped},
			{"one list", link(source, false), !grouped},
		},
		DefaultPeriod: human(s.DefaultPeriod),
		Source:        source,
		Start:         start,
		pageHead:      s.pageHead(),
	}
	// Adding a branch, and the listing it chooses from, are for those who may add one.
	c := callerOf(r)
	view.MayAddBranches, view.MayUploadSBOM = c.mayAnywhere(store.PermBranches), c.mayAnywhere(store.PermSBOM)
	if s.Org != nil && view.MayAddBranches {
		view.Organization = s.Org.Name()
	}
	view.WatchesImages = s.Images != nil && view.MayAddBranches
	view.WatchesTags = s.Tags != nil && view.MayAddBranches
	if view.WatchesTags {
		var err error
		if view.TagRepositories, err = s.tagRepositories(c); err != nil {
			s.Log.Error("reading the git repositories for the tag watch", "err", err)
		}
	}
	if threats, err := s.assessed(scope, store.ThreatQuery{}); err != nil {
		s.Log.Error("reading the threats for the overview", "err", err)
	} else {
		o := overview(threats)
		o.Project = shown.Slug
		if open, err := s.Store.Alerts(scope, store.AlertQuery{States: []string{store.AlertOpen}}); err == nil {
			o.OpenAlerts = len(open)
		}
		view.Overview = &o
	}
	s.render(w, r, "global.html", view)
}
