package httpapi

import (
	"cmp"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/canarytech-io/saarbar/internal/maturity"
	"github.com/canarytech-io/saarbar/internal/notify"
	"github.com/canarytech-io/saarbar/internal/quality"
	"github.com/canarytech-io/saarbar/internal/store"
)

// ThreatDetail is everything known of one threat: the threat with the quality of its
// evidence and its state on each branch, each article with its own quality, every change
// of its impact or maturity on a branch, and what each notification target was told.
type ThreatDetail struct {
	ScoredThreat
	Articles []DetailArticle    `json:"articles,omitempty"`
	History  []TransitionAnswer `json:"history"`
	Notices  []NoticeAnswer     `json:"notices,omitempty"`
	Policy   string             `json:"maturity_policy"`
	// Notes are the analysts' internal notes on it: discussion, not evidence.
	Notes []store.Note `json:"notes,omitempty"`
	// Exploited is set when CISA lists it or an analyst recorded evidence of its being
	// exploited on some branch.
	Exploited bool `json:"exploited"`
	// Alerts are its alerts on every branch, the most recently opened first.
	Alerts []store.Alert `json:"alerts,omitempty"`
	// Reported are what connected platforms (Dependency-Track) report of it, with their
	// own analysis: evidence to compare, not the server's finding.
	Reported []store.ConnectorFinding `json:"reported_by_connectors,omitempty"`
	// Read and Followed are the asking reader's marks.
	Read     bool `json:"read"`
	Followed bool `json:"followed"`
}

// DetailArticle is an article reporting the threat, with the quality of what it gives.
type DetailArticle struct {
	store.ThreatArticle
	Quality quality.Score `json:"quality"`
	// Repeat is set on an article of a lineage an earlier article began: counted once.
	Repeat bool `json:"repeat,omitempty"`
}

// NoticeAnswer is what a notification target of a branch was told, or not, of the threat.
type NoticeAnswer struct {
	store.ThreatNotice
	Target     string `json:"target"`
	Repository string `json:"repository"`
	Branch     string `json:"branch"`
}

// threatDetail reads one threat of the scope by any of its names, past threats included.
// A threat no branch of the scope has is not found: everything said of it is the scope's.
// The threat is read from the store, not from the assessment, which may be kept a minute:
// its page shows a decision as soon as it is made, and a threat as soon as it is found.
func (s *Server) threatDetail(scope store.Scope, name string) (ThreatDetail, error) {
	a, err := s.assess(scope, time.Now())
	if err != nil {
		return ThreatDetail{}, err
	}
	threats, err := s.Store.Threats(scope, store.ThreatQuery{Past: true})
	if err != nil {
		return ThreatDetail{}, err
	}
	i := slices.IndexFunc(threats, func(t store.Threat) bool { return t.ID == name || t.Named(name) })
	if i < 0 {
		return ThreatDetail{}, store.ErrNotFound
	}
	scored := s.score(a, threats[i])
	t := scored.Threat
	d := ThreatDetail{ScoredThreat: scored, History: []TransitionAnswer{}, Policy: maturity.Policy}

	if len(t.Articles) > 0 {
		read, err := s.Store.Articles(store.ArticleQuery{Read: true})
		if err != nil {
			return ThreatDetail{}, err
		}
		for _, ta := range t.Articles {
			da := DetailArticle{ThreatArticle: ta, Repeat: ta.Family != 0 && ta.Family != ta.ID}
			if k := slices.IndexFunc(read, func(art store.Article) bool { return art.ID == ta.ID }); k >= 0 {
				da.Quality = a.Article(read[k])
			}
			d.Articles = append(d.Articles, da)
		}
	}

	shares := func(names []string) bool {
		return slices.ContainsFunc(names, func(n string) bool { return t.Named(n) })
	}
	branches := map[int64]store.Branch{}
	branchOf := func(id int64) (store.Branch, bool) {
		if b, ok := branches[id]; ok {
			return b, true
		}
		b, err := s.Store.BranchByID(id)
		if err != nil {
			return b, false
		}
		branches[id] = b
		return b, true
	}
	transitions, err := s.Store.Transitions(scope, 0)
	if err != nil {
		return ThreatDetail{}, err
	}
	for k := len(transitions) - 1; k >= 0; k-- {
		tr := transitions[k]
		if !shares(tr.Names) {
			continue
		}
		if b, ok := branchOf(tr.BranchID); ok {
			d.History = append(d.History, TransitionAnswer{Transition: tr, Repository: b.Repository, Branch: b.Name})
		}
	}
	for _, tb := range t.Branches {
		notices, err := s.Store.BranchNotices(tb.BranchID())
		if err != nil {
			return ThreatDetail{}, err
		}
		targets, err := s.Store.Targets(tb.BranchID())
		if err != nil {
			return ThreatDetail{}, err
		}
		for k := len(notices) - 1; k >= 0; k-- {
			nt := notices[k]
			if !shares(nt.Names) || nt.Kind == store.NoticeBaseline {
				continue
			}
			label := "a removed target"
			if x := slices.IndexFunc(targets, func(tg store.Target) bool { return tg.ID == nt.TargetID }); x >= 0 {
				label = notify.Label(targets[x])
			}
			d.Notices = append(d.Notices, NoticeAnswer{ThreatNotice: nt, Target: label,
				Repository: tb.Repository, Branch: tb.Branch})
		}
	}
	return s.threatRecords(scope, t, d)
}

// threatRecords adds what is recorded of a threat beside its branches: the analysts' notes,
// its alerts, what connected platforms report, and whether it is exploited.
func (s *Server) threatRecords(scope store.Scope, t store.Threat, d ThreatDetail) (ThreatDetail, error) {
	var err error
	if d.Notes, err = s.Store.Notes(scope, t.Names); err != nil {
		return ThreatDetail{}, err
	}
	all, err := s.Store.Alerts(scope, store.AlertQuery{})
	if err != nil {
		return ThreatDetail{}, err
	}
	for _, a := range all {
		if a.Of(t.Names) {
			d.Alerts = append(d.Alerts, a)
		}
	}
	reported, err := s.Store.ConnectorFindings(scope, 0)
	if err != nil {
		return ThreatDetail{}, err
	}
	for _, f := range reported {
		if f.Of(t.Names) {
			d.Reported = append(d.Reported, f)
		}
	}
	d.Exploited = exploited(t)
	return d, nil
}

// exploited reports whether CISA lists a threat, or an analyst recorded evidence of its
// being exploited on a branch it concerns.
func exploited(t store.Threat) bool {
	if t.Exploitation.Known() {
		return true
	}
	for _, b := range t.Branches {
		if b.Decision != nil && b.Decision.Action == store.TriageExploited ||
			slices.ContainsFunc(b.History, func(d store.Triage) bool { return d.Action == store.TriageExploited }) {
			return true
		}
	}
	return false
}

// namedThreat reads the threat a path names, of what the caller sees, and answers the request
// itself when there is none.
func (s *Server) namedThreat(w http.ResponseWriter, r *http.Request) (ThreatDetail, bool) {
	d, err := s.threatDetail(callerOf(r).scope(), r.PathValue("id"))
	return d, s.found(w, err, errors.New("no threat goes by "+r.PathValue("id")))
}

// markedThreat is the threat a path names with the asking reader's marks on it.
func (s *Server) markedThreat(w http.ResponseWriter, r *http.Request) (ThreatDetail, bool) {
	d, ok := s.namedThreat(w, r)
	if !ok {
		return d, false
	}
	m, err := s.Store.MarksOf(s.who(r))
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return d, false
	}
	d.Read, d.Followed = m.Of(d.Names)
	return d, true
}

// handleAddNote records an internal note on a threat: POST /v1/threats/{id}/notes with
// {"body": "…", "project": "…"}.  The note is the project's, which only its members read:
// a project the threat concerns where the caller may write notes, which can go unsaid where
// there is only one.  It answers 201 with the note.
func (s *Server) handleAddNote(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Body    string `json:"body"`
		Project string `json:"project"`
	}
	if !s.decode(w, r, &body) {
		return
	}
	d, ok := s.namedThreat(w, r)
	if !ok {
		return
	}
	c := callerOf(r)
	// The projects the threat concerns where the caller may write, by slug, what is in no
	// project being "unassigned".
	projects := map[string]int64{}
	var slugs []string
	for _, b := range d.Branches {
		slug := cmp.Or(b.Project, "unassigned")
		if _, ok := projects[slug]; !ok && c.may(b.ProjectID, store.PermNotes) {
			projects[slug] = b.ProjectID
			slugs = append(slugs, slug)
		}
	}
	switch {
	case body.Project == "" && len(slugs) == 1:
		body.Project = slugs[0]
	case body.Project == "" && len(slugs) == 0:
		s.fail(w, http.StatusForbidden, errors.New("you may write notes in no project this threat concerns"))
		return
	case body.Project == "":
		s.fail(w, http.StatusBadRequest, fmt.Errorf("name the project the note is for: one of %s",
			strings.Join(slugs, ", ")))
		return
	}
	project, ok := projects[body.Project]
	if !ok {
		s.fail(w, http.StatusForbidden, fmt.Errorf("this threat concerns no project %s where you may write notes",
			body.Project))
		return
	}
	n, err := s.Store.AddNote(project, d.Names, body.Body, s.who(r))
	if err != nil {
		s.fail(w, http.StatusBadRequest, err)
		return
	}
	s.Log.Info("threat noted", "threat", d.ID, "by", n.By)
	writeJSON(w, http.StatusCreated, n)
}

// handleFollow records whether the asking reader follows a threat: PUT
// /v1/threats/{id}/follow with {"followed": true}.
func (s *Server) handleFollow(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Followed bool `json:"followed"`
	}
	if !s.decode(w, r, &body) {
		return
	}
	d, ok := s.namedThreat(w, r)
	if !ok {
		return
	}
	if err := s.Store.Follow(s.who(r), d.Names, body.Followed); err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"threat": d.ID, "followed": body.Followed})
}

// handleThreat answers one threat in full: GET /v1/threats/{id}, by any of its names.
func (s *Server) handleThreat(w http.ResponseWriter, r *http.Request) {
	if d, ok := s.markedThreat(w, r); ok {
		writeJSON(w, http.StatusOK, d)
	}
}

type threatView struct {
	ThreatDetail
	ProjectMarks map[string]ProjectMark
	pageHead
}

// handleThreatDashboard is a threat's page.
func (s *Server) handleThreatDashboard(w http.ResponseWriter, r *http.Request) {
	d, ok := s.markedThreat(w, r)
	if !ok {
		return
	}
	// Opening a threat's page is reading it.
	if err := s.Store.MarkRead(s.who(r), d.Names); err != nil {
		s.Log.Error("marking a threat read", "err", err)
	}
	s.render(w, r, "threat.html", threatView{ThreatDetail: d, ProjectMarks: s.projectMarks(), pageHead: s.pageHead()})
}

// triageView is what the triage form of a threat on a branch needs.
type triageView struct {
	Threat string
	Branch store.ThreatBranch
}

// noticeLabel says what a notice kind means to a reader.
func noticeLabel(kind string) string {
	return map[string]string{store.NoticeAlert: "alerted", store.NoticePrecautionary: "alerted, precautionary",
		store.NoticeChange: "told of a change", store.NoticeDigest: "in the digest", store.NoticeFeed: "left in the feed",
		store.NoticeQuiet: "recorded, not told", store.NoticeSuppressed: "suppressed, not told",
		store.NoticeWithdrawn: "withdrawn from the digest"}[kind]
}

// threatPath is a threat's page.  The whole id is escaped, not only its slashes: an id told
// by an article may hold a question mark, which would otherwise end the path.
func threatPath(id string) string { return "/threats/" + url.PathEscape(id) }
