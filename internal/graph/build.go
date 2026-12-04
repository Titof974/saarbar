package graph

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/canarytech-io/saarbar/internal/maturity"
	"github.com/canarytech-io/saarbar/internal/metrics"
	"github.com/canarytech-io/saarbar/internal/periodic"
	"github.com/canarytech-io/saarbar/internal/quality"
	"github.com/canarytech-io/saarbar/internal/store"
)

// Scopes of a node or relationship: public intelligence, or a project's own, whose scope is
// ProjectScope of its slug.
const (
	ScopePublic = "public"
	// ScopeOrganization was the scope of what the server held before projects, the
	// relationships of past revisions still carrying it.
	ScopeOrganization = "organization"
)

// ProjectScope is the scope of a project's relationships, "unassigned" for what is in no
// project, which only the admins see.
func ProjectScope(slug string) string {
	if slug == "" {
		return "unassigned"
	}
	return "project:" + slug
}

// projectNode is a project's node, which every asset of it belongs to.
func projectNode(slug string) string { return "project:" + slug }

// Builder derives the graph from the canonical records and applies it, on a period.
type Builder struct {
	Store       *store.Store
	Graph       Store
	HighQuality int
	Period      time.Duration
	Log         *slog.Logger
	Metrics     *metrics.Set // nil counts nothing

	mu sync.Mutex
}

// Run builds at once, then on every period, until the context ends.
func (b *Builder) Run(ctx context.Context) {
	periodic.Run(ctx, b.Period, func() {
		if st, err := b.Build(ctx, time.Now()); err != nil {
			if ctx.Err() == nil {
				b.Log.Error("building the threat graph", "err", err)
			}
		} else if st.Added > 0 || st.Superseded > 0 {
			b.Log.Info("threat graph revised", "revision", st.Revision, "nodes", st.Nodes, "edges", st.Edges,
				"added", st.Added, "superseded", st.Superseded, "orphans", st.Orphans)
		}
	})
}

// Build derives a revision and applies it.
func (b *Builder) Build(ctx context.Context, at time.Time) (Stats, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	rev, err := b.derive(at)
	var st Stats
	if err == nil {
		st, err = b.Graph.Apply(ctx, rev)
	}
	if b.Metrics != nil {
		b.Metrics.GraphUpdates.Inc(metrics.Result(err))
	}
	return st, err
}

// revision gathers nodes and relationships, each once.
type revision struct {
	Revision
	nodes map[string]bool
}

func (r *revision) node(id, kind, label string, attrs map[string]string) string {
	if !r.nodes[id] {
		r.nodes[id] = true
		r.Nodes = append(r.Nodes, Node{ID: id, Type: kind, Label: label, Attrs: attrs})
	}
	return id
}

func (r *revision) edge(kind, from, to, origin, method, status string, confidence float64, scope string, evidence ...string) {
	r.Edges = append(r.Edges, Edge{ID: EdgeID(kind, from, to), Type: kind, From: from, To: to, Origin: origin,
		Evidence: evidence, Method: method, Status: status, Confidence: confidence, Scope: scope})
}

func componentID(ecosystem, name string) string { return "component:" + ecosystem + "/" + name }
func versionID(ecosystem, name, version string) string {
	return "version:" + ecosystem + "/" + name + "@" + version
}

// derive makes the graph the records say, as of a time.
func (b *Builder) derive(at time.Time) (Revision, error) {
	r := &revision{Revision: Revision{At: at}, nodes: map[string]bool{}}
	a, err := quality.Assess(b.Store, store.Everywhere, at)
	if err != nil {
		return Revision{}, err
	}
	read, err := b.Store.Articles(store.ArticleQuery{Read: true})
	if err != nil {
		return Revision{}, err
	}
	articles := map[int64]store.Article{}
	for _, art := range read {
		articles[art.ID] = art
	}
	for _, t := range a.Threats {
		b.threat(r, t, a, articles)
	}
	if err := b.assets(r); err != nil {
		return Revision{}, err
	}
	if err := b.research(r, articles); err != nil {
		return Revision{}, err
	}
	return r.Revision, nil
}

// research adds the campaigns, the assets they target and the articles they discovered.
func (b *Builder) research(r *revision, articles map[int64]store.Article) error {
	campaigns, err := b.Store.Campaigns(store.Everywhere)
	if err != nil {
		return err
	}
	for _, c := range campaigns {
		cid := r.node(fmt.Sprintf("research:%d", c.ID), NodeResearch, c.Name,
			map[string]string{"state": c.State, "created_by": c.CreatedBy, "finished_at": c.FinishedAt, "project": c.Project})
		var plan struct {
			Assets []string `json:"assets"`
		}
		store.FromJSON(string(c.Plan), &plan)
		for _, asset := range plan.Assets {
			r.edge(Targets, cid, "asset:"+asset, cid, MethodResearch, Verified, 1, ProjectScope(c.Project))
		}
	}
	discoveries, err := b.Store.Discoveries(0)
	if err != nil {
		return err
	}
	projectOf := map[int64]string{}
	for _, c := range campaigns {
		projectOf[c.ID] = c.Project
	}
	for _, d := range discoveries {
		art, ok := articles[d.ArticleID]
		if !ok {
			continue
		}
		oid := b.observation(r, art, articles)
		r.edge(DiscoveredBy, oid, fmt.Sprintf("research:%d", d.CampaignID), oid, MethodResearch, Verified, 1,
			ProjectScope(projectOf[d.CampaignID]), d.Search+": "+d.Query)
	}
	return nil
}

func (b *Builder) threat(r *revision, t store.Threat, a *quality.Assessment, articles map[int64]store.Article) {
	q := a.Threat(t)
	attrs := map[string]string{"severity": t.Severity, "confirmed": strconv.FormatBool(t.Confirmed),
		"summary": t.Summary, "first_seen": t.FirstSeen, "quality": q.Label()}
	tid := r.node("threat:"+t.ID, NodeThreat, t.ID, attrs)
	origin := "threat:" + t.ID
	if len(t.Advisories) > 0 {
		origin = "advisory:" + t.Advisories[0]
	} else if len(t.Articles) > 0 {
		origin = fmt.Sprintf("article:%d", t.Articles[0].ID)
	}
	for _, id := range t.IDs {
		iid := r.node("id:"+strings.ToUpper(id), NodeIdentifier, id, nil)
		r.edge(HasIdentifier, tid, iid, origin, MethodRule, Verified, 1, ScopePublic)
	}
	for _, adv := range t.Advisories {
		aid := r.node("advisory:"+adv, NodeAdvisory, adv, map[string]string{"url": "https://osv.dev/vulnerability/" + adv})
		r.edge(ReportedIn, tid, aid, aid, MethodFeed, Verified, 1, ScopePublic)
	}
	disputed := map[string]bool{} // packages a conflict concerns
	for _, c := range t.Conflicts {
		disputed[c.Package+"@"+c.Version] = true
	}
	b.threatArticles(r, t, tid, articles)
	b.threatBranches(r, t, q, tid, origin, disputed)
	threatConflicts(r, t)
	threatExploitation(r, t, tid)
}

// threatArticles adds the articles that report a threat, and what each claims of a package.
func (b *Builder) threatArticles(r *revision, t store.Threat, tid string, articles map[int64]store.Article) {
	for _, ta := range t.Articles {
		art, ok := articles[ta.ID]
		if !ok {
			continue
		}
		oid := b.observation(r, art, articles)
		// The article's identifiers are what a model read in it: the link is proposed.
		r.edge(ReportedIn, tid, oid, oid, MethodModel, Proposed, 0.7, ScopePublic)
		for i, p := range art.Packages {
			label := p.Name
			if p.Ecosystem != "" {
				label += " (" + p.Ecosystem + ")"
			}
			switch {
			case p.Fixed != "":
				label += " affected, fixed in " + p.Fixed
			case p.LastAffected != "":
				label += " affected up to " + p.LastAffected
			default:
				label += " affected"
			}
			cid := r.node(fmt.Sprintf("claim:%d:%d", art.ID, i), NodeClaim, label,
				map[string]string{"package": p.Name, "ecosystem": p.Ecosystem, "fixed": p.Fixed})
			r.edge(Asserts, oid, cid, oid, MethodModel, Proposed, 0.7, ScopePublic)
			// A database's record of the same fix supports the claim.
			if t.Confirmed && len(t.Advisories) > 0 && b.recordsFix(t, p) {
				aid := "advisory:" + t.Advisories[0]
				r.edge(Supports, aid, cid, aid, MethodFeed, Verified, 0.9, ScopePublic)
			}
		}
	}
}

// threatBranches adds what a threat touches on each branch: the packages and their
// versions, and what the evidence establishes there.
func (b *Builder) threatBranches(r *revision, t store.Threat, q quality.Score, tid, origin string, disputed map[string]bool) {
	for _, br := range t.Branches {
		asset := "asset:" + br.Repository + "/" + br.Branch
		scope := ProjectScope(br.Project)
		r.node(asset, NodeAsset, br.Repository+"/"+br.Branch, map[string]string{"repository": br.Repository,
			"branch": br.Branch, "project": br.Project})
		for _, p := range br.Packages {
			comp := r.node(componentID(p.Ecosystem, p.Package), NodeComponent, p.Package, map[string]string{"ecosystem": p.Ecosystem})
			ver := r.node(versionID(p.Ecosystem, p.Package, p.Version), NodeVersion, p.Package+" "+p.Version,
				map[string]string{"ecosystem": p.Ecosystem, "version": p.Version})
			r.edge(VersionOf, ver, comp, ver, MethodRule, Verified, 1, ScopePublic)
			status, method, conf := Proposed, MethodModel, 0.6
			if p.Confirmed {
				status, method, conf = Verified, MethodScanner, 1
			}
			r.edge(AffectsProduct, tid, comp, origin, method, status, conf, ScopePublic)
			vstatus, vconf := status, conf
			switch {
			case disputed[p.Package+"@"+p.Version]:
				vstatus = Disputed
			case p.Undetermined:
				vstatus, vconf = Proposed, 0.3
			}
			// Which asset installs it is the asset's project's to know: CONTAINS_COMPONENT says
			// it, in that project's scope.
			r.edge(AffectsVersion, tid, ver, origin, method, vstatus, vconf, ScopePublic)
			if p.FixedVersion != "" {
				mid := r.node("mitigation:"+p.Ecosystem+"/"+p.Package+"@"+p.FixedVersion, NodeMitigation,
					"upgrade "+p.Package+" to "+p.FixedVersion, map[string]string{"fixed": p.FixedVersion})
				r.edge(HasMitigation, tid, mid, origin, method, status, conf, ScopePublic)
			}
		}
		// What the evidence establishes there, as an impact finding of the asset.
		as := maturity.Assess(store.Threat{ID: t.ID, Branches: []store.ThreatBranch{br}}, q, b.highQuality())[0]
		fid := r.node("finding:"+br.Repository+"/"+br.Branch+"/"+t.ID, NodeImpactFinding,
			as.Impact+" · "+as.Maturity, map[string]string{"impact": as.Impact, "maturity": as.Maturity, "rule": as.Rule})
		r.edge(HasFinding, asset, fid, "policy:"+maturity.Policy, MethodRule, Verified, 1, scope, as.Evidence...)
		r.edge(Concerns, fid, tid, "policy:"+maturity.Policy, MethodRule, Verified, 1, scope)
		if br.Decision != nil {
			r.Edges[len(r.Edges)-2].Method = MethodAnalyst
		}
		for _, p := range br.Packages {
			if p.VEX == "" {
				continue
			}
			vid := r.node("vex:"+br.Repository+"/"+br.Branch+"/"+t.ID+"/"+p.Package, NodeVEX,
				strings.ReplaceAll(p.VEX, "_", " ")+": "+p.Package+" "+p.Version, map[string]string{"status": p.VEX})
			r.edge(HasVEX, fid, vid, vid, MethodVEX, Verified, 1, scope)
			for _, c := range t.Conflicts {
				if c.Package != p.Package || !strings.HasPrefix(c.Kind, "vex") {
					continue
				}
				for _, ref := range c.Refs[1:] {
					if strings.HasPrefix(ref, "article:") || strings.HasPrefix(ref, "advisory:") {
						r.edge(Contradicts, vid, ref, vid, MethodVEX, Disputed, 1, scope, c.Text)
					}
				}
			}
		}
	}
}

// threatConflicts adds that records giving different fixes contradict each other.
func threatConflicts(r *revision, t store.Threat) {
	for _, c := range t.Conflicts {
		if c.Kind != "fix" || len(c.Refs) < 2 {
			continue
		}
		for _, other := range c.Refs[1:] {
			r.edge(Contradicts, c.Refs[0], other, c.Refs[0], MethodRule, Disputed, 1, ScopePublic, c.Text)
		}
	}
}

// threatExploitation adds what CISA and EPSS say of a threat's exploitation.
func threatExploitation(r *revision, t store.Threat, tid string) {
	if e := t.Exploitation; e != nil {
		if e.KEV != nil {
			xid := r.node("exploit:kev:"+e.CVE, NodeExploit, "CISA lists "+e.CVE+" as exploited",
				map[string]string{"cve": e.CVE, "date_added": e.KEV.DateAdded})
			r.edge(HasExploit, tid, xid, "catalog:cisa-kev", MethodCatalog, Verified, 1, ScopePublic)
		}
		if e.EPSS != nil {
			xid := r.node("exploit:epss:"+e.CVE, NodeExploit, "EPSS "+store.Percent(e.EPSS.Score),
				map[string]string{"cve": e.CVE, "score": strconv.FormatFloat(e.EPSS.Score, 'f', 4, 64)})
			r.edge(HasExploit, tid, xid, "catalog:first-epss", MethodCatalog, Verified, e.EPSS.Score, ScopePublic)
		}
	}
}

// recordsFix reports whether a threat's database records give the fix an article claims,
// or the article claims none.
func (b *Builder) recordsFix(t store.Threat, p store.ArticlePackage) bool {
	for _, br := range t.Branches {
		for _, tp := range br.Packages {
			if tp.Confirmed && strings.EqualFold(tp.Package, p.Name) && (p.Fixed == "" || tp.FixedVersion == p.Fixed) {
				return true
			}
		}
	}
	return false
}

// observation adds an article, its source and its family.
func (b *Builder) observation(r *revision, art store.Article, articles map[int64]store.Article) string {
	oid := fmt.Sprintf("article:%d", art.ID)
	if r.nodes[oid] {
		return oid
	}
	r.node(oid, NodeObservation, cmpOr(art.Title, art.URL), map[string]string{"url": art.URL, "source": art.Source,
		"seen_at": art.SeenAt, "extractor": art.Extractor, "prompt": art.Prompt})
	sid := r.node("source:"+art.Source, NodeSource, art.Source, nil)
	r.edge(PublishedBy, oid, sid, oid, MethodFeed, Verified, 1, ScopePublic)
	if art.Family != 0 {
		fid := r.node(fmt.Sprintf("family:%d", art.Family), NodeFamily, fmt.Sprintf("story of article %d", art.Family), nil)
		status := Verified
		if len(art.FamilySignals) > 0 && !slices.ContainsFunc(art.FamilySignals, func(s store.FamilySignal) bool {
			return s.Kind != "same_account"
		}) {
			// A similarity alone groups it: proposed, not verified.
			status = Proposed
		}
		r.edge(MemberOfFamily, oid, fid, "policy:families", MethodRule, status, 1, ScopePublic)
		for _, s := range art.FamilySignals {
			if s.With >= art.ID {
				continue // derived from what came before it
			}
			earlier, ok := articles[s.With]
			if !ok {
				continue
			}
			eid := b.observation(r, earlier, articles)
			st := Verified
			if s.Kind == "same_account" {
				st = Proposed
			}
			r.edge(DerivedFrom, oid, eid, oid, MethodRule, st, 0.8, ScopePublic, s.Kind+": "+s.Detail)
		}
	}
	return oid
}

// assets adds every monitored branch, what its last check installs, and its project.
func (b *Builder) assets(r *revision) error {
	summaries, err := b.Store.Summaries(store.Everywhere, store.Monitored)
	if err != nil {
		return err
	}
	for _, sum := range summaries {
		br := sum.Branch
		if br.Disabled {
			continue
		}
		asset := r.node("asset:"+br.Repository+"/"+br.Name, NodeAsset, br.Repository+"/"+br.Name,
			map[string]string{"repository": br.Repository, "branch": br.Name, "source": br.Source, "project": br.Project})
		scope := ProjectScope(br.Project)
		if br.Project != "" {
			project := r.node(projectNode(br.Project), NodeOrganization, br.Project, map[string]string{"project": br.Project})
			r.edge(BelongsTo, asset, project, asset, MethodRule, Verified, 1, scope)
		}
		check, err := b.Store.LatestSucceeded(br.ID)
		if err != nil {
			return err
		}
		if check == 0 {
			continue
		}
		packages, err := b.Store.Packages(check)
		if err != nil {
			return err
		}
		origin := fmt.Sprintf("check:%d", check)
		for _, p := range packages {
			comp := r.node(componentID(p.Ecosystem, p.Name), NodeComponent, p.Name, map[string]string{"ecosystem": p.Ecosystem})
			ver := r.node(versionID(p.Ecosystem, p.Name, p.Version), NodeVersion, p.Name+" "+p.Version,
				map[string]string{"ecosystem": p.Ecosystem, "version": p.Version})
			r.edge(VersionOf, ver, comp, ver, MethodRule, Verified, 1, ScopePublic)
			r.edge(ContainsComp, asset, ver, origin, MethodScanner, Verified, 1, scope, p.SourcePath)
		}
	}
	return nil
}

func (b *Builder) highQuality() int {
	if b.HighQuality > 0 {
		return b.HighQuality
	}
	return maturity.DefaultHighQuality
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
