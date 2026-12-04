package graph

import (
	"context"
	"database/sql"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/store"
)

func nodeIDs(sub Subgraph) []string {
	var ids []string
	for _, n := range sub.Nodes {
		ids = append(ids, n.ID)
	}
	return ids
}

// contract holds a store to what every backend has to do.
func contract(t *testing.T, s Store) {
	ctx := context.Background()
	t0 := time.Date(2026, 10, 25, 10, 0, 0, 0, time.UTC)
	nodes := []Node{
		{ID: "threat:CVE-1", Type: NodeThreat, Label: "CVE-1"},
		{ID: "id:CVE-1", Type: NodeIdentifier, Label: "CVE-1"},
		{ID: "id:GHSA-1", Type: NodeIdentifier, Label: "GHSA-1"},
		{ID: "article:1", Type: NodeObservation, Label: "a story", Attrs: map[string]string{"url": "https://x"}},
		{ID: "source:news", Type: NodeSource, Label: "news"},
		{ID: "asset:shop/main", Type: NodeAsset, Label: "shop/main"},
	}
	edge := func(kind, from, to, status string) Edge {
		return Edge{ID: EdgeID(kind, from, to), Type: kind, From: from, To: to, Origin: from, Method: MethodRule,
			Status: status, Confidence: 1, Scope: ScopePublic}
	}
	first := Revision{At: t0, Nodes: nodes, Edges: []Edge{
		edge(HasIdentifier, "threat:CVE-1", "id:CVE-1", Verified),
		edge(HasIdentifier, "threat:CVE-1", "id:GHSA-1", Verified),
		edge(ReportedIn, "threat:CVE-1", "article:1", Proposed),
		edge(PublishedBy, "article:1", "source:news", Verified),
		edge(HasFinding, "asset:shop/main", "threat:CVE-1", Verified),
		edge(PublishedBy, "article:1", "source:nowhere", Verified), // an orphan
	}}
	st, err := s.Apply(ctx, first)
	if err != nil {
		t.Fatal(err)
	}
	if st.Nodes != 6 || st.Edges != 5 || st.Added != 5 || st.Orphans != 1 || st.Revision == 0 {
		t.Errorf("first revision = %+v", st)
	}
	if _, err := s.Apply(ctx, Revision{At: t0, Nodes: nodes, Edges: []Edge{edge(RelatedTo, "threat:CVE-1", "article:1", Proposed)}}); err == nil {
		t.Error("a RELATED_TO without a reason was applied")
	}

	// Found by an identifier its threat has; one level, then two.
	sub, err := s.Subgraph(ctx, Query{Center: "ghsa-1", Depth: 1})
	if err != nil {
		t.Fatal(err)
	}
	if sub.Center != "threat:CVE-1" || len(sub.Nodes) != 5 || len(sub.Edges) != 4 {
		t.Errorf("depth 1 = %v, %d edges", nodeIDs(sub), len(sub.Edges))
	}
	if sub, _ := s.Subgraph(ctx, Query{Center: "CVE-1", Depth: 2}); !slices.Contains(nodeIDs(sub), "source:news") {
		t.Errorf("depth 2 = %v", nodeIDs(sub))
	}
	if sub, _ := s.Subgraph(ctx, Query{Center: "CVE-1", Depth: 2, EdgeTypes: []string{HasIdentifier}}); len(sub.Nodes) != 3 {
		t.Errorf("identifiers only = %v", nodeIDs(sub))
	}
	if sub, _ := s.Subgraph(ctx, Query{Center: "CVE-1", Depth: 2, NodeTypes: []string{NodeObservation, NodeSource}}); strings.Join(nodeIDs(sub), " ") != "article:1 source:news threat:CVE-1" {
		t.Errorf("observations only = %v", nodeIDs(sub))
	}
	if sub, _ := s.Subgraph(ctx, Query{Center: "CVE-1", Depth: 2, Limit: 2}); !sub.Truncated || len(sub.Nodes) != 2 {
		t.Errorf("limited = %v, truncated %v", nodeIDs(sub), sub.Truncated)
	}
	if _, err := s.Subgraph(ctx, Query{Center: "CVE-404"}); err != ErrNoNode {
		t.Errorf("unknown node: err = %v", err)
	}

	// The article's report is retracted: superseded, not deleted.
	t1 := t0.Add(time.Hour)
	second := Revision{At: t1, Nodes: nodes, Edges: first.Edges[:2]}
	if st, err = s.Apply(ctx, second); err != nil || st.Superseded != 3 || st.Added != 0 {
		t.Fatalf("second revision = %+v (%v)", st, err)
	}
	if sub, _ := s.Subgraph(ctx, Query{Center: "CVE-1", Depth: 1}); len(sub.Edges) != 2 {
		t.Errorf("current = %d edges, want the retracted left out", len(sub.Edges))
	}
	if sub, _ := s.Subgraph(ctx, Query{Center: "CVE-1", Depth: 1, History: true}); len(sub.Edges) != 4 {
		t.Errorf("with history = %d edges", len(sub.Edges))
	}
	past, _ := s.Subgraph(ctx, Query{Center: "CVE-1", Depth: 1, AsOf: t0.Add(time.Minute)})
	if len(past.Edges) != 4 {
		t.Errorf("as of the first revision = %d edges", len(past.Edges))
	}
	for _, e := range past.Edges {
		if e.Type == ReportedIn && (e.SupersededAt == "" || e.Status != Proposed) {
			t.Errorf("retracted relationship = %+v", e)
		}
	}
	nodeCounts, edgeCounts, err := s.Counts(ctx)
	if err != nil || nodeCounts[NodeIdentifier] != 2 || edgeCounts[HasIdentifier] != 2 || edgeCounts[ReportedIn] != 0 {
		t.Errorf("counts = %v %v (%v)", nodeCounts, edgeCounts, err)
	}
	if last, err := s.Last(ctx); err != nil || last.Revision != st.Revision || last.Superseded != 3 {
		t.Errorf("last = %+v (%v)", last, err)
	}
}

func TestSQLite(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	s, err := Open(context.Background(), SQLite, "", db.DB())
	if err != nil {
		t.Fatal(err)
	}
	contract(t, s)
}

// TestPostgres runs the contract on the PostgreSQL SAARBAR_TEST_POSTGRES names, in a
// schema of its own, dropped after.
func TestPostgres(t *testing.T) {
	url := os.Getenv("SAARBAR_TEST_POSTGRES")
	if url == "" {
		t.Skip("SAARBAR_TEST_POSTGRES names no PostgreSQL")
	}
	admin, err := sql.Open("pgx", url)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	schema := "saarbar_test_" + strings.ReplaceAll(time.Now().Format("150405.000000"), ".", "")
	if _, err := admin.Exec(`CREATE SCHEMA ` + schema); err != nil {
		t.Fatal(err)
	}
	defer admin.Exec(`DROP SCHEMA ` + schema + ` CASCADE`)
	sep := "?"
	if strings.Contains(url, "?") {
		sep = "&"
	}
	s, err := Open(context.Background(), Postgres, url+sep+"search_path="+schema, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	contract(t, s)
}

func TestTheBuilderDerivesTheGraphFromTheRecords(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	databridge, err := db.AddProject("databridge", "Databridge", "ana")
	if err != nil {
		t.Fatal(err)
	}
	repo, _ := db.EnsureRepository(databridge.ID, "shop", "https://git.example.org/shop")
	db.AddBranch(repo, "main", nil)
	b, _ := db.FindBranch("shop", "main")
	check, _ := db.QueueCheck(b.ID, store.TriggerSchedule)
	if err := db.CompleteCheck(check, store.Result{Revision: "abc",
		Findings: []store.Finding{{OSVID: "GHSA-1", Aliases: []string{"CVE-2026-1"}, Ecosystem: "npm", Package: "lodash",
			Version: "4.17.20", FixedVersion: "4.17.21", Severity: store.SeverityHigh, Summary: "Prototype pollution"}},
		Packages: []store.Package{{Ecosystem: "npm", Name: "lodash", Version: "4.17.20", SourcePath: "package-lock.json"},
			{Ecosystem: "npm", Name: "express", Version: "4.18.0", SourcePath: "package-lock.json"}}}); err != nil {
		t.Fatal(err)
	}
	// Another branch, installing another affected version.
	db.AddBranch(repo, "next", nil)
	next, _ := db.FindBranch("shop", "next")
	nextCheck, _ := db.QueueCheck(next.ID, store.TriggerSchedule)
	if err := db.CompleteCheck(nextCheck, store.Result{Revision: "def",
		Findings: []store.Finding{{OSVID: "GHSA-1", Aliases: []string{"CVE-2026-1"}, Ecosystem: "npm", Package: "lodash",
			Version: "4.17.19", FixedVersion: "4.17.21", Severity: store.SeverityHigh, Summary: "Prototype pollution"}},
		Packages: []store.Package{{Ecosystem: "npm", Name: "lodash", Version: "4.17.19", SourcePath: "package-lock.json"}}}); err != nil {
		t.Fatal(err)
	}
	id, _ := db.AddArticle(store.Article{Source: "news", GUID: "g", URL: "https://news.example/a", Title: "lodash flaw",
		State: store.ArticlePending})
	if err := db.ArticleExtracted(id, "test:model", "p", store.Extraction{Vulnerability: true, Summary: "Prototype pollution.",
		IDs: []string{"CVE-2026-1"}, Packages: []store.ArticlePackage{{Ecosystem: "npm", Name: "lodash", Fixed: "4.17.22"}}}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.RecordArticleMatch(store.ArticleMatch{ArticleID: id, BranchID: b.ID, CheckID: check, Ecosystem: "npm",
		Package: "lodash", Version: "4.17.20", SourcePath: "package-lock.json", FixedVersion: "4.17.22"}); err != nil {
		t.Fatal(err)
	}
	g, err := Open(context.Background(), SQLite, "", db.DB())
	if err != nil {
		t.Fatal(err)
	}
	builder := &Builder{Store: db, Graph: g}
	st, err := builder.Build(context.Background(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if st.Orphans != 0 || st.Edges == 0 {
		t.Errorf("revision = %+v", st)
	}
	sub, err := g.Subgraph(context.Background(), Query{Center: "CVE-2026-1", Depth: 2})
	if err != nil {
		t.Fatal(err)
	}
	ids := nodeIDs(sub)
	for _, want := range []string{"threat:CVE-2026-1", "id:GHSA-1", "advisory:GHSA-1", "article:" + itoa(id),
		"claim:" + itoa(id) + ":0", "component:npm/lodash", "version:npm/lodash@4.17.20", "mitigation:npm/lodash@4.17.21",
		"asset:shop/main", "finding:shop/main/CVE-2026-1", "source:news", "version:npm/lodash@4.17.19"} {
		if !slices.Contains(ids, want) {
			t.Errorf("subgraph lacks %s: %v", want, ids)
		}
	}
	kinds := map[string]Edge{}
	for _, e := range sub.Edges {
		kinds[e.Type+" "+e.From+" "+e.To] = e
	}
	if e, ok := kinds[ReportedIn+" threat:CVE-2026-1 article:"+itoa(id)]; !ok || e.Status != Proposed || e.Method != MethodModel {
		t.Errorf("the article's report = %+v, want proposed, by the model", e)
	}
	if e, ok := kinds[ReportedIn+" threat:CVE-2026-1 advisory:GHSA-1"]; !ok || e.Status != Verified {
		t.Errorf("the advisory's report = %+v, want verified", e)
	}
	if e, ok := kinds[AffectsVersion+" threat:CVE-2026-1 version:npm/lodash@4.17.20"]; !ok || e.Status != Disputed {
		t.Errorf("affects version = %+v, want disputed: the fixes disagree", e)
	}
	if e, ok := kinds[Contradicts+" advisory:GHSA-1 article:"+itoa(id)]; !ok || e.Status != Disputed {
		t.Errorf("contradiction = %+v (edges %v)", e, slices.Collect(maps.Keys(kinds)))
	}
	// The asset holds what its check installs, express included, in its project, whose
	// scope its relationships carry.
	asset, _ := g.Subgraph(context.Background(), Query{Center: "asset:shop/main", Depth: 1})
	if a := nodeIDs(asset); !slices.Contains(a, "version:npm/express@4.18.0") || !slices.Contains(a, "project:databridge") {
		t.Errorf("asset = %v", a)
	}
	for _, e := range asset.Edges {
		if want := ProjectScope("databridge"); (e.Type == BelongsTo || e.Type == ContainsComp) && e.Scope != want {
			t.Errorf("%s scope = %q, want %q", e.ID, e.Scope, want)
		}
	}
	// The branch's view: its affected version, not the other branch's, the threat with its
	// assessment there, and the upgrade; no finding nodes, nor what nothing affects.
	view, err := Branch(context.Background(), g, "shop/main", nil)
	if err != nil {
		t.Fatal(err)
	}
	v := nodeIDs(view)
	for _, want := range []string{"asset:shop/main", "version:npm/lodash@4.17.20", "threat:CVE-2026-1", "mitigation:npm/lodash@4.17.21"} {
		if !slices.Contains(v, want) {
			t.Errorf("branch view lacks %s: %v", want, v)
		}
	}
	for _, unwanted := range []string{"version:npm/lodash@4.17.19", "version:npm/express@4.18.0", "finding:shop/main/CVE-2026-1"} {
		if slices.Contains(v, unwanted) {
			t.Errorf("branch view has %s: %v", unwanted, v)
		}
	}
	for _, n := range view.Nodes {
		if n.ID == "threat:CVE-2026-1" && (n.Attrs["maturity"] == "" || n.Attrs["impact"] == "") {
			t.Errorf("threat attrs = %v, want its finding's assessment", n.Attrs)
		}
	}
	for _, e := range view.Edges {
		if !slices.Contains(v, e.From) || !slices.Contains(v, e.To) {
			t.Errorf("relationship %s %s -> %s leaves the view", e.Type, e.From, e.To)
		}
	}
	if _, err := Branch(context.Background(), g, "shop/nowhere", nil); err != ErrNoNode {
		t.Errorf("unknown branch: err = %v", err)
	}

	// Built again from the same records, nothing changes.
	if st, _ := builder.Build(context.Background(), time.Now()); st.Added != 0 || st.Superseded != 0 {
		t.Errorf("rebuild = %+v", st)
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }
