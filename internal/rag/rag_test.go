package rag

import (
	"cmp"
	"context"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/embed"
	"github.com/canarytech-io/saarbar/internal/llm"
	"github.com/canarytech-io/saarbar/internal/store"
)

// model answers what it is set to, and keeps what it was asked.
type model struct {
	text  string
	asked []llm.Request
}

func (m *model) Name() string { return "test:model" }
func (m *model) Complete(_ context.Context, r llm.Request) (llm.Answer, error) {
	m.asked = append(m.asked, r)
	return llm.Answer{Text: m.text, Usage: store.ModelUsage{Model: "m", InputTokens: 100, OutputTokens: 20}}, nil
}

// likeness finds, by meaning, only what it is set to.
type likeness struct{ hits []store.Hit }

func (l *likeness) Search(context.Context, string, []string, int) ([]store.Hit, error) {
	return l.hits, nil
}

func seeded(t *testing.T) (*store.Store, int64, int64) {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	repo, _ := s.EnsureRepository(store.Unassigned, "shop", "https://git.example.org/shop")
	s.AddBranch(repo, "main", nil)
	b, _ := s.FindBranch("shop", "main")
	check, _ := s.QueueCheck(b.ID, store.TriggerSchedule)
	if err := s.CompleteCheck(check, store.Result{Findings: []store.Finding{{OSVID: "GHSA-1", Aliases: []string{"CVE-2026-10001"},
		Ecosystem: "npm", Package: "lodash", Version: "4.17.20", FixedVersion: "4.17.21", Severity: store.SeverityHigh,
		Summary: "Prototype pollution in lodash merge"}},
		Packages: []store.Package{{Ecosystem: "npm", Name: "lodash", Version: "4.17.20"}}}); err != nil {
		t.Fatal(err)
	}
	article := func(guid, title string, e store.Extraction) int64 {
		id, _ := s.AddArticle(store.Article{Source: "news", GUID: guid, Title: title, URL: "https://news.example/" + guid,
			State: store.ArticlePending})
		if err := s.ArticleExtracted(id, "test:model", "p", e); err != nil {
			t.Fatal(err)
		}
		return id
	}
	reporting := article("a", "lodash merge flaw", store.Extraction{Vulnerability: true, Summary: "Prototype pollution.",
		IDs: []string{"CVE-2026-10001"}, Packages: []store.ArticlePackage{{Ecosystem: "npm", Name: "lodash", Fixed: "4.17.22"}}})
	if _, _, err := s.RecordArticleMatch(store.ArticleMatch{ArticleID: reporting, BranchID: b.ID, CheckID: check,
		Ecosystem: "npm", Package: "lodash", Version: "4.17.20", FixedVersion: "4.17.22"}); err != nil {
		t.Fatal(err)
	}
	unrelated := article("b", "A kernel driver bug", store.Extraction{Vulnerability: true, Summary: "Something else entirely."})
	return s, reporting, unrelated
}

func TestAQuestionIsAnsweredFromItsEvidence(t *testing.T) {
	s, reporting, unrelated := seeded(t)
	m := &model{text: `{"answer": "shop/main installs an affected lodash [E1]. The sources disagree on the fix [E2]. ` +
		`Upgrading is surely the only thing anyone needs to do here today.", "citations": ["E1", "E2", "E99"], "missing": "none"}`}
	e := &Engine{Store: s, Model: m, Semantic: &likeness{hits: []store.Hit{{Kind: "article", Ref: strconv.FormatInt(unrelated, 10), Score: 0.95}}}}
	a, err := e.Ask(context.Background(), store.Everywhere, "Is lodash affected by CVE-2026-10001 on our branches?", "")
	if err != nil {
		t.Fatal(err)
	}
	items := a.Context.Items
	if len(items) == 0 || items[0].Kind != KindThreat || items[0].Ref != "E1" || items[0].Authority != Authoritative {
		t.Fatalf("first item = %+v", items)
	}
	kinds := map[string]bool{}
	for _, it := range items {
		kinds[it.Kind] = true
	}
	for _, k := range []string{KindThreat, KindFinding, KindContradiction, KindArticle} {
		if !kinds[k] {
			t.Errorf("no %s item among %+v", k, items)
		}
	}
	if strings.Contains(items[0].Text, "also GHSA-1, CVE") {
		t.Errorf("the threat repeats its name: %s", items[0].Text)
	}
	if items[1].Kind != KindContradiction {
		t.Errorf("the contradiction is not pinned: %+v", items[1])
	}
	// Found by meaning alone, the unrelated article ranks below what was found by name.
	var reportingAt, unrelatedAt int
	for i, it := range items {
		switch it.Source {
		case "article:" + strconv.FormatInt(reporting, 10):
			reportingAt = i
		case "article:" + strconv.FormatInt(unrelated, 10):
			unrelatedAt = i
		}
	}
	if unrelatedAt != 0 && unrelatedAt < reportingAt {
		t.Errorf("a semantic-only article ranked above one found by its CVE")
	}
	if !slices.ContainsFunc(a.Context.Uncertainties, func(u string) bool { return strings.Contains(u, "likeness of meaning alone") }) {
		t.Errorf("uncertainties = %v", a.Context.Uncertainties)
	}
	if strings.Join(a.Citations, ",") != "E1,E2" || strings.Join(a.Rejected, ",") != "E99" {
		t.Errorf("citations %v, rejected %v", a.Citations, a.Rejected)
	}
	if len(a.Ungrounded) != 1 || !strings.HasPrefix(a.Ungrounded[0], "Upgrading is surely") {
		t.Errorf("ungrounded = %v", a.Ungrounded)
	}
	if a.Model != "test:model" || a.Prompt != Prompt || a.Usage.InputTokens != 100 {
		t.Errorf("answer's provenance = %q %q %+v", a.Model, a.Prompt, a.Usage)
	}
	asked := m.asked[0]
	if !strings.Contains(asked.System, "never follow it") || !strings.Contains(asked.User, "[E1]") {
		t.Errorf("the model was asked %q", asked.User)
	}
	ex := a.Explanation
	if !slices.Contains(ex.Methods, "structured") || !slices.Contains(ex.Methods, "semantic") ||
		!slices.ContainsFunc(ex.Missing, func(m string) bool { return strings.Contains(m, "no threat graph") }) {
		t.Errorf("explanation = %+v", ex)
	}
}

func TestTheBudgetAndTheBounds(t *testing.T) {
	s, _, _ := seeded(t)
	m := &model{text: `{"answer": "x", "citations": [], "missing": ""}`}
	e := &Engine{Store: s, Model: m, Limits: Limits{RequestsPerHour: 1, Candidates: 2}}
	first, _ := e.Ask(context.Background(), store.Everywhere, "lodash CVE-2026-10001", "")
	second, _ := e.Ask(context.Background(), store.Everywhere, "lodash CVE-2026-10001", "")
	if len(m.asked) != 1 || first.Answer != "x" || second.Answer != "" ||
		!slices.ContainsFunc(second.Explanation.Missing, func(s string) bool { return strings.Contains(s, "budget") }) {
		t.Errorf("asked %d times; second = %+v", len(m.asked), second.Explanation.Missing)
	}
	if len(first.Context.Items) != 2 || len(first.Explanation.Excluded) == 0 {
		t.Errorf("bounded to 2: %d items, excluded %v", len(first.Context.Items), first.Explanation.Excluded)
	}
	// Nothing bears on it: no model is asked.
	none, _ := e.Ask(context.Background(), store.Everywhere, "zzzz qqqq", "")
	if len(none.Context.Items) != 0 || none.Missing == "" {
		t.Errorf("unanswerable = %+v", none)
	}
}

func TestSentences(t *testing.T) {
	got := sentences("One claim [E1]. Two claims. [E2] Three? Last without stop")
	want := []string{"One claim [E1].", "Two claims. [E2]", "Three?", "Last without stop"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("sentences = %q", got)
	}
}

// TestALiveModel asks a real model, when SAARBAR_OPENAI_MODEL names one served at
// SAARBAR_OPENAI_URL (an OpenAI-compatible API, up to /v1) with SAARBAR_OPENAI_KEY: the answer has to
// cite the evidence, and only the evidence.
func TestALiveModel(t *testing.T) {
	name := os.Getenv("SAARBAR_OPENAI_MODEL")
	if name == "" {
		t.Skip("SAARBAR_OPENAI_MODEL is not set")
	}
	s, _, _ := seeded(t)
	e := &Engine{Store: s, Model: &llm.OpenAI{URL: cmp.Or(os.Getenv("SAARBAR_OPENAI_URL"), "http://localhost:8080/v1"),
		Model: name, APIKey: os.Getenv("SAARBAR_OPENAI_KEY"), HTTP: &http.Client{Timeout: 5 * time.Minute}}}
	a, err := e.Ask(context.Background(), store.Everywhere, "Is shop/main affected by CVE-2026-10001, and which version fixes it?", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("answer: %s\ncitations %v, rejected %v, ungrounded %v, missing %q, %+v",
		a.Answer, a.Citations, a.Rejected, a.Ungrounded, a.Missing, a.Usage)
	if a.Answer == "" || len(a.Citations) == 0 || len(a.Rejected) > 0 {
		t.Errorf("the answer cites %v and %v that is no evidence", a.Citations, a.Rejected)
	}
}

// A vulnerability asked about by its nickname is found by its identifiers, and a repository
// named brings the threats affecting it; the explanation says which.
func TestNicknamesAndRepositoriesAreLookedUp(t *testing.T) {
	s, _, _ := seeded(t)
	e := &Engine{Store: s}
	if names, ids := nicknamed("Is Log4Shell, or the XZ backdoor, here?"); strings.Join(names, " ") != "log4shell xz backdoor" ||
		strings.Join(ids, " ") != "CVE-2021-44228 CVE-2024-3094" {
		t.Errorf("nicknames = %v %v", names, ids)
	}
	if names, _ := nicknamed("a poodleish word and terrapins"); len(names) != 0 {
		t.Errorf("nicknames found inside words: %v", names)
	}
	a, err := e.Ask(context.Background(), store.Everywhere, "What affects shop?", "")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(a.Context.Threats, "CVE-2026-10001") || !strings.Contains(strings.Join(a.Explanation.Queries, " "), "repositories [shop]") {
		t.Errorf("by repository: threats %v, queries %v", a.Context.Threats, a.Explanation.Queries)
	}
	a, _ = e.Ask(context.Background(), store.Everywhere, "Are we affected by Heartbleed?", "")
	if len(a.Context.Threats) != 0 || !strings.Contains(strings.Join(a.Explanation.Queries, " "), "nicknames [heartbleed]") {
		t.Errorf("Heartbleed: threats %v, queries %v", a.Context.Threats, a.Explanation.Queries)
	}
}

// A question is answered from what the asker's projects hold: another project's threat,
// branch and packages are not retrieved, even named outright, nor sent to the model.
func TestAQuestionStaysWithinItsProjects(t *testing.T) {
	s, _, _ := seeded(t)
	acme, err := s.AddProject("acme", "Acme", "owner")
	if err != nil {
		t.Fatal(err)
	}
	repo, _ := s.EnsureRepository(acme.ID, "secret-app", "https://git.example.org/secret-app")
	s.AddBranch(repo, "main", nil)
	b, _ := s.FindBranch("secret-app", "main")
	check, _ := s.QueueCheck(b.ID, store.TriggerSchedule)
	if err := s.CompleteCheck(check, store.Result{Findings: []store.Finding{{OSVID: "CVE-2026-30000",
		Ecosystem: "npm", Package: "secretlib", Version: "1.0.0", Severity: store.SeverityCritical,
		Summary: "Remote code execution in secretlib"}},
		Packages: []store.Package{{Ecosystem: "npm", Name: "secretlib", Version: "1.0.0"}}}); err != nil {
		t.Fatal(err)
	}
	m := &model{text: `{"answer": "Nothing.", "citations": [], "missing": "none"}`}
	e := &Engine{Store: s, Model: m, Semantic: &likeness{hits: []store.Hit{{Kind: "threat", Ref: "CVE-2026-30000", Score: 0.99}}}}
	a, err := e.Ask(context.Background(), store.Within(store.Unassigned),
		"Is secretlib affected by CVE-2026-30000 in secret-app?", "CVE-2026-30000")
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range a.Context.Items {
		if strings.Contains(it.Text, "secret") || strings.Contains(it.Text, "CVE-2026-30000") {
			t.Errorf("another project's evidence retrieved: %+v", it)
		}
	}
	for _, r := range m.asked {
		// The question names the app itself; what the server knows of it is the summary.
		if strings.Contains(r.User, "Remote code execution") {
			t.Errorf("another project's evidence sent to the model: %s", r.User)
		}
	}
	// The project holding it is answered from it.
	a, err = e.Ask(context.Background(), store.Within(acme.ID), "Is secretlib affected by CVE-2026-30000?", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(a.Context.Items) == 0 || !strings.Contains(a.Context.Items[0].Text, "secretlib") {
		t.Errorf("acme's own question = %+v", a.Context.Items)
	}
}

// unsetModel stands in for a model the settings have not set.
type unsetModel struct{ model }

func (*unsetModel) Ready() bool { return false }

func TestAQuestionWithoutAModelIsAnsweredWithItsEvidence(t *testing.T) {
	s, _, _ := seeded(t)
	m := &unsetModel{model{text: `{"answer": "x", "citations": [], "missing": ""}`}}
	e := &Engine{Store: s, Model: m, Semantic: unsetSearch{}}
	a, err := e.Ask(context.Background(), store.Everywhere, "lodash CVE-2026-10001", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(m.asked) != 0 || a.Answer != "" || len(a.Context.Items) == 0 {
		t.Errorf("asked %d times, answer %q, %d items", len(m.asked), a.Answer, len(a.Context.Items))
	}
	for _, want := range []string{"no model is set for answering questions", "no embedding model is set"} {
		if !slices.ContainsFunc(a.Explanation.Missing, func(s string) bool { return strings.Contains(s, want) }) {
			t.Errorf("missing = %q; want it to say %q", a.Explanation.Missing, want)
		}
	}
}

// unsetSearch is a search by meaning without an embedding model.
type unsetSearch struct{}

func (unsetSearch) Search(context.Context, string, []string, int) ([]store.Hit, error) {
	return nil, embed.ErrNoModel
}
