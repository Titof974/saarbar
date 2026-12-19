package mcp

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/canarytech-io/saarbar/internal/httpapi"
	"github.com/canarytech-io/saarbar/internal/rag"
	"github.com/canarytech-io/saarbar/internal/scheduler"
	"github.com/canarytech-io/saarbar/internal/store"
)

const token = "s3cret"

type requestFunc func(ctx context.Context, b store.Branch, commit, pullRequest string) (int64, bool, error)

func (f requestFunc) Request(ctx context.Context, b store.Branch, commit, pullRequest string) (int64, bool, error) {
	return f(ctx, b, commit, pullRequest)
}

type noTrigger struct{}

func (noTrigger) Trigger(store.Branch) (int64, error) { return 0, nil }

func (noTrigger) Follow(store.Branch, string, string, string) (int64, error) { return 0, nil }

var vulnerable = []store.Finding{
	{OSVID: "GO-2026-0001", Ecosystem: "Go", Package: "example.org/lib", Version: "1.0.0",
		FixedVersion: "1.0.1", Severity: store.SeverityHigh, SourcePath: "go.mod"},
	{OSVID: "GO-2026-0002", Ecosystem: "Go", Package: "example.org/old", Version: "0.1.0",
		Severity: store.SeverityLow, SourcePath: "go.mod", Ignored: true, IgnoreReason: "unused"},
}

// complete records a finished check of a branch at a commit.
func complete(t *testing.T, s *store.Store, b store.Branch, commit string, findings ...store.Finding) int64 {
	t.Helper()
	id, err := s.QueueCheck(b.ID, store.TriggerRequest)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CompleteCheck(id, store.Result{Revision: commit, Findings: findings}); err != nil {
		t.Fatal(err)
	}
	return id
}

// setup runs a saarbar server holding one repository with a checked main branch, and
// connects an MCP client to the tools that read it.
func setup(t *testing.T, rq httpapi.Requester) (*sdk.ClientSession, *store.Store) {
	t.Helper()
	return setupAsking(t, rq, nil)
}

// setupAsking is setup with a server answering questions with ask.
func setupAsking(t *testing.T, rq httpapi.Requester, ask httpapi.Asker) (*sdk.ClientSession, *store.Store) {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	id, err := s.EnsureRepository(store.Unassigned, "widgets", "git@github.com:acme/widgets.git")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddBranch(id, "main", nil); err != nil {
		t.Fatal(err)
	}
	b, err := s.FindBranch("widgets", "main")
	if err != nil {
		t.Fatal(err)
	}
	complete(t, s, b, "0123456789abcdef", vulnerable...)

	api := &httpapi.Server{
		Store:         s,
		Trigger:       noTrigger{},
		Requester:     rq,
		Ask:           ask,
		Token:         token,
		DefaultPeriod: time.Hour,
		RequestWait:   time.Minute,
		Log:           slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	ts := httptest.NewServer(api.Handler())
	t.Cleanup(ts.Close)

	pollInterval = 10 * time.Millisecond
	server := NewServer(&Client{URL: ts.URL, Token: token, HTTP: http.DefaultClient})
	st, ct := sdk.NewInMemoryTransports()
	ctx := context.Background()
	if _, err := server.Connect(ctx, st, nil); err != nil {
		t.Fatal(err)
	}
	session, err := sdk.NewClient(&sdk.Implementation{Name: "test"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { session.Close() })
	return session, s
}

// call calls a tool and returns its result, or the text of the error it reports.
func call(t *testing.T, session *sdk.ClientSession, tool string, args map[string]string) (Result, string) {
	t.Helper()
	res, err := session.CallTool(context.Background(), &sdk.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		t.Fatal(err)
	}
	text := res.Content[0].(*sdk.TextContent).Text
	if res.IsError {
		return Result{}, text
	}
	var r Result
	if err := json.Unmarshal([]byte(text), &r); err != nil {
		t.Fatalf("%s: %v: %s", tool, err, text)
	}
	return r, ""
}

func TestFindingsListsTheSuppressedApart(t *testing.T) {
	session, _ := setup(t, nil)
	// The address is spelled as a clone over HTTPS, not as the server stores it.
	r, failure := call(t, session, "findings",
		map[string]string{"repository": "https://github.com/acme/widgets", "branch": "main"})
	if failure != "" {
		t.Fatal(failure)
	}
	if len(r.Findings) != 1 || r.Findings[0].OSVID != "GO-2026-0001" {
		t.Errorf("findings = %+v, want GO-2026-0001 only", r.Findings)
	}
	if len(r.Ignored) != 1 || r.Ignored[0].OSVID != "GO-2026-0002" || r.Ignored[0].IgnoreReason != "unused" {
		t.Errorf("ignored = %+v, want GO-2026-0002 with its reason", r.Ignored)
	}
	if r.Check.Counts.High != 1 || r.Check.Counts.Ignored != 1 {
		t.Errorf("counts = %+v, want one high and one ignored", r.Check.Counts)
	}
}

func TestFindingsOfAnUnknownBranchListsTheBranches(t *testing.T) {
	session, _ := setup(t, nil)
	_, failure := call(t, session, "findings", map[string]string{"repository": "widgets", "branch": "dev"})
	if !strings.Contains(failure, "404") {
		t.Errorf("error = %q, want the 404 the server answered", failure)
	}
	_, failure = call(t, session, "findings", map[string]string{"repository": "gadgets", "branch": "main"})
	if !strings.Contains(failure, "no repository") {
		t.Errorf("error = %q, want the repository reported unknown", failure)
	}
}

func TestCheckReturnsTheFinishedCheck(t *testing.T) {
	var s *store.Store
	rq := requestFunc(func(_ context.Context, b store.Branch, commit, _ string) (int64, bool, error) {
		return complete(t, s, b, commit), true, nil
	})
	session, s := setup(t, rq)
	r, failure := call(t, session, "check", map[string]string{"repository": "widgets",
		"branch": "saarbar/fix/main-20260930", "commit": "fedcba9876543210"})
	if failure != "" {
		t.Fatal(failure)
	}
	if r.Check.Branch != "saarbar/fix/main-20260930" || *r.Check.Revision != "fedcba9876543210" {
		t.Errorf("check = %+v", r.Check)
	}
	if len(r.Findings) != 0 {
		t.Errorf("findings = %+v, want none", r.Findings)
	}
}

// A check the server stops waiting for, and a check already running on the branch, are
// both read until they finish.
func TestCheckWaitsForTheCheck(t *testing.T) {
	var s *store.Store
	busy := true
	rq := requestFunc(func(_ context.Context, b store.Branch, commit, _ string) (int64, bool, error) {
		id, err := s.QueueCheck(b.ID, store.TriggerRequest)
		if err != nil {
			return 0, false, err
		}
		go func() {
			time.Sleep(50 * time.Millisecond)
			s.CompleteCheck(id, store.Result{Revision: commit, Findings: vulnerable[:1]})
		}()
		if busy {
			busy = false
			return id, false, scheduler.ErrBusy
		}
		return id, false, nil
	})
	session, s := setup(t, rq)
	r, failure := call(t, session, "check",
		map[string]string{"repository": "widgets", "branch": "main", "commit": "fedcba9876543210"})
	if failure != "" {
		t.Fatal(failure)
	}
	if r.Check.Status != store.StatusSucceeded || len(r.Findings) != 1 {
		t.Errorf("result = %+v, want the finished check with its finding", r)
	}
	if busy {
		t.Error("the check the branch was busy with was not followed by a request")
	}
}

func TestPackagesSaysWhereAPackageIsInstalled(t *testing.T) {
	session, s := setup(t, nil)
	b, err := s.FindBranch("widgets", "main")
	if err != nil {
		t.Fatal(err)
	}
	id, _ := s.QueueCheck(b.ID, store.TriggerSchedule)
	if err := s.CompleteCheck(id, store.Result{Revision: "fedcba9876543210", Packages: []store.Package{
		{Ecosystem: "Go", Name: "example.org/lib", Version: "1.0.0", SourcePath: "go.mod"},
		{Ecosystem: "Go", Name: "example.org/libextra", Version: "2.0.0", SourcePath: "go.mod"},
	}}); err != nil {
		t.Fatal(err)
	}
	res, err := session.CallTool(context.Background(), &sdk.CallToolParams{Name: "packages",
		Arguments: map[string]any{"package": "example.org/lib", "contains": true, "fixed": "1.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	text := res.Content[0].(*sdk.TextContent).Text
	if res.IsError {
		t.Fatal(text)
	}
	var inv Inventory
	if err := json.Unmarshal([]byte(text), &inv); err != nil {
		t.Fatalf("%v: %s", err, text)
	}
	// libextra matches the name but lies above the fix.
	if len(inv.Usages) != 1 || inv.Usages[0].Name != "example.org/lib" || inv.Usages[0].CheckID != id {
		t.Errorf("usages = %+v", inv.Usages)
	}
}

func TestAdvisoriesListsTheMatches(t *testing.T) {
	session, s := setup(t, nil)
	b, _ := s.FindBranch("widgets", "main")
	if _, _, err := s.RecordMatch(store.AdvisoryMatch{BranchID: b.ID, Finding: store.Finding{
		OSVID: "GHSA-new", Ecosystem: "Go", Package: "example.org/lib", Version: "1.0.0",
		Severity: store.SeverityHigh}}); err != nil {
		t.Fatal(err)
	}
	res, err := session.CallTool(context.Background(), &sdk.CallToolParams{Name: "advisories",
		Arguments: map[string]any{"repository": "git@github.com:acme/widgets.git", "branch": "main"}})
	if err != nil {
		t.Fatal(err)
	}
	text := res.Content[0].(*sdk.TextContent).Text
	if res.IsError {
		t.Fatal(text)
	}
	var a Advisories
	if err := json.Unmarshal([]byte(text), &a); err != nil {
		t.Fatalf("%v: %s", err, text)
	}
	if len(a.Matches) != 1 || a.Matches[0].OSVID != "GHSA-new" || a.Matches[0].Repository != "widgets" {
		t.Errorf("advisories = %+v", a)
	}
}

// read calls a tool and decodes its result into out, or returns the text of the error it
// reports.
func read(t *testing.T, session *sdk.ClientSession, tool string, args map[string]any, out any) string {
	t.Helper()
	res, err := session.CallTool(context.Background(), &sdk.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		t.Fatal(err)
	}
	text := res.Content[0].(*sdk.TextContent).Text
	if res.IsError {
		return text
	}
	if err := json.Unmarshal([]byte(text), out); err != nil {
		t.Fatalf("%s: %v: %s", tool, err, text)
	}
	return ""
}

func TestThreatReadsOneThreatWhole(t *testing.T) {
	session, s := setup(t, nil)
	b, _ := s.FindBranch("widgets", "main")
	if _, err := s.AddNote(store.Unassigned, []string{"GO-2026-0001"}, "the fix ships with the next release", "ana"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.OpenAlert(b.ID, "GO-2026-0001", []string{"GO-2026-0001"}, store.SeverityHigh, "", "HIGH", ""); err != nil {
		t.Fatal(err)
	}
	var d httpapi.ThreatDetail
	if failure := read(t, session, "threat", map[string]any{"name": " go-2026-0001 "}, &d); failure != "" {
		t.Fatal(failure)
	}
	if d.ID != "GO-2026-0001" || len(d.Branches) != 1 || d.Branches[0].Repository != "widgets" {
		t.Errorf("threat = %+v", d.Threat)
	}
	if len(d.Notes) != 1 || len(d.Alerts) != 1 || d.Policy == "" {
		t.Errorf("notes %+v, alerts %+v, policy %q", d.Notes, d.Alerts, d.Policy)
	}
	if failure := read(t, session, "threat", map[string]any{"name": "CVE-1999-0001"}, &d); !strings.Contains(failure, "404") {
		t.Errorf("an unknown threat = %q, want the 404 the server answered", failure)
	}
}

// asker answers every question with the evidence it was given, citing it.
type asker struct{ question, focus string }

func (a *asker) Ask(_ context.Context, _ store.Scope, question, focus string) (rag.Answer, error) {
	a.question, a.focus = question, focus
	return rag.Answer{QueryID: "q1", Question: question, Answer: "It is affected [E1].", Citations: []string{"E1"},
		Model: "test", Prompt: "the whole prompt"}, nil
}

func TestAskAnswersFromTheServersEvidence(t *testing.T) {
	session, _ := setup(t, nil)
	var a rag.Answer
	if failure := read(t, session, "ask", map[string]any{"question": "Are we exposed?"}, &a); !strings.Contains(failure, "not answered here") {
		t.Errorf("a server without a model = %q", failure)
	}

	ask := &asker{}
	session, _ = setupAsking(t, nil, ask)
	if failure := read(t, session, "ask", map[string]any{"question": "Is widgets affected?", "threat": "GO-2026-0001"}, &a); failure != "" {
		t.Fatal(failure)
	}
	if ask.question != "Is widgets affected?" || ask.focus != "GO-2026-0001" {
		t.Errorf("the server was asked %q about %q", ask.question, ask.focus)
	}
	if a.Answer != "It is affected [E1]." || len(a.Citations) != 1 || a.Prompt != "" {
		t.Errorf("answer = %+v, want it cited and without the prompt", a)
	}
	if failure := read(t, session, "ask", map[string]any{"question": "  "}, &a); !strings.Contains(failure, "400") {
		t.Errorf("an empty question = %q", failure)
	}
}

func TestAlertsListsTheAlertsOfABranch(t *testing.T) {
	session, s := setup(t, nil)
	b, _ := s.FindBranch("widgets", "main")
	for _, name := range []string{"GO-2026-0001", "GO-2026-0003"} {
		if _, err := s.OpenAlert(b.ID, name, []string{name}, store.SeverityHigh, "", "HIGH", ""); err != nil {
			t.Fatal(err)
		}
	}
	all, _ := s.Alerts(store.Everywhere, store.AlertQuery{})
	if _, err := s.SetAlert(all[0].ID, store.AlertAcknowledged, "ana", "on it"); err != nil {
		t.Fatal(err)
	}
	var a Alerts
	if failure := read(t, session, "alerts", map[string]any{"repository": "git@github.com:acme/widgets.git", "branch": "main"}, &a); failure != "" {
		t.Fatal(failure)
	}
	if len(a.Alerts) != 2 {
		t.Errorf("alerts = %+v, want two", a.Alerts)
	}
	if failure := read(t, session, "alerts", map[string]any{"state": "open"}, &a); failure != "" {
		t.Fatal(failure)
	}
	if len(a.Alerts) != 1 || a.Alerts[0].State != store.AlertOpen || a.Alerts[0].Threat == all[0].Threat {
		t.Errorf("open alerts = %+v", a.Alerts)
	}
	if failure := read(t, session, "alerts", map[string]any{"state": "snoozed"}, &a); !strings.Contains(failure, "400") {
		t.Errorf("an unknown state = %q", failure)
	}
}

// The tools are listed as a client is told them, the required parameters first.
func TestToolsAreListedWithTheirParameters(t *testing.T) {
	tools := Tools()
	byName := map[string]httpapi.MCPTool{}
	for _, tool := range tools {
		byName[tool.Name] = tool
	}
	for _, name := range []string{"findings", "check", "packages", "threats", "threat", "ask", "alerts", "advisories", "articles"} {
		if byName[name].Description == "" {
			t.Errorf("%s is not listed, or says nothing", name)
		}
	}
	if !byName["findings"].ReadOnly || byName["check"].ReadOnly {
		t.Error("findings should read only, and check should not")
	}
	check := byName["check"].Params
	if len(check) != 4 || check[0].Name != "branch" || !check[0].Required ||
		check[3].Name != "pull_request_url" || check[3].Required || check[3].Description == "" {
		t.Errorf("check's parameters = %+v", check)
	}
}

// Every tool tells a client all four hints, false ones included, as the client receives
// them: one left out is read at the protocol's default, and some directories refuse a tool
// that leaves any out.  The tools that read say so; check and ask act, reach beyond the
// server, and are not repeated without effect.
func TestEveryToolSaysAllFourHints(t *testing.T) {
	ctx := context.Background()
	st, ct := sdk.NewInMemoryTransports()
	server, err := NewServer(&Client{}).Connect(ctx, st, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	session, err := sdk.NewClient(&sdk.Implementation{Name: "test"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	listed, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	reads := map[string]bool{"readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false}
	acts := map[string]bool{"readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": true}
	want := map[string]map[string]bool{"check": acts, "ask": acts}
	for _, name := range []string{"findings", "packages", "threats", "threat", "alerts", "advisories", "articles"} {
		want[name] = reads
	}
	if len(listed.Tools) != len(want) {
		t.Errorf("%d tools listed, want %d", len(listed.Tools), len(want))
	}
	for _, tool := range listed.Tools {
		raw, err := json.Marshal(tool.Annotations)
		if err != nil {
			t.Fatal(err)
		}
		var hints map[string]any
		if err := json.Unmarshal(raw, &hints); err != nil {
			t.Fatal(err)
		}
		for hint, value := range want[tool.Name] {
			if got, ok := hints[hint].(bool); !ok || got != value {
				t.Errorf("%s: %s = %v, want %v", tool.Name, hint, hints[hint], value)
			}
		}
	}
}

// The command says what it lacks rather than start: the server's address, or a command line
// it takes nothing from.
func TestTheCommandSaysWhatItLacks(t *testing.T) {
	t.Setenv("SAARBAR_URL", "")
	for want, args := range map[string][]string{"SAARBAR_URL is not set": nil, "unexpected argument": {"findings"}} {
		if err := Run(context.Background(), args); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("Run(%q) = %v, want %q", args, err, want)
		}
	}
}
