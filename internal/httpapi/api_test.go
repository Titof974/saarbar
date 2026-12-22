package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/logging"
	"github.com/canarytech-io/saarbar/internal/scheduler"
	"github.com/canarytech-io/saarbar/internal/store"
)

type trigger struct {
	calls int
	busy  bool
	// following has Follow answer that a check runs, which the one asked for follows.
	following bool
	// What Follow was last asked for.
	branch                    store.Branch
	kind, commit, pullRequest string
}

func (tr *trigger) Trigger(b store.Branch) (int64, error) {
	tr.calls++
	if tr.busy {
		return 7, scheduler.ErrBusy
	}
	return 42, nil
}

func (tr *trigger) Follow(b store.Branch, kind, commit, pullRequest string) (int64, error) {
	tr.branch, tr.kind, tr.commit, tr.pullRequest = b, kind, commit, pullRequest
	if tr.following {
		tr.calls++
		return 7, scheduler.ErrFollows
	}
	return tr.Trigger(b)
}

const token = "s3cret"

// pipelineToken is an integration's that uploads SBOMs, as a pipeline does.
const pipelineToken = "example-pipeline-token-of-32-chars"

// seed records a repository and its branches the way the dashboard does.
func seed(t *testing.T, s *store.Store, name, url string, branches ...string) {
	t.Helper()
	id, err := s.EnsureRepository(store.Unassigned, name, url)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range branches {
		if _, err := s.AddBranch(id, b, nil); err != nil {
			t.Fatal(err)
		}
	}
}

func setup(t *testing.T) (*httptest.Server, *store.Store, *trigger) {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	seed(t, s, "acme-api", "https://git.example.org/acme/api", "main")
	seed(t, s, "multi", "https://git.example.org/acme/multi", "main", "dev")
	tr := &trigger{}
	srv := &Server{Store: s, Trigger: tr, Token: token, DefaultPeriod: time.Hour,
		Timezone: "Europe/Paris", Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, s, tr
}

func do(t *testing.T, ts *httptest.Server, method, path string) (*http.Response, map[string]any) {
	t.Helper()
	req, err := http.NewRequest(method, ts.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	// Redirects would follow the token-to-cookie exchange; each response is checked here.
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { res.Body.Close() })
	body, _ := io.ReadAll(res.Body)
	var decoded map[string]any
	if strings.HasPrefix(res.Header.Get("Content-Type"), "application/json") {
		if err := json.Unmarshal(body, &decoded); err != nil {
			t.Fatalf("%s %s: body is not JSON: %s", method, path, body)
		}
	} else {
		decoded = map[string]any{"_html": string(body)}
	}
	return res, decoded
}

func complete(t *testing.T, s *store.Store, b store.Branch, findings ...store.Finding) int64 {
	t.Helper()
	id, err := s.QueueCheck(b.ID, store.TriggerSchedule)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CompleteCheck(id, store.Result{Revision: "0123456789abcdef",
		ScannerVersion: "2.5.1", Findings: findings}); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestAuth(t *testing.T) {
	ts, _, _ := setup(t)

	res, err := http.Get(ts.URL + "/v1/vulns")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Errorf("no token = %d, want 401", res.StatusCode)
	}
	if res.Header.Get("WWW-Authenticate") == "" {
		t.Error("401 without a WWW-Authenticate header")
	}

	req, _ := http.NewRequest("GET", ts.URL+"/v1/vulns", nil)
	req.Header.Set("Authorization", "Bearer wrong")
	res, _ = http.DefaultClient.Do(req)
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Errorf("wrong token = %d, want 401", res.StatusCode)
	}

	// The liveness probe stays open, and names the build.
	res, err = http.Get(ts.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Errorf("healthz = %d, want 200", res.StatusCode)
	}
	var health map[string]any
	if err := json.NewDecoder(res.Body).Decode(&health); err != nil {
		t.Fatal(err)
	}
	if health["status"] != "ok" || health["version"] != logging.Version {
		t.Errorf("healthz = %v, want the status and the build version", health)
	}
}

func TestAuthByQueryStoresCookie(t *testing.T) {
	ts, _, _ := setup(t)
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	res, err := client.Get(ts.URL + "/dashboard?token=" + token)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusFound {
		t.Fatalf("token in the query = %d, want a redirect", res.StatusCode)
	}
	if loc := res.Header.Get("Location"); strings.Contains(loc, "token") {
		t.Errorf("redirected to %q, want the token dropped", loc)
	}
	var cookie *http.Cookie
	for _, c := range res.Cookies() {
		if strings.HasPrefix(c.Name, cookiePrefix) {
			cookie = c
		}
	}
	if cookie == nil || cookie.Value != token {
		t.Fatalf("cookie = %+v", cookie)
	}
	if !cookie.HttpOnly {
		t.Error("the token cookie is readable by scripts")
	}

	// The cookie alone now reaches the API, which is how the dashboard's fetch calls work.
	req, _ := http.NewRequest("GET", ts.URL+"/v1/vulns", nil)
	req.AddCookie(cookie)
	res, _ = client.Do(req)
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Errorf("cookie-authenticated request = %d, want 200", res.StatusCode)
	}
}

func TestDisableAndEnableABranch(t *testing.T) {
	ts, s, tr := setup(t)
	b := mustBranch(t, s, "acme-api", "main")
	complete(t, s, b)

	res, body := do(t, ts, "POST", "/v1/vulns/acme-api/main/disable")
	if res.StatusCode != http.StatusOK || body["disabled"] != true {
		t.Fatalf("disabling = %d %v", res.StatusCode, body)
	}
	// It keeps its place in the listing, which is what offers to resume it, and it keeps
	// the history recorded against it.
	if !mustBranch(t, s, "acme-api", "main").Disabled {
		t.Error("the branch is not disabled")
	}
	if checks, _ := s.ListChecks(b.ID, "", 10); len(checks) != 1 {
		t.Errorf("checks after disabling = %d, want the history kept", len(checks))
	}
	_, page := do(t, ts, "GET", "/dashboard")
	if !strings.Contains(page["_html"].(string), ">Enable<") {
		t.Error("a disabled branch does not offer to be enabled")
	}

	// Nothing checks it while it is disabled, whoever asks.
	if res, _ := do(t, ts, "POST", "/v1/vulns/acme-api/main/check"); res.StatusCode != http.StatusConflict {
		t.Errorf("checking a disabled branch = %d, want 409", res.StatusCode)
	}
	if tr.calls != 0 {
		t.Errorf("the trigger was called %d times for a disabled branch", tr.calls)
	}

	res, body = do(t, ts, "POST", "/v1/vulns/acme-api/main/enable")
	if res.StatusCode != http.StatusOK || body["disabled"] != false {
		t.Fatalf("enabling = %d %v", res.StatusCode, body)
	}
	if res, _ := do(t, ts, "POST", "/v1/vulns/acme-api/main/check"); res.StatusCode != http.StatusAccepted {
		t.Errorf("checking an enabled branch = %d, want 202", res.StatusCode)
	}
}

// TestDeleteRemovesTheCheckout covers what outlives the rows: the working copy on disk,
// which goes with the branch, and with the repository when its last branch goes.
func TestDeleteRemovesTheCheckout(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	seed(t, s, "multi", "https://git.example.org/acme/multi", "main", "dev")
	workdir := t.TempDir()
	srv := &Server{Store: s, Trigger: &trigger{}, Token: token, DefaultPeriod: time.Hour,
		Workdir: workdir, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	for _, dir := range []string{"multi/dev", "multi/main"} {
		if err := os.MkdirAll(filepath.Join(workdir, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	if res, _ := do(t, ts, "DELETE", "/v1/vulns/multi/dev"); res.StatusCode != http.StatusOK {
		t.Fatalf("deleting = %d", res.StatusCode)
	}
	if _, err := os.Stat(filepath.Join(workdir, "multi", "dev")); !os.IsNotExist(err) {
		t.Errorf("the checkout of the deleted branch is still there: %v", err)
	}
	if _, err := os.Stat(filepath.Join(workdir, "multi", "main")); err != nil {
		t.Errorf("the sibling's checkout went with it: %v", err)
	}

	// The repository's directory goes with its last branch.
	if res, _ := do(t, ts, "DELETE", "/v1/vulns/multi/main"); res.StatusCode != http.StatusOK {
		t.Fatalf("deleting the last branch = %d", res.StatusCode)
	}
	if _, err := os.Stat(filepath.Join(workdir, "multi")); !os.IsNotExist(err) {
		t.Errorf("the repository's checkouts outlived its last branch: %v", err)
	}
}

func TestDeleteABranchAndItsHistory(t *testing.T) {
	ts, s, _ := setup(t)
	b := mustBranch(t, s, "multi", "dev")
	complete(t, s, b, store.Finding{OSVID: "GHSA-1", Ecosystem: "npm", Package: "lodash",
		Version: "1", Severity: store.SeverityCritical})
	address := mustBranch(t, s, "multi", "main").RepoURL

	if res, _ := do(t, ts, "DELETE", "/v1/vulns/multi/dev"); res.StatusCode != http.StatusOK {
		t.Fatalf("deleting = %d", res.StatusCode)
	}
	if _, err := s.FindBranch("multi", "dev"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("the branch is still stored: %v", err)
	}
	if checks, _ := s.ListChecks(b.ID, "", 10); len(checks) != 0 {
		t.Errorf("checks after deleting = %d, want none", len(checks))
	}
	// The repository stays while another of its branches does.
	if _, err := s.FindBranch("multi", "main"); err != nil {
		t.Errorf("the sibling branch went with it: %v", err)
	}
	if res, _ := do(t, ts, "DELETE", "/v1/vulns/multi/nope"); res.StatusCode != http.StatusNotFound {
		t.Errorf("deleting an unknown branch = %d, want 404", res.StatusCode)
	}

	// The repository goes with its last branch.
	if res, _ := do(t, ts, "DELETE", "/v1/vulns/multi/main"); res.StatusCode != http.StatusOK {
		t.Fatalf("deleting the last branch = %d", res.StatusCode)
	}
	if _, _, err := s.RepositoryByAddress(address); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("the repository outlived its last branch: %v", err)
	}
}

func TestTriggerCheck(t *testing.T) {
	ts, _, tr := setup(t)

	res, body := do(t, ts, "POST", "/v1/vulns/acme-api/main/check")
	if res.StatusCode != http.StatusAccepted {
		t.Fatalf("= %d, want 202", res.StatusCode)
	}
	if body["check_id"] != float64(42) || body["branch"] != "main" {
		t.Errorf("body = %v", body)
	}

	// Every route names a branch, so omitting it reaches no route, whether the repository
	// has one branch or several.  The answer names the branches rather than leaving the
	// caller to guess.
	for _, repository := range []string{"acme-api", "multi"} {
		res, body := do(t, ts, "POST", "/v1/vulns/"+repository+"/check")
		if res.StatusCode != http.StatusNotFound {
			t.Fatalf("%s without a branch = %d, want 404", repository, res.StatusCode)
		}
		if branches, _ := body["branches"].([]any); len(branches) == 0 {
			t.Errorf("%s body = %v, want it to name the branches", repository, body)
		}
		if err, _ := body["error"].(string); !strings.Contains(err, "name the branch") {
			t.Errorf("%s error = %q", repository, err)
		}
	}
	if tr.calls != 1 {
		t.Errorf("trigger called %d times, want only the branch-qualified one", tr.calls)
	}

	if res, _ := do(t, ts, "POST", "/v1/vulns/nope/main/check"); res.StatusCode != http.StatusNotFound {
		t.Errorf("unknown repository = %d, want 404", res.StatusCode)
	}

	tr.busy = true
	res, body = do(t, ts, "POST", "/v1/vulns/acme-api/main/check")
	if res.StatusCode != http.StatusConflict {
		t.Fatalf("busy trigger = %d, want 409", res.StatusCode)
	}
	if body["check_id"] != float64(7) {
		t.Errorf("busy body = %v, want the in-progress check named", body)
	}
}

func TestListPages(t *testing.T) {
	ts, s, _ := setup(t)
	b, _ := s.FindBranch("acme-api", "main")
	base := time.Now().UTC().Add(-10 * time.Hour)
	for i := range 5 {
		id := complete(t, s, b)
		s.DB().Exec(`UPDATE check_run SET queued_at = ? WHERE id = ?`,
			store.Stamp(base.Add(time.Duration(i)*time.Hour)), id)
	}

	res, body := do(t, ts, "GET", "/v1/vulns/acme-api/main/checks?limit=2")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("= %d", res.StatusCode)
	}
	checks, _ := body["checks"].([]any)
	if len(checks) != 2 {
		t.Fatalf("page = %d checks, want 2", len(checks))
	}
	before, _ := body["next_before"].(string)
	if before == "" {
		t.Fatal("a full page carries no next_before")
	}

	_, body = do(t, ts, "GET", "/v1/vulns/acme-api/main/checks?limit=2&before="+before)
	checks, _ = body["checks"].([]any)
	if len(checks) != 2 {
		t.Errorf("second page = %d checks", len(checks))
	}

	// The last, partial page ends the paging.
	_, body = do(t, ts, "GET", "/v1/vulns/acme-api/main/checks?limit=10")
	if _, ok := body["next_before"]; ok {
		t.Error("a partial page carries next_before")
	}

	if res, _ := do(t, ts, "GET", "/v1/vulns/acme-api/main/checks?limit=0"); res.StatusCode != http.StatusBadRequest {
		t.Errorf("limit=0 = %d, want 400", res.StatusCode)
	}
	if res, _ := do(t, ts, "GET", "/v1/vulns/acme-api/main/checks?limit=x"); res.StatusCode != http.StatusBadRequest {
		t.Errorf("limit=x = %d, want 400", res.StatusCode)
	}
}

func TestCheckResult(t *testing.T) {
	ts, s, _ := setup(t)
	b, _ := s.FindBranch("acme-api", "main")
	first := complete(t, s, b, store.Finding{OSVID: "GHSA-1", Ecosystem: "npm",
		Package: "lodash", Version: "4.17.15", Severity: store.SeverityHigh})
	latest := complete(t, s, b,
		store.Finding{OSVID: "GHSA-1", Ecosystem: "npm", Package: "lodash",
			Version: "4.17.15", Severity: store.SeverityHigh},
		store.Finding{OSVID: "RUSTSEC-1", Ecosystem: "crates.io", Package: "time",
			Version: "0.1.44", Severity: store.SeverityCritical})

	_, body := do(t, ts, "GET", "/v1/vulns/acme-api/main/checks/latest")
	check, _ := body["check"].(map[string]any)
	if check["id"] != float64(latest) {
		t.Errorf("latest = %v, want %d", check["id"], latest)
	}
	if findings, _ := body["findings"].([]any); len(findings) != 2 {
		t.Errorf("findings = %d, want 2", len(findings))
	}
	ecosystems, _ := body["ecosystems"].([]any)
	if len(ecosystems) != 2 || ecosystems[0] != "crates.io" {
		t.Errorf("ecosystems = %v", ecosystems)
	}

	_, body = do(t, ts, "GET", "/v1/vulns/acme-api/main/checks/latest?ecosystem=npm")
	if findings, _ := body["findings"].([]any); len(findings) != 1 {
		t.Errorf("npm findings = %v", body["findings"])
	}

	_, body = do(t, ts, "GET", "/v1/vulns/acme-api/main/checks/"+itoa(first))
	check, _ = body["check"].(map[string]any)
	if check["id"] != float64(first) {
		t.Errorf("check by id = %v", check["id"])
	}

	if res, _ := do(t, ts, "GET", "/v1/vulns/acme-api/main/checks/9999"); res.StatusCode != http.StatusNotFound {
		t.Errorf("unknown id = %d, want 404", res.StatusCode)
	}
	if res, _ := do(t, ts, "GET", "/v1/vulns/acme-api/main/checks/abc"); res.StatusCode != http.StatusNotFound {
		t.Errorf("non-numeric id = %d, want 404", res.StatusCode)
	}
	// A check of another branch is not reachable through this one.
	if res, _ := do(t, ts, "GET", "/v1/vulns/multi/dev/checks/"+itoa(first)); res.StatusCode != http.StatusNotFound {
		t.Errorf("cross-branch id = %d, want 404", res.StatusCode)
	}
	// A branch that was never checked has no latest.
	if res, _ := do(t, ts, "GET", "/v1/vulns/multi/dev/checks/latest"); res.StatusCode != http.StatusNotFound {
		t.Errorf("latest without a check = %d, want 404", res.StatusCode)
	}
}

func TestSummaries(t *testing.T) {
	ts, s, _ := setup(t)
	b, _ := s.FindBranch("acme-api", "main")
	complete(t, s, b, store.Finding{OSVID: "GHSA-1", Ecosystem: "npm", Package: "lodash",
		Version: "1", Severity: store.SeverityCritical})

	_, body := do(t, ts, "GET", "/v1/vulns")
	branches, _ := body["branches"].([]any)
	if len(branches) != 3 {
		t.Fatalf("branches = %d, want 3", len(branches))
	}
	first, _ := branches[0].(map[string]any)
	latest, _ := first["latest"].(map[string]any)
	if latest == nil {
		t.Fatalf("first branch = %v, want its latest check", first)
	}
	counts, _ := latest["counts"].(map[string]any)
	if counts["critical"] != float64(1) {
		t.Errorf("counts = %v", counts)
	}
	// A branch never checked reports no latest rather than a zero one.
	last, _ := branches[2].(map[string]any)
	if _, ok := last["latest"]; ok {
		t.Errorf("unchecked branch = %v, want no latest", last)
	}
}

func TestDashboards(t *testing.T) {
	ts, s, _ := setup(t)
	b, _ := s.FindBranch("acme-api", "main")
	// A branch a request created, which is checked when asked for and not on a period.
	repo, _, err := s.RepositoryByAddress("https://git.example.org/acme/multi")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.EnsureBranch(repo, "pr-7"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.EnsureBranch(repo, "fix/pr-7"); err != nil {
		t.Fatal(err)
	}
	succeeded := complete(t, s, b, store.Finding{OSVID: "GHSA-1", Ecosystem: "npm", Package: "lodash",
		Version: "1", Severity: store.SeverityCritical})
	running, _ := s.QueueCheck(mustBranch(t, s, "multi", "dev").ID, store.TriggerManual)
	if err := s.StartCheck(running); err != nil {
		t.Fatal(err)
	}
	failed, _ := s.QueueCheck(mustBranch(t, s, "multi", "main").ID, store.TriggerSchedule)
	if err := s.FailCheck(failed, errNoBranch{}); err != nil {
		t.Fatal(err)
	}

	res, body := do(t, ts, "GET", "/dashboard")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("= %d", res.StatusCode)
	}
	html := body["_html"].(string)
	for _, want := range []string{"acme-api", "every 1h", "in progress",
		// The cell of a failed check says why in a few words; the message stays in its title.
		`title="no such branch"`, ">failed: no such branch</a>", `class="sev critical"`,
		"/dashboard/acme-api/main#check=",
		// The repository and the branch carry the link, the page it opens being the branch's.
		`href="/dashboard/multi/main"><span class="repository">multi</span> <span class="mono branch-name">/ main</span></a>`,
		// The branch of the running check carries a dot; every row keeps its slot.
		`<span class="dot running"></span><a`, `<span class="dot"></span><a`,
		"Checked",
		// Every row carries the control that asks for a check of its branch.
		`data-repository="acme-api" data-branch="main"`,
		`data-repository="multi" data-branch="dev"`} {
		if !strings.Contains(html, want) {
			t.Errorf("global dashboard is missing %q", want)
		}
	}

	// A branch whose check is running cannot be asked for another, and says so; one that is
	// idle carries the control ready.
	button := func(branch string) string {
		at := strings.Index(html, `data-branch="`+branch+`"`)
		if at < 0 {
			t.Fatalf("no button asking for a check of %s", branch)
		}
		end := strings.Index(html[at:], "</button>")
		if end < 0 {
			t.Fatalf("the button of %s is unterminated", branch)
		}
		return html[at : at+end]
	}
	if !strings.Contains(button("dev"), "disabled") {
		t.Error("the button of a branch with a check running is not disabled")
	}
	if strings.Contains(button("main"), "disabled") {
		t.Error("the button of an idle branch is disabled")
	}

	// The next check of a branch that succeeded is one period past the last one.
	last, err := s.Check(succeeded)
	if err != nil {
		t.Fatal(err)
	}
	queued, err := store.ParseTime(last.QueuedAt)
	if err != nil {
		t.Fatal(err)
	}
	// The date is served in UTC and carried on the element, which is what the browser shows
	// again in the zone the reader chose.
	next := store.Stamp(queued.Add(time.Hour))
	if !strings.Contains(html, `<time datetime="`+next+`">`+next+`</time>`) {
		t.Errorf("the global dashboard does not put the next check at %s", next)
	}
	// A branch a request created is not on a period, so it has no next check.
	if !strings.Contains(html, `<small class="muted">on request</small>`) {
		t.Error("a requested branch is not shown as checked on request")
	}
	// A branch whose name holds a slash is linked as one path segment.
	if !strings.Contains(html, `href="/dashboard/multi/fix%2Fpr-7"`) {
		t.Error("the global dashboard does not escape the slash of a branch name")
	}
	if res, _ := do(t, ts, "GET", "/dashboard/multi/fix%2Fpr-7"); res.StatusCode != http.StatusOK {
		t.Errorf("dashboard of a branch with a slash = %d", res.StatusCode)
	}

	res, body = do(t, ts, "GET", "/dashboard/acme-api/main")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("repository dashboard = %d", res.StatusCode)
	}
	html = body["_html"].(string)
	if !strings.Contains(html, ">"+logging.Version+"<") {
		t.Errorf("the dashboard does not name the build version %q", logging.Version)
	}
	// The zone the dashboard opens on reaches the page, and the reader may take UTC instead.
	for _, want := range []string{`id="timezone"`,
		`<option value="Europe/Paris">Europe/Paris</option>`,
		`<option value="UTC">UTC</option>`, `data-configured-zone="Europe/Paris"`} {
		if !strings.Contains(html, want) {
			t.Errorf("the dashboard is missing %q:\n%s", want, html)
		}
	}
	// Over the timeline, the branch now in one band: its last check's findings and the project
	// it is in, here none.
	for _, want := range []string{`class="branch-band"`, `class="band-findings"`,
		// Its tabs: the findings, the checks and who is told; SBOM and VEX for an SBOM subject only.
		`data-tab="findings" aria-selected="true"`, `data-panel="checks"`, `data-tab="notify"`,
		`<a href="/dashboard?project=unassigned">Unassigned</a>`} {
		if !strings.Contains(html, want) {
			t.Errorf("the branch dashboard is missing %q", want)
		}
	}
	for _, want := range []string{`id="timeline"`, `id="points"`, `id="result"`,
		`{"repository": "acme-api", "branch": "main", "commitBase": "https://git.example.org/acme/api/commit/",
  "fixedVersion": "The first version of a package the advisory says is no longer affected"}`,
		`/static/app.js`} {
		if !strings.Contains(html, want) {
			t.Errorf("repository dashboard is missing %q:\n%s", want, html)
		}
	}

	// The repository-level form resolves the only branch; an ambiguous one is refused.
	if res, _ := do(t, ts, "GET", "/dashboard/acme-api"); res.StatusCode != http.StatusOK {
		t.Errorf("repository dashboard without a branch = %d", res.StatusCode)
	}
	if res, _ := do(t, ts, "GET", "/dashboard/multi"); res.StatusCode != http.StatusConflict {
		t.Errorf("ambiguous repository dashboard = %d, want 409", res.StatusCode)
	}
	if res, _ := do(t, ts, "GET", "/dashboard/nope"); res.StatusCode != http.StatusNotFound {
		t.Errorf("unknown repository dashboard = %d, want 404", res.StatusCode)
	}

	// The assets the dashboard loads are served.
	for _, asset := range []string{"/static/app.css", "/static/app.js"} {
		res, _ := do(t, ts, "GET", asset)
		if res.StatusCode != http.StatusOK {
			t.Errorf("%s = %d", asset, res.StatusCode)
		}
	}
	if res, _ := do(t, ts, "GET", "/"); res.StatusCode != http.StatusFound {
		t.Errorf("root = %d, want a redirect to the global dashboard", res.StatusCode)
	}
}

// A list with no branch says so, in place of the cards.
func TestGlobalDashboardEmpty(t *testing.T) {
	ts, _, _ := setup(t)
	_, body := do(t, ts, "GET", "/dashboard?source=request")
	html := body["_html"].(string)
	if !strings.Contains(html, `<p class="muted">Nothing to show.</p>`) || strings.Contains(html, `class="wrap project-card`) {
		t.Errorf("the empty list does not say so:\n%s", html)
	}
}

type errNoBranch struct{}

func (errNoBranch) Error() string { return "no such branch" }

func mustBranch(t *testing.T, s *store.Store, repository, branch string) store.Branch {
	t.Helper()
	b, err := s.FindBranch(repository, branch)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func TestQueryTokenOverridesAStaleCookie(t *testing.T) {
	ts, _, _ := setup(t)
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	// Cookies are scoped to the host and ignore the port, so another server on the same
	// host can have left one behind.
	req, _ := http.NewRequest("GET", ts.URL+"/dashboard?token="+token, nil)
	req.AddCookie(&http.Cookie{Name: cookieName(req), Value: "stale-from-another-server"})
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusFound {
		t.Fatalf("= %d, want the link to authenticate past the stale cookie", res.StatusCode)
	}
	for _, c := range res.Cookies() {
		if strings.HasPrefix(c.Name, cookiePrefix) && c.Value != token {
			t.Errorf("cookie = %q, want it replaced", c.Value)
		}
	}
}

// A reader moving back along a timeline asks for a check it already holds.  The tag is
// derived from the body, so a check whose result has changed is sent whole.
func TestCheckResultRevalidates(t *testing.T) {
	ts, s, _ := setup(t)
	b, _ := s.FindBranch("acme-api", "main")
	lodash := store.Finding{OSVID: "GHSA-1", Ecosystem: "npm", Package: "lodash",
		Version: "4.17.15", Severity: store.SeverityHigh}
	complete(t, s, b, lodash)

	get := func(tag string) (*http.Response, string) {
		t.Helper()
		req, _ := http.NewRequest("GET", ts.URL+"/v1/vulns/acme-api/main/checks/latest", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		if tag != "" {
			req.Header.Set("If-None-Match", tag)
		}
		res, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		return res, string(body)
	}

	res, body := get("")
	tag := res.Header.Get("ETag")
	if tag == "" {
		t.Fatal("the result carries no entity tag")
	}
	if res.Header.Get("Cache-Control") != "no-cache" {
		t.Errorf("Cache-Control = %q, want the result revalidated", res.Header.Get("Cache-Control"))
	}

	if res, unchanged := get(tag); res.StatusCode != http.StatusNotModified || unchanged != "" {
		t.Errorf("presenting the tag = %d with %d bytes, want 304 and nothing",
			res.StatusCode, len(unchanged))
	}
	if res, _ := get(`"0000000000000000"`); res.StatusCode != http.StatusOK {
		t.Errorf("presenting a stale tag = %d, want the result whole", res.StatusCode)
	}

	// A second check makes the branch's latest a different result under the same address.
	complete(t, s, b, lodash, store.Finding{OSVID: "RUSTSEC-1", Ecosystem: "crates.io",
		Package: "time", Version: "0.1.44", Severity: store.SeverityCritical})
	res, changed := get(tag)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("a changed result answered %d to the old tag, want it sent whole", res.StatusCode)
	}
	if res.Header.Get("ETag") == tag {
		t.Error("a changed result carries the tag of the one before it")
	}
	if changed == body {
		t.Error("the body did not change")
	}
}

func TestCheckResultFlagsNewFindings(t *testing.T) {
	ts, s, _ := setup(t)
	b, _ := s.FindBranch("acme-api", "main")
	lodash := store.Finding{OSVID: "GHSA-1", Ecosystem: "npm", Package: "lodash",
		Version: "4.17.15", Severity: store.SeverityHigh}

	// The first check of a branch is compared against nothing, so its findings carry no
	// answer at all rather than an answer of false.
	first := complete(t, s, b, lodash)
	_, body := do(t, ts, "GET", "/v1/vulns/acme-api/main/checks/"+itoa(first))
	for _, f := range body["findings"].([]any) {
		if _, ok := f.(map[string]any)["new"]; ok {
			t.Errorf("the baseline check answers whether a finding is new: %v", f)
		}
	}

	second := complete(t, s, b, lodash,
		store.Finding{OSVID: "RUSTSEC-1", Ecosystem: "crates.io", Package: "time",
			Version: "0.1.44", Severity: store.SeverityCritical})
	_, body = do(t, ts, "GET", "/v1/vulns/acme-api/main/checks/latest")
	flagged := map[string]any{}
	for _, f := range body["findings"].([]any) {
		m := f.(map[string]any)
		flagged[m["osv_id"].(string)] = m["new"]
	}
	if flagged["RUSTSEC-1"] != true {
		t.Errorf("RUSTSEC-1 new = %v, want true", flagged["RUSTSEC-1"])
	}
	// A carried-over finding answers false, which is not the same as having no answer.
	if flagged["GHSA-1"] != false {
		t.Errorf("GHSA-1 new = %v, want false", flagged["GHSA-1"])
	}
	_ = second

	// The flag survives the ecosystem filter.
	_, body = do(t, ts, "GET", "/v1/vulns/acme-api/main/checks/latest?ecosystem=crates.io")
	findings := body["findings"].([]any)
	if len(findings) != 1 || findings[0].(map[string]any)["new"] != true {
		t.Errorf("filtered findings = %v", findings)
	}
}

func TestCookieIsScopedToThePort(t *testing.T) {
	name := func(host string) string {
		r, _ := http.NewRequest("GET", "http://"+host+"/dashboard", nil)
		r.Host = host
		return cookieName(r)
	}
	// Two servers on one host must not overwrite each other's cookie.
	if a, b := name("localhost:8080"), name("localhost:18080"); a == b {
		t.Errorf("both ports use the cookie %q", a)
	}
	if got := name("localhost:8080"); got != cookiePrefix+"_8080" {
		t.Errorf("cookie = %q", got)
	}
	// A host without a port still yields a usable name.
	if got := name("saarbar.example.org"); got != cookiePrefix {
		t.Errorf("cookie without a port = %q", got)
	}
}

func TestRejectedCookieIsCleared(t *testing.T) {
	ts, _, _ := setup(t)
	req, _ := http.NewRequest("GET", ts.URL+"/v1/vulns", nil)
	req.AddCookie(&http.Cookie{Name: cookieName(req), Value: "no-longer-valid"})
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("= %d, want 401", res.StatusCode)
	}
	var cleared bool
	for _, c := range res.Cookies() {
		if strings.HasPrefix(c.Name, cookiePrefix) && c.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Error("the rejected cookie is not expired, so it is sent again on every request")
	}
}

func TestStaticAssetsAreRevalidated(t *testing.T) {
	ts, _, _ := setup(t)
	for _, asset := range []string{"/static/app.js", "/static/app.css", "/static/graph.js", "/static/paths.js",
		"/static/themes/light-slate.css", "/static/themes/dark-slate.css",
		"/static/themes/light.css", "/static/themes/dark.css", "/static/themes/light-liquid.css",
		"/static/themes/light-skill.css",
		"/static/themes/dark-blue.css",
		"/static/themes/dark-green.css",
		"/static/themes/light-green.css"} {
		res, _ := do(t, ts, "GET", asset)
		tag := res.Header.Get("ETag")
		if tag == "" {
			t.Fatalf("%s carries no entity tag, so a browser keeps the previous copy", asset)
		}
		if res.Header.Get("Cache-Control") != "no-cache" {
			t.Errorf("%s Cache-Control = %q", asset, res.Header.Get("Cache-Control"))
		}

		// An unchanged asset answers the revalidation without its body.
		req, _ := http.NewRequest("GET", ts.URL+asset, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("If-None-Match", tag)
		again, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		again.Body.Close()
		if again.StatusCode != http.StatusNotModified {
			t.Errorf("%s revalidated = %d, want 304", asset, again.StatusCode)
		}
	}
	// The tag follows the content, so two different assets do not share one.
	js, _ := do(t, ts, "GET", "/static/app.js")
	css, _ := do(t, ts, "GET", "/static/app.css")
	if js.Header.Get("ETag") == css.Header.Get("ETag") {
		t.Error("both assets carry the same entity tag")
	}
}

func TestListAndResultRequireTheBranch(t *testing.T) {
	ts, s, _ := setup(t)
	b, _ := s.FindBranch("acme-api", "main")
	complete(t, s, b)

	for _, path := range []string{
		"/v1/vulns/acme-api/checks",
		"/v1/vulns/acme-api/checks/latest",
		"/v1/vulns/multi/checks",
	} {
		res, _ := do(t, ts, "GET", path)
		if res.StatusCode != http.StatusNotFound {
			t.Errorf("%s = %d, want 404", path, res.StatusCode)
		}
	}
	// An unknown repository omitting the branch has no branches to name.
	res, body := do(t, ts, "GET", "/v1/vulns/nope/checks")
	if res.StatusCode != http.StatusNotFound {
		t.Errorf("unknown repository = %d, want 404", res.StatusCode)
	}
	if _, ok := body["branches"]; ok {
		t.Errorf("unknown repository body = %v, want no branch list", body)
	}
	// The branch-qualified forms still work.
	if res, _ := do(t, ts, "GET", "/v1/vulns/acme-api/main/checks"); res.StatusCode != http.StatusOK {
		t.Errorf("branch-qualified list = %d, want 200", res.StatusCode)
	}
}

// requester stands in for the scheduler: it records what it was asked for and, when it
// reports the check finished, leaves one behind for the handler to read.
type requester struct {
	store       *store.Store
	branch      store.Branch
	commit      string
	pullRequest string
	finished    bool
	err         error
	id          int64
	packages    []store.Package
	kernel      *store.KernelScan
	findings    []store.Finding
}

func (rq *requester) Request(_ context.Context, b store.Branch, commit, pullRequest string) (int64, bool, error) {
	rq.branch, rq.commit, rq.pullRequest = b, commit, pullRequest
	if !rq.finished {
		return rq.id, false, rq.err
	}
	id, err := rq.store.QueueCheck(b.ID, store.TriggerRequest)
	if err != nil {
		return 0, false, err
	}
	if pullRequest != "" {
		if err := rq.store.SetPullRequest(id, pullRequest); err != nil {
			return 0, false, err
		}
	}
	if err := rq.store.CompleteCheck(id, store.Result{Revision: commit, Packages: rq.packages, Kernel: rq.kernel,
		Findings: rq.findings}); err != nil {
		return 0, false, err
	}
	return id, true, rq.err
}

func requestServer(t *testing.T, set ...func(*Server)) (*httptest.Server, *store.Store, *requester) {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	seed(t, s, "widgets", "git@github.com:acme/widgets.git", "main")
	rq := &requester{store: s, finished: true}
	srv := &Server{Store: s, Trigger: &trigger{}, Requester: rq, Token: token,
		RequestToken: "ci-token", DefaultPeriod: time.Hour, RequestWait: time.Minute,
		Integrations: []Integration{{Name: "pipeline", Token: pipelineToken,
			Routes: []string{"PUT /v1/vulns/{repository}/{branch}/sbom"}}},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	for _, f := range set {
		f(srv)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, s, rq
}

func postCheck(t *testing.T, ts *httptest.Server, bearer, body string) (*http.Response, map[string]any) {
	t.Helper()
	req, err := http.NewRequest("POST", ts.URL+"/v1/checks", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { res.Body.Close() })
	raw, _ := io.ReadAll(res.Body)
	var decoded map[string]any
	_ = json.Unmarshal(raw, &decoded)
	return res, decoded
}

func TestRequestCreatesTheBranchAndChecksTheCommit(t *testing.T) {
	ts, s, rq := requestServer(t)
	// The repository is named in a spelling the configuration does not use.
	res, _ := postCheck(t, ts, "ci-token", `{"repository":"https://github.com/acme/widgets",
		"branch":"dev--fix-vulns","commit":"7a2142614650091e8820497184e56b994bdfeb29"}`)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("= %d, want 200", res.StatusCode)
	}
	if rq.branch.Name != "dev--fix-vulns" || rq.commit != "7a2142614650091e8820497184e56b994bdfeb29" {
		t.Errorf("checked %+v at %q", rq.branch, rq.commit)
	}
	// The branch it created belongs to the repository already stored and is not scheduled.
	b, err := s.FindBranch("widgets", "dev--fix-vulns")
	if err != nil {
		t.Fatal(err)
	}
	if b.Source != store.SourceRequest {
		t.Errorf("branch source = %q, want %q", b.Source, store.SourceRequest)
	}
}

func TestRequestRejectsWhatItCannotPlace(t *testing.T) {
	ts, _, _ := requestServer(t)
	cases := []struct {
		name, body string
		want       int
	}{
		{"unknown repository", `{"repository":"git@github.com:someone/else.git","branch":"main"}`, 404},
		{"no repository", `{"branch":"main"}`, 400},
		{"no branch", `{"repository":"git@github.com:acme/widgets.git"}`, 400},
		{"commit that is not one", `{"repository":"git@github.com:acme/widgets.git",
			"branch":"main","commit":"not-a-commit"}`, 400},
		{"a field nobody knows", `{"repository":"git@github.com:acme/widgets.git",
			"branch":"main","scan":"here it is"}`, 400},
		{"not json at all", `hello`, 400},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, _ := postCheck(t, ts, "ci-token", tc.body)
			if res.StatusCode != tc.want {
				t.Errorf("= %d, want %d", res.StatusCode, tc.want)
			}
		})
	}
}

func TestRequestCredential(t *testing.T) {
	ts, _, _ := requestServer(t)
	body := `{"repository":"git@github.com:acme/widgets.git","branch":"main"}`

	// The narrow token asks for a check.
	if res, _ := postCheck(t, ts, "ci-token", body); res.StatusCode != http.StatusOK {
		t.Errorf("the request token = %d, want 200", res.StatusCode)
	}
	// The full token may too, being the more privileged.
	if res, _ := postCheck(t, ts, token, body); res.StatusCode != http.StatusOK {
		t.Errorf("the full token = %d, want 200", res.StatusCode)
	}
	// Anything else may not.
	if res, _ := postCheck(t, ts, "wrong", body); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("a wrong token = %d, want 401", res.StatusCode)
	}
	if res, _ := postCheck(t, ts, "", body); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("no token = %d, want 401", res.StatusCode)
	}
	// And it reads nothing: the request token is refused everywhere else.
	req, _ := http.NewRequest("GET", ts.URL+"/v1/vulns", nil)
	req.Header.Set("Authorization", "Bearer ci-token")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Errorf("the request token read the history: %d", res.StatusCode)
	}
}

func TestRequestAnswersWhenTheWaitRunsOut(t *testing.T) {
	ts, _, rq := requestServer(t)
	rq.finished, rq.id = false, 99
	res, body := postCheck(t, ts, "ci-token",
		`{"repository":"git@github.com:acme/widgets.git","branch":"main"}`)
	if res.StatusCode != http.StatusAccepted {
		t.Fatalf("= %d, want 202", res.StatusCode)
	}
	if body["check_id"] != float64(99) || body["status"] != store.StatusRunning {
		t.Errorf("body = %v, want the check to read afterwards", body)
	}
}

func TestSummariesFilterBySource(t *testing.T) {
	ts, s, _ := requestServer(t)
	id, _, err := s.RepositoryByAddress("git@github.com:acme/widgets.git")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.EnsureBranch(id, "pr-42"); err != nil {
		t.Fatal(err)
	}
	count := func(path string) int {
		_, body := do(t, ts, "GET", path)
		branches, _ := body["branches"].([]any)
		return len(branches)
	}
	if n := count("/v1/vulns"); n != 2 {
		t.Errorf("both = %d, want 2", n)
	}
	if n := count("/v1/vulns?source=dashboard"); n != 1 {
		t.Errorf("added = %d, want 1", n)
	}
	if n := count("/v1/vulns?source=request"); n != 1 {
		t.Errorf("requested = %d, want 1", n)
	}
	if res, _ := do(t, ts, "GET", "/v1/vulns?source=nonsense"); res.StatusCode != http.StatusBadRequest {
		t.Errorf("an unknown source = %d, want 400", res.StatusCode)
	}
}

func TestARequestLeavesADisabledBranchAlone(t *testing.T) {
	ts, s, rq := requestServer(t)
	b, err := s.FindBranch("widgets", "main")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetBranchDisabled(b.ID, true); err != nil {
		t.Fatal(err)
	}
	res, _ := postCheck(t, ts, "ci-token", `{"repository":"git@github.com:acme/widgets.git","branch":"main"}`)
	if res.StatusCode != http.StatusConflict {
		t.Errorf("a request for a disabled branch = %d, want 409", res.StatusCode)
	}
	if rq.branch.ID != 0 {
		t.Error("a disabled branch was checked")
	}
	if b, _ := s.FindBranch("widgets", "main"); !b.Disabled {
		t.Error("the request enabled the branch again")
	}
}

func TestRequestRecordsAndReturnsThePullRequest(t *testing.T) {
	ts, _, rq := requestServer(t)
	url := "https://github.com/acme/widgets/pull/42"
	res, body := postCheck(t, ts, "ci-token", `{"repository":"git@github.com:acme/widgets.git",
		"branch":"pr-42","pull_request_url":"`+url+`"}`)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("= %d, want 200", res.StatusCode)
	}
	if rq.pullRequest != url {
		t.Errorf("the requester was given %q", rq.pullRequest)
	}
	check, _ := body["check"].(map[string]any)
	if check["pull_request_url"] != url {
		t.Errorf("the answer carries %v, want the pull request", check["pull_request_url"])
	}
}

func TestRequestRefusesAPullRequestElsewhere(t *testing.T) {
	ts, _, _ := requestServer(t)
	// The dashboard makes a link of this, so it has to lead back to the repository the
	// check is of, and not to a scheme a browser would execute.
	for _, bad := range []string{
		"javascript:alert(1)",
		"data:text/html;base64,PHNjcmlwdD4=",
		"file:///etc/passwd",
		"not a url at all",
		"https://",
		"https://github.com/someone-else/widgets/pull/1", // another repository
		"https://evil.example.org/acme/widgets/pull/1",   // another host
		"https://github.com/acme/widgets-tools/pull/1",   // a name that merely starts the same
		"https://github.com/acme/widgets",                // the repository, not a page of it
	} {
		res, _ := postCheck(t, ts, "ci-token", `{"repository":"git@github.com:acme/widgets.git",
			"branch":"pr-42","pull_request_url":"`+bad+`"}`)
		if res.StatusCode != http.StatusBadRequest {
			t.Errorf("%q = %d, want 400", bad, res.StatusCode)
		}
	}
	// A page of the repository is accepted, however either is spelled.
	for _, good := range []string{
		"https://github.com/acme/widgets/pull/42",
		"https://github.com/acme/widgets/actions/runs/7",
		"https://GitHub.com/Acme/Widgets/pull/42",
	} {
		res, _ := postCheck(t, ts, "ci-token", `{"repository":"git@github.com:acme/widgets.git",
			"branch":"pr-42","pull_request_url":"`+good+`"}`)
		if res.StatusCode != http.StatusOK {
			t.Errorf("%q = %d, want 200", good, res.StatusCode)
		}
	}
	// Absent is fine: the field is optional.
	res, _ := postCheck(t, ts, "ci-token",
		`{"repository":"git@github.com:acme/widgets.git","branch":"pr-42"}`)
	if res.StatusCode != http.StatusOK {
		t.Errorf("without one = %d, want 200", res.StatusCode)
	}
}

// A branch the scheduler checks but has never checked carries the mark the page follows;
// one checked, and one a request created, do not.
func TestGlobalDashboardMarksBranchesAwaitingTheirFirstCheck(t *testing.T) {
	ts, s, _ := setup(t)
	repo, _, err := s.RepositoryByAddress("https://git.example.org/acme/multi")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.EnsureBranch(repo, "pr-7"); err != nil {
		t.Fatal(err)
	}
	complete(t, s, mustBranch(t, s, "multi", "main"))

	_, body := do(t, ts, "GET", "/dashboard")
	html := body["_html"].(string)
	if n := strings.Count(html, "<tr data-pending>"); n != 2 {
		t.Errorf("rows awaiting their first check = %d, want acme-api/main and multi/dev", n)
	}
}

// With Assets set, a change of a template or of a static file shows on the next request,
// and the build identity follows it.
func TestWatchedAssets(t *testing.T) {
	dir := t.TempDir()
	if err := os.CopyFS(dir, embedded); err != nil {
		t.Fatal(err)
	}
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	assets := os.DirFS(dir)
	srv := &Server{Store: s, Trigger: &trigger{}, Token: token, DefaultPeriod: time.Hour,
		Assets: assets, Build: WatchedBuild("exe", assets),
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	_, before := do(t, ts, "GET", "/v1/build")
	layout := filepath.Join(dir, "templates", "layout.html")
	body, err := os.ReadFile(layout)
	if err != nil {
		t.Fatal(err)
	}
	body = []byte(strings.Replace(string(body), "sårbar<small>", "watched<small>", 1))
	if err := os.WriteFile(layout, body, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "static", "app.css"), []byte("watched"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, after := do(t, ts, "GET", "/v1/build")
	if before["build"] == after["build"] {
		t.Error("the build identity does not follow the files")
	}
	if _, page := do(t, ts, "GET", "/dashboard"); !strings.Contains(page["_html"].(string), "watched<small>") {
		t.Errorf("the dashboard is not rendered from the template on disk:\n%s", page["_html"])
	}
	if _, css := do(t, ts, "GET", "/static/app.css"); css["_html"] != "watched" {
		t.Errorf("app.css = %q, want the file on disk", css["_html"])
	}
}
