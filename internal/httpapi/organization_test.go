package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/github"
	"github.com/canarytech-io/saarbar/internal/store"
)

// org is what the tests offer as the organization: two repositories, one of them already
// stored by setup.
type org struct {
	anonymous bool
}

func (org) Name() string { return "acme" }

func (o org) Authenticated() bool { return !o.anonymous }

func (org) Repositories(context.Context) ([]github.Repository, error) {
	return []github.Repository{
		{Name: "acme-api", URL: "https://git.example.org/acme/api"},
		{Name: "widgets", URL: "git@github.com:acme/widgets.git"},
	}, nil
}

func (org) Branches(_ context.Context, repository string) ([]string, error) {
	switch repository {
	case "acme-api":
		return []string{"main", "release"}, nil
	case "widgets":
		return []string{"main", "dev"}, nil
	}
	return nil, fmt.Errorf("no such repository")
}

// orgServer is the test server with the organization given behind it.
func orgServer(t *testing.T, o org) (*httptest.Server, *store.Store) {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	seed(t, s, "acme-api", "https://git.example.org/acme/api", "main")
	srv := &Server{Store: s, Trigger: &trigger{}, Token: token, DefaultPeriod: time.Hour,
		Org: o, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, s
}

// post asks for branches to be added, with the body given.
func post(t *testing.T, ts *httptest.Server, body string) (*http.Response, map[string]any) {
	t.Helper()
	req, err := http.NewRequest("POST", ts.URL+"/v1/branches", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var decoded map[string]any
	if err := json.NewDecoder(res.Body).Decode(&decoded); err != nil {
		t.Fatalf("decoding %s: %v", body, err)
	}
	return res, decoded
}

func TestOrganizationListings(t *testing.T) {
	ts, _, _ := setup(t)
	// Without an organization there is nothing to list and no control that would ask.
	if res, _ := do(t, ts, "GET", "/v1/organization/repositories"); res.StatusCode != http.StatusNotFound {
		t.Errorf("listing without an organization = %d, want 404", res.StatusCode)
	}
	if res, body := do(t, ts, "GET", "/dashboard"); res.StatusCode == http.StatusOK {
		if strings.Contains(body["_html"].(string), `id="adder"`) {
			t.Error("the dashboard offers to add a branch with no organization configured")
		}
	}
}

func TestWarningWithoutGitHubToken(t *testing.T) {
	// The lane across the page, and the same warning inline in the dialog that adds a branch.
	const banner = `class="warning`
	// Without a token the global dashboard shows the warning under its header and in the
	// dialog that adds a branch, and the branch dashboard under its header.
	for _, c := range []struct {
		what   string
		ts     *httptest.Server
		global int
		branch int
	}{
		{"no organization", first(setup(t)), 0, 0},
		{"a token", first(orgServer(t, org{})), 0, 0},
		{"no token", first(orgServer(t, org{anonymous: true})), 2, 1},
	} {
		for page, want := range map[string]int{
			"/dashboard": c.global, "/dashboard/acme-api/main": c.branch} {
			res, body := do(t, c.ts, "GET", page)
			if res.StatusCode != http.StatusOK {
				t.Fatalf("%s with %s = %d", page, c.what, res.StatusCode)
			}
			if got := strings.Count(body["_html"].(string), banner); got != want {
				t.Errorf("%s with %s: warning shown %d times, want %d", page, c.what, got, want)
			}
		}
	}
}

// first is the server of a test setup, the rest of which a test may not need.
func first[T any](v T, _ ...any) T { return v }

// What adding branches answers is what a caller reads: the repository by the organization's
// name, and the branches this request added, in the order given.
func TestAddingBranchesAnswersWhatItAdded(t *testing.T) {
	ts, _ := orgServer(t, org{})
	res, body := post(t, ts, `{"repository":"widgets","branches":["main","dev"]}`)
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("adding = %d: %v", res.StatusCode, body)
	}
	if body["repository"] != "widgets" {
		t.Errorf("repository = %v", body["repository"])
	}
	if added, _ := body["added"].([]any); len(added) != 2 || added[0] != "main" || added[1] != "dev" {
		t.Errorf("added = %v", body["added"])
	}
	// A repository held already is named the same way, and only what is new counts.
	_, body = post(t, ts, `{"repository":"widgets","branches":["main"]}`)
	if added, _ := body["added"].([]any); body["repository"] != "widgets" || added == nil || len(added) != 0 {
		t.Errorf("adding again = %v, want the repository and an empty list", body)
	}
}

func TestAddBranchesFromTheOrganization(t *testing.T) {
	ts, s := orgServer(t, org{})

	_, body := do(t, ts, "GET", "/v1/organization/repositories")
	if repositories, _ := body["repositories"].([]any); len(repositories) != 2 {
		t.Fatalf("repositories = %v", body)
	}
	if body["organization"] != "acme" {
		t.Errorf("organization = %v", body["organization"])
	}
	_, body = do(t, ts, "GET", "/v1/organization/repositories/widgets/branches")
	if branches, _ := body["branches"].([]any); len(branches) != 2 {
		t.Fatalf("branches = %v", body)
	}
	// A repository already stored offers only what is not monitored yet.  It is matched by
	// address, whatever name it is stored under.
	_, body = do(t, ts, "GET", "/v1/organization/repositories/acme-api/branches")
	if branches, _ := body["branches"].([]any); len(branches) != 1 || branches[0] != "release" {
		t.Errorf("branches of a stored repository = %v, want only the one not monitored", body["branches"])
	}
	if res, _ := do(t, ts, "GET", "/v1/organization/repositories/nope/branches"); res.StatusCode != http.StatusNotFound {
		t.Errorf("branches of an unknown repository = %d, want 404", res.StatusCode)
	}

	// A repository the store does not hold is created, at the address the organization
	// gives rather than one a caller names.  The names and the addresses are normalised,
	// and given twice they count once.
	res, body := post(t, ts, `{"repository":"  widgets ","branches":["main"," dev ","main"],
		"notify":["  Sec@Acme.Example.org ","oncall@acme.example.org","","sec@acme.example.org"]}`)
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("adding = %d: %v", res.StatusCode, body)
	}
	if added, _ := body["added"].([]any); len(added) != 2 {
		t.Errorf("added = %v", body["added"])
	}
	b, err := s.FindBranch("widgets", "dev")
	if err != nil {
		t.Fatal(err)
	}
	targets, err := s.Targets(b.ID)
	if err != nil {
		t.Fatal(err)
	}
	want := []store.Target{{Medium: store.MediumEmail, Address: "oncall@acme.example.org"},
		{Medium: store.MediumEmail, Address: "sec@acme.example.org"}}
	if len(targets) != len(want) {
		t.Fatalf("targets of dev = %v, want %v", targets, want)
	}
	for i := range want {
		if targets[i].Medium != want[i].Medium || targets[i].Address != want[i].Address {
			t.Errorf("targets of dev = %v, want %v", targets, want)
		}
	}
	if b.Source != store.SourceDashboard {
		t.Errorf("dev is %q, want %q", b.Source, store.SourceDashboard)
	}
	if b.RepoURL != "git@github.com:acme/widgets.git" {
		t.Errorf("widgets is at %q", b.RepoURL)
	}

	// Adding the same branch again adds nothing, and says so.
	_, body = post(t, ts, `{"repository":"widgets","branches":["main"]}`)
	if added, _ := body["added"].([]any); len(added) != 0 {
		t.Errorf("adding twice = %v, want nothing added", body["added"])
	}
	// And what was added is no longer offered.
	_, body = do(t, ts, "GET", "/v1/organization/repositories/widgets/branches")
	if branches, _ := body["branches"].([]any); len(branches) != 0 {
		t.Errorf("branches after adding them all = %v, want none left", body["branches"])
	}

	// A branch the organization does not hold is refused, whatever a caller asks for, and a
	// name git would not take before the organization is asked.
	if res, _ := post(t, ts, `{"repository":"widgets","branches":["nope"]}`); res.StatusCode != http.StatusNotFound {
		t.Errorf("an unknown branch = %d, want 404", res.StatusCode)
	}
	if res, _ := post(t, ts, `{"repository":"widgets","branches":["../../etc"]}`); res.StatusCode != http.StatusBadRequest {
		t.Errorf("a name git would not take = %d, want 400", res.StatusCode)
	}
	if res, _ := post(t, ts, `{"repository":"elsewhere","branches":["main"]}`); res.StatusCode != http.StatusNotFound {
		t.Errorf("a repository outside the organization = %d, want 404", res.StatusCode)
	}
	if res, _ := post(t, ts, `{"repository":"widgets","branches":[]}`); res.StatusCode != http.StatusBadRequest {
		t.Errorf("no branch named = %d, want 400", res.StatusCode)
	}

	// Webhooks are stored in their canonical form, once each.  A refused one is reported by
	// its position, not by its content.
	res, body = post(t, ts, `{"repository":"acme-api","branches":["release"],
		"google_chat":["`+webhookA+`","","`+webhookA+`"]}`)
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("adding with webhooks = %d: %v", res.StatusCode, body)
	}
	release, err := s.FindBranch("acme-api", "release")
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Targets(release.ID); len(got) != 1 || got[0].Medium != store.MediumGoogleChat ||
		got[0].Address != webhookA {
		t.Errorf("targets of release = %v", got)
	}
	if _, err := s.DeleteBranch(release.ID); err != nil {
		t.Fatal(err)
	}
	res, body = post(t, ts, `{"repository":"acme-api","branches":["release"],
		"google_chat":["`+webhookA+`","http://chat.googleapis.com/v1/spaces/A/messages?key=`+chatKey+`&token=t"]}`)
	if msg, _ := body["error"].(string); res.StatusCode != http.StatusBadRequest ||
		!strings.Contains(msg, "webhook 2") || strings.Contains(msg, chatKey) {
		t.Errorf("an http webhook = %d: %v", res.StatusCode, body)
	}

	// An entry that is not a bare address refuses the whole request.
	for _, a := range []string{`"not an address"`, `"Sec <sec@acme.example.org>"`} {
		res, _ := post(t, ts, `{"repository":"acme-api","branches":["release"],"notify":[`+a+`]}`)
		if res.StatusCode != http.StatusBadRequest {
			t.Errorf("notify %s = %d, want 400", a, res.StatusCode)
		}
	}
	if _, err := s.FindBranch("acme-api", "release"); err == nil {
		t.Error("a refused request added its branch")
	}
}

// The organization's listing names its private repositories, which the server's token reads,
// and spends that token's quota: it is for those who may add branches somewhere.
func TestListingTheOrganizationNeedsTheBranchesPermission(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	p, err := s.AddProject("shop", "", owner)
	if err != nil {
		t.Fatal(err)
	}
	grants := map[string]string{"ana@example.org": "", "bea@example.org": "viewer", "cy@example.org": "security admin"}
	for login, role := range grants {
		if _, err := s.AddUser(login, owner); err != nil {
			t.Fatal(err)
		}
		if role != "" {
			if _, err := s.AddGrant(role, login, "", p.ID, owner); err != nil {
				t.Fatal(err)
			}
		}
	}
	srv := &Server{Store: s, Trigger: &trigger{}, Token: token, DefaultPeriod: time.Hour, Org: org{},
		Owners: []string{owner}, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	for login, role := range grants {
		bearer := personalFor(t, s, login)
		for _, path := range []string{"/v1/organization/repositories", "/v1/organization/repositories/widgets/branches"} {
			res, raw := send(t, "GET", ts.URL+path, bearer, "")
			want := http.StatusForbidden
			if role == "security admin" {
				want = http.StatusOK
			}
			if res.StatusCode != want {
				t.Errorf("%s (%q) GET %s = %d %s, want %d", login, role, path, res.StatusCode, raw, want)
			}
		}
		// The dashboard offers adding a branch to them alone.
		_, page := send(t, "GET", ts.URL+"/dashboard", bearer, "")
		if offered := strings.Contains(string(page), `id="add"`); offered != (role == "security admin") {
			t.Errorf("%s (%q): the dashboard offers adding a branch: %v", login, role, offered)
		}
	}
}
