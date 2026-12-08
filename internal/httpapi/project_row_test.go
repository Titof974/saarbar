package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/store"
)

// The readers of a project's row, each with a role on example-a, and example-a's viewer with
// neither permission.
const (
	rowBoth   = "both@example.org"
	rowBranch = "branches@example.org"
	rowSBOM   = "sbom@example.org"
	rowViewer = "viewer@example.org"
)

type rowWorld struct {
	isolated
	a, b store.Project
	rq   *requester
}

// rowServer is a server with two projects, each holding a branch so that /dashboard shows its
// row, and acme-api, which the organization names too, in no project.
func rowServer(t *testing.T, withOrganization bool) rowWorld {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	a, err := s.AddProject("example-a", "Example A", owner)
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.AddProject("example-b", "Example B", owner)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []store.Project{a, b} {
		id, err := s.EnsureRepository(p.ID, p.Slug+"-app", "https://git.example.org/"+p.Slug)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.AddBranch(id, "main", nil); err != nil {
			t.Fatal(err)
		}
	}
	seed(t, s, "acme-api", "https://git.example.org/acme/api", "main")
	for name, permissions := range map[string][]string{
		"adds both":     {store.PermBranches, store.PermSBOM},
		"adds branches": {store.PermBranches},
		"adds SBOMs":    {store.PermSBOM},
	} {
		if _, err := s.PutRole(name, "", permissions, owner); err != nil {
			t.Fatal(err)
		}
	}
	for login, role := range map[string]string{
		rowBoth: "adds both", rowBranch: "adds branches", rowSBOM: "adds SBOMs", rowViewer: "viewer",
	} {
		if _, err := s.AddGrant(role, login, "", a.ID, owner); err != nil {
			t.Fatal(err)
		}
	}
	who := &signer{store: s}
	rq := &requester{store: s, finished: true}
	srv := &Server{Store: s, Trigger: &trigger{}, Requester: rq, RequestWait: time.Minute,
		DefaultPeriod: time.Hour, Timezone: "UTC", Owners: []string{owner},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if withOrganization {
		srv.Org = org{}
	}
	ts := who.serve(t, srv)
	return rowWorld{isolated: isolated{ts: ts, who: who, store: s}, a: a, b: b, rq: rq}
}

// answered sends a request and decodes its JSON answer, which must have the status given.
func (w rowWorld) answered(t *testing.T, login, method, path string, body any, status int) map[string]any {
	t.Helper()
	code, raw := w.as(t, login, method, path, body)
	if code != status {
		t.Fatalf("%s %s = %d: %s, want %d", method, path, code, raw, status)
	}
	var said map[string]any
	if err := json.Unmarshal([]byte(raw), &said); err != nil {
		t.Fatalf("%s: %v", raw, err)
	}
	return said
}

// page reads a page as a person.
func (w rowWorld) page(t *testing.T, login, path string) string {
	t.Helper()
	code, page := w.as(t, login, "GET", path, nil)
	if code != http.StatusOK {
		t.Fatalf("%s as %s = %d: %s", path, login, code, page)
	}
	return page
}

// moved puts a repository the organization names in a project.
func (w rowWorld) moved(t *testing.T, address string, project int64) {
	t.Helper()
	id, _, err := w.store.RepositoryByAddress(address)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.store.MoveRepository(id, project); err != nil {
		t.Fatal(err)
	}
}

func wantLanded(t *testing.T, what string, said map[string]any, p store.Project) {
	t.Helper()
	got, _ := said["project"].(map[string]any)
	if len(got) != 2 || got["slug"] != p.Slug || got["name"] != p.Name {
		t.Errorf("%s: project = %v, want %s", what, said["project"], p.Slug)
	}
}

func wantLandedNowhere(t *testing.T, what string, said map[string]any) {
	t.Helper()
	if got, ok := said["project"]; !ok || got != nil {
		t.Errorf("%s: project = %v (%v), want null", what, got, ok)
	}
}

func wantFields(t *testing.T, what string, said map[string]any, fields ...string) {
	t.Helper()
	if got := slices.Sorted(maps.Keys(said)); !slices.Equal(got, fields) {
		t.Errorf("%s answers %v, want %v", what, got, fields)
	}
}

// addition is the body of a request for a repository's main branch in a project.
func addition(repository, project string) map[string]any {
	return map[string]any{"project": project, "repository": repository, "branches": []string{"main"}}
}

func TestLandedNamesTheProjectOfANewRepository(t *testing.T) {
	w := rowServer(t, true)
	said := w.answered(t, rowBoth, "POST", "/v1/branches", addition("widgets", "example-a"), http.StatusCreated)
	wantLanded(t, "a new repository", said, w.a)
	wantFields(t, "a new repository", said, "added", "project", "repository")
	if added, _ := said["added"].([]any); said["repository"] != "widgets" || len(added) != 1 || added[0] != "main" {
		t.Errorf("the other fields moved: %v", said)
	}
}

// A repository held stays where it is, whichever project the request named, and the caller is
// told so.  A branch already monitored is added to nothing and still says where it is.
func TestLandedNamesTheProjectHoldingARepository(t *testing.T) {
	w := rowServer(t, true)
	const address = "https://git.example.org/acme/api"
	w.moved(t, address, w.b.ID)
	if _, err := w.store.AddGrant("adds branches", rowBranch, "", w.b.ID, owner); err != nil {
		t.Fatal(err)
	}
	said := w.answered(t, rowBranch, "POST", "/v1/branches", addition("acme-api", "example-a"), http.StatusCreated)
	wantLanded(t, "a repository held elsewhere", said, w.b)
	if added, _ := said["added"].([]any); len(added) != 0 {
		t.Errorf("added = %v, want nothing", said["added"])
	}
	if _, stored, err := w.store.RepositoryByAddress(address); err != nil {
		t.Fatal(err)
	} else if project, err := w.store.RepositoryProject(stored); err != nil || project != w.b.ID {
		t.Errorf("the repository is in %d, %v, want %d", project, err, w.b.ID)
	}
}

func TestLandedIsNullInNoProject(t *testing.T) {
	w := rowServer(t, true)
	// An admin naming none leaves a new repository in no project, and one held in none stays
	// there whichever project is asked for.
	wantLandedNowhere(t, "a new repository",
		w.answered(t, owner, "POST", "/v1/branches", addition("widgets", ""), http.StatusCreated))
	wantLandedNowhere(t, "a repository held in none",
		w.answered(t, owner, "POST", "/v1/branches", addition("acme-api", "example-a"), http.StatusCreated))
}

func TestLandedOnAnSBOM(t *testing.T) {
	w := rowServer(t, true)
	upload := json.RawMessage(cdx)
	path := "/v1/vulns/api-image/production/sbom"

	said := w.answered(t, rowSBOM, "PUT", path+"?project=example-a", upload, http.StatusOK)
	wantLanded(t, "a new subject", said, w.a)
	wantFields(t, "a new subject", said, "branch", "check", "project", "repository", "sbom")

	wantLandedNowhere(t, "a subject in no project",
		w.answered(t, owner, "PUT", "/v1/vulns/vendor-box/4.2/sbom", upload, http.StatusOK))

	// A subject held stays in its project, whichever one the request named, and each of the
	// answers that carry a check says so.
	id, _, err := w.store.RepositoryNamed("api-image")
	if err != nil {
		t.Fatal(err)
	}
	if err := w.store.MoveRepository(id, w.b.ID); err != nil {
		t.Fatal(err)
	}
	said = w.answered(t, owner, "PUT", path+"?project=example-a", upload, http.StatusOK)
	wantLanded(t, "a subject held elsewhere", said, w.b)

	w.rq.finished, w.rq.id = false, 99
	said = w.answered(t, owner, "PUT", path, upload, http.StatusAccepted)
	wantLanded(t, "a check that goes on", said, w.b)
	wantFields(t, "a check that goes on", said, "branch", "check_id", "project", "repository", "sbom", "status")

	if err := w.store.SetBranchDisabled(mustBranch(t, w.store, "api-image", "production").ID, true); err != nil {
		t.Fatal(err)
	}
	said = w.answered(t, owner, "PUT", path, upload, http.StatusConflict)
	wantLanded(t, "a disabled subject", said, w.b)
	wantFields(t, "a disabled subject", said, "branch", "error", "project", "repository", "sbom")
}

// Only an SBOM's upload says where it landed: the VEX route adds to a subject already placed,
// and goes through the same check without the field.
func TestLandedLeavesTheVEXRouteAlone(t *testing.T) {
	ts, _, _ := requestServer(t)
	if res, raw := send(t, "PUT", ts.URL+"/v1/vulns/api-image/production/sbom", token, cdx); res.StatusCode != http.StatusOK {
		t.Fatalf("SBOM = %d %s", res.StatusCode, raw)
	}
	res, raw := send(t, "PUT", ts.URL+"/v1/vulns/api-image/production/vex", token, openvex)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("VEX = %d %s", res.StatusCode, raw)
	}
	if got := fieldsOf(t, raw); slices.Contains(got, "project") {
		t.Errorf("the VEX route answers %v", got)
	}
}

// What was refused landed nothing, so the answer is the refusal alone, and one that sees
// nothing of the project holding a repository is not told which it is.
func TestLandedIsNotInARefusal(t *testing.T) {
	w := rowServer(t, true)
	w.moved(t, "https://git.example.org/acme/api", w.b.ID)
	said := w.answered(t, rowBranch, "POST", "/v1/branches", addition("acme-api", "example-a"), http.StatusConflict)
	wantFields(t, "a repository of a project unseen", said, "error")
	if words, _ := said["error"].(string); strings.Contains(words, "example-b") || strings.Contains(words, "Example B") {
		t.Errorf("the refusal names the project: %s", words)
	}
	said = w.answered(t, owner, "PUT", "/v1/vulns/acme-api/main/sbom", json.RawMessage(cdx), http.StatusConflict)
	wantFields(t, "a git repository's name", said, "error")
}

// The write is done when the project is read, so a failed read leaves the field out, and the
// log says why.
func TestLandedSaysNothingOfAProjectItCannotRead(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	var logged bytes.Buffer
	srv := &Server{Store: s, Log: slog.New(slog.NewTextHandler(&logged, nil))}
	r := httptest.NewRequest("POST", "/v1/branches", nil)
	r = r.WithContext(context.WithValue(r.Context(), callerKey{}, caller{admin: true}))
	answer := map[string]any{"repository": "example"}
	srv.landed(r, answer, 999)
	if _, ok := answer["project"]; ok {
		t.Errorf("answer = %v, want no project", answer)
	}
	if !strings.Contains(logged.String(), "reading the project something landed in") {
		t.Errorf("log = %q", logged.String())
	}
}

// addControl and uploadControl are a row's two controls as the server draws them.
func addControl(slug, name, label string) string {
	return `data-open="adder" data-project="` + slug + `" data-name="` + name +
		`" aria-label="add a branch to ` + label + `" title="add a branch to ` + label + `"`
}

func uploadControl(slug, name, label string) string {
	return `data-open="sbom" data-project="` + slug + `" data-name="` + name +
		`" aria-label="upload an SBOM to ` + label + `" title="upload an SBOM to ` + label + `"`
}

func TestRowOffersWhatTheReaderMay(t *testing.T) {
	for _, organization := range []bool{true, false} {
		w := rowServer(t, organization)
		for _, c := range []struct {
			login       string
			add, upload bool
		}{
			{rowBoth, organization, true},
			{rowBranch, organization, false},
			{rowSBOM, false, true},
			{rowViewer, false, false},
		} {
			page := w.page(t, c.login, "/dashboard")
			what := func(control string) string { return c.login + "'s row offers " + control }
			if got := strings.Contains(page, addControl("example-a", "Example A", "Example A")); got != c.add {
				t.Errorf("%s = %v, want %v, with an organization: %v", what("to add a branch"), got, c.add, organization)
			}
			if got := strings.Contains(page, uploadControl("example-a", "Example A", "Example A")); got != c.upload {
				t.Errorf("%s = %v, want %v", what("to upload an SBOM"), got, c.upload)
			}
			// Nothing at all is drawn where nothing applies, so the totals keep their place.
			name, actions, totals := strings.Index(page, `class="project-name"`),
				strings.Index(page, `class="project-actions"`), strings.Index(page, `class="project-totals"`)
			if want := c.add || c.upload; want != (actions >= 0) {
				t.Errorf("%s holds the actions at %d, want them: %v", c.login, actions, want)
			} else if want && !(name < actions && actions < totals) {
				t.Errorf("%s: name at %d, actions at %d, totals at %d", c.login, name, actions, totals)
			}
			// A reader's controls are the ones on their own project's row.
			if strings.Contains(page, `data-project="example-b"`) {
				t.Errorf("%s is offered a project it does not see", c.login)
			}
		}
	}
}

// An admin may add to each project, and to no project, whose row's controls say so.
func TestRowOfWhatIsInNoProject(t *testing.T) {
	w := rowServer(t, true)
	page := w.page(t, owner, "/dashboard")
	for _, want := range []string{
		addControl("example-a", "Example A", "Example A"), uploadControl("example-b", "Example B", "Example B"),
		addControl("", "", "no project"), uploadControl("", "", "no project"),
		`data-project="unassigned"`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the owner's page is missing %q", want)
		}
	}
	// Without an organization only the upload is left, on that row too.
	page = rowServer(t, false).page(t, owner, "/dashboard")
	if strings.Contains(page, addControl("", "", "no project")) || !strings.Contains(page, uploadControl("", "", "no project")) {
		t.Error("with no organization, the row of no project offers the wrong controls")
	}
	// It is drawn for an owner or an admin alone.
	if page := w.page(t, rowBoth, "/dashboard"); strings.Contains(page, "to no project") {
		t.Error("a reader who holds no admin is offered to add to no project")
	}
}

// A project with no branch keeps its row where it is shown alone, so what adds to it is
// there, and the page of every project still leaves it out.
func TestRowOfAnEmptyProject(t *testing.T) {
	w := rowServer(t, true)
	empty, err := w.store.AddProject("example-c", "Example C", owner)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.store.AddGrant("adds both", rowBoth, "", empty.ID, owner); err != nil {
		t.Fatal(err)
	}
	page := w.page(t, rowBoth, "/dashboard?project=example-c")
	for _, want := range []string{addControl("example-c", "Example C", "Example C"),
		uploadControl("example-c", "Example C", "Example C"), "No branch in this project"} {
		if !strings.Contains(page, want) {
			t.Errorf("the empty project's page is missing %q", want)
		}
	}
	if page := w.page(t, rowBoth, "/dashboard"); strings.Contains(page, "example-c") {
		t.Error("/dashboard shows a project with no branch")
	}
}

// Listed together, the branches have no project's row to carry a control.
func TestRowIsNotInOneList(t *testing.T) {
	w := rowServer(t, true)
	if page := w.page(t, owner, "/dashboard?group=none"); strings.Contains(page, `class="row-add"`) {
		t.Error("the list of every branch holds a row's control")
	}
}

// What the script needs of a dialog is on the page, and the page stays free of inline code.
func TestRowDialogsCarryTheirLandedMessage(t *testing.T) {
	page := rowServer(t, true).page(t, owner, "/dashboard")
	for _, prefix := range []string{"adder", "sbom"} {
		for _, want := range []string{
			`<h2 id="` + prefix + `-title">`, `<section id="` + prefix + `-form">`,
			`<section id="` + prefix + `-landed" hidden>`, `<p id="` + prefix + `-landed-what" role="status">`,
			`<button id="` + prefix + `-landed-close" type="button" class="btn quiet">Close</button>`,
		} {
			if !strings.Contains(page, want) {
				t.Errorf("the page is missing %q", want)
			}
		}
	}
	for _, found := range inlineCode(page) {
		t.Errorf("the page holds %s", found)
	}
}
