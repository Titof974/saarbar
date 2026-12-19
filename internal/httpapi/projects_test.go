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
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/graph"
	"github.com/canarytech-io/saarbar/internal/store"
)

// Logins of the two projects' people: databridge holds the shop; acme holds its secret app.  Both install lodash, which CVE-2026-100 affects; CVE-2026-200 is the
// shop's alone, CVE-2026-300 the secret app's alone, in a package only it installs.
const (
	analyst  = "alice@example.org" // analyst of databridge
	reader   = "vera@example.org"  // viewer of databridge
	secAdmin = "sam@example.org"   // security admin of databridge
	projAdmn = "pat@example.org"   // project admin of databridge
	outsider = "bob@example.org"   // analyst of acme
)

type isolated struct {
	ts     *httptest.Server
	who    *signer
	store  *store.Store
	acme   store.Project
	alerts map[string]int64 // repository -> its alert
}

func isolation(t *testing.T) isolated {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	databridge, err := s.AddProject("databridge", "Databridge", owner)
	if err != nil {
		t.Fatal(err)
	}
	acme, err := s.AddProject("acme", "Acme", owner)
	if err != nil {
		t.Fatal(err)
	}
	finding := func(id, pkg, version string) store.Finding {
		return store.Finding{OSVID: id, Ecosystem: "npm", Package: pkg, Version: version,
			Severity: store.SeverityHigh, Summary: id + " in " + pkg}
	}
	in := func(project int64, repository string, packages []store.Package, findings ...store.Finding) store.Branch {
		id, err := s.EnsureRepository(project, repository, "https://git.example.org/"+repository)
		if err != nil {
			t.Fatal(err)
		}
		s.AddBranch(id, "main", nil)
		b, _ := s.FindBranch(repository, "main")
		check, _ := s.QueueCheck(b.ID, store.TriggerSchedule)
		if err := s.CompleteCheck(check, store.Result{Revision: "abc", Findings: findings, Packages: packages}); err != nil {
			t.Fatal(err)
		}
		return b
	}
	lodash := store.Package{Ecosystem: "npm", Name: "lodash", Version: "4.17.20"}
	shop := in(databridge.ID, "shop", []store.Package{lodash},
		finding("CVE-2026-100", "lodash", "4.17.20"), finding("CVE-2026-200", "lodash", "4.17.20"))
	secret := in(acme.ID, "secret-app", []store.Package{lodash, {Ecosystem: "npm", Name: "secretlib", Version: "1.0.0"}},
		finding("CVE-2026-100", "lodash", "4.17.20"), finding("CVE-2026-300", "secretlib", "1.0.0"))
	alerts := map[string]int64{}
	for _, b := range []store.Branch{shop, secret} {
		if _, err := s.OpenAlert(b.ID, "CVE-2026-100", []string{"CVE-2026-100"}, store.SeverityHigh, "lodash", "HIGH", "told"); err != nil {
			t.Fatal(err)
		}
		open, _ := s.Alerts(store.Within(b.ProjectID), store.AlertQuery{BranchID: b.ID})
		alerts[b.Repository] = open[0].ID
	}
	if _, err := s.AddNote(acme.ID, []string{"CVE-2026-100"}, "acme's private note", outsider); err != nil {
		t.Fatal(err)
	}
	for login, given := range map[string]struct {
		project int64
		role    string
	}{
		analyst: {databridge.ID, "analyst"}, reader: {databridge.ID, "viewer"},
		secAdmin: {databridge.ID, "security admin"}, projAdmn: {databridge.ID, "project admin"},
		outsider: {acme.ID, "analyst"},
	} {
		if _, err := s.AddGrant(given.role, login, "", given.project, owner); err != nil {
			t.Fatal(err)
		}
	}
	g, err := graph.Open(context.Background(), graph.SQLite, "", s.DB())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (&graph.Builder{Store: s, Graph: g}).Build(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}
	who := &signer{store: s}
	srv := &Server{Store: s, Trigger: &trigger{}, Requester: &requester{store: s, finished: true},
		RequestWait: time.Minute, DefaultPeriod: time.Hour, Timezone: "UTC", Graph: g,
		Embeddings: &meaning{hits: []store.Hit{{Kind: "threat", Ref: "CVE-2026-300", Score: 0.9},
			{Kind: "threat", Ref: "CVE-2026-100", Score: 0.8}}},
		Owners: []string{owner},
		Log:    slog.New(slog.NewTextHandler(io.Discard, nil))}
	ts := who.serve(t, srv)
	return isolated{ts: ts, who: who, store: s, acme: acme, alerts: alerts}
}

// as sends a request as a person signed in, with a JSON body when one is given.
func (w isolated) as(t *testing.T, login, method, path string, body any) (int, string) {
	t.Helper()
	w.who.user = as(login)
	var reader io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		reader = strings.NewReader(string(raw))
	}
	req, err := http.NewRequest(method, w.ts.URL+path, reader)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(raw)
}

// Nothing another project holds reaches a member of one: not its repositories, threats,
// alerts, notes, packages, graph nodes or search hits, even named outright.
func TestAProjectSeesNothingOfAnother(t *testing.T) {
	w := isolation(t)
	secrets := []string{"secret-app", "CVE-2026-300", "secretlib", "acme's private note"}
	// What a request names itself, an answer may say back: that tells the asker nothing.
	hidden := func(what, body string) {
		t.Helper()
		for _, secret := range secrets {
			if strings.Contains(body, secret) && !strings.Contains(what, secret) {
				t.Errorf("%s shows %q: %s", what, secret, body)
			}
		}
	}
	for _, path := range []string{
		"/v1/vulns", "/v1/threats", "/v1/threats?past=1", "/v1/threats/CVE-2026-100", "/v1/alerts",
		"/v1/advisories", "/v1/articles", "/v1/inventory?package=secretlib", "/v1/inventory?package=lodash",
		"/v1/threats/history", "/v1/research", "/v1/me", "/v1/projects", "/v1/search?q=anything",
		"/v1/find?q=secret", "/v1/find?q=cve", "/v1/find?q=lib",
		"/v1/graph?node=threat:CVE-2026-100&depth=4", "/v1/graph?node=version:npm/lodash@4.17.20&depth=4",
		"/v1/graph?node=component:npm/lodash&depth=4", "/v1/graph?asset=shop/main",
		"/dashboard", "/threats", "/threats/CVE-2026-100", "/inventory?package=lodash", "/research", "/projects",
	} {
		code, body := w.as(t, analyst, "GET", path, nil)
		if code != http.StatusOK {
			t.Errorf("GET %s = %d: %s", path, code, body)
			continue
		}
		hidden("GET "+path, body)
	}
	for _, path := range []string{
		"/v1/vulns/secret-app/main/checks", "/v1/vulns/secret-app/main/checks/latest", "/v1/vulns/secret-app/checks",
		"/v1/vulns/secret-app/main/sbom", "/dashboard/secret-app", "/dashboard/secret-app/main",
		"/v1/threats/CVE-2026-300", "/threats/CVE-2026-300", "/v1/threats?repository=secret-app",
		"/v1/graph?asset=secret-app/main", "/v1/graph?node=asset:secret-app/main",
		"/v1/graph?node=threat:CVE-2026-300", "/v1/graph?node=CVE-2026-300", "/v1/graph?node=project:acme",
		"/v1/graph?node=version:npm/secretlib@1.0.0", "/v1/graph?node=component:npm/secretlib",
		"/v1/search?like=threat:CVE-2026-300", "/v1/projects/acme",
	} {
		code, body := w.as(t, analyst, "GET", path, nil)
		if code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404: %s", path, code, body)
		}
		hidden("GET "+path, body)
	}
	for _, c := range []struct {
		method, path string
		body         any
	}{
		{"POST", "/v1/threats/triage", map[string]string{"repository": "secret-app", "branch": "main",
			"threat": "CVE-2026-100", "action": "dismiss", "reason": "not ours"}},
		{"POST", fmt.Sprintf("/v1/alerts/%d/acknowledge", w.alerts["secret-app"]), nil},
		{"POST", "/v1/vulns/secret-app/main/check", nil},
		{"POST", "/v1/vulns/secret-app/main/disable", nil},
		{"DELETE", "/v1/vulns/secret-app/main", nil},
		{"POST", "/v1/threats/CVE-2026-300/notes", map[string]string{"body": "found you"}},
		{"POST", "/v1/grants", map[string]string{"role": "viewer", "login": analyst, "project": "acme"}},
	} {
		code, body := w.as(t, analyst, c.method, c.path, c.body)
		if code != http.StatusNotFound {
			t.Errorf("%s %s = %d, want 404: %s", c.method, c.path, code, body)
		}
		hidden(c.method+" "+c.path, body)
	}
	// A note on a threat both projects have is the writer's project's: the other's members
	// do not read it, and its own do.
	if code, body := w.as(t, analyst, "POST", "/v1/threats/CVE-2026-100/notes", map[string]string{"body": "databridge's note"}); code != http.StatusCreated {
		t.Fatalf("a note = %d: %s", code, body)
	}
	if _, body := w.as(t, outsider, "GET", "/v1/threats/CVE-2026-100", nil); strings.Contains(body, "databridge's note") ||
		!strings.Contains(body, "acme's private note") || strings.Contains(body, `"shop"`) {
		t.Errorf("acme's view of the shared threat: %s", body)
	}
	// The other side sees its own, and nothing of databridge's.
	if _, body := w.as(t, outsider, "GET", "/v1/vulns", nil); !strings.Contains(body, "secret-app") || strings.Contains(body, `"shop"`) {
		t.Errorf("acme's branches: %s", body)
	}
	// A platform admin sees both.
	if _, body := w.as(t, owner, "GET", "/v1/threats", nil); !strings.Contains(body, "CVE-2026-300") || !strings.Contains(body, "CVE-2026-200") {
		t.Errorf("an owner's threats: %s", body)
	}
}

// Each role allows what the one before does and more, in its own project only.
func TestARoleAllowsWhatItSays(t *testing.T) {
	w := isolation(t)
	for _, c := range []struct {
		login, method, path string
		body                any
		want                int
	}{
		{reader, "GET", "/v1/vulns/shop/main/checks", nil, http.StatusOK},
		{reader, "POST", "/v1/vulns/shop/main/check", nil, http.StatusForbidden},
		{reader, "POST", "/v1/threats/triage", map[string]string{"repository": "shop", "branch": "main",
			"threat": "CVE-2026-200", "action": "confirm", "reason": "seen"}, http.StatusForbidden},
		{reader, "POST", "/v1/threats/CVE-2026-200/notes", map[string]string{"body": "a viewer's"}, http.StatusForbidden},
		{reader, "PUT", "/v1/threats/CVE-2026-200/follow", map[string]bool{"followed": true}, http.StatusOK},
		{reader, "POST", fmt.Sprintf("/v1/alerts/%d/acknowledge", w.alerts["shop"]), nil, http.StatusForbidden},

		{analyst, "POST", "/v1/threats/triage", map[string]string{"repository": "shop", "branch": "main",
			"threat": "CVE-2026-200", "action": "confirm", "reason": "seen"}, http.StatusCreated},
		{analyst, "POST", fmt.Sprintf("/v1/alerts/%d/acknowledge", w.alerts["shop"]), nil, http.StatusOK},
		{analyst, "POST", "/v1/vulns/shop/main/check", nil, http.StatusAccepted},
		{analyst, "GET", "/v1/vulns/shop/main/notify", nil, http.StatusForbidden},
		{analyst, "POST", "/v1/vulns/shop/main/disable", nil, http.StatusForbidden},

		{secAdmin, "GET", "/v1/vulns/shop/main/notify", nil, http.StatusOK},
		{secAdmin, "POST", "/v1/vulns/shop/main/disable", nil, http.StatusOK},
		{secAdmin, "POST", "/v1/grants", map[string]string{"role": "viewer", "login": "new@example.org", "project": "databridge"}, http.StatusForbidden},
		{secAdmin, "PATCH", "/v1/projects/databridge", map[string]string{"description": "Analytics"}, http.StatusForbidden},

		{projAdmn, "POST", "/v1/grants", map[string]string{"role": "viewer", "login": "new@example.org", "project": "databridge"}, http.StatusCreated},
		{projAdmn, "POST", "/v1/grants", map[string]string{"role": "viewer", "login": "new@example.org", "project": "databridge"}, http.StatusConflict},
		{projAdmn, "POST", "/v1/grants", map[string]string{"role": "chief", "login": "new@example.org", "project": "databridge"}, http.StatusBadRequest},
		{projAdmn, "POST", "/v1/grants", map[string]string{"role": "viewer", "login": "new@example.org"}, http.StatusForbidden},
		{projAdmn, "POST", "/v1/grants", map[string]string{"role": "viewer", "login": "new@example.org", "project": "acme"}, http.StatusNotFound},
		{projAdmn, "PATCH", "/v1/projects/databridge", map[string]string{"name": "Databridge Inc"}, http.StatusForbidden},
		{projAdmn, "PATCH", "/v1/projects/databridge", map[string]string{"description": "The analytics product"}, http.StatusOK},
		{projAdmn, "PATCH", "/v1/projects/databridge", map[string]string{"description": strings.Repeat("x", 300)}, http.StatusBadRequest},
		{projAdmn, "PATCH", "/v1/projects/acme", map[string]string{"description": "Not mine"}, http.StatusNotFound},
		{projAdmn, "PUT", "/v1/roles/viewer", map[string]any{"permissions": []string{"read", "triage"}}, http.StatusForbidden},
		{projAdmn, "POST", "/v1/groups", map[string]string{"name": "team"}, http.StatusForbidden},
		{projAdmn, "PUT", "/v1/admins/" + analyst, nil, http.StatusForbidden},
		{projAdmn, "POST", "/v1/projects", map[string]string{"slug": "mine"}, http.StatusForbidden},
		{projAdmn, "DELETE", "/v1/projects/databridge", nil, http.StatusForbidden},
		{projAdmn, "GET", "/v1/users", nil, http.StatusForbidden},
		{projAdmn, "GET", "/v1/connectors", nil, http.StatusForbidden},
		// A person signs in on the public address, which serves no metrics to anyone.
		{projAdmn, "GET", "/metrics", nil, http.StatusNotFound},

		{owner, "POST", "/v1/projects", map[string]string{"slug": "beta", "name": "Beta"}, http.StatusCreated},
		{owner, "POST", "/v1/projects", map[string]string{"slug": "beta"}, http.StatusConflict},
		{owner, "POST", "/v1/projects", map[string]string{"slug": "Not A Slug"}, http.StatusBadRequest},
		{owner, "DELETE", "/v1/projects/acme", nil, http.StatusConflict},
		{owner, "DELETE", "/v1/projects/databridge", nil, http.StatusConflict},
		{owner, "DELETE", "/v1/projects/beta", nil, http.StatusNoContent},
		{owner, "PATCH", "/v1/projects/databridge", map[string]string{"name": "Databridge Inc"}, http.StatusOK},
		{owner, "GET", "/v1/users", nil, http.StatusOK},
		{owner, "GET", "/metrics", nil, http.StatusNotFound},
	} {
		if code, body := w.as(t, c.login, c.method, c.path, c.body); code != c.want {
			t.Errorf("%s: %s %s = %d, want %d: %s", c.login, c.method, c.path, code, c.want, body)
		}
	}
	// The description stayed, and the person the project admin gave a role is counted.
	if code, body := w.as(t, reader, "GET", "/v1/projects/databridge", nil); code != http.StatusOK ||
		!strings.Contains(body, `"description": "The analytics product"`) || !strings.Contains(body, `"members": `) {
		t.Errorf("the project = %d: %s", code, body)
	}
	// The person given a role became a user of the server, seeing that project and nothing
	// else, and reading it only.
	if code, body := w.as(t, "new@example.org", "GET", "/v1/me", nil); code != http.StatusOK ||
		!strings.Contains(body, `"slug": "databridge"`) || strings.Contains(body, "acme") || strings.Contains(body, `"triage"`) {
		t.Errorf("the new member = %d: %s", code, body)
	}
}

// A repository moved to another project takes what was found of it there: its old
// project's members lose it, its new one's gain it.
func TestARepositoryMovesBetweenProjects(t *testing.T) {
	w := isolation(t)
	if code, body := w.as(t, analyst, "PUT", "/v1/projects/acme/repositories/shop", nil); code != http.StatusForbidden {
		t.Errorf("an analyst moving a repository = %d: %s", code, body)
	}
	if code, body := w.as(t, owner, "PUT", "/v1/projects/acme/repositories/shop", nil); code != http.StatusOK ||
		!strings.Contains(body, `"from": "databridge"`) {
		t.Fatalf("moving = %d: %s", code, body)
	}
	if code, _ := w.as(t, analyst, "GET", "/v1/vulns/shop/main/checks", nil); code != http.StatusNotFound {
		t.Errorf("the old project's member = %d, want 404", code)
	}
	if code, _ := w.as(t, outsider, "GET", "/v1/vulns/shop/main/checks", nil); code != http.StatusOK {
		t.Errorf("the new project's member = %d, want 200", code)
	}
	// Taken out of every project, it is unassigned: the owners and admins alone see it.
	if code, body := w.as(t, owner, "DELETE", "/v1/projects/acme/repositories/shop", nil); code != http.StatusOK {
		t.Fatalf("unassigning = %d: %s", code, body)
	}
	if code, _ := w.as(t, outsider, "GET", "/v1/vulns/shop/main/checks", nil); code != http.StatusNotFound {
		t.Errorf("a member of its last project = %d, want 404", code)
	}
	if code, _ := w.as(t, owner, "GET", "/v1/vulns/shop/main/checks", nil); code != http.StatusOK {
		t.Errorf("an owner = %d, want 200", code)
	}
	if _, body := w.as(t, owner, "GET", "/projects", nil); !strings.Contains(body, "Unassigned") || !strings.Contains(body, `href="/dashboard/shop"`) {
		t.Errorf("the projects page does not list it unassigned")
	}
}

// Someone let in but in no project sees an empty server, and is told why.
func TestAUserOfNoProjectSeesNothing(t *testing.T) {
	w := isolation(t)
	if _, err := w.store.AddUser("idle@example.org", owner); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/v1/vulns", "/v1/threats?past=1", "/v1/alerts", "/v1/search?q=x"} {
		code, body := w.as(t, "idle@example.org", "GET", path, nil)
		if code != http.StatusOK || strings.Contains(body, "CVE-2026") || strings.Contains(body, "shop") {
			t.Errorf("GET %s = %d: %s", path, code, body)
		}
	}
	if _, body := w.as(t, "idle@example.org", "GET", "/projects", nil); !strings.Contains(body, "role on no project") {
		t.Errorf("the projects page does not say why nothing shows")
	}
}

// A role given to a group is everyone's in it; one given on every project reaches each
// project, those created later included, but not what is unassigned.
func TestGroupsAndRolesOnEveryProject(t *testing.T) {
	w := isolation(t)
	for _, c := range []struct {
		method, path string
		body         any
		want         int
	}{
		{"POST", "/v1/groups", map[string]string{"name": "security team"}, http.StatusCreated},
		{"PUT", "/v1/groups/security team/members/gus@example.org", nil, http.StatusCreated},
		{"POST", "/v1/grants", map[string]string{"role": "analyst", "group": "security team"}, http.StatusCreated},
	} {
		if code, body := w.as(t, owner, c.method, c.path, c.body); code != c.want {
			t.Fatalf("%s %s = %d: %s", c.method, c.path, code, body)
		}
	}
	for _, path := range []string{"/v1/vulns/shop/main/checks", "/v1/vulns/secret-app/main/checks"} {
		if code, _ := w.as(t, "gus@example.org", "GET", path, nil); code != http.StatusOK {
			t.Errorf("a member of the group: GET %s = %d", path, code)
		}
	}
	if code, body := w.as(t, "gus@example.org", "POST", "/v1/threats/triage", map[string]string{"repository": "secret-app",
		"branch": "main", "threat": "CVE-2026-300", "action": "confirm", "reason": "seen"}); code != http.StatusCreated {
		t.Errorf("the group's analyst triaging = %d: %s", code, body)
	}
	// What is unassigned stays the admins'.
	id, _ := w.store.EnsureRepository(store.Unassigned, "loose", "https://git.example.org/loose")
	w.store.AddBranch(id, "main", nil)
	if code, _ := w.as(t, "gus@example.org", "GET", "/v1/vulns/loose/main/checks", nil); code != http.StatusNotFound {
		t.Errorf("an unassigned repository to a role on every project = %d, want 404", code)
	}
	// Out of the group, nothing.
	if code, _ := w.as(t, owner, "DELETE", "/v1/groups/security team/members/gus@example.org", nil); code != http.StatusOK {
		t.Fatalf("taking out of the group = %d", code)
	}
	if code, _ := w.as(t, "gus@example.org", "GET", "/v1/vulns/shop/main/checks", nil); code != http.StatusNotFound {
		t.Errorf("out of the group = %d, want 404", code)
	}
}

// A role is what the admins make it: a change reaches every grant of it.
func TestARoleIsItsPermissions(t *testing.T) {
	w := isolation(t)
	triage := map[string]string{"repository": "shop", "branch": "main", "threat": "CVE-2026-200",
		"action": "confirm", "reason": "seen"}
	if code, _ := w.as(t, reader, "POST", "/v1/threats/triage", triage); code != http.StatusForbidden {
		t.Fatalf("a viewer triaging = %d, want 403", code)
	}
	if code, body := w.as(t, owner, "PUT", "/v1/roles/viewer", map[string]any{"permissions": []string{"read", "triage"}}); code != http.StatusOK {
		t.Fatalf("changing the role = %d: %s", code, body)
	}
	if code, body := w.as(t, reader, "POST", "/v1/threats/triage", triage); code != http.StatusCreated {
		t.Errorf("a viewer allowed to triage = %d: %s", code, body)
	}
	// A new role, of read alone; one granted is not deleted.
	if code, body := w.as(t, owner, "PUT", "/v1/roles/auditor", map[string]any{"description": "reads", "permissions": []string{"read"}}); code != http.StatusCreated {
		t.Fatalf("a new role = %d: %s", code, body)
	}
	if code, _ := w.as(t, owner, "PUT", "/v1/roles/auditor", map[string]any{"permissions": []string{"everything"}}); code != http.StatusBadRequest {
		t.Errorf("an unknown permission = %d, want 400", code)
	}
	if code, _ := w.as(t, owner, "DELETE", "/v1/roles/viewer", nil); code != http.StatusConflict {
		t.Errorf("deleting a granted role = %d, want 409", code)
	}
	if code, _ := w.as(t, owner, "DELETE", "/v1/roles/auditor", nil); code != http.StatusNoContent {
		t.Errorf("deleting an ungranted role = %d, want 204", code)
	}
}

// An owner makes admins, who see and manage everything but make no admin.
func TestOwnersMakeAdmins(t *testing.T) {
	w := isolation(t)
	if code, body := w.as(t, owner, "PUT", "/v1/admins/"+analyst, nil); code != http.StatusCreated {
		t.Fatalf("making an admin = %d: %s", code, body)
	}
	for _, c := range []struct {
		method, path string
		body         any
		want         int
	}{
		{"GET", "/v1/vulns/secret-app/main/checks", nil, http.StatusOK},
		{"POST", "/v1/projects", map[string]string{"slug": "gamma"}, http.StatusCreated},
		{"PUT", "/v1/projects/gamma/repositories/secret-app", nil, http.StatusOK},
		{"POST", "/v1/grants", map[string]string{"role": "viewer", "login": "x@example.org"}, http.StatusCreated},
		{"GET", "/access", nil, http.StatusOK},
		{"GET", "/v1/users", nil, http.StatusOK},
		{"PUT", "/v1/admins/" + reader, nil, http.StatusForbidden},
	} {
		if code, body := w.as(t, analyst, c.method, c.path, c.body); code != c.want {
			t.Errorf("an admin: %s %s = %d, want %d: %s", c.method, c.path, code, c.want, body)
		}
	}
	if _, body := w.as(t, analyst, "GET", "/v1/me", nil); !strings.Contains(body, `"admin": true`) || !strings.Contains(body, `"owner": false`) {
		t.Errorf("an admin's /v1/me: %s", body)
	}
	if code, _ := w.as(t, owner, "DELETE", "/v1/admins/"+analyst, nil); code != http.StatusOK {
		t.Fatalf("no longer an admin = %d", code)
	}
	if code, _ := w.as(t, analyst, "GET", "/access", nil); code != http.StatusForbidden {
		t.Errorf("a former admin on the access page = %d, want 403", code)
	}
	if code, _ := w.as(t, owner, "PUT", "/v1/admins/"+owner, nil); code != http.StatusConflict {
		t.Errorf("making an owner an admin = %d, want 409", code)
	}
}

// The repositories page lists the branches under their projects, what is unassigned last,
// and shows one project alone when asked: its branches, and its threats in the overview.
func TestTheRepositoriesShowByProject(t *testing.T) {
	w := isolation(t)
	loose, err := w.store.EnsureRepository(store.Unassigned, "loose", "https://git.example.org/loose")
	if err != nil {
		t.Fatal(err)
	}
	w.store.AddBranch(loose, "main", nil)

	_, page := w.as(t, owner, "GET", "/dashboard", nil)
	acme, databridge, unassigned := strings.Index(page, `href="/dashboard?project=acme"`),
		strings.Index(page, `href="/dashboard?project=databridge"`), strings.Index(page, `href="/dashboard?project=unassigned"`)
	if acme < 0 || databridge < acme || unassigned < databridge {
		t.Fatalf("the projects do not head their branches in order, unassigned last:\n%s", page)
	}
	for repository, at := range map[string]int{"secret-app": acme, "shop": databridge, "loose": unassigned} {
		if i := strings.Index(page, `data-repository="`+repository+`"`); i < at {
			t.Errorf("%s is not listed under its project", repository)
		}
	}
	// Each project is a card of its colour, and what is in none a card of no colour.
	for _, card := range []string{
		fmt.Sprintf(`project-card p%d" data-project="acme"`, projectColour("acme")),
		fmt.Sprintf(`project-card p%d" data-project="databridge"`, projectColour("databridge")),
		`project-card" data-project="unassigned"`,
	} {
		if !strings.Contains(page, card) {
			t.Errorf("no card %s", card)
		}
	}

	_, page = w.as(t, owner, "GET", "/dashboard?project=databridge", nil)
	if !strings.Contains(page, `data-repository="shop"`) || strings.Contains(page, "secret-app") ||
		strings.Contains(page, `data-repository="loose"`) || strings.Contains(page, `data-project="acme"`) {
		t.Errorf("databridge alone is not what is shown:\n%s", page)
	}
	if !strings.Contains(page, `href="/dashboard?project=databridge&amp;source=request"`) ||
		!strings.Contains(page, `href="/dashboard?group=none&amp;project=databridge"`) ||
		!strings.Contains(page, `href="/threats?exploited=1&amp;project=databridge"`) {
		t.Errorf("the choice of databridge is not kept by the choices and the overview:\n%s", page)
	}

	// Listed together, the branches lose their cards' headings, and each carries the mark
	// of its project.
	_, page = w.as(t, owner, "GET", "/dashboard?group=none", nil)
	if strings.Contains(page, `data-project=`) || !strings.Contains(page, `aria-current="true">one list`) ||
		!strings.Contains(page, `title="Acme">A</span> <a href="/dashboard/secret-app/`) || !strings.Contains(page, `title="Unassigned">?</span> <a href="/dashboard/loose/`) {
		t.Errorf("the branches are not listed together, each marked with its project:\n%s", page)
	}
	_, answer := w.as(t, owner, "GET", "/v1/threats?project=databridge", nil)
	if !strings.Contains(answer, "CVE-2026-200") || strings.Contains(answer, "CVE-2026-300") {
		t.Errorf("the threats of databridge alone: %s", answer)
	}
	if _, page = w.as(t, owner, "GET", "/threats?project=databridge", nil); !strings.Contains(page, "Showing the project Databridge only") {
		t.Error("the threats page does not say it shows one project")
	}

	for _, path := range []string{"/dashboard?project=acme", "/dashboard?project=unassigned",
		"/dashboard?project=nowhere", "/v1/threats?project=acme"} {
		if code, _ := w.as(t, analyst, "GET", path, nil); code != http.StatusNotFound {
			t.Errorf("GET %s as an analyst of databridge = %d, want 404", path, code)
		}
	}
	_, page = w.as(t, analyst, "GET", "/dashboard", nil)
	if strings.Contains(page, `data-project="unassigned"`) || !strings.Contains(page, `data-repository="shop"`) {
		t.Errorf("a member of one project sees what is in none, or does not see the project:\n%s", page)
	}
}

// The pages ported last keep the shape the new UI gives them: Ask's evidence beside its
// answer, a card per project in its colour and a tray for what is in none, the access
// page's parts reached from its links, and the glossary's sections as chips.
func TestTheLastPagesAreLaidOut(t *testing.T) {
	w := isolation(t)
	for path, wants := range map[string][]string{
		"/ask": {`class="ask-page"`, `id="ask-history"`, `id="ask-card"`, `class="ask ask-composer wrap"`},
		"/projects": {
			fmt.Sprintf(`class="project wrap project-card p%d" data-slug="acme"`, projectColour("acme")),
			`class="project unassigned-tray" data-slug=""`, `class="form-inline new-project"`,
		},
		"/access": {`<a href="#users">users</a>`, "Taking back someone's last role leaves them here", `<section class="access-section" id="roles">`, `<span class="kind owner">owner</span>`,
			// A role says what it is for under its name, where a keyboard and a finger reach it too.
			`<td class="role-name"><b>viewer</b><small class="muted">Reads the project, asks of it and follows its threats.</small></td>`},
		"/glossary": {`class="glossary-index chip-nav"`},
	} {
		code, page := w.as(t, owner, "GET", path, nil)
		for _, want := range wants {
			if code != http.StatusOK || !strings.Contains(page, want) {
				t.Errorf("GET %s = %d, without %q", path, code, want)
			}
		}
	}
}

// The finder lists, for a few letters, the pages, projects, branches, threats and packages
// whose names hold them, within what the caller sees; one letter is too few.
func TestTheFinderFindsByName(t *testing.T) {
	w := isolation(t)
	find := func(who, q string) []found {
		t.Helper()
		code, body := w.as(t, who, "GET", "/v1/find?q="+q, nil)
		var answer struct{ Results []found }
		if code != http.StatusOK || json.Unmarshal([]byte(body), &answer) != nil {
			t.Fatalf("find %q as %s = %d: %s", q, who, code, body)
		}
		return answer.Results
	}
	has := func(got []found, kind, label string) bool {
		return slices.ContainsFunc(got, func(f found) bool { return f.Kind == kind && f.Label == label })
	}
	for _, c := range []struct{ q, kind, label string }{
		{"thr", "page", "threats"}, {"data", "project", "Databridge"}, {"shop", "branch", "shop/main"},
		{"cve-2026-200", "threat", "CVE-2026-200"}, {"lod", "package", "lodash"},
		// The projects page has no line of its own in the sidebar, and the finder still finds it.
		{"proj", "page", "manage projects"},
	} {
		if got := find(owner, c.q); !has(got, c.kind, c.label) {
			t.Errorf("find %q = %+v, without the %s %s", c.q, got, c.kind, c.label)
		}
	}
	if has(find(analyst, "acc"), "page", "access") {
		t.Error("the finder offers the access page to someone who is no admin")
	}
	if code, _ := w.as(t, owner, "GET", "/v1/find?q=x", nil); code != http.StatusBadRequest {
		t.Errorf("one letter = %d, want 400", code)
	}
}

// The sidebar opens the projects from one control into a panel beside it, so that it keeps
// the same lines however many there are, and the projects page closes that list rather than
// having a line under manage; on the projects page that link is the one marked.
func TestTheSidebarOpensTheProjectsBesideIt(t *testing.T) {
	w := isolation(t)
	_, page := w.as(t, owner, "GET", "/dashboard", nil)
	for _, want := range []string{
		`<button type="button" id="projects-toggle" aria-expanded="false" aria-controls="projects-panel">`,
		`<div id="projects-list" class="projects-list" hidden></div>`,
		`<aside id="projects-panel" class="projects-panel" aria-label="your projects" hidden>`,
		`<button type="button" id="projects-close" class="projects-close icon-btn" aria-label="Close the projects" title="Close">`,
		`<div id="projects-items" class="projects-items"><div id="projects-scroll" class="projects-scroll"></div>`,
		`<a href="/projects" id="projects-manage" hidden>`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the sidebar lacks %s", want)
		}
	}
	if strings.Contains(page, `<a href="/projects">`) {
		t.Error("the projects page still has a line of its own in the sidebar")
	}
	_, page = w.as(t, owner, "GET", "/projects", nil)
	if !strings.Contains(page, `<a href="/projects" id="projects-manage" aria-current="page" hidden>`) {
		t.Error("on the projects page, the link to it is not marked as the page shown")
	}
}

// The sidebar's foot is one line, the reader's button, which opens a menu holding the zone and
// the theme, rather than the two pickers standing under the pages.
func TestTheSidebarFootIsTheReadersMenu(t *testing.T) {
	w := isolation(t)
	_, page := w.as(t, owner, "GET", "/dashboard", nil)
	button := strings.Index(page, `<button type="button" id="account-open" class="account-open" popovertarget="account-menu" aria-expanded="false">`)
	menu := strings.Index(page, `<div id="account-menu" class="account-menu" popover>`)
	zone := strings.Index(page, `<select id="timezone"`)
	theme := strings.Index(page, `<select id="theme"`)
	connect := strings.Index(page, `<a class="account-link" href="/api#connect">connect an agent</a>`)
	end := strings.Index(page, `<button type="button" id="sidebar-collapse"`)
	if button < 0 || menu < button || zone < menu || theme < zone || connect < theme || end < connect {
		t.Errorf("the zone, the theme and connecting an agent are not in the reader's menu at the sidebar's foot: "+
			"button %d, menu %d, zone %d, theme %d, connect %d, collapse %d", button, menu, zone, theme, connect, end)
	}
}

// The API page offers a person signed in to make the token an agent connects with, a server
// asking for no token the bare command, and anyone else the way to get one.
func TestTheAPIPageConnectsAnAgent(t *testing.T) {
	w := isolation(t)
	_, page := w.as(t, owner, "GET", "/api", nil)
	for _, want := range []string{`<form class="form-inline token-form" id="token-form">`, `id="connect-claude"`,
		`id="connect-codex"`, `<tbody id="tokens">`} {
		if !strings.Contains(page, want) {
			t.Errorf("a person signed in is not offered %s", want)
		}
	}
	res, raw := send(t, "GET", newTokenWorld(t).main.URL+"/api", token, "")
	if res.StatusCode != http.StatusOK || strings.Contains(string(raw), `id="token-form"`) ||
		!strings.Contains(string(raw), "sign in on this server's") {
		t.Errorf("the main token's page = %d", res.StatusCode)
	}
	open := httptest.NewServer((&Server{Store: w.store, Trigger: &trigger{}, DefaultPeriod: time.Hour,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}).Handler())
	t.Cleanup(open.Close)
	res, raw = send(t, "GET", open.URL+"/api", "", "")
	if res.StatusCode != http.StatusOK || !strings.Contains(string(raw), "claude mcp add --transport http --scope user saarbar") {
		t.Errorf("an open server's page = %d", res.StatusCode)
	}
}
