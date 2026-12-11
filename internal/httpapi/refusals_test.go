package httpapi

import (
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

	"github.com/canarytech-io/saarbar/internal/notify"
	"github.com/canarytech-io/saarbar/internal/research"
	"github.com/canarytech-io/saarbar/internal/store"
	"github.com/canarytech-io/saarbar/internal/webhooks"
)

// planner plans whatever it is asked to, or fails as it is set to.
type planner struct{ err error }

func (p *planner) NewPlan(store.Scope, research.Selector, []string, int, research.Budget) (research.Plan, error) {
	return research.Plan{Assets: []string{"acme-api"}, WindowDays: 30}, p.err
}

// configured is a server with what a test sets on it, and two branches to act on.
func configured(t *testing.T, set func(*Server)) (*httptest.Server, *store.Store) {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	seed(t, s, "acme-api", "https://git.example.org/acme/api", "main", "dev")
	srv := &Server{Store: s, Trigger: &trigger{}, Token: token, DefaultPeriod: time.Hour,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	set(srv)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, s
}

// says fails a test unless a response has the status and an error holding the words given.
func says(t *testing.T, what string, res *http.Response, raw []byte, status int, words string) {
	t.Helper()
	if res.StatusCode != status || !strings.Contains(string(raw), words) {
		t.Errorf("%s = %d: %s, want %d saying %q", what, res.StatusCode, raw, status, words)
	}
}

// Each kind of target is removed by the id its own list gives, and answers the same way when
// the id is no number, or names nothing of that kind.
func TestRemovingATargetByItsID(t *testing.T) {
	ts, s := configured(t, func(srv *Server) {
		srv.Channels = []notify.Channel{notify.Slack}
		srv.Webhooks = &webhooks.Keeper{Store: srv.Store, Hosts: []string{"hooks.example.org"}}
	})
	dev := mustBranch(t, s, "acme-api", "dev")
	base := ts.URL + "/v1/vulns/acme-api/dev/notify/"
	for _, c := range []struct {
		route, medium, address, missing string
	}{
		{"google_chat", store.MediumGoogleChat, webhookA, "no such webhook"},
		{"webhook", store.MediumWebhook, "https://hooks.example.org/in", "no such webhook"},
		{"slack", "slack", "https://hooks.slack.com/services/T/B/x", "no such target"},
	} {
		if _, err := s.AddTarget(dev.ID, c.medium, c.address); err != nil {
			t.Fatal(err)
		}
		added, err := s.Targets(dev.ID)
		if err != nil || len(added) != 1 {
			t.Fatalf("targets = %v, %v", added, err)
		}
		id := added[0].ID
		res, raw := send(t, "DELETE", base+c.route+"/twelve", token, "")
		says(t, c.route+" with no number", res, raw, http.StatusBadRequest, `id \"twelve\" is not a number`)
		res, raw = send(t, "DELETE", base+c.route+"/9999", token, "")
		says(t, c.route+" with an unknown id", res, raw, http.StatusNotFound, c.missing)
		res, raw = send(t, "DELETE", base+c.route+"/"+itoa(id), token, "")
		says(t, c.route, res, raw, http.StatusOK, `"branch": "dev"`)
		if targets, _ := s.Targets(dev.ID); len(targets) != 0 {
			t.Errorf("%s left %v", c.route, targets)
		}
	}
}

// A webhook is added through the route of its kind, and its address is not said back.
func TestAddingAWebhookForEvents(t *testing.T) {
	ts, s := configured(t, func(srv *Server) {
		srv.Webhooks = &webhooks.Keeper{Store: srv.Store, Hosts: []string{"hooks.example.org"}}
	})
	path := ts.URL + "/v1/vulns/acme-api/dev/notify/webhook"
	res, raw := send(t, "POST", path, token, `{"url": "https://hooks.example.org/a-long-path-kept-back"}`)
	if res.StatusCode != http.StatusOK || strings.Contains(string(raw), "a-long-path") {
		t.Fatalf("adding = %d: %s", res.StatusCode, raw)
	}
	targets, _ := s.Targets(mustBranch(t, s, "acme-api", "dev").ID)
	if len(targets) != 1 || targets[0].Medium != store.MediumWebhook {
		t.Errorf("stored = %v", targets)
	}
	res, raw = send(t, "POST", path, token, `{"url": "https://elsewhere.example.org/in"}`)
	says(t, "a host not allowed", res, raw, http.StatusBadRequest, "")
}

// A grant is taken back by whoever may give it, and an id that names none answers as one
// that does not exist.
func TestTakingAGrantBack(t *testing.T) {
	w := isolation(t)
	code, raw := w.as(t, projAdmn, "POST", "/v1/grants",
		map[string]string{"role": "viewer", "login": "new@example.org", "project": "databridge"})
	if code != http.StatusCreated {
		t.Fatalf("granting = %d: %s", code, raw)
	}
	var g store.Grant
	if err := json.Unmarshal([]byte(raw), &g); err != nil {
		t.Fatal(err)
	}
	path := "/v1/grants/" + itoa(g.ID)
	for _, c := range []struct {
		login, path string
		want        int
	}{
		{owner, "/v1/grants/nothing", http.StatusNotFound},
		{owner, "/v1/grants/9999", http.StatusNotFound},
		{outsider, path, http.StatusNotFound},
		{analyst, path, http.StatusForbidden},
		// A scan stops at what is no digit, so this names the grant: see the changelog's
		// FollowUps.
		{projAdmn, path + "abc", http.StatusNoContent},
		{projAdmn, path, http.StatusNotFound},
	} {
		if code, body := w.as(t, c.login, "DELETE", c.path, nil); code != c.want {
			t.Errorf("%s DELETE %s = %d, want %d: %s", c.login, c.path, code, c.want, body)
		}
	}
}

// A campaign is planned in a project, and refused for a period too short or for assets that
// hold no package.
func TestPlanningACampaign(t *testing.T) {
	plans := planner{}
	ts, s := configured(t, func(srv *Server) { srv.Research = &plans })
	if _, err := s.AddProject("acme", "Acme", owner); err != nil {
		t.Fatal(err)
	}
	path := ts.URL + "/v1/research"
	res, raw := send(t, "POST", path, token, `{"project": "acme", "every": "168h"}`)
	says(t, "planning", res, raw, http.StatusAccepted, `"state": "planned"`)
	res, raw = send(t, "POST", path, token, `{"project": "acme", "every": "1m"}`)
	says(t, "a period under an hour", res, raw, http.StatusBadRequest, "every is a duration")
	plans.err = research.ErrNoAsset
	res, raw = send(t, "POST", path, token, `{"project": "acme"}`)
	says(t, "assets with no package", res, raw, http.StatusNotFound, research.ErrNoAsset.Error())
}

// A campaign is answered, and run again, by an id that names it; the two routes say
// differently that it does not.
func TestReadingAndRunningACampaign(t *testing.T) {
	w := isolation(t)
	id, err := w.store.AddCampaign(store.Campaign{Name: "a look", ProjectID: w.acme.ID, Plan: []byte(`{}`), CreatedBy: owner})
	if err != nil {
		t.Fatal(err)
	}
	path := "/v1/research/" + itoa(id)
	for _, c := range []struct {
		login, method, path string
		want                int
		words               string
	}{
		{owner, "GET", path, http.StatusOK, `"a look"`},
		{owner, "GET", "/v1/research/nothing", http.StatusNotFound, "no such campaign"},
		{owner, "GET", "/v1/research/9999", http.StatusNotFound, "no such campaign"},
		{analyst, "GET", path, http.StatusNotFound, "no such campaign"},
		{owner, "POST", "/v1/research/nothing/run", http.StatusConflict, "no such campaign, or it is running"},
		{owner, "POST", "/v1/research/9999/run", http.StatusConflict, "no such campaign, or it is running"},
		{analyst, "POST", path + "/run", http.StatusNotFound, "no such campaign, or it is running"},
		{owner, "POST", path + "/run", http.StatusAccepted, `"state": "planned"`},
	} {
		if code, body := w.as(t, c.login, c.method, c.path, nil); code != c.want || !strings.Contains(body, c.words) {
			t.Errorf("%s %s %s = %d: %s, want %d saying %q", c.login, c.method, c.path, code, body, c.want, c.words)
		}
	}
}

// A body too large for its route is refused before anything is done with it.  Most routes
// read 8 KiB, and planning research 16 KiB.
func TestBodiesAreBounded(t *testing.T) {
	const tooLarge = "http: request body too large"
	padded := func(field string, size int) string {
		return fmt.Sprintf(`{%q: %q}`, field, strings.Repeat("x", size))
	}
	ts, _ := configured(t, func(srv *Server) {
		srv.Ask = &asker{}
		srv.Org = org{}
		srv.Research = &planner{}
	})
	for _, c := range []struct {
		path, field string
		size, want  int
		refused     string
	}{
		{"/v1/threats/triage", "reason", 9 << 10, http.StatusBadRequest, tooLarge},
		{"/v1/ask", "question", 9 << 10, http.StatusBadRequest, tooLarge},
		{"/v1/branches", "repository", 9 << 10, http.StatusBadRequest, tooLarge},
		{"/v1/checks", "repository", 9 << 10, http.StatusBadRequest, tooLarge},
		{"/v1/research", "name", 17 << 10, http.StatusBadRequest, tooLarge},
		// Past the 8 KiB of the others, within research's own: the next thing it answers
		// is that no project is there to plan in, so the body was read.
		{"/v1/research", "name", 9 << 10, http.StatusForbidden, "on no project"},
	} {
		res, raw := send(t, "POST", ts.URL+c.path, token, padded(c.field, c.size))
		says(t, fmt.Sprintf("%s with %d bytes", c.path, c.size), res, raw, c.want, c.refused)
	}
	for _, path := range []string{"/v1/threats/triage", "/v1/ask", "/v1/branches", "/v1/checks", "/v1/research"} {
		res, raw := send(t, "POST", ts.URL+path, token, `{"nonsense": 1}`)
		says(t, path+" with an unknown field", res, raw, http.StatusBadRequest, "unknown field")
	}
}

// The record says a token added a user when no one signed in did.
func TestAUserAddedByAToken(t *testing.T) {
	ts, _ := peopleSetup(t)
	res, raw := send(t, "PUT", ts.URL+"/v1/users/guest@example.org", token, "")
	says(t, "adding", res, raw, http.StatusCreated, `"added_by": "a token"`)
	res, raw = send(t, "DELETE", ts.URL+"/v1/users/guest@example.org", token, "")
	says(t, "removing", res, raw, http.StatusOK, `"users": []`)
}

// A comparison of checks answers 404 for each way it has nothing to compare.
func TestChangesBetweenChecks(t *testing.T) {
	ts, s, _ := setup(t)
	b := mustBranch(t, s, "acme-api", "main")
	first := complete(t, s, b)
	base := ts.URL + "/v1/vulns/acme-api/main/checks/"
	res, raw := send(t, "GET", base+"latest/changes", token, "")
	says(t, "no earlier revision", res, raw, http.StatusNotFound, "no earlier check of acme-api/main")
	res, raw = send(t, "GET", base+"9999/changes", token, "")
	says(t, "an unknown check", res, raw, http.StatusNotFound, store.ErrNotFound.Error())
	res, raw = send(t, "GET", base+"latest/changes?since=9999", token, "")
	says(t, "since an unknown check", res, raw, http.StatusNotFound, "since: no check 9999 of acme-api/main")
	res, raw = send(t, "GET", base+"latest/changes?since="+itoa(first), token, "")
	says(t, "since itself", res, raw, http.StatusOK, "")
}

// An alert named by no id answers as one that does not exist, whatever the id is.
func TestAnAlertNamedByNoID(t *testing.T) {
	ts, _, _ := setup(t)
	for _, id := range []string{"nothing", "9999"} {
		res, raw := send(t, "POST", ts.URL+"/v1/alerts/"+id+"/resolve", token, "")
		says(t, "alert "+id, res, raw, http.StatusNotFound, "no alert "+id)
	}
}

// Moving a repository and a group's members answer for what does not exist.
func TestWhatAProjectOrGroupDoesNotHold(t *testing.T) {
	w := isolation(t)
	for _, c := range []struct {
		method, path string
		want         int
		words        string
	}{
		{"PUT", "/v1/projects/acme/repositories/nowhere", http.StatusNotFound, "no repository nowhere in acme"},
		{"DELETE", "/v1/projects/acme/repositories/shop", http.StatusNotFound, "no repository shop in acme"},
		{"DELETE", "/v1/groups/nobody", http.StatusNotFound, `no group is called \"nobody\"`},
		{"PUT", "/v1/groups/nobody/members/a@example.org", http.StatusNotFound, `no group is called \"nobody\"`},
	} {
		if code, body := w.as(t, owner, c.method, c.path, nil); code != c.want || !strings.Contains(body, c.words) {
			t.Errorf("%s %s = %d: %s", c.method, c.path, code, body)
		}
	}
}

// A pipeline creates a subject only in a project that exists, naming one.
func TestAnSBOMForAProjectThatDoesNotExist(t *testing.T) {
	ts, _, _ := requestServer(t)
	res, raw := send(t, "PUT", ts.URL+"/v1/vulns/api-image/production/sbom?project=nowhere", pipelineToken, cdx)
	says(t, "an upload", res, raw, http.StatusNotFound, "no such project: nowhere")
}
