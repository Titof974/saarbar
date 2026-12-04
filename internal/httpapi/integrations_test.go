package httpapi

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/store"
)

const verifierToken = "verifier-s3cret"

// verifierRoutes are what a platform verifying the threats at run time reads and writes back.
var verifierRoutes = []string{"GET /v1/threats", "GET /v1/threats/{id}", "GET /v1/organization/repositories",
	"POST /v1/threats/triage", "POST /v1/threats/{id}/notes"}

func integrationServer(t *testing.T) (*httptest.Server, *store.Store, *Server) {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	seed(t, s, "acme-api", "https://git.example.org/acme/api", "main")
	b, _ := s.FindBranch("acme-api", "main")
	check, _ := s.QueueCheck(b.ID, store.TriggerSchedule)
	if err := s.CompleteCheck(check, store.Result{Revision: "abc", Findings: []store.Finding{{OSVID: "GHSA-5",
		Aliases: []string{"CVE-2026-5"}, Ecosystem: "npm", Package: "lodash", Version: "4.17.20", FixedVersion: "4.17.21",
		Severity: store.SeverityHigh, Summary: "Prototype pollution"}}}); err != nil {
		t.Fatal(err)
	}
	srv := &Server{Store: s, Trigger: &trigger{}, Token: token, DefaultPeriod: time.Hour, Timezone: "UTC",
		Integrations: []Integration{{Name: "verifier", Token: verifierToken, Routes: verifierRoutes}},
		Log:          slog.New(slog.NewTextHandler(io.Discard, nil))}
	if err := srv.CheckIntegrations(); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, s, srv
}

// An integration's token lets it in on its routes and nowhere else, where it is answered
// as no token is.
func TestAnIntegrationIsLetInOnItsRoutesAlone(t *testing.T) {
	ts, _, _ := integrationServer(t)
	for _, path := range []string{"/v1/threats", "/v1/threats/CVE-2026-5"} {
		if res, raw := send(t, "GET", ts.URL+path, verifierToken, ""); res.StatusCode != http.StatusOK {
			t.Errorf("GET %s = %d: %s", path, res.StatusCode, raw)
		}
	}
	refused := []struct{ method, path, body string }{
		{"GET", "/v1/vulns", ""},
		{"GET", "/dashboard", ""},
		// More specific than /v1/threats/{id}, so a route of its own.
		{"GET", "/v1/threats/history", ""},
		{"PUT", "/v1/threats/CVE-2026-5/follow", `{"followed": true}`},
		{"POST", "/v1/vulns/acme-api/main/check", ""},
		{"POST", "/v1/checks", `{"repository": "acme-api", "branch": "main"}`},
		{"GET", "/metrics", ""},
		// A method the route does not take.
		{"DELETE", "/v1/threats/CVE-2026-5", ""},
	}
	for _, rq := range refused {
		res, raw := send(t, rq.method, ts.URL+rq.path, verifierToken, rq.body)
		if res.StatusCode != http.StatusUnauthorized || res.Header.Get("WWW-Authenticate") == "" {
			t.Errorf("%s %s = %d %s, want 401", rq.method, rq.path, res.StatusCode, raw)
		}
	}
	// The token counts in the Authorization header only, never from a link.
	if res, _ := send(t, "GET", ts.URL+"/v1/threats?token="+verifierToken, "", ""); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("the token in the query = %d, want 401", res.StatusCode)
	}
	// The main token is unchanged beside it.
	if res, _ := send(t, "GET", ts.URL+"/v1/threats/history", token, ""); res.StatusCode != http.StatusOK {
		t.Errorf("the main token = %d", res.StatusCode)
	}
}

// What an integration decides and notes is recorded by its name, and it is a reader of its
// own.
func TestAnIntegrationIsRecordedByItsName(t *testing.T) {
	ts, s, _ := integrationServer(t)
	if res, raw := send(t, "POST", ts.URL+"/v1/threats/triage", verifierToken, `{"repository": "acme-api",
		"branch": "main", "threat": "CVE-2026-5", "action": "confirm",
		"reason": "reproduced by the verifier's finding AF-12"}`); res.StatusCode != http.StatusCreated {
		t.Fatalf("triage = %d: %s", res.StatusCode, raw)
	}
	if res, raw := send(t, "POST", ts.URL+"/v1/threats/CVE-2026-5/notes", verifierToken,
		`{"body": "not reproduced on staging"}`); res.StatusCode != http.StatusCreated {
		t.Fatalf("note = %d: %s", res.StatusCode, raw)
	}
	_, raw := send(t, "GET", ts.URL+"/v1/threats/CVE-2026-5", verifierToken, "")
	var d ThreatDetail
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	if len(d.Branches) != 1 || d.Branches[0].Decision == nil || d.Branches[0].Decision.By != "verifier" {
		t.Errorf("decision = %+v, want it by verifier", d.Branches)
	}
	if len(d.Notes) != 1 || d.Notes[0].By != "verifier" {
		t.Errorf("notes = %+v, want one by verifier", d.Notes)
	}
	// Its marks are its own, not those of every token.
	if err := s.Follow("verifier", []string{"CVE-2026-5", "GHSA-5"}, true); err != nil {
		t.Fatal(err)
	}
	followed := func(bearer string) bool {
		t.Helper()
		_, raw := send(t, "GET", ts.URL+"/v1/threats/CVE-2026-5", bearer, "")
		var d ThreatDetail
		if err := json.Unmarshal(raw, &d); err != nil {
			t.Fatal(err)
		}
		return d.Followed
	}
	if !followed(verifierToken) {
		t.Error("verifier does not read back its own mark")
	}
	if followed(token) {
		t.Error("the main token reads verifier's mark")
	}
}

// A route the server does not have is reported at start, rather than leaving the
// integration let in nowhere.
func TestAnIntegrationRouteIsARouteOfTheServer(t *testing.T) {
	for _, route := range []string{"GET /v1/threat/{id}", "GET /v1/threats/{name}", "POST /v1/threats"} {
		srv := &Server{Integrations: []Integration{{Name: "verifier", Token: verifierToken, Routes: []string{route}}}}
		if err := srv.CheckIntegrations(); err == nil || !strings.Contains(err.Error(), route) {
			t.Errorf("%s = %v, want it named", route, err)
		}
	}
	srv := &Server{Integrations: []Integration{{Name: "verifier", Token: verifierToken, Routes: verifierRoutes}}}
	if err := srv.CheckIntegrations(); err != nil {
		t.Error(err)
	}
}

// The public listener lets an integration in as the main one does, on its routes alone.
func TestAnIntegrationOnThePublicListener(t *testing.T) {
	_, _, srv := integrationServer(t)
	srv.Public = &Public{URL: must(url.Parse("https://saarbar.example.org")),
		Proxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}}
	public := httptest.NewServer(srv.PublicHandler())
	t.Cleanup(public.Close)
	b := &browser{t: t, server: public, cookies: map[string]string{}}
	bearer := map[string]string{"Authorization": "Bearer " + verifierToken}
	if res := b.do("GET", "/v1/threats/CVE-2026-5", bearer); res.StatusCode != http.StatusOK {
		t.Errorf("its route = %d", res.StatusCode)
	}
	for _, path := range []string{"/v1/vulns", "/v1/me", "/dashboard"} {
		if res := b.do("GET", path, bearer); res.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s = %d, want 401", path, res.StatusCode)
		}
	}
}

// An integration naming no project leaves what it creates unassigned, as an admin does,
// however many projects there are.
func TestAnIntegrationCreatesUnassigned(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	for _, slug := range []string{"example-a", "example-b"} {
		if _, err := s.AddProject(slug, slug, owner); err != nil {
			t.Fatal(err)
		}
	}
	srv := &Server{Store: s, Trigger: &trigger{}, Requester: &requester{store: s, finished: true}, Token: token,
		DefaultPeriod: time.Hour, RequestWait: time.Minute,
		Integrations: []Integration{{Name: "builder", Token: verifierToken,
			Routes: []string{"PUT /v1/vulns/{repository}/{branch}/sbom"}}},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	if res, raw := send(t, "PUT", ts.URL+"/v1/vulns/api-image/production/sbom", verifierToken, cdx); res.StatusCode != http.StatusOK ||
		!strings.Contains(string(raw), `"uploaded_by": "builder"`) {
		t.Fatalf("upload = %d %s", res.StatusCode, raw)
	}
	if project, err := s.RepositoryProject("api-image"); err != nil || project != store.Unassigned {
		t.Errorf("the subject is in project %d, %v, want none", project, err)
	}
}

// An integration the configuration holds to projects sees and acts on those alone, as a
// pipeline uploading its own image's SBOM should: another project's subjects are as if they
// did not exist, and what it creates lands in its project.
func TestAnIntegrationIsHeldToItsProjects(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	projects := map[string]int64{}
	for _, slug := range []string{"shop", "lab"} {
		p, err := s.AddProject(slug, slug, owner)
		if err != nil {
			t.Fatal(err)
		}
		projects[slug] = p.ID
		if _, err := s.EnsureSBOMBranch(p.ID, slug+"-image", "production"); err != nil {
			t.Fatal(err)
		}
	}
	const boundToken = "example-builder-token-of-32-characters"
	srv := &Server{Store: s, Trigger: &trigger{}, Requester: &requester{store: s, finished: true}, Token: token,
		DefaultPeriod: time.Hour, RequestWait: time.Minute,
		Integrations: []Integration{
			{Name: "builder", Token: verifierToken, Projects: []string{"shop"},
				Routes: []string{"PUT /v1/vulns/{repository}/{branch}/sbom", "GET /v1/vulns"}},
			{Name: "stray", Token: boundToken, Projects: []string{"gone"},
				Routes: []string{"PUT /v1/vulns/{repository}/{branch}/sbom", "GET /v1/vulns"}}},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	for _, tc := range []struct {
		path   string
		bearer string
		want   int
	}{
		{"/v1/vulns/shop-image/production/sbom", verifierToken, http.StatusOK},
		{"/v1/vulns/lab-image/production/sbom", verifierToken, http.StatusNotFound},
		{"/v1/vulns/new-image/production/sbom", verifierToken, http.StatusOK},
		{"/v1/vulns/other-image/production/sbom?project=lab", verifierToken, http.StatusNotFound},
		{"/v1/vulns/shop-image/production/sbom", boundToken, http.StatusNotFound},
	} {
		if res, raw := send(t, "PUT", ts.URL+tc.path, tc.bearer, cdx); res.StatusCode != tc.want {
			t.Errorf("PUT %s = %d %s, want %d", tc.path, res.StatusCode, raw, tc.want)
		}
	}
	if project, err := s.RepositoryProject("new-image"); err != nil || project != projects["shop"] {
		t.Errorf("a new subject is in project %d, %v, want the integration's own", project, err)
	}
	if _, err := s.RepositoryProject("other-image"); err == nil {
		t.Error("a subject was created in a project the integration does not hold")
	}

	listed := func(bearer string) []string {
		res, raw := send(t, "GET", ts.URL+"/v1/vulns", bearer, "")
		if res.StatusCode != http.StatusOK {
			t.Fatalf("GET /v1/vulns = %d %s", res.StatusCode, raw)
		}
		var answer struct {
			Branches []struct {
				Branch store.Branch `json:"branch"`
			} `json:"branches"`
		}
		if err := json.Unmarshal(raw, &answer); err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, b := range answer.Branches {
			names = append(names, b.Branch.Repository)
		}
		return names
	}
	if names := listed(verifierToken); strings.Join(names, ",") != "new-image,shop-image" {
		t.Errorf("the integration lists %v, want its project's subjects alone", names)
	}
	// A project named that does not exist gives nothing, rather than every project.
	if names := listed(boundToken); len(names) != 0 {
		t.Errorf("an integration held to a missing project lists %v", names)
	}
}
