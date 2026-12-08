package httpapi

import (
	"encoding/json"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/canarytech-io/saarbar/claude"
	"github.com/canarytech-io/saarbar/internal/store"
)

// apiServer serves the skills of the repository, and two tools as `saarbar mcp` lists them.
func apiServer(t *testing.T, skills fs.FS) *httptest.Server {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	srv := &Server{Store: s, Token: token, DefaultPeriod: time.Hour, Timezone: "UTC", Skills: skills,
		MCPTools: []MCPTool{
			{Name: "check", Description: "Has the saarbar server check a branch.",
				Params: []MCPParam{{Name: "commit", Description: "the commit to check", Required: true}}},
			{Name: "findings", Description: "Returns the latest check of a branch.", ReadOnly: true,
				Params: []MCPParam{{Name: "repository", Description: "the repository", Required: true}}},
		},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts
}

// Every route of the API is on the page, and nothing the router does not answer: the page
// lists the routes under /v1, and the three outside it a client calls.
func TestTheAPIPageListsEveryRoute(t *testing.T) {
	var routed []string
	for _, p := range (&Server{}).routes().patterns {
		method, path, ok := strings.Cut(p, " ")
		if !ok || method == "" {
			continue // the methodless catch-alls answer what no route does
		}
		if strings.HasPrefix(path, "/v1/") || path == "/healthz" || path == "/metrics" || path == "/mcp" {
			routed = append(routed, p)
		}
	}
	var listed []string
	for _, g := range apiRoutes {
		for _, r := range g.Routes {
			if slices.Contains(listed, r.Pattern) {
				t.Errorf("%s is listed twice", r.Pattern)
			}
			listed = append(listed, r.Pattern)
			if r.Summary == "" {
				t.Errorf("%s says nothing of what it does", r.Pattern)
			}
		}
	}
	for _, p := range routed {
		if !slices.Contains(listed, p) {
			t.Errorf("%s is routed but not on the API page", p)
		}
	}
	for _, p := range listed {
		if !slices.Contains(routed, p) {
			t.Errorf("%s is on the API page but not routed", p)
		}
	}
}

// The page shows the routes, each tool with its parameters, and each skill with the tools it
// calls and its file, and holds no token.
func TestTheAPIPageShowsTheToolsAndTheSkills(t *testing.T) {
	ts := apiServer(t, claude.Skills)
	res, body := do(t, ts, "GET", "/api")
	page, _ := body["_html"].(string)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET /api = %d", res.StatusCode)
	}
	for _, want := range []string{
		`<code class="route-path">/v1/vulns/{repository}/{branch}/checks/{id}/sbom</code>`,
		`<code>findings</code> <span class="tool-kind">reads</span>`,
		`<code>check</code> <span class="tool-kind acts">acts</span>`,
		`<dt><code>repository</code></dt><dd>the repository</dd>`,
		`<h3><code>/saarbar-fix [branch]</code></h3>`,
		`<h3><code>/saarbar-list [--ignored] [branch]</code></h3>`,
		`Calls <code>check</code>, <code>findings</code>.`,
		`-o ~/.claude/skills/saarbar-list/SKILL.md`,
		`# Fix the vulnerabilities saarbar reports on a branch`,
		`<span class="origin">http://127.0.0.1`,
		`<script defer src="/static/api.js"></script>`,
		`<a href="/api" aria-current="page">`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the page lacks %s", want)
		}
	}
	if strings.Contains(page, token) {
		t.Error("the page shows the token")
	}
	if found := inlineCode(page); len(found) > 0 {
		t.Errorf("the page holds %v", found)
	}
}

// A server started without the tools or the skills says so rather than showing empty lists.
func TestTheAPIPageWithoutToolsOrSkills(t *testing.T) {
	ts, _, _ := setup(t)
	_, body := do(t, ts, "GET", "/api")
	page, _ := body["_html"].(string)
	for _, want := range []string{"started without the list of tools", "carries no skill"} {
		if !strings.Contains(page, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
}

func TestTheSkillsAreServed(t *testing.T) {
	ts := apiServer(t, fstest.MapFS{
		"one/SKILL.md": {Data: []byte("---\nname: one\ndescription: \"Does one thing.\"\n" +
			"argument-hint: \"[branch]\"\n---\n\n# One\n")},
	})
	res, body := do(t, ts, "GET", "/v1/skills")
	raw, _ := json.Marshal(body)
	if res.StatusCode != http.StatusOK || string(raw) !=
		`{"skills":[{"argument_hint":"[branch]","description":"Does one thing.","name":"one","path":"/v1/skills/one"}]}` {
		t.Errorf("GET /v1/skills = %d %s", res.StatusCode, raw)
	}
	res, file := send(t, "GET", ts.URL+"/v1/skills/one", token, "")
	if res.StatusCode != http.StatusOK || res.Header.Get("Content-Type") != "text/markdown; charset=utf-8" ||
		!strings.HasSuffix(string(file), "# One\n") {
		t.Errorf("GET /v1/skills/one = %d %q %q", res.StatusCode, res.Header.Get("Content-Type"), file)
	}
	for _, path := range []string{"/v1/skills/two", "/v1/skills/..", "/v1/skills/one%2FSKILL.md"} {
		if res, _ := send(t, "GET", ts.URL+path, token, ""); res.StatusCode != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", path, res.StatusCode)
		}
	}
	// The skills are a caller's like everything else.
	if res, _ := send(t, "GET", ts.URL+"/v1/skills/one", "", ""); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("GET /v1/skills/one without the token = %d, want 401", res.StatusCode)
	}
}

func TestAServerWithNoSkillsListsNone(t *testing.T) {
	ts := apiServer(t, nil)
	_, body := do(t, ts, "GET", "/v1/skills")
	if raw, _ := json.Marshal(body); string(raw) != `{"skills":[]}` {
		t.Errorf("GET /v1/skills = %s", raw)
	}
	if res, _ := send(t, "GET", ts.URL+"/v1/skills/saarbar-fix", token, ""); res.StatusCode != http.StatusNotFound {
		t.Errorf("GET /v1/skills/saarbar-fix = %d, want 404", res.StatusCode)
	}
}

// The repository's skills each declare what Claude Code reads of them, under the name of
// their directory.
func TestTheRepositorySkillsDeclareThemselves(t *testing.T) {
	skills, err := (&Server{Skills: claude.Skills}).skills()
	if err != nil {
		t.Fatal(err)
	}
	if len(skills) < 2 {
		t.Fatalf("%d skills", len(skills))
	}
	for _, k := range skills {
		if !strings.Contains(k.Text, "\nname: "+k.Name+"\n") || k.Description == "" || k.ArgumentHint == "" {
			t.Errorf("%s: name, description %q, argument-hint %q", k.Name, k.Description, k.ArgumentHint)
		}
	}
}

// A SKILL.md checked out or saved with CRLF, as on Windows, declares what the same file
// with LF does.
func TestASkillWithCRLFIsRead(t *testing.T) {
	skill, err := parseSkill("---\r\nname: one\r\ndescription: \"Does one thing.\"\r\n" +
		"argument-hint: \"[branch]\"\r\n---\r\n\r\n# One\r\n")
	if err != nil {
		t.Fatal(err)
	}
	if skill.Description != "Does one thing." || skill.ArgumentHint != "[branch]" {
		t.Errorf("description %q, argument-hint %q", skill.Description, skill.ArgumentHint)
	}
}

func TestASkillWithoutAHeadIsRefused(t *testing.T) {
	for _, text := range []string{"# One\n", "---\nname: one\n"} {
		if _, err := parseSkill(text); err == nil {
			t.Errorf("%q was read", text)
		}
	}
}
