package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/git"
	"github.com/canarytech-io/saarbar/internal/gitaccess"
	"github.com/canarytech-io/saarbar/internal/secrets"
	"github.com/canarytech-io/saarbar/internal/store"
)

// testRepositorySecret is a token made for the tests, which nothing the server answers or
// records may hold.
const testRepositorySecret = "glpat-test-0000-not-a-real-token"

// A person who may add branches to one project, and only to it.
const projectAdder = "adder@example.org"

// host stands for the git hosts: it answers the branches of the addresses it holds to a
// caller with the right token, and records how each was asked.
type host struct {
	mu       sync.Mutex
	branches map[string][]string
	asked    []git.Auth
	hostKey  string
}

func (h *host) list(_ context.Context, url string, auth git.Auth) ([]string, string, string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.asked = append(h.asked, auth)
	held, ok := h.branches[url]
	switch {
	case strings.Contains(url, "unreachable"):
		return nil, "", "", errors.New("git ls-remote: exit status 128: fatal: unable to access '" + url +
			"': Could not resolve host: unreachable.example.org (Domain name not found)")
	case !ok:
		return nil, "", "", errors.New("git ls-remote: exit status 128: remote: Repository not found.")
	case auth.SSHKey == "" && auth.Secret != testRepositorySecret:
		return nil, "", "", errors.New("git ls-remote: exit status 128: fatal: Authentication failed for '" + url + "'")
	}
	learned := ""
	if auth.SSHKey != "" && auth.KnownHosts == "" {
		learned = h.hostKey
	}
	return held, "main", learned, nil
}

func (h *host) last() git.Auth {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.asked[len(h.asked)-1]
}

type repositoryWorld struct {
	settingsWorld
	host   *host
	keeper *gitaccess.Keeper
	// project is the one the person who adds branches holds the role on.
	project store.Project
}

func repositoryServer(t *testing.T, sealed bool) repositoryWorld {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	p, err := s.AddProject("shop", "Shop", owner)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutRole("adds branches", "", []string{store.PermBranches}, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddGrant("adds branches", projectAdder, "", p.ID, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddUser("someone@example.org", owner); err != nil {
		t.Fatal(err)
	}
	hostKey, err := gitaccess.NewKey("")
	if err != nil {
		t.Fatal(err)
	}
	h := &host{hostKey: "git.example.org " + hostKey.Public, branches: map[string][]string{
		"git@git.example.org:acme/widgets.git":         {"dev", "main"},
		"https://gitlab.example.org/acme/tools.git":    {"main", "release/1"},
		"https://forgejo.example.org/acme/gadgets.git": {"main"},
	}}
	keeper := &gitaccess.Keeper{Store: s, List: h.list}
	if sealed {
		if keeper.Sealer, err = secrets.New(bytes.Repeat([]byte{7}, secrets.KeySize)); err != nil {
			t.Fatal(err)
		}
	}
	who := &signer{store: s}
	srv := &Server{Store: s, Trigger: &trigger{}, DefaultPeriod: time.Hour, Timezone: "UTC", Owners: []string{owner},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Repositories: keeper, Workdir: t.TempDir()}
	return repositoryWorld{settingsWorld: settingsWorld{ts: who.serve(t, srv), who: who, store: s}, host: h,
		keeper: keeper, project: p}
}

// repositories is the keeper the server reaches the repositories with.
func (w repositoryWorld) repositories() *gitaccess.Keeper { return w.keeper }

// call sends a request as login and decodes the answer, holding it to carry no secret.
func (w repositoryWorld) call(t *testing.T, login, method, path, body string) (int, map[string]any) {
	t.Helper()
	res, raw := w.send(t, login, method, path, body)
	for _, secret := range []string{testRepositorySecret, "PRIVATE KEY", "v1:"} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("%s %s answered a secret: %s", method, path, raw)
		}
	}
	answer := map[string]any{}
	if len(raw) > 0 && raw[0] == '{' {
		if err := json.Unmarshal(raw, &answer); err != nil {
			t.Fatalf("%s %s: %v: %s", method, path, err, raw)
		}
	}
	return res.StatusCode, answer
}

func TestAnAdminAddsARepositoryOverSSH(t *testing.T) {
	w := repositoryServer(t, true)
	code, a := w.call(t, owner, "POST", "/v1/settings/repositories",
		`{"method": "ssh", "host": "gitea", "address": "git@git.example.org:acme/widgets.git", "project": "shop"}`)
	if code != http.StatusCreated {
		t.Fatalf("adding = %d: %v", code, a)
	}
	public, _ := a["public_key"].(string)
	if a["repository"] != "widgets" || a["project"] != "shop" || !strings.HasPrefix(public, "ssh-ed25519 ") ||
		!strings.HasSuffix(public, " saarbar@widgets") || a["key_fingerprint"] != gitaccess.Fingerprint(public) {
		t.Errorf("added = %v", a)
	}
	// The private key is kept sealed, and opens to the half of the public key.
	kept, err := w.store.RepositoryAccessNamed("widgets")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(kept.Secret, "v1:") {
		t.Errorf("the key is kept as %q", kept.Secret[:10])
	}

	// The host has the key now: the server reaches it, and keeps its keys.
	code, a = w.call(t, owner, "POST", "/v1/settings/repositories/widgets/connect", "")
	if code != http.StatusOK {
		t.Fatalf("connecting = %d: %v", code, a)
	}
	auth := w.host.last()
	if !strings.Contains(auth.SSHKey, "OPENSSH PRIVATE KEY") || auth.KnownHosts != "" || !auth.Restrict {
		t.Errorf("asked with %+v", auth)
	}
	if hostKeys, _ := a["host_keys"].([]any); len(hostKeys) != 1 || a["head"] != "main" ||
		!slices.Equal(strings.Fields(strings.Trim(strings.ReplaceAll(jsonOf(a["available"]), ",", " "), "[]")),
			[]string{`"dev"`, `"main"`}) {
		t.Errorf("connected = %v", a)
	}
	// The next contact is held to those keys.
	w.call(t, owner, "POST", "/v1/settings/repositories/widgets/connect", "")
	if w.host.last().KnownHosts != w.host.hostKey {
		t.Errorf("the next contact knows %q", w.host.last().KnownHosts)
	}

	code, list := w.call(t, owner, "GET", "/v1/settings/repositories", "")
	if code != http.StatusOK || list["encryption"] != true || !strings.Contains(jsonOf(list), `"repository":"widgets"`) {
		t.Errorf("listing = %d: %v", code, list)
	}
	// The organization's repositories are not listed there.
	seed(t, w.store, "acme-api", "https://git.example.org/acme/api", "main")
	if _, list = w.call(t, owner, "GET", "/v1/settings/repositories", ""); strings.Contains(jsonOf(list), "acme-api") {
		t.Errorf("listing = %v", list)
	}
}

func jsonOf(v any) string {
	raw, _ := json.Marshal(v)
	return string(raw)
}

func TestAnAdminAddsARepositoryOverHTTPS(t *testing.T) {
	w := repositoryServer(t, true)
	code, a := w.call(t, owner, "POST", "/v1/settings/repositories",
		`{"method": "token", "host": "gitlab", "address": "https://gitlab.example.org/acme/tools.git", "secret": "`+testRepositorySecret+`"}`)
	if code != http.StatusCreated {
		t.Fatalf("adding = %d: %v", code, a)
	}
	auth := w.host.last()
	if auth.Origin != "https://gitlab.example.org/" || auth.Username != "oauth2" || auth.Secret != testRepositorySecret ||
		auth.GitHubToken != "" || !auth.Restrict {
		t.Errorf("asked with %+v", auth)
	}
	if a["repository"] != "tools" || a["secret_hint"] != "oken" || a["head"] != "main" || a["public_key"] != nil ||
		jsonOf(a["available"]) != `["main","release/1"]` {
		t.Errorf("added = %v", a)
	}

	// Credentials the host refuses are not kept, and the answer says so.
	code, a = w.call(t, owner, "POST", "/v1/settings/repositories",
		`{"method": "token", "host": "forgejo", "username": "ana", "address": "https://forgejo.example.org/acme/gadgets.git", "secret": "wrong"}`)
	if code != http.StatusBadRequest || !strings.Contains(a["error"].(string), "the host refused") {
		t.Errorf("a wrong token = %d: %v", code, a)
	}
	if _, err := w.store.RepositoryAccessNamed("gadgets"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("a refused repository was kept: %v", err)
	}
	// Gitea and Forgejo take a token with the account it belongs to.
	code, a = w.call(t, owner, "POST", "/v1/settings/repositories",
		`{"method": "token", "host": "forgejo", "address": "https://forgejo.example.org/acme/gadgets.git", "secret": "`+testRepositorySecret+`"}`)
	if code != http.StatusBadRequest || !strings.Contains(a["error"].(string), "account") {
		t.Errorf("a Forgejo token without its account = %d: %v", code, a)
	}
	code, a = w.call(t, owner, "POST", "/v1/settings/repositories",
		`{"method": "token", "host": "forgejo", "username": "ana", "address": "https://forgejo.example.org/acme/gadgets.git", "secret": "`+testRepositorySecret+`"}`)
	if code != http.StatusCreated || w.host.last().Username != "ana" || a["username"] != "ana" {
		t.Errorf("a Forgejo token = %d: %v", code, a)
	}
}

func TestWhatAnAddedRepositoryRefuses(t *testing.T) {
	w := repositoryServer(t, true)
	for _, c := range []struct {
		body string
		code int
	}{
		{`{"method": "agent", "address": "git@git.example.org:acme/widgets.git"}`, http.StatusBadRequest},
		{`{"method": "ssh", "host": "bitbucket", "address": "git@git.example.org:acme/widgets.git"}`, http.StatusBadRequest},
		{`{"method": "ssh", "address": "/srv/git/widgets"}`, http.StatusBadRequest},
		{`{"method": "ssh", "address": "git@git.example.org:acme/widgets.git", "name": "a/b"}`, http.StatusBadRequest},
		{`{"method": "token", "host": "gitlab", "address": "https://ana:pw@gitlab.example.org/acme/tools.git", "secret": "x"}`, http.StatusBadRequest},
		{`{"method": "token", "host": "gitlab", "address": "https://gitlab.example.org/acme/tools.git"}`, http.StatusBadRequest},
		{`{"method": "token", "host": "gitlab", "address": "https://gitlab.example.org/acme/nowhere.git", "secret": "` + testRepositorySecret + `"}`, http.StatusBadRequest},
		{`{"method": "ssh", "address": "git@git.example.org:acme/widgets.git", "project": "nowhere"}`, http.StatusNotFound},
	} {
		if code, a := w.call(t, owner, "POST", "/v1/settings/repositories", c.body); code != c.code {
			t.Errorf("%s = %d, want %d: %v", c.body, code, c.code, a)
		}
	}
	if code, a := w.call(t, owner, "POST", "/v1/settings/repositories",
		`{"method": "ssh", "address": "git@git.example.org:acme/widgets.git"}`); code != http.StatusCreated {
		t.Fatalf("adding = %d: %v", code, a)
	}
	// One name and one address hold one repository.
	for _, body := range []string{
		`{"method": "ssh", "address": "ssh://git@git.example.org/acme/widgets"}`,
		`{"method": "ssh", "address": "git@git.example.org:other/widgets.git"}`,
	} {
		if code, a := w.call(t, owner, "POST", "/v1/settings/repositories", body); code != http.StatusConflict {
			t.Errorf("%s = %d: %v", body, code, a)
		}
	}
	for _, path := range []string{"/v1/settings/repositories/nowhere/connect"} {
		if code, _ := w.call(t, owner, "POST", path, ""); code != http.StatusNotFound {
			t.Errorf("POST %s = %d", path, code)
		}
	}
}

// Only an admin adds a repository or touches how one is reached, even someone who may add
// branches to its project: the key and the credentials reach other systems.
func TestOnlyAnAdminManagesTheRepositories(t *testing.T) {
	w := repositoryServer(t, true)
	if code, a := w.call(t, owner, "POST", "/v1/settings/repositories",
		`{"method": "ssh", "address": "git@git.example.org:acme/widgets.git", "project": "shop"}`); code != http.StatusCreated {
		t.Fatalf("adding = %d: %v", code, a)
	}
	for _, r := range []struct{ method, path, body string }{
		{"GET", "/v1/settings/repositories", ""},
		{"POST", "/v1/settings/repositories", `{"method": "ssh", "address": "git@git.example.org:acme/other.git"}`},
		{"POST", "/v1/settings/repositories/widgets/connect", ""},
		{"PATCH", "/v1/settings/repositories/widgets", `{"new_key": true}`},
		{"DELETE", "/v1/settings/repositories/widgets", ""},
	} {
		if code, a := w.call(t, projectAdder, r.method, r.path, r.body); code != http.StatusForbidden {
			t.Errorf("%s %s by someone of the project = %d: %v", r.method, r.path, code, a)
		}
	}
	if _, err := w.store.RepositoryAccessNamed("widgets"); err != nil {
		t.Errorf("the repository went: %v", err)
	}
}

// Someone who may add branches to a repository's project chooses its branches, which are
// read from its host; others do not see it.
func TestBranchesOfARepositoryAddedByHand(t *testing.T) {
	w := repositoryServer(t, true)
	if code, a := w.call(t, owner, "POST", "/v1/settings/repositories",
		`{"method": "ssh", "address": "git@git.example.org:acme/widgets.git", "project": "shop"}`); code != http.StatusCreated {
		t.Fatalf("adding = %d: %v", code, a)
	}
	code, a := w.call(t, projectAdder, "POST", "/v1/branches",
		`{"repository": "widgets", "branches": ["main", "dev"], "notify": ["sec@example.org"]}`)
	if code != http.StatusCreated || jsonOf(a["added"]) != `["main","dev"]` || jsonOf(a["project"]) != `{"name":"Shop","slug":"shop"}` {
		t.Errorf("adding branches = %d: %v", code, a)
	}
	if code, a := w.call(t, projectAdder, "POST", "/v1/branches", `{"repository": "widgets", "branches": ["gone"]}`); code != http.StatusNotFound {
		t.Errorf("a branch the host does not hold = %d: %v", code, a)
	}
	if code, a := w.call(t, "someone@example.org", "POST", "/v1/branches", `{"repository": "widgets", "branches": ["main"]}`); code != http.StatusNotFound {
		t.Errorf("someone of no project = %d: %v", code, a)
	}
	b, err := w.store.FindBranch("widgets", "dev")
	if err != nil || b.ProjectID != w.project.ID || b.Source != store.SourceDashboard {
		t.Errorf("branch = %+v, %v", b, err)
	}
	// A repository not held, with no organization configured, is not found.
	if code, a := w.call(t, owner, "POST", "/v1/branches", `{"repository": "elsewhere", "branches": ["main"]}`); code != http.StatusNotFound {
		t.Errorf("a repository not held = %d: %v", code, a)
	}
}

func TestChangingHowARepositoryIsReached(t *testing.T) {
	w := repositoryServer(t, true)
	_, ssh := w.call(t, owner, "POST", "/v1/settings/repositories", `{"method": "ssh", "address": "git@git.example.org:acme/widgets.git"}`)
	w.call(t, owner, "POST", "/v1/settings/repositories/widgets/connect", "")
	code, a := w.call(t, owner, "PATCH", "/v1/settings/repositories/widgets", `{"new_key": true, "host": "forgejo"}`)
	if code != http.StatusOK || a["public_key"] == ssh["public_key"] || a["host"] != "forgejo" || jsonOf(a["host_keys"]) == "[]" {
		t.Errorf("a new key = %d: %v", code, a)
	}
	if code, a = w.call(t, owner, "PATCH", "/v1/settings/repositories/widgets", `{"forget_host_keys": true}`); code != http.StatusOK ||
		jsonOf(a["host_keys"]) != "[]" {
		t.Errorf("forgetting the host keys = %d: %v", code, a)
	}
	if code, a = w.call(t, owner, "PATCH", "/v1/settings/repositories/widgets", `{"secret": "x"}`); code != http.StatusBadRequest {
		t.Errorf("a secret for SSH = %d: %v", code, a)
	}

	w.call(t, owner, "POST", "/v1/settings/repositories",
		`{"method": "token", "host": "gitlab", "address": "https://gitlab.example.org/acme/tools.git", "secret": "`+testRepositorySecret+`"}`)
	// A token the host refuses is not kept; the one held stays.
	if code, a = w.call(t, owner, "PATCH", "/v1/settings/repositories/tools", `{"secret": "wrong"}`); code != http.StatusBadRequest {
		t.Errorf("a refused token = %d: %v", code, a)
	}
	if kept, _ := w.store.RepositoryAccessNamed("tools"); kept.SecretHint != "oken" {
		t.Errorf("the hint is %q", kept.SecretHint)
	}
	// A new host is checked with the token held.
	if code, a = w.call(t, owner, "PATCH", "/v1/settings/repositories/tools", `{"host": "github"}`); code != http.StatusOK ||
		a["host"] != "github" || w.host.last().Username != "x-access-token" || w.host.last().Secret != testRepositorySecret {
		t.Errorf("a new host = %d: %v, asked as %q", code, a, w.host.last().Username)
	}
	if code, a = w.call(t, owner, "PATCH", "/v1/settings/repositories/tools", `{"new_key": true}`); code != http.StatusBadRequest {
		t.Errorf("a key for HTTPS = %d: %v", code, a)
	}
	if code, _ = w.call(t, owner, "PATCH", "/v1/settings/repositories/nowhere", `{}`); code != http.StatusNotFound {
		t.Errorf("changing a missing repository = %d", code)
	}
	// The audit log says what changed, never to what.
	events, err := w.store.AuditEvents(50)
	if err != nil {
		t.Fatal(err)
	}
	var said []string
	for _, e := range events {
		if e.Kind == store.AuditRepositories {
			said = append(said, e.Detail)
		}
	}
	if len(said) < 4 || strings.Contains(strings.Join(said, "\n"), testRepositorySecret) {
		t.Errorf("audit = %q", said)
	}
}

func TestRemovingARepositoryAddedByHand(t *testing.T) {
	w := repositoryServer(t, true)
	w.call(t, owner, "POST", "/v1/settings/repositories", `{"method": "ssh", "address": "git@git.example.org:acme/widgets.git"}`)
	w.call(t, owner, "POST", "/v1/branches", `{"repository": "widgets", "branches": ["main"]}`)
	if code, a := w.call(t, owner, "DELETE", "/v1/settings/repositories/widgets", ""); code != http.StatusNoContent {
		t.Fatalf("removing = %d: %v", code, a)
	}
	if _, err := w.store.FindBranch("widgets", "main"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("the branch stayed: %v", err)
	}
	if code, _ := w.call(t, owner, "DELETE", "/v1/settings/repositories/widgets", ""); code != http.StatusNotFound {
		t.Errorf("removing it again = %d", code)
	}
}

// A host that cannot be reached is no fault of the caller's: 502, and nothing kept.
func TestAnUnreachableHost(t *testing.T) {
	w := repositoryServer(t, true)
	code, a := w.call(t, owner, "POST", "/v1/settings/repositories",
		`{"method": "token", "host": "gitea", "username": "ana", "address": "https://unreachable.example.org/acme/x.git", "secret": "`+testRepositorySecret+`"}`)
	if code != http.StatusBadGateway || strings.Contains(a["error"].(string), "refused") {
		t.Errorf("an unreachable host = %d: %v", code, a)
	}
	if _, err := w.store.RepositoryAccessNamed("x"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("the repository was kept: %v", err)
	}
}

// A repository kept under a secret key the server no longer has cannot be reached: the
// answer says so rather than try without its key.
func TestARepositoryWhenTheSecretKeyIsGone(t *testing.T) {
	w := repositoryServer(t, true)
	w.call(t, owner, "POST", "/v1/settings/repositories",
		`{"method": "token", "host": "gitea", "username": "ana", "address": "https://forgejo.example.org/acme/gadgets.git", "secret": "`+testRepositorySecret+`"}`)
	// The account changes, checked with the token held.
	code, a := w.call(t, owner, "PATCH", "/v1/settings/repositories/gadgets", `{"username": "bo"}`)
	if code != http.StatusOK || a["username"] != "bo" || w.host.last().Username != "bo" || w.host.last().Secret != testRepositorySecret {
		t.Errorf("a new account = %d: %v", code, a)
	}
	w.repositories().Sealer = nil
	for _, r := range []struct{ method, path, body string }{
		{"POST", "/v1/settings/repositories/gadgets/connect", ""},
		{"PATCH", "/v1/settings/repositories/gadgets", `{"username": "cy"}`},
	} {
		if code, a := w.call(t, owner, r.method, r.path, r.body); code != http.StatusConflict ||
			!strings.Contains(a["error"].(string), "secret key") {
			t.Errorf("%s %s without the secret key = %d: %v", r.method, r.path, code, a)
		}
	}
	if code, a := w.call(t, owner, "GET", "/v1/settings/repositories", ""); code != http.StatusOK || a["encryption"] != false {
		t.Errorf("listing = %d: %v", code, a)
	}
}

func TestRepositoriesWithoutASecretKey(t *testing.T) {
	w := repositoryServer(t, false)
	code, a := w.call(t, owner, "POST", "/v1/settings/repositories", `{"method": "ssh", "address": "git@git.example.org:acme/widgets.git"}`)
	if code != http.StatusConflict || !strings.Contains(a["error"].(string), "secret key") {
		t.Errorf("adding without a secret key = %d: %v", code, a)
	}
	res, raw := w.send(t, owner, "GET", "/settings", "")
	if res.StatusCode != http.StatusOK || !strings.Contains(string(raw), `id="add-repository" class="trigger" disabled`) {
		t.Errorf("the page without a secret key = %d", res.StatusCode)
	}
}

func TestAServerThatAddsNoRepository(t *testing.T) {
	w := settingsServer(t, true, true)
	if res, raw := w.send(t, owner, "GET", "/v1/settings/repositories", ""); res.StatusCode != http.StatusNotFound {
		t.Errorf("listing = %d: %s", res.StatusCode, raw)
	}
	if _, raw := w.send(t, owner, "GET", "/settings", ""); strings.Contains(string(raw), `id="repositories"`) {
		t.Error("the page offers to add repositories")
	}
}

// The settings page lists each repository added by hand, and its branches link to their
// pages; a branch's page links its commits and itself to the repository's own host.
func TestTheRepositoriesOnTheirPages(t *testing.T) {
	w := repositoryServer(t, true)
	w.call(t, owner, "POST", "/v1/settings/repositories",
		`{"method": "token", "host": "gitlab", "address": "https://gitlab.example.org/acme/tools.git", "secret": "`+testRepositorySecret+`"}`)
	w.call(t, owner, "POST", "/v1/branches", `{"repository": "tools", "branches": ["release/1"]}`)
	_, raw := w.send(t, owner, "GET", "/settings", "")
	page := string(raw)
	// The page is held to the policy every page is: no inline code, no style attribute.
	for _, found := range inlineCode(page) {
		t.Errorf("the settings page holds %s", found)
	}
	for _, want := range []string{`data-name="tools"`, `a token, over HTTPS · GitLab`, "kept, encrypted, ending in oken",
		`href="/dashboard/tools/release%2F1"`, `id="repository-setter"`} {
		if !strings.Contains(page, want) {
			t.Errorf("the settings page lacks %q", want)
		}
	}
	_, raw = w.send(t, owner, "GET", "/dashboard/tools/release%2F1", "")
	page = string(raw)
	for _, want := range []string{`"commitBase": "https://gitlab.example.org/acme/tools/-/commit/"`,
		`href="https://gitlab.example.org/acme/tools/-/tree/release/1"`} {
		if !strings.Contains(page, want) {
			t.Errorf("the branch's page lacks %q", want)
		}
	}
}
