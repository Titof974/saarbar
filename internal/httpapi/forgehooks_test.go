package httpapi

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/secrets"
	"github.com/canarytech-io/saarbar/internal/store"
	"github.com/canarytech-io/saarbar/internal/webhooks"
)

// hookWorld is a server reading forges' webhooks, on its main listener with a token, and on
// its public one, where whoever the signer is set to is signed in.
type hookWorld struct {
	main, public *httptest.Server
	store        *store.Store
	trigger      *trigger
	keeper       *webhooks.Keeper
	who          *signer
}

func hookServer(t *testing.T) hookWorld {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	seed(t, s, "widgets", "git@github.com:acme/widgets.git", "main")
	sealer, err := secrets.New(bytes.Repeat([]byte{3}, secrets.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	w := hookWorld{store: s, trigger: &trigger{},
		keeper: &webhooks.Keeper{Store: s, Sealer: sealer, Hosts: []string{"hooks.example.org"}}, who: &signer{store: s}}
	srv := &Server{Store: s, Trigger: w.trigger, Requester: &requester{store: s, id: 51}, Token: token, Webhooks: w.keeper,
		DefaultPeriod: time.Hour, RequestWait: time.Minute, Owners: []string{owner},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	w.public = w.who.serve(t, srv)
	w.main = httptest.NewServer(srv.Handler())
	t.Cleanup(w.main.Close)
	return w
}

// read has the server read a forge's deliveries, for its public host, and answers the secret
// it made.
func (w hookWorld) read(t *testing.T, forge string, events ...string) string {
	t.Helper()
	return w.readFor(t, forge, nil, events...)
}

// readFor has the server read a forge's deliveries for the hosts given, and answers the
// secret it made.  The repository the tests check is on github.com, which a test gives the
// other forges to have them act on it.
func (w hookWorld) readFor(t *testing.T, forge string, hosts []string, events ...string) string {
	t.Helper()
	in := webhooks.IncomingInput{Events: events}
	if hosts != nil {
		in.Hosts = &hosts
	}
	secret, err := w.keeper.SetIncoming(forge, in, owner)
	if err != nil {
		t.Fatal(err)
	}
	return secret
}

// call makes a request on the public listener as someone signed in, and answers its status,
// its JSON and its body.
func (w hookWorld) call(t *testing.T, login, method, path, body string) (int, map[string]any, string) {
	t.Helper()
	w.who.user = as(login)
	req, _ := http.NewRequest(method, w.public.URL+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	var answer map[string]any
	_ = json.Unmarshal(raw, &answer)
	return res.StatusCode, answer, string(raw)
}

// deliveries counts the deliveries made, so that each says something of its own.
var deliveries atomic.Int64

// deliver posts a delivery as a forge does: no token, its event in a header, signed.  As a
// forge's do, by the times they give, no two deliveries of an object read alike.
func deliver(t *testing.T, ts *httptest.Server, forge, event, secret, body string) (int, map[string]any) {
	t.Helper()
	if rest, ok := strings.CutPrefix(body, "{"); ok && strings.Contains(rest, ":") {
		body = fmt.Sprintf(`{"delivery":%d,%s`, deliveries.Add(1), rest)
	}
	return deliverAgain(t, ts, forge, event, secret, body)
}

// deliverAgain posts a delivery as it is given, the same as any made before.
func deliverAgain(t *testing.T, ts *httptest.Server, forge, event, secret, body string) (int, map[string]any) {
	t.Helper()
	req, err := http.NewRequest("POST", ts.URL+"/v1/webhooks/"+forge, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(body))
	signature := hex.EncodeToString(mac.Sum(nil))
	switch forge {
	case "github":
		req.Header.Set("X-GitHub-Event", event)
		req.Header.Set("X-Hub-Signature-256", "sha256="+signature)
	case "gitlab":
		req.Header.Set("X-Gitlab-Event", event)
		req.Header.Set("X-Gitlab-Token", secret)
	default:
		req.Header.Set("X-Gitea-Event", event)
		req.Header.Set("X-Gitea-Signature", signature)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var answer map[string]any
	raw, _ := io.ReadAll(res.Body)
	_ = json.Unmarshal(raw, &answer)
	return res.StatusCode, answer
}

const hookCommit = "7a2142614650091e8820497184e56b994bdfeb29"

func githubPush(branch string) string {
	return `{"ref":"refs/heads/` + branch + `","after":"` + hookCommit + `","repository":
		{"clone_url":"https://github.com/acme/widgets.git","ssh_url":"git@github.com:acme/widgets.git"}}`
}

func githubPullRequest(action string) string {
	return `{"action":"` + action + `","pull_request":{"html_url":"https://github.com/acme/widgets/pull/3",
		"head":{"ref":"fix-vulns","sha":"` + hookCommit + `","repo":{"id":9}},"base":{"repo":{"id":9}}},
		"repository":{"clone_url":"https://github.com/acme/widgets.git"}}`
}

// A push to a branch monitored queues its check, on either listener and with no token; the
// server's own token is no signature.
func TestAPushHasTheBranchChecked(t *testing.T) {
	w := hookServer(t)
	secret := w.read(t, "github")
	for _, ts := range []*httptest.Server{w.main, w.public} {
		status, answer := deliver(t, ts, "github", "push", secret, githubPush("main"))
		if status != http.StatusAccepted || answer["check_id"] != float64(42) || answer["branch"] != "main" {
			t.Fatalf("a push = %d %v", status, answer)
		}
	}
	if w.trigger.calls != 2 {
		t.Errorf("checks queued = %d, want 2", w.trigger.calls)
	}

	for _, c := range []struct{ name, secret string }{{"another secret", "not-the-secret"}, {"the main token", token}} {
		if status, _ := deliver(t, w.main, "github", "push", c.secret, githubPush("main")); status != http.StatusUnauthorized {
			t.Errorf("signed with %s = %d, want 401", c.name, status)
		}
	}
	if status, _ := deliver(t, w.main, "gitlab", "Push Hook", secret, githubPush("main")); status != http.StatusNotFound {
		t.Errorf("a forge not read = %d, want 404", status)
	}
	if w.trigger.calls != 2 {
		t.Errorf("a refused delivery queued a check")
	}

	// A check queued, which reads the latest commit, leaves nothing to do; a push while one
	// runs has another follow it.
	w.trigger.busy = true
	if status, answer := deliver(t, w.main, "github", "push", secret, githubPush("main")); status != http.StatusOK ||
		answer["check_id"] != float64(7) || answer["ignored"] == nil {
		t.Errorf("a push while queued = %d %v", status, answer)
	}
	w.trigger.busy, w.trigger.following = false, true
	if status, answer := deliver(t, w.main, "github", "push", secret, githubPush("main")); status != http.StatusAccepted ||
		answer["running_check_id"] != float64(7) || answer["status"] != "following" {
		t.Errorf("a push while running = %d %v", status, answer)
	}
	if w.trigger.kind != store.TriggerManual || w.trigger.commit != "" {
		t.Errorf("a push asked for a %s check at %q", w.trigger.kind, w.trigger.commit)
	}
}

// Only a forge's delivery itself passes authentication by: another method, a deeper path or
// a forge the server knows nothing of needs a token like any other request.
func TestOnlyTheDeliveryRoutePassesAuthentication(t *testing.T) {
	w := hookServer(t)
	w.read(t, "github")
	for _, r := range []struct{ method, path string }{
		{"GET", "/v1/webhooks/github"},
		{"PUT", "/v1/webhooks/github"},
		{"POST", "/v1/webhooks/github/push"},
		{"POST", "/v1/webhooks/github%2Fpush"},
		{"POST", "/v1/webhooks/bitbucket"},
		{"POST", "/v1/webhooks/"},
	} {
		res, raw := send(t, r.method, w.main.URL+r.path, "", `{}`)
		if res.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s %s without a token = %d %s, want 401", r.method, r.path, res.StatusCode, raw)
		}
	}
	// The token lets the same request reach the router, which knows no such route.
	if res, _ := send(t, "GET", w.main.URL+"/v1/webhooks/github", token, ""); res.StatusCode != http.StatusNotFound {
		t.Errorf("GET with the token = %d, want 404", res.StatusCode)
	}
	// On the public listener, someone signed in is let in as anywhere else, and no one is
	// let past signing in.
	req, _ := http.NewRequest("GET", w.public.URL+"/v1/webhooks/github", nil)
	res, err := (&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode == http.StatusNotFound {
		t.Errorf("GET on the public listener reached the router without a session")
	}
}

// What the server has nothing to do with is answered 200 and why, so that the forge
// records it as delivered; nothing is checked.
func TestWhatADeliveryLeavesAlone(t *testing.T) {
	w := hookServer(t)
	secret := w.read(t, "github", "pull_request")
	cases := []struct {
		name, event, body, says string
	}{
		{"a push, which the configuration does not act on", "push", githubPush("main"), "does not act on push"},
		{"a pull request labelled", "pull_request", githubPullRequest("labeled"), "brings no commit"},
		{"an issue", "issues", `{}`, "does not act on issues"},
	}
	for _, c := range cases {
		status, answer := deliver(t, w.main, "github", c.event, secret, c.body)
		if status != http.StatusOK || !strings.Contains(answer["ignored"].(string), c.says) {
			t.Errorf("%s = %d %v", c.name, status, answer)
		}
	}
	if status, answer := deliver(t, w.main, "github", "ping", secret, `{"zen":"Speak like a human."}`); status != http.StatusOK ||
		answer["status"] != "ready" {
		t.Errorf("a ping = %d %v", status, answer)
	}

	all := w.readFor(t, "gitea", []string{"github.com", "gitea.example.org"})
	for _, c := range []struct{ name, body, says string }{
		{"a branch nobody added", `{"ref":"refs/heads/elsewhere","after":"` + hookCommit + `",
			"repository":{"clone_url":"https://github.com/acme/widgets.git"}}`, "not a branch the server monitors"},
		{"a repository nobody added", `{"ref":"refs/heads/main","after":"` + hookCommit + `",
			"repository":{"clone_url":"https://gitea.example.org/someone/else.git"}}`, "no repository"},
	} {
		status, answer := deliver(t, w.main, "gitea", "push", all, c.body)
		if status != http.StatusOK || !strings.Contains(answer["ignored"].(string), c.says) {
			t.Errorf("%s = %d %v", c.name, status, answer)
		}
	}
	main := mustBranch(t, w.store, "widgets", "main")
	if err := w.store.SetBranchDisabled(main.ID, true); err != nil {
		t.Fatal(err)
	}
	if status, answer := deliver(t, w.main, "gitea", "push", all, githubPush("main")); status != http.StatusOK ||
		!strings.Contains(answer["ignored"].(string), "disabled") {
		t.Errorf("a disabled branch = %d %v", status, answer)
	}
	if w.trigger.calls != 0 {
		t.Errorf("checked %d, asked for %+v", w.trigger.calls, w.trigger.branch)
	}
	for _, c := range []struct{ name, body string }{
		{"no JSON", `not json`},
		{"a branch git refuses", `{"ref":"refs/heads/-x","after":"` + hookCommit + `"}`},
		{"a commit that is none", `{"ref":"refs/heads/main","after":"zzz"}`},
	} {
		if status, _ := deliver(t, w.main, "gitea", "push", all, c.body); status != http.StatusBadRequest {
			t.Errorf("%s = %d, want 400", c.name, status)
		}
	}
}

// A pull request has its head checked, its branch created as a request creates it, and
// linked to it; one from a fork is not.
func TestAPullRequestHasItsHeadChecked(t *testing.T) {
	w := hookServer(t)
	secret := w.read(t, "github")
	status, answer := deliver(t, w.main, "github", "pull_request", secret, githubPullRequest("opened"))
	if status != http.StatusAccepted || answer["check_id"] != float64(42) || answer["branch"] != "fix-vulns" {
		t.Fatalf("a pull request = %d %v", status, answer)
	}
	if w.trigger.kind != store.TriggerRequest || w.trigger.commit != hookCommit ||
		w.trigger.pullRequest != "https://github.com/acme/widgets/pull/3" {
		t.Errorf("asked for a %s check at %q linked to %q", w.trigger.kind, w.trigger.commit, w.trigger.pullRequest)
	}
	b, err := w.store.FindBranch("widgets", "fix-vulns")
	if err != nil || b.Source != store.SourceRequest {
		t.Fatalf("branch = %+v, %v", b, err)
	}
	// A push to it then is left to the pull request's deliveries.
	if status, answer := deliver(t, w.main, "github", "push", secret, githubPush("fix-vulns")); status != http.StatusOK ||
		answer["ignored"] == nil || w.trigger.calls != 1 {
		t.Errorf("a push to a request's branch = %d %v", status, answer)
	}

	gitlab := w.readFor(t, "gitlab", []string{"github.com"})
	status, answer = deliver(t, w.main, "gitlab", "Merge Request Hook", gitlab, `{"project":
		{"git_ssh_url":"git@github.com:acme/widgets.git"},"object_attributes":{"action":"open","source_branch":"from-fork",
		"source_project_id":5,"target_project_id":4,"last_commit":{"id":"`+hookCommit+`"}}}`)
	if status != http.StatusOK || !strings.Contains(answer["ignored"].(string), "fork") {
		t.Errorf("a merge request from a fork = %d %v", status, answer)
	}
	// A link elsewhere than the repository is left out, the check still made.
	status, _ = deliver(t, w.main, "gitlab", "Merge Request Hook", gitlab, `{"project":
		{"git_ssh_url":"git@github.com:acme/widgets.git"},"object_attributes":{"action":"open","source_branch":"other",
		"source_project_id":4,"target_project_id":4,"url":"https://example.com/phish","last_commit":{"id":"`+hookCommit+`"}}}`)
	if status != http.StatusAccepted || w.trigger.branch.Name != "other" || w.trigger.pullRequest != "" {
		t.Errorf("a link elsewhere = %d, asked for %+v linked to %q", status, w.trigger.branch, w.trigger.pullRequest)
	}
	// A new head while the last one is checked is checked once that ends.
	w.trigger.following = true
	status, answer = deliver(t, w.main, "github", "pull_request", secret, githubPullRequest("synchronize"))
	if status != http.StatusAccepted || answer["status"] != "following" || w.trigger.commit != hookCommit {
		t.Errorf("a new head while checking = %d %v", status, answer)
	}
}

// An admin sets the webhooks from the settings; someone with a role on one project only,
// even its admin, is refused, the settings being every project's.  A secret is answered
// once, and never again.
func TestAnAdminSetsTheWebhooks(t *testing.T) {
	w := hookServer(t)
	p, err := w.store.AddProject("shop", "", owner)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.store.AddGrant("project admin", "someone@example.org", "", p.ID, owner); err != nil {
		t.Fatal(err)
	}
	call := func(login, method, path, body string) (int, map[string]any, string) {
		t.Helper()
		return w.call(t, login, method, path, body)
	}
	for _, r := range []struct{ method, path, body string }{
		{"GET", "/v1/settings/webhooks", ""},
		{"PUT", "/v1/settings/webhooks/incoming/github", `{}`},
		{"DELETE", "/v1/settings/webhooks/incoming/github", ""},
		{"PUT", "/v1/settings/webhooks/outgoing", `{"hosts":["evil.example.com"]}`},
	} {
		if status, _, raw := call("someone@example.org", r.method, r.path, r.body); status != http.StatusForbidden {
			t.Errorf("%s %s by a project's admin = %d: %s", r.method, r.path, status, raw)
		}
	}

	status, answer, _ := call(owner, "PUT", "/v1/settings/webhooks/incoming/gitlab", `{"events":["push"],"hosts":["github.com"]}`)
	secret, _ := answer["secret"].(string)
	if status != http.StatusOK || len(secret) != 64 {
		t.Fatalf("reading gitlab's = %d %v", status, answer)
	}
	status, answer, raw := call(owner, "GET", "/v1/settings/webhooks", "")
	if status != http.StatusOK || strings.Contains(raw, secret) || strings.Contains(raw, "v1:") || answer["secret"] != nil {
		t.Fatalf("the settings = %d %s", status, raw)
	}
	if status, _ := deliver(t, w.main, "gitlab", "Push Hook", secret, `{"ref":"refs/heads/main","after":"`+hookCommit+`",
		"project":{"git_ssh_url":"git@github.com:acme/widgets.git"}}`); status != http.StatusAccepted {
		t.Errorf("a delivery with the secret given = %d", status)
	}
	for _, r := range []struct {
		path, body string
		want       int
	}{
		{"/v1/settings/webhooks/incoming/bitbucket", `{}`, http.StatusBadRequest},
		{"/v1/settings/webhooks/incoming/github", `{"events":["issues"]}`, http.StatusBadRequest},
		{"/v1/settings/webhooks/outgoing", `{"hosts":["https://x.example.org"]}`, http.StatusBadRequest},
	} {
		if status, _, raw := call(owner, "PUT", r.path, r.body); status != r.want {
			t.Errorf("PUT %s %s = %d %s, want %d", r.path, r.body, status, raw, r.want)
		}
	}
	if status, _, _ := call(owner, "DELETE", "/v1/settings/webhooks/incoming/gitlab", ""); status != http.StatusOK {
		t.Errorf("removing = %d", status)
	}
	if status, _, _ := call(owner, "DELETE", "/v1/settings/webhooks/incoming/gitlab", ""); status != http.StatusNotFound {
		t.Errorf("removing again = %d", status)
	}

	// The hosts saved are the ones a branch's webhook target is held to from then on.
	if status, answer, _ := call(owner, "PUT", "/v1/settings/webhooks/outgoing", `{"hosts":["automation.example.com"],"secret":"new"}`); status != http.StatusOK ||
		answer["secret"] == nil {
		t.Fatalf("outgoing = %d %v", status, answer)
	}
	res, raw2 := send(t, "POST", w.main.URL+"/v1/vulns/widgets/main/notify/webhook", token, `{"url":"https://hooks.example.org/in"}`)
	if res.StatusCode != http.StatusBadRequest {
		t.Errorf("a host no longer allowed = %d %s", res.StatusCode, raw2)
	}
	res, raw2 = send(t, "POST", w.main.URL+"/v1/vulns/widgets/main/notify/webhook", token, `{"url":"https://automation.example.com/in"}`)
	if res.StatusCode != http.StatusOK || !strings.Contains(string(raw2), "automation.example.com") {
		t.Errorf("a host allowed = %d %s", res.StatusCode, raw2)
	}

	// The page shows the webhooks in a tab of their own.
	status, _, page := call(owner, "GET", "/settings", "")
	if status != http.StatusOK || !strings.Contains(page, `data-tab="webhooks"`) || !strings.Contains(page, "/v1/webhooks/github") {
		t.Errorf("the settings page = %d", status)
	}
}

// Where the server posts is an owner's to set: an admin reads the webhook settings and sets
// the forges, but not the outgoing hosts, and the page offers them no form.  No one, an owner
// included, names a host of this network from the page.
func TestOnlyAnOwnerSetsTheOutgoingHosts(t *testing.T) {
	w := hookServer(t)
	const admin = "admin@example.org"
	if _, err := w.store.SetAdmin(admin, true, owner); err != nil {
		t.Fatal(err)
	}
	if status, _, raw := w.call(t, admin, "GET", "/v1/settings/webhooks", ""); status != http.StatusOK {
		t.Errorf("the settings for an admin = %d %s", status, raw)
	}
	if status, _, raw := w.call(t, admin, "PUT", "/v1/settings/webhooks/incoming/github", `{}`); status != http.StatusOK {
		t.Errorf("a forge set by an admin = %d %s", status, raw)
	}
	status, _, raw := w.call(t, admin, "PUT", "/v1/settings/webhooks/outgoing", `{"hosts":["automation.example.com"],"secret":"none"}`)
	if status != http.StatusForbidden || !strings.Contains(raw, "owner") {
		t.Errorf("the outgoing hosts set by an admin = %d %s", status, raw)
	}
	if _, _, saved, _ := w.keeper.Outgoing(); saved {
		t.Error("an admin's change was saved")
	}
	_, _, page := w.call(t, admin, "GET", "/settings", "")
	if strings.Contains(page, `id="outgoing-webhooks"`) || !strings.Contains(page, "hooks.example.org") ||
		!strings.Contains(page, "Only an owner") {
		t.Errorf("the page offers an admin the outgoing hosts")
	}
	_, _, page = w.call(t, owner, "GET", "/settings", "")
	if !strings.Contains(page, `id="outgoing-webhooks"`) || strings.Contains(page, "Only an owner") {
		t.Errorf("the page does not offer an owner the outgoing hosts")
	}

	for _, host := range []string{"127.0.0.1", "localhost", "169.254.169.254", "10.1.2.3"} {
		status, _, raw := w.call(t, owner, "PUT", "/v1/settings/webhooks/outgoing", `{"hosts":["`+host+`"],"secret":"none"}`)
		if status != http.StatusBadRequest || !strings.Contains(raw, "config.yaml") {
			t.Errorf("%s set by an owner = %d %s, want 400", host, status, raw)
		}
	}
	if status, _, raw := w.call(t, owner, "PUT", "/v1/settings/webhooks/outgoing", `{"hosts":["automation.example.com"],"secret":"none"}`); status != http.StatusOK {
		t.Errorf("an owner's change = %d %s", status, raw)
	}
}

// One forge's secret has checked only the repositories of the hosts its webhook acts for: a
// delivery signed by GitHub naming a repository of a Gitea is left alone, and a Gitea whose
// hosts were never set acts for none.
func TestAForgeChecksOnlyTheRepositoriesOfItsHosts(t *testing.T) {
	w := hookServer(t)
	seed(t, w.store, "tools", "https://gitea.example.org/acme/tools.git", "main")
	toolsPush := `{"ref":"refs/heads/main","after":"` + hookCommit + `","repository":
		{"clone_url":"https://gitea.example.org/acme/tools.git","ssh_url":"git@gitea.example.org:acme/tools.git"}}`

	github := w.read(t, "github")
	status, answer := deliver(t, w.main, "github", "push", github, toolsPush)
	if status != http.StatusOK || !strings.Contains(fmt.Sprint(answer["ignored"]), "none of the hosts") || w.trigger.calls != 0 {
		t.Errorf("GitHub's secret for a Gitea repository = %d %v, checks %d", status, answer, w.trigger.calls)
	}
	gitea := w.readFor(t, "gitea", []string{"gitea.example.org"})
	if status, answer := deliver(t, w.main, "gitea", "push", gitea, toolsPush); status != http.StatusAccepted || answer["repository"] != "tools" {
		t.Errorf("Gitea's secret for its repository = %d %v", status, answer)
	}
	if status, answer := deliver(t, w.main, "gitea", "push", gitea, githubPush("main")); status != http.StatusOK ||
		!strings.Contains(fmt.Sprint(answer["ignored"]), "none of the hosts") {
		t.Errorf("Gitea's secret for a GitHub repository = %d %v", status, answer)
	}

	kept, err := w.store.IncomingWebhookOf("gitea")
	if err != nil {
		t.Fatal(err)
	}
	kept.Hosts = nil
	if err := w.store.SetIncomingWebhook(kept); err != nil {
		t.Fatal(err)
	}
	if status, answer := deliver(t, w.main, "gitea", "push", gitea, toolsPush); status != http.StatusOK ||
		!strings.Contains(fmt.Sprint(answer["ignored"]), "acts for no host") {
		t.Errorf("Gitea without hosts = %d %v", status, answer)
	}
	if w.trigger.calls != 1 {
		t.Errorf("checks queued = %d, want 1", w.trigger.calls)
	}
	_, _, page := w.call(t, owner, "GET", "/settings", "")
	if !strings.Contains(page, "acts for no repository") || !strings.Contains(page, `placeholder="github.com"`) {
		t.Errorf("the page does not say Gitea acts for no repository, nor GitHub's public host")
	}
}

// A server that keeps no webhook settings reads no forge and offers no settings.
func TestAServerWithoutWebhookSettings(t *testing.T) {
	ts, _, tr := setup(t)
	if status, _ := deliver(t, ts, "github", "push", "x", githubPush("main")); status != http.StatusNotFound || tr.calls != 0 {
		t.Errorf("a delivery = %d", status)
	}
	if res, _ := send(t, "GET", ts.URL+"/v1/settings/webhooks", token, ""); res.StatusCode != http.StatusNotFound {
		t.Errorf("the settings = %d", res.StatusCode)
	}
}

// Without a secret key no forge's secret is kept, which is the server's to put right; an
// unsigned outgoing setting needs none.  A delivery too large is refused before it is read.
func TestWebhookSettingsWithoutASecretKey(t *testing.T) {
	w := hookServer(t)
	w.keeper.Sealer = nil
	res, raw := send(t, "PUT", w.main.URL+"/v1/settings/webhooks/incoming/github", token, `{}`)
	if res.StatusCode != http.StatusConflict || !strings.Contains(string(raw), "secret key") {
		t.Errorf("without a key = %d %s", res.StatusCode, raw)
	}
	res, raw = send(t, "PUT", w.main.URL+"/v1/settings/webhooks/outgoing", token, `{"hosts":["hooks.example.org"],"secret":"none"}`)
	if res.StatusCode != http.StatusOK || strings.Contains(string(raw), `"secret"`) {
		t.Errorf("unsigned = %d %s", res.StatusCode, raw)
	}
	res, raw = send(t, "PUT", w.main.URL+"/v1/settings/webhooks/outgoing", token, `{}`)
	if res.StatusCode != http.StatusOK {
		t.Errorf("no host = %d %s", res.StatusCode, raw)
	}
	if res, _ := send(t, "GET", w.main.URL+"/settings", token, ""); res.StatusCode != http.StatusOK {
		t.Errorf("the page = %d", res.StatusCode)
	}

	w.keeper.Sealer, _ = secrets.New(bytes.Repeat([]byte{3}, secrets.KeySize))
	secret := w.read(t, "github")
	huge := `{"ref":"refs/heads/main","pad":"` + strings.Repeat("x", maxHookBody) + `"}`
	if status, _ := deliver(t, w.main, "github", "push", secret, huge); status != http.StatusRequestEntityTooLarge {
		t.Errorf("a delivery too large = %d", status)
	}
}
