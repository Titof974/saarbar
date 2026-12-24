package httpapi

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/gitaccess"
	"github.com/canarytech-io/saarbar/internal/store"
	"github.com/canarytech-io/saarbar/internal/tagwatch"
)

// tagServer is a server watching the tags of the repository lib, of the project shop, where
// projectAdder may add branches to shop alone and someone@example.org holds no role.  lib is
// a local repository tagged v1.0.0, v1.1.0, v1.1.1 and v2.0.0, with a branch main; vault, of
// the project bank, is another.
func tagServer(t *testing.T) (settingsWorld, string) {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	shop, err := s.AddProject("shop", "Shop", owner)
	if err != nil {
		t.Fatal(err)
	}
	bank, err := s.AddProject("bank", "Bank", owner)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutRole("adds branches", "", []string{store.PermBranches}, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddGrant("adds branches", projectAdder, "", shop.ID, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddUser("someone@example.org", owner); err != nil {
		t.Fatal(err)
	}
	for _, r := range []struct {
		project int64
		name    string
	}{{shop.ID, "lib"}, {bank.ID, "vault"}} {
		dir := t.TempDir()
		for _, args := range [][]string{{"init", "--quiet", "--initial-branch", "main"},
			{"commit", "--quiet", "--allow-empty", "-m", "first"},
			{"tag", "v1.0.0"}, {"tag", "v1.1.0"}, {"tag", "v1.1.1"}, {"tag", "v2.0.0"}, {"tag", "nightly"}} {
			cmd := exec.Command("git", args...)
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.org",
				"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.org")
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("git %v: %v: %s", args, err, out)
			}
		}
		id, err := s.EnsureRepository(r.project, r.name, dir)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.AddBranch(id, "main", nil); err != nil {
			t.Fatal(err)
		}
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	workdir := t.TempDir()
	srv := &Server{Store: s, Trigger: &trigger{}, DefaultPeriod: time.Hour, Timezone: "UTC", Owners: []string{owner},
		Log: log, Workdir: workdir, Tags: &tagwatch.Watcher{Store: s, Workdir: workdir, Log: log}}
	who := &signer{store: s}
	return settingsWorld{ts: who.serve(t, srv), who: who, store: s}, workdir
}

// tagCall sends a request as login and decodes the answer.
func tagCall(t *testing.T, w settingsWorld, login, method, path, body string) (int, map[string]any) {
	t.Helper()
	res, raw := w.send(t, login, method, path, body)
	answer := map[string]any{}
	if len(raw) > 0 && raw[0] == '{' {
		if err := json.Unmarshal(raw, &answer); err != nil {
			t.Fatalf("%s %s: %v: %s", method, path, err, raw)
		}
	}
	return res.StatusCode, answer
}

func names(v any) string {
	list, _ := v.([]any)
	var out []string
	for _, x := range list {
		s, _ := x.(string)
		out = append(out, s)
	}
	return strings.Join(out, " ")
}

// Someone who may add branches to one project watches the tags of a repository there: they
// are read at once and become branches beside the repository's own, notifying whom the watch
// says.  Nobody without a role there sees the watch or changes it.
func TestAPersonOfOneProjectWatchesTags(t *testing.T) {
	w, workdir := tagServer(t)
	rules := map[string]any{"rules": []map[string]any{{"latest": 2, "per": "minor"}}, "notify": []string{"team@example.org"}}

	code, a := tagCall(t, w, projectAdder, "POST", "/v1/tag-watches/lib/preview", jsonOf(rules))
	if code != http.StatusOK || names(a["followed"]) != "v2.0.0 v1.1.1" || a["tags"] != float64(5) {
		t.Errorf("preview = %d: %v", code, a)
	}
	if _, err := w.store.TagWatchNamed("lib"); err == nil {
		t.Error("a preview kept a watch")
	}

	code, a = tagCall(t, w, projectAdder, "PUT", "/v1/tag-watches/lib", jsonOf(rules))
	if code != http.StatusCreated || names(a["branches"]) != "v1.1.1 v2.0.0" || a["project"] != "shop" {
		t.Fatalf("watching = %d: %v", code, a)
	}
	b, err := w.store.FindBranch("lib", "v2.0.0")
	if err != nil || b.Source != store.SourceTag {
		t.Fatalf("branch = %+v, %v", b, err)
	}
	if targets, _ := w.store.Targets(b.ID); len(targets) != 1 || targets[0].Address != "team@example.org" {
		t.Errorf("targets = %+v", targets)
	}
	if err := os.MkdirAll(filepath.Join(workdir, "lib", "v2.0.0"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Another project's repository is not theirs to watch, nor anything of someone's of none.
	if code, a := tagCall(t, w, projectAdder, "PUT", "/v1/tag-watches/vault", jsonOf(rules)); code != http.StatusNotFound {
		t.Errorf("watching in another project = %d: %v", code, a)
	}
	for _, r := range []struct{ method, path, body string }{
		{"GET", "/v1/tag-watches/lib", ""},
		{"PUT", "/v1/tag-watches/lib", jsonOf(rules)},
		{"POST", "/v1/tag-watches/lib/preview", jsonOf(rules)},
		{"DELETE", "/v1/tag-watches/lib", ""},
	} {
		if code, a := tagCall(t, w, "someone@example.org", r.method, r.path, r.body); code != http.StatusNotFound {
			t.Errorf("%s %s by someone of no project = %d: %v", r.method, r.path, code, a)
		}
	}
	if code, a := tagCall(t, w, "someone@example.org", "GET", "/v1/tag-watches", ""); code != http.StatusOK ||
		len(a["tag_watches"].([]any)) != 0 {
		t.Errorf("listing by someone of no project = %d: %v", code, a)
	}
	if code, a := tagCall(t, w, projectAdder, "GET", "/v1/tag-watches", ""); code != http.StatusOK ||
		len(a["tag_watches"].([]any)) != 1 {
		t.Errorf("listing by the project's = %d: %v", code, a)
	}

	// Changed to one version, the watch follows it alone.
	one := jsonOf(map[string]any{"rules": []map[string]any{{"range": "1.0.0"}}})
	if code, a := tagCall(t, w, projectAdder, "PUT", "/v1/tag-watches/lib", one); code != http.StatusOK ||
		names(a["branches"]) != "v1.0.0" {
		t.Errorf("changing = %d: %v", code, a)
	}
	if _, err := os.Stat(filepath.Join(workdir, "lib", "v2.0.0")); err == nil {
		t.Error("the checkout of a tag no longer followed outlived its branch")
	}

	if code, a := tagCall(t, w, projectAdder, "DELETE", "/v1/tag-watches/lib", ""); code != http.StatusNoContent {
		t.Errorf("stopping = %d: %v", code, a)
	}
	if code, _ := tagCall(t, w, projectAdder, "GET", "/v1/tag-watches/lib", ""); code != http.StatusNotFound {
		t.Errorf("after stopping = %d", code)
	}
	if _, err := w.store.FindBranch("lib", "v1.0.0"); err == nil {
		t.Error("a tag's branch outlived its watch")
	}
	if _, err := w.store.FindBranch("lib", "main"); err != nil {
		t.Errorf("the repository's own branch after the watch stopped: %v", err)
	}
	events, err := w.store.AuditEvents(10)
	var tags []string
	for _, e := range events {
		if e.Kind == store.AuditTags {
			tags = append(tags, e.Detail)
		}
	}
	if err != nil || len(tags) != 3 || !strings.Contains(strings.Join(tags, "\n"), "the latest 2 by minor line") {
		t.Errorf("audit = %q, %v", tags, err)
	}
}

func TestWhatATagWatchRefuses(t *testing.T) {
	w, _ := tagServer(t)
	if _, err := w.store.EnsureSBOMBranch(store.Unassigned, "appliance", "4.2"); err != nil {
		t.Fatal(err)
	}
	good := jsonOf(map[string]any{"rules": []map[string]any{{}}})
	for name, r := range map[string]struct {
		method, path, body string
		code               int
	}{
		"no rule":          {"PUT", "/v1/tag-watches/lib", jsonOf(map[string]any{"rules": []any{}}), http.StatusBadRequest},
		"a broken pattern": {"PUT", "/v1/tag-watches/lib", jsonOf(map[string]any{"rules": []map[string]any{{"pattern": "("}}}), http.StatusBadRequest},
		"a broken range":   {"POST", "/v1/tag-watches/lib/preview", jsonOf(map[string]any{"rules": []map[string]any{{"range": ">="}}}), http.StatusBadRequest},
		"a line":           {"PUT", "/v1/tag-watches/lib", jsonOf(map[string]any{"rules": []map[string]any{{"per": "week"}}}), http.StatusBadRequest},
		"a bad address":    {"PUT", "/v1/tag-watches/lib", jsonOf(map[string]any{"rules": []map[string]any{{}}, "notify": []string{"nobody"}}), http.StatusBadRequest},
		"no repository":    {"PUT", "/v1/tag-watches/nowhere", good, http.StatusNotFound},
		"an SBOM subject":  {"PUT", "/v1/tag-watches/appliance", good, http.StatusConflict},
		"no watch":         {"DELETE", "/v1/tag-watches/vault", "", http.StatusNotFound},
	} {
		if code, a := tagCall(t, w, owner, r.method, r.path, r.body); code != r.code {
			t.Errorf("%s = %d: %v, want %d", name, code, a, r.code)
		}
	}

	// A repository that cannot be read is said: by a preview at once, and by the watch kept.
	gone, err := w.store.EnsureRepository(store.Unassigned, "gone", filepath.Join(t.TempDir(), "none"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.store.AddBranch(gone, "main", nil); err != nil {
		t.Fatal(err)
	}
	if code, a := tagCall(t, w, owner, "POST", "/v1/tag-watches/gone/preview", good); code != http.StatusBadGateway {
		t.Errorf("previewing a repository that is not there = %d: %v", code, a)
	}
	code, a := tagCall(t, w, owner, "PUT", "/v1/tag-watches/gone", good)
	if code != http.StatusCreated || !strings.Contains(a["list_error"].(string), "reading the tags") {
		t.Errorf("watching a repository that is not there = %d: %v", code, a)
	}
}

func TestAServerThatWatchesNoTags(t *testing.T) {
	w := settingsServer(t, true, true)
	for _, r := range []struct{ method, path string }{
		{"GET", "/v1/tag-watches"}, {"GET", "/v1/tag-watches/lib"}, {"PUT", "/v1/tag-watches/lib"},
		{"POST", "/v1/tag-watches/lib/preview"}, {"DELETE", "/v1/tag-watches/lib"},
	} {
		if res, raw := w.send(t, owner, r.method, r.path, "{}"); res.StatusCode != http.StatusNotFound {
			t.Errorf("%s %s = %d: %s", r.method, r.path, res.StatusCode, raw)
		}
	}
}

// The dashboard offers a tag watch from its bar to whoever may add branches, marks a tag's
// branch and lists the tags apart.
func TestTheTagsOnThePages(t *testing.T) {
	w, _ := tagServer(t)
	if code, a := tagCall(t, w, projectAdder, "PUT", "/v1/tag-watches/lib",
		jsonOf(map[string]any{"rules": []map[string]any{{"latest": 1}}})); code != http.StatusCreated {
		t.Fatalf("watching = %d: %v", code, a)
	}
	_, raw := w.send(t, projectAdder, "GET", "/dashboard", "")
	page := string(raw)
	for _, want := range []string{`id="tag-watcher"`, `source=tag`, `id="tag-open"`,
		`<option value="lib">lib</option>`,
		`title="a git tag the rules of the tag watch of its repository select">tag</span>`} {
		if !strings.Contains(page, want) {
			t.Errorf("the dashboard lacks %s", want)
		}
	}
	// The watch is the repository's, which no branch's menu offers.
	if strings.Contains(page, `class="tag-watch"`) {
		t.Error("a branch's menu offers the tag watch")
	}
	// Another project's repository is not offered to choose from, though an owner is.
	if strings.Contains(page, `<option value="vault">`) {
		t.Error("a repository of another project is offered")
	}
	if _, raw := w.send(t, owner, "GET", "/dashboard", ""); !strings.Contains(string(raw), `<option value="vault">vault</option>`) {
		t.Error("the owner is not offered every repository")
	}
	if _, raw := w.send(t, projectAdder, "GET", "/dashboard?source=tag", ""); !strings.Contains(string(raw), "/ v2.0.0") ||
		strings.Contains(string(raw), "/ main") {
		t.Error("the tags' listing is not the tags'")
	}
	if _, raw := w.send(t, projectAdder, "GET", "/dashboard/lib/v2.0.0", ""); !strings.Contains(string(raw), "tag watch selects") {
		t.Error("a tag's page does not say where it comes from")
	}
	if _, raw := w.send(t, "someone@example.org", "GET", "/dashboard", ""); strings.Contains(string(raw), `id="tag-watcher"`) {
		t.Error("someone who may add no branch is offered a tag watch")
	}
	if _, raw := settingsServer(t, true, true).send(t, owner, "GET", "/dashboard", ""); strings.Contains(string(raw), `id="tag-watcher"`) {
		t.Error("a server that watches no tags offers a watch")
	}
}

// The settings page offers a tag watch on each repository added by hand, and loads what runs
// it; a server that watches no tags offers none.
func TestTheTagsInTheSettings(t *testing.T) {
	for _, watches := range []bool{true, false} {
		s, err := store.Open(filepath.Join(t.TempDir(), "db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		if _, err := s.AddManualRepository(store.RepositoryAccess{Repository: "widgets", Method: "ssh", Host: "gitlab",
			Address: "git@gitlab.example.org:acme/widgets.git", Secret: "v1:sealed",
			PublicKey: "ssh-ed25519 AAAA saarbar@widgets", CreatedBy: owner}); err != nil {
			t.Fatal(err)
		}
		log := slog.New(slog.NewTextHandler(io.Discard, nil))
		srv := &Server{Store: s, Trigger: &trigger{}, DefaultPeriod: time.Hour, Timezone: "UTC", Owners: []string{owner},
			Log: log, Repositories: &gitaccess.Keeper{Store: s}}
		if watches {
			srv.Tags = &tagwatch.Watcher{Store: s, Log: log}
		}
		who := &signer{store: s}
		w := settingsWorld{ts: who.serve(t, srv), who: who, store: s}
		_, raw := w.send(t, owner, "GET", "/settings", "")
		page := string(raw)
		for _, want := range []string{`class="tag-watch btn"`, `id="tag-watcher"`, `src="/static/tagwatch.js"`} {
			if strings.Contains(page, want) != watches {
				t.Errorf("watching tags %v, the settings page holds %s: %v", watches, want, !watches)
			}
		}
	}
}
