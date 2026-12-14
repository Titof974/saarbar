package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/images"
	"github.com/canarytech-io/saarbar/internal/registry"
	"github.com/canarytech-io/saarbar/internal/secrets"
	"github.com/canarytech-io/saarbar/internal/store"
)

const testRegistrySecret = "registry-token-0123456789"

type imageWorld struct {
	settingsWorld
	// image is the image the stand-in registry holds, at the tags 1.0, 1.1 and latest.
	image string
}

// imageServer is a server watching images on a stand-in registry, where projectAdder may
// add branches to the project shop alone, and someone@example.org holds no role.
func imageServer(t *testing.T, sealed bool) imageWorld {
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
	if _, err := s.AddProject("bank", "Bank", owner); err != nil {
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
	reg := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v2/team/app/tags/list":
			json.NewEncoder(w).Encode(map[string]any{"tags": []string{"1.0", "1.1", "latest"}})
		case strings.HasPrefix(r.URL.Path, "/v2/team/app/manifests/1."):
			w.Header().Set("Docker-Content-Digest", "sha256:"+strings.Repeat("ab", 32))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(reg.Close)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	logins := &images.Logins{Store: s, Check: func(_ context.Context, _ string, c registry.Credentials) error {
		if c.Secret != testRegistrySecret {
			return registry.ErrRefused
		}
		return nil
	}}
	if sealed {
		if logins.Sealer, err = secrets.New(bytes.Repeat([]byte{9}, secrets.KeySize)); err != nil {
			t.Fatal(err)
		}
	}
	watcher := &images.Watcher{Store: s, Registry: &registry.Client{HTTP: reg.Client(), Login: logins.Login},
		Dir: t.TempDir(), Log: log}
	who := &signer{store: s}
	srv := &Server{Store: s, Trigger: &trigger{}, DefaultPeriod: time.Hour, Timezone: "UTC", Owners: []string{owner},
		Log: log, Images: watcher, Logins: logins}
	return imageWorld{settingsWorld: settingsWorld{ts: who.serve(t, srv), who: who, store: s},
		image: strings.TrimPrefix(reg.URL, "https://") + "/team/app"}
}

// call sends a request as login and decodes the answer, holding it to carry no secret.
func (w imageWorld) call(t *testing.T, login, method, path, body string) (int, map[string]any) {
	t.Helper()
	res, raw := w.send(t, login, method, path, body)
	if strings.Contains(string(raw), testRegistrySecret) || strings.Contains(string(raw), "v1:") {
		t.Errorf("%s %s answered a secret: %s", method, path, raw)
	}
	answer := map[string]any{}
	if len(raw) > 0 && raw[0] == '{' {
		if err := json.Unmarshal(raw, &answer); err != nil {
			t.Fatalf("%s %s: %v: %s", method, path, err, raw)
		}
	}
	return res.StatusCode, answer
}

func branchesOf(answer map[string]any) []any {
	image, _ := answer["image"].(map[string]any)
	branches, _ := image["branches"].([]any)
	return branches
}

// Someone who may add branches to one project watches an image there: its tags are read at
// once and become branches, notifying whom the watch says.  Nobody without a role there sees
// it or changes it.
func TestAPersonOfOneProjectWatchesAnImage(t *testing.T) {
	w := imageServer(t, true)
	body := jsonOf(map[string]any{"image": w.image, "mode": "pattern", "pattern": `^1\.`, "project": "shop",
		"notify": []string{"team@example.org"}})
	code, a := w.call(t, projectAdder, "PUT", "/v1/images/app", body)
	if code != http.StatusCreated {
		t.Fatalf("watching = %d: %v", code, a)
	}
	if b := branchesOf(a); len(b) != 2 || b[0] != "1.0" || b[1] != "1.1" {
		t.Errorf("branches = %v", b)
	}
	if p, _ := a["project"].(map[string]any); p["slug"] != "shop" {
		t.Errorf("project = %v", a["project"])
	}
	b, err := w.store.FindBranch("app", "1.1")
	if err != nil || b.Source != store.SourceImage {
		t.Fatalf("branch = %+v, %v", b, err)
	}
	if targets, _ := w.store.Targets(b.ID); len(targets) != 1 || targets[0].Address != "team@example.org" {
		t.Errorf("targets = %+v", targets)
	}

	// A project where the person holds no role is not theirs to watch in.
	other := jsonOf(map[string]any{"image": w.image, "mode": "all", "project": "bank"})
	if code, a := w.call(t, projectAdder, "PUT", "/v1/images/other", other); code == http.StatusCreated || code < 400 {
		t.Errorf("watching in another project = %d: %v", code, a)
	}
	for _, r := range []struct{ method, path, body string }{
		{"GET", "/v1/images/app", ""},
		{"PUT", "/v1/images/app", jsonOf(map[string]any{"image": w.image, "mode": "all"})},
		{"DELETE", "/v1/images/app", ""},
	} {
		if code, a := w.call(t, "someone@example.org", r.method, r.path, r.body); code != http.StatusNotFound {
			t.Errorf("%s %s by someone of no project = %d: %v", r.method, r.path, code, a)
		}
	}
	if code, a := w.call(t, "someone@example.org", "GET", "/v1/images", ""); code != http.StatusOK || len(a["images"].([]any)) != 0 {
		t.Errorf("listing by someone of no project = %d: %v", code, a)
	}
	if code, a := w.call(t, projectAdder, "GET", "/v1/images", ""); code != http.StatusOK || len(a["images"].([]any)) != 1 {
		t.Errorf("listing by the project's = %d: %v", code, a)
	}

	// Changed to one tag, the watch follows it alone.
	if code, a := w.call(t, projectAdder, "PUT", "/v1/images/app", jsonOf(map[string]any{"image": w.image + ":1.0"})); code != http.StatusOK ||
		len(branchesOf(a)) != 1 {
		t.Errorf("changing = %d: %v", code, a)
	}
	// A tag the registry lacks is said, and leaves the branches as they were.
	code, a = w.call(t, projectAdder, "PUT", "/v1/images/app", jsonOf(map[string]any{"image": w.image, "mode": "tag", "pattern": "9.9"}))
	if image, _ := a["image"].(map[string]any); code != http.StatusOK || !strings.Contains(image["list_error"].(string), "no such image") {
		t.Errorf("a tag it lacks = %d: %v", code, a)
	}

	if code, a := w.call(t, projectAdder, "DELETE", "/v1/images/app", ""); code != http.StatusNoContent {
		t.Errorf("stopping = %d: %v", code, a)
	}
	if code, _ := w.call(t, projectAdder, "GET", "/v1/images/app", ""); code != http.StatusNotFound {
		t.Errorf("after stopping = %d", code)
	}
	if _, err := w.store.FindBranch("app", "1.0"); err == nil {
		t.Error("a branch outlived its watch")
	}
}

func TestWhatAWatchRefuses(t *testing.T) {
	w := imageServer(t, true)
	if _, err := w.store.EnsureSBOMBranch(store.Unassigned, "appliance", "4.2"); err != nil {
		t.Fatal(err)
	}
	for name, r := range map[string]struct {
		path, body string
		code       int
	}{
		"no mode's pattern": {"/v1/images/app", jsonOf(map[string]any{"image": w.image, "mode": "pattern"}), http.StatusBadRequest},
		"a scheme":          {"/v1/images/app", jsonOf(map[string]any{"image": "https://" + w.image, "mode": "all"}), http.StatusBadRequest},
		"a bad name":        {"/v1/images/-app", jsonOf(map[string]any{"image": w.image, "mode": "all"}), http.StatusBadRequest},
		"a bad address":     {"/v1/images/app", jsonOf(map[string]any{"image": w.image, "mode": "all", "notify": []string{"nobody"}}), http.StatusBadRequest},
		"an SBOM subject":   {"/v1/images/appliance", jsonOf(map[string]any{"image": w.image, "mode": "all"}), http.StatusConflict},
	} {
		if code, a := w.call(t, owner, "PUT", r.path, r.body); code != r.code {
			t.Errorf("%s = %d: %v, want %d", name, code, a, r.code)
		}
	}
}

// An admin keeps a registry's login, which the registry has to take first; nobody else
// reads or changes the logins, and none is answered with its secret.
func TestAnAdminKeepsARegistrysLogin(t *testing.T) {
	w := imageServer(t, true)
	code, a := w.call(t, owner, "PUT", "/v1/settings/registries/ghcr.io",
		jsonOf(map[string]any{"username": "bot", "secret": testRegistrySecret}))
	if code != http.StatusOK || a["encryption"] != true {
		t.Fatalf("keeping = %d: %v", code, a)
	}
	if logins := a["registries"].([]any); len(logins) != 1 || logins[0].(map[string]any)["secret_hint"] != "…6789" {
		t.Errorf("registries = %v", logins)
	}
	if code, a := w.call(t, owner, "PUT", "/v1/settings/registries/ghcr.io",
		jsonOf(map[string]any{"username": "bot", "secret": "wrong"})); code != http.StatusUnprocessableEntity {
		t.Errorf("a login refused = %d: %v", code, a)
	}
	if code, a := w.call(t, owner, "PUT", "/v1/settings/registries/ghcr.io", jsonOf(map[string]any{"username": "robot"})); code != http.StatusOK {
		t.Errorf("changing the user = %d: %v", code, a)
	}
	if code, a := w.call(t, owner, "PUT", "/v1/settings/registries/not%20a%20host",
		jsonOf(map[string]any{"username": "bot", "secret": testRegistrySecret})); code != http.StatusBadRequest {
		t.Errorf("a bad host = %d: %v", code, a)
	}
	for _, r := range []struct{ method, path, body string }{
		{"GET", "/v1/settings/registries", ""},
		{"PUT", "/v1/settings/registries/docker.io", jsonOf(map[string]any{"username": "bot", "secret": testRegistrySecret})},
		{"DELETE", "/v1/settings/registries/ghcr.io", ""},
	} {
		if code, a := w.call(t, projectAdder, r.method, r.path, r.body); code != http.StatusForbidden {
			t.Errorf("%s %s by someone of a project = %d: %v", r.method, r.path, code, a)
		}
	}
	if code, a := w.call(t, owner, "DELETE", "/v1/settings/registries/ghcr.io", ""); code != http.StatusOK || len(a["registries"].([]any)) != 0 {
		t.Errorf("removing = %d: %v", code, a)
	}
	if code, a := w.call(t, owner, "DELETE", "/v1/settings/registries/ghcr.io", ""); code != http.StatusNotFound {
		t.Errorf("removing again = %d: %v", code, a)
	}

	unsealed := imageServer(t, false)
	if code, a := unsealed.call(t, owner, "PUT", "/v1/settings/registries/ghcr.io",
		jsonOf(map[string]any{"username": "bot", "secret": testRegistrySecret})); code != http.StatusConflict {
		t.Errorf("without a secret key = %d: %v", code, a)
	}
}

func TestAServerThatWatchesNoImage(t *testing.T) {
	w := settingsServer(t, true, true)
	for _, r := range []struct{ method, path string }{
		{"GET", "/v1/images"}, {"PUT", "/v1/images/app"}, {"DELETE", "/v1/images/app"}, {"GET", "/v1/settings/registries"},
	} {
		if res, raw := w.send(t, owner, r.method, r.path, "{}"); res.StatusCode != http.StatusNotFound {
			t.Errorf("%s %s = %d: %s", r.method, r.path, res.StatusCode, raw)
		}
	}
}

// The dashboard offers to watch an image to whoever may add branches, marks an image's
// branches and leads from each to its watch; the settings page keeps the registries' logins.
func TestTheImagesOnThePages(t *testing.T) {
	w := imageServer(t, true)
	if code, a := w.call(t, projectAdder, "PUT", "/v1/images/app",
		jsonOf(map[string]any{"image": w.image, "mode": "all", "project": "shop"})); code != http.StatusCreated {
		t.Fatalf("watching = %d: %v", code, a)
	}
	if code, a := w.call(t, owner, "PUT", "/v1/settings/registries/ghcr.io",
		jsonOf(map[string]any{"username": "robot", "secret": testRegistrySecret})); code != http.StatusOK {
		t.Fatalf("keeping a login = %d: %v", code, a)
	}
	_, raw := w.send(t, projectAdder, "GET", "/dashboard", "")
	page := string(raw)
	for _, want := range []string{`id="image-open"`, `id="image-watcher"`, `data-open="image"`, `class="image-watch"`,
		`title="pulled from its registry, a tag of an image watched">image</span>`, `source=image`} {
		if !strings.Contains(page, want) {
			t.Errorf("the dashboard lacks %s", want)
		}
	}
	if _, raw := w.send(t, projectAdder, "GET", "/dashboard?source=image", ""); !strings.Contains(string(raw), "/ 1.1") {
		t.Error("the images' listing lacks a tag")
	}
	if _, raw := w.send(t, "someone@example.org", "GET", "/dashboard", ""); strings.Contains(string(raw), `id="image-open"`) {
		t.Error("someone who may add no branch is offered to watch an image")
	}

	_, raw = w.send(t, owner, "GET", "/settings", "")
	page = string(raw)
	for _, want := range []string{`data-tab="registries"`, `id="registry-login"`, `data-host="ghcr.io"`, "…6789"} {
		if !strings.Contains(page, want) {
			t.Errorf("the settings page lacks %s", want)
		}
	}
	if strings.Contains(page, testRegistrySecret) {
		t.Error("the settings page shows the secret")
	}
	if _, raw := settingsServer(t, true, true).send(t, owner, "GET", "/settings", ""); strings.Contains(string(raw), `data-tab="registries"`) {
		t.Error("a server that keeps no login offers the tab")
	}
}
