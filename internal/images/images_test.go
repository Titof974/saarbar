package images

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/canarytech-io/saarbar/internal/registry"
	"github.com/canarytech-io/saarbar/internal/secrets"
	"github.com/canarytech-io/saarbar/internal/store"
)

func TestInputWatch(t *testing.T) {
	w, err := Input{Image: "nginx", Mode: store.WatchPattern, Pattern: ` ^1\.27\. `}.Watch("nginx")
	if err != nil || w.Reference != "docker.io/library/nginx" || w.Pattern != `^1\.27\.` || w.Platform != "linux/amd64" {
		t.Errorf("watch = %+v, %v", w, err)
	}
	// A tag or a digest in the image is the one followed, when no mode says otherwise.
	if w, err := (Input{Image: "ghcr.io/team/api:2.1"}).Watch("api"); err != nil || w.Mode != store.WatchTag ||
		w.Pattern != "2.1" || w.Reference != "ghcr.io/team/api" {
		t.Errorf("watch = %+v, %v", w, err)
	}
	digest := "sha256:" + strings.Repeat("ab", 32)
	if w, err := (Input{Image: "ghcr.io/team/api@" + digest, Platform: "linux/arm64"}).Watch("api"); err != nil ||
		w.Mode != store.WatchDigest || w.Pattern != digest || w.Platform != "linux/arm64" {
		t.Errorf("watch = %+v, %v", w, err)
	}
	if w, err := (Input{Image: "nginx", Mode: store.WatchAll, Pattern: "ignored"}).Watch("nginx"); err != nil || w.Pattern != "" {
		t.Errorf("watch = %+v, %v", w, err)
	}
	for name, in := range map[string]Input{
		"bad name":   {Image: "nginx", Mode: store.WatchAll},
		"no-pattern": {Image: "nginx", Mode: store.WatchPattern},
		"bad-regexp": {Image: "nginx", Mode: store.WatchPattern, Pattern: "("},
		"bad-tag":    {Image: "nginx", Mode: store.WatchTag, Pattern: "a b"},
		"bad-digest": {Image: "nginx", Mode: store.WatchDigest, Pattern: "sha256:12"},
		"bad-mode":   {Image: "nginx", Mode: "newest"},
		"bad-image":  {Image: "https://nginx", Mode: store.WatchAll},
		"tag-twice":  {Image: "nginx:1", Mode: store.WatchTag, Pattern: "2"},
		"bad-arch":   {Image: "nginx", Mode: store.WatchAll, Platform: "amd64"},
	} {
		if _, err := in.Watch(name); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestSelect(t *testing.T) {
	tags := []string{"1.9", "1.10", "1.10-alpine", "latest", "1.2.3", "1.10"}
	got, note, err := Select(store.ImageWatch{Mode: store.WatchAll}, tags, false)
	if err != nil || note != "" || !slices.Equal(got, []string{"1.10-alpine", "1.10", "1.9", "1.2.3", "latest"}) {
		t.Errorf("every tag = %v, %q, %v", got, note, err)
	}
	got, _, _ = Select(store.ImageWatch{Mode: store.WatchPattern, Pattern: `^1\.\d+$`}, tags, false)
	if !slices.Equal(got, []string{"1.10", "1.9"}) {
		t.Errorf("a pattern = %v", got)
	}
	var many []string
	for i := range MaxFollowed + 5 {
		many = append(many, "1."+string(rune('a'+i%26))+strings.Repeat("x", i/26))
	}
	got, note, _ = Select(store.ImageWatch{Mode: store.WatchAll}, many, true)
	if len(got) != MaxFollowed || !strings.Contains(note, "55 tags match") || !strings.Contains(note, "more than") {
		t.Errorf("many = %d, %q", len(got), note)
	}
	if _, _, err := Select(store.ImageWatch{Mode: store.WatchTag}, tags, false); err == nil {
		t.Error("a tag's watch selected tags")
	}
}

// registryOf serves an image, team/app, anonymously: tags 1.0, 1.1 and latest, each the
// same one-layer image.
func registryOf(t *testing.T) (*httptest.Server, string) {
	t.Helper()
	config, layer := []byte(`{"os":"linux"}`), []byte("layer")
	sum := func(b []byte) string { s := sha256.Sum256(b); return "sha256:" + hex.EncodeToString(s[:]) }
	manifest, _ := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
		"config": map[string]any{"digest": sum(config), "size": len(config)},
		"layers": []any{map[string]any{"digest": sum(layer), "size": len(layer)}}})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch p := r.URL.Path; {
		case p == "/v2/team/app/tags/list":
			json.NewEncoder(w).Encode(map[string]any{"tags": []string{"1.0", "1.1", "latest"}})
		case strings.HasPrefix(p, "/v2/team/app/manifests/"):
			v := strings.TrimPrefix(p, "/v2/team/app/manifests/")
			if v != sum(manifest) && v != "1.0" && v != "1.1" && v != "latest" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Docker-Content-Digest", sum(manifest))
			w.Write(manifest)
		case p == "/v2/team/app/blobs/"+sum(config):
			w.Write(config)
		case p == "/v2/team/app/blobs/"+sum(layer):
			w.Write(layer)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, sum(manifest)
}

func TestTheWatcherFollowsTheTagsAndPullsTheImage(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	srv, digest := registryOf(t)
	host := strings.TrimPrefix(srv.URL, "https://")
	w := &Watcher{Store: s, Registry: &registry.Client{HTTP: srv.Client()}, Dir: t.TempDir(),
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}

	put := func(mode, pattern string) {
		t.Helper()
		if _, err := s.PutImageWatch(store.Unassigned, store.ImageWatch{Repository: "app", Reference: host + "/team/app",
			Mode: mode, Pattern: pattern, Platform: "linux/amd64"}, "alice"); err != nil {
			t.Fatal(err)
		}
	}
	put(store.WatchPattern, `^1\.`)
	if err := w.ListAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	watch, _ := s.ImageWatchNamed("app")
	if !slices.Equal(watch.Branches, []string{"1.0", "1.1"}) || watch.ListError != "" {
		t.Fatalf("watch = %+v", watch)
	}

	b, _ := s.FindBranch("app", "1.1")
	// What the tag pointed to before goes once another image is pulled for it.
	before := filepath.Join(w.Dir, strconv.FormatInt(b.ID, 10), "before.tar")
	if err := os.MkdirAll(filepath.Dir(before), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(before, []byte("an image"), 0o600); err != nil {
		t.Fatal(err)
	}
	pulled, err := w.Pull(context.Background(), b)
	if err != nil {
		t.Fatal(err)
	}
	if pulled.Digest != digest || pulled.Tag != "1.1" {
		t.Errorf("pulled = %+v", pulled)
	}
	if _, err := os.Stat(pulled.Archive); err != nil {
		t.Errorf("the archive: %v", err)
	}
	if _, err := os.Stat(before); !os.IsNotExist(err) {
		t.Errorf("the image the tag pointed to before stayed: %v", err)
	}
	// Pulled again while the tag points to the same image, the archive is the one kept.
	again, err := w.Pull(context.Background(), b)
	if err != nil || again != pulled {
		t.Errorf("again = %+v, %v", again, err)
	}

	// One tag the registry lacks: the watch says so, and keeps its branches.
	put(store.WatchTag, "2.0")
	if _, _, err := w.List(context.Background(), mustWatch(t, s)); err != nil {
		t.Fatal(err)
	}
	if watch := mustWatch(t, s); !strings.Contains(watch.ListError, "no such image") || len(watch.Branches) != 2 {
		t.Errorf("watch = %+v", watch)
	}
	// One digest it holds: the branches of the tags go, and their images pulled with them.
	put(store.WatchDigest, digest)
	if err := w.ListAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if watch := mustWatch(t, s); !slices.Equal(watch.Branches, []string{digest}) || watch.ListError != "" {
		t.Errorf("watch = %+v", watch)
	}
	if _, err := os.Stat(pulled.Archive); !os.IsNotExist(err) {
		t.Errorf("the image of a branch gone stayed: %v", err)
	}
	d, _ := s.FindBranch("app", digest)
	if pulled, err := w.Pull(context.Background(), d); err != nil || pulled.Tag != "" || pulled.Digest != digest {
		t.Errorf("pulled by digest = %+v, %v", pulled, err)
	}
	// A pattern nothing matches says so.
	put(store.WatchPattern, `^9\.`)
	if err := w.ListAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if watch := mustWatch(t, s); len(watch.Branches) != 0 || !strings.Contains(watch.ListNote, "none of the 3 tags") {
		t.Errorf("watch = %+v", watch)
	}
	if err := s.DeleteImageWatch("app"); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Pull(context.Background(), d); err == nil || !strings.Contains(err.Error(), "no longer") {
		t.Errorf("pulling for a watch stopped: %v", err)
	}
}

func mustWatch(t *testing.T, s *store.Store) store.ImageWatch {
	t.Helper()
	w, err := s.ImageWatchNamed("app")
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func TestLogins(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	ctx := context.Background()
	token := "glpat-0123456789abcdef"

	unsealed := &Logins{Store: s}
	if _, err := unsealed.Set(ctx, "ghcr.io", LoginInput{Username: "bot", Secret: &token}, "alice"); !errors.Is(err, ErrNoKey) {
		t.Errorf("without a key: %v", err)
	}

	sealer, err := secrets.New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	var checked registry.Credentials
	l := &Logins{Store: s, Sealer: sealer, Check: func(_ context.Context, host string, c registry.Credentials) error {
		checked = c
		if c.Secret == "wrong" {
			return registry.ErrRefused
		}
		return nil
	}}
	host, err := l.Set(ctx, "https://Index.Docker.io", LoginInput{Username: " bot ", Secret: &token}, "alice")
	if err != nil || host != "docker.io" || checked.Username != "bot" {
		t.Fatalf("set = %q, %v, checked %+v", host, err, checked)
	}
	kept, _ := s.RegistryLoginOf("docker.io")
	if kept.Secret == token || kept.SecretHint != "…cdef" || kept.UpdatedBy != "alice" {
		t.Errorf("kept = %+v", kept)
	}
	if creds, ok, err := l.Login("docker.io"); err != nil || !ok || creds.Secret != token || creds.Username != "bot" {
		t.Errorf("login = %+v, %v, %v", creds, ok, err)
	}
	if _, ok, err := l.Login("ghcr.io"); ok || err != nil {
		t.Errorf("no login = %v, %v", ok, err)
	}
	// Changing the user keeps the secret, checked with the new user.
	if _, err := l.Set(ctx, "docker.io", LoginInput{Username: "robot"}, "bob"); err != nil || checked.Secret != token {
		t.Errorf("changing the user: %v, checked %+v", err, checked)
	}
	wrong := "wrong"
	if _, err := l.Set(ctx, "docker.io", LoginInput{Username: "robot", Secret: &wrong}, "bob"); !errors.Is(err, registry.ErrRefused) {
		t.Errorf("a login refused: %v", err)
	}
	for name, in := range map[string]LoginInput{"no user": {Secret: &token}, "no secret": {Username: "bot"}} {
		if _, err := l.Set(ctx, "ghcr.io", in, "bob"); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := l.Set(ctx, "not a host", LoginInput{Username: "bot", Secret: &token}, "bob"); !errors.Is(err, ErrInvalid) {
		t.Errorf("a bad host: %v", err)
	}
	if _, _, err := unsealed.Login("docker.io"); !errors.Is(err, ErrNoKey) {
		t.Errorf("opening without a key: %v", err)
	}
	if err := l.Remove("registry-1.docker.io"); err != nil {
		t.Fatal(err)
	}
	if err := l.Remove("docker.io"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("removing it again: %v", err)
	}
}
