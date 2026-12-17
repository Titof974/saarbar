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
	"time"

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
	return gatedRegistry(t, nil, nil)
}

// gatedRegistry is registryOf, which says on asked when its layer is asked for, then serves
// it once gate is closed.  Nil channels are neither told nor waited for.
func gatedRegistry(t *testing.T, asked chan<- struct{}, gate <-chan struct{}) (*httptest.Server, string) {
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
			if asked != nil {
				asked <- struct{}{}
			}
			if gate != nil {
				<-gate
			}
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

// imageBytes is what the image registryOf serves weighs, its configuration and its layer, and
// reserved what a pull of it reserves.
const (
	imageBytes = int64(len(`{"os":"linux"}`) + len("layer"))
	reserved   = imageBytes + archiveOverhead
)

// watching has a watcher follow every tag of the image a registry serves, and returns it with
// the branches 1.0, 1.1 and latest.
func watching(t *testing.T, srv *httptest.Server, maxDisk int64) (*Watcher, map[string]store.Branch) {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	host := strings.TrimPrefix(srv.URL, "https://")
	if _, err := s.PutImageWatch(store.Unassigned, store.ImageWatch{Repository: "app", Reference: host + "/team/app",
		Mode: store.WatchAll, Platform: "linux/amd64"}, "alice"); err != nil {
		t.Fatal(err)
	}
	w := &Watcher{Store: s, Registry: &registry.Client{HTTP: srv.Client()}, Dir: t.TempDir(), MaxDisk: maxDisk,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if err := w.ListAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	branches := map[string]store.Branch{}
	for _, name := range []string{"1.0", "1.1", "latest"} {
		b, err := s.FindBranch("app", name)
		if err != nil {
			t.Fatal(err)
		}
		branches[name] = b
	}
	return w, branches
}

// plant writes a file of size bytes under the images' directory, last used at used.
func plant(t *testing.T, w *Watcher, name string, size int64, used time.Time) string {
	t.Helper()
	path := filepath.Join(w.Dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, make([]byte, size), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, used, used); err != nil {
		t.Fatal(err)
	}
	return path
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func TestTheImagesPulledStayUnderTheirBound(t *testing.T) {
	srv, _ := registryOf(t)
	w, branches := watching(t, srv, 3<<20)
	ctx := context.Background()
	now := time.Now()
	older := plant(t, w, "900/older.tar", 1<<20, now.Add(-2*time.Hour))
	newer := plant(t, w, "901/newer.tar", 1<<20, now.Add(-time.Hour))

	// Two MiB kept and one more reserved go over three: the least recently used goes alone.
	first, err := w.Pull(ctx, branches["1.0"])
	if err != nil {
		t.Fatal(err)
	}
	if exists(older) || !exists(newer) || !exists(first.Archive) {
		t.Errorf("after the first pull: older %v, newer %v, pulled %v", exists(older), exists(newer), exists(first.Archive))
	}

	// With room for one image and no more, the image a check still reads is not deleted for
	// another: the other is refused, the image no check reads deleted in trying.
	info, err := os.Stat(first.Archive)
	if err != nil {
		t.Fatal(err)
	}
	w.MaxDisk = reserved + info.Size() - 1
	if _, err := w.Pull(ctx, branches["1.1"]); !errors.Is(err, ErrNoRoom) {
		t.Errorf("a pull with no room: %v", err)
	}
	if !exists(first.Archive) || exists(newer) {
		t.Errorf("after no room: pulled %v, newer %v", exists(first.Archive), exists(newer))
	}

	// Once its check is done, it makes room for the next.
	w.Done(first)
	second, err := w.Pull(ctx, branches["1.1"])
	if err != nil {
		t.Fatal(err)
	}
	if exists(first.Archive) || !exists(second.Archive) {
		t.Errorf("after done: first %v, second %v", exists(first.Archive), exists(second.Archive))
	}
	if again, err := w.Pull(ctx, branches["1.1"]); err != nil || again != second {
		t.Errorf("reused = %+v, %v", again, err)
	}

	// An image heavier than every image may be together is refused before it is read.
	w.MaxDisk = imageBytes - 1
	if _, err := w.Pull(ctx, branches["latest"]); !errors.Is(err, registry.ErrTooLarge) {
		t.Errorf("an image over the bound: %v", err)
	}

	// A file a pull stopped half way left goes at the next reading of the tags, and so does
	// whatever the bound, lowered since, no longer holds.
	w.MaxDisk = 3 << 20
	half := plant(t, w, filepath.Join(strconv.FormatInt(branches["1.0"].ID, 10), "x.tar"+partial), 10, now)
	if err := w.ListAll(ctx); err != nil {
		t.Fatal(err)
	}
	if exists(half) || !exists(second.Archive) {
		t.Errorf("after the reading: partial %v, second %v", exists(half), exists(second.Archive))
	}
	w.Done(second)
	w.Done(second)
	w.MaxDisk = 1
	if err := w.ListAll(ctx); err != nil {
		t.Fatal(err)
	}
	if exists(second.Archive) {
		t.Error("an image beyond a bound lowered stayed")
	}
}

func TestNoImageIsKeptUnderABoundOfZero(t *testing.T) {
	srv, _ := registryOf(t)
	w, branches := watching(t, srv, 0)
	ctx := context.Background()
	kept := plant(t, w, "900/kept.tar", 10, time.Now())
	pulled, err := w.Pull(ctx, branches["1.0"])
	if err != nil {
		t.Fatal(err)
	}
	if exists(kept) {
		t.Error("an image kept before stayed")
	}
	// Read by two checks, it goes when the last is done with it.
	if _, err := w.Pull(ctx, branches["1.0"]); err != nil {
		t.Fatal(err)
	}
	w.Done(pulled)
	if !exists(pulled.Archive) {
		t.Error("deleted while a check reads it")
	}
	w.Done(pulled)
	if exists(pulled.Archive) {
		t.Error("kept once scanned")
	}
	w.Done(Pulled{})
}

func TestPullsUnderWayCountAgainstTheBound(t *testing.T) {
	asked, gate := make(chan struct{}, 1), make(chan struct{})
	srv, _ := gatedRegistry(t, asked, gate)
	w, branches := watching(t, srv, reserved+reserved/2)
	ctx := context.Background()

	done := make(chan error, 1)
	go func() {
		_, err := w.Pull(ctx, branches["1.0"])
		done <- err
	}()
	<-asked
	// The first pull has written nothing yet, and holds its room all the same.
	if _, err := w.Pull(ctx, branches["1.1"]); !errors.Is(err, ErrNoRoom) {
		t.Errorf("a second pull beside the first: %v", err)
	}
	close(gate)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.reserved != 0 {
		t.Errorf("reserved after the pulls = %d", w.reserved)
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
	// changed is the hosts whose login changed, which the registry client forgets.
	var changed []string
	l := &Logins{Store: s, Sealer: sealer, Check: func(_ context.Context, host string, c registry.Credentials) error {
		checked = c
		if c.Secret == "wrong" {
			return registry.ErrRefused
		}
		return nil
	}, OnChange: func(host string) { changed = append(changed, host) }}
	shop := []int64{7, store.Unassigned}
	host, err := l.Set(ctx, "https://Index.Docker.io", LoginInput{Username: " bot ", Secret: &token, Projects: &shop}, "alice")
	if err != nil || host != "docker.io" || checked.Username != "bot" || !slices.Equal(changed, []string{"docker.io"}) {
		t.Fatalf("set = %q, %v, checked %+v, changed %v", host, err, checked, changed)
	}
	kept, _ := s.RegistryLoginOf("docker.io")
	if kept.Secret == token || kept.SecretHint != "…cdef" || kept.UpdatedBy != "alice" {
		t.Errorf("kept = %+v", kept)
	}
	for _, project := range shop {
		if creds, ok, err := l.Login("docker.io", project); err != nil || !ok || creds.Secret != token || creds.Username != "bot" {
			t.Errorf("login for %d = %+v, %v, %v", project, creds, ok, err)
		}
	}
	// Another project's images are read anonymously, as a registry's with no login is.
	if _, ok, err := l.Login("docker.io", 8); ok || err != nil {
		t.Errorf("another project's login = %v, %v", ok, err)
	}
	if _, ok, err := l.Login("ghcr.io", 7); ok || err != nil {
		t.Errorf("no login = %v, %v", ok, err)
	}
	// Changing the user keeps the secret, checked with the new user, and the projects.
	if _, err := l.Set(ctx, "docker.io", LoginInput{Username: "robot"}, "bob"); err != nil || checked.Secret != token {
		t.Errorf("changing the user: %v, checked %+v", err, checked)
	}
	if _, ok, _ := l.Login("docker.io", 7); !ok {
		t.Error("changing the user took the login from its projects")
	}
	none := []int64{}
	if _, err := l.Set(ctx, "docker.io", LoginInput{Username: "robot", Projects: &none}, "bob"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := l.Login("docker.io", 7); ok {
		t.Error("a login given to no project still reads one")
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
	if _, err := l.Set(ctx, "docker.io", LoginInput{Username: "robot", Projects: &shop}, "bob"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := unsealed.Login("docker.io", 7); !errors.Is(err, ErrNoKey) {
		t.Errorf("opening without a key: %v", err)
	}
	// Each login kept is a change; the logins refused are none.
	if len(changed) != 4 {
		t.Errorf("changed = %v, want docker.io set four times", changed)
	}
	changed = nil
	if err := l.Remove("registry-1.docker.io"); err != nil || !slices.Equal(changed, []string{"docker.io"}) {
		t.Fatalf("remove = %v, changed %v", err, changed)
	}
	// A login not kept is no change either.
	if err := l.Remove("docker.io"); !errors.Is(err, store.ErrNotFound) || len(changed) != 1 {
		t.Errorf("removing it again: %v, changed %v", err, changed)
	}
}
