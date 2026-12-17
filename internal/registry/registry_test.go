package registry

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func digestOf(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// fakeRegistry serves one image, app, as a two-platform index under the tags it is given,
// behind a token service that wants the login bot:secret.  It counts the manifests read.
type fakeRegistry struct {
	server              *httptest.Server
	host                string
	index, amd64        []byte
	config, layer       []byte
	tags                []string
	manifestGets, heads int
	// corrupt sends a layer that is not the one its digest names.
	corrupt bool
}

func newFakeRegistry(t *testing.T, tags ...string) *fakeRegistry {
	t.Helper()
	f := &fakeRegistry{tags: tags, config: []byte(`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers"}}`),
		layer: []byte("a layer's bytes")}
	m := manifest{MediaType: mediaOCIManifest, Config: Descriptor{MediaType: "application/vnd.oci.image.config.v1+json",
		Digest: digestOf(f.config), Size: int64(len(f.config))},
		Layers: []Descriptor{{MediaType: "application/vnd.oci.image.layer.v1.tar+gzip", Digest: digestOf(f.layer), Size: int64(len(f.layer))}}}
	f.amd64, _ = json.Marshal(m)
	index := map[string]any{"schemaVersion": 2, "mediaType": mediaOCIIndex, "manifests": []Descriptor{
		{MediaType: mediaOCIManifest, Digest: digestOf([]byte("arm")), Size: 3, Platform: &platform{OS: "linux", Architecture: "arm64"}},
		{MediaType: mediaOCIManifest, Digest: digestOf(f.amd64), Size: int64(len(f.amd64)), Platform: &platform{OS: "linux", Architecture: "amd64"}},
		{MediaType: mediaOCIManifest, Digest: digestOf([]byte("att")), Size: 3, Platform: &platform{OS: "unknown", Architecture: "unknown"}},
	}}
	f.index, _ = json.Marshal(index)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /token", func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if ok && (user != "bot" || pass != "secret") {
			http.Error(w, "bad login", http.StatusUnauthorized)
			return
		}
		token := "anonymous"
		if ok {
			token = "logged-in"
		}
		if r.URL.Query().Get("service") != "fake" {
			token = "no-service"
		}
		json.NewEncoder(w).Encode(map[string]string{"token": token})
	})
	mux.HandleFunc("/v2/", func(w http.ResponseWriter, r *http.Request) {
		// The image is private: only a token obtained with the login reads it.
		if r.Header.Get("Authorization") != "Bearer logged-in" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="`+f.server.URL+`/token",service="fake",scope="repository:team/app:pull"`)
			w.WriteHeader(http.StatusUnauthorized)
			io.WriteString(w, `{"errors":[{"code":"UNAUTHORIZED","message":"authentication required"}]}`)
			return
		}
		f.serve(w, r)
	})
	f.server = httptest.NewTLSServer(mux)
	t.Cleanup(f.server.Close)
	f.host = strings.TrimPrefix(f.server.URL, "https://")
	return f
}

func (f *fakeRegistry) serve(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/v2/team/app/")
	switch {
	case path == "tags/list":
		page := f.tags
		if r.URL.Query().Get("last") == "" && len(page) > 2 {
			page = page[:2]
			w.Header().Set("Link", `</v2/team/app/tags/list?n=2&last=`+page[1]+`>; rel="next"`)
		} else if r.URL.Query().Get("last") != "" {
			page = page[2:]
		}
		json.NewEncoder(w).Encode(map[string]any{"name": "team/app", "tags": page})
	case strings.HasPrefix(path, "manifests/"):
		version := strings.TrimPrefix(path, "manifests/")
		body, mediaType := f.index, mediaOCIIndex
		switch {
		case version == digestOf(f.amd64):
			body, mediaType = f.amd64, mediaOCIManifest
		case version != digestOf(f.index) && !slices.Contains(f.tags, version):
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, `{"errors":[{"code":"MANIFEST_UNKNOWN","message":"manifest unknown"}]}`)
			return
		}
		w.Header().Set("Content-Type", mediaType)
		w.Header().Set("Docker-Content-Digest", digestOf(body))
		if r.Method == http.MethodHead {
			f.heads++
			return
		}
		f.manifestGets++
		w.Write(body)
	case path == "blobs/"+digestOf(f.config):
		w.Write(f.config)
	case path == "blobs/"+digestOf(f.layer):
		if f.corrupt {
			w.Write([]byte("another layer's bytes")[:len(f.layer)])
			return
		}
		w.Write(f.layer)
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeRegistry) client(login bool) *Client {
	c := &Client{HTTP: f.server.Client()}
	if login {
		c.Login = func(host string, _ int64) (Credentials, bool, error) {
			return Credentials{Username: "bot", Secret: "secret"}, host == f.host, nil
		}
	}
	return c
}

func (f *fakeRegistry) ref(t *testing.T, version string) Reference {
	t.Helper()
	ref, err := Parse(f.host + "/team/app")
	if err != nil {
		t.Fatal(err)
	}
	if version != "" {
		ref = ref.At(version)
	}
	return ref
}

func TestAnImageIsReadWithTheRegistrysLogin(t *testing.T) {
	f := newFakeRegistry(t, "1.0", "1.1", "latest")
	c := f.client(true)
	ctx := context.Background()

	tags, more, err := c.Tags(ctx, f.ref(t, ""))
	if err != nil || more || !slices.Equal(tags, []string{"1.0", "1.1", "latest"}) {
		t.Fatalf("tags = %v, %v, %v", tags, more, err)
	}
	digest, err := c.Digest(ctx, f.ref(t, "1.1"))
	if err != nil || digest != digestOf(f.index) || f.manifestGets != 0 {
		t.Errorf("digest = %s, %v, after %d reads of a manifest", digest, err, f.manifestGets)
	}
	im, err := c.Resolve(ctx, f.ref(t, "1.1"), Platform{OS: "linux", Architecture: "amd64"})
	if err != nil {
		t.Fatal(err)
	}
	if im.Digest != digestOf(f.index) || im.Manifest != digestOf(f.amd64) || len(im.Layers) != 1 ||
		im.Size() != int64(len(f.config)+len(f.layer)) {
		t.Errorf("image = %+v", im)
	}
	if _, err := c.Resolve(ctx, f.ref(t, "1.1"), Platform{OS: "linux", Architecture: "s390x"}); err == nil ||
		!strings.Contains(err.Error(), "linux/arm64, linux/amd64") {
		t.Errorf("a platform it lacks: %v", err)
	}

	path := filepath.Join(t.TempDir(), "image.tar")
	if err := c.Pull(ctx, im, path, 1<<20); err != nil {
		t.Fatal(err)
	}
	files := readTar(t, path)
	var entries []archiveManifest
	if err := json.Unmarshal(files["manifest.json"], &entries); err != nil {
		t.Fatal(err)
	}
	e := entries[0]
	if string(files[e.Config]) != string(f.config) || len(e.Layers) != 1 || string(files[e.Layers[0]]) != string(f.layer) ||
		!slices.Equal(e.RepoTags, []string{f.host + "/team/app:1.1"}) {
		t.Errorf("archive = %+v, %v", e, files)
	}

	if err := c.Pull(ctx, im, path+"2", 4); !errors.Is(err, ErrTooLarge) {
		t.Errorf("an image too large: %v", err)
	}
	f.corrupt = true
	if err := c.Pull(ctx, im, path+"3", 1<<20); err == nil || !strings.Contains(err.Error(), "sent sha256:") {
		t.Errorf("a corrupt layer: %v", err)
	}
	if _, err := os.Stat(path + "3"); !os.IsNotExist(err) {
		t.Errorf("a failed pull left its file: %v", err)
	}
}

func readTar(t *testing.T, path string) map[string][]byte {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	files := map[string][]byte{}
	tr := tar.NewReader(file)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return files
		}
		if err != nil {
			t.Fatal(err)
		}
		files[h.Name], _ = io.ReadAll(tr)
	}
}

// Without a login, or with a wrong one, the registry refuses, and says so.
func TestAPrivateImageIsRefusedWithoutItsLogin(t *testing.T) {
	f := newFakeRegistry(t, "1.0")
	ctx := context.Background()
	if _, _, err := f.client(false).Tags(ctx, f.ref(t, "")); !errors.Is(err, ErrRefused) ||
		!strings.Contains(err.Error(), "authentication required") {
		t.Errorf("anonymous: %v", err)
	}
	wrong := &Client{HTTP: f.server.Client(), Login: func(string, int64) (Credentials, bool, error) {
		return Credentials{Username: "bot", Secret: "wrong"}, true, nil
	}}
	if _, _, err := wrong.Tags(ctx, f.ref(t, "")); !errors.Is(err, ErrRefused) {
		t.Errorf("a wrong login: %v", err)
	}
	if err := wrong.Check(ctx, f.host, Credentials{Username: "bot", Secret: "wrong"}); !errors.Is(err, ErrRefused) {
		t.Errorf("checking a wrong login: %v", err)
	}
	if err := wrong.Check(ctx, f.host, Credentials{Username: "bot", Secret: "secret"}); err != nil {
		t.Errorf("checking the right login: %v", err)
	}
	if _, err := f.client(true).Digest(ctx, f.ref(t, "2.0")); !errors.Is(err, ErrNotFound) {
		t.Errorf("a tag it lacks: %v", err)
	}
	if _, err := f.client(true).Resolve(ctx, f.ref(t, "2.0"), Platform{OS: "linux", Architecture: "amd64"}); !errors.Is(err, ErrNotFound) ||
		!strings.Contains(err.Error(), "manifest unknown") {
		t.Errorf("reading a tag it lacks: %v", err)
	}
}

// A registry asking for Basic authentication is given the login as it is.
func TestBasicAuthentication(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if user, pass, ok := r.BasicAuth(); !ok || user != "bot" || pass != "secret" {
			w.Header().Set("WWW-Authenticate", `Basic realm="registry"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"tags": []string{"v1", "not a tag"}})
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "https://")
	ref := Reference{Host: host, Repository: "app"}
	c := &Client{HTTP: srv.Client(), Login: func(string, int64) (Credentials, bool, error) {
		return Credentials{Username: "bot", Secret: "secret"}, true, nil
	}}
	if tags, _, err := c.Tags(context.Background(), ref); err != nil || !slices.Equal(tags, []string{"v1"}) {
		t.Errorf("tags = %v, %v", tags, err)
	}
	if err := c.Check(context.Background(), host, Credentials{Username: "bot", Secret: "wrong"}); !errors.Is(err, ErrRefused) {
		t.Errorf("checking a wrong login: %v", err)
	}
	if _, _, err := (&Client{HTTP: srv.Client()}).Tags(context.Background(), ref); !errors.Is(err, ErrRefused) {
		t.Errorf("anonymous: %v", err)
	}
}

func TestParseChallenge(t *testing.T) {
	scheme, params := parseChallenge(`Bearer realm="https://auth.example.org/token",service="registry.example.org",scope="repository:a/b:pull,push"`)
	if scheme != "bearer" || params["realm"] != "https://auth.example.org/token" ||
		params["service"] != "registry.example.org" || params["scope"] != "repository:a/b:pull,push" {
		t.Errorf("%s %v", scheme, params)
	}
	if scheme, params := parseChallenge(`Basic realm=registry`); scheme != "basic" || params["realm"] != "registry" {
		t.Errorf("%s %v", scheme, params)
	}
}

// A login is asked for the project the image is read for, and what it let one project in
// with does not let another in: each is let in apart.
func TestALoginIsUsedForItsProjectAlone(t *testing.T) {
	f := newFakeRegistry(t, "1.0")
	c := &Client{HTTP: f.server.Client(), Login: func(host string, project int64) (Credentials, bool, error) {
		return Credentials{Username: "bot", Secret: "secret"}, project == 7, nil
	}}
	ctx := context.Background()
	given := f.ref(t, "")
	given.Project = 7
	if _, _, err := c.Tags(ctx, given); err != nil {
		t.Fatalf("the project given the login: %v", err)
	}
	other := given
	other.Project = 8
	if _, _, err := c.Tags(ctx, other); !errors.Is(err, ErrRefused) {
		t.Errorf("another project: %v", err)
	}
	if _, _, err := c.Tags(ctx, f.ref(t, "")); !errors.Is(err, ErrRefused) {
		t.Errorf("what is in no project: %v", err)
	}
}
