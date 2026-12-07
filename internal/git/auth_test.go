package git

import (
	"context"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

// smartHTTP serves the repositories under root as a git host does over HTTPS, through git's
// own http-backend, to callers sending user and password, and records the authorization
// headers each request carried.
func smartHTTP(t *testing.T, root, user, password string) (*httptest.Server, func() [][]string) {
	t.Helper()
	gitPath, err := exec.LookPath("git")
	if err != nil {
		t.Skip("no git")
	}
	execPath, err := exec.Command(gitPath, "--exec-path").Output()
	if err != nil {
		t.Skip("git names no exec path")
	}
	backend := filepath.Join(strings.TrimSpace(string(execPath)), "git-http-backend")
	if _, err := os.Stat(backend); err != nil {
		t.Skip("git has no http-backend")
	}
	var mu sync.Mutex
	var seen [][]string
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+password))
	handler := &cgi.Handler{Path: backend, Env: []string{"GIT_PROJECT_ROOT=" + root, "GIT_HTTP_EXPORT_ALL=1"}}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Header.Values("Authorization"))
		mu.Unlock()
		if r.Header.Get("Authorization") != want {
			w.Header().Set("WWW-Authenticate", `Basic realm="git"`)
			http.Error(w, "who are you", http.StatusUnauthorized)
			return
		}
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	// git trusts the test server's certificate alone.
	ca := filepath.Join(t.TempDir(), "ca.pem")
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(ca, certificate, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_SSL_CAINFO", ca)
	return srv, func() [][]string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(seen)
	}
}

func TestCredentialsReachTheirOriginOverHTTPS(t *testing.T) {
	src := origin(t)
	srv, seen := smartHTTP(t, filepath.Dir(src), "ana", "s3cret-pass")
	url := srv.URL + "/" + filepath.Base(src) + "/.git"
	auth := Auth{Origin: srv.URL + "/", Username: "ana", Secret: "s3cret-pass", GitHubToken: "gh-token", Restrict: true}

	branches, head, hostKeys, err := Branches(context.Background(), url, auth)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(branches, []string{"feature/x", "main"}) || head != "main" || hostKeys != "" {
		t.Errorf("branches %v, head %q, host keys %q", branches, head, hostKeys)
	}
	co, err := Fetch(context.Background(), t.TempDir(), "p", url, "feature/x", "", auth)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(co.Dir, "feature.txt")); err != nil {
		t.Errorf("the branch was not checked out: %v", err)
	}
	// One authorization each, the repository's own: the organization's token never goes to
	// a repository added with credentials of its own, even one on github.com.
	for _, values := range seen() {
		if len(values) > 1 {
			t.Errorf("a request carried %d authorizations", len(values))
		}
		for _, v := range values {
			if strings.Contains(v, base64.StdEncoding.EncodeToString([]byte("x-access-token:gh-token"))) {
				t.Error("the GitHub token was sent")
			}
		}
	}
	config, err := os.ReadFile(filepath.Join(co.Dir, ".git", "config"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(config), "s3cret-pass") || strings.Contains(string(config), "Authorization") {
		t.Errorf("the credentials were written into the checkout:\n%s", config)
	}
}

func TestARefusalNamesNoSecret(t *testing.T) {
	src := origin(t)
	srv, _ := smartHTTP(t, filepath.Dir(src), "ana", "right")
	url := srv.URL + "/" + filepath.Base(src) + "/.git"
	_, _, _, err := Branches(context.Background(), url, Auth{Origin: srv.URL + "/", Username: "ana", Secret: "wrong-s3cret"})
	if err == nil {
		t.Fatal("a wrong password was let in")
	}
	basic := base64.StdEncoding.EncodeToString([]byte("ana:wrong-s3cret"))
	if strings.Contains(err.Error(), "wrong-s3cret") || strings.Contains(err.Error(), basic) {
		t.Errorf("the error carries the secret: %v", err)
	}
}

// An address a person typed is read over https or ssh alone: never a local path, a file,
// or a transport that runs a command on the server.
func TestARestrictedAuthReadsNoLocalPath(t *testing.T) {
	src := origin(t)
	if _, _, _, err := Branches(context.Background(), "file://"+src, Auth{Restrict: true}); err == nil {
		t.Error("a file address was read")
	}
	if _, err := Fetch(context.Background(), t.TempDir(), "p", src, "main", "", Auth{Restrict: true}); err == nil {
		t.Error("a local path was fetched")
	}
}

func TestSecretsAreMaskedFromErrors(t *testing.T) {
	s, err := Auth{Origin: "https://git.example.org/", Username: "u", Secret: "tok3n"}.open()
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	basic := base64.StdEncoding.EncodeToString([]byte("u:tok3n"))
	got := s.mask(os.ErrNotExist).Error()
	if got != os.ErrNotExist.Error() {
		t.Errorf("an error with no secret became %q", got)
	}
	got = s.mask(&os.PathError{Op: "open", Path: "tok3n " + basic, Err: os.ErrNotExist}).Error()
	if strings.Contains(got, "tok3n") || strings.Contains(got, basic) {
		t.Errorf("masked = %q", got)
	}
	// A secret too short to tell from git's words leaves them as they are.
	short, err := Auth{Origin: "https://git.example.org/", Username: "u", Secret: "x"}.open()
	if err != nil {
		t.Fatal(err)
	}
	defer short.close()
	if got := short.mask(errors.New("exit status 128")).Error(); got != "exit status 128" {
		t.Errorf("a one-letter secret masked %q", got)
	}
}

// fakeSSH puts on PATH an ssh that records how it is called and the mode of its key, then
// runs the command git gives it on this machine, as the host would: git then reads a local
// repository through the SSH transport.  When asked to accept a new host, it records one in
// the known_hosts file it is given; when asked to check, a file without it is refused.
func fakeSSH(t *testing.T) (log string) {
	t.Helper()
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	dir := t.TempDir()
	log = filepath.Join(dir, "calls")
	script := `#!/bin/sh
kh=""; strict=""; key=""; next=""
for a in "$@"; do
  case "$next" in i) key="$a";; esac
  next=""
  case "$a" in
    -i) next=i;;
    UserKnownHostsFile=*) kh="${a#UserKnownHostsFile=}";;
    StrictHostKeyChecking=*) strict="${a#StrictHostKeyChecking=}";;
  esac
done
echo "args: $*" >> "` + log + `"
echo "key: $key $(stat -c %a "$key") $(cat "$key" | head -1)" >> "` + log + `"
case "$strict" in
  accept-new) grep -q "^example.org " "$kh" || echo "example.org ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeHostKeyForTests" >> "$kh";;
  yes) grep -q "^example.org " "$kh" || { echo "Host key verification failed." >&2; exit 255; };;
esac
for last; do :; done
exec sh -c "$last"
`
	if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return log
}

const testKey = "-----BEGIN OPENSSH PRIVATE KEY-----\nnot-a-real-key\n-----END OPENSSH PRIVATE KEY-----"

func TestSSHTrustsTheHostAtFirstContactAndHoldsItToItsKey(t *testing.T) {
	log := fakeSSH(t)
	src := origin(t)
	url := "git@example.org:" + src
	auth := Auth{SSHKey: testKey, Restrict: true}

	branches, head, learned, err := Branches(context.Background(), url, auth)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(branches, []string{"feature/x", "main"}) || head != "main" {
		t.Errorf("branches %v, head %q", branches, head)
	}
	if !strings.HasPrefix(learned, "example.org ssh-ed25519 ") {
		t.Fatalf("host keys learned = %q", learned)
	}
	calls, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"-F /dev/null", "IdentitiesOnly=yes", "BatchMode=yes",
		"StrictHostKeyChecking=accept-new", " 600 -----BEGIN OPENSSH PRIVATE KEY-----"} {
		if !strings.Contains(string(calls), want) {
			t.Errorf("ssh was not called with %q:\n%s", want, calls)
		}
	}
	// The key lived only as long as the command.
	for line := range strings.SplitSeq(string(calls), "\n") {
		if rest, ok := strings.CutPrefix(line, "key: "); ok {
			path, _, _ := strings.Cut(rest, " ")
			if _, err := os.Stat(path); err == nil {
				t.Errorf("the key %s is still on disk", path)
			}
		}
	}

	// Given the keys it learned, the host is held to them, and nothing new is learned.
	auth.KnownHosts = learned
	co, err := Fetch(context.Background(), t.TempDir(), "p", url, "main", "", auth)
	if err != nil {
		t.Fatal(err)
	}
	if co.HostKeys != "" {
		t.Errorf("a known host was learned again: %q", co.HostKeys)
	}
	calls, _ = os.ReadFile(log)
	if !strings.Contains(string(calls), "StrictHostKeyChecking=yes") {
		t.Errorf("a known host was not checked:\n%s", calls)
	}

	// A host that answers with another key is refused.
	auth.KnownHosts = "other.example.org ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOther"
	if _, _, _, err := Branches(context.Background(), url, auth); err == nil ||
		!strings.Contains(err.Error(), "Host key verification failed") {
		t.Errorf("a host with another key was read: %v", err)
	}
}

func TestSSHErrorsHoldNoKey(t *testing.T) {
	fakeSSH(t)
	_, _, _, err := Branches(context.Background(), "git@example.org:/nowhere", Auth{SSHKey: testKey})
	if err == nil {
		t.Fatal("a missing repository was read")
	}
	if strings.Contains(err.Error(), "not-a-real-key") {
		t.Errorf("the error carries the key: %v", err)
	}
}
