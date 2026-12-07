package gitaccess

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/canarytech-io/saarbar/internal/git"
	"github.com/canarytech-io/saarbar/internal/secrets"
	"github.com/canarytech-io/saarbar/internal/store"
)

func keeper(t *testing.T, sealed bool) *Keeper {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	k := &Keeper{Store: s}
	if sealed {
		if k.Sealer, err = secrets.New(bytes.Repeat([]byte{3}, secrets.KeySize)); err != nil {
			t.Fatal(err)
		}
	}
	return k
}

func keep(t *testing.T, k *Keeper, a store.RepositoryAccess, secret string) {
	t.Helper()
	sealed, err := k.Seal(secret)
	if err != nil {
		t.Fatal(err)
	}
	a.Secret, a.CreatedBy = sealed, "ana"
	if _, err := k.Store.AddManualRepository(a); err != nil {
		t.Fatal(err)
	}
}

func TestTheKeeperOpensWhatItKept(t *testing.T) {
	k := keeper(t, true)
	keep(t, k, store.RepositoryAccess{Repository: "tools", Address: "https://gitlab.example.org/acme/tools.git",
		Method: "token", Host: "gitlab"}, "tok3n")
	keep(t, k, store.RepositoryAccess{Repository: "widgets", Address: "git@git.example.org:acme/widgets.git",
		Method: "ssh", HostKeys: "git.example.org ssh-ed25519 AAAA"}, "PRIVATE")

	auth, ok, err := k.Auth(context.Background(), "tools")
	if err != nil || !ok {
		t.Fatalf("tools: %v, %v", ok, err)
	}
	if auth != (git.Auth{Origin: "https://gitlab.example.org/", Username: "oauth2", Secret: "tok3n", Restrict: true}) {
		t.Errorf("tools = %+v", auth)
	}
	auth, _, _ = k.Auth(context.Background(), "widgets")
	if auth != (git.Auth{SSHKey: "PRIVATE", KnownHosts: "git.example.org ssh-ed25519 AAAA", Restrict: true}) {
		t.Errorf("widgets = %+v", auth)
	}
	// A repository of the organization is the token's.
	if _, ok, err := k.Auth(context.Background(), "acme-api"); ok || err != nil {
		t.Errorf("acme-api: %v, %v", ok, err)
	}
}

// What one key sealed another does not open, and a server without a key opens nothing:
// the check fails rather than go on without the credentials.
func TestTheKeeperWithAnotherKeyOrNone(t *testing.T) {
	k := keeper(t, true)
	keep(t, k, store.RepositoryAccess{Repository: "tools", Address: "https://gitlab.example.org/acme/tools.git",
		Method: "token", Host: "gitlab"}, "tok3n")
	other, err := secrets.New(bytes.Repeat([]byte{4}, secrets.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	k.Sealer = other
	if _, _, err := k.Auth(context.Background(), "tools"); err == nil || !strings.Contains(err.Error(), "another secret key") {
		t.Errorf("another key: %v", err)
	}
	k.Sealer = nil
	if _, _, err := k.Auth(context.Background(), "tools"); !errors.Is(err, ErrNoKey) {
		t.Errorf("no key: %v", err)
	}
	if _, err := k.Seal("x"); !errors.Is(err, ErrNoKey) {
		t.Errorf("sealing with no key: %v", err)
	}
}

func TestTheKeeperListsBranchesAndKeepsTheHostKeys(t *testing.T) {
	k := keeper(t, true)
	keep(t, k, store.RepositoryAccess{Repository: "widgets", Address: "git@git.example.org:acme/widgets.git",
		Method: "ssh"}, "PRIVATE")
	var asked []git.Auth
	k.List = func(_ context.Context, url string, auth git.Auth) ([]string, string, string, error) {
		asked = append(asked, auth)
		if url != "git@git.example.org:acme/widgets.git" {
			return nil, "", "", errors.New("remote: Repository not found.")
		}
		learned := ""
		if auth.KnownHosts == "" {
			learned = "git.example.org ssh-ed25519 AAAA"
		}
		return []string{"main"}, "main", learned, nil
	}
	a, err := k.Store.RepositoryAccessNamed("widgets")
	if err != nil {
		t.Fatal(err)
	}
	branches, head, err := k.BranchesOf(context.Background(), a)
	if err != nil || len(branches) != 1 || head != "main" {
		t.Fatalf("branches %v, head %q, %v", branches, head, err)
	}
	if a, _ = k.Store.RepositoryAccessNamed("widgets"); a.HostKeys != "git.example.org ssh-ed25519 AAAA" {
		t.Errorf("host keys kept = %q", a.HostKeys)
	}
	if _, _, err := k.BranchesOf(context.Background(), a); err != nil || asked[1].KnownHosts == "" {
		t.Errorf("the second contact knew %q: %v", asked[1].KnownHosts, err)
	}

	// A repository not kept yet is probed with the credentials given, and none is kept.
	_, _, err = k.Probe(context.Background(), Token, Gitea, "https://gitea.example.org/acme/x.git", "ana", "tok3n")
	if !Refused(err) {
		t.Errorf("probing a missing repository: %v", err)
	}
	if last := asked[len(asked)-1]; last.Username != "ana" || last.Secret != "tok3n" || last.Origin != "https://gitea.example.org/" {
		t.Errorf("probed with %+v", last)
	}
	if _, _, err := k.Probe(context.Background(), Token, Gitea, "https://gitea.example.org/acme/x.git", "", "tok3n"); !errors.Is(err, ErrInvalid) {
		t.Errorf("probing without the account: %v", err)
	}
	if _, _, err := k.Probe(context.Background(), SSH, Other, "/srv/x", "", ""); !errors.Is(err, ErrInvalid) {
		t.Errorf("probing a local path: %v", err)
	}
}

func TestRefused(t *testing.T) {
	for err, want := range map[error]bool{
		nil: false,
		errors.New("fatal: Authentication failed for 'https://x/'"):               true,
		errors.New("git@x: Permission denied (publickey)."):                       true,
		errors.New("The requested URL returned error: 403"):                       true,
		errors.New("Could not resolve host: x"):                                   false,
		errors.New("Could not resolve host: x (Domain name not found)"):           false,
		errors.New("remote: The project you were looking for could not be found"): true,
		errors.New("The requested URL returned error: 502"):                       false,
		errors.New("connect to host x port 22: Connection refused"):               false,
	} {
		if got := Refused(err); got != want {
			t.Errorf("Refused(%v) = %v", err, got)
		}
	}
}
