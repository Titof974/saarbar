package gitaccess

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/canarytech-io/saarbar/internal/git"
	"github.com/canarytech-io/saarbar/internal/secrets"
	"github.com/canarytech-io/saarbar/internal/store"
)

// ErrNoKey is answered when a secret is to be sealed or opened and the server has no
// secret key to do it with.
var ErrNoKey = errors.New("the server has no secret key, so it keeps no repository key or credential: " +
	"set secrets.key_file or SAARBAR_SECRET_KEY, then restart it")

// Keeper opens the sealed key or credentials of the repositories added by hand, for git.
type Keeper struct {
	Store *store.Store
	// Sealer seals and opens the secrets; nil when the server has no secret key, which
	// keeps none.
	Sealer *secrets.Sealer
	// List reads the branches of a repository, which is how access is checked; nil reads
	// them with git.
	List func(ctx context.Context, url string, auth git.Auth) (branches []string, head, hostKeys string, err error)
}

func (k *Keeper) list(ctx context.Context, url string, auth git.Auth) ([]string, string, string, error) {
	if k.List != nil {
		return k.List(ctx, url, auth)
	}
	return git.Branches(ctx, url, auth)
}

// Probe reads the branches of a repository not kept yet, with the credentials given in
// clear, which checks them before anything is kept.
func (k *Keeper) Probe(ctx context.Context, m Method, h Host, address, username, secret string) ([]string, string, error) {
	auth, err := AuthFor(m, h, address, username, secret, "")
	if err != nil {
		return nil, "", err
	}
	branches, head, _, err := k.list(ctx, address, auth)
	return branches, head, err
}

// BranchesOf reads the branches of a repository added by hand, which checks its access.
// The keys an SSH host answers with at the first contact are kept, as a check keeps them.
func (k *Keeper) BranchesOf(ctx context.Context, a store.RepositoryAccess) ([]string, string, error) {
	auth, err := k.AuthOf(a)
	if err != nil {
		return nil, "", err
	}
	branches, head, hostKeys, err := k.list(ctx, a.Address, auth)
	if err != nil {
		return nil, "", err
	}
	if hostKeys != "" {
		if err := k.Store.RecordHostKeys(a.Repository, hostKeys); err != nil {
			return nil, "", err
		}
	}
	return branches, head, nil
}

// refusals are what git and the hosts say when the host answered and would not let the
// server read the repository, as against a host that could not be reached.  Each is matched
// whatever its case, and none is so short that a failure to reach the host could hold it:
// "not found" alone would match a host name that does not resolve.
var refusals = []string{"authentication failed", "could not read username", "permission denied",
	"host key verification failed", "repository not found", "could not be found",
	"returned error: 401", "returned error: 403", "returned error: 404",
	"does not appear to be a git repository", "access denied"}

// Refused reports whether reading a repository failed because the host refused the key or
// the credentials, or holds no such repository: the caller's to put right, rather than an
// unreachable host's.
func Refused(err error) bool {
	if err == nil {
		return false
	}
	text := strings.ToLower(err.Error())
	for _, r := range refusals {
		if strings.Contains(text, r) {
			return true
		}
	}
	return false
}

// Seal seals a secret for the store.
func (k *Keeper) Seal(secret string) (string, error) {
	if k.Sealer == nil {
		return "", ErrNoKey
	}
	return k.Sealer.Seal(secret)
}

// Auth is how git reaches the repository of a name: false when it is none added by hand,
// which the organization's token reaches.
func (k *Keeper) Auth(_ context.Context, repository string) (git.Auth, bool, error) {
	a, err := k.Store.RepositoryAccessNamed(repository)
	if errors.Is(err, store.ErrNotFound) {
		return git.Auth{}, false, nil
	}
	if err != nil {
		return git.Auth{}, false, err
	}
	auth, err := k.AuthOf(a)
	return auth, true, err
}

// AuthOf is how git reaches a repository added by hand, its secret opened.
func (k *Keeper) AuthOf(a store.RepositoryAccess) (git.Auth, error) {
	if k.Sealer == nil {
		return git.Auth{}, ErrNoKey
	}
	secret, err := k.Sealer.Open(a.Secret)
	if errors.Is(err, secrets.ErrOtherKey) {
		return git.Auth{}, fmt.Errorf("the credentials of %s were sealed under another secret key: give them again",
			a.Repository)
	}
	if err != nil {
		return git.Auth{}, fmt.Errorf("opening the credentials of %s: %w", a.Repository, err)
	}
	return AuthFor(Method(a.Method), Host(a.Host), a.Address, a.Username, secret, a.HostKeys)
}

// AuthFor is how git reaches a repository by a method, its secret given in clear: for a
// repository being added, before anything is kept, as for one kept.
func AuthFor(m Method, h Host, address, username, secret, hostKeys string) (git.Auth, error) {
	addr, err := ParseAddress(m, address)
	if err != nil {
		return git.Auth{}, err
	}
	if m == SSH {
		return git.Auth{SSHKey: secret, KnownHosts: hostKeys, Restrict: true}, nil
	}
	user, err := Username(h, m, username)
	if err != nil {
		return git.Auth{}, err
	}
	return git.Auth{Origin: addr.Origin(), Username: user, Secret: secret, Restrict: true}, nil
}

// RecordHostKeys keeps the keys an SSH host answered with at the first contact.
func (k *Keeper) RecordHostKeys(repository, keys string) error {
	return k.Store.RecordHostKeys(repository, keys)
}
