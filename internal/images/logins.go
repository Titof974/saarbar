// Package images watches container images: it keeps the logins registries are read with,
// reads the tags of each image watched and gives it a branch per tag it follows, and pulls
// the image a branch names for its check.
package images

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/canarytech-io/saarbar/internal/registry"
	"github.com/canarytech-io/saarbar/internal/secrets"
	"github.com/canarytech-io/saarbar/internal/store"
)

// ErrInvalid is a change refused for what it says.
var ErrInvalid = errors.New("invalid")

// ErrNoKey is answered when a login is to be kept and the server has no secret key.
var ErrNoKey = errors.New("the server has no secret key, so it keeps no registry login: " +
	"set secrets.key_file or SAARBAR_SECRET_KEY, then restart it")

// Logins keeps the logins registries are read with, each sealed.
type Logins struct {
	Store *store.Store
	// Sealer seals and opens the secrets; nil when the server has no secret key, which then
	// keeps no login and reads every registry anonymously.
	Sealer *secrets.Sealer
	// Check logs in with a login before it is kept; nil keeps it unchecked.
	Check func(ctx context.Context, host string, creds registry.Credentials) error
	// OnChange is told the host of a login kept, changed or removed, for the registry client
	// to forget what the login before let it in with; nil tells no one.
	OnChange func(host string)
}

// Login is the login kept for a registry's host and given to a project, in clear, false
// where none is: what the registry client reads the project's images with.  A login given to
// other projects alone is none for this one, whose images are read anonymously.
func (l *Logins) Login(host string, project int64) (registry.Credentials, bool, error) {
	kept, err := l.Store.RegistryLoginOf(host)
	if errors.Is(err, store.ErrNotFound) {
		return registry.Credentials{}, false, nil
	}
	if err != nil {
		return registry.Credentials{}, false, err
	}
	if !slices.Contains(kept.ProjectIDs, project) {
		return registry.Credentials{}, false, nil
	}
	return l.open(kept)
}

// open opens a login kept.
func (l *Logins) open(kept store.RegistryLogin) (registry.Credentials, bool, error) {
	host := kept.Host
	if l.Sealer == nil {
		return registry.Credentials{}, false, fmt.Errorf("the login for %s is kept, and %w", host, ErrNoKey)
	}
	secret, err := l.Sealer.Open(kept.Secret)
	if errors.Is(err, secrets.ErrOtherKey) {
		return registry.Credentials{}, false, fmt.Errorf("the login for %s was sealed under another secret key: give it again "+
			"in the settings' registries", host)
	}
	if err != nil {
		return registry.Credentials{}, false, fmt.Errorf("opening the login for %s: %w", host, err)
	}
	return registry.Credentials{Username: kept.Username, Secret: secret}, true, nil
}

// LoginInput is a registry's login as the settings page sends it.
type LoginInput struct {
	Username string `json:"username"`
	// Secret is the password or the token.  Left out when changing a login, the one kept
	// stays.
	Secret *string `json:"secret"`
	// Projects are the projects whose images the login reads, store.Unassigned for what is
	// in none, as the caller found them by the slugs it was sent.  Left out, those of the
	// login kept stay, and a new login is given to none.
	Projects *[]int64 `json:"-"`
}

// Set keeps a registry's login, checked against the registry first, and returns the host
// as kept.
func (l *Logins) Set(ctx context.Context, host string, in LoginInput, by string) (string, error) {
	host, err := registry.ParseHost(host)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	username := strings.TrimSpace(in.Username)
	if username == "" || len(username) > 255 || strings.ContainsAny(username, ":\r\n") {
		return "", fmt.Errorf("%w: give the user the registry knows", ErrInvalid)
	}
	if l.Sealer == nil {
		return "", ErrNoKey
	}
	kept, err := l.Store.RegistryLoginOf(host)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return "", err
	}
	held := err == nil
	projects := kept.ProjectIDs
	if in.Projects != nil {
		projects = *in.Projects
	}
	var secret string
	switch {
	case in.Secret != nil:
		secret = *in.Secret
	case !held:
		return "", fmt.Errorf("%w: give the password or the token", ErrInvalid)
	default:
		// The login kept keeps its secret, which is checked with the user given.
		opened, _, err := l.open(kept)
		if err != nil {
			return "", err
		}
		secret = opened.Secret
	}
	if secret == "" || len(secret) > 8192 || strings.ContainsAny(secret, "\r\n") {
		return "", fmt.Errorf("%w: give the password or the token, on one line", ErrInvalid)
	}
	if l.Check != nil {
		if err := l.Check(ctx, host, registry.Credentials{Username: username, Secret: secret}); err != nil {
			return "", fmt.Errorf("%s did not take the login: %w", host, err)
		}
	}
	sealed, err := l.Sealer.Seal(secret)
	if err != nil {
		return "", err
	}
	if err := l.Store.SetRegistryLogin(store.RegistryLogin{Host: host, Username: username, Secret: sealed,
		SecretHint: hint(secret), UpdatedBy: by, UpdatedAt: store.Now(), ProjectIDs: projects}); err != nil {
		return "", err
	}
	l.changed(host)
	return host, nil
}

// Remove removes a registry's login, whose images are read anonymously from then on.
func (l *Logins) Remove(host string) error {
	host, err := registry.ParseHost(host)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if err := l.Store.DeleteRegistryLogin(host); err != nil {
		return err
	}
	l.changed(host)
	return nil
}

func (l *Logins) changed(host string) {
	if l.OnChange != nil {
		l.OnChange(host)
	}
}

// hint is what is shown of a secret: its last four characters, when it is long enough that
// they give nothing away, as a token is.
func hint(secret string) string {
	if len(secret) < 16 {
		return ""
	}
	return "…" + secret[len(secret)-4:]
}
