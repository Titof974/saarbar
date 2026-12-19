// Package gitaccess is how the server reaches a repository added by hand, on any git host:
// the address it is given, the key or the credentials it clones with, sealed in the store,
// and the pages of the host it links to.  A repository of the GitHub organization needs none
// of it, being cloned with the organization's token.
package gitaccess

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strings"

	"github.com/canarytech-io/saarbar/internal/fetch"
)

// Method is how the server proves to the host that it may read the repository.
type Method string

const (
	// SSH clones with a key pair the server makes, whose public half the host is given as
	// a deploy key.
	SSH Method = "ssh"
	// Token clones over HTTPS with an access token the host issued.
	Token Method = "token"
	// Password clones over HTTPS with an account's name and password.
	Password Method = "password"
)

// ParseMethod reads a method, refusing any other.
func ParseMethod(s string) (Method, error) {
	switch m := Method(s); m {
	case SSH, Token, Password:
		return m, nil
	}
	return "", fmt.Errorf("%w: the method is ssh, token or password, not %q", ErrInvalid, s)
}

// HTTPS reports whether the method clones over HTTPS.
func (m Method) HTTPS() bool { return m == Token || m == Password }

// Host is the software that serves the repository, which decides how a token is sent and
// where the pages of a commit and a branch are.
type Host string

const (
	GitHub  Host = "github"
	GitLab  Host = "gitlab"
	Gitea   Host = "gitea"
	Forgejo Host = "forgejo"
	// Other is a host of none of those kinds: a plain git server reached over SSH, which
	// has no pages to link to.
	Other Host = ""
)

// ParseHost reads a host for a method.  Over HTTPS the host has to be named, since it
// decides how the token is sent; over SSH it may be another, which only loses the links.
func ParseHost(s string, m Method) (Host, error) {
	switch h := Host(s); h {
	case GitHub, GitLab, Gitea, Forgejo:
		return h, nil
	case Other:
		if !m.HTTPS() {
			return h, nil
		}
		return "", fmt.Errorf("%w: over HTTPS the host is github, gitlab, gitea or forgejo", ErrInvalid)
	}
	return "", fmt.Errorf("%w: the host is github, gitlab, gitea or forgejo, not %q", ErrInvalid, s)
}

// ErrInvalid marks what a caller gave wrongly: an address, a method, a host or a name.
var ErrInvalid = errors.New("invalid")

// Address is a repository's address as the server keeps it, with what is read from it.
type Address struct {
	// URL is what git clones, as the caller gave it.  It never holds a credential.
	URL string
	// Hostname is the host's name, without a user or a port.
	Hostname string
	// Port is the port the address names, empty for the scheme's own.
	Port string
	// Path is the repository's path on the host, without slashes around it or `.git`.
	Path string
}

var (
	// scpForm is the address git takes without a scheme, user@host:path.  The user is
	// required, so that a local path with a colon is never read as a host.
	scpForm = regexp.MustCompile(`^([A-Za-z0-9._-]+)@([^:/@\s]+):([^\s]+)$`)
	// hostname is a DNS name or an IPv4 address.  Starting with a letter or digit, it can
	// never be read by ssh as an option.
	hostname = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
	// nameRE is what a repository may be called: it appears in API paths, on the dashboard,
	// and as the directory its checkouts are kept in.
	nameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)
)

// ParseAddress reads the address of a repository for a method: an SSH address for a key,
// ssh://[user@]host[:port]/path or user@host:path, and an HTTPS one for a token or a
// password.  Anything git would read as a local path, a file, an option or another
// transport is refused, and so is an HTTPS address holding a user or a password: the
// credentials are kept apart, so that no address the server stores, logs, writes into a
// checkout or exports in an SBOM ever carries one.
func ParseAddress(m Method, address string) (Address, error) {
	s := strings.TrimSpace(address)
	if s == "" {
		return Address{}, fmt.Errorf("%w: the address is empty", ErrInvalid)
	}
	if strings.HasPrefix(s, "-") || strings.ContainsAny(s, " \t\r\n\\") {
		return Address{}, fmt.Errorf("%w: %q is no repository address", ErrInvalid, s)
	}
	var a Address
	switch {
	case m == SSH && strings.HasPrefix(s, "ssh://"):
		u, err := url.Parse(s)
		if err != nil {
			return Address{}, fmt.Errorf("%w: %v", ErrInvalid, err)
		}
		if _, set := u.User.Password(); set {
			return Address{}, fmt.Errorf("%w: an SSH address holds no password", ErrInvalid)
		}
		a = Address{URL: s, Hostname: u.Hostname(), Port: u.Port(), Path: u.Path}
		if u.RawQuery != "" || u.Fragment != "" {
			return Address{}, fmt.Errorf("%w: an SSH address has no query", ErrInvalid)
		}
	case m == SSH:
		parts := scpForm.FindStringSubmatch(s)
		if parts == nil {
			return Address{}, fmt.Errorf("%w: an SSH address is ssh://user@host/path or user@host:path, not %q",
				ErrInvalid, s)
		}
		a = Address{URL: s, Hostname: parts[2], Path: parts[3]}
	case m.HTTPS():
		u, err := url.Parse(s)
		if err != nil || u.Scheme != "https" {
			return Address{}, fmt.Errorf("%w: the address for a %s is https://host/path", ErrInvalid, m)
		}
		if u.User != nil {
			return Address{}, fmt.Errorf("%w: the address holds no user or password, which are given apart", ErrInvalid)
		}
		if u.RawQuery != "" || u.Fragment != "" {
			return Address{}, fmt.Errorf("%w: an HTTPS address has no query", ErrInvalid)
		}
		a = Address{URL: s, Hostname: u.Hostname(), Port: u.Port(), Path: u.Path}
	default:
		return Address{}, fmt.Errorf("%w: no method %q", ErrInvalid, m)
	}
	if !hostname.MatchString(a.Hostname) && net.ParseIP(a.Hostname) == nil {
		return Address{}, fmt.Errorf("%w: %q is no host name", ErrInvalid, a.Hostname)
	}
	// Git resolves a name itself, so only an address written out is held to this.
	if ip, err := netip.ParseAddr(a.Hostname); err == nil && fetch.LinkLocal(ip) {
		return Address{}, fmt.Errorf("%w: %s is link-local, where no repository is", ErrInvalid, a.Hostname)
	}
	a.Path = strings.TrimSuffix(strings.Trim(a.Path, "/"), ".git")
	if a.Path == "" || strings.Contains(a.Path, "..") || strings.HasPrefix(a.Path, "-") {
		return Address{}, fmt.Errorf("%w: the address names no repository on %s", ErrInvalid, a.Hostname)
	}
	return a, nil
}

// Name is the name a repository takes by default: the last part of its path.  It is empty
// when that part is no name a repository may take, and the caller then has to give one.
func (a Address) Name() string {
	name := a.Path[strings.LastIndex(a.Path, "/")+1:]
	if !ValidName(name) {
		return ""
	}
	return name
}

// ValidName reports whether a repository may be called name.
func ValidName(name string) bool { return nameRE.MatchString(name) }

// Origin is the scheme, host and port an HTTPS address is reached at, with a closing
// slash: what git matches a credential to, so that no other host ever receives it.
func (a Address) Origin() string {
	host := a.Hostname
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if a.Port != "" {
		host += ":" + a.Port
	}
	return "https://" + host + "/"
}

// Username is the user a credential is sent as over HTTPS.  A token goes as the user each
// host takes it as, GitHub's and GitLab's being fixed names; Gitea and Forgejo take it as
// the password of the account that made it, as they take a password.
func Username(h Host, m Method, given string) (string, error) {
	if m == Token {
		switch h {
		case GitHub:
			return "x-access-token", nil
		case GitLab:
			return "oauth2", nil
		}
	}
	given = strings.TrimSpace(given)
	if given == "" || strings.ContainsAny(given, ":\r\n") {
		return "", fmt.Errorf("%w: the %s needs the name of the account it belongs to", ErrInvalid, m)
	}
	return given, nil
}
