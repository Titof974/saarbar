// Package gravatar makes the one request a person can point the server at: fetching a picture
// from Gravatar, once, when a project's icon is saved.  An address someone typed is what could
// aim the server at a place it should not reach, so the address is held to three fixed hosts,
// each redirect is held to the same, and the connection refuses what a poisoned answer for
// those names would lead it to.
//
// The address can identify a person's e-mail address through its hash.  So what goes wrong is
// said in words this package wrote: never in an error of the standard library, which quotes
// what it was given.
package gravatar

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"strings"
	"syscall"
	"time"

	"github.com/canarytech-io/saarbar/internal/fetch"
	"github.com/canarytech-io/saarbar/internal/store"
)

const (
	// maxAddress is how long an address may be, which is a good deal longer than a Gravatar's.
	maxAddress = 2048
	// maxRedirects is how many redirects a fetch follows.
	maxRedirects = 3
	// maxFetches is how many fetches run at once: each can hold a request for its whole
	// timeout, and nothing else bounds how many someone holding access starts.
	maxFetches = 4
	// timeout covers a fetch whole, redirects and body included.
	timeout = 10 * time.Second
	// avatarPath is what a Gravatar's path starts with.
	avatarPath = "/avatar/"
)

// reason is something that went wrong, in words written here.  Being a constant it holds
// nothing of the address, which is what makes it safe to log and to answer.
type reason string

func (r reason) Error() string { return string(r) }

// ErrBusy is what a fetch answers when as many as may run already are, having asked nothing of
// Gravatar.
const ErrBusy = reason("too many Gravatar fetches are under way: try again shortly")

const (
	errTooLong     = reason("a Gravatar address is 2048 characters at most")
	errNoAddress   = reason("that is not an address")
	errNotHTTPS    = reason("a Gravatar address starts with https://")
	errHasUser     = reason("a Gravatar address names no user")
	errHasPort     = reason("a Gravatar address names no port")
	errNotGravatar = reason("that address is not on gravatar.com, www.gravatar.com or secure.gravatar.com")
	errNotAvatar   = reason("a Gravatar address has its path under /avatar/")

	errRedirected  = reason("Gravatar redirected to an address that is not allowed")
	errTooManyHops = reason("Gravatar redirected more than 3 times")
	errInside      = reason("Gravatar's name leads to a private address")
	errTooLarge    = reason("what Gravatar answered is over 256 KiB")
	errTooSlow     = reason("Gravatar did not answer within 10 seconds")
	errUnreachable = reason("Gravatar could not be reached")
)

// hosts are the names an address may be on.  A DNS answer for them is trusted as the names of
// the feeds are, but only so far: see refuseInside.
var hosts = map[string]bool{"gravatar.com": true, "www.gravatar.com": true, "secure.gravatar.com": true}

// Check reports what is wrong with an address, nil when it may be fetched.  It is the whole of
// what decides where the server goes, and each redirect passes it too.
func Check(address string) error {
	if len(address) > maxAddress {
		return errTooLong
	}
	u, err := url.Parse(address)
	switch {
	case err != nil:
		return errNoAddress // a parse error quotes its input
	case u.Scheme != "https":
		return errNotHTTPS
	case u.User != nil:
		return errHasUser
	case u.Port() != "" && u.Port() != "443":
		return errHasPort
	case !hosts[u.Hostname()]:
		return errNotGravatar
	case !strings.HasPrefix(u.Path, avatarPath) || u.Path == avatarPath || path.Clean(u.Path) != u.Path:
		return errNotAvatar
	}
	return nil
}

// followOnly stops a fetch at a redirect a first address would have been refused for.
func followOnly(req *http.Request, via []*http.Request) error {
	if len(via) > maxRedirects {
		return errTooManyHops
	}
	if Check(req.URL.String()) != nil {
		return errRedirected
	}
	return nil
}

// refuseInside stops a connection before it opens when a name led to an address of this
// network or of this machine.  The hosts are fixed public names, so this is for a resolver
// that was poisoned or answers differently inside.
func refuseInside(network, address string, c syscall.RawConn) error {
	if fetch.RefuseInside(network, address, c) != nil {
		return errInside
	}
	return nil
}

// direct is the transport of a fetch: no proxy, so that one the environment names sees no
// address and the check of each connection is the last word, and no connection kept, a fetch
// being rare.
func direct() *http.Transport {
	dialer := &net.Dialer{Control: refuseInside}
	return &http.Transport{Proxy: nil, DialContext: dialer.DialContext, DisableKeepAlives: true}
}

// Fetcher fetches pictures from Gravatar.  It shares no client with what the server reads
// otherwise, which goes wherever the configuration says.
type Fetcher struct {
	client  *http.Client
	timeout time.Duration
	slots   chan struct{}
}

// New makes a Fetcher over the transport given, nil for the one a server uses.
func New(transport http.RoundTripper) *Fetcher {
	if transport == nil {
		transport = direct()
	}
	return &Fetcher{client: &http.Client{Transport: transport, CheckRedirect: followOnly},
		timeout: timeout, slots: make(chan struct{}, maxFetches)}
}

// Fetch answers what an address holds, the whole of it or an error, and ErrBusy when too many
// fetches are under way.  It does not say whether that is an image.
func (f *Fetcher) Fetch(ctx context.Context, address string) ([]byte, error) {
	if err := Check(address); err != nil {
		return nil, err
	}
	select {
	case f.slots <- struct{}{}:
		defer func() { <-f.slots }()
	default:
		return nil, ErrBusy
	}
	ctx, cancel := context.WithTimeout(ctx, f.timeout)
	defer cancel()
	res, err := fetch.Get(ctx, f.client, address, nil)
	if err != nil {
		return nil, said(ctx, err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Gravatar answered %d", res.StatusCode)
	}
	// One byte past the limit is what tells an image of the limit from a longer one.
	body, err := io.ReadAll(io.LimitReader(res.Body, store.MaxProjectIcon+1))
	if err != nil {
		return nil, said(ctx, err)
	}
	if len(body) > store.MaxProjectIcon {
		return nil, errTooLarge
	}
	return body, nil
}

// said is what may be said of a failed request: a reason of this package, or that it took too
// long, or that it failed.  Nothing else of the error is kept.  fetch.WithoutAddress would take
// the request's address off it, but what remains can still quote one: Go's client puts a
// Location it cannot parse in the error, and that is an address someone else chose.
func said(ctx context.Context, err error) error {
	var r reason
	switch {
	case errors.As(err, &r):
		return r
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return errTooSlow
	}
	return errUnreachable
}
