// Package fetch makes the GET requests the server sends to other services: the feeds its
// watches read, the searches of a research campaign and Dependency-Track.
package fetch

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"

	"github.com/canarytech-io/saarbar/internal/logging"
)

// Get sends a GET that names this server, with the headers given, and answers the response
// whatever its status.  Closing its body is the caller's.
func Get(ctx context.Context, c *http.Client, address string, header http.Header) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	for k, v := range header {
		req.Header[k] = v
	}
	req.Header.Set("User-Agent", "saarbar/"+logging.Version)
	return c.Do(req)
}

// Read answers at most limit bytes of the body of a GET.  Any status but 200 is an error,
// which names the address.
func Read(ctx context.Context, c *http.Client, address string, limit int64) ([]byte, error) {
	res, err := Get(ctx, c, address, nil)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, &StatusError{Address: address, Status: res.Status, Code: res.StatusCode}
	}
	return io.ReadAll(io.LimitReader(res.Body, limit))
}

// StatusError is a GET answered with a status other than 200.
type StatusError struct {
	Address, Status string
	Code            int
}

func (e *StatusError) Error() string { return fmt.Sprintf("GET %s: %s", e.Address, e.Status) }

// Refused reports whether a failed GET is a site turning away a program rather than a page
// that is not there: refused or rate-limited (401, 403, 429), unavailable behind a
// protection (503, and the 52x a CDN answers), or a connection cut short.  A browser may
// be let in where the plain request was not.  An address refused as being inside, or a
// context that ended, is not.
func Refused(err error) bool {
	var status *StatusError
	switch {
	case err == nil, errors.Is(err, ErrInside), errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return false
	case errors.As(err, &status):
		c := status.Code
		return c == http.StatusUnauthorized || c == http.StatusForbidden || c == http.StatusTooManyRequests ||
			c == http.StatusServiceUnavailable || (c >= 520 && c <= 530)
	}
	return true
}

// WithoutAddress takes the address out of an error of Get, for one that may hold a key.
func WithoutAddress(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}
