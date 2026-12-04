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
		return nil, fmt.Errorf("GET %s: %s", address, res.Status)
	}
	return io.ReadAll(io.LimitReader(res.Body, limit))
}

// WithoutAddress takes the address out of an error of Get, for one that may hold a key.
func WithoutAddress(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}
