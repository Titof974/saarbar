package fetch

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// Browser reads a page through the browser service, a real browser that a site turning
// away programs lets in: it loads the page, waits out a challenge, and answers the page's
// own bytes.  The service is this deployment's, reached at URL; it refuses addresses of its
// own network itself, since it follows what a page leads to.
type Browser struct {
	URL  string
	HTTP *http.Client
}

// Read answers at most limit bytes of a page, read through the browser.  The service
// answers 200 with the bytes, or another status with why, which names the address.
func (b *Browser) Read(ctx context.Context, address string, limit int64) ([]byte, error) {
	// A map of strings always encodes.
	body, _ := json.Marshal(map[string]string{"url": address})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(b.URL, "/")+"/fetch",
		bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := b.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("the browser: %w", err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, limit))
	if err != nil {
		return nil, err
	}
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the browser answered %s: %s", res.Status, bytes.TrimSpace(raw))
	}
	return raw, nil
}
