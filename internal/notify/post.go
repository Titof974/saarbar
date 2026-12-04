package notify

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/canarytech-io/saarbar/internal/fetch"
)

// readAddress reads what the address of a webhook of any kind has to be before its kind's
// own rules apply: not empty, free of what a URL can hide behind, and a URL.  It answers the
// address trimmed and parsed, and what is wrong with it, empty when nothing is, in words that
// follow "it" or "address".  Those words never quote it, as it can hold a secret.  A kind
// that says something of its own about a fragment passes fragment true.
func readAddress(raw string, fragment bool) (string, *url.URL, string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil, "is empty"
	}
	if strings.IndexFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r) || r == '\\' || (!fragment && r == '#')
	}) >= 0 {
		if fragment {
			return "", nil, "holds a blank, a control character or a backslash"
		}
		return "", nil, "holds a blank, a control character, a backslash or a fragment"
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", nil, "does not parse"
	}
	return s, u, ""
}

// postingClient is the client of a transport that posts to an address someone entered.  It
// does not follow redirects, so an answer cannot send the message to another host.
func postingClient() *http.Client {
	return &http.Client{
		Timeout:       30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// post sends a JSON body to an endpoint, with the headers given.  Its errors name the target
// by its label, and never the endpoint, which holds the target's secrets.  Closing the
// response's body is the caller's.
func post(ctx context.Context, c *http.Client, endpoint, label string, body []byte, header http.Header) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("posting to %s: the request cannot be built", label)
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	for k, v := range header {
		req.Header[k] = v
	}
	res, err := c.Do(req)
	if err != nil {
		// A *url.Error quotes the URL, secrets included; only its cause is kept.
		return nil, fmt.Errorf("posting to %s: %w", label, fetch.WithoutAddress(err))
	}
	return res, nil
}
