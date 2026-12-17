package notify

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/canarytech-io/saarbar/internal/fetch"
	"github.com/canarytech-io/saarbar/internal/store"
)

// errNotWebhook reports a refused webhook URL.  It never quotes the URL, which may hold a
// secret in its path or query, as many incoming webhooks do.
var errNotWebhook = errors.New("not a webhook URL this server posts to")

// ParseWebhook returns the canonical form of a webhook URL: https, no user information,
// no fragment, on one of the hosts the configuration allows.  Allowing only named hosts
// keeps whoever adds a webhook from having the server post to an address of its own
// network.
func ParseWebhook(raw string, hosts []string) (string, error) {
	refuse := func(reason string) (string, error) { return "", fmt.Errorf("%w: %s", errNotWebhook, reason) }
	s, u, problem := readAddress(raw, true)
	if problem != "" {
		return refuse("it " + problem)
	}
	switch {
	case !strings.EqualFold(u.Scheme, "https") || u.Opaque != "":
		return refuse("the scheme is not https")
	case u.User != nil:
		return refuse("it carries user information")
	case u.Fragment != "" || strings.Contains(s, "#"):
		return refuse("it has a fragment")
	}
	host := strings.ToLower(u.Hostname())
	if len(hosts) == 0 {
		return refuse("the server allows no webhook host (webhooks.hosts)")
	}
	if !slices.ContainsFunc(hosts, func(h string) bool { return strings.EqualFold(h, host) }) {
		return refuse("its host is not one the server allows: " + strings.Join(hosts, ", "))
	}
	u.Scheme = "https"
	if u.Port() != "" {
		u.Host = host + ":" + u.Port()
	} else {
		u.Host = host
	}
	return u.String(), nil
}

// webhookLabel names a webhook without its secrets: its host and the last characters of
// its address.
func webhookLabel(address string) string {
	u, err := url.Parse(address)
	if err != nil {
		return "webhook ?"
	}
	tail := u.EscapedPath() + "?" + u.RawQuery
	return fmt.Sprintf("%s · …%s", u.Hostname(), strings.TrimSuffix(tail, "?")[max(len(strings.TrimSuffix(tail, "?"))-4, 0):])
}

// Webhook posts each message, as a JSON event, to an HTTPS address on an allowed host.
type Webhook struct {
	// Hosts are the hosts a webhook may point at; a URL to any other is refused.
	Hosts []string
	// Secret, when set, signs each body: X-Saarbar-Signature is sha256= and the hex
	// HMAC-SHA256 of the body under it, which the receiver checks.
	Secret string
	// Current, when set, reads the hosts and the secret as they are now, in place of the
	// two above: the settings page changes them while the server runs.  Outward reports
	// that the page set them, which holds the posting to addresses outside this network.
	Current func() (hosts []string, secret string, outward bool, err error)
	client  *http.Client
	// outward posts where the page's hosts lead: a host's name may resolve to an address
	// inside, which only config.yaml may send the server to.
	outward *http.Client
}

// NewWebhook returns the transport.  Its clients not following redirects keeps a webhook
// from having the server post where the configuration does not allow.
func NewWebhook(hosts []string, secret string) *Webhook {
	outward := postingClient()
	outward.Transport = fetch.Outward()
	return &Webhook{Hosts: hosts, Secret: secret, client: postingClient(), outward: outward}
}

// payload is what a webhook receives.
type payload struct {
	Subject string    `json:"subject"`
	Text    string    `json:"text"`
	Event   Event     `json:"event"`
	SentAt  time.Time `json:"sent_at"`
}

// Send posts the message to the webhook, validated again before the request.
func (w *Webhook) Send(ctx context.Context, to string, m Message) error {
	hosts, secret, client := w.Hosts, w.Secret, w.client
	if w.Current != nil {
		var outward bool
		var err error
		if hosts, secret, outward, err = w.Current(); err != nil {
			return err
		}
		if outward {
			client = w.outward
		}
	}
	endpoint, err := ParseWebhook(to, hosts)
	if err != nil {
		return err
	}
	label := webhookLabel(endpoint)
	body, err := json.Marshal(payload{Subject: m.Subject, Text: m.Text, Event: m.Event, SentAt: time.Now().UTC()})
	if err != nil {
		return err
	}
	header := http.Header{"X-Saarbar-Event": {m.Event.Kind}}
	if secret != "" {
		header["X-Saarbar-Signature"] = []string{Sign(secret, body)}
	}
	res, err := post(ctx, client, endpoint, label, body, header)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	io.Copy(io.Discard, io.LimitReader(res.Body, 64<<10))
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return fmt.Errorf("posting to %s: %s", label, res.Status)
	}
	return nil
}

// Sign is the signature of a body under a secret, as X-Saarbar-Signature carries it.
func Sign(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// labelOf names a target of any medium without its secrets.
func labelOf(t store.Target) string {
	if t.Medium == store.MediumWebhook {
		return webhookLabel(t.Address)
	}
	if label, ok := channelLabels[t.Medium]; ok {
		return label(t.Address)
	}
	return t.Address
}
