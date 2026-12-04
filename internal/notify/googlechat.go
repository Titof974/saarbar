package notify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/canarytech-io/saarbar/internal/store"
)

// chatHost is the only host a webhook URL may point at.
const chatHost = "chat.googleapis.com"

var (
	chatSpace = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	chatKey   = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
	chatToken = regexp.MustCompile(`^[A-Za-z0-9_=-]{1,256}$`)
)

// errNotChatWebhook reports a refused URL.  It never quotes the URL, which can hold the
// webhook's key and token.
var errNotChatWebhook = errors.New("not a Google Chat webhook URL")

func refuse(reason string) error { return fmt.Errorf("%w: %s", errNotChatWebhook, reason) }

// ParseChatWebhook returns the canonical form of a Google Chat incoming webhook URL, and
// refuses every URL that is not exactly
// https://chat.googleapis.com/v1/spaces/<space>/messages?key=<key>&token=<token>.
//
// The parts are compared after parsing, never by prefix, so the server posts to Google
// Chat and nowhere else whatever is entered.  Blanks around the URL are removed; the host
// and the scheme are compared without case, while the space, the key and the token keep
// theirs.
func ParseChatWebhook(raw string) (string, error) {
	_, u, problem := readAddress(raw, false)
	if problem != "" {
		return "", refuse("it " + problem)
	}
	if !strings.EqualFold(u.Scheme, "https") || u.Opaque != "" {
		return "", refuse("the scheme is not https")
	}
	if u.User != nil {
		return "", refuse("it carries user information")
	}
	if !strings.EqualFold(u.Host, chatHost) {
		return "", refuse("the host is not " + chatHost)
	}
	if u.RawPath != "" {
		return "", refuse("the path is percent-encoded")
	}
	parts := strings.Split(u.Path, "/")
	if len(parts) != 5 || parts[0] != "" || parts[1] != "v1" || parts[2] != "spaces" ||
		parts[4] != "messages" || !chatSpace.MatchString(parts[3]) {
		return "", refuse("the path is not /v1/spaces/<space>/messages")
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return "", refuse("the query does not parse")
	}
	keys, tokens := query["key"], query["token"]
	if len(query) != 2 || len(keys) != 1 || len(tokens) != 1 {
		return "", refuse("the query is not exactly a key and a token")
	}
	if !chatKey.MatchString(keys[0]) || !chatToken.MatchString(tokens[0]) {
		return "", refuse("the key or the token holds characters a webhook does not")
	}
	canonical := url.Values{"key": keys, "token": tokens}
	return "https://" + chatHost + "/v1/spaces/" + parts[3] + "/messages?" + canonical.Encode(), nil
}

// Label is how a target is shown and logged.  A webhook is shown by its space and the end
// of its token, which tells two webhooks of one space apart without giving the token.
func Label(t store.Target) string {
	if t.Medium != store.MediumGoogleChat {
		return labelOf(t)
	}
	u, err := url.Parse(t.Address)
	if err != nil {
		return "space ?"
	}
	space := strings.TrimSuffix(strings.TrimPrefix(u.Path, "/v1/spaces/"), "/messages")
	token := u.Query().Get("token")
	return fmt.Sprintf("space %s · …%s", space, token[max(len(token)-4, 0):])
}

// GoogleChat posts to Google Chat incoming webhooks.
type GoogleChat struct{ client *http.Client }

// NewGoogleChat returns a transport.
func NewGoogleChat() *GoogleChat { return &GoogleChat{client: postingClient()} }

// Send posts the message to the webhook, which is validated again before the request.
func (g *GoogleChat) Send(ctx context.Context, to string, m Message) error {
	endpoint, err := ParseChatWebhook(to)
	if err != nil {
		return err
	}
	return g.post(ctx, endpoint, Label(store.Target{Medium: store.MediumGoogleChat, Address: endpoint}), m)
}

// card is a Chat message: the subject as its text, the body as one card paragraph.
func card(m Message) any {
	paragraph := map[string]any{"textParagraph": map[string]string{"text": m.HTML}}
	return map[string]any{
		"text": "*" + m.Subject + "*",
		"cardsV2": []any{map[string]any{
			"cardId": "saarbar",
			"card":   map[string]any{"sections": []any{map[string]any{"widgets": []any{paragraph}}}},
		}},
	}
}

// post sends the message to endpoint.  The errors carry the label, never the endpoint.
func (g *GoogleChat) post(ctx context.Context, endpoint, label string, m Message) error {
	payload, err := json.Marshal(card(m))
	if err != nil {
		return err
	}
	res, err := post(ctx, g.client, endpoint, label, payload, nil)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode >= 200 && res.StatusCode < 300 {
		return nil
	}
	var answer struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	raw, _ := io.ReadAll(io.LimitReader(res.Body, 4<<10))
	if json.Unmarshal(raw, &answer) == nil && answer.Error.Message != "" {
		return fmt.Errorf("posting to %s: %s: %s", label, res.Status, answer.Error.Message)
	}
	return fmt.Errorf("posting to %s: %s", label, res.Status)
}
