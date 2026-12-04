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
	"slices"
	"strings"

	"github.com/canarytech-io/saarbar/internal/config"
	"github.com/canarytech-io/saarbar/internal/store"
)

// A Channel is a chat service a branch can post to beside Google Chat: how an address of
// it is checked, how a target of it is shown without its secret, and how a message is
// posted.  Each checks its address down to the host and the path, so the server posts to
// that service and nowhere else whatever is entered.
type Channel struct {
	Medium string `json:"medium"`
	Name   string `json:"name"`
	// Hint is what an address looks like, for the dashboard.
	Hint string `json:"hint"`
	// Parse returns an address's canonical form, or why it is refused, never quoting it.
	Parse func(raw string) (string, error) `json:"-"`
	// label names a target without its secret.
	label func(address string) string
	// request is where a message goes and what is posted.
	request func(address string, m Message) (endpoint string, payload any)
}

var (
	errNotChannel = errors.New("not an address this channel posts to")
	slackPart     = regexp.MustCompile(`^[A-Z0-9]{6,20}$`)
	slackSecret   = regexp.MustCompile(`^[A-Za-z0-9]{16,64}$`)
	discordID     = regexp.MustCompile(`^[0-9]{15,22}$`)
	discordToken  = regexp.MustCompile(`^[A-Za-z0-9_-]{40,100}$`)
	teamsPath     = regexp.MustCompile(`^(/powerautomate/automations/direct)?/workflows/[0-9a-fA-F]{32}/triggers/manual/paths/invoke$`)
	telegramChat  = regexp.MustCompile(`^(-?[0-9]{1,20}|@[A-Za-z][A-Za-z0-9_]{4,31})$`)
	// anyToken is what a bot's token looks like, anywhere in a text.
	anyToken = regexp.MustCompile(config.TelegramTokenPattern)
)

func refused(name, reason string) error { return fmt.Errorf("%w: %s %s", errNotChannel, name, reason) }

// parseURL reads an https address with no user, no fragment and no blank, giving its
// host in lower case without the port 443.
func parseURL(name, raw string) (*url.URL, string, error) {
	_, u, problem := readAddress(raw, false)
	if problem != "" {
		return nil, "", refused(name, "address "+problem)
	}
	if !strings.EqualFold(u.Scheme, "https") || u.Opaque != "" || u.User != nil || u.RawPath != "" {
		return nil, "", refused(name, "address is not a plain https URL")
	}
	if p := u.Port(); p != "" && p != "443" {
		return nil, "", refused(name, "address names a port")
	}
	return u, strings.ToLower(u.Hostname()), nil
}

// tail is the end of a secret, enough to tell two targets apart.
func tail(s string) string { return "…" + s[max(len(s)-4, 0):] }

// Slack posts to a Slack incoming webhook: https://hooks.slack.com/services/T…/B…/….
var Slack = Channel{Medium: store.MediumSlack, Name: "Slack", Hint: "https://hooks.slack.com/services/T…/B…/…",
	Parse: func(raw string) (string, error) {
		u, host, err := parseURL("Slack", raw)
		if err != nil {
			return "", err
		}
		parts := strings.Split(u.Path, "/")
		switch {
		case host != "hooks.slack.com":
			return "", refused("Slack", "address is not on hooks.slack.com")
		case u.RawQuery != "":
			return "", refused("Slack", "address has a query")
		case len(parts) != 5 || parts[0] != "" || parts[1] != "services" || !slackPart.MatchString(parts[2]) ||
			!slackPart.MatchString(parts[3]) || !slackSecret.MatchString(parts[4]):
			return "", refused("Slack", "address is not /services/<team>/<bot>/<secret>")
		}
		return "https://hooks.slack.com" + u.Path, nil
	},
	label: func(address string) string {
		parts := strings.Split(address, "/")
		return "Slack " + tail(parts[len(parts)-1])
	},
	request: func(address string, m Message) (string, any) {
		escape := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace
		return address, map[string]any{
			"text": m.Subject,
			"blocks": []any{
				map[string]any{"type": "header", "text": map[string]any{"type": "plain_text", "text": cut(m.Subject, 150)}},
				map[string]any{"type": "section", "text": map[string]any{"type": "mrkdwn", "text": cut(escape(m.Text), 3000)}},
			},
		}
	},
}

// Teams posts to a Microsoft Teams channel through a Workflows webhook: the URL of the
// "When a Teams webhook request is received" trigger.  The Office 365 connector webhooks
// are retired, and refused.
var Teams = Channel{Medium: store.MediumTeams, Name: "Microsoft Teams",
	Hint: "https://….logic.azure.com/workflows/…/triggers/manual/paths/invoke?…&sig=…",
	Parse: func(raw string) (string, error) {
		u, host, err := parseURL("Teams", raw)
		if err != nil {
			return "", err
		}
		switch {
		case host == "outlook.office.com" || strings.HasSuffix(host, ".office.com"):
			return "", refused("Teams", "address is an Office 365 connector webhook, which Microsoft retired: "+
				"post through a Teams workflow instead")
		case !strings.HasSuffix(host, ".logic.azure.com") && !strings.HasSuffix(host, ".api.powerplatform.com"):
			return "", refused("Teams", "address is not a workflow's, on logic.azure.com or api.powerplatform.com")
		case !teamsPath.MatchString(u.Path):
			return "", refused("Teams", "address is not a workflow's trigger, …/workflows/<id>/triggers/manual/paths/invoke")
		}
		q, err := url.ParseQuery(u.RawQuery)
		if err != nil || len(q["sig"]) != 1 || q.Get("sig") == "" {
			return "", refused("Teams", "address carries no signature")
		}
		for k := range q {
			if !slices.Contains([]string{"api-version", "sp", "sv", "sig"}, k) || len(q[k]) != 1 {
				return "", refused("Teams", "address has a query a workflow's does not")
			}
		}
		return "https://" + host + u.Path + "?" + q.Encode(), nil
	},
	label: func(address string) string {
		u, _ := url.Parse(address)
		return "Teams workflow " + tail(u.Query().Get("sig"))
	},
	request: func(address string, m Message) (string, any) {
		card := map[string]any{
			"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
			"type":    "AdaptiveCard",
			"version": "1.4",
			"body": []any{
				map[string]any{"type": "TextBlock", "text": m.Subject, "weight": "Bolder", "size": "Medium", "wrap": true},
				map[string]any{"type": "TextBlock", "text": cut(m.Text, 20000), "wrap": true},
			},
		}
		return address, map[string]any{"type": "message", "attachments": []any{
			map[string]any{"contentType": "application/vnd.microsoft.card.adaptive", "content": card}}}
	},
}

// Discord posts to a Discord webhook: https://discord.com/api/webhooks/<id>/<token>.  It
// mentions no one, whatever the message holds.
var Discord = Channel{Medium: store.MediumDiscord, Name: "Discord", Hint: "https://discord.com/api/webhooks/…/…",
	Parse: func(raw string) (string, error) {
		u, host, err := parseURL("Discord", raw)
		if err != nil {
			return "", err
		}
		parts := strings.Split(u.Path, "/")
		switch {
		case !slices.Contains([]string{"discord.com", "discordapp.com", "ptb.discord.com", "canary.discord.com"}, host):
			return "", refused("Discord", "address is not on discord.com")
		case u.RawQuery != "":
			return "", refused("Discord", "address has a query")
		case len(parts) != 5 || parts[0] != "" || parts[1] != "api" || parts[2] != "webhooks" ||
			!discordID.MatchString(parts[3]) || !discordToken.MatchString(parts[4]):
			return "", refused("Discord", "address is not /api/webhooks/<id>/<token>")
		}
		return "https://discord.com/api/webhooks/" + parts[3] + "/" + parts[4], nil
	},
	label: func(address string) string {
		parts := strings.Split(address, "/")
		return "Discord " + tail(parts[len(parts)-1])
	},
	request: func(address string, m Message) (string, any) {
		return address, map[string]any{"content": cut("**"+m.Subject+"**\n"+m.Text, 2000),
			"allowed_mentions": map[string]any{"parse": []string{}}}
	},
}

// TelegramChannel posts through a bot, whose token the configuration holds, to a chat the
// bot is a member of: its id, or @name for a public channel.
func TelegramChannel(token string) Channel {
	return Channel{Medium: store.MediumTelegram, Name: "Telegram", Hint: "-1001234567890, or @channelname",
		Parse: func(raw string) (string, error) {
			chat := strings.TrimSpace(raw)
			if !telegramChat.MatchString(chat) {
				return "", refused("Telegram", "chat is neither an id nor @name")
			}
			return chat, nil
		},
		label: func(address string) string { return "Telegram " + address },
		request: func(address string, m Message) (string, any) {
			return "https://api.telegram.org/bot" + token + "/sendMessage", map[string]any{"chat_id": address,
				"text": cut(m.Subject+"\n\n"+m.Text, 4096), "disable_web_page_preview": true}
		},
	}
}

// channelLabels names the targets of the channels without their secrets, whatever the
// configuration: a target added while a channel was configured is still shown after.
var channelLabels = map[string]func(string) string{
	store.MediumSlack: Slack.label, store.MediumTeams: Teams.label, store.MediumDiscord: Discord.label,
	store.MediumTelegram: func(a string) string { return "Telegram " + a },
}

// cut shortens a text to n characters, saying it was.
func cut(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	const more = "\n… (cut: the dashboard has the rest)"
	return string(r[:n-len([]rune(more))]) + more
}

// ChannelTransport posts to a channel.
type ChannelTransport struct {
	Channel Channel
	client  *http.Client
}

// NewChannelTransport returns a channel's transport.
func NewChannelTransport(c Channel) *ChannelTransport {
	return &ChannelTransport{Channel: c, client: postingClient()}
}

// Send posts the message to the target, whose address is checked again before.  The errors
// name the target by its label, never by its address or the endpoint, which hold secrets.
func (c *ChannelTransport) Send(ctx context.Context, to string, m Message) error {
	address, err := c.Channel.Parse(to)
	if err != nil {
		return err
	}
	label := c.Channel.label(address)
	endpoint, body := c.Channel.request(address, m)
	payload, err := json.Marshal(body)
	if err != nil {
		return err
	}
	res, err := post(ctx, c.client, endpoint, label, payload, nil)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode >= 200 && res.StatusCode < 300 {
		return nil
	}
	raw, _ := io.ReadAll(io.LimitReader(res.Body, 4<<10))
	said := strings.TrimSpace(string(raw))
	var answer struct {
		Message     string `json:"message"`
		Description string `json:"description"`
	}
	if json.Unmarshal(raw, &answer) == nil && answer.Message+answer.Description != "" {
		said = answer.Message + answer.Description
	}
	// What the service says is kept short, and anything of the endpoint, the address or a
	// bot's token is taken out.
	for _, secret := range []string{endpoint, address} {
		if len(secret) > 8 {
			said = strings.ReplaceAll(said, secret, "…")
		}
	}
	said = anyToken.ReplaceAllString(said, "…")
	if said == "" {
		return fmt.Errorf("posting to %s: %s", label, res.Status)
	}
	return fmt.Errorf("posting to %s: %s: %s", label, res.Status, cut(said, 200))
}
