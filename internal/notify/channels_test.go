package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

const (
	slackURL    = "https://hooks.slack.com/services/T0123ABCD/B0456EFGH/abcdefghijklmnopqrstuvwx"
	discordURL  = "https://discord.com/api/webhooks/123456789012345678/" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-AbCdEfGhIjKlMnOpQrStUvWxYz01"
	teamsURL    = "https://prod-42.westeurope.logic.azure.com/workflows/0123456789abcdef0123456789abcdef/triggers/manual/paths/invoke?api-version=2016-06-01&sp=%2Ftriggers%2Fmanual%2Frun&sv=1.0&sig=SiGnAtUrE1234"
	botToken    = "000000000:TEST-ONLY-NOT-A-REAL-TELEGRAM-TOKEN"
	telegramTo  = "-1001234567890"
	powerAppURL = "https://default1234.56.environment.api.powerplatform.com:443/powerautomate/automations/direct/workflows/0123456789abcdef0123456789abcdef/triggers/manual/paths/invoke?api-version=1&sp=%2Ftriggers%2Fmanual%2Frun&sv=1.0&sig=AbC"
)

func TestTheChannelsCheckTheirAddresses(t *testing.T) {
	telegram := TelegramChannel(botToken)
	for _, c := range []struct {
		channel Channel
		raw     string
		ok      bool
	}{
		{Slack, slackURL, true},
		{Slack, "  " + slackURL + "  ", true},
		{Slack, "https://hooks.slack.com.evil.example/services/T0123ABCD/B0456EFGH/abcdefghijklmnopqrstuvwx", false},
		{Slack, "http://hooks.slack.com/services/T0123ABCD/B0456EFGH/abcdefghijklmnopqrstuvwx", false},
		{Slack, slackURL + "?x=1", false},
		{Slack, "https://hooks.slack.com/triggers/T0123ABCD/1/abc", false},
		{Slack, "https://user@hooks.slack.com/services/T0123ABCD/B0456EFGH/abcdefghijklmnopqrstuvwx", false},
		{Discord, discordURL, true},
		{Discord, strings.Replace(discordURL, "discord.com", "discordapp.com", 1), true},
		{Discord, strings.Replace(discordURL, "discord.com", "discord.example", 1), false},
		{Discord, "https://discord.com/api/webhooks/123/short", false},
		{Teams, teamsURL, true},
		{Teams, powerAppURL, true},
		{Teams, "https://acme.webhook.office.com/webhookb2/abc@def/IncomingWebhook/123/456", false},
		{Teams, "https://prod-42.westeurope.logic.azure.com.evil.example/workflows/0123456789abcdef0123456789abcdef/triggers/manual/paths/invoke?sig=x", false},
		{Teams, strings.Replace(teamsURL, "&sig=SiGnAtUrE1234", "", 1), false},
		{Teams, teamsURL + "&redirect=https://evil.example", false},
		{Teams, "https://prod-42.westeurope.logic.azure.com:8443/workflows/0123456789abcdef0123456789abcdef/triggers/manual/paths/invoke?sig=x", false},
		{telegram, telegramTo, true},
		{telegram, "@saarbar_alerts", true},
		{telegram, "https://t.me/saarbar", false},
		{telegram, "123; DROP", false},
	} {
		got, err := c.channel.Parse(c.raw)
		if (err == nil) != c.ok {
			t.Errorf("%s %q: %q, %v", c.channel.Name, c.raw, got, err)
		}
		if err != nil && (strings.Contains(err.Error(), "abcdefghij") || strings.Contains(err.Error(), "SiGnAtUrE")) {
			t.Errorf("%s: the refusal quotes the secret: %v", c.channel.Name, err)
		}
	}
	if _, err := Teams.Parse("https://acme.webhook.office.com/webhookb2/x"); err == nil || !strings.Contains(err.Error(), "retired") {
		t.Errorf("an Office 365 connector is not refused as retired: %v", err)
	}
	if got, _ := Teams.Parse(powerAppURL); strings.Contains(got, ":443") {
		t.Errorf("the port is kept: %s", got)
	}
}

// interceptor answers every request itself, keeping it.
type interceptor struct {
	status int
	answer string
	got    []*http.Request
	bodies []map[string]any
}

func (i *interceptor) RoundTrip(r *http.Request) (*http.Response, error) {
	body, _ := io.ReadAll(r.Body)
	var v map[string]any
	json.Unmarshal(body, &v)
	i.got, i.bodies = append(i.got, r), append(i.bodies, v)
	return &http.Response{StatusCode: i.status, Status: http.StatusText(i.status), Body: io.NopCloser(strings.NewReader(i.answer)),
		Header: http.Header{}}, nil
}

func TestTheChannelsPost(t *testing.T) {
	m := Message{Subject: "[saarbar] shop/main: 1 critical", Text: "1 new vulnerability in shop (main).\n<script> & @everyone"}
	for _, c := range []struct {
		channel  Channel
		to, host string
		check    func(body map[string]any) bool
	}{
		{Slack, slackURL, "hooks.slack.com", func(b map[string]any) bool {
			blocks := b["blocks"].([]any)
			text := blocks[1].(map[string]any)["text"].(map[string]any)["text"].(string)
			return b["text"] == m.Subject && strings.Contains(text, "&lt;script&gt; &amp;")
		}},
		{Teams, teamsURL, "prod-42.westeurope.logic.azure.com", func(b map[string]any) bool {
			a := b["attachments"].([]any)[0].(map[string]any)
			return b["type"] == "message" && a["contentType"] == "application/vnd.microsoft.card.adaptive"
		}},
		{Discord, discordURL, "discord.com", func(b map[string]any) bool {
			parse := b["allowed_mentions"].(map[string]any)["parse"].([]any)
			return len(parse) == 0 && strings.HasPrefix(b["content"].(string), "**[saarbar]")
		}},
		{TelegramChannel(botToken), telegramTo, "api.telegram.org", func(b map[string]any) bool {
			return b["chat_id"] == telegramTo && strings.HasPrefix(b["text"].(string), m.Subject)
		}},
	} {
		i := &interceptor{status: http.StatusOK}
		tr := NewChannelTransport(c.channel)
		tr.client = &http.Client{Transport: i}
		if err := tr.Send(context.Background(), c.to, m); err != nil {
			t.Errorf("%s: %v", c.channel.Name, err)
			continue
		}
		if len(i.got) != 1 || i.got[0].URL.Host != c.host || i.got[0].Method != http.MethodPost || !c.check(i.bodies[0]) {
			t.Errorf("%s posted %v %+v", c.channel.Name, i.got, i.bodies)
		}
	}

	// A refusal is reported without the address, the endpoint or the token, even when the
	// service echoes them.
	i := &interceptor{status: http.StatusUnauthorized, answer: `{"ok": false, "description": "Unauthorized for bot` + botToken + `"}`}
	tr := NewChannelTransport(TelegramChannel(botToken))
	tr.client = &http.Client{Transport: i}
	err := tr.Send(context.Background(), telegramTo, m)
	if err == nil || strings.Contains(err.Error(), botToken) || !strings.Contains(err.Error(), "Unauthorized") {
		t.Errorf("telegram refusal = %v", err)
	}
	i = &interceptor{status: http.StatusNotFound, answer: "no_service at " + slackURL}
	tr = NewChannelTransport(Slack)
	tr.client = &http.Client{Transport: i}
	if err := tr.Send(context.Background(), slackURL, m); err == nil || strings.Contains(err.Error(), "abcdefghij") ||
		!strings.Contains(err.Error(), "Slack …uvwx") {
		t.Errorf("slack refusal = %v", err)
	}
	if long := cut(strings.Repeat("a", 5000), 2000); len([]rune(long)) != 2000 || !strings.HasSuffix(long, "the dashboard has the rest)") {
		t.Errorf("cut = %d runes", len([]rune(long)))
	}
}
