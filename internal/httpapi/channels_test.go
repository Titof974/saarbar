package httpapi

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/notify"
	"github.com/canarytech-io/saarbar/internal/store"
)

func TestChatServiceTargets(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	seed(t, s, "acme-api", "https://git.example.org/acme/api", "main")
	srv := &Server{Store: s, Trigger: &trigger{}, Token: token, DefaultPeriod: time.Hour,
		Channels: []notify.Channel{notify.Slack, notify.Teams, notify.Discord},
		Log:      slog.New(slog.NewTextHandler(io.Discard, nil))}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	base := ts.URL + "/v1/vulns/acme-api/main/notify"

	res, raw := send(t, "POST", base+"/slack", token,
		`{"address": "https://hooks.slack.com/services/T0123ABCD/B0456EFGH/abcdefghijklmnopqrstuvwx"}`)
	if res.StatusCode != http.StatusOK || strings.Contains(string(raw), "abcdefghij") {
		t.Fatalf("add slack = %d: %s", res.StatusCode, raw)
	}
	var said struct {
		Channels []struct {
			Medium, Name string
			Targets      []struct {
				ID    int64
				Label string
			}
		}
	}
	json.Unmarshal(raw, &said)
	if len(said.Channels) != 3 || said.Channels[0].Medium != "slack" || len(said.Channels[0].Targets) != 1 ||
		said.Channels[0].Targets[0].Label != "Slack …uvwx" {
		t.Fatalf("channels = %+v", said.Channels)
	}
	if res, _ := send(t, "POST", base+"/teams", token, `{"address": "https://acme.webhook.office.com/webhookb2/x"}`); res.StatusCode != http.StatusBadRequest {
		t.Errorf("a retired Teams connector = %d", res.StatusCode)
	}
	if res, _ := send(t, "POST", base+"/telegram", token, `{"address": "-100123"}`); res.StatusCode != http.StatusNotFound {
		t.Errorf("telegram without a bot = %d, want 404", res.StatusCode)
	}
	// Google Chat keeps its own route.
	if res, _ := send(t, "POST", base+"/google_chat", token, `{"url": "https://example.org/x"}`); res.StatusCode != http.StatusBadRequest {
		t.Errorf("google chat = %d", res.StatusCode)
	}
	id := said.Channels[0].Targets[0].ID
	if res, _ := send(t, "DELETE", base+"/discord/"+itoa(id), token, ""); res.StatusCode != http.StatusNotFound {
		t.Errorf("removing a slack target as discord = %d", res.StatusCode)
	}
	res, raw = send(t, "DELETE", base+"/slack/"+itoa(id), token, "")
	json.Unmarshal(raw, &said)
	if res.StatusCode != http.StatusOK || len(said.Channels[0].Targets) != 0 {
		t.Errorf("remove = %d: %s", res.StatusCode, raw)
	}
}
