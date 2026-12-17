package main

import (
	"bytes"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	"github.com/canarytech-io/saarbar/internal/config"
	"github.com/canarytech-io/saarbar/internal/store"
	"github.com/canarytech-io/saarbar/internal/webhooks"
)

// The server says as it starts that config.yaml's webhooks are not read once the settings
// page saved its own, naming the hosts of each and never a secret.
func TestTheStartSaysConfigWebhooksAreOverridden(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	cfg := &config.Config{}
	cfg.Webhooks.Hosts = []string{"hooks.example.org"}
	var logged bytes.Buffer
	s := &subsystems{cfg: cfg, db: db, log: slog.New(slog.NewTextHandler(&logged, nil)),
		webhooks: &webhooks.Keeper{Store: db, Hosts: cfg.Webhooks.Hosts}}

	s.warnWebhooks()
	if logged.Len() != 0 {
		t.Errorf("before the page saved = %s", logged.String())
	}
	if _, err := s.webhooks.SetOutgoing(webhooks.OutgoingInput{Hosts: []string{"automation.example.com"}, Secret: "none"}, "a"); err != nil {
		t.Fatal(err)
	}
	s.warnWebhooks()
	if out := logged.String(); !strings.Contains(out, "level=WARN") || !strings.Contains(out, "config.yaml's webhooks are not read") ||
		!strings.Contains(out, "hooks.example.org") || !strings.Contains(out, "automation.example.com") {
		t.Errorf("after = %s", out)
	}

	// A Gitea kept before forges had hosts acts on none, which is said too.
	logged.Reset()
	if err := db.SetIncomingWebhook(store.IncomingWebhook{Forge: "gitea", Secret: "v1:x:y", UpdatedBy: "a"}); err != nil {
		t.Fatal(err)
	}
	s.warnWebhooks()
	if out := logged.String(); !strings.Contains(out, "acts on no repository") || !strings.Contains(out, "forge=gitea") {
		t.Errorf("a Gitea without hosts = %s", out)
	}

	logged.Reset()
	db.Close()
	s.warnWebhooks()
	if out := logged.String(); !strings.Contains(out, "level=ERROR") {
		t.Errorf("a database that does not answer = %s", out)
	}
}
