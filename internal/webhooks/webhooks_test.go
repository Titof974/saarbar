package webhooks

import (
	"bytes"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/canarytech-io/saarbar/internal/secrets"
	"github.com/canarytech-io/saarbar/internal/store"
)

func keeper(t *testing.T, sealed bool) *Keeper {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	k := &Keeper{Store: s, Hosts: []string{"hooks.example.org"}, Secret: "config-secret-of-thirty-two-chars"}
	if sealed {
		if k.Sealer, err = secrets.New(bytes.Repeat([]byte{7}, secrets.KeySize)); err != nil {
			t.Fatal(err)
		}
	}
	return k
}

func TestAForgeIsReadOnceItHasASecret(t *testing.T) {
	k := keeper(t, true)
	if _, ok, err := k.Incoming("github"); ok || err != nil {
		t.Fatalf("an unset forge = %v, %v", ok, err)
	}
	made, err := k.SetIncoming("github", IncomingInput{Events: []string{"push"}}, "admin@example.org")
	if err != nil || len(made) != 64 {
		t.Fatalf("SetIncoming = %q, %v", made, err)
	}
	// The store holds it sealed, never in clear.
	kept, err := k.Store.IncomingWebhookOf("github")
	if err != nil || strings.Contains(kept.Secret, made) || kept.SecretHint != "…"+made[60:] {
		t.Fatalf("kept %+v, %v", kept, err)
	}
	in, ok, err := k.Incoming("github")
	if !ok || err != nil || in.Secret != made || !in.Acts("push") || in.Acts("pull_request") {
		t.Fatalf("Incoming = %+v, %v, %v", in, ok, err)
	}

	// Changing the events keeps the secret; asking for a new one replaces it.
	again, err := k.SetIncoming("github", IncomingInput{Events: []string{"pull_request", "push"}}, "admin@example.org")
	if err != nil || again != "" {
		t.Fatalf("a change of events = %q, %v", again, err)
	}
	if in, _, _ := k.Incoming("github"); in.Secret != made || len(in.Events) != 0 || !in.Acts("pull_request") {
		t.Errorf("after the change = %+v", in)
	}
	fresh, err := k.SetIncoming("github", IncomingInput{NewSecret: true}, "admin@example.org")
	if err != nil || fresh == "" || fresh == made {
		t.Fatalf("a new secret = %q, %v", fresh, err)
	}

	overview, err := k.Overview()
	if err != nil || len(overview.Forges) != 3 || !overview.Forges[0].Read || overview.Forges[1].Read ||
		overview.Forges[0].Path != "/v1/webhooks/github" || !overview.Encryption {
		t.Fatalf("Overview = %+v, %v", overview, err)
	}
	if err := k.RemoveIncoming("github"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := k.Incoming("github"); ok {
		t.Error("a forge removed is still read")
	}
	if err := k.RemoveIncoming("github"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("removing twice = %v", err)
	}
}

func TestWhatAForgeIsRefused(t *testing.T) {
	k := keeper(t, true)
	for _, c := range []struct {
		forge  string
		events []string
	}{{"bitbucket", nil}, {"github", []string{"issues"}}} {
		if _, err := k.SetIncoming(c.forge, IncomingInput{Events: c.events}, "a"); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s %v = %v, want ErrInvalid", c.forge, c.events, err)
		}
	}
	// Without a secret key, no secret is kept and nothing is read.
	unsealed := keeper(t, false)
	if _, err := unsealed.SetIncoming("gitlab", IncomingInput{}, "a"); !errors.Is(err, ErrNoKey) {
		t.Errorf("without a key = %v", err)
	}
	if err := unsealed.Store.SetIncomingWebhook(store.IncomingWebhook{Forge: "gitlab", Secret: "v1:x:y", UpdatedBy: "a"}); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := unsealed.Incoming("gitlab"); ok || err != nil {
		t.Errorf("a key lost = %v, %v", ok, err)
	}
	// A secret sealed under another key is an error, not a forge read without one.
	if _, _, err := k.Incoming("gitlab"); err != nil {
		t.Errorf("an unset forge = %v", err)
	}
	if err := k.Store.SetIncomingWebhook(store.IncomingWebhook{Forge: "gitlab", Secret: "v1:other:AAAA", UpdatedBy: "a"}); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := k.Incoming("gitlab"); ok || err == nil {
		t.Errorf("a secret of another key = %v, %v", ok, err)
	}
}

func TestOutgoingFollowsTheConfigurationUntilSaved(t *testing.T) {
	k := keeper(t, true)
	hosts, secret, err := k.Outgoing()
	if err != nil || len(hosts) != 1 || secret != k.Secret {
		t.Fatalf("before = %v, %q, %v", hosts, secret, err)
	}
	if o, _ := k.Overview(); o.Outgoing.Origin != "config" || !o.Outgoing.Signed || o.Outgoing.HostList() != "hooks.example.org" {
		t.Errorf("overview before = %+v", o.Outgoing)
	}
	// Saving keeps config.yaml's secret, sealed.
	made, err := k.SetOutgoing(OutgoingInput{Hosts: []string{" Hooks.Example.ORG ", "", "automation.example.com", "hooks.example.org"}}, "a")
	if err != nil || made != "" {
		t.Fatalf("saving = %q, %v", made, err)
	}
	hosts, secret, _ = k.Outgoing()
	if strings.Join(hosts, ",") != "hooks.example.org,automation.example.com" || secret != k.Secret {
		t.Errorf("after = %v, %q", hosts, secret)
	}
	if o, _ := k.Overview(); o.Outgoing.Origin != "settings" || o.Outgoing.UpdatedBy != "a" {
		t.Errorf("overview after = %+v", o.Outgoing)
	}
	made, err = k.SetOutgoing(OutgoingInput{Hosts: hosts, Secret: "new"}, "a")
	if _, secret, _ = k.Outgoing(); err != nil || made == "" || secret != made {
		t.Errorf("a new secret = %q, %q, %v", made, secret, err)
	}
	if _, err = k.SetOutgoing(OutgoingInput{Secret: "none"}, "a"); err != nil {
		t.Fatal(err)
	}
	if hosts, secret, _ = k.Outgoing(); len(hosts) != 0 || secret != "" {
		t.Errorf("none = %v, %q", hosts, secret)
	}
	for _, in := range []OutgoingInput{{Hosts: []string{"https://hooks.example.org"}}, {Hosts: []string{"a:443"}},
		{Secret: "maybe"}} {
		if _, err := k.SetOutgoing(in, "a"); !errors.Is(err, ErrInvalid) {
			t.Errorf("%+v = %v, want ErrInvalid", in, err)
		}
	}
}

func TestOutgoingWithoutASecretKey(t *testing.T) {
	k := keeper(t, false)
	// config.yaml's secret cannot be kept, so saving keeps it from being dropped unseen.
	if _, err := k.SetOutgoing(OutgoingInput{Hosts: []string{"hooks.example.org"}}, "a"); !errors.Is(err, ErrNoKey) {
		t.Errorf("keeping config.yaml's secret = %v", err)
	}
	if _, err := k.SetOutgoing(OutgoingInput{Secret: "new"}, "a"); !errors.Is(err, ErrNoKey) {
		t.Errorf("a new secret = %v", err)
	}
	if _, err := k.SetOutgoing(OutgoingInput{Hosts: []string{"hooks.example.org"}, Secret: "none"}, "a"); err != nil {
		t.Fatal(err)
	}
	if hosts, secret, err := k.Outgoing(); len(hosts) != 1 || secret != "" || err != nil {
		t.Errorf("unsigned = %v, %q, %v", hosts, secret, err)
	}
}
