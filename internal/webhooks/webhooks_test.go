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

// A forge's webhook acts for its public host until given its own; Gitea, which has no public
// host, must be given them.  An address on another host is not covered, whatever its form.
func TestAForgeActsForItsOwnHosts(t *testing.T) {
	k := keeper(t, true)
	if _, err := k.SetIncoming("github", IncomingInput{}, "a"); err != nil {
		t.Fatal(err)
	}
	in, _, _ := k.Incoming("github")
	for address, want := range map[string]bool{
		"https://github.com/acme/widgets.git":           true,
		"git@github.com:acme/widgets.git":               true,
		"ssh://git@GitHub.com:22/acme/widgets":          true,
		"https://gitea.example.org/acme/widgets.git":    false,
		"https://github.com.example.org/acme/widgets":   false,
		"git@gitea.example.org:github.com/acme/widgets": false,
		"": false,
	} {
		if in.Covers(address) != want {
			t.Errorf("github covers %q = %v, want %v", address, !want, want)
		}
	}

	if _, err := k.SetIncoming("gitea", IncomingInput{}, "a"); !errors.Is(err, ErrInvalid) {
		t.Errorf("gitea without hosts = %v, want ErrInvalid", err)
	}
	hosts := []string{" Gitea.Example.org. ", "", "gitea.example.org", "192.0.2.1"}
	if _, err := k.SetIncoming("gitea", IncomingInput{Hosts: &hosts}, "a"); err != nil {
		t.Fatal(err)
	}
	gitea, _, _ := k.Incoming("gitea")
	if !gitea.Covers("ssh://git@gitea.example.org:2222/acme/widgets.git") || gitea.Covers("https://github.com/acme/widgets") ||
		strings.Join(gitea.Hosts, ",") != "gitea.example.org,192.0.2.1" {
		t.Errorf("gitea = %+v", gitea)
	}
	// Left out, the hosts set are kept; emptied, Gitea has nothing to fall back on.
	if _, err := k.SetIncoming("gitea", IncomingInput{Events: []string{"push"}}, "a"); err != nil {
		t.Fatal(err)
	}
	if again, _, _ := k.Incoming("gitea"); len(again.Hosts) != 2 {
		t.Errorf("after a change of events = %+v", again)
	}
	none := []string{}
	if _, err := k.SetIncoming("gitea", IncomingInput{Hosts: &none}, "a"); !errors.Is(err, ErrInvalid) {
		t.Errorf("gitea's hosts emptied = %v", err)
	}
	bad := []string{"https://gitea.example.org"}
	if _, err := k.SetIncoming("gitlab", IncomingInput{Hosts: &bad}, "a"); !errors.Is(err, ErrInvalid) {
		t.Errorf("a URL for a host = %v", err)
	}

	// Kept before hosts were, Gitea's webhook acts for none, which the page says.
	if err := k.Store.SetIncomingWebhook(store.IncomingWebhook{Forge: "gitea", Secret: "v1:x:y", UpdatedBy: "a"}); err != nil {
		t.Fatal(err)
	}
	o, err := k.Overview()
	if err != nil || o.Forges[0].Idle() || !o.Forges[2].Idle() || o.Forges[0].PublicHosts() != "github.com" ||
		o.Forges[0].HostList() != "" || o.Forges[1].Idle() {
		t.Errorf("overview = %+v, %v", o.Forges, err)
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
	hosts, secret, saved, err := k.Outgoing()
	if err != nil || len(hosts) != 1 || secret != k.Secret || saved {
		t.Fatalf("before = %v, %q, %v, %v", hosts, secret, saved, err)
	}
	if o, _ := k.Overview(); o.Outgoing.Origin != "config" || !o.Outgoing.Signed || o.Outgoing.HostList() != "hooks.example.org" {
		t.Errorf("overview before = %+v", o.Outgoing)
	}
	// Saving keeps config.yaml's secret, sealed.
	made, err := k.SetOutgoing(OutgoingInput{Hosts: []string{" Hooks.Example.ORG ", "", "automation.example.com", "hooks.example.org"}}, "a")
	if err != nil || made != "" {
		t.Fatalf("saving = %q, %v", made, err)
	}
	hosts, secret, saved, _ = k.Outgoing()
	if strings.Join(hosts, ",") != "hooks.example.org,automation.example.com" || secret != k.Secret || !saved {
		t.Errorf("after = %v, %q, %v", hosts, secret, saved)
	}
	if o, _ := k.Overview(); o.Outgoing.Origin != "settings" || o.Outgoing.UpdatedBy != "a" {
		t.Errorf("overview after = %+v", o.Outgoing)
	}
	made, err = k.SetOutgoing(OutgoingInput{Hosts: hosts, Secret: "new"}, "a")
	if _, secret, _, _ = k.Outgoing(); err != nil || made == "" || secret != made {
		t.Errorf("a new secret = %q, %q, %v", made, secret, err)
	}
	if _, err = k.SetOutgoing(OutgoingInput{Secret: "none"}, "a"); err != nil {
		t.Fatal(err)
	}
	if hosts, secret, _, _ = k.Outgoing(); len(hosts) != 0 || secret != "" {
		t.Errorf("none = %v, %q", hosts, secret)
	}
	for _, in := range []OutgoingInput{{Hosts: []string{"https://hooks.example.org"}}, {Hosts: []string{"a:443"}},
		{Secret: "maybe"}} {
		if _, err := k.SetOutgoing(in, "a"); !errors.Is(err, ErrInvalid) {
			t.Errorf("%+v = %v, want ErrInvalid", in, err)
		}
	}
}

// The page names no host of this network or of this machine: config.yaml alone may, its
// author being whoever runs the server.
func TestOutgoingRefusesWhatIsInside(t *testing.T) {
	k := keeper(t, true)
	for _, h := range []string{"localhost", "LOCALHOST.", "api.localhost", "127.0.0.1", "10.0.0.8", "192.168.1.1",
		"169.254.169.254", "100.64.0.1", "0.0.0.0", "172.16.5.4"} {
		_, err := k.SetOutgoing(OutgoingInput{Hosts: []string{"hooks.example.org", h}, Secret: "none"}, "a")
		if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "config.yaml") {
			t.Errorf("%q = %v, want ErrInvalid naming config.yaml", h, err)
		}
	}
	if _, _, saved, _ := k.Outgoing(); saved {
		t.Error("a refused change was saved")
	}
	// An address outside, and a name whatever it resolves to, are taken: the posting checks
	// where a name leads as it connects.
	if _, err := k.SetOutgoing(OutgoingInput{Hosts: []string{"192.0.2.1", "hooks.example.org."}, Secret: "none"}, "a"); err != nil {
		t.Fatal(err)
	}
	if hosts, _, _, _ := k.Outgoing(); strings.Join(hosts, ",") != "192.0.2.1,hooks.example.org" {
		t.Errorf("hosts = %v", hosts)
	}
}

// Once the page saved its own, config.yaml's webhooks are said to be overridden when they
// differ from what applies, and only then.
func TestConfigurationOverridden(t *testing.T) {
	k := keeper(t, true)
	if overridden, _, err := k.Overridden(); overridden || err != nil {
		t.Errorf("before saving = %v, %v", overridden, err)
	}
	// The same hosts, and config.yaml's secret kept: nothing config.yaml says is lost.
	if _, err := k.SetOutgoing(OutgoingInput{Hosts: []string{"Hooks.Example.org"}}, "a"); err != nil {
		t.Fatal(err)
	}
	if overridden, hosts, err := k.Overridden(); overridden || err != nil || len(hosts) != 1 {
		t.Errorf("the same = %v, %v, %v", overridden, hosts, err)
	}
	for _, in := range []OutgoingInput{{Hosts: []string{"hooks.example.org", "automation.example.com"}},
		{Hosts: []string{"hooks.example.org"}, Secret: "none"}} {
		if _, err := k.SetOutgoing(in, "a"); err != nil {
			t.Fatal(err)
		}
		if overridden, hosts, err := k.Overridden(); !overridden || err != nil || len(hosts) != len(in.Hosts) {
			t.Errorf("%+v = %v, %v, %v", in, overridden, hosts, err)
		}
	}
	// A configuration naming nothing has nothing to lose.
	k.Hosts, k.Secret = nil, ""
	if overridden, _, err := k.Overridden(); overridden || err != nil {
		t.Errorf("an empty configuration = %v, %v", overridden, err)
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
	if hosts, secret, _, err := k.Outgoing(); len(hosts) != 1 || secret != "" || err != nil {
		t.Errorf("unsigned = %v, %q, %v", hosts, secret, err)
	}
}
