// Package webhooks keeps the webhooks as the settings page sets them: the forges whose
// deliveries the server reads, each with the secret that signs them, and where a branch's
// webhook targets may post, with the secret that signs what they are sent.  Every secret is
// made here, shown once, and kept sealed.
package webhooks

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/canarytech-io/saarbar/internal/fetch"
	"github.com/canarytech-io/saarbar/internal/forgehook"
	"github.com/canarytech-io/saarbar/internal/secrets"
	"github.com/canarytech-io/saarbar/internal/store"
)

// ErrInvalid is a change refused for what it says.
var ErrInvalid = errors.New("invalid")

// ErrNoKey is answered when a secret is to be kept and the server has no secret key.
var ErrNoKey = errors.New("the server has no secret key, so it keeps no webhook secret: " +
	"set secrets.key_file or SAARBAR_SECRET_KEY, then restart it")

// Keeper keeps the webhook settings.
type Keeper struct {
	Store *store.Store
	// Sealer seals and opens the secrets; nil when the server has no secret key, which
	// then reads no forge's deliveries and signs nothing it posts.
	Sealer *secrets.Sealer
	// Hosts and Secret are config.yaml's webhooks, which apply until the page saves its own.
	Hosts  []string
	Secret string
}

// Incoming is a forge's webhook as a delivery is checked against it.
type Incoming struct {
	Secret string
	// Events are the events acted on; none is every one.
	Events []string
	// Hosts are those whose repositories a delivery may have checked, the forge's public
	// host where none was set: none at all acts for no repository.
	Hosts []string
}

// Acts reports whether deliveries of an event are acted on.
func (i Incoming) Acts(event string) bool {
	return len(i.Events) == 0 || slices.Contains(i.Events, event)
}

// Covers reports whether a repository's address, in any form a forge gives it, is on one of
// the hosts the webhook acts for.  The port is not the host's: a forge serving git over SSH
// on another port is the same forge.
func (i Incoming) Covers(address string) bool {
	host, _, _ := strings.Cut(store.NormaliseRepository(address), "/")
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return host != "" && slices.Contains(i.Hosts, host)
}

// PublicHosts are the hosts a forge's webhook acts for when it was given none: the forge's
// own public service.  Gitea and Forgejo have none, each server being someone's own.
var PublicHosts = map[string][]string{forgehook.GitHub: {"github.com"}, forgehook.GitLab: {"gitlab.com"}}

// hostsFor are the hosts a forge's webhook acts for, those it was given or its public ones.
func hostsFor(forge string, given []string) []string {
	if len(given) > 0 {
		return given
	}
	return PublicHosts[forge]
}

// Incoming is the webhook of a forge, and whether its deliveries are read.
func (k *Keeper) Incoming(forge string) (Incoming, bool, error) {
	h, err := k.Store.IncomingWebhookOf(forge)
	if errors.Is(err, store.ErrNotFound) {
		return Incoming{}, false, nil
	}
	if err != nil {
		return Incoming{}, false, err
	}
	if k.Sealer == nil {
		return Incoming{}, false, nil
	}
	secret, err := k.Sealer.Open(h.Secret)
	if err != nil {
		return Incoming{}, false, fmt.Errorf("opening the secret of %s's webhook: %w", forge, err)
	}
	return Incoming{Secret: secret, Events: h.Events, Hosts: hostsFor(forge, h.Hosts)}, true, nil
}

// Outgoing are where the webhook targets may post and what signs their bodies: the page's,
// once it saved them, config.yaml's until then.  Saved reports that they are the page's,
// which a posting then holds to addresses outside this network, whatever a host's name
// resolves to: config.yaml alone may send the server inside.
func (k *Keeper) Outgoing() (hosts []string, secret string, saved bool, err error) {
	o, kept, err := k.Store.OutgoingWebhookSettingsKept()
	if err != nil || !kept {
		return k.Hosts, k.Secret, false, err
	}
	if o.Secret != "" {
		if k.Sealer == nil {
			return nil, "", true, ErrNoKey
		}
		if secret, err = k.Sealer.Open(o.Secret); err != nil {
			return nil, "", true, fmt.Errorf("opening the webhooks' signing secret: %w", err)
		}
	}
	return o.Hosts, secret, true, nil
}

// Overridden reports whether config.yaml's webhooks say something the page's saved settings
// override, and answers the hosts that apply.  Once the page saved its own, an edit of
// config.yaml changes nothing, which the server says as it starts rather than leave unseen.
func (k *Keeper) Overridden() (bool, []string, error) {
	if len(k.Hosts) == 0 && k.Secret == "" {
		return false, nil, nil
	}
	hosts, secret, saved, err := k.Outgoing()
	if err != nil || !saved {
		return false, hosts, err
	}
	return !sameHosts(k.Hosts, hosts) || secret != k.Secret, hosts, nil
}

// sameHosts reports whether two lists name the same hosts, in whatever order and case.
func sameHosts(a, b []string) bool {
	norm := func(hosts []string) []string {
		out := make([]string, 0, len(hosts))
		for _, h := range hosts {
			if h = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), "."); h != "" && !slices.Contains(out, h) {
				out = append(out, h)
			}
		}
		slices.Sort(out)
		return out
	}
	return slices.Equal(norm(a), norm(b))
}

// Forge is a forge as the settings page shows it.
type Forge struct {
	Name  string `json:"forge"`
	Title string `json:"title"`
	// Path is where the forge delivers, which the page completes with the server's address.
	Path string `json:"path"`
	// Read is whether its deliveries are read.
	Read bool `json:"read"`
	store.IncomingWebhook
}

// Acts reports whether the forge's deliveries of an event are acted on, as the page ticks it.
func (f Forge) Acts(event string) bool {
	return len(f.Events) == 0 || slices.Contains(f.Events, event)
}

// HostList is the hosts set, as the page's field holds them.
func (f Forge) HostList() string { return strings.Join(f.Hosts, ", ") }

// PublicHosts is the forge's public hosts, which apply when none is set, as the page's field
// suggests them.
func (f Forge) PublicHosts() string { return strings.Join(PublicHosts[f.Name], ", ") }

// Idle reports whether the forge's deliveries are read but act for no host: a Gitea whose
// hosts were never set.
func (f Forge) Idle() bool { return f.Read && len(hostsFor(f.Name, f.Hosts)) == 0 }

// Outgoing are where the webhook targets may post, as the page shows it.
type Outgoing struct {
	Hosts  []string `json:"hosts"`
	Signed bool     `json:"signed"`
	store.OutgoingWebhookSettings
	// Origin is "settings" once the page saved them, "config" before.
	Origin string `json:"origin"`
}

// HostList is the hosts as the page's field holds them.
func (o Outgoing) HostList() string { return strings.Join(o.Hosts, ", ") }

// Overview is the settings as the page shows them, without a secret.
type Overview struct {
	Encryption bool     `json:"encryption"`
	Forges     []Forge  `json:"forges"`
	Outgoing   Outgoing `json:"outgoing"`
}

// Titles name the forges on the page.
var Titles = map[string]string{forgehook.GitHub: "GitHub", forgehook.GitLab: "GitLab", forgehook.Gitea: "Gitea and Forgejo"}

// Overview reads the settings.
func (k *Keeper) Overview() (Overview, error) {
	var o Overview
	o.Encryption = k.Sealer != nil
	kept, err := k.Store.IncomingWebhooks()
	if err != nil {
		return o, err
	}
	for _, name := range forgehook.Forges {
		f := Forge{Name: name, Title: Titles[name], Path: "/v1/webhooks/" + name}
		if i := slices.IndexFunc(kept, func(h store.IncomingWebhook) bool { return h.Forge == name }); i >= 0 {
			f.Read, f.IncomingWebhook = true, kept[i]
		}
		f.IncomingWebhook.Forge = name
		if f.Events == nil {
			f.Events = []string{}
		}
		if f.Hosts == nil {
			f.Hosts = []string{}
		}
		o.Forges = append(o.Forges, f)
	}
	out, saved, err := k.Store.OutgoingWebhookSettingsKept()
	if err != nil {
		return o, err
	}
	o.Outgoing.Origin, o.Outgoing.Hosts, o.Outgoing.Signed = "config", k.Hosts, k.Secret != ""
	if saved {
		o.Outgoing.OutgoingWebhookSettings = out
		o.Outgoing.Origin, o.Outgoing.Hosts, o.Outgoing.Signed = "settings", out.Hosts, out.Secret != ""
	}
	if o.Outgoing.Hosts == nil {
		o.Outgoing.Hosts = []string{}
	}
	return o, nil
}

// IncomingInput changes a forge's webhook.
type IncomingInput struct {
	// Events are the events acted on, push and pull_request; none is both.
	Events []string `json:"events"`
	// NewSecret makes a new secret, which a forge whose deliveries are not read yet gets
	// whatever it says.
	NewSecret bool `json:"new_secret"`
	// Hosts are those the forge's repositories are on, in place of those set; left out,
	// those set are kept.  None is the forge's public host, which Gitea has not.
	Hosts *[]string `json:"hosts"`
}

// SetIncoming reads a forge's deliveries, or changes what is acted on.  It answers the
// secret it made, the only time it is shown, or nothing when it kept the one it had.
func (k *Keeper) SetIncoming(forge string, in IncomingInput, by string) (string, error) {
	if !slices.Contains(forgehook.Forges, forge) {
		return "", fmt.Errorf("%w: %q is no forge this server reads: github, gitlab or gitea", ErrInvalid, forge)
	}
	events, err := eventsOf(in.Events)
	if err != nil {
		return "", err
	}
	if k.Sealer == nil {
		return "", ErrNoKey
	}
	h, err := k.Store.IncomingWebhookOf(forge)
	unread := errors.Is(err, store.ErrNotFound)
	if err != nil && !unread {
		return "", err
	}
	if in.Hosts != nil {
		if h.Hosts, err = namesOf(*in.Hosts); err != nil {
			return "", err
		}
	}
	if len(hostsFor(forge, h.Hosts)) == 0 {
		return "", fmt.Errorf("%w: name the hosts of the %s repositories whose deliveries are acted on: "+
			"it has no public host to fall back on", ErrInvalid, Titles[forge])
	}
	made := ""
	if unread || in.NewSecret {
		if made, h.Secret, h.SecretHint, err = k.newSecret(); err != nil {
			return "", err
		}
	}
	h.Forge, h.Events, h.UpdatedBy = forge, events, by
	return made, k.Store.SetIncomingWebhook(h)
}

// RemoveIncoming stops reading a forge's deliveries.
func (k *Keeper) RemoveIncoming(forge string) error {
	return k.Store.DeleteIncomingWebhook(forge)
}

// OutgoingInput changes where the webhook targets may post.
type OutgoingInput struct {
	Hosts []string `json:"hosts"`
	// Secret is "keep", the default, "new", which makes one, or "none", which signs nothing.
	Secret string `json:"secret"`
}

// SetOutgoing keeps where the webhook targets may post, from now on in place of
// config.yaml's.  It answers the secret it made, the only time it is shown.  A target
// already added on a host no longer allowed stays, and is refused as it is sent.
func (k *Keeper) SetOutgoing(in OutgoingInput, by string) (string, error) {
	hosts, err := hostsOf(in.Hosts)
	if err != nil {
		return "", err
	}
	o, saved, err := k.Store.OutgoingWebhookSettingsKept()
	if err != nil {
		return "", err
	}
	made := ""
	switch in.Secret {
	case "", "keep":
		// What config.yaml signed with is kept, sealed, the first time the page saves.
		if !saved && k.Secret != "" {
			if k.Sealer == nil {
				return "", ErrNoKey
			}
			if o.Secret, err = k.Sealer.Seal(k.Secret); err != nil {
				return "", err
			}
			o.SecretHint = hint(k.Secret)
		}
	case "new":
		if made, o.Secret, o.SecretHint, err = k.newSecret(); err != nil {
			return "", err
		}
	case "none":
		o.Secret, o.SecretHint = "", ""
	default:
		return "", fmt.Errorf("%w: secret %q is none of keep, new and none", ErrInvalid, in.Secret)
	}
	o.Hosts, o.UpdatedBy = hosts, by
	return made, k.Store.SetOutgoingWebhookSettings(o)
}

// newSecret makes a secret: in clear, sealed, and its hint.
func (k *Keeper) newSecret() (plain, sealed, tail string, err error) {
	if k.Sealer == nil {
		return "", "", "", ErrNoKey
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", "", "", err
	}
	plain = hex.EncodeToString(raw)
	sealed, err = k.Sealer.Seal(plain)
	return plain, sealed, hint(plain), err
}

// hint is a secret's last four characters.
func hint(secret string) string {
	return "…" + secret[max(len(secret)-4, 0):]
}

// eventsOf checks the events named, and keeps each once, in the order there are.
func eventsOf(given []string) ([]string, error) {
	for _, e := range given {
		if !slices.Contains(forgehook.Events, e) {
			return nil, fmt.Errorf("%w: %q is neither push nor pull_request", ErrInvalid, e)
		}
	}
	var events []string
	for _, e := range forgehook.Events {
		if slices.Contains(given, e) {
			events = append(events, e)
		}
	}
	// Both named is none named: every event, including one a later version reads.
	if len(events) == len(forgehook.Events) {
		return nil, nil
	}
	return events, nil
}

// hostsOf checks the hosts named, as config.yaml's webhooks.hosts are: a host name, with no
// scheme, port, path or user.  Unlike config.yaml's, none may be of this network or of this
// machine: whoever may change the settings should not thereby have the server post where
// only it reaches.  A name is taken whatever it resolves to, which the posting checks as it
// connects.
func hostsOf(given []string) ([]string, error) {
	hosts, err := namesOf(given)
	for _, h := range hosts {
		if inside(h) {
			return nil, fmt.Errorf("%w: %q is of this network or of this machine, which only config.yaml's "+
				"webhooks.hosts may name", ErrInvalid, h)
		}
	}
	return hosts, err
}

// namesOf checks the hosts named: a host name, with no scheme, port, path or user.  Each is
// kept once, in lower case and without a final dot.
func namesOf(given []string) ([]string, error) {
	var hosts []string
	for _, h := range given {
		h = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
		if h == "" {
			continue
		}
		if strings.ContainsAny(h, "/:@ ,") {
			return nil, fmt.Errorf("%w: %q is not a host name", ErrInvalid, h)
		}
		if !slices.Contains(hosts, h) {
			hosts = append(hosts, h)
		}
	}
	return hosts, nil
}

// inside reports whether a host names this machine, or is an address of this network.
func inside(host string) bool {
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && fetch.Inside(addr)
}
