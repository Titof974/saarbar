package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func write(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

const minimal = `
listen: 127.0.0.1:8080
database: /tmp/saarbar.db
workdir: /tmp/checkouts
github:
  organization: acme
`

func TestLoadDefaults(t *testing.T) {
	c, err := Load(write(t, minimal))
	if err != nil {
		t.Fatal(err)
	}
	if c.DefaultPeriod != 24*time.Hour {
		t.Errorf("default period = %s", c.DefaultPeriod)
	}
	if c.MaxConcurrentChecks != 4 || c.CheckTimeout != 20*time.Minute {
		t.Errorf("concurrency %d timeout %s", c.MaxConcurrentChecks, c.CheckTimeout)
	}
	if c.RetryDelay != 5*time.Minute {
		t.Errorf("retry delay = %s", c.RetryDelay)
	}
	if c.ScannerPath != "osv-scanner" {
		t.Errorf("scanner path = %q", c.ScannerPath)
	}
	// Unset, a check reads the licences; false keeps it from reaching deps.dev.
	if !c.ScanLicenses() {
		t.Error("licences are not read by default")
	}
	off, err := Load(write(t, minimal+"scanner_licenses: false\n"))
	if err != nil {
		t.Fatal(err)
	}
	if off.ScanLicenses() {
		t.Error("scanner_licenses: false reads the licences")
	}
	if c.GitHub.Organization != "acme" {
		t.Errorf("organization = %q", c.GitHub.Organization)
	}
	// Unset, the dashboards open on the zone the dates are stored in.
	if c.Timezone != "UTC" {
		t.Errorf("timezone = %q, want UTC by default", c.Timezone)
	}
	if !c.NotifyOnFirstCheck {
		t.Error("the first check of a branch does not notify by default")
	}
}

func TestLoadReadsNotifyOnFirstCheckFalse(t *testing.T) {
	c, err := Load(write(t, minimal+"\nnotify_on_first_check: false\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.NotifyOnFirstCheck {
		t.Error("notify_on_first_check: false is not applied")
	}
}

func TestLoadReadsAndChecksTheTimezone(t *testing.T) {
	c, err := Load(write(t, minimal+"\ntimezone: Europe/Paris\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Timezone != "Europe/Paris" {
		t.Errorf("timezone = %q", c.Timezone)
	}
	// A zone the runtime cannot load is refused here rather than in every browser.
	_, err = Load(write(t, minimal+"\ntimezone: Mars/Olympus\n"))
	if err == nil || !strings.Contains(err.Error(), "Mars/Olympus") {
		t.Errorf("an unknown zone = %v, want it named", err)
	}
}

func TestLoadExpandsEnv(t *testing.T) {
	t.Setenv("SAARBAR_TOKEN", "example-token-of-thirty-two-characters")
	c, err := Load(write(t, minimal+"\nauth:\n  token: ${SAARBAR_TOKEN}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Auth.Token != "example-token-of-thirty-two-characters" {
		t.Errorf("token = %q", c.Auth.Token)
	}
}

func TestLoadRejects(t *testing.T) {
	cases := []struct{ name, body, want string }{
		{"no database", "workdir: /tmp/w\n", "database is required"},
		{"no workdir", "database: /tmp/d\n", "workdir is required"},
		{"unknown field", "database: /tmp/d\nworkdir: /tmp/w\nnope: 1\n", "field nope not found"},
		{"short period", "database: /tmp/d\nworkdir: /tmp/w\ndefault_period: 30s\n", "below one minute"},
		{"short retry delay", "database: /tmp/d\nworkdir: /tmp/w\nretry_delay: 10s\n", "retry_delay 10s is below one minute"},
		{"public without token", "database: /tmp/d\nworkdir: /tmp/w\nlisten: 0.0.0.0:8080\n",
			"auth.token is not set"},
		{"a short token", "database: /tmp/d\nworkdir: /tmp/w\nauth:\n  token: s3cret\n",
			"auth.token is shorter than 32 characters"},
		{"a short request token", "database: /tmp/d\nworkdir: /tmp/w\nauth:\n  request_token: s3cret\n",
			"auth.request_token is shorter than 32 characters"},
		{"a short metrics token", "database: /tmp/d\nworkdir: /tmp/w\nauth:\n  metrics_token: s3cret\n",
			"auth.metrics_token is shorter than 32 characters"},
		{"a short integration token", "database: /tmp/d\nworkdir: /tmp/w\nauth:\n  integrations:\n" +
			"    - name: verifier\n      token: s3cret\n      routes: [GET /v1/threats]\n",
			"auth.integrations.verifier is shorter than 32 characters"},
		{"owner that is no login", "database: /tmp/d\nworkdir: /tmp/w\nauth:\n  owners: [ana]\n",
			`auth.owners: "ana" is not a login`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(write(t, tc.body))
			if err == nil {
				t.Fatal("accepted an invalid configuration")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want it to mention %q", err, tc.want)
			}
			// A token is never quoted.
			if strings.Contains(err.Error(), "s3cret") {
				t.Errorf("error = %v quotes the token", err)
			}
		})
	}
}

// A name may start with an underscore: no segment of a dashboard address is reserved, and
// a forge that accepts such a repository name should not force a different one here.
func TestLoadReadsTokenFromFile(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "token")
	// A mounted secret commonly ends with a newline.
	if err := os.WriteFile(secret, []byte("example-token-read-from-a-mounted-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(write(t, minimal+"\nauth:\n  token_file: "+secret+"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Auth.Token != "example-token-read-from-a-mounted-file" {
		t.Errorf("token = %q, want the file contents trimmed", c.Auth.Token)
	}
}

func TestLoadRejectsTokenFileProblems(t *testing.T) {
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty")
	if err := os.WriteFile(empty, []byte("  \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct{ name, auth, want string }{
		{"both given", "auth:\n  token: inline\n  token_file: /x\n", "exclusive"},
		{"missing file", "auth:\n  token_file: " + filepath.Join(dir, "nope") + "\n", "no such file"},
		{"empty file", "auth:\n  token_file: " + empty + "\n", "is empty"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(write(t, minimal+"\n"+tc.auth))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}

func TestAdvisoryWatch(t *testing.T) {
	c, err := Load(write(t, minimal))
	if err != nil {
		t.Fatal(err)
	}
	if c.Advisories.Disabled || c.Advisories.Period != 15*time.Minute {
		t.Errorf("advisories = %+v, want the watch on every 15 minutes by default", c.Advisories)
	}
	if _, err := Load(write(t, minimal+"advisories:\n  period: 30s\n")); err == nil ||
		!strings.Contains(err.Error(), "advisories.period") {
		t.Errorf("a period below a minute = %v, want it refused", err)
	}
	c, err = Load(write(t, minimal+"advisories:\n  disabled: true\n  osv_index: https://mirror.example.org\n"))
	if err != nil || !c.Advisories.Disabled || c.Advisories.OSVIndex != "https://mirror.example.org" {
		t.Errorf("disabled watch = %+v, %v", c.Advisories, err)
	}
}

func TestWebhookHosts(t *testing.T) {
	c, err := Load(write(t, minimal+"webhooks:\n  hosts: [\" Hooks.Example.org \"]\n  secret: s\n"))
	if err != nil || c.Webhooks.Hosts[0] != "hooks.example.org" || c.Webhooks.Secret != "s" {
		t.Fatalf("webhooks = %+v, %v", c.Webhooks, err)
	}
	for _, bad := range []string{"https://hooks.example.org", "hooks.example.org:8443", ""} {
		if _, err := Load(write(t, minimal+"webhooks:\n  hosts: [\""+bad+"\"]\n")); err == nil {
			t.Errorf("accepted host %q", bad)
		}
	}
}

func TestExploitationWatch(t *testing.T) {
	c, err := Load(write(t, minimal))
	if err != nil {
		t.Fatal(err)
	}
	if c.Exploitation.Disabled || c.Exploitation.Period != 6*time.Hour {
		t.Errorf("exploitation = %+v, want the watch on every 6 hours by default", c.Exploitation)
	}
	for bad, want := range map[string]string{
		"exploitation:\n  period: 1m\n":                    "exploitation.period",
		"exploitation:\n  kev_url: ftp://mirror.example\n": "exploitation.kev_url",
	} {
		if _, err := Load(write(t, minimal+bad)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q = %v, want it refused naming %s", bad, err, want)
		}
	}
	c, err = Load(write(t, minimal+"exploitation:\n  disabled: true\n  period: 1m\n  epss_url: https://mirror.example.org/epss.csv\n"))
	if err != nil || !c.Exploitation.Disabled || c.Exploitation.EPSS != "https://mirror.example.org/epss.csv" {
		t.Errorf("disabled watch = %+v, %v", c.Exploitation, err)
	}
}

func TestArticleWatch(t *testing.T) {
	c, err := Load(write(t, minimal))
	if err != nil || c.Articles.Enabled() {
		t.Fatalf("articles = %+v, %v; want the watch off without sources", c.Articles, err)
	}
	c, err = Load(write(t, minimal+`articles:
  sources:
    - {name: oss-security, url: "https://seclists.org/rss/oss-sec.rss"}
  extractor: {kind: ollama}
`))
	if err != nil {
		t.Fatal(err)
	}
	if c.Articles.Prefiltered() || c.Articles.Period != 30*time.Minute ||
		c.Articles.Extractor.Model != "gpt-oss:20b" || c.Articles.Extractor.URL != "http://localhost:11434" ||
		c.Articles.Extractor.Context != DefaultContext {
		t.Errorf("articles = %+v", c.Articles)
	}
	// A browser alone, the sources being the settings page's, is taken and checked.
	c, err = Load(write(t, minimal+"articles:\n  browser: http://browser:8099\n  public_report: true\n"))
	if err != nil || c.Articles.Browser != "http://browser:8099" || !c.Articles.PublicReport {
		t.Errorf("a browser = %+v, %v", c.Articles, err)
	}
	if _, err := Load(write(t, minimal+"articles:\n  browser: browser:8099\n")); err == nil {
		t.Error("a browser that is no http address was taken")
	}
	// Sources without a model: the settings page gives the reading of articles one.
	c, err = Load(write(t, minimal+"articles:\n  sources: [{name: a, url: \"https://a.example\"}]\n"))
	if err != nil || c.Articles.Extractor.Kind != "" || !c.Articles.Enabled() {
		t.Errorf("sources without a model = %+v, %v", c.Articles, err)
	}
	for _, bad := range []string{
		"articles:\n  sources: [{name: a, url: \"https://a.example\"}]\n  extractor: {kind: gpt}\n",
		"articles:\n  sources: [{name: a, url: \"ftp://a.example\"}]\n  extractor: {kind: claude}\n",
		"articles:\n  sources: [{name: a, url: \"https://a.example\"}, {name: a, url: \"https://b.example\"}]\n  extractor: {kind: claude}\n",
		"articles:\n  sources: [{name: a, url: \"https://a.example\"}]\n  extractor: {kind: ollama, context: 4096}\n",
		"articles:\n  sources: [{name: a, url: \"https://a.example\"}]\n  extractor: {kind: openai}\n",
		"articles:\n  sources: [{name: a, url: \"https://a.example\"}]\n  extractor: {kind: openai, model: m, effort: max}\n",
	} {
		if _, err := Load(write(t, minimal+bad)); err == nil {
			t.Errorf("accepted:\n%s", bad)
		}
	}
	c, _ = Load(write(t, minimal+"articles:\n  sources: [{name: a, url: \"https://a.example\"}]\n  extractor: {kind: claude}\n  prefilter: true\n"))
	if !c.Articles.Prefiltered() || c.Articles.Extractor.Model != "claude-opus-5-5" {
		t.Errorf("articles = %+v", c.Articles)
	}
	c, err = Load(write(t, minimal+"articles:\n  sources: [{name: a, url: \"https://a.example\"}]\n  extractor: {kind: openai, model: local-model}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if e := c.Articles.Extractor; e.URL != "http://localhost:8080/v1" || e.Context != DefaultContext || e.Effort != "low" {
		t.Errorf("extractor = %+v", e)
	}
}

func TestTheNotificationPolicy(t *testing.T) {
	c, err := Load(write(t, minimal+"notifications:\n  policy: {MEDIUM: alert}\n  digest_at: \"07:30\"\n  escalate_after: 4h\n"))
	if err != nil {
		t.Fatal(err)
	}
	if at, _ := c.Notifications.DigestTime(); at != 7*time.Hour+30*time.Minute || c.Notifications.Policy["MEDIUM"] != "alert" ||
		c.Notifications.EscalateAfter == nil || *c.Notifications.EscalateAfter != 4*time.Hour {
		t.Errorf("notifications = %+v", c.Notifications)
	}
	if at, _ := (Notifications{}).DigestTime(); at != 9*time.Hour {
		t.Errorf("default digest time = %s", at)
	}
	for _, bad := range []string{"  policy: {HIGH: shout}\n", "  policy: {URGENT: alert}\n", "  digest_at: \"25:00\"\n"} {
		if _, err := Load(write(t, minimal+"notifications:\n"+bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestATelegramBotsToken(t *testing.T) {
	if _, err := Load(write(t, minimal+"telegram:\n  bot_token: \"000000000:TEST-ONLY-NOT-A-REAL-TELEGRAM-TOKEN\"\n")); err != nil {
		t.Errorf("a bot's token was refused: %v", err)
	}
	_, err := Load(write(t, minimal+"telegram:\n  bot_token: \"not-a-token-at-all\"\n"))
	if err == nil || strings.Contains(err.Error(), "not-a-token") {
		t.Errorf("a malformed token = %v", err)
	}
}

// public is a public listener with Google, for the tests that change one part of it.
const public = minimal + `
public:
  url: https://saarbar.example.org
  listen: 192.0.2.22:8081
  trusted_proxies: [192.0.2.4]
auth:
  owners: [ana@example.org]
  oidc:
    providers:
      - name: google
        label: Google
        issuer: https://accounts.google.com
        client_id: id.apps.googleusercontent.com
        client_secret: secret
        allowed_domains: [Example.org]
`

func TestLoadReadsThePublicListener(t *testing.T) {
	c, err := Load(write(t, public))
	if err != nil {
		t.Fatal(err)
	}
	p := c.Auth.OIDC.Providers[0]
	if !c.Public.Enabled() || p.AllowedDomains[0] != "example.org" || len(p.Scopes) != 2 {
		t.Errorf("public = %+v, provider = %+v", c.Public, p)
	}
}

// The owners are who signs in at first.  They let no one in on the main listener, which a
// token guards off a loopback address.
func TestTheOwners(t *testing.T) {
	c, err := Load(write(t, public))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Auth.Owners) != 1 || c.Auth.Owners[0] != "ana@example.org" {
		t.Errorf("auth = %+v", c.Auth)
	}
	for name, c := range map[string]struct{ body, want string }{
		"owners alone on a public address": {"listen: 0.0.0.0:8080\nauth:\n  owners: [ana@example.com]\n",
			"auth.token is not set"},
		"sign-in with no owner": {strings.Replace(strings.TrimPrefix(public, minimal), "  owners: [ana@example.org]\n", "", 1),
			"auth.oidc needs auth.owners"},
	} {
		_, err := Load(write(t, "database: /tmp/d\nworkdir: /tmp/w\n"+c.body))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}

func TestLoadReadsTheClientSecretFromAFile(t *testing.T) {
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	body := strings.Replace(public, "client_secret: secret", "client_secret_file: "+secret, 1)
	c, err := Load(write(t, body))
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Auth.OIDC.Providers[0].ClientSecret; got != "from-file" {
		t.Errorf("client secret = %q", got)
	}
}

// A section in use takes the defaults of what it leaves out, and one left out takes none.
func TestTheDefaultsOfTheOptionalSections(t *testing.T) {
	c, err := Load(write(t, minimal))
	if err != nil {
		t.Fatal(err)
	}
	if d := c.DependencyTrack; d.Period != 0 || d.Prefix != "" || d.Issuer != "" {
		t.Errorf("a section left out = %+v", d)
	}
	c, err = Load(write(t, minimal+"dependency_track:\n  url: https://dt.example.org\n  api_key: key\n"))
	if err != nil {
		t.Fatal(err)
	}
	if d := c.DependencyTrack; d.Period != time.Hour || d.Prefix != "dt-" || d.Issuer != "Dependency-Track" {
		t.Errorf("dependency_track = %+v", d)
	}
	c, err = Load(write(t, minimal+"dependency_track:\n  url: https://dt.example.org\n  api_key: key\n"+
		"  period: 2h\n  prefix: x-\n  issuer: Us\n"))
	if err != nil {
		t.Fatal(err)
	}
	if d := c.DependencyTrack; d.Period != 2*time.Hour || d.Prefix != "x-" || d.Issuer != "Us" {
		t.Errorf("what is set = %+v", d)
	}
	if _, err := Load(write(t, minimal+"dependency_track:\n  url: https://dt.example.org\n  api_key: key\n  period: 1s\n")); err == nil {
		t.Error("a period under a minute was accepted")
	}

	c, err = Load(write(t, strings.Replace(public, "        label: Google\n", "", 1)))
	if err != nil {
		t.Fatal(err)
	}
	p := c.Auth.OIDC.Providers[0]
	if p.Label != "google" || len(p.Scopes) != 2 || p.Scopes[0] != "email" || p.Scopes[1] != "profile" {
		t.Errorf("provider = %+v", p)
	}
	c, err = Load(write(t, strings.Replace(public, "label: Google", "label: Sign-in\n        scopes: [email]", 1)))
	if err != nil {
		t.Fatal(err)
	}
	if p := c.Auth.OIDC.Providers[0]; p.Label != "Sign-in" || len(p.Scopes) != 1 {
		t.Errorf("what is set = %+v", p)
	}
}

// Signing in on the public listener needs no token of the main one, which may stay on a
// loopback address with none: it then lets in whoever is on the machine, and no one who
// came by the public address.
func TestAPublicListenerNeedsNoTokenBesideALoopbackOne(t *testing.T) {
	c, err := Load(write(t, public))
	if err != nil || c.Auth.Token != "" || !c.Public.Enabled() {
		t.Errorf("a loopback listener with no token = %+v, %v", c, err)
	}
	if _, err := Load(write(t, strings.Replace(public, "listen: 127.0.0.1:8080", "listen: 192.0.2.22:8080", 1))); err == nil ||
		!strings.Contains(err.Error(), "auth.token is not set") {
		t.Errorf("another address with no token: %v", err)
	}
}

func TestLoadRejectsAPublicListenerThatDoesNotHoldTogether(t *testing.T) {
	for name, change := range map[string][2]string{
		"no proxy":          {"trusted_proxies: [192.0.2.4]", "trusted_proxies: []"},
		"a proxy by name":   {"[192.0.2.4]", "[proxy.example.org]"},
		"every address":     {"[192.0.2.4]", "[0.0.0.0/0]"},
		"a wide range":      {"[192.0.2.4]", "[192.0.0.0/7]"},
		"every v6 address":  {"[192.0.2.4]", "[\"::/0\"]"},
		"plain http":        {"url: https://", "url: http://"},
		"a path":            {"saarbar.example.org", "saarbar.example.org/app"},
		"the main listener": {"listen: 192.0.2.22:8081", "listen: 127.0.0.1:8080"},
		"no domain":         {"allowed_domains: [Example.org]", "allowed_domains: []"},
		"no secret":         {"client_secret: secret", "client_secret: \"\""},
		"no owner":          {"owners: [ana@example.org]", "owners: []"},
		"a bad name":        {"name: google", "name: Google/x"},
		"no listener":       {"  listen: 192.0.2.22:8081\n", ""},
	} {
		body := strings.Replace(public, change[0], change[1], 1)
		if body == public {
			t.Fatalf("%s: the change %q matched nothing", name, change[0])
		}
		if _, err := Load(write(t, body)); err == nil {
			t.Errorf("%s: loaded", name)
		}
	}
}

func TestIntegrations(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "verifier")
	if err := os.WriteFile(secret, []byte("example-verifier-token-of-32-characters\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(write(t, minimal+"auth:\n  token: example-main-token-of-32-characters\n  integrations:\n"+
		"    - name: verifier\n      token_file: "+secret+"\n      routes: [GET /v1/threats, POST /v1/threats/triage]\n"+
		"      projects: [shop]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if in := c.Auth.Integrations; len(in) != 1 || in[0].Name != "verifier" || in[0].Token != "example-verifier-token-of-32-characters" ||
		len(in[0].Routes) != 2 || in[0].Routes[1] != "POST /v1/threats/triage" ||
		len(in[0].Projects) != 1 || in[0].Projects[0] != "shop" {
		t.Errorf("integrations = %+v", in)
	}

	verifier := func(fields string) string {
		return "    - name: verifier\n" + fields
	}
	cases := []struct{ name, integrations, want string }{
		{"a login", "    - name: verifier@example.org\n      token: t\n      routes: [GET /v1/threats]\n",
			`"verifier@example.org" is a login`},
		{"an owner", "    - name: owner@example.org\n      token: t\n      routes: [GET /v1/threats]\n",
			"is a login"},
		{"the server's own", "    - name: saarbar\n      token: t\n      routes: [GET /v1/threats]\n",
			"the server's own name"},
		{"no word", "    - name: Verifier 2\n      token: t\n      routes: [GET /v1/threats]\n",
			"not a word of lowercase letters"},
		{"no name", "    - token: t\n      routes: [GET /v1/threats]\n", `name ""`},
		{"twice", verifier("      token: a\n      routes: [GET /v1/threats]\n") +
			verifier("      token: b\n      routes: [GET /v1/threats]\n"), `"verifier" is named twice`},
		{"no token", verifier("      routes: [GET /v1/threats]\n"), "needs a token or a token_file"},
		{"both", verifier("      token: a\n      token_file: " + secret + "\n      routes: [GET /v1/threats]\n"), "exclusive"},
		{"no route", verifier("      token: a\n"), "names no route"},
		{"a project that is no slug", verifier("      token: a\n      routes: [GET /v1/threats]\n      projects: [Shop/x]\n"),
			`"Shop/x" is not a project's slug`},
		{"no method", verifier("      token: a\n      routes: [/v1/threats]\n"), `"/v1/threats" is not a method and a path`},
		{"the main token", verifier("      token: main\n      routes: [GET /v1/threats]\n"), "its token is also auth.token's"},
		{"the request token", verifier("      token: ci\n      routes: [GET /v1/threats]\n"),
			"its token is also auth.request_token's"},
		{"another's token", verifier("      token: same\n      routes: [GET /v1/threats]\n") +
			"    - name: other\n      token: same\n      routes: [GET /v1/threats]\n",
			"auth.integrations.other: its token is also auth.integrations.verifier's"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(write(t, minimal+"auth:\n  token: main\n  request_token: ci\n"+
				"  owners: [owner@example.org]\n  integrations:\n"+tc.integrations))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want it to mention %q", err, tc.want)
			}
			// The token is never quoted.
			if err != nil && strings.Contains(err.Error(), "same") {
				t.Errorf("error = %v quotes the token", err)
			}
		})
	}
}

// testSecretKey is a key made for the tests: 32 bytes of 0x07, in base64.
const testSecretKey = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc="

func TestSecretKey(t *testing.T) {
	t.Setenv(SecretKeyVariable, "")
	c, err := Load(write(t, minimal))
	if err != nil || c.Secrets.Key != "" {
		t.Fatalf("secrets = %+v, %v; want no key unless one is given", c.Secrets, err)
	}
	c, err = Load(write(t, minimal+"secrets:\n  key: "+testSecretKey+"\n"))
	if err != nil || c.Secrets.Key != testSecretKey {
		t.Errorf("an inline key = %+v, %v", c.Secrets, err)
	}
	file := filepath.Join(t.TempDir(), "secret.key")
	if err := os.WriteFile(file, []byte(testSecretKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err = Load(write(t, minimal+"secrets:\n  key_file: "+file+"\n"))
	if err != nil || c.Secrets.Key != testSecretKey {
		t.Errorf("a key file = %+v, %v", c.Secrets, err)
	}
	t.Setenv(SecretKeyVariable, " "+testSecretKey+" ")
	c, err = Load(write(t, minimal))
	if err != nil || c.Secrets.Key != testSecretKey {
		t.Errorf("the environment's key = %+v, %v", c.Secrets, err)
	}
	for _, bad := range []string{
		"secrets:\n  key: not-a-key\n",
		"secrets:\n  key: c2hvcnQ=\n",
		"secrets:\n  key: " + testSecretKey + "\n  key_file: " + file + "\n",
	} {
		if _, err := Load(write(t, minimal+bad)); err == nil {
			t.Errorf("accepted:\n%s", bad)
		}
	}
}

// A relative work directory or scanner is anchored where the server starts: git and the
// scanner run inside a checkout, where ./checkouts no longer leads anywhere.  A scanner named
// alone is looked up on PATH, and an absolute path is kept as it is.
func TestLoadAnchorsRelativePaths(t *testing.T) {
	t.Chdir(t.TempDir())
	start, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	c, err := Load(write(t, "database: ./saarbar.db\nworkdir: ./checkouts\nscanner_path: ./bin/osv-scanner\n"))
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(start, "checkouts"); c.Workdir != want {
		t.Errorf("workdir = %s, want %s", c.Workdir, want)
	}
	if want := filepath.Join(start, "bin", "osv-scanner"); c.ScannerPath != want {
		t.Errorf("scanner_path = %s, want %s", c.ScannerPath, want)
	}
	c, err = Load(write(t, "database: ./saarbar.db\nworkdir: /srv/checkouts\nscanner_path: osv-scanner\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Workdir != "/srv/checkouts" || c.ScannerPath != "osv-scanner" {
		t.Errorf("workdir %s, scanner_path %s, want both kept", c.Workdir, c.ScannerPath)
	}
}

// A repository's own VEX is held to the issuers unless the configuration says otherwise.
func TestARepositorysVEXIsUntrustedUnlessSaid(t *testing.T) {
	for body, want := range map[string]bool{
		"":                                      true,
		"vex:\n  untrusted_repository: true\n":  true,
		"vex:\n  untrusted_repository: false\n": false,
	} {
		c, err := Load(write(t, minimal+body))
		if err != nil {
			t.Fatal(err)
		}
		if got := c.VEX.RepositoryUntrusted(); got != want {
			t.Errorf("%q: untrusted = %v, want %v", body, got, want)
		}
	}
}

func TestInsideRegistries(t *testing.T) {
	c, err := Load(write(t, minimal+"images:\n  inside_registries: [\" HTTPS://Harbor.Example.org/ \", \"localhost:5000\"]\n"))
	if err != nil || strings.Join(c.Images.InsideRegistries, ",") != "harbor.example.org,localhost:5000" {
		t.Fatalf("images = %+v, %v", c.Images, err)
	}
	if c, err := Load(write(t, minimal)); err != nil || c.Images.InsideRegistries != nil {
		t.Errorf("images by default = %+v, %v", c.Images, err)
	}
	for _, bad := range []string{"", "harbor.example.org/team", "a registry"} {
		if _, err := Load(write(t, minimal+"images:\n  inside_registries: [\""+bad+"\"]\n")); err == nil {
			t.Errorf("accepted registry %q", bad)
		}
	}
}

func TestImagesMaxDisk(t *testing.T) {
	c, err := Load(write(t, minimal))
	if err != nil || c.Images.MaxDisk() != 20<<30 {
		t.Errorf("by default = %v, %v", c.Images.MaxDisk(), err)
	}
	c, err = Load(write(t, minimal+"images:\n  max_disk_gib: 5\n"))
	if err != nil || c.Images.MaxDisk() != 5<<30 {
		t.Errorf("5 GiB = %v, %v", c.Images.MaxDisk(), err)
	}
	// Zero is kept, and keeps no image once scanned, rather than falling back to the default.
	c, err = Load(write(t, minimal+"images:\n  max_disk_gib: 0\n"))
	if err != nil || c.Images.MaxDisk() != 0 {
		t.Errorf("zero = %v, %v", c.Images.MaxDisk(), err)
	}
	if _, err := Load(write(t, minimal+"images:\n  max_disk_gib: -1\n")); err == nil || !strings.Contains(err.Error(), "max_disk_gib") {
		t.Errorf("a negative bound: %v", err)
	}
}
