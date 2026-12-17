package config

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/canarytech-io/saarbar/internal/secrets"
	"github.com/canarytech-io/saarbar/internal/store"
)

func (c *Config) validate() error {
	if c.Database == "" {
		return fmt.Errorf("database is required")
	}
	if c.Workdir == "" {
		return fmt.Errorf("workdir is required")
	}
	if c.DefaultPeriod < time.Minute {
		return fmt.Errorf("default_period %s is below one minute", c.DefaultPeriod)
	}
	if c.MaxConcurrentChecks < 1 {
		return fmt.Errorf("max_concurrent_checks must be at least 1")
	}
	if c.RetryDelay < time.Minute {
		return fmt.Errorf("retry_delay %s is below one minute", c.RetryDelay)
	}
	if c.RequestWait < time.Second {
		return fmt.Errorf("request_wait %s is below a second", c.RequestWait)
	}
	if !c.Advisories.Disabled && c.Advisories.Period < time.Minute {
		return fmt.Errorf("advisories.period %s is below one minute", c.Advisories.Period)
	}
	for i, h := range c.Webhooks.Hosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" || strings.ContainsAny(h, "/:@ ") {
			return fmt.Errorf("webhooks.hosts[%d] %q is not a host name", i, c.Webhooks.Hosts[i])
		}
		c.Webhooks.Hosts[i] = h
	}
	if err := c.Images.validate(); err != nil {
		return err
	}
	if !c.Exploitation.Disabled && c.Exploitation.Period < 10*time.Minute {
		return fmt.Errorf("exploitation.period %s is below ten minutes: the catalog changes a few times a week",
			c.Exploitation.Period)
	}
	for name, address := range map[string]string{"kev_url": c.Exploitation.KEV, "epss_url": c.Exploitation.EPSS} {
		if u, err := url.Parse(address); address != "" && (err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "") {
			return fmt.Errorf("exploitation.%s %q is not an http address", name, address)
		}
	}
	if c.Secrets.Key != "" {
		if _, err := secrets.ParseKey(c.Secrets.Key); err != nil {
			return fmt.Errorf("secrets: %w", err)
		}
	}
	if e := c.Embeddings; e.Enabled() {
		if e.Model == "" {
			return fmt.Errorf("embeddings.model is required with embeddings.url")
		}
		if e.Period < time.Minute {
			return fmt.Errorf("embeddings.period %s is below one minute", e.Period)
		}
	}
	switch g := c.Graph; {
	case g.Backend != "sqlite" && g.Backend != "postgres":
		return fmt.Errorf("graph.backend %q is neither sqlite nor postgres", g.Backend)
	case g.Backend == "postgres" && g.PostgresURL == "":
		return fmt.Errorf("graph.postgres_url, or graph.postgres_url_file, is required with the postgres backend")
	case g.Period < time.Minute:
		return fmt.Errorf("graph.period %s is below one minute", g.Period)
	}
	for i, s := range c.Research.Searches {
		if s.Name == "" || s.Name == "nvd" || !strings.Contains(s.URL, "{query}") {
			return fmt.Errorf("research.searches[%d] needs a name other than nvd and a url holding {query}", i)
		}
	}
	if q := c.Threats.HighQuality; q < 1 || q > 100 {
		return fmt.Errorf("threats.high_quality %d is not between 1 and 100", q)
	}
	if _, err := c.Notifications.DigestTime(); err != nil {
		return err
	}
	return c.validateIntegrations()
}

// validateIntegrations checks what the server talks to and who reaches it, after the
// server's own settings.
func (c *Config) validateIntegrations() error {
	if d := &c.DependencyTrack; d.URL != "" {
		u, err := url.Parse(d.URL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return fmt.Errorf("dependency_track.url %q is not an http or https URL", d.URL)
		}
		if d.APIKey == "" {
			return fmt.Errorf("dependency_track needs an api_key or an api_key_file")
		}
		if d.Period < time.Minute {
			return fmt.Errorf("dependency_track.period %s is under a minute", d.Period)
		}
	}
	// The token is never quoted: it is the bot.
	if t := c.Telegram.BotToken; t != "" && !telegramToken.MatchString(t) {
		return fmt.Errorf("telegram.bot_token is not a bot's token, <digits>:<secret>")
	}
	if e := c.Notifications.EscalateAfter; e != nil && *e < 0 {
		return fmt.Errorf("notifications.escalate_after %s is negative", *e)
	}
	for level, route := range c.Notifications.Policy {
		switch strings.ToUpper(level) {
		case "HIGH", "MEDIUM", "LOW":
		default:
			return fmt.Errorf("notifications.policy: %q is no maturity level (HIGH, MEDIUM, LOW)", level)
		}
		switch strings.ToLower(route) {
		case "alert", "digest", "feed":
		default:
			return fmt.Errorf("notifications.policy.%s: %q is no route (alert, digest, feed)", level, route)
		}
	}
	if err := c.Articles.validate(); err != nil {
		return err
	}
	if (c.TLS.Certificate == "") != (c.TLS.Key == "") {
		return fmt.Errorf("tls needs both a certificate and a key, or neither")
	}
	if err := c.Auth.validateOwners(); err != nil {
		return err
	}
	if err := c.Auth.validateIntegrationTokens(); err != nil {
		return err
	}
	if err := c.Auth.validateTokenLengths(); err != nil {
		return err
	}
	if c.Auth.Token == "" && !isLoopback(c.Listen) {
		return fmt.Errorf("listen %s is not loopback, and auth.token is not set", c.Listen)
	}
	if err := c.validatePublic(); err != nil {
		return err
	}
	// A zone the runtime cannot load would leave every dashboard showing dates in a zone
	// nobody chose, so it is refused here rather than in the browser.
	if _, err := time.LoadLocation(c.Timezone); err != nil {
		return fmt.Errorf("timezone %q: %w", c.Timezone, err)
	}
	return nil
}

// validateOwners checks that each owner is a login.
func (a *Auth) validateOwners() error {
	for _, owner := range a.Owners {
		if !store.ValidLogin(owner) {
			return fmt.Errorf("auth.owners: %q is not a login, the e-mail address a person signs in with", owner)
		}
	}
	return nil
}

// providerName is what a provider's part of the callback path may be.
var providerName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// validatePublic checks the public listener and the providers it is signed in on, which
// make no sense one without the other.
func (c *Config) validatePublic() error {
	p, providers := c.Public, c.Auth.OIDC.Providers
	if !p.Enabled() {
		if p.URL != "" || len(p.TrustedProxies) > 0 || len(providers) > 0 {
			return fmt.Errorf("public.url, public.trusted_proxies and auth.oidc need public.listen")
		}
		return nil
	}
	if p.Listen == c.Listen {
		return fmt.Errorf("public.listen %s is the address of listen too", p.Listen)
	}
	u, err := url.Parse(p.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
		return fmt.Errorf("public.url %q is not an https address with no path", p.URL)
	}
	if len(p.TrustedProxies) == 0 {
		return fmt.Errorf("public.trusted_proxies is required: the public listener answers only the proxy")
	}
	for i, proxy := range p.TrustedProxies {
		_, network, err := net.ParseCIDR(proxy)
		if err != nil && net.ParseIP(proxy) == nil {
			return fmt.Errorf("public.trusted_proxies[%d] %q is neither an address nor a CIDR range", i, proxy)
		}
		// A range as wide as 0.0.0.0/0 would trust anyone who reaches the listener to say
		// where a request comes from, which only the proxy may.
		if ones, _ := maskOf(network); err == nil && ones < minProxyPrefix {
			return fmt.Errorf("public.trusted_proxies[%d] %q is wider than a /%d: name the proxy's own addresses",
				i, proxy, minProxyPrefix)
		}
	}
	if len(providers) == 0 {
		return fmt.Errorf("public.listen needs auth.oidc.providers: people sign in there")
	}
	// The owners are who is let in at first, and who adds the others.
	if len(c.Auth.Owners) == 0 {
		return fmt.Errorf("auth.oidc needs auth.owners: they are who may sign in at first, and add the others")
	}
	seen := map[string]bool{}
	for i := range providers {
		pr := &providers[i]
		where := fmt.Sprintf("auth.oidc.providers[%d]", i)
		if !providerName.MatchString(pr.Name) || seen[pr.Name] {
			return fmt.Errorf("%s.name %q is not a lowercase name of its own", where, pr.Name)
		}
		seen[pr.Name] = true
		if iu, err := url.Parse(pr.Issuer); err != nil || iu.Scheme != "https" || iu.Host == "" {
			return fmt.Errorf("%s.issuer %q is not an https address", where, pr.Issuer)
		}
		if pr.ClientID == "" || pr.ClientSecret == "" {
			return fmt.Errorf("%s needs a client_id and a client_secret, or a client_secret_file", where)
		}
		if len(pr.AllowedDomains) == 0 {
			return fmt.Errorf("%s.allowed_domains is required: any account of the provider would sign in otherwise", where)
		}
		for j, d := range pr.AllowedDomains {
			d = strings.ToLower(strings.TrimSpace(d))
			if d == "" || strings.ContainsAny(d, "@/: ") {
				return fmt.Errorf("%s.allowed_domains[%d] %q is not a domain", where, j, pr.AllowedDomains[j])
			}
			pr.AllowedDomains[j] = d
		}
	}
	return nil
}

func (a Articles) validate() error {
	if err := a.Retrospective.validate(); err != nil {
		return err
	}
	if a.Browser != "" {
		if u, err := url.Parse(a.Browser); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return fmt.Errorf("articles.browser %q is not an http address", a.Browser)
		}
	}
	if !a.Enabled() {
		return nil
	}
	if a.Period < time.Minute {
		return fmt.Errorf("articles.period %s is below one minute", a.Period)
	}
	if a.Budget.Articles < 0 || a.Budget.Tokens < 0 {
		return fmt.Errorf("articles.budget: a bound is a positive number, or 0 for none")
	}
	names := map[string]bool{}
	for i, s := range a.Sources {
		if s.Name == "" || s.URL == "" {
			return fmt.Errorf("articles.sources[%d] needs a name and a url", i)
		}
		if names[s.Name] {
			return fmt.Errorf("articles.sources: %q is named twice", s.Name)
		}
		names[s.Name] = true
		if u, err := url.Parse(s.URL); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return fmt.Errorf("articles.sources[%d]: %q is not an http address", i, s.URL)
		}
	}
	if a.Extractor.Context != 0 && a.Extractor.Context < 8192 {
		return fmt.Errorf("articles.extractor.context %d is below 8192 tokens, which the instructions and an answer alone take a good part of",
			a.Extractor.Context)
	}
	switch a.Extractor.Kind {
	case ExtractorClaude, ExtractorOllama:
	case ExtractorOpenAI:
		if a.Extractor.Model == "" {
			return fmt.Errorf("articles.extractor.model is required with kind %q: the name the server knows its model by",
				ExtractorOpenAI)
		}
	case "":
		// The model that reads them is then the one the settings page gives the task.
	default:
		return fmt.Errorf("articles.extractor.kind %q is none of %q, %q and %q",
			a.Extractor.Kind, ExtractorClaude, ExtractorOllama, ExtractorOpenAI)
	}
	switch a.Extractor.Effort {
	case "", "none", "minimal", "low", "medium", "high":
	default:
		return fmt.Errorf("articles.extractor.effort %q is none of none, minimal, low, medium and high",
			a.Extractor.Effort)
	}
	return nil
}

// minProxyPrefix is the widest range a trusted proxy may be given in.
const minProxyPrefix = 8

// maskOf is the length of a network's prefix.
func maskOf(network *net.IPNet) (int, int) {
	if network == nil {
		return 0, 0
	}
	return network.Mask.Size()
}

// MinTokenLength is the shortest token the server takes.  A token is what lets a caller in
// from anywhere the listener is reached, with nothing limiting how many guesses are made, so
// one short enough to guess is no lock.
const MinTokenLength = 32

// validateTokenLengths refuses a token too short to keep anyone out.  The token itself is
// never quoted.
func (a Auth) validateTokenLengths() error {
	tokens := [][2]string{{"auth.token", a.Token}, {"auth.request_token", a.RequestToken},
		{"auth.metrics_token", a.MetricsToken}}
	for _, in := range a.Integrations {
		tokens = append(tokens, [2]string{"auth.integrations." + in.Name, in.Token})
	}
	for _, t := range tokens {
		if t[1] != "" && len(t[1]) < MinTokenLength {
			return fmt.Errorf("%s is shorter than %d characters: make one with openssl rand -hex 32",
				t[0], MinTokenLength)
		}
	}
	return nil
}

// validateIntegrationTokens checks that each integration is told apart from every other
// caller: by its name in what is recorded, and by its token when it calls.  Whether its
// routes are routes of the server is for the server to say, which knows them.
func (a Auth) validateIntegrationTokens() error {
	names := map[string]bool{}
	tokens := map[string]string{"auth.token": a.Token, "auth.request_token": a.RequestToken,
		"auth.metrics_token": a.MetricsToken}
	for i, in := range a.Integrations {
		switch {
		// A login always holds an @ and a name never does, so no person, an owner or one
		// added later, can be taken for an integration or the reverse.
		case store.ValidLogin(in.Name):
			return fmt.Errorf("auth.integrations[%d]: %q is a login, which a name may not be", i, in.Name)
		case !integrationName.MatchString(in.Name):
			return fmt.Errorf("auth.integrations[%d]: name %q is not a word of lowercase letters, digits, '-' and '_'",
				i, in.Name)
		case in.Name == store.System:
			return fmt.Errorf("auth.integrations[%d]: %q is the server's own name, which its own changes are recorded by",
				i, in.Name)
		case names[in.Name]:
			return fmt.Errorf("auth.integrations: %q is named twice", in.Name)
		case in.Token == "":
			return fmt.Errorf("auth.integrations.%s needs a token or a token_file", in.Name)
		case len(in.Routes) == 0:
			return fmt.Errorf("auth.integrations.%s names no route, and would be let in nowhere", in.Name)
		}
		names[in.Name] = true
		// A token shared with another caller would leave who called to the order of the
		// comparisons.  The token itself is never quoted.
		for other, token := range tokens {
			if token != "" && token == in.Token {
				return fmt.Errorf("auth.integrations.%s: its token is also %s's", in.Name, other)
			}
		}
		tokens["auth.integrations."+in.Name] = in.Token
		for _, slug := range in.Projects {
			if !store.ValidSlug(slug) {
				return fmt.Errorf("auth.integrations.%s.projects: %q is not a project's slug", in.Name, slug)
			}
		}
		for _, route := range in.Routes {
			if !routePattern.MatchString(route) {
				return fmt.Errorf("auth.integrations.%s.routes: %q is not a method and a path, as in %q",
					in.Name, route, "GET /v1/threats/{id}")
			}
		}
	}
	return nil
}

// integrationName is what an integration's name looks like: a word, never a login.
var integrationName = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)

// routePattern is a route as the router registers one.
var routePattern = regexp.MustCompile(`^(GET|HEAD|POST|PUT|PATCH|DELETE) /\S*$`)

func isLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// TelegramTokenPattern is what a bot's token looks like.
const TelegramTokenPattern = `[0-9]{5,15}:[A-Za-z0-9_-]{30,50}`

var telegramToken = regexp.MustCompile(`^` + TelegramTokenPattern + `$`)
