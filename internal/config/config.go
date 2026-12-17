// Package config loads and validates the server configuration.
package config

import (
	"fmt"
	"time"
)

// Config is the whole configuration file.
type Config struct {
	Listen              string        `yaml:"listen"`
	Database            string        `yaml:"database"`
	Workdir             string        `yaml:"workdir"`
	Log                 string        `yaml:"log"` // file to append to; empty logs to stderr
	DefaultPeriod       time.Duration `yaml:"default_period"`
	MaxConcurrentChecks int           `yaml:"max_concurrent_checks"`
	CheckTimeout        time.Duration `yaml:"check_timeout"`
	RetryDelay          time.Duration `yaml:"retry_delay"`
	NotifyOnFirstCheck  bool          `yaml:"notify_on_first_check"`
	ScannerPath         string        `yaml:"scanner_path"`
	// ScannerLicenses has the scanner read each package's licences from deps.dev, which
	// the SBOMs and the inventory then carry.  Unset is on; false keeps the checks from
	// reaching deps.dev.
	ScannerLicenses *bool         `yaml:"scanner_licenses"`
	RequestWait     time.Duration `yaml:"request_wait"`
	// Timezone is the zone the dashboards show dates in until a reader chooses another,
	// named as the IANA database names it.  Dates are stored and served in UTC whatever
	// it says.
	Timezone string `yaml:"timezone"`
	// Public is the listener a reverse proxy forwards the public address to, where people
	// sign in with an identity provider.  Unset, there is none.
	Public    Public    `yaml:"public"`
	Auth      Auth      `yaml:"auth"`
	TLS       TLS       `yaml:"tls"`
	SMTP      SMTP      `yaml:"smtp"`
	GitHub    GitHub    `yaml:"github"`
	Retention Retention `yaml:"retention"`
	// Advisories is the watch of the OSV advisory feeds, which matches what they publish
	// against the packages the checks found, between checks.
	Advisories Advisories `yaml:"advisories"`
	// Articles is the watch of the security articles of the configured sources, whose
	// affected packages a model extracts before any database records them.
	Articles Articles `yaml:"articles"`
	// Webhooks lets a branch notify an HTTPS address with JSON events, on the hosts named.
	Webhooks Webhooks `yaml:"webhooks"`
	// Telegram is the bot Telegram targets are posted by.
	Telegram Telegram `yaml:"telegram"`
	// DependencyTrack is the Dependency-Track read, if any.
	DependencyTrack DependencyTrack `yaml:"dependency_track"`
	// Images says which container registries on the server's own network it may read.
	Images Images `yaml:"images"`
	// Exploitation is the watch of what is known of vulnerabilities being exploited:
	// CISA's catalog and FIRST's EPSS, which order and mark what the notifications list.
	Exploitation Exploitation `yaml:"exploitation"`
	// Embeddings is the model that turns the articles and the threats into vectors, for
	// search by meaning.  Unset, nothing is embedded.
	Embeddings Embeddings `yaml:"embeddings"`
	// Threats tunes how the threats are assessed.
	Threats Threats `yaml:"threats"`
	// Notifications says what the targets are told of each threat, by its maturity.
	Notifications Notifications `yaml:"notifications"`
	// Graph is where the threat graph is kept: the server's own database unless set.
	Graph Graph `yaml:"graph"`
	// Ask bounds the questions answered about the threats, by the article watch's model.
	Ask Ask `yaml:"ask"`
	// Research configures the searches research campaigns make.
	Research Research `yaml:"research"`
	// VEX says whose VEX statements suppress a finding.
	VEX VEX `yaml:"vex"`
	// Secrets holds the key the credentials kept in the database are sealed with, such as
	// the API keys of the model providers set on the settings page, and the keys and
	// credentials of the repositories added by hand.
	Secrets Secrets `yaml:"secrets"`
}

// Secrets gives the server the key it seals credentials with.  The key stays out of the
// database, so a copy of the database alone gives none of them away.  Unset, the server
// keeps no credential: a model provider that needs a key is then refused one, and no
// repository is added by hand.
type Secrets struct {
	// Key is 32 random bytes in base64, as `openssl rand -base64 32` prints them; KeyFile
	// names a file holding it, exclusive with it as auth.token_file is with auth.token.
	// Unset both, SAARBAR_SECRET_KEY is read from the environment.
	Key     string `yaml:"key"`
	KeyFile string `yaml:"key_file"`
}

// SecretKeyVariable is the environment variable the key is read from when the file
// names none.
const SecretKeyVariable = "SAARBAR_SECRET_KEY"

// VEX says whose VEX statements are authoritative: they suppress the findings they say
// do not apply.  The others are kept as evidence, shown, and suppress nothing.
type VEX struct {
	// Issuers are the issuers taken at their word, by name as a document gives it (an
	// OpenVEX author, a CSAF publisher, a CycloneDX supplier).  Empty, every issuer is.
	Issuers []string `yaml:"issuers"`
	// UntrustedRepository holds a repository's own documents to the list too, so that with
	// no issuer listed they suppress nothing: a pull request could otherwise carry the
	// statement that hides the vulnerability it adds.  Unset, it holds; false takes them as
	// the team's statements about its product, authoritative.
	UntrustedRepository *bool `yaml:"untrusted_repository"`
}

// RepositoryUntrusted reports whether a repository's own documents are held to the issuers.
func (v VEX) RepositoryUntrusted() bool {
	return v.UntrustedRepository == nil || *v.UntrustedRepository
}

// Research configures the research campaigns: the searches they may make.  Campaigns are
// planned through the API or the research page, and read what they find with the article
// watch's model, which they need.
type Research struct {
	// Disabled plans no campaign.
	Disabled bool `yaml:"disabled"`
	// NVDAPIKey, or NVDAPIKeyFile, raises NVD's rate from five requests in thirty seconds
	// to fifty.  NVDDisabled leaves NVD out.
	NVDAPIKey     string `yaml:"nvd_api_key"`
	NVDAPIKeyFile string `yaml:"nvd_api_key_file"`
	NVDDisabled   bool   `yaml:"nvd_disabled"`
	// Searches are the RSS searches beside NVD: Google News unless set.
	Searches []ResearchSearch `yaml:"searches"`
}

// ResearchSearch is a search answering an RSS feed.
type ResearchSearch struct {
	Name string `yaml:"name"`
	// URL is the feed's address, {query} and {days} replaced.
	URL string `yaml:"url"`
	// Query is what is searched for of a package, {name} replaced: "{name}" vulnerability
	// unless set.
	Query string `yaml:"query"`
}

// DefaultResearchSearches are the RSS searches unless configured.
var DefaultResearchSearches = []ResearchSearch{{Name: "google-news",
	URL: "https://news.google.com/rss/search?q={query}+when:{days}d&hl=en-US&gl=US&ceid=US:en"}}

// Ask bounds the answering of questions.  Zero leaves a bound at its default.
type Ask struct {
	// RequestsPerHour and TokensPerHour are the model's budget for questions: past it, a
	// question is answered with its evidence and no model's answer.  Thirty requests an
	// hour unless set; tokens, no bound unless set.
	RequestsPerHour int `yaml:"requests_per_hour"`
	TokensPerHour   int `yaml:"tokens_per_hour"`
	// ContextTokens and Candidates bound the evidence given the model.
	ContextTokens int `yaml:"context_tokens"`
	Candidates    int `yaml:"candidates"`
	// Disabled answers no question.
	Disabled bool `yaml:"disabled"`
}

// Graph configures the threat graph's store.
type Graph struct {
	// Backend is sqlite, the server's own database, or postgres.
	Backend string `yaml:"backend"`
	// PostgresURL names the PostgreSQL, as postgres://user:password@host:5432/db; read
	// from PostgresURLFile instead, the two being exclusive, it keeps the password out of
	// the configuration.
	PostgresURL     string `yaml:"postgres_url"`
	PostgresURLFile string `yaml:"postgres_url_file"`
	// Period is how often the graph is rebuilt from the records.
	Period time.Duration `yaml:"period"`
}

// Notifications says how and when the targets are told of what concerns them.
type Notifications struct {
	// Policy routes each maturity level: alert, told at once; digest, in the day's digest;
	// feed, on the threats page only.  Unset levels keep HIGH: alert, MEDIUM: digest,
	// LOW: feed.  Immediate sends everything at once, as before there was a policy.
	Policy    map[string]string `yaml:"policy"`
	Immediate bool              `yaml:"immediate"`
	// Precautionary alerts at once on a critical threat no database confirms yet, labelled
	// precautionary; true unless set false.
	Precautionary *bool `yaml:"precautionary"`
	// DigestAt is the time of day, HH:MM in the configured timezone, the digests go: 09:00
	// unless set.
	DigestAt string `yaml:"digest_at"`
	// EscalateAfter is how long a HIGH alert may stay unacknowledged before it is told
	// again: 24h unless set, 0 never.
	EscalateAfter *time.Duration `yaml:"escalate_after"`
}

// DigestTime is the time of day the digests go, as a duration since midnight.
func (n Notifications) DigestTime() (time.Duration, error) {
	at := n.DigestAt
	if at == "" {
		at = "09:00"
	}
	t, err := time.Parse("15:04", at)
	if err != nil {
		return 0, fmt.Errorf("notifications.digest_at %q is not HH:MM", n.DigestAt)
	}
	return time.Duration(t.Hour())*time.Hour + time.Duration(t.Minute())*time.Minute, nil
}

// Threats tunes the assessment of the threats.
type Threats struct {
	// HighQuality is the quality of its evidence a threat needs, 0 to 100, for its
	// maturity on a branch to be HIGH: 60, GOOD, unless set.
	HighQuality int `yaml:"high_quality"`
}

// Embeddings configures the embedding model: one served behind an OpenAI-compatible
// /v1/embeddings, Ollama's among them.
type Embeddings struct {
	// URL is the API up to and including /v1.
	URL   string `yaml:"url"`
	Model string `yaml:"model"`
	// Revision names the model's revision, which the server does not say: a change of it
	// indexes everything anew.
	Revision   string `yaml:"revision"`
	APIKey     string `yaml:"api_key"`
	APIKeyFile string `yaml:"api_key_file"`
	// DocumentPrefix and QueryPrefix are what a document and a query are prefixed with;
	// unset, those the model is known to need (nomic-embed-text, EmbeddingGemma).
	DocumentPrefix *string `yaml:"document_prefix"`
	QueryPrefix    *string `yaml:"query_prefix"`
	// Period is how often the vectors are brought in step with what they embed.
	Period time.Duration `yaml:"period"`
}

// Enabled reports whether an embedding model is configured.
func (e Embeddings) Enabled() bool { return e.URL != "" }

// Webhooks configures the webhook targets.  None is accepted until a host is named: the
// server posts only where its configuration says it may.
type Webhooks struct {
	Hosts []string `yaml:"hosts"`
	// Secret signs each body (X-Saarbar-Signature: sha256=<hex HMAC-SHA256>), for the
	// receiver to check.  SecretFile is exclusive with it, as auth.token_file is with
	// auth.token.
	Secret     string `yaml:"secret"`
	SecretFile string `yaml:"secret_file"`
}

// DependencyTrack connects an OWASP Dependency-Track: its projects become SBOM subjects,
// their audit decisions VEX, their findings evidence to compare.  Unset, nothing is read.
type DependencyTrack struct {
	// URL is the Dependency-Track's API server, without /api.
	URL string `yaml:"url"`
	// APIKey is a team's API key with VIEW_PORTFOLIO and VIEW_VULNERABILITY; APIKeyFile
	// is exclusive with it.
	APIKey     string `yaml:"api_key"`
	APIKeyFile string `yaml:"api_key_file"`
	// Period is how often it is read: an hour unless set.
	Period time.Duration `yaml:"period"`
	// Prefix names the subjects, <prefix><project>: dt- unless set.
	Prefix string `yaml:"prefix"`
	// Issuer is the author the audit decisions' VEX is given, which vex.issuers lists for
	// them to suppress: Dependency-Track unless set.
	Issuer string `yaml:"issuer"`
	// Tags keeps the projects carrying one of them; empty, every active project.
	Tags []string `yaml:"tags"`
}

// Telegram is the bot a branch's Telegram targets are posted by.  Without its token no
// Telegram target is offered.
type Telegram struct {
	// BotToken is the token BotFather gave; BotTokenFile is exclusive with it, as
	// auth.token_file is with auth.token.
	BotToken     string `yaml:"bot_token"`
	BotTokenFile string `yaml:"bot_token_file"`
}

// Exploitation configures the exploitation watch.
type Exploitation struct {
	Disabled bool `yaml:"disabled"`
	// Period is how often the catalog and the scores are read.  CISA releases its catalog
	// a few times a week, FIRST its scores once a day.
	Period time.Duration `yaml:"period"`
	// KEV and EPSS replace their addresses, for a mirror.  Empty, CISA's and FIRST's own.
	KEV  string `yaml:"kev_url"`
	EPSS string `yaml:"epss_url"`
}

// Articles configures the article watch.  It runs when a source is configured.
type Articles struct {
	// Period is how often the sources are read.
	Period  time.Duration `yaml:"period"`
	Sources []Source      `yaml:"sources"`
	// Prefilter hands a model only the articles that name a package some inventory holds.
	// Unset, every article is read by the model, so that the library holds every
	// vulnerability the articles report, not only those in an installed package.
	Prefilter *bool     `yaml:"prefilter"`
	Extractor Extractor `yaml:"extractor"`
	// Budget bounds what the model is asked to read per period; unset, nothing does.
	Budget Budget `yaml:"budget"`
	// Browser is the address of the browser service, which reads a feed or an article's
	// page through a real browser when the site refuses a plain request; empty, none is.
	Browser string `yaml:"browser"`
	// PublicReport opens the weekly report's page to anyone, signed in or not: a visitor
	// sees the vulnerabilities reported, without the counts or what reached a branch.
	PublicReport bool `yaml:"public_report"`
	// Retrospective is how new inventories are matched against the articles already read.
	Retrospective Retrospective `yaml:"retrospective"`
}

// Budget bounds what one reading of the sources asks of the model.  Past it, the articles
// left wait for the next period, pending, rather than being dropped.  Zero is no bound.
type Budget struct {
	// Articles is how many articles the model reads per period.
	Articles int `yaml:"articles_per_cycle"`
	// Tokens is how many tokens it reads and writes per period, counted as the model
	// server reports them; the article under way when the bound is reached is finished.
	Tokens int `yaml:"tokens_per_cycle"`
}

// Source is an RSS or Atom feed of security articles.
type Source struct {
	Name string `yaml:"name"`
	URL  string `yaml:"url"`
	// Template names the template that reads the source's articles with no model asked;
	// empty, the model reads them.
	Template string `yaml:"template"`
}

// Extractor is the model that reads an article and says which packages it reports
// affected.
type Extractor struct {
	// Kind is "claude", through the Anthropic API, "ollama", a model an Ollama server
	// runs, or "openai", a model an OpenAI-compatible server such as vLLM runs.
	Kind  string `yaml:"kind"`
	Model string `yaml:"model"`
	// URL is where the model is served: the Ollama server, the OpenAI-compatible API up
	// to and including /v1, or a replacement for the Anthropic API's address.
	URL string `yaml:"url"`
	// APIKey authenticates to the Anthropic API, or to an OpenAI-compatible server that
	// asks for a key.  Empty, for the Anthropic API at its own address, the SDK reads
	// ANTHROPIC_API_KEY or the credentials of an `ant auth login`; an address of its own
	// takes only the key given here.  APIKeyFile is exclusive with it, as auth.token_file is with
	// auth.token.
	APIKey     string `yaml:"api_key"`
	APIKeyFile string `yaml:"api_key_file"`
	// Context is how many tokens the model reads at once, the article and its answer
	// together.  Ollama is asked for it, its own default being a few thousand, which most
	// articles exceed; an OpenAI-compatible server fixes its own when it starts, and this
	// should match it.  Either way, a longer article is cut to fit.
	Context int `yaml:"context"`
	// Effort is the reasoning effort an OpenAI-compatible server is asked for: none, minimal,
	// low, medium or high.  A thinking model reads an article well enough with little.
	Effort string `yaml:"effort"`
}

// DefaultContext is the context a local model is given unless configured otherwise:
// enough for a long article, and what a 24 GB card holds beside a 30B model.
const DefaultContext = 32768

// Extractor kinds.
const (
	ExtractorClaude = "claude"
	ExtractorOllama = "ollama"
	ExtractorOpenAI = "openai"
)

// Enabled reports whether any source is configured.
func (a Articles) Enabled() bool { return len(a.Sources) > 0 }

// Prefiltered reports whether an article must name an installed package to be read: only
// when the configuration says so.
func (a Articles) Prefiltered() bool { return a.Prefilter != nil && *a.Prefilter }

// Advisories configures the advisory watch.
type Advisories struct {
	Disabled bool `yaml:"disabled"`
	// Period is how often the feeds are read.
	Period time.Duration `yaml:"period"`
	// OSVIndex and OSVAPI replace the OSV addresses, for a mirror.  Empty, OSV's own.
	OSVIndex string `yaml:"osv_index"`
	OSVAPI   string `yaml:"osv_api"`
}

// GitHub names the organization whose repositories the dashboard offers when a branch is
// added.  Without one the dashboard offers no such control, the server having nothing to
// list.
type GitHub struct {
	Organization string `yaml:"organization"`
	// Token authenticates the API requests that list the repositories and their
	// branches.  Without it only what the organization publishes is listed.
	Token string `yaml:"token"`
	// TokenFile names a file holding the token, exclusive with it for the reason
	// auth.token_file is.
	TokenFile string `yaml:"token_file"`
}

// TLS serves the API over a certificate the server holds itself, rather than behind
// something that terminates it: the session cookie marks itself secure from the
// connection, and a request is logged with the caller's own address.
type TLS struct {
	Certificate string `yaml:"certificate"`
	Key         string `yaml:"key"`
}

// Enabled reports whether both halves of the certificate are configured.
func (t TLS) Enabled() bool { return t.Certificate != "" && t.Key != "" }

type Auth struct {
	Token string `yaml:"token"`
	// RequestToken is accepted only for asking for a check, so a pipeline that does that
	// cannot read the history of every repository.  An SBOM is uploaded with an
	// integration's token held to its project.  The token above is accepted there too,
	// being the more privileged of the two.
	RequestToken string `yaml:"request_token"`
	// MetricsToken is accepted only by /metrics, so that a Prometheus server scraping it
	// reads no finding.  The token above and an admin are accepted there too.
	MetricsToken string `yaml:"metrics_token"`
	// TokenFile names a file holding the token, which keeps it out of the process
	// environment and out of `docker inspect`.  It is where a Docker or Kubernetes
	// secret is mounted.
	TokenFile string `yaml:"token_file"`
	// Owners are always let in, by signing in on the public listener, and are who adds the
	// others on the access page.  The other users are kept in the database.
	Owners []string `yaml:"owners"`
	// OIDC is how people sign in on the public listener.
	OIDC OIDC `yaml:"oidc"`
	// Integrations are the programs let in by a token of their own, each on the routes it
	// names alone and recorded by its name.
	Integrations []Integration `yaml:"integrations"`
}

// Integration is a program that calls the server with a token of its own, such as a
// platform writing back what it verified.  Its name is who its decisions, notes and alert
// changes are by, and the reader its marks are kept for.
type Integration struct {
	Name string `yaml:"name"`
	// Token is what it presents; TokenFile is exclusive with it, as auth.token_file is
	// with auth.token.
	Token     string `yaml:"token"`
	TokenFile string `yaml:"token_file"`
	// Routes are the routes it is let in on, each as the router names it: a method and a
	// path pattern, "POST /v1/threats/triage", "GET /v1/threats/{id}".
	Routes []string `yaml:"routes"`
	// Projects, by slug, are the projects it sees and acts on, holding every permission
	// there, such as a pipeline uploading its own image's SBOM.  Unset, it reaches every
	// project.
	Projects []string `yaml:"projects"`
}

// Public is a second listener, for a reverse proxy that serves the server's public address.
// Nothing reaches it but through the proxy, and a person gets in there only by signing in.
type Public struct {
	// URL is the address people open, such as https://saarbar.example.com.  The sign-in
	// callbacks are under it.
	URL string `yaml:"url"`
	// Listen is the address the proxy forwards to.
	Listen string `yaml:"listen"`
	// TrustedProxies are the addresses, or CIDR ranges, the proxy connects from.  Every
	// other caller is refused, and the client's address is read from X-Forwarded-For only
	// because the proxy sets it.
	TrustedProxies []string `yaml:"trusted_proxies"`
}

// Enabled reports whether the public listener is configured.
func (p Public) Enabled() bool { return p.Listen != "" }

// OIDC lists the identity providers people sign in with.
type OIDC struct {
	Providers []OIDCProvider `yaml:"providers"`
}

// OIDCProvider is an OpenID Connect provider, Google among them.  Who signs in is the
// e-mail address it vouches for, the login the access page names: a person is let in only
// when that address is an owner's or a user's.
type OIDCProvider struct {
	// Name is the provider's part of the callback, /auth/<name>/callback.
	Name string `yaml:"name"`
	// Label is what the sign-in page says, the name when unset.
	Label            string `yaml:"label"`
	Issuer           string `yaml:"issuer"`
	ClientID         string `yaml:"client_id"`
	ClientSecret     string `yaml:"client_secret"`
	ClientSecretFile string `yaml:"client_secret_file"`
	// Scopes are asked for besides openid; email and profile when unset.
	Scopes []string `yaml:"scopes"`
	// AllowedDomains are the domains an address may be of.  With Google, the account has to
	// belong to the organization of that domain too (its hd claim): a personal Google account
	// can be made with any address.
	AllowedDomains []string `yaml:"allowed_domains"`
}

// GoogleIssuer is Google's OpenID Connect issuer.
const GoogleIssuer = "https://accounts.google.com"

type SMTP struct {
	Host     string `yaml:"host"`
	Port     int    `yaml:"port"`
	From     string `yaml:"from"`
	Username string `yaml:"username"`
	Password string `yaml:"password"`
}

type Retention struct {
	KeepChecks int `yaml:"keep_checks"`
	KeepDays   int `yaml:"keep_days"`
}

// ScanLicenses reports whether the scanner reads the packages' licences: unless
// scanner_licenses says false.
func (c *Config) ScanLicenses() bool { return c.ScannerLicenses == nil || *c.ScannerLicenses }
