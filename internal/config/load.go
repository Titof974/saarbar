package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Load reads a configuration file, applies the defaults and validates the result.
// Values of the form ${VAR} are replaced by the environment variable.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	// A boolean whose default is true is set before decoding: the decoder leaves alone a
	// field the file does not mention, while an explicit false overrides it.
	c := Config{NotifyOnFirstCheck: true}
	dec := yaml.NewDecoder(strings.NewReader(os.Expand(string(raw), os.Getenv)))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	c.applyDefaults()
	if err := c.resolveTokens(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := c.validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	c.anchorPaths()
	return &c, nil
}

// anchorPaths makes the work directory and a scanner named by a path absolute, against the
// directory the server starts in.  git and osv-scanner run inside a checkout, where a path
// relative to the start, ./checkouts or ./bin/osv-scanner, no longer leads anywhere.  A
// scanner named alone is looked up on PATH, and stays as it is.
func (c *Config) anchorPaths() {
	c.Workdir = anchored(c.Workdir)
	if strings.ContainsAny(c.ScannerPath, "/"+string(filepath.Separator)) {
		c.ScannerPath = anchored(c.ScannerPath)
	}
}

// anchored is a path made absolute.  That fails only when the directory the server runs in
// cannot be read, and the path is then left as it was given.
func anchored(path string) string {
	if abs, err := filepath.Abs(path); err == nil {
		return abs
	}
	return path
}

// resolveTokens reads each token_file into the token beside it.
func (c *Config) resolveTokens() error {
	if err := resolveTokenFile("auth", &c.Auth.Token, c.Auth.TokenFile); err != nil {
		return err
	}
	if err := resolveTokenFile("github", &c.GitHub.Token, c.GitHub.TokenFile); err != nil {
		return err
	}
	if err := resolveTokenFile("webhooks", &c.Webhooks.Secret, c.Webhooks.SecretFile); err != nil {
		return err
	}
	if err := resolveTokenFile("telegram", &c.Telegram.BotToken, c.Telegram.BotTokenFile); err != nil {
		return err
	}
	if err := resolveTokenFile("dependency_track", &c.DependencyTrack.APIKey, c.DependencyTrack.APIKeyFile); err != nil {
		return err
	}
	e := &c.Articles.Extractor
	if err := resolveTokenFile("articles.extractor", &e.APIKey, e.APIKeyFile); err != nil {
		return err
	}
	if err := resolveTokenFile("embeddings", &c.Embeddings.APIKey, c.Embeddings.APIKeyFile); err != nil {
		return err
	}
	if err := resolveTokenFile("graph", &c.Graph.PostgresURL, c.Graph.PostgresURLFile); err != nil {
		return err
	}
	for i := range c.Auth.OIDC.Providers {
		p := &c.Auth.OIDC.Providers[i]
		if err := resolveTokenFile(fmt.Sprintf("auth.oidc.providers[%d]", i), &p.ClientSecret, p.ClientSecretFile); err != nil {
			return err
		}
	}
	for i := range c.Auth.Integrations {
		in := &c.Auth.Integrations[i]
		if err := resolveTokenFile(fmt.Sprintf("auth.integrations[%d]", i), &in.Token, in.TokenFile); err != nil {
			return err
		}
	}
	if err := resolveTokenFile("secrets", &c.Secrets.Key, c.Secrets.KeyFile); err != nil {
		return err
	}
	if c.Secrets.Key == "" {
		c.Secrets.Key = strings.TrimSpace(os.Getenv(SecretKeyVariable))
	}
	return resolveTokenFile("research", &c.Research.NVDAPIKey, c.Research.NVDAPIKeyFile)
}

// resolveTokenFile reads the named file into the token.  The two are exclusive, so a
// configuration cannot silently prefer one over the other.
func resolveTokenFile(section string, token *string, file string) error {
	if file == "" {
		return nil
	}
	if *token != "" {
		return fmt.Errorf("%s: token and token_file are exclusive", section)
	}
	body, err := os.ReadFile(file)
	if err != nil {
		return fmt.Errorf("%s.token_file: %w", section, err)
	}
	*token = strings.TrimSpace(string(body))
	if *token == "" {
		return fmt.Errorf("%s.token_file %s is empty", section, file)
	}
	return nil
}

func (c *Config) applyDefaults() {
	if c.Listen == "" {
		c.Listen = "127.0.0.1:8080"
	}
	if c.DefaultPeriod == 0 {
		c.DefaultPeriod = 24 * time.Hour
	}
	if c.MaxConcurrentChecks == 0 {
		c.MaxConcurrentChecks = 4
	}
	if c.CheckTimeout == 0 {
		c.CheckTimeout = 20 * time.Minute
	}
	if c.RetryDelay == 0 {
		c.RetryDelay = 5 * time.Minute
	}
	if c.RequestWait == 0 {
		c.RequestWait = 5 * time.Minute
	}
	if c.ScannerPath == "" {
		c.ScannerPath = "osv-scanner"
	}
	if c.Timezone == "" {
		c.Timezone = "UTC"
	}
	if c.SMTP.Port == 0 {
		c.SMTP.Port = 587
	}
	if c.Retention.KeepChecks == 0 {
		c.Retention.KeepChecks = 200
	}
	if c.Retention.KeepDays == 0 {
		c.Retention.KeepDays = 365
	}
	if c.Advisories.Period == 0 {
		c.Advisories.Period = 15 * time.Minute
	}
	if c.Articles.Period == 0 {
		c.Articles.Period = 30 * time.Minute
	}
	if c.Exploitation.Period == 0 {
		c.Exploitation.Period = 6 * time.Hour
	}
	if c.Embeddings.Period == 0 {
		c.Embeddings.Period = 10 * time.Minute
	}
	if c.Threats.HighQuality == 0 {
		c.Threats.HighQuality = 60
	}
	if c.Graph.Backend == "" {
		c.Graph.Backend = "sqlite"
	}
	if c.Graph.Period == 0 {
		c.Graph.Period = 10 * time.Minute
	}
	if c.Research.Searches == nil {
		c.Research.Searches = DefaultResearchSearches
	}
	e := &c.Articles.Extractor
	if e.Model == "" {
		switch e.Kind {
		case ExtractorClaude:
			e.Model = "claude-opus-5-5"
		case ExtractorOllama:
			e.Model = "gpt-oss:20b"
		}
	}
	switch {
	case e.Kind == ExtractorOllama && e.URL == "":
		e.URL = "http://localhost:11434"
	case e.Kind == ExtractorOpenAI && e.URL == "":
		e.URL = "http://localhost:8080/v1"
	}
	if (e.Kind == ExtractorOllama || e.Kind == ExtractorOpenAI) && e.Context == 0 {
		e.Context = DefaultContext
	}
	if e.Kind == ExtractorOpenAI && e.Effort == "" {
		e.Effort = "low"
	}
	if d := &c.DependencyTrack; d.URL != "" {
		if d.Period == 0 {
			d.Period = time.Hour
		}
		if d.Prefix == "" {
			d.Prefix = "dt-"
		}
		if d.Issuer == "" {
			d.Issuer = "Dependency-Track"
		}
	}
	for i := range c.Auth.OIDC.Providers {
		pr := &c.Auth.OIDC.Providers[i]
		if pr.Label == "" {
			pr.Label = pr.Name
		}
		if len(pr.Scopes) == 0 {
			pr.Scopes = []string{"email", "profile"}
		}
	}
}
