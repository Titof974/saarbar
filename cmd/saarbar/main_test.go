package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/articles"
	"github.com/canarytech-io/saarbar/internal/config"
	"github.com/canarytech-io/saarbar/internal/metrics"
	"github.com/canarytech-io/saarbar/internal/notify"
	"github.com/canarytech-io/saarbar/internal/store"
)

// runAsServer has the test binary stand in for the server, so a test can start it, signal it
// and read what it exits with, as a deployment does.
const runAsServer = "SAARBAR_TEST_RUN_MAIN"

func TestMain(m *testing.M) {
	if os.Getenv(runAsServer) != "" {
		os.Args = append(os.Args[:1], strings.Fields(os.Getenv(runAsServer))...)
		main()
		return
	}
	os.Exit(m.Run())
}

// fakeScanner writes the scanner a server asks for its version when it starts.
func fakeScanner(t *testing.T, version string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "osv-scanner")
	script := fmt.Sprintf("#!/bin/sh\necho 'osv-scanner version: %s'\n", version)
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

// freeAddress is a loopback address nothing listens on.
func freeAddress(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func writeConfig(t *testing.T, extra string) string {
	t.Helper()
	dir := t.TempDir()
	address := freeAddress(t)
	body := fmt.Sprintf(`listen: %s
database: %s
workdir: %s
log: %s
scanner_path: %s
default_period: 87600h
advisories:
  disabled: true
exploitation:
  disabled: true
%s`, address, filepath.Join(dir, "saarbar.db"), filepath.Join(dir, "checkouts"), filepath.Join(dir, "saarbar.log"),
		fakeScanner(t, "2.5.1"), extra)
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// server starts the binary on a configuration, and waits for it to answer.
type server struct {
	cmd     *exec.Cmd
	logPath string
	base    string
}

func start(t *testing.T, configPath string) *server {
	t.Helper()
	cfg, err := config.Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), runAsServer+"=-config "+configPath)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill() })
	s := &server{cmd: cmd, logPath: cfg.Log, base: "http://" + cfg.Listen}
	for range 200 {
		if res, err := http.Get(s.base + "/healthz"); err == nil {
			res.Body.Close()
			return s
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("the server did not answer:\n%s", s.log(t))
	return nil
}

// log is what the server has logged so far.
func (s *server) log(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(s.logPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return string(raw)
}

func (s *server) get(t *testing.T, path string) (int, []byte) {
	t.Helper()
	res, err := http.Get(s.base + path)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	return res.StatusCode, body
}

// stops signals the server and has it exit cleanly within a bound.
func (s *server) stops(t *testing.T, signal syscall.Signal) {
	t.Helper()
	if err := s.cmd.Process.Signal(signal); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("the server exited with %v:\n%s", err, s.log(t))
		}
	case <-time.After(30 * time.Second):
		t.Fatalf("the server did not stop:\n%s", s.log(t))
	}
}

func TestTheServerStartsServesAndStops(t *testing.T) {
	s := start(t, writeConfig(t, ""))

	status, body := s.get(t, "/healthz")
	if status != http.StatusOK || !strings.Contains(string(body), `"status": "ok"`) {
		t.Errorf("healthz = %d: %s", status, body)
	}
	// With no token, the server lets a loopback caller in as an owner.
	status, body = s.get(t, "/v1/me")
	var me struct {
		Admin bool `json:"admin"`
	}
	if err := json.Unmarshal(body, &me); status != http.StatusOK || err != nil || !me.Admin {
		t.Errorf("me = %d: %s", status, body)
	}
	status, body = s.get(t, "/metrics")
	if status != http.StatusOK || !strings.Contains(string(body), "saarbar_build_info") {
		t.Errorf("metrics = %d: %s", status, body)
	}
	if status, body = s.get(t, "/dashboard"); status != http.StatusOK || !strings.Contains(string(body), "all repositories") {
		t.Errorf("dashboard = %d", status)
	}
	if status, _ = s.get(t, "/static/app.css"); status != http.StatusOK {
		t.Errorf("a static file = %d", status)
	}
	// The graph is built whatever else is configured, and its page reads it.
	if status, _ = s.get(t, "/graph"); status != http.StatusOK {
		t.Errorf("graph = %d", status)
	}

	s.stops(t, syscall.SIGTERM)
	logged := s.log(t)
	for _, want := range []string{"msg=starting", "scanner=2.5.1", `msg="shutting down"`,
		"the advisory watch is disabled", "the exploitation watch is disabled",
		"building the threat graph", "listening"} {
		if !strings.Contains(logged, want) {
			t.Errorf("the log lacks %q:\n%s", want, logged)
		}
	}
}

// Every loop the server starts is one it waits for, so optional ones that are configured
// start and stop with the rest.
func TestTheOptionalLoopsStartAndStop(t *testing.T) {
	s := start(t, writeConfig(t, `articles:
  period: 8760h
  sources:
    - {name: closed, url: "http://127.0.0.1:9/feed.xml"}
  extractor:
    kind: ollama
    model: test-model
    url: http://127.0.0.1:9
embeddings:
  url: http://127.0.0.1:9/v1
  model: test-embedding
  period: 8760h
dependency_track:
  url: http://127.0.0.1:9
  api_key: test-key
  period: 8760h
research:
  nvd_disabled: true
  searches:
    - {name: closed, url: "http://127.0.0.1:9/?q={query}&d={days}", query: "{name}"}
`))
	for path, want := range map[string]int{"/v1/connectors": http.StatusOK, "/v1/research": http.StatusOK} {
		if status, body := s.get(t, path); status != want {
			t.Errorf("%s = %d: %s", path, status, body)
		}
	}
	s.stops(t, syscall.SIGTERM)
	logged := s.log(t)
	for _, want := range []string{"watching articles", "embedding articles and threats", "reading Dependency-Track"} {
		if !strings.Contains(logged, want) {
			t.Errorf("the log lacks %q:\n%s", want, logged)
		}
	}
}

// A listener that cannot start stops everything else, as a signal does.
func TestAListenerThatCannotBindStopsTheServer(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	path := writeConfig(t, "")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var kept []string
	for line := range strings.Lines(string(raw)) {
		if !strings.HasPrefix(line, "listen:") {
			kept = append(kept, line)
		}
	}
	kept = append(kept, "listen: "+l.Addr().String()+"\n")
	if err := os.WriteFile(path, []byte(strings.Join(kept, "")), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), runAsServer+"=-config "+path)
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 || !strings.Contains(string(out), "address already in use") {
		t.Errorf("exit = %v: %s", err, out)
	}
}

func TestAHangupReopensTheLogAndChangesNothing(t *testing.T) {
	path := writeConfig(t, "")
	s := start(t, path)
	if err := s.cmd.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	waitForLog(t, s, "configuration reloaded")

	// A file that no longer loads is reported, and the server goes on as it was.
	if err := os.WriteFile(path, []byte("listen: [not an address\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.cmd.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	waitForLog(t, s, "reloading the configuration")
	if status, _ := s.get(t, "/healthz"); status != http.StatusOK {
		t.Errorf("healthz = %d after a bad reload", status)
	}
	s.stops(t, syscall.SIGTERM)
}

func waitForLog(t *testing.T, s *server, text string) {
	t.Helper()
	for range 200 {
		if strings.Contains(s.log(t), text) {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("the log never said %q:\n%s", text, s.log(t))
}

func TestTheServerRefusesToStart(t *testing.T) {
	for name, c := range map[string]struct {
		config func(t *testing.T) string
		says   string
	}{
		"a configuration that is not there": {func(t *testing.T) string { return filepath.Join(t.TempDir(), "absent.yaml") }, "absent.yaml"},
		"an unknown key":                    {func(t *testing.T) string { return writeConfig(t, "no_such_key: 1\n") }, "no_such_key"},
		"a scanner that is not there": {func(t *testing.T) string {
			path := writeConfig(t, "")
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var kept []string
			for line := range strings.Lines(string(raw)) {
				if !strings.HasPrefix(line, "scanner_path:") {
					kept = append(kept, line)
				}
			}
			kept = append(kept, "scanner_path: /nonexistent/osv-scanner\n")
			if err := os.WriteFile(path, []byte(strings.Join(kept, "")), 0o600); err != nil {
				t.Fatal(err)
			}
			return path
		}, "osv-scanner"},
	} {
		t.Run(name, func(t *testing.T) {
			cmd := exec.Command(os.Args[0])
			cmd.Env = append(os.Environ(), runAsServer+"=-config "+c.config(t))
			out, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 1 {
				t.Errorf("exit = %v: %s", err, out)
			}
			if !strings.Contains(string(out), c.says) || !strings.Contains(string(out), "saarbar:") {
				t.Errorf("said %s, want it to name %q", out, c.says)
			}
		})
	}
}

func TestHelpIsNoFailure(t *testing.T) {
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), runAsServer+"=-h")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Errorf("-h = %v: %s", err, out)
	}
	if !strings.Contains(string(out), "Usage: saarbar [flags]") {
		t.Errorf("-h said %s", out)
	}
}

func TestNotificationPolicyDefaults(t *testing.T) {
	p, err := notificationPolicy(&config.Config{Timezone: "UTC"})
	if err != nil {
		t.Fatal(err)
	}
	want := notify.DefaultPolicy()
	if p.Routes["HIGH"] != want.Routes["HIGH"] || p.Precautionary != want.Precautionary || p.EscalateAfter != want.EscalateAfter {
		t.Errorf("policy = %+v, want the defaults %+v", p, want)
	}
	if p.Location == nil || p.Location.String() != "UTC" {
		t.Errorf("location = %v", p.Location)
	}
}

func TestNotificationPolicyFromTheConfiguration(t *testing.T) {
	no, escalate := false, 2*time.Hour
	cfg := &config.Config{Timezone: "Europe/Paris"}
	cfg.Notifications.Policy = map[string]string{"HIGH": "digest"}
	cfg.Notifications.Precautionary = &no
	cfg.Notifications.EscalateAfter = &escalate
	cfg.Notifications.DigestAt = "07:30"
	cfg.Threats.HighQuality = 70
	p, err := notificationPolicy(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if p.Routes["HIGH"] != "digest" || p.Precautionary || p.EscalateAfter != escalate ||
		p.HighQuality != 70 || p.Location.String() != "Europe/Paris" {
		t.Errorf("policy = %+v", p)
	}
	if p.DigestAt != 7*time.Hour+30*time.Minute {
		t.Errorf("digest at = %v", p.DigestAt)
	}
}

func TestNotificationPolicyRefuses(t *testing.T) {
	for name, mutate := range map[string]func(*config.Config){
		"a route":      func(c *config.Config) { c.Notifications.Policy = map[string]string{"HIGH": "shout"} },
		"a digest day": func(c *config.Config) { c.Notifications.DigestAt = "half past nine" },
		"a zone":       func(c *config.Config) { c.Timezone = "Mars/Olympus" },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := &config.Config{Timezone: "UTC"}
			mutate(cfg)
			if _, err := notificationPolicy(cfg); err == nil {
				t.Errorf("accepted %+v", cfg.Notifications)
			}
		})
	}
}

func TestArticleWatchTakesTheExtractorConfigured(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	for _, c := range []struct {
		extractor config.Extractor
		want      string
	}{
		{config.Extractor{Kind: config.ExtractorClaude, Model: "claude-test"}, "claude:claude-test"},
		{config.Extractor{Kind: config.ExtractorOllama, Model: "llama", URL: "http://127.0.0.1:1"}, "ollama:llama"},
		{config.Extractor{Kind: config.ExtractorOpenAI, Model: "local", URL: "http://127.0.0.1:1/v1"}, "openai:local"},
		{config.Extractor{}, "none"},
	} {
		db, err := store.Open(filepath.Join(t.TempDir(), "db"))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		cfg := &config.Config{}
		cfg.Articles.Extractor = c.extractor
		cfg.Articles.Period = time.Hour
		cfg.Articles.Budget.Articles = 3
		cfg.Articles.Budget.Tokens = 500
		cfg.Articles.Sources = []config.Source{{Name: "a", URL: "https://news.example.com/a.xml"},
			{Name: "b", URL: "https://news.example.com/b.xml"}}
		// The configuration's model becomes the settings' on the first start, which the
		// watch then reads with.
		s := &subsystems{cfg: cfg, db: db, log: log, counted: metrics.New()}
		if err := s.buildModels(); err != nil {
			t.Fatal(err)
		}
		w := newArticleWatch(cfg, db, &notify.Notifier{Store: db, Log: log}, metrics.New(), log, s.models.Reader())
		if got := w.Extractor.Name(); got != c.want {
			t.Errorf("extractor = %q, want %q", got, c.want)
		}
		if len(w.Sources) != 2 || w.Sources[1] != (articles.Source{Name: "b", URL: "https://news.example.com/b.xml"}) {
			t.Errorf("sources = %+v", w.Sources)
		}
		if w.Period != time.Hour || w.Budget.Articles != 3 || w.Budget.Tokens != 500 {
			t.Errorf("watch = %+v", w)
		}
		if w.Prefilter {
			t.Error("the prefilter is on though not turned on")
		}
	}
}

func TestTheModelsTakeTheSecretKey(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	db, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	cfg := &config.Config{}
	cfg.Articles.Extractor = config.Extractor{Kind: config.ExtractorClaude, Model: "claude-test", APIKey: "test-key-8888-not-a-real-key"}
	// 32 bytes of 0x07, a key made for the tests.
	cfg.Secrets.Key = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc="
	s := &subsystems{cfg: cfg, db: db, log: log, counted: metrics.New()}
	if err := s.buildModels(); err != nil {
		t.Fatal(err)
	}
	settings, err := s.models.Settings()
	if err != nil || !settings.Encryption || len(settings.Providers) != 1 || settings.Providers[0].Key != "sealed" {
		t.Errorf("settings = %+v, %v; want the configuration's key sealed", settings, err)
	}
	// Changed in the configuration afterwards, the model is drift: the settings apply, and
	// the start says so.
	var logged bytes.Buffer
	cfg.Articles.Extractor.Model = "claude-other"
	again := &subsystems{cfg: cfg, db: db, log: slog.New(slog.NewTextHandler(&logged, nil)), counted: metrics.New()}
	if err := again.buildModels(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logged.String(), "level=WARN") || !strings.Contains(logged.String(), "claude-other") ||
		again.models.Reader().Name() != "claude:claude-test" {
		t.Errorf("drift: reader %s, logged %s", again.models.Reader().Name(), logged.String())
	}
	closed, err := store.Open(filepath.Join(t.TempDir(), "closed"))
	if err != nil {
		t.Fatal(err)
	}
	closed.Close()
	if err := (&subsystems{cfg: cfg, db: closed, log: log, counted: metrics.New()}).buildModels(); err == nil {
		t.Error("the models were built from a database that does not answer")
	}
	cfg.Secrets.Key = "not a key"
	bad := &subsystems{cfg: cfg, db: db, log: log, counted: metrics.New()}
	if err := bad.buildModels(); err == nil {
		t.Error("a secret key that does not parse was taken")
	}
}

func TestPublicOf(t *testing.T) {
	cfg := &config.Config{}
	cfg.Public.URL = "https://saarbar.example.com"
	cfg.Public.TrustedProxies = []string{"192.0.2.1", "198.51.100.0/24"}
	cfg.Auth.OIDC.Providers = []config.OIDCProvider{
		{Name: "google", Label: "Google", Issuer: config.GoogleIssuer, ClientID: "id", ClientSecret: "test-secret",
			AllowedDomains: []string{"example.com"}, Scopes: []string{"email"}},
		{Name: "okta", Label: "Okta", Issuer: "https://issuer.example.com", ClientID: "id", ClientSecret: "test-secret",
			AllowedDomains: []string{"example.com"}},
	}
	p, err := publicOf(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if p.URL.String() != "https://saarbar.example.com" {
		t.Errorf("url = %s", p.URL)
	}
	if len(p.Proxies) != 2 || p.Proxies[0].String() != "192.0.2.1/32" || p.Proxies[1].String() != "198.51.100.0/24" {
		t.Errorf("proxies = %v", p.Proxies)
	}
	if len(p.Providers) != 2 || !p.Providers[0].HostedDomain || p.Providers[1].HostedDomain {
		t.Errorf("providers = %+v", p.Providers)
	}
	if got := p.Providers[1]; got.Name != "okta" || got.Label != "Okta" || got.ClientSecret != "test-secret" ||
		len(got.Domains) != 1 {
		t.Errorf("provider = %+v", got)
	}
}

func TestPublicOfRefuses(t *testing.T) {
	cfg := &config.Config{}
	cfg.Public.URL = "https://saarbar.example.com"
	cfg.Public.TrustedProxies = []string{"not an address"}
	if _, err := publicOf(cfg); err == nil {
		t.Error("accepted a proxy that is no address")
	}
	cfg.Public.URL, cfg.Public.TrustedProxies = "http://[bad", nil
	if _, err := publicOf(cfg); err == nil {
		t.Error("accepted an address that does not parse")
	}
}
