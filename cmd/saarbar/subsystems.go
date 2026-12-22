package main

import (
	"cmp"
	"context"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/canarytech-io/saarbar/claude"
	"github.com/canarytech-io/saarbar/internal/advisories"
	"github.com/canarytech-io/saarbar/internal/articles"
	"github.com/canarytech-io/saarbar/internal/checker"
	"github.com/canarytech-io/saarbar/internal/config"
	"github.com/canarytech-io/saarbar/internal/dependencytrack"
	"github.com/canarytech-io/saarbar/internal/embed"
	"github.com/canarytech-io/saarbar/internal/fetch"
	"github.com/canarytech-io/saarbar/internal/gitaccess"
	"github.com/canarytech-io/saarbar/internal/github"
	"github.com/canarytech-io/saarbar/internal/graph"
	"github.com/canarytech-io/saarbar/internal/gravatar"
	"github.com/canarytech-io/saarbar/internal/httpapi"
	"github.com/canarytech-io/saarbar/internal/images"
	"github.com/canarytech-io/saarbar/internal/kernel"
	"github.com/canarytech-io/saarbar/internal/logging"
	"github.com/canarytech-io/saarbar/internal/maturity"
	"github.com/canarytech-io/saarbar/internal/mcp"
	"github.com/canarytech-io/saarbar/internal/metrics"
	"github.com/canarytech-io/saarbar/internal/models"
	"github.com/canarytech-io/saarbar/internal/notify"
	"github.com/canarytech-io/saarbar/internal/quality"
	"github.com/canarytech-io/saarbar/internal/rag"
	"github.com/canarytech-io/saarbar/internal/registry"
	"github.com/canarytech-io/saarbar/internal/research"
	"github.com/canarytech-io/saarbar/internal/scanner"
	"github.com/canarytech-io/saarbar/internal/scheduler"
	"github.com/canarytech-io/saarbar/internal/store"
	"github.com/canarytech-io/saarbar/internal/tagwatch"
	"github.com/canarytech-io/saarbar/internal/webhooks"
)

// subsystems holds what run builds.  Each part is built from those before it, so run calls
// the methods below in the order they are written.
type subsystems struct {
	cfg     *config.Config
	db      *store.Store
	log     *slog.Logger
	counted *metrics.Set

	notifier *notify.Notifier
	channels []notify.Channel
	sched    *scheduler.Scheduler
	// matcher matches the articles read with the inventories, both ways: the checker gives
	// it each inventory stored, the article watch each article read.
	matcher  *articles.Matcher
	api      *httpapi.Server
	recorder *maturity.Recorder
	graph    graph.Store
	builder  *graph.Builder

	// models holds the model each task uses, as the settings page chooses it.
	models *models.Registry
	// repositories opens the keys and credentials of the repositories added by hand, for
	// the checker and the settings page alike.  It gets the secret key once the models
	// have opened it.
	repositories *gitaccess.Keeper
	// webhooks keeps the forges whose deliveries are read and where webhook targets post.
	webhooks *webhooks.Keeper
	// images reads the tags of the images watched and pulls them for their checks, with the
	// logins logins keeps, which get the secret key once the models have opened it.
	images *images.Watcher
	logins *images.Logins
	// tags reads the tags of the git repositories watched, as their checks clone them.
	tags *tagwatch.Watcher
	// kernels reads the advisories of the kernels the checks leave out of their scan.
	kernels *kernel.Lookup

	// What the configuration may leave out, nil when it does.
	dtrack       *dependencytrack.Connector
	articleWatch *articles.Watcher
	indexer      *embed.Indexer
	runner       *research.Runner
}

// newScanner prepares the scanner and says the server is starting, naming the version the
// scanner reports, so that a scanner that cannot run stops the start.
func (s *subsystems) newScanner(configPath string) (*scanner.Scanner, error) {
	scan := scanner.New(s.cfg.ScannerPath)
	emptyConfig, err := scanner.WriteEmptyConfig(s.cfg.Workdir)
	if err != nil {
		return nil, fmt.Errorf("scanner configuration: %w", err)
	}
	scan.EmptyConfig = emptyConfig
	scan.Licenses = s.cfg.ScanLicenses()
	version, err := scan.Version(context.Background())
	if err != nil {
		return nil, fmt.Errorf("osv-scanner: %w", err)
	}
	start := []any{"config", configPath, "database", s.cfg.Database,
		"log", s.cfg.Log, "scanner", version}
	// Set by the deployment that knows which image it started, and absent outside a
	// container.
	if digest := os.Getenv("SAARBAR_IMAGE_DIGEST"); digest != "" {
		start = append(start, "image", digest)
	}
	s.log.Info("starting", start...)
	return scan, nil
}

// buildNotifier builds the notifier with a transport per medium.
func (s *subsystems) buildNotifier(baseURL string) error {
	cfg, log := s.cfg, s.log
	email := notify.NewEmail(cfg.SMTP)
	if !email.Configured() {
		log.Warn("smtp is not configured, e-mail notifications will fail")
	}
	if baseURL == "" {
		log.Warn("-base-url is not given, notifications will carry no link to the dashboard")
	}
	// The settings page's webhooks apply once saved; config.yaml's until then.
	s.webhooks = &webhooks.Keeper{Store: s.db, Hosts: cfg.Webhooks.Hosts, Secret: cfg.Webhooks.Secret}
	hook := notify.NewWebhook(cfg.Webhooks.Hosts, cfg.Webhooks.Secret)
	hook.Current = s.webhooks.Outgoing
	s.notifier = &notify.Notifier{
		Store:   s.db,
		Metrics: s.counted,
		Transports: map[string]notify.Transport{
			store.MediumEmail:      email,
			store.MediumGoogleChat: notify.NewGoogleChat(),
			store.MediumWebhook:    hook,
		},
		BaseURL: baseURL,
		Log:     log,
	}
	s.channels = []notify.Channel{notify.Slack, notify.Teams, notify.Discord}
	if cfg.Telegram.BotToken != "" {
		s.channels = append(s.channels, notify.TelegramChannel(cfg.Telegram.BotToken))
	}
	for _, c := range s.channels {
		s.notifier.Transports[c.Medium] = notify.NewChannelTransport(c)
	}
	if !cfg.Notifications.Immediate {
		policy, err := notificationPolicy(cfg)
		if err != nil {
			return err
		}
		s.notifier.Policy = &policy
		log.Info("notifying by maturity", "routes", policy.Routes, "precautionary", policy.Precautionary,
			"digest_at", policy.DigestAt, "escalate_after", policy.EscalateAfter)
	}
	return nil
}

// warnWebhooks says as the server starts what of the webhooks has no effect.  Once the
// settings page saved where the targets post, its settings apply in place of config.yaml's,
// and an edit of the file would otherwise go unseen; a forge whose deliveries are read but
// that was given no host, as a Gitea kept before forges had hosts, acts on none.  It reads
// the secrets, so it runs once the secret key is known.
func (s *subsystems) warnWebhooks() {
	overridden, hosts, err := s.webhooks.Overridden()
	switch {
	case err != nil:
		s.log.Error("reading the outgoing webhook settings", "err", err)
	case overridden:
		s.log.Warn("config.yaml's webhooks are not read: the settings page saved its own, which apply; "+
			"change them there", "config_hosts", s.cfg.Webhooks.Hosts, "settings_hosts", hosts)
	}
	overview, err := s.webhooks.Overview()
	if err != nil {
		s.log.Error("reading the incoming webhook settings", "err", err)
		return
	}
	for _, f := range overview.Forges {
		if f.Idle() {
			s.log.Warn("a forge's webhook acts on no repository until the settings page names the hosts of its "+
				"repositories", "forge", f.Name)
		}
	}
}

// buildChecks builds the checker, the scheduler that runs it, and the Dependency-Track
// connector, which queues its checks through the scheduler.
func (s *subsystems) buildChecks(scan *scanner.Scanner) {
	cfg := s.cfg
	s.repositories = &gitaccess.Keeper{Store: s.db}
	s.buildImages()
	s.tags = &tagwatch.Watcher{Store: s.db, GitHubToken: cfg.GitHub.Token, Access: s.repositories,
		Period: tagwatch.DefaultPeriod, Workdir: cfg.Workdir, Log: s.log}
	s.matcher = newMatcher(cfg, s.db, s.notifier, s.counted, s.log)
	s.kernels = &kernel.Lookup{Exploited: s.db.ExploitedKernelCVEs,
		API: cmp.Or(cfg.Advisories.OSVAPI, advisories.DefaultAPI), HTTP: &http.Client{Timeout: time.Minute}}
	check := &checker.Checker{
		Store:                  s.db,
		Scanner:                scan,
		Notifier:               s.notifier,
		Workdir:                cfg.Workdir,
		GitHubToken:            cfg.GitHub.Token,
		Access:                 s.repositories,
		Timeout:                cfg.CheckTimeout,
		NotifyOnFirstCheck:     cfg.NotifyOnFirstCheck,
		Log:                    s.log,
		Metrics:                s.counted,
		VEXIssuers:             cfg.VEX.Issuers,
		UntrustedRepositoryVEX: cfg.VEX.RepositoryUntrusted(),
		Inventoried:            s.matcher,
		Images:                 s.images,
		Kernels:                s.kernels,
	}
	s.sched = scheduler.New(s.db, check, cfg.DefaultPeriod, cfg.MaxConcurrentChecks, s.log)
	s.sched.RetryDelay = cfg.RetryDelay
	s.sched.Retention.KeepChecks = cfg.Retention.KeepChecks
	s.sched.Retention.KeepDays = cfg.Retention.KeepDays
	if d := cfg.DependencyTrack; d.URL != "" {
		s.dtrack = &dependencytrack.Connector{Client: dependencytrack.NewClient(d.URL, d.APIKey), Store: s.db, Checks: s.sched,
			Prefix: d.Prefix, Issuer: d.Issuer, Tags: d.Tags, Period: d.Period, Log: s.log, Metrics: s.counted}
	}
}

// buildImages builds the image watch: the registry client, reading each registry with the
// login the settings keep for it, and the watcher, which keeps the images it pulls beside
// the checkouts, as many as images.max_disk_gib holds.  A checkout's directory is its repository's name, which no git host lets
// hold a +, so the images' directory is no repository's.
func (s *subsystems) buildImages() {
	client := &registry.Client{Inside: s.cfg.Images.InsideRegistries}
	s.logins = &images.Logins{Store: s.db, Check: client.Check, OnChange: client.Forget}
	client.Login = s.logins.Login
	s.images = &images.Watcher{Store: s.db, Registry: client, Period: images.DefaultPeriod,
		Dir: filepath.Join(s.cfg.Workdir, "+images"), MaxDisk: s.cfg.Images.MaxDisk(), Log: s.log}
}

// webAssets says where the web assets are read from: the executable, or the directory
// -watch names, and what identifies the build the pages are served from.
func webAssets(watch string, log *slog.Logger) (fs.FS, func() (string, error), error) {
	executable, err := httpapi.ExecutableBuild()
	if err != nil {
		return nil, nil, fmt.Errorf("build identity: %w", err)
	}
	if watch == "" {
		return nil, func() (string, error) { return executable, nil }, nil
	}
	if info, err := os.Stat(watch); err != nil || !info.IsDir() {
		return nil, nil, fmt.Errorf("-watch %s: not a directory", watch)
	}
	assets := os.DirFS(watch)
	log.Info("serving the web assets from disk", "dir", watch)
	return assets, httpapi.WatchedBuild(executable, assets), nil
}

// buildAPI builds the server, the article watch and the maturity recorder it reports on.
func (s *subsystems) buildAPI(watch string) error {
	cfg := s.cfg
	assets, build, err := webAssets(watch, s.log)
	if err != nil {
		return err
	}
	s.api = &httpapi.Server{
		Store:           s.db,
		Quality:         &quality.Cache{Store: s.db},
		Trigger:         s.sched,
		Requester:       s.sched,
		Token:           cfg.Auth.Token,
		RequestToken:    cfg.Auth.RequestToken,
		MetricsToken:    cfg.Auth.MetricsToken,
		PublicReport:    cfg.Articles.PublicReport,
		Webhooks:        s.webhooks,
		Channels:        s.channels,
		Notifier:        s.notifier,
		DependencyTrack: s.dtrack,
		Metrics:         s.counted,
		Gravatar:        gravatar.New(nil),
		DefaultPeriod:   cfg.DefaultPeriod,
		RetryDelay:      cfg.RetryDelay,
		RequestWait:     cfg.RequestWait,
		Workdir:         cfg.Workdir,
		Timezone:        cfg.Timezone,
		MCPTools:        mcp.Tools(),
		MCP:             mcp.Handler,
		Skills:          claude.Skills,
		Models:          s.models,
		Repositories:    s.repositories,
		Images:          s.images,
		Logins:          s.logins,
		Tags:            s.tags,
		Assets:          assets,
		Build:           build,
		Log:             s.log,
	}
	if !cfg.Advisories.Disabled {
		s.api.AdvisoryPeriod = cfg.Advisories.Period
	}
	if !cfg.Exploitation.Disabled {
		s.api.ExploitationPeriod = cfg.Exploitation.Period
	}
	if err := s.buildArticleWatch(); err != nil {
		return err
	}
	s.recorder = &maturity.Recorder{Store: s.db, HighQuality: cfg.Threats.HighQuality, Period: 5 * time.Minute, Log: s.log}
	if s.notifier.Policy != nil {
		s.recorder.Review = s.notifier.Review
	}
	s.api.Maturity, s.api.HighQuality = s.recorder, cfg.Threats.HighQuality
	return nil
}

// buildGraph opens the threat graph and builds what fills it.  The caller closes the graph.
func (s *subsystems) buildGraph() error {
	cfg := s.cfg
	opened, err := graph.Open(context.Background(), cfg.Graph.Backend, cfg.Graph.PostgresURL, s.db.DB())
	if err != nil {
		return err
	}
	s.graph = opened
	s.builder = &graph.Builder{Store: s.db, Graph: s.graph, HighQuality: cfg.Threats.HighQuality,
		Period: cfg.Graph.Period, Log: s.log, Metrics: s.counted}
	s.api.Graph = s.graph
	return nil
}

// buildIndexer builds the embeddings' indexer, which the article watch's grouping of a
// story's reports asks how alike two articles are.  It embeds with the model the settings
// give the task, and waits while they give none.
func (s *subsystems) buildIndexer() {
	indexer := &embed.Indexer{Store: s.db, Period: s.cfg.Embeddings.Period, Log: s.log, Metrics: s.counted,
		Provider: s.models.Embedder()}
	s.indexer = indexer
	s.api.Embeddings = indexer
	if s.articleWatch != nil {
		s.articleWatch.Similar = func(a, b int64) (float64, bool) {
			return indexer.Cosine(embed.KindArticle, strconv.FormatInt(a, 10), strconv.FormatInt(b, 10))
		}
	}
}

// buildAsk builds what answers questions, with the model the settings give the task.
func (s *subsystems) buildAsk() {
	cfg := s.cfg
	if cfg.Ask.Disabled {
		return
	}
	engine := &rag.Engine{Store: s.db, Graph: s.graph, HighQuality: cfg.Threats.HighQuality, Metrics: s.counted, Log: s.log,
		Limits: rag.Limits{RequestsPerHour: cfg.Ask.RequestsPerHour, TokensPerHour: cfg.Ask.TokensPerHour,
			ContextTokens: cfg.Ask.ContextTokens, Candidates: cfg.Ask.Candidates}}
	if engine.Limits.RequestsPerHour == 0 {
		engine.Limits.RequestsPerHour = rag.DefaultLimits.RequestsPerHour
	}
	engine.Semantic, engine.Model = s.indexer, s.models.Answerer()
	s.api.Ask = engine
}

// buildResearch builds the runner of research campaigns, whose finds go through the
// article watch.
func (s *subsystems) buildResearch() {
	cfg := s.cfg
	if s.articleWatch == nil || cfg.Research.Disabled {
		return
	}
	s.runner = &research.Runner{Store: s.db, Watcher: s.articleWatch, Log: s.log, Metrics: s.counted,
		Searches: map[string]research.Search{}}
	client := &http.Client{Timeout: time.Minute}
	if !cfg.Research.NVDDisabled {
		s.runner.Searches["nvd"] = &research.NVD{APIKey: cfg.Research.NVDAPIKey, HTTP: client}
	}
	for _, search := range cfg.Research.Searches {
		s.runner.Searches[search.Name] = &research.RSS{Label: search.Name, Template: search.URL, Query: search.Query, HTTP: client}
	}
	s.api.Research = s.runner
}

// buildAccess gives the server the organization it adds branches from, its owners, and the
// integrations let in by tokens of their own.
func (s *subsystems) buildAccess() {
	cfg := s.cfg
	if cfg.GitHub.Organization != "" {
		s.api.Org = github.Client{Org: cfg.GitHub.Organization, Token: cfg.GitHub.Token}
	}
	s.api.Owners = cfg.Auth.Owners
	for _, in := range cfg.Auth.Integrations {
		s.api.Integrations = append(s.api.Integrations, httpapi.Integration{Name: in.Name, Token: in.Token, Routes: in.Routes,
			Projects: in.Projects})
		s.log.Info("integration", "name", in.Name, "routes", in.Routes)
	}
}

// listeners builds the server's listener and, where one is configured, the public one.
func (s *subsystems) listeners() (srv, public *http.Server, err error) {
	if err := s.api.CheckIntegrations(); err != nil {
		return nil, nil, err
	}
	srv = &http.Server{
		Addr:              s.cfg.Listen,
		Handler:           s.api.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	if s.cfg.Public.Enabled() {
		if s.api.Public, err = publicOf(s.cfg); err != nil {
			return nil, nil, err
		}
		public = &http.Server{
			Addr:              s.cfg.Public.Listen,
			Handler:           s.api.PublicHandler(),
			ReadHeaderTimeout: 10 * time.Second,
		}
	}
	return srv, public, nil
}

// newArticleWatch builds the article watch the configuration describes, reading with the
// model given.
func newArticleWatch(cfg *config.Config, db *store.Store, notifier *notify.Notifier, counted *metrics.Set, log *slog.Logger,
	extractor articles.Extractor) *articles.Watcher {
	w := &articles.Watcher{
		Store:     db,
		Extractor: extractor,
		Prefilter: cfg.Articles.Prefiltered(),
		Notifier:  notifier,
		// The sources are added on the settings page, by the admins, so they are read only
		// outside the server's own network.
		HTTP:   &http.Client{Timeout: 2 * time.Minute, Transport: fetch.Outward()},
		Period: cfg.Articles.Period,
		Budget: articles.Budget{Articles: cfg.Articles.Budget.Articles,
			Tokens: cfg.Articles.Budget.Tokens},
		Log:     log,
		Metrics: counted,
	}
	for _, src := range cfg.Articles.Sources {
		w.Sources = append(w.Sources, articles.Source{Name: src.Name, URL: src.URL})
	}
	// An engine is another saarbar an admin names on the settings page, usually on the same
	// network, as a model's provider is: it is reached there, but at no link-local address.
	w.EngineHTTP = fetch.ServiceClient(2 * time.Minute)
	if cfg.Articles.Browser != "" {
		// The browser service is this deployment's own, on its network: it is reached
		// directly, and refuses the inside itself for what it fetches.  A challenge to wait
		// out and a page to load take longer than a plain request.
		w.Browser = &fetch.Browser{URL: cfg.Articles.Browser, HTTP: &http.Client{Timeout: 3 * time.Minute}}
	}
	return w
}

// reloadOnHUP reopens the log and re-reads the configuration.
// The settings that shape the running server are not reapplied.  Reopening the log is what
// a rotation needs, so the same signal serves a reload and a rotation's post-rotate step.
func reloadOnHUP(ctx context.Context, path string, out *logging.Log, log *slog.Logger) {
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	for {
		select {
		case <-ctx.Done():
			return
		case <-hup:
			// Reopened first, so what follows is written where the rotation left the
			// path rather than to the file it renamed.
			if err := out.Reopen(); err != nil {
				log.Error("reopening the log", "err", err)
			}
			cfg, err := config.Load(path)
			if err != nil {
				log.Error("reloading the configuration", "err", err)
				continue
			}
			log.Info("configuration reloaded", "organization", cfg.GitHub.Organization)
		}
	}
}

// notificationPolicy is the configured notification policy over the defaults.
func notificationPolicy(cfg *config.Config) (notify.Policy, error) {
	p := notify.DefaultPolicy()
	if err := notify.ParseRoutes(&p, cfg.Notifications.Policy); err != nil {
		return p, err
	}
	if cfg.Notifications.Precautionary != nil {
		p.Precautionary = *cfg.Notifications.Precautionary
	}
	at, err := cfg.Notifications.DigestTime()
	if err != nil {
		return p, err
	}
	p.DigestAt = at
	if p.Location, err = time.LoadLocation(cfg.Timezone); err != nil {
		return p, err
	}
	p.HighQuality = cfg.Threats.HighQuality
	if e := cfg.Notifications.EscalateAfter; e != nil {
		p.EscalateAfter = *e
	}
	return p, nil
}
