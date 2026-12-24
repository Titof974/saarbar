package main

import (
	"cmp"
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/canarytech-io/saarbar/internal/advisories"
	"github.com/canarytech-io/saarbar/internal/exploitation"
	"github.com/canarytech-io/saarbar/internal/kernel"
)

// loops are the background loops.  Each runs until the context ends; one the configuration
// leaves out returns at once.
func (s *subsystems) loops() []func(context.Context) {
	return []func(context.Context){
		s.sched.Run,
		s.watchAdvisories,
		s.watchExploitation,
		s.readKernels,
		s.watchArticles,
		s.watchImages,
		s.watchTags,
		s.reconcileArticles,
		s.runResearch,
		s.buildThreatGraph,
		s.recorder.Run,
		s.readDependencyTrack,
		s.embedEvidence,
	}
}

func (s *subsystems) watchAdvisories(ctx context.Context) {
	cfg := s.cfg
	if cfg.Advisories.Disabled {
		s.log.Warn("the advisory watch is disabled: advisories are reported at the next check only")
		return
	}
	watch := &advisories.Watcher{
		Store:    s.db,
		Notifier: s.notifier,
		Metrics:  s.counted,
		Index:    cmp.Or(cfg.Advisories.OSVIndex, advisories.DefaultIndex),
		API:      cmp.Or(cfg.Advisories.OSVAPI, advisories.DefaultAPI),
		HTTP:     &http.Client{Timeout: 2 * time.Minute},
		Period:   cfg.Advisories.Period,
		Log:      s.log,
	}
	s.log.Info("watching advisories", "period", cfg.Advisories.Period, "index", watch.Index)
	watch.Run(ctx)
}

func (s *subsystems) watchExploitation(ctx context.Context) {
	cfg := s.cfg
	if cfg.Exploitation.Disabled {
		s.log.Warn("the exploitation watch is disabled: nothing is marked known exploited")
		return
	}
	watch := &exploitation.Watcher{
		Store:    s.db,
		Notifier: s.notifier,
		Metrics:  s.counted,
		KEV:      cmp.Or(cfg.Exploitation.KEV, exploitation.DefaultKEV),
		EPSS:     cmp.Or(cfg.Exploitation.EPSS, exploitation.DefaultEPSS),
		HTTP:     &http.Client{Timeout: 5 * time.Minute},
		Period:   cfg.Exploitation.Period,
		Log:      s.log,
	}
	s.log.Info("watching exploitation", "period", cfg.Exploitation.Period, "kev", watch.KEV, "epss", watch.EPSS)
	watch.Run(ctx)
}

// readKernels reads every flaw of the kernels the checks leave out of their scan.  It asks OSV
// for thousands of advisories, as the watch of them does, and is disabled with it.
func (s *subsystems) readKernels(ctx context.Context) {
	if s.cfg.Advisories.Disabled {
		return
	}
	(&kernel.Reader{Store: s.db, Lookup: s.kernels, Log: s.log, Pause: time.Second}).Run(ctx)
}

func (s *subsystems) watchImages(ctx context.Context) {
	s.log.Info("watching images", "period", s.images.Period)
	s.images.Run(ctx)
}

func (s *subsystems) watchTags(ctx context.Context) {
	s.log.Info("watching repositories' tags", "period", s.tags.Period)
	s.tags.Run(ctx)
}

func (s *subsystems) watchArticles(ctx context.Context) {
	if s.articleWatch == nil {
		return
	}
	s.log.Info("watching articles, as the settings page keeps them", "extractor", s.articleWatch.Extractor.Name())
	s.articleWatch.Run(ctx)
}

// reconcileArticles matches, on a period, the inventories a failed or interrupted matching
// left behind against the articles already read, and on the first start all of them.
func (s *subsystems) reconcileArticles(ctx context.Context) {
	r := s.cfg.Articles.Retrospective
	s.log.Info("reconciling the inventories with the articles read", "on_startup", r.OnStartup(),
		"batch_size", s.matcher.BatchSize)
	s.matcher.Run(ctx)
}

func (s *subsystems) runResearch(ctx context.Context) {
	if s.runner != nil {
		s.runner.Run(ctx)
	}
}

func (s *subsystems) buildThreatGraph(ctx context.Context) {
	s.log.Info("building the threat graph", "backend", s.cfg.Graph.Backend, "period", s.cfg.Graph.Period)
	s.builder.Run(ctx)
}

func (s *subsystems) readDependencyTrack(ctx context.Context) {
	if s.dtrack == nil {
		return
	}
	d := s.cfg.DependencyTrack
	s.log.Info("reading Dependency-Track", "url", d.URL, "period", d.Period, "prefix", d.Prefix, "tags", d.Tags)
	s.dtrack.Run(ctx)
}

func (s *subsystems) embedEvidence(ctx context.Context) {
	s.log.Info("embedding articles and threats", "model", s.indexer.Provider.Info().Model, "period", s.indexer.Period)
	s.indexer.Run(ctx)
}

// startLoops runs each loop in a goroutine of its own, and returns what waits for them all.
func startLoops(ctx context.Context, loops []func(context.Context)) (wait func()) {
	var running sync.WaitGroup
	for _, loop := range loops {
		running.Go(func() { loop(ctx) })
	}
	return running.Wait
}

// serve starts the listeners, and returns what each says when it stops.
func (s *subsystems) serve(srv, public *http.Server) <-chan error {
	cfg := s.cfg
	served := make(chan error, 2)
	go func() {
		s.log.Info("listening", "addr", cfg.Listen, "tls", cfg.TLS.Enabled())
		if cfg.TLS.Enabled() {
			served <- srv.ListenAndServeTLS(cfg.TLS.Certificate, cfg.TLS.Key)
			return
		}
		served <- srv.ListenAndServe()
	}()
	if public != nil {
		// The proxy terminates TLS, and reaches this over the private network.
		go func() {
			s.log.Info("listening for the proxy", "addr", cfg.Public.Listen, "url", cfg.Public.URL,
				"proxies", cfg.Public.TrustedProxies)
			served <- public.ListenAndServe()
		}()
	}
	return served
}

// stopListeners lets the requests under way finish, for ten seconds at most.
func (s *subsystems) stopListeners(srv, public *http.Server) {
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdown); err != nil {
		s.log.Error("shutting down the server", "err", err)
	}
	if public != nil {
		if err := public.Shutdown(shutdown); err != nil {
			s.log.Error("shutting down the public listener", "err", err)
		}
	}
}
