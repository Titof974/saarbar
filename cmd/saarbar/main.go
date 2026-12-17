// Command saarbar periodically checks repositories for vulnerabilities, keeps the history of
// the reports and notifies when new ones appear.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	// The image the server ships in carries no zone database, and a configured zone is
	// checked against one at start.
	_ "time/tzdata"

	"github.com/canarytech-io/saarbar/internal/config"
	"github.com/canarytech-io/saarbar/internal/logging"
	"github.com/canarytech-io/saarbar/internal/mcp"
	"github.com/canarytech-io/saarbar/internal/metrics"
	"github.com/canarytech-io/saarbar/internal/store"
)

func main() {
	var err error
	if len(os.Args) > 1 && os.Args[1] == "mcp" {
		err = mcp.Run(context.Background(), os.Args[2:])
	} else {
		err = run()
	}
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "saarbar:", err)
		os.Exit(1)
	}
}

func run() error {
	configPath := flag.String("config", "/etc/saarbar/config.yaml", "configuration file")
	baseURL := flag.String("base-url", "", "public URL of this server, used in notification links")
	verbose := flag.Bool("v", false, "log at debug level")
	watch := watchFlag()
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(),
			"Usage: saarbar [flags]\n       saarbar mcp  (see saarbar mcp -h)\n\n")
		flag.PrintDefaults()
	}
	flag.Parse()

	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}

	out, err := logging.Open(cfg.Log)
	if err != nil {
		return fmt.Errorf("log: %w", err)
	}
	defer out.Close()
	if err := logging.Banner(out); err != nil {
		return err
	}
	level := slog.LevelInfo
	if *verbose {
		level = slog.LevelDebug
	}
	log := logging.New(out, level)
	// What the store and the graph log, which have no logger of their own, goes here too.
	slog.SetDefault(log)
	if err := os.MkdirAll(cfg.Workdir, 0o755); err != nil {
		return fmt.Errorf("workdir: %w", err)
	}

	db, err := store.Open(cfg.Database)
	if err != nil {
		return fmt.Errorf("database: %w", err)
	}
	defer db.Close()

	s := &subsystems{cfg: cfg, db: db, log: log, counted: metrics.New()}
	scan, err := s.newScanner(*configPath)
	if err != nil {
		return err
	}
	if err := s.buildNotifier(*baseURL); err != nil {
		return err
	}
	s.buildChecks(scan)
	if err := s.buildModels(); err != nil {
		return err
	}
	s.warnWebhooks()
	if err := s.buildAPI(*watch); err != nil {
		return err
	}
	if err := s.buildGraph(); err != nil {
		return err
	}
	defer s.graph.Close()
	s.buildIndexer()
	s.buildAsk()
	s.buildResearch()
	s.buildAccess()
	srv, public, err := s.listeners()
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go reloadOnHUP(ctx, *configPath, out, log)
	wait := startLoops(ctx, s.loops())
	served := s.serve(srv, public)

	// A server that stopped serving, failing to listen among others, stops the rest as a
	// signal does: the scheduler and the watch use the database, which closes on return.
	var failed error
	select {
	case err := <-served:
		if !errors.Is(err, http.ErrServerClosed) {
			failed = err
		}
	case <-ctx.Done():
		log.Info("shutting down")
	}
	stop()

	s.stopListeners(srv, public)
	// Wait for the checks in flight; each is bounded by its own timeout.
	wait()
	return failed
}
