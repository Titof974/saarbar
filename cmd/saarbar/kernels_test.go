package main

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/config"
	"github.com/canarytech-io/saarbar/internal/kernel"
	"github.com/canarytech-io/saarbar/internal/store"
)

// The kernels' flaws are read for as long as the server watches the advisories: where it is
// told not to, OSV is asked for nothing.
func TestTheKernelsAreReadUnlessTheWatchIsDisabled(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	b, err := db.CreateMachine(store.Unassigned, "web-01", "production", "hash", "sbrm_", "someone")
	if err != nil {
		t.Fatal(err)
	}
	id, err := db.QueueCheck(b.ID, store.TriggerManual)
	if err != nil {
		t.Fatal(err)
	}
	k := store.Package{Ecosystem: "Ubuntu:24.04:LTS", Name: "linux", Version: "6.8.0-124.124"}
	if err := db.CompleteCheck(id, store.Result{Revision: "r", Packages: []store.Package{k}, Kernel: &store.KernelScan{}}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var asked atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		io.WriteString(w, `{"results":[{}]}`)
		cancel()
	}))
	defer ts.Close()
	s := &subsystems{cfg: &config.Config{}, db: db, log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		kernels: &kernel.Lookup{API: ts.URL, HTTP: ts.Client()}}
	s.cfg.Advisories.Disabled = true
	s.readKernels(ctx)
	if n := asked.Load(); n != 0 || ctx.Err() != nil {
		t.Errorf("disabled, OSV is asked %d times, %v", n, ctx.Err())
	}
	s.cfg.Advisories.Disabled = false
	s.readKernels(ctx)
	if n := asked.Load(); n != 1 {
		t.Errorf("enabled, OSV is asked %d times", n)
	}
}
