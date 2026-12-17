package images

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/registry"
	"github.com/canarytech-io/saarbar/internal/store"
)

func openStore(t *testing.T) *store.Store {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func watchAll(t *testing.T, s *store.Store, name string, srv *httptest.Server) {
	t.Helper()
	if _, err := s.PutImageWatch(store.Unassigned, store.ImageWatch{Repository: name,
		Reference: strings.TrimPrefix(srv.URL, "https://") + "/team/app", Mode: store.WatchAll, Platform: "linux/amd64"}, "alice"); err != nil {
		t.Fatal(err)
	}
}

func watcherOf(t *testing.T, s *store.Store, srv *httptest.Server) *Watcher {
	return &Watcher{Store: s, Registry: &registry.Client{HTTP: srv.Client()}, Dir: t.TempDir(),
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

// A registry that lists no tags, rather than an empty list of them, leaves the watch's
// branches as they were, with what was recorded against them, and the watch says why.
func TestAListingWithoutTagsKeepsTheBranches(t *testing.T) {
	var null atomic.Bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if null.Load() {
			io.WriteString(w, `{"name":"team/app","tags":null}`)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"name": "team/app", "tags": []string{"1.0", "1.1"}})
	}))
	t.Cleanup(srv.Close)
	s := openStore(t)
	watchAll(t, s, "app", srv)
	w := watcherOf(t, s, srv)
	if err := w.ListAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	before, err := s.FindBranch("app", "1.1")
	if err != nil {
		t.Fatal(err)
	}

	null.Store(true)
	if err := w.ListAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	watch := mustWatch(t, s)
	if !slices.Equal(watch.Branches, []string{"1.0", "1.1"}) || !strings.Contains(watch.ListError, "no list of tags") {
		t.Errorf("watch = %+v", watch)
	}
	if after, err := s.FindBranch("app", "1.1"); err != nil || after.ID != before.ID {
		t.Errorf("1.1 = %+v, %v, want the branch it was", after, err)
	}
}

// A reading made of the watch as it was before a change, as the periodic one is while the
// watch is changed, is dropped without an error: the change reads the tags itself.
func TestAReadingOfAWatchChangedSinceChangesNothing(t *testing.T) {
	srv, _ := registryOf(t)
	w, _ := watching(t, srv, 0)
	stale := mustWatch(t, w.Store)
	stale.Mode, stale.Pattern = store.WatchPattern, `^1\.`
	added, removed, err := w.List(context.Background(), stale)
	if err != nil || added != nil || removed != nil {
		t.Errorf("list = %v, %v, %v", added, removed, err)
	}
	if watch := mustWatch(t, w.Store); !slices.Equal(watch.Branches, []string{"1.0", "1.1", "latest"}) {
		t.Errorf("branches = %v, want those of every tag", watch.Branches)
	}
}

// A registry that does not answer is given up on after ListTimeout, and the watches read
// after it are read all the same.
func TestASlowRegistryHoldsUpNoOtherWatch(t *testing.T) {
	slow := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	t.Cleanup(slow.Close)
	fast, _ := registryOf(t)
	s := openStore(t)
	watchAll(t, s, "a-slow", slow)
	watchAll(t, s, "b-fast", fast)
	// httptest's servers share one certificate, which either's client trusts.
	w := watcherOf(t, s, fast)
	w.ListTimeout = 200 * time.Millisecond

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := w.ListAll(ctx); err != nil {
		t.Fatal(err)
	}
	if watch, _ := s.ImageWatchNamed("a-slow"); !strings.Contains(watch.ListError, "deadline") {
		t.Errorf("the slow watch = %+v", watch)
	}
	if watch, _ := s.ImageWatchNamed("b-fast"); len(watch.Branches) != 3 {
		t.Errorf("the fast watch = %+v", watch)
	}
}
