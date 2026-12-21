package kernel

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/store"
)

// osv answers a kernel's flaws a few to a page, and each advisory, as OSV does.
type osv struct {
	mu       sync.Mutex
	flaws    []flaw
	fixed    map[string]string // by id, the version that fixes it
	severity map[string]string
	fails    map[string]int
	refuse   bool
	read     []string
	now, max int
}

func (o *osv) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	o.mu.Lock()
	if o.refuse {
		o.mu.Unlock()
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	if r.URL.Path == "/v1/querybatch" {
		defer o.mu.Unlock()
		var asked struct {
			Queries []struct {
				Version string `json:"version"`
				Token   string `json:"page_token"`
			} `json:"queries"`
		}
		json.NewDecoder(r.Body).Decode(&asked)
		var from int
		fmt.Sscan(asked.Queries[0].Token, &from)
		to, next := from+70, ""
		if to < len(o.flaws) {
			next = fmt.Sprint(to)
		} else {
			to = len(o.flaws)
		}
		json.NewEncoder(w).Encode(map[string]any{"results": []any{map[string]any{"vulns": o.flaws[from:to], "next_page_token": next}}})
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
	if o.fails[id] > 0 {
		o.fails[id]--
		o.mu.Unlock()
		http.Error(w, "slow down", http.StatusTooManyRequests)
		return
	}
	o.read = append(o.read, id)
	o.now++
	o.max = max(o.max, o.now)
	fixed, severity := o.fixed[id], o.severity[id]
	o.mu.Unlock()
	time.Sleep(time.Millisecond)
	events := `{"introduced":"0"}`
	if fixed != "" {
		events += `,{"fixed":"` + fixed + `"}`
	}
	fmt.Fprintf(w, `{"id":%q,"severity":[{"type":"Ubuntu","score":%q}],"affected":[
		{"package":{"ecosystem":"Ubuntu:22.04:LTS","name":"linux"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"9.9"}]}]},
		{"package":{"ecosystem":"Ubuntu:24.04:LTS","name":"linux"},"ranges":[{"type":"ECOSYSTEM","events":[%s]}]}]}`, id, severity, events)
	o.mu.Lock()
	o.now--
	o.mu.Unlock()
}

// machineWith makes a machine whose last check left the kernels given out of its scan.
func machineWith(t *testing.T, s *store.Store, name string, kernels ...store.Package) store.Branch {
	t.Helper()
	b, err := s.CreateMachine(store.Unassigned, name, "production", "hash-"+name, "sbrm_", "someone")
	if err != nil {
		t.Fatal(err)
	}
	id, err := s.QueueCheck(b.ID, store.TriggerManual)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CompleteCheck(id, store.Result{Revision: "r", Packages: kernels, Kernel: &store.KernelScan{}}); err != nil {
		t.Fatal(err)
	}
	return b
}

func reader(t *testing.T, o *osv) (*Reader, *store.Store) {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	ts := httptest.NewServer(o)
	t.Cleanup(ts.Close)
	return &Reader{Store: s, Lookup: &Lookup{API: ts.URL + "/", HTTP: ts.Client()}, Pause: time.Millisecond,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, s
}

// later makes the last reading of a kernel old enough to be due again.
func later(t *testing.T, s *store.Store, k store.Package, by time.Duration) {
	t.Helper()
	reading, err := s.KernelReadingOf(k)
	if err != nil {
		t.Fatal(err)
	}
	reading.StartedAt = store.Stamp(time.Now().Add(-by))
	if reading.ReadAt != "" {
		reading.ReadAt = reading.StartedAt
	}
	if err := s.PutKernelReading(reading); err != nil {
		t.Fatal(err)
	}
}

// Every flaw of a kernel is counted by whether a later version fixes it, a few advisories
// at a time and once for all that have it; then only what changed is read.
func TestEveryFlawOfAKernelIsRead(t *testing.T) {
	o := &osv{fixed: map[string]string{}, severity: map[string]string{}, fails: map[string]int{"F-3": 2}}
	for i := range 230 {
		id := fmt.Sprint("F-", i)
		o.flaws = append(o.flaws, flaw{ID: id, Modified: "2026-01-01T00:00:00Z"})
		o.severity[id] = "medium"
		if i < 30 {
			o.fixed[id] = "6.8.0-146.146"
			o.severity[id] = "high"
		}
	}
	r, s := reader(t, o)
	k := ubuntu("6.8.0-124.124")
	if err := r.Poll(context.Background()); err != nil || len(o.read) != 0 {
		t.Fatalf("no machine has a kernel, and %d advisories are read, %v", len(o.read), err)
	}
	machineWith(t, s, "web-01", k, store.Package{Ecosystem: k.Ecosystem, Name: "bash", Version: "5.2"})
	machineWith(t, s, "web-02", k)
	if err := r.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	got, err := s.KernelReadingOf(k)
	if err != nil || got.Flaws != 230 || got.Read != 230 || got.Fixable != (store.Counts{High: 30}) ||
		got.Unfixed != (store.Counts{Medium: 200}) || got.ReadAt == "" || got.Error != "" {
		t.Errorf("reading = %+v, %v", got, err)
	}
	if len(o.read) != 230 {
		t.Errorf("%d advisories were read for the two machines, want each once", len(o.read))
	}
	if o.max > atOnce {
		t.Errorf("%d advisories were read at once, %d at most", o.max, atOnce)
	}

	// It holds for a day, whoever else has the same kernel.
	o.read = nil
	machineWith(t, s, "web-03", k)
	if err := r.Poll(context.Background()); err != nil || len(o.read) != 0 {
		t.Errorf("a reading of today is made again: %d advisories, %v", len(o.read), err)
	}
	// Then one modified, which fixes it, and one published are read, and no other.
	o.flaws[100].Modified, o.fixed["F-100"] = "2026-02-01T00:00:00Z", "6.8.0-155.155"
	o.flaws = append(o.flaws, flaw{ID: "F-new", Modified: "2026-02-01T00:00:00Z"})
	o.severity["F-new"] = "critical"
	later(t, s, k, 25*time.Hour)
	if err := r.Poll(context.Background()); err != nil || len(o.read) != 2 {
		t.Errorf("read %v, %v; want the one modified and the one new", o.read, err)
	}
	if got, _ := s.KernelReadingOf(k); got.Fixable != (store.Counts{High: 30, Medium: 1}) || got.Unfixed != (store.Counts{Critical: 1, Medium: 199}) {
		t.Errorf("reading = %+v", got)
	}

	// Another version of the same kernel is counted from the advisories kept.
	o.read = nil
	machineWith(t, s, "web-01-new", ubuntu("6.8.0-150.150"))
	if err := r.Poll(context.Background()); err != nil || len(o.read) != 0 {
		t.Errorf("read %d advisories again, %v", len(o.read), err)
	}
	if got, _ := s.KernelReadingOf(ubuntu("6.8.0-150.150")); got.Fixable != (store.Counts{Medium: 1}) {
		t.Errorf("the later kernel's reading = %+v", got)
	}
}

// A reading that fails says so, keeps what it read and what was known, and is made again
// after a while rather than at once.
func TestAReadingThatFailsGoesOn(t *testing.T) {
	o := &osv{fixed: map[string]string{}, severity: map[string]string{}, fails: map[string]int{"F-150": 4}}
	for i := range 230 {
		o.flaws = append(o.flaws, flaw{ID: fmt.Sprint("F-", i), Modified: "2026-01-01T00:00:00Z"})
	}
	r, s := reader(t, o)
	k := ubuntu("6.8.0-124.124")
	machineWith(t, s, "web-01", k)
	if err := r.Poll(context.Background()); err == nil || !strings.Contains(err.Error(), "429") {
		t.Errorf("err = %v, want OSV's refusal", err)
	}
	got, err := s.KernelReadingOf(k)
	if err != nil || got.Error == "" || got.Read != 100 || got.ReadAt != "" {
		t.Errorf("reading = %+v, %v", got, err)
	}
	o.read = nil
	if err := r.Poll(context.Background()); err != nil || len(o.read) != 0 {
		t.Errorf("read again at once: %d advisories, %v", len(o.read), err)
	}
	later(t, s, k, 6*time.Minute)
	if err := r.Poll(context.Background()); err != nil || len(o.read) != 130 {
		t.Errorf("read %d advisories, %v; want the 130 left", len(o.read), err)
	}
	if got, _ := s.KernelReadingOf(k); got.Error != "" || got.Read != 230 || got.ReadAt == "" {
		t.Errorf("reading = %+v", got)
	}

	// What is known stands while a later reading fails.
	o.refuse = true
	later(t, s, k, 25*time.Hour)
	if err := r.Poll(context.Background()); err == nil {
		t.Error("a list that cannot be read is no error")
	}
	if got, _ := s.KernelReadingOf(k); got.Error == "" || got.ReadAt == "" || got.Unfixed.Unknown != 230 {
		t.Errorf("reading = %+v", got)
	}
}

// A server stopped in the middle of a reading goes on from it as it starts again, and does
// not say that it failed.
func TestAReadingInterruptedIsResumed(t *testing.T) {
	o := &osv{fixed: map[string]string{}, severity: map[string]string{}, fails: map[string]int{}}
	for i := range 230 {
		o.flaws = append(o.flaws, flaw{ID: fmt.Sprint("F-", i), Modified: "2026-01-01T00:00:00Z"})
	}
	r, s := reader(t, o)
	k := ubuntu("6.8.0-124.124")
	machineWith(t, s, "web-01", k)
	ctx, cancel := context.WithCancel(context.Background())
	r.Lookup.HTTP.Transport = stopping{after: 150, stop: cancel, next: r.Lookup.HTTP.Transport, seen: new(int), mu: new(sync.Mutex)}
	if err := r.Poll(ctx); err != context.Canceled {
		t.Errorf("err = %v", err)
	}
	if got, err := s.KernelReadingOf(k); err != nil || got.Error != "" || got.Read != 100 {
		t.Errorf("reading = %+v, %v", got, err)
	}
	time.Sleep(2 * time.Millisecond)
	if err := r.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.KernelReadingOf(k); got.Read != 230 || got.ReadAt == "" {
		t.Errorf("reading = %+v", got)
	}
}

// stopping ends the context once so many requests were made.
type stopping struct {
	after int
	stop  func()
	next  http.RoundTripper
	mu    *sync.Mutex
	seen  *int
}

func (s stopping) RoundTrip(r *http.Request) (*http.Response, error) {
	s.mu.Lock()
	if *s.seen++; *s.seen == s.after {
		s.stop()
	}
	s.mu.Unlock()
	return s.next.RoundTrip(r)
}

// A kernel no machine has any more is forgotten after a while, its advisories with it.
func TestAKernelNoLongerReadIsForgotten(t *testing.T) {
	o := &osv{flaws: []flaw{{ID: "F-1", Modified: "2026-01-01T00:00:00Z"}}}
	r, s := reader(t, o)
	k := ubuntu("6.8.0-124.124")
	b := machineWith(t, s, "web-01", k)
	if err := r.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := s.SetBranchDisabled(b.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := r.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if kept, _ := s.KernelAdvisories(k.Ecosystem, k.Name); len(kept) != 1 {
		t.Errorf("kept %d advisories, just after the machine was disabled", len(kept))
	}
	later(t, s, k, 31*24*time.Hour)
	if err := r.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.KernelReadingOf(k); err != store.ErrNotFound {
		t.Errorf("err = %v, want the reading forgotten", err)
	}
	if kept, _ := s.KernelAdvisories(k.Ecosystem, k.Name); len(kept) != 0 {
		t.Errorf("kept %d advisories of a kernel forgotten", len(kept))
	}
}

// What OSV may answer amiss is the reading's error, never a count; an advisory it lists and
// does not hold any more is a flaw of which nothing is known.
func TestWhatOSVAnswersAmiss(t *testing.T) {
	const listed = `{"results":[{"vulns":[{"id":"F-1","modified":"2026-01-01T00:00:00Z"}]}]}`
	for name, c := range map[string]struct{ list, advisory, want string }{
		"no list at all":       {`<html>`, ``, "parsing the list of flaws"},
		"no answer":            {`{"results":[]}`, ``, "0 lists of flaws"},
		"a list with no end":   {`{"results":[{"vulns":[],"next_page_token":"again"}]}`, ``, "runs past 200 pages"},
		"no advisory":          {listed, `<html>`, "parsing F-1"},
		"an advisory not held": {listed, ``, ""},
	} {
		t.Run(name, func(t *testing.T) {
			r, s := reader(t, &osv{})
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				switch {
				case req.Method == http.MethodPost:
					io.WriteString(w, c.list)
				case c.advisory == "":
					http.NotFound(w, req)
				default:
					io.WriteString(w, c.advisory)
				}
			}))
			defer ts.Close()
			r.Lookup.API = ts.URL
			k := ubuntu("6.8.0-124.124")
			machineWith(t, s, "web-01", k, ubuntu(""))
			err := r.Poll(context.Background())
			got, readErr := s.KernelReadingOf(k)
			if readErr != nil {
				t.Fatal(readErr)
			}
			if c.want == "" {
				if err != nil || got.Unfixed != (store.Counts{Unknown: 1}) || got.ReadAt == "" {
					t.Errorf("reading = %+v, %v", got, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(got.Error, c.want) || got.ReadAt != "" {
				t.Errorf("reading = %+v, %v; want %q", got, err, c.want)
			}
		})
	}
}

// The loop reads as it starts, and ends with its context; a server it cannot reach, an
// address that is none and a closed store are its errors.
func TestTheReaderRuns(t *testing.T) {
	r, s := reader(t, &osv{flaws: []flaw{{ID: "F-1", Modified: "2026-01-01T00:00:00Z"}}})
	k := ubuntu("6.8.0-124.124")
	machineWith(t, s, "web-01", k)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()
	for range 500 {
		if got, _ := s.KernelReadingOf(k); got.ReadAt != "" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	if got, err := s.KernelReadingOf(k); err != nil || got.ReadAt == "" {
		t.Errorf("reading = %+v, %v", got, err)
	}
	for _, api := range []string{"http://127.0.0.1:1", "http://\x7f"} {
		r.Lookup.API = api
		later(t, s, k, 25*time.Hour)
		if err := r.Poll(context.Background()); err == nil {
			t.Errorf("%q is no error", api)
		}
	}
	s.Close()
	if err := r.Poll(context.Background()); err == nil {
		t.Error("a closed store is no error")
	}
	ctx, cancel = context.WithCancel(context.Background())
	cancel()
	r.Run(ctx)
}
