package scheduler

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/store"
)

func discard() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func newStore(t *testing.T, branches ...string) (*store.Store, []store.Branch) {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	id, err := s.EnsureRepository(store.Unassigned, "p", "u")
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range branches {
		if _, err := s.AddBranch(id, b, nil); err != nil {
			t.Fatal(err)
		}
	}
	out, err := s.EnabledBranches()
	if err != nil {
		t.Fatal(err)
	}
	return s, out
}

func TestDue(t *testing.T) {
	now := time.Date(2026, 9, 4, 12, 0, 0, 0, time.UTC)
	at := func(d time.Duration) string { return store.Stamp(now.Add(d)) }
	branch := func(periodS int64) store.Branch { return store.Branch{PeriodS: periodS} }

	cases := []struct {
		name string
		sum  store.Summary
		want bool
	}{
		{"never checked", store.Summary{Branch: branch(0)}, true},
		{"within the default period", store.Summary{Branch: branch(0),
			Latest: &store.Check{Status: store.StatusSucceeded, QueuedAt: at(-30 * time.Minute)}}, false},
		{"past the default period", store.Summary{Branch: branch(0),
			Latest: &store.Check{Status: store.StatusSucceeded, QueuedAt: at(-2 * time.Hour)}}, true},
		{"within the branch period", store.Summary{Branch: branch(7200),
			Latest: &store.Check{Status: store.StatusSucceeded, QueuedAt: at(-90 * time.Minute)}}, false},
		{"past the branch period", store.Summary{Branch: branch(1800),
			Latest: &store.Check{Status: store.StatusSucceeded, QueuedAt: at(-31 * time.Minute)}}, true},
		{"exactly at the period", store.Summary{Branch: branch(3600),
			Latest: &store.Check{Status: store.StatusSucceeded, QueuedAt: at(-time.Hour)}}, true},
		{"still queued", store.Summary{Branch: branch(0),
			Latest: &store.Check{Status: store.StatusQueued, QueuedAt: at(-5 * time.Hour)}}, false},
		{"still running", store.Summary{Branch: branch(0),
			Latest: &store.Check{Status: store.StatusRunning, QueuedAt: at(-5 * time.Hour)}}, false},
		{"failed and past the period", store.Summary{Branch: branch(0), Failures: 1,
			Latest: &store.Check{Status: store.StatusFailed, QueuedAt: at(-2 * time.Hour)}}, true},

		// A failed check produced no result, so the branch retries after the delay
		// instead of forfeiting its period.
		{"failed, within the retry delay", store.Summary{Branch: branch(0), Failures: 1,
			Latest: &store.Check{Status: store.StatusFailed, QueuedAt: at(-3 * time.Minute)}}, false},
		{"failed, past the retry delay", store.Summary{Branch: branch(0), Failures: 1,
			Latest: &store.Check{Status: store.StatusFailed, QueuedAt: at(-6 * time.Minute)}}, true},
		{"second failure waits twice as long", store.Summary{Branch: branch(0), Failures: 2,
			Latest: &store.Check{Status: store.StatusFailed, QueuedAt: at(-6 * time.Minute)}}, false},
		{"second failure, past the doubled delay", store.Summary{Branch: branch(0), Failures: 2,
			Latest: &store.Check{Status: store.StatusFailed, QueuedAt: at(-11 * time.Minute)}}, true},
		{"repeated failures never wait beyond the period", store.Summary{Branch: branch(0), Failures: 20,
			Latest: &store.Check{Status: store.StatusFailed, QueuedAt: at(-61 * time.Minute)}}, true},
		{"repeated failures wait at most the period", store.Summary{Branch: branch(0), Failures: 20,
			Latest: &store.Check{Status: store.StatusFailed, QueuedAt: at(-59 * time.Minute)}}, false},
		// A success consumes the period however short the retry delay is.
		{"succeeded, within the period", store.Summary{Branch: branch(0),
			Latest: &store.Check{Status: store.StatusSucceeded, QueuedAt: at(-10 * time.Minute)}}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Due(tc.sum, time.Hour, 5*time.Minute, now); got != tc.want {
				t.Errorf("Due = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestBackoffDoublesAndCaps(t *testing.T) {
	const period = time.Hour
	cases := []struct {
		failures int
		want     time.Duration
	}{
		{0, 5 * time.Minute}, // treated as the first failure
		{1, 5 * time.Minute},
		{2, 10 * time.Minute},
		{3, 20 * time.Minute},
		{4, 40 * time.Minute},
		{5, period}, // 80m exceeds the period
		{99, period},
	}
	for _, tc := range cases {
		if got := backoff(5*time.Minute, tc.failures, period); got != tc.want {
			t.Errorf("backoff(%d) = %s, want %s", tc.failures, got, tc.want)
		}
	}
	// A retry delay longer than the period never delays past it.
	if got := backoff(2*time.Hour, 1, period); got != period {
		t.Errorf("backoff with an oversized delay = %s, want %s", got, period)
	}
}

// blocker holds every check it is given until released, so the pool cap is observable.
type blocker struct {
	release chan struct{}
	mu      sync.Mutex
	running int
	peak    int
	total   atomic.Int64
}

func (b *blocker) RunAt(ctx context.Context, checkID int64, _ store.Branch, _ string) error {
	b.mu.Lock()
	b.running++
	if b.running > b.peak {
		b.peak = b.running
	}
	b.mu.Unlock()
	b.total.Add(1)
	<-b.release
	b.mu.Lock()
	b.running--
	b.mu.Unlock()
	return nil
}

func TestRunHoldsTheConcurrencyCap(t *testing.T) {
	s, _ := newStore(t, "a", "b", "c", "d", "e", "f", "g", "h")

	r := &blocker{release: make(chan struct{})}
	sch := New(s, r, time.Hour, 3, discard())
	sch.Interval = 10 * time.Millisecond

	ctx, cancel := context.WithCancel(context.Background())
	go sch.Run(ctx)

	// Every branch is due, so all eight are queued at once.
	waitFor(t, func() bool { return r.total.Load() == 3 })
	r.mu.Lock()
	peak := r.peak
	r.mu.Unlock()
	if peak != 3 {
		t.Errorf("peak concurrency = %d, want the cap of 3", peak)
	}
	close(r.release)
	waitFor(t, func() bool { return r.total.Load() == 8 })
	cancel()
}

type counter struct{ n atomic.Int64 }

func (c *counter) RunAt(context.Context, int64, store.Branch, string) error {
	c.n.Add(1)
	return nil
}

func TestTriggerRefusesWhileInProgress(t *testing.T) {
	s, branches := newStore(t, "main")
	sch := New(s, &counter{}, time.Hour, 1, discard())
	b := branches[0]

	id, err := sch.Trigger(b)
	if err != nil {
		t.Fatal(err)
	}
	again, err := sch.Trigger(b)
	if !errors.Is(err, ErrBusy) {
		t.Fatalf("second trigger = %v, want ErrBusy", err)
	}
	if again != id {
		t.Errorf("busy trigger returned %d, want the in-progress check %d", again, id)
	}

	// Once the check finishes the branch accepts another.
	if err := s.FailCheck(id, errors.New("x")); err != nil {
		t.Fatal(err)
	}
	if _, err := sch.Trigger(b); err != nil {
		t.Errorf("trigger after completion = %v", err)
	}
}

func TestRunFailsChecksLeftByARestart(t *testing.T) {
	s, branches := newStore(t, "main")
	stranded, err := s.QueueCheck(branches[0].ID, store.TriggerSchedule)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.StartCheck(stranded); err != nil {
		t.Fatal(err)
	}

	r := &counter{}
	sch := New(s, r, time.Hour, 1, discard())
	sch.Interval = 10 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	go sch.Run(ctx)
	defer cancel()

	waitFor(t, func() bool {
		c, err := s.Check(stranded)
		return err == nil && c.Status == store.StatusFailed
	})
	c, _ := s.Check(stranded)
	if c.Error == nil || *c.Error == "" {
		t.Errorf("check = %+v, want the interruption recorded", c)
	}
	// The interrupted check produced no result, so the branch retries after the retry
	// delay rather than forfeiting its period.
	time.Sleep(50 * time.Millisecond)
	if n := r.n.Load(); n != 0 {
		t.Errorf("ran %d checks, want the retry delay observed", n)
	}
	sum := summaryOf(t, s, branches[0].ID)
	if sum.Failures != 1 {
		t.Fatalf("failures = %d, want the interruption counted", sum.Failures)
	}
	queued, _ := store.ParseTime(sum.Latest.QueuedAt)
	if Due(sum, 24*time.Hour, 5*time.Minute, queued.Add(6*time.Minute)) != true {
		t.Error("the branch is not due six minutes after a five-minute retry delay")
	}
	if Due(sum, 24*time.Hour, 5*time.Minute, queued.Add(4*time.Minute)) != false {
		t.Error("the branch is due before the retry delay elapsed")
	}
}

func summaryOf(t *testing.T, s *store.Store, branchID int64) store.Summary {
	t.Helper()
	summaries, err := s.Summaries(store.Everywhere, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, sum := range summaries {
		if sum.Branch.ID == branchID {
			return sum
		}
	}
	t.Fatalf("branch %d is not listed", branchID)
	return store.Summary{}
}

func TestPruneRunsOnTick(t *testing.T) {
	s, branches := newStore(t, "main")
	old := time.Now().UTC().Add(-400 * 24 * time.Hour)
	for i := range 4 {
		id, _ := s.QueueCheck(branches[0].ID, store.TriggerSchedule)
		s.FailCheck(id, errors.New("x"))
		s.DB().Exec(`UPDATE check_run SET queued_at = ? WHERE id = ?`,
			store.Stamp(old.Add(time.Duration(i)*time.Hour)), id)
	}
	sch := New(s, &counter{}, time.Hour, 1, discard())
	sch.Interval = 10 * time.Millisecond
	sch.Retention.KeepChecks, sch.Retention.KeepDays = 1, 365

	ctx, cancel := context.WithCancel(context.Background())
	go sch.Run(ctx)
	defer cancel()

	waitFor(t, func() bool {
		left, err := s.ListChecks(branches[0].ID, "", 100)
		return err == nil && len(left) <= 2 // the kept one, plus the check just queued
	})
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("condition not met within 5s")
}

func TestScheduleLeavesRequestedBranchesAlone(t *testing.T) {
	s, branches := newStore(t, "main")
	// A branch a request created, alongside the configured one.
	id, _, err := s.RepositoryByAddress("u")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.EnsureBranch(id, "pr-42"); err != nil {
		t.Fatal(err)
	}

	r := &counter{}
	sch := New(s, r, time.Hour, 2, discard())
	sch.Interval = 10 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	go sch.Run(ctx)
	defer cancel()

	waitFor(t, func() bool { return r.n.Load() >= 1 })
	time.Sleep(80 * time.Millisecond)

	// Only the configured branch was checked; the requested one is checked when asked.
	checked, err := s.ListChecks(branches[0].ID, "", 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(checked) == 0 {
		t.Error("the configured branch was not checked")
	}
	requested, _ := s.FindBranch("p", "pr-42")
	pending, err := s.ListChecks(requested.ID, "", 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 0 {
		t.Errorf("the scheduler queued %d checks of a requested branch", len(pending))
	}
}

// An SBOM subject with nothing to check it from, as a machine that has not reported yet, is
// left alone until it has.
func TestScheduleWaitsForAnSBOM(t *testing.T) {
	s, _ := newStore(t, "main")
	b, err := s.EnsureSBOMBranch(store.Unassigned, "web-01", "production")
	if err != nil {
		t.Fatal(err)
	}
	r := &counter{}
	sch := New(s, r, time.Hour, 2, discard())
	sch.Interval = 10 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	go sch.Run(ctx)
	defer cancel()

	waitFor(t, func() bool { return r.n.Load() >= 1 })
	time.Sleep(80 * time.Millisecond)
	if checks, _ := s.ListChecks(b.ID, "", 100); len(checks) != 0 {
		t.Fatalf("the scheduler checked a subject with no SBOM %d times", len(checks))
	}

	if err := s.PutSBOM(b.ID, store.SBOM{Format: "cyclonedx", SpecVersion: "1.6", Digest: "d",
		UploadedAt: store.Now(), Body: []byte(`{}`)}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool {
		checks, _ := s.ListChecks(b.ID, "", 100)
		return len(checks) > 0
	})
}

// waiter finishes a check when released, so a request's wait is observable.
type waiter struct {
	release chan struct{}
	ran     atomic.Int64
	commits chan string
}

func (w *waiter) RunAt(_ context.Context, checkID int64, _ store.Branch, commit string) error {
	w.ran.Add(1)
	w.commits <- commit
	<-w.release
	return nil
}

// requested adds a branch the way a request does.  The scheduler's own pass leaves such a
// branch alone, so the check a test asks for is the only one the branch gets: a monitored
// branch is also due at the pass Run makes as it starts, which can queue a second check.
func requested(t *testing.T, s *store.Store) store.Branch {
	t.Helper()
	id, _, err := s.RepositoryByAddress("u")
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.EnsureBranch(id, "pr-42")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRequestWaitsForTheCheck(t *testing.T) {
	s, _ := newStore(t)
	b := requested(t, s)
	w := &waiter{release: make(chan struct{}), commits: make(chan string, 4)}
	sch := New(s, w, time.Hour, 2, discard())
	sch.Interval = time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	go sch.Run(ctx)
	defer cancel()

	type outcome struct {
		id       int64
		finished bool
	}
	got := make(chan outcome, 1)
	go func() {
		id, finished, err := sch.Request(context.Background(), b, "abc1234", "https://example.org/pr/1")
		if err != nil {
			t.Error(err)
		}
		got <- outcome{id, finished}
	}()

	if commit := <-w.commits; commit != "abc1234" {
		t.Errorf("ran at %q, want the commit asked for", commit)
	}
	select {
	case o := <-got:
		t.Fatalf("the request returned before the check finished: %+v", o)
	case <-time.After(80 * time.Millisecond):
	}
	close(w.release)
	o := <-got
	if !o.finished || o.id == 0 {
		t.Errorf("request = %+v, want a finished check", o)
	}
}

func TestRequestGivesUpWaitingButLeavesTheCheckRunning(t *testing.T) {
	s, _ := newStore(t)
	b := requested(t, s)
	w := &waiter{release: make(chan struct{}), commits: make(chan string, 4)}
	sch := New(s, w, time.Hour, 2, discard())
	sch.Interval = time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	go sch.Run(ctx)
	defer cancel()

	short, stop := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer stop()
	id, finished, err := sch.Request(short, b, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if finished {
		t.Error("the request claims the check finished")
	}
	if id == 0 {
		t.Error("the request gave no check to read afterwards")
	}
	close(w.release)
	waitFor(t, func() bool { return w.ran.Load() == 1 })
}

func TestRequestRecordsWhatAskedForIt(t *testing.T) {
	s, _ := newStore(t)
	b := requested(t, s)
	w := &waiter{release: make(chan struct{}), commits: make(chan string, 4)}
	close(w.release) // finish at once
	sch := New(s, w, time.Hour, 2, discard())
	sch.Interval = time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	go sch.Run(ctx)
	defer cancel()

	url := "https://github.com/acme/widgets/pull/42"
	id, finished, err := sch.Request(context.Background(), b, "", url)
	if err != nil || !finished {
		t.Fatalf("request = %d, %v, %v", id, finished, err)
	}
	<-w.commits
	check, err := s.Check(id)
	if err != nil {
		t.Fatal(err)
	}
	if check.PullRequestURL != url {
		t.Errorf("check records %q, want %q", check.PullRequestURL, url)
	}
}

// recorder starts and completes each check in the store, as the checker does, holding it
// running until released, and says the commit each ran at.
type recorder struct {
	store   *store.Store
	release chan struct{}
	commits chan string
}

func (r *recorder) RunAt(_ context.Context, checkID int64, _ store.Branch, commit string) error {
	if err := r.store.StartCheck(checkID); err != nil {
		return err
	}
	r.commits <- commit
	<-r.release
	return r.store.CompleteCheck(checkID, store.Result{Revision: commit})
}

// A check a forge asks for while one of the branch runs is queued once that one ends, and
// only the last asked for: the branch ends at the commit pushed last.
func TestFollowQueuesAfterTheCheckUnderWay(t *testing.T) {
	s, _ := newStore(t)
	b := requested(t, s)
	r := &recorder{store: s, release: make(chan struct{}), commits: make(chan string, 4)}
	sch := New(s, r, time.Hour, 2, discard())
	sch.Interval = time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	go sch.Run(ctx)
	defer cancel()

	first, err := sch.Follow(b, store.TriggerRequest, "aaa1111", "")
	if err != nil {
		t.Fatal(err)
	}
	if commit := <-r.commits; commit != "aaa1111" {
		t.Fatalf("ran at %q", commit)
	}
	// Two pushes while it runs: the second takes the place of the first.
	for _, commit := range []string{"bbb2222", "ccc3333"} {
		id, err := sch.Follow(b, store.TriggerRequest, commit, "https://example.org/pr/7")
		if !errors.Is(err, ErrFollows) || id != first {
			t.Fatalf("a push while running = %d, %v; want %d, ErrFollows", id, err, first)
		}
	}
	r.release <- struct{}{}
	if commit := <-r.commits; commit != "ccc3333" {
		t.Errorf("followed at %q, want the commit pushed last", commit)
	}
	r.release <- struct{}{}
	waitFor(t, func() bool {
		latest, err := s.LatestCheck(b.ID)
		return err == nil && latest.Status == store.StatusSucceeded && latest.ID != first
	})
	latest, _ := s.LatestCheck(b.ID)
	if latest.PullRequestURL != "https://example.org/pr/7" {
		t.Errorf("the check that followed = %+v", latest)
	}
	select {
	case commit := <-r.commits:
		t.Errorf("a third check ran, at %q", commit)
	case <-time.After(80 * time.Millisecond):
	}
}

// A check still queued reads the branch's latest commit as it starts, so asking for none
// while it waits adds nothing; asking for a commit follows it, as it may be another's.
func TestFollowWhileACheckIsQueued(t *testing.T) {
	s, _ := newStore(t)
	b := requested(t, s)
	sch := New(s, &counter{}, time.Hour, 1, discard())
	queued, err := sch.Follow(b, store.TriggerManual, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if id, err := sch.Follow(b, store.TriggerManual, "", ""); !errors.Is(err, ErrBusy) || id != queued {
		t.Errorf("no commit while queued = %d, %v; want %d, ErrBusy", id, err, queued)
	}
	if id, err := sch.Follow(b, store.TriggerRequest, "ddd4444", ""); !errors.Is(err, ErrFollows) || id != queued {
		t.Errorf("a commit while queued = %d, %v; want %d, ErrFollows", id, err, queued)
	}
	// Should another be queued by the time it ends, the one asked for follows that one.
	if err := s.FailCheck(queued, errors.New("x")); err != nil {
		t.Fatal(err)
	}
	other, err := sch.Trigger(b)
	if err != nil {
		t.Fatal(err)
	}
	sch.queueFollowUp(b.ID)
	if latest, _ := s.LatestCheck(b.ID); latest.ID != other {
		t.Errorf("queued over a check queued meanwhile: latest %d, want %d", latest.ID, other)
	}
	if err := s.FailCheck(other, errors.New("x")); err != nil {
		t.Fatal(err)
	}
	sch.queueFollowUp(b.ID)
	if latest, _ := s.LatestCheck(b.ID); latest.ID == other || latest.Trigger != store.TriggerRequest {
		t.Errorf("the check that followed = %+v", latest)
	}
	sch.queueFollowUp(b.ID) // nothing left to follow
}
