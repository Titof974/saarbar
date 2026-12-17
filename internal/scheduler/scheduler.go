// Package scheduler queues checks when they come due and runs a bounded number at once.
package scheduler

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/canarytech-io/saarbar/internal/store"
)

// Runner performs a queued check.
type Runner interface {
	RunAt(ctx context.Context, checkID int64, b store.Branch, commit string) error
}

// Scheduler queues due checks and dispatches them to a bounded pool of workers.
type Scheduler struct {
	Store         *store.Store
	Runner        Runner
	DefaultPeriod time.Duration
	RetryDelay    time.Duration // wait before retrying a failed check, before doubling
	MaxConcurrent int
	Interval      time.Duration // how often due branches are looked for
	Retention     struct{ KeepChecks, KeepDays int }
	Log           *slog.Logger

	work chan job
	// following holds, by branch, the check a forge asked for while one was under way, to
	// queue once that one ends.  It is kept in memory: a restart fails the check under way,
	// and the branch's next period checks its latest commit.
	mu        sync.Mutex
	following map[int64]followUp
}

// followUp is a check to queue once the one under way ends.
type followUp struct {
	branch                       store.Branch
	trigger, commit, pullRequest string
}

type job struct {
	checkID int64
	branch  store.Branch
	commit  string
	// done carries the outcome to a caller waiting for this check.  A scheduled job
	// leaves it nil: nothing is waiting.
	done chan error
}

// ErrBusy is returned when a check of the branch is already queued or running.
var ErrBusy = errors.New("a check is already in progress")

// ErrFollows is returned when a check of the branch is under way, and the one asked for is
// to be queued once it ends.
var ErrFollows = errors.New("a check is under way, which the one asked for follows")

// DefaultRetryDelay is how long a branch waits after its first failed check.
const DefaultRetryDelay = 5 * time.Minute

// New returns a scheduler ready to Run.
func New(s *store.Store, r Runner, defaultPeriod time.Duration, maxConcurrent int, log *slog.Logger) *Scheduler {
	return &Scheduler{
		Store:         s,
		Runner:        r,
		DefaultPeriod: defaultPeriod,
		RetryDelay:    DefaultRetryDelay,
		MaxConcurrent: maxConcurrent,
		Interval:      30 * time.Second,
		Log:           log,
		work:          make(chan job, 1024),
	}
}

// Run dispatches checks until the context is cancelled.  It returns once every worker has
// finished the check it was running.
func (s *Scheduler) Run(ctx context.Context) {
	done := make(chan struct{})
	for range s.MaxConcurrent {
		go func() {
			defer func() { done <- struct{}{} }()
			for {
				select {
				case <-ctx.Done():
					return
				case j := <-s.work:
					err := s.Runner.RunAt(ctx, j.checkID, j.branch, j.commit)
					if err != nil {
						s.Log.Error("check", "repository", j.branch.Repository,
							"branch", j.branch.Name, "err", err)
					}
					if j.done != nil {
						j.done <- err
					}
					s.queueFollowUp(j.branch.ID)
				}
			}
		}()
	}

	if n, err := s.Store.FailInterrupted(); err != nil {
		s.Log.Error("recovering interrupted checks", "err", err)
	} else if n > 0 {
		s.Log.Warn("failed checks interrupted by a restart", "checks", n)
	}

	ticker := time.NewTicker(s.Interval)
	defer ticker.Stop()
	s.queueDue(time.Now())
	for {
		select {
		case <-ctx.Done():
			for range s.MaxConcurrent {
				<-done
			}
			return
		case now := <-ticker.C:
			s.queueDue(now)
			s.prune()
		}
	}
}

// queueDue queues a check for every branch whose period has elapsed.
func (s *Scheduler) queueDue(now time.Time) {
	// Not the branches a request created: one of those is checked when asked for, and the
	// server has no standing reason to fetch it again.
	summaries, err := s.Store.Summaries(store.Everywhere, store.Monitored)
	if err != nil {
		s.Log.Error("listing branches", "err", err)
		return
	}
	for _, sum := range summaries {
		if sum.Branch.Disabled || !s.checkable(sum.Branch) {
			continue
		}
		if !Due(sum, s.DefaultPeriod, s.RetryDelay, now) {
			continue
		}
		if _, _, err := s.queue(sum.Branch, store.TriggerSchedule, "", false); err != nil {
			s.Log.Error("queueing check", "repository", sum.Branch.Repository,
				"branch", sum.Branch.Name, "err", err)
		}
	}
}

// checkable reports whether there is anything to check a branch from.  An SBOM subject with
// nothing uploaded yet, as a machine that has not reported, has nothing: a check would only
// fail, so it waits for what it is checked from, whose arrival checks it.
func (s *Scheduler) checkable(b store.Branch) bool {
	if b.Source != store.SourceSBOM {
		return true
	}
	_, err := s.Store.SBOMOf(b.ID, false)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.Log.Error("reading what an SBOM subject is checked from", "repository", b.Repository,
			"branch", b.Name, "err", err)
	}
	return err == nil
}

// Due reports whether a branch's next check has come due.  A branch that has never been
// checked is due immediately; one whose last check is still queued or running is not.
//
// The period runs from when the last check was queued, and a check that succeeded
// consumes it: missed periods are not made up.  A check that failed produced no result,
// so the branch waits only the retry delay, doubled per consecutive failure and never
// beyond one period.  A server killed seconds into a check therefore retries within
// minutes instead of forfeiting the period the interrupted check had claimed.
func Due(sum store.Summary, defaultPeriod, retryDelay time.Duration, now time.Time) bool {
	if sum.Latest != nil &&
		(sum.Latest.Status == store.StatusQueued || sum.Latest.Status == store.StatusRunning) {
		return false
	}
	return !now.Before(NextAt(sum, defaultPeriod, retryDelay))
}

// NextAt is when the branch's next check comes due, which the dashboard reports and Due
// compares against.  A branch that has never been checked, or whose last check carries a
// date that does not parse, carries the zero time: both are already due.
//
// A check in progress is counted the same way, from when it was queued, so the answer is
// what the branch waits for once the check ends rather than nothing at all.
func NextAt(sum store.Summary, defaultPeriod, retryDelay time.Duration) time.Time {
	if sum.Latest == nil {
		return time.Time{}
	}
	queued, err := store.ParseTime(sum.Latest.QueuedAt)
	if err != nil {
		return time.Time{}
	}
	wait := period(sum.Branch, defaultPeriod)
	if sum.Latest.Status == store.StatusFailed {
		wait = backoff(retryDelay, sum.Failures, wait)
	}
	return queued.Add(wait)
}

// backoff is the delay before retrying after failures consecutive failures, doubling each
// time and capped at the branch's own period so a broken remote is not polled harder than
// a working one.
func backoff(retryDelay time.Duration, failures int, period time.Duration) time.Duration {
	if retryDelay <= 0 {
		return period
	}
	wait := retryDelay
	for range min(max(failures, 1)-1, 32) {
		wait *= 2
		if wait >= period {
			return period
		}
	}
	return min(wait, period)
}

func period(b store.Branch, defaultPeriod time.Duration) time.Duration {
	if b.PeriodS > 0 {
		return time.Duration(b.PeriodS) * time.Second
	}
	return defaultPeriod
}

// Trigger queues an immediate check of a branch and returns its id.  It reports ErrBusy
// when one is already queued or running.
func (s *Scheduler) Trigger(b store.Branch) (int64, error) {
	id, _, err := s.queue(b, store.TriggerManual, "", false)
	return id, err
}

// Request queues a check of a branch at a commit and waits for it, so that a caller asking
// for one is answered with its result rather than with its number.  It returns the check's
// id, and whether it finished: a wait the context ends leaves the check running, which the
// caller can read afterwards.
func (s *Scheduler) Request(ctx context.Context, b store.Branch, commit, pullRequest string) (int64, bool, error) {
	id, done, err := s.queue(b, store.TriggerRequest, commit, true)
	if id != 0 && pullRequest != "" {
		if err := s.Store.SetPullRequest(id, pullRequest); err != nil {
			s.Log.Error("recording what asked for a check", "check", id, "err", err)
		}
	}
	if err != nil {
		return id, false, err
	}
	select {
	case err := <-done:
		return id, true, err
	case <-ctx.Done():
		return id, false, nil
	}
}

// Follow queues a check of a branch, at a commit when one is named, as a forge's delivery
// asks for it: without waiting, and linked to a pull request when one is named.  When a check
// of the branch is under way, the one asked for is queued once it ends, in place of any other
// waiting to, and Follow reports ErrFollows with the id of the one under way: a push arriving
// while an older commit is checked would otherwise leave the branch showing the older one
// until its next period.  A check still queued reads the branch's latest commit as it starts,
// so a delivery naming no commit while one is reports ErrBusy, having nothing to add.
func (s *Scheduler) Follow(b store.Branch, trigger, commit, pullRequest string) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	latest, err := s.Store.LatestCheck(b.ID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return 0, err
	}
	busy := err == nil && (latest.Status == store.StatusRunning || latest.Status == store.StatusQueued)
	if busy && latest.Status == store.StatusQueued && commit == "" {
		return latest.ID, fmt.Errorf("%s/%s: %w", b.Repository, b.Name, ErrBusy)
	}
	if busy {
		if s.following == nil {
			s.following = map[int64]followUp{}
		}
		s.following[b.ID] = followUp{branch: b, trigger: trigger, commit: commit, pullRequest: pullRequest}
		return latest.ID, fmt.Errorf("%s/%s: %w", b.Repository, b.Name, ErrFollows)
	}
	return s.queueLinked(b, trigger, commit, pullRequest)
}

// queueFollowUp queues the check that was asked for while one of the branch was under way,
// now that it has ended.  Should another have been queued meanwhile, it follows that one.
// The lock held across reading the check under way and recording what follows it, in Follow,
// and across taking it here, once the runner recorded its end, leaves none behind.
func (s *Scheduler) queueFollowUp(branchID int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.following[branchID]
	if !ok {
		return
	}
	delete(s.following, branchID)
	_, err := s.queueLinked(f.branch, f.trigger, f.commit, f.pullRequest)
	switch {
	case errors.Is(err, ErrBusy):
		s.following[branchID] = f
	case err != nil:
		s.Log.Error("queueing the check asked for while another ran", "repository", f.branch.Repository,
			"branch", f.branch.Name, "err", err)
	}
}

// queueLinked queues a check without waiting for it, linked to the pull request named.
func (s *Scheduler) queueLinked(b store.Branch, trigger, commit, pullRequest string) (int64, error) {
	id, _, err := s.queue(b, trigger, commit, false)
	if err == nil && pullRequest != "" {
		if err := s.Store.SetPullRequest(id, pullRequest); err != nil {
			s.Log.Error("recording what asked for a check", "check", id, "err", err)
		}
	}
	return id, err
}

func (s *Scheduler) queue(b store.Branch, trigger, commit string, wait bool) (int64, chan error, error) {
	latest, err := s.Store.LatestCheck(b.ID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return 0, nil, err
	}
	if err == nil && (latest.Status == store.StatusQueued || latest.Status == store.StatusRunning) {
		return latest.ID, nil, fmt.Errorf("%s/%s: %w", b.Repository, b.Name, ErrBusy)
	}
	id, err := s.Store.QueueCheck(b.ID, trigger)
	if err != nil {
		return 0, nil, err
	}
	var done chan error
	if wait {
		done = make(chan error, 1)
	}
	select {
	case s.work <- job{checkID: id, branch: b, commit: commit, done: done}:
		return id, done, nil
	default:
		// Nothing will dispatch this check, so fail it rather than leave the branch
		// blocked behind a check that never runs.
		err := fmt.Errorf("%s/%s: work queue is full", b.Repository, b.Name)
		if failErr := s.Store.FailCheck(id, err); failErr != nil {
			s.Log.Error("failing an undispatched check", "check", id, "err", failErr)
		}
		return id, nil, err
	}
}

func (s *Scheduler) prune() {
	if s.Retention.KeepChecks <= 0 || s.Retention.KeepDays <= 0 {
		return
	}
	n, err := s.Store.Prune(s.Retention.KeepChecks, s.Retention.KeepDays)
	if err != nil {
		s.Log.Error("pruning history", "err", err)
		return
	}
	if n > 0 {
		s.Log.Info("pruned history", "checks", n)
	}
	matches, err := s.Store.PruneMatches(s.Retention.KeepDays)
	if err != nil {
		s.Log.Error("pruning advisory matches", "err", err)
		return
	}
	if matches > 0 {
		s.Log.Info("pruned advisory matches", "matches", matches)
	}
	articles, err := s.Store.PruneArticles(s.Retention.KeepDays)
	if err != nil {
		s.Log.Error("pruning articles", "err", err)
		return
	}
	if articles > 0 {
		s.Log.Info("pruned articles", "articles", articles)
	}
	// A branch a request created outlives its checks otherwise, one per merge request.
	branches, err := s.Store.PruneBranches()
	if err != nil {
		s.Log.Error("pruning branches", "err", err)
		return
	}
	if branches > 0 {
		s.Log.Info("pruned branches", "branches", branches)
	}
}
