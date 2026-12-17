package articles

import (
	"context"
	"errors"
	"net"
	"time"
)

// MaxRatePerMinute is the most requests a minute the settings may bound the model to: past
// one a second, a bound no longer spares a provider that refuses.
const MaxRatePerMinute = 600

// gap is the least time between two requests to the model at a rate a minute, none at zero.
func gap(perMinute int) time.Duration {
	if perMinute <= 0 {
		return 0
	}
	return time.Minute / time.Duration(perMinute)
}

// After a refusal for now, the next request waits firstBackoff, and each refusal after it
// twice as long as the one before, up to maxBackoff; an answer ends the waiting.
const (
	firstBackoff = 15 * time.Second
	maxBackoff   = 5 * time.Minute
	// maxRefusals is how many refusals a cycle takes before it asks the model nothing more:
	// the articles left wait, pending and untried, for the next.
	maxRefusals = 5
	// upWindow is how recently the model must have answered a reading for its failure to
	// answer another to be counted against that article: the server was up, and what it
	// could not answer, in time say, was the article.
	upWindow = 15 * time.Minute
)

// pace holds a request to the model back until the gap since the last one has passed, so
// that a provider bounding the requests a minute, as a free model's does, is not refused,
// and longer after a refusal.  The last request is kept across cycles, ingestions and the
// readings asked for at once, which may run beside a cycle, so that none bursts.  Requests
// pass it one after another, each the last once let go, so that readings at once start no
// closer together than the rate allows.  It answers what takes its place back when nothing
// was asked after all, for want of a model, or the context's error when it ends first.
func (w *Watcher) pace(ctx context.Context, gap time.Duration) (unasked func(), err error) {
	turn := w.turn()
	select {
	case turn <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-turn }()
	w.paceMu.Lock()
	gap = max(gap, w.backoff)
	var d time.Duration
	if gap > 0 && !w.asked.IsZero() {
		d = gap - time.Since(w.asked)
	}
	wait := w.wait
	w.paceMu.Unlock()
	if d > 0 {
		if wait == nil {
			wait = sleep
		}
		if err := wait(ctx, d); err != nil {
			return nil, err
		}
	}
	w.paceMu.Lock()
	defer w.paceMu.Unlock()
	before, at := w.asked, time.Now()
	w.asked = at
	return func() {
		w.paceMu.Lock()
		defer w.paceMu.Unlock()
		if w.asked.Equal(at) {
			w.asked = before
		}
	}, nil
}

// turn is what requests pass pace through one at a time, made at the first.
func (w *Watcher) turn() chan struct{} {
	w.turnOnce.Do(func() { w.turns = make(chan struct{}, 1) })
	return w.turns
}

// sent records a request to the model, whether the server refused it for now, which
// lengthens the wait before the next, and whether the model answered it.  A reading that
// ends after a later one began leaves the later one the last.
func (w *Watcher) sent(at time.Time, refused, answered bool) {
	w.paceMu.Lock()
	defer w.paceMu.Unlock()
	if at.After(w.asked) {
		w.asked = at
	}
	if answered {
		w.answered = time.Now()
	}
	switch {
	case !refused:
		w.backoff = 0
	case w.backoff == 0:
		w.backoff = firstBackoff
	default:
		w.backoff = min(2*w.backoff, maxBackoff)
	}
}

// answering reports whether the model answered a reading within upWindow of one sent at the
// time given: the server is up.
func (w *Watcher) answering(at time.Time) bool {
	w.paceMu.Lock()
	defer w.paceMu.Unlock()
	return !w.answered.IsZero() && w.answered.After(at.Add(-upWindow))
}

// timedOut reports whether a request was taken and not answered in time: its deadline
// passed after the connection was made.  A connection that could not be made in time is a
// server not reached, which is down.
func timedOut(err error) bool {
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "dial" {
		return false
	}
	var timeout interface{ Timeout() bool }
	return errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &timeout) && timeout.Timeout())
}

// sleep waits for d, or until the context ends.
func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
