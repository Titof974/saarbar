package articles

import (
	"context"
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
)

// pace holds a request to the model back until the gap since the last one has passed, so
// that a provider bounding the requests a minute, as a free model's does, is not refused,
// and longer after a refusal.  The last request is kept across cycles, ingestions and the
// readings asked for at once, which may run beside a cycle, so that none bursts.  It
// answers the context's error when the context ends first.
func (w *Watcher) pace(ctx context.Context, gap time.Duration) error {
	w.paceMu.Lock()
	gap = max(gap, w.backoff)
	var d time.Duration
	if gap > 0 && !w.asked.IsZero() {
		d = gap - time.Since(w.asked)
	}
	wait := w.wait
	w.paceMu.Unlock()
	if d <= 0 {
		return nil
	}
	if wait == nil {
		wait = sleep
	}
	return wait(ctx, d)
}

// sent records a request to the model, and whether the server refused it for now, which
// lengthens the wait before the next.
func (w *Watcher) sent(at time.Time, refused bool) {
	w.paceMu.Lock()
	defer w.paceMu.Unlock()
	w.asked = at
	switch {
	case !refused:
		w.backoff = 0
	case w.backoff == 0:
		w.backoff = firstBackoff
	default:
		w.backoff = min(2*w.backoff, maxBackoff)
	}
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
