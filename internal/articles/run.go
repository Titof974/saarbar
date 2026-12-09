package articles

import (
	"context"
	"time"
)

// Settings are what the watch reads, and how.  The settings page keeps them, and the watch
// reads them anew at each reading, so that a change applies without a restart.
type Settings struct {
	// Sources are the sources read, a paused one left out.
	Sources   []Source
	Period    time.Duration
	Prefilter bool
	Budget    Budget
	// RatePerMinute bounds the requests a minute sent to the model; zero is none.
	RatePerMinute int
	// Engines are the other servers whose article feed is taken, a paused one left out.
	Engines []Engine
}

// defaultPeriod is how often the sources are read when the settings give no period.
const defaultPeriod = 30 * time.Minute

// Run reads the sources at once, then on every period, until the context ends.  The period
// is the settings' at the time, and Wake cuts a wait short.
func (w *Watcher) Run(ctx context.Context) {
	wake := w.wakeup()
	for {
		if err := w.Poll(ctx); err != nil && ctx.Err() == nil {
			w.Log.Error("article watch", "err", err)
		}
		timer := time.NewTimer(w.settings().Period)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		case <-wake:
			timer.Stop()
		}
	}
}

// Wake has the watch read its sources now rather than at the end of its period, as a source
// added or resumed should be.  Several wakes before it reads are one.
func (w *Watcher) Wake() {
	select {
	case w.wakeup() <- struct{}{}:
	default:
	}
}

func (w *Watcher) wakeup() chan struct{} {
	w.wakeOnce.Do(func() { w.wake = make(chan struct{}, 1) })
	return w.wake
}

// settings are what the watch reads now: Load's, or its fields when there is no Load or it
// fails, which the log says.
func (w *Watcher) settings() Settings {
	fields := Settings{Sources: w.Sources, Period: w.Period, Prefilter: w.Prefilter, Budget: w.Budget,
		RatePerMinute: w.RatePerMinute}
	if w.Load != nil {
		loaded, err := w.Load()
		if err == nil {
			fields = loaded
		} else {
			w.Log.Error("article watch: reading its settings", "err", err)
		}
	}
	if fields.Period <= 0 {
		fields.Period = defaultPeriod
	}
	return fields
}
