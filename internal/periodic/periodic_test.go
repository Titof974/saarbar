package periodic

import (
	"context"
	"testing"
	"time"
)

func TestRunWorksAtOnceThenOnEveryPeriod(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	Run(ctx, time.Millisecond, func() {
		if calls++; calls == 3 {
			cancel()
		}
	})
	if calls != 3 {
		t.Errorf("calls = %d, want 3", calls)
	}
}

// The work comes before the first period, however long that is.
func TestRunDoesNotWaitForTheFirstPeriod(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	called := false
	Run(ctx, time.Hour, func() {
		called = true
		cancel()
	})
	if !called {
		t.Error("the work was not called")
	}
}

// A context already ended still gets the first call, and then nothing more.
func TestRunEndsWithItsContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	calls := 0
	Run(ctx, time.Hour, func() { calls++ })
	if calls != 1 {
		t.Errorf("calls = %d, want 1", calls)
	}
}
