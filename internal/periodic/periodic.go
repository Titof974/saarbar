// Package periodic repeats the work of the server's background loops.
package periodic

import (
	"context"
	"time"
)

// Run calls work at once, then on every period, until the context ends.  A call under way
// when it ends finishes first: work watches the context itself if it should stop sooner.
func Run(ctx context.Context, period time.Duration, work func()) {
	ticker := time.NewTicker(period)
	defer ticker.Stop()
	for {
		work()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
