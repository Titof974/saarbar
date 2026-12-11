package articles

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// cycle is what one reading of the sources has spent, and what it has handled, within the
// budget and the prefilter it reads with.  Its readings may run several at once, up to the
// number the model reading articles answers at once, which share its counts.
type cycle struct {
	budget    Budget
	prefilter bool
	// gap is the least time between two requests to the model, from the rate.
	gap time.Duration

	// mu keeps the counts, which the readings under way change as they end.
	mu sync.Mutex
	// refused counts the readings the server refused for now.
	refused                    int
	articles, tokens, deferred int
	// unread counts the articles left pending for want of a model, templated those a
	// template read.
	unread, templated int
	// running counts the readings under way, which the bound of articles counts already;
	// most is the most there were at once, of the parallel the cycle may run.
	running, most, parallel int
	// handled is the articles the cycle has seen to, kept by the one that hands them out.
	handled map[int64]bool

	// slots hold a place for each reading under way; nil reads one at a time, in turn.
	slots    chan struct{}
	wg       sync.WaitGroup
	failures []error
}

// newCycle is a cycle reading up to n articles at once.
func newCycle(budget Budget, prefilter bool, rate, n int) *cycle {
	c := &cycle{budget: budget, prefilter: prefilter, gap: gap(rate), handled: map[int64]bool{}, parallel: max(n, 1)}
	if n > 1 {
		c.slots = make(chan struct{}, n)
	}
	return c
}

// spent reports whether the cycle has used its budget, the readings under way counted as
// articles read.  The caller holds mu.
func (c *cycle) spent() bool {
	b := c.budget
	return (b.Articles > 0 && c.articles+c.running >= b.Articles) || (b.Tokens > 0 && c.tokens >= b.Tokens) ||
		c.refused >= maxRefusals
}

// count changes the cycle's counts.
func (c *cycle) count(change func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	change()
}

// room waits until the cycle may start one more reading, and holds its place.  The place is
// given back by read, or by free when the budget does not afford the article after all.
func (c *cycle) room(ctx context.Context) error {
	if c.slots == nil {
		return nil
	}
	select {
	case c.slots <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *cycle) free() {
	if c.slots != nil {
		<-c.slots
	}
}

// read has the model read an article: at once, beside those under way, when the cycle reads
// several at once, and in turn otherwise.  What failed is kept for done, under the name of
// the article's source.
func (c *cycle) read(source string, reading func() error) {
	run := func() {
		err := reading()
		c.count(func() {
			c.running--
			if err != nil {
				c.failures = append(c.failures, fmt.Errorf("%s: %w", source, err))
			}
		})
		c.free()
	}
	if c.slots == nil {
		run()
		return
	}
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		run()
	}()
}

// fail keeps for done what failed of an article of the source given, read outside read.
func (c *cycle) fail(source string, err error) {
	c.count(func() { c.failures = append(c.failures, fmt.Errorf("%s: %w", source, err)) })
}

// done waits for the readings under way, and answers what failed among those ended since
// it was last asked.
func (c *cycle) done() error {
	c.wg.Wait()
	c.mu.Lock()
	defer c.mu.Unlock()
	err := errors.Join(c.failures...)
	c.failures = nil
	return err
}

// afford reports whether the cycle may still ask the model to read an article, and counts
// the article left pending when it may not.  One it affords is counted under way until read
// ends it.
func (w *Watcher) afford(c *cycle, id int64) bool {
	c.handled[id] = true
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.spent() {
		c.running++
		c.most = max(c.most, c.running)
		return true
	}
	c.deferred++
	if w.Metrics != nil {
		w.Metrics.LLMDeferred.Inc(task)
	}
	return false
}

// parallel is how many articles the model reads at once: as many as it says, one when it
// says nothing.
func (w *Watcher) parallel() int {
	if p, ok := w.Extractor.(interface{ Parallel() int }); ok {
		return max(p.Parallel(), 1)
	}
	return 1
}
