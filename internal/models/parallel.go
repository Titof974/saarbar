package models

import (
	"context"
	"fmt"

	"github.com/canarytech-io/saarbar/internal/articles"
	"github.com/canarytech-io/saarbar/internal/llm"
	"github.com/canarytech-io/saarbar/internal/store"
)

// MaxParallel bounds the calls a task may have its models answer at once: past a few, a
// server that takes them only queues them, and the article watch holds as many pages.
const MaxParallel = 16

// checkParallel refuses a number of calls at once outside 1 to MaxParallel, or one asked of
// embeddings, which the index sends in batches of its own.
func checkParallel(task string, o Options) error {
	if o.Parallel == 0 {
		return nil
	}
	if task == TaskEmbeddings {
		return invalid("calls at once are for reading articles and answering questions")
	}
	if o.Parallel < 1 || o.Parallel > MaxParallel {
		return invalid("calls at once are from 1 to %d", MaxParallel)
	}
	return nil
}

// parallelOf is how many calls the task's models answer at once: one unless set, since
// many a local server answers one at a time.
func parallelOf(o Options) int {
	if o.Parallel > 0 {
		return o.Parallel
	}
	return 1
}

// gate lets as many calls through to a task's models at once as it has room for; the
// others wait their turn, or for their context to end.
type gate chan struct{}

func (g gate) enter(ctx context.Context) error {
	select {
	case g <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (g gate) leave() { <-g }

// gateFor is the gate for n calls at once of the model at a place in a task's chain, the
// task's own at 0.  It is kept while n stays the same, so that a change of another setting,
// which builds the models anew, lets no call past the bound; a change of n makes a new one,
// and the calls under way finish through the old.
func (r *Registry) gateFor(task string, place, n int) gate {
	key := fmt.Sprintf("%s/%d", task, place)
	r.mu.Lock()
	defer r.mu.Unlock()
	if g, ok := r.gates[key]; ok && cap(g) == n {
		return g
	}
	if r.gates == nil {
		r.gates = map[string]gate{}
	}
	g := make(gate, n)
	r.gates[key] = g
	return g
}

// gatedReader reads through its model's gate, and says how many it reads at once.  A call
// holds a place at one model of a chain at a time: one the model refuses gives it back
// before it waits its turn at the next.
type gatedReader struct {
	articles.Extractor
	gate gate
}

func (g gatedReader) Extract(ctx context.Context, article string) (store.Extraction, error) {
	if err := g.gate.enter(ctx); err != nil {
		return store.Extraction{}, err
	}
	defer g.gate.leave()
	return g.Extractor.Extract(ctx, article)
}

func (g gatedReader) Parallel() int { return cap(g.gate) }

// gatedAnswerer answers through its model's gate.
type gatedAnswerer struct {
	llm.Client
	gate gate
}

func (g gatedAnswerer) Complete(ctx context.Context, req llm.Request) (llm.Answer, error) {
	if err := g.gate.enter(ctx); err != nil {
		return llm.Answer{}, err
	}
	defer g.gate.leave()
	return g.Client.Complete(ctx, req)
}
