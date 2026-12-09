package models

import (
	"cmp"
	"context"
	"encoding/json"
	"log/slog"
	"strings"

	"github.com/canarytech-io/saarbar/internal/articles"
	"github.com/canarytech-io/saarbar/internal/llm"
	"github.com/canarytech-io/saarbar/internal/store"
)

// MaxFallbacks bounds the models a task falls back on: past a few, a request that none
// answers waits on every one of them before it fails.
const MaxFallbacks = 5

// link is one model of a task's chain: its own, then those it falls back on.
type link struct {
	provider store.ModelProvider
	model    string
	options  Options
}

// links are the task's models in the order they are asked.  A fallback takes its own
// effort, context, keep-alive and calls at once, and the task's for each it says none of,
// since a fallback is usually another server, with another context and another number of
// requests it takes at once.  The upstream providers name one model's, and stay with it.
// Options a fallback keeps that cannot be read are none.
func links(t store.ModelTask, o Options, byID map[int64]store.ModelProvider) []link {
	out := []link{{byID[t.Provider], t.Model, o}}
	for _, f := range t.Fallbacks {
		var own Options
		_ = json.Unmarshal([]byte(f.Options), &own)
		out = append(out, link{byID[f.Provider], f.Model, Options{
			Effort:    cmp.Or(own.Effort, o.Effort),
			Context:   cmp.Or(own.Context, o.Context),
			KeepAlive: cmp.Or(own.KeepAlive, o.KeepAlive),
			Parallel:  cmp.Or(own.Parallel, o.Parallel),
		}})
	}
	return out
}

// build makes each model of a chain that can be made, in order, and says why the others
// cannot: a task keeps whichever of its models it can use.  Each made is then handed to
// gated, when given, with its place in the chain and its options.
func build[M any](r *Registry, task string, chain []link,
	newModel func(p store.ModelProvider, key, model string, o Options) (M, error),
	gated func(place int, m M, o Options) M) ([]M, []string) {
	var built []M
	var problems []string
	for i, l := range chain {
		key, err := r.key(l.provider)
		var m M
		if err == nil {
			m, err = newModel(l.provider, key, l.model, l.options)
		}
		if err != nil {
			r.Log.Error("a task's model cannot be used", "task", task, "provider", l.provider.Name,
				"model", l.model, "fallback", i > 0, "err", err)
			if i > 0 {
				err = fallbackProblem{l, err}
			}
			problems = append(problems, err.Error())
			continue
		}
		if gated != nil {
			m = gated(i, m, l.options)
		}
		built = append(built, m)
	}
	return built, problems
}

type fallbackProblem struct {
	link
	err error
}

func (f fallbackProblem) Error() string {
	return "the fallback " + f.model + " of " + f.provider.Name + ": " + f.err.Error()
}

// inTurn asks each model of a chain in turn, until one answers or fails for the request's
// own sake: only a refusal for now or a failure to answer goes on to the next.  What every
// model asked cost is counted, and By names the one that answered last.
func inTurn[M interface{ Name() string }](ctx context.Context, log *slog.Logger, chain []M,
	ask func(M) (store.ModelUsage, error)) (store.ModelUsage, error) {
	var spent store.ModelUsage
	var failed []string
	for i, m := range chain {
		used, err := ask(m)
		spent.InputTokens += used.InputTokens
		spent.OutputTokens += used.OutputTokens
		spent.Model, spent.By = used.Model, m.Name()
		if err == nil || i == len(chain)-1 || !llm.Transient(err) || ctx.Err() != nil {
			if err != nil && len(failed) > 0 {
				err = fellThrough{strings.Join(append(failed, m.Name()+": "+err.Error()), "; then "), err}
			}
			return spent, err
		}
		failed = append(failed, m.Name()+": "+err.Error())
		log.Warn("a model could not answer: the next is asked", "model", m.Name(), "next", chain[i+1].Name(), "err", err)
	}
	return spent, llm.ErrNoModel
}

// fellThrough is the failure of every model of a chain, the last one's to tell what came
// of it: a refusal for now, say, that keeps an article pending.
type fellThrough struct {
	msg  string
	last error
}

func (f fellThrough) Error() string { return f.msg }
func (f fellThrough) Unwrap() error { return f.last }

// readChain reads an article with the first model of a task that answers.
type readChain struct {
	models []articles.Extractor
	log    *slog.Logger
}

func (c readChain) Name() string { return c.models[0].Name() }

// Parallel is how many articles the chain reads at once: as many as its first model, the
// task's own where it could be made, which Load gates as every model of a chain.  A
// reading that falls back waits its turn at the next.
func (c readChain) Parallel() int {
	first, _ := c.models[0].(gatedReader)
	return max(cap(first.gate), 1)
}

func (c readChain) Extract(ctx context.Context, article string) (store.Extraction, error) {
	var e store.Extraction
	used, err := inTurn(ctx, c.log, c.models, func(m articles.Extractor) (store.ModelUsage, error) {
		var err error
		e, err = m.Extract(ctx, article)
		return e.Usage, err
	})
	e.Usage = used
	return e, err
}

// answerChain answers with the first model of a task that answers.
type answerChain struct {
	models []llm.Client
	log    *slog.Logger
}

func (c answerChain) Name() string { return c.models[0].Name() }

func (c answerChain) Complete(ctx context.Context, req llm.Request) (llm.Answer, error) {
	var a llm.Answer
	used, err := inTurn(ctx, c.log, c.models, func(m llm.Client) (store.ModelUsage, error) {
		var err error
		a, err = m.Complete(ctx, req)
		return a.Usage, err
	})
	a.Usage = used
	return a, err
}
