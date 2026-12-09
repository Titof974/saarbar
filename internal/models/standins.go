package models

import (
	"context"

	"github.com/canarytech-io/saarbar/internal/articles"
	"github.com/canarytech-io/saarbar/internal/embed"
	"github.com/canarytech-io/saarbar/internal/llm"
	"github.com/canarytech-io/saarbar/internal/store"
)

// Reader is the model that reads articles, as the article watch holds it: whichever the
// settings give the task when it is asked.
func (r *Registry) Reader() *Reader { return &Reader{r} }

// Answerer is the model that answers questions, as ask holds it.
func (r *Registry) Answerer() *Answerer { return &Answerer{r} }

// Embedder is the embedding model, as the indexer holds it.
func (r *Registry) Embedder() *Embedder { return &Embedder{r} }

// Reader stands in for the model that reads articles.
type Reader struct{ r *Registry }

// Ready reports whether the task has a model.
func (x *Reader) Ready() bool { m, _, _ := x.r.current(); return m != nil }

func (x *Reader) Name() string {
	if m, _, _ := x.r.current(); m != nil {
		return m.Name()
	}
	return "none"
}

// Extract has the current model read an article, articles.ErrNoModel when there is none.
func (x *Reader) Extract(ctx context.Context, article string) (store.Extraction, error) {
	m, _, _ := x.r.current()
	if m == nil {
		return store.Extraction{}, articles.ErrNoModel
	}
	return m.Extract(ctx, article)
}

// Parallel is how many articles the current model reads at once: one without a model.
func (x *Reader) Parallel() int {
	if m, ok := x.current().(interface{ Parallel() int }); ok {
		return m.Parallel()
	}
	return 1
}

func (x *Reader) current() articles.Extractor { m, _, _ := x.r.current(); return m }

// Answerer stands in for the model that answers questions.
type Answerer struct{ r *Registry }

// Ready reports whether the task has a model.
func (x *Answerer) Ready() bool { _, m, _ := x.r.current(); return m != nil }

func (x *Answerer) Name() string {
	if _, m, _ := x.r.current(); m != nil {
		return m.Name()
	}
	return "none"
}

// Complete asks the current model, llm.ErrNoModel when there is none.
func (x *Answerer) Complete(ctx context.Context, req llm.Request) (llm.Answer, error) {
	_, m, _ := x.r.current()
	if m == nil {
		return llm.Answer{}, llm.ErrNoModel
	}
	return m.Complete(ctx, req)
}

// Embedder stands in for the embedding model.
type Embedder struct{ r *Registry }

// Ready reports whether the task has a model.
func (x *Embedder) Ready() bool { _, _, m := x.r.current(); return m != nil }

func (x *Embedder) model() (embed.Provider, error) {
	if _, _, m := x.r.current(); m != nil {
		return m, nil
	}
	return nil, embed.ErrNoModel
}

func (x *Embedder) Info() embed.Info {
	if m, err := x.model(); err == nil {
		return m.Info()
	}
	return embed.Info{}
}

func (x *Embedder) EmbedDocuments(ctx context.Context, texts []string) ([][]float32, error) {
	m, err := x.model()
	if err != nil {
		return nil, err
	}
	return m.EmbedDocuments(ctx, texts)
}

func (x *Embedder) EmbedQuery(ctx context.Context, text string) ([]float32, error) {
	m, err := x.model()
	if err != nil {
		return nil, err
	}
	return m.EmbedQuery(ctx, text)
}

func (x *Embedder) Probe(ctx context.Context) error {
	m, err := x.model()
	if err != nil {
		return err
	}
	return m.Probe(ctx)
}
