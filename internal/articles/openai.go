package articles

import (
	"context"
	"net/http"

	"github.com/canarytech-io/saarbar/internal/llm"
	"github.com/canarytech-io/saarbar/internal/store"
)

// OpenAI reads articles with a model an OpenAI-compatible server runs, such as vLLM
// or llama.cpp's llama-server.
type OpenAI struct {
	// URL is the API's base address, up to and including /v1.
	URL   string
	Model string
	// APIKey is sent as a bearer token when set.
	APIKey string
	// Effort is the reasoning_effort asked for: how long a thinking model thinks first.
	Effort string
	// Context is how many tokens the server's model reads at once.  The server fixes it
	// when it starts; here it only decides where a long article is cut.
	Context int
	// Route picks OpenRouter's upstream providers; empty, it chooses.
	Route llm.Route
	HTTP  *http.Client
}

func (o *OpenAI) Name() string { return "openai:" + o.Model }

// Client is the model, for what else asks it.
func (o *OpenAI) Client() llm.Client {
	return &llm.OpenAI{URL: o.URL, Model: o.Model, APIKey: o.APIKey, Effort: o.Effort, Route: o.Route, HTTP: o.HTTP}
}

func (o *OpenAI) Extract(ctx context.Context, article string) (store.Extraction, error) {
	return read(ctx, o.Client(), fit(o.Context, article))
}

// read has a model read an article and decodes its answer, with what reading it cost,
// a failed reading included.
func read(ctx context.Context, c llm.Client, article string) (store.Extraction, error) {
	answer, err := c.Complete(ctx, llm.Request{System: prompt, User: article, Schema: schema})
	if err != nil {
		return store.Extraction{Usage: answer.Usage}, err
	}
	e, err := decode(answer.Text)
	e.Usage = answer.Usage
	return e, err
}
