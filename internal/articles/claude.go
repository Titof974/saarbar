package articles

import (
	"context"

	"github.com/canarytech-io/saarbar/internal/llm"
	"github.com/canarytech-io/saarbar/internal/store"
)

// Claude reads articles through the Anthropic API.
type Claude struct {
	client *llm.Claude
}

// NewClaude returns an extractor on the model, with the key and address llm.ClaudeOptions
// takes.
func NewClaude(model, apiKey, address string) *Claude {
	return &Claude{client: llm.NewClaude(model, apiKey, address)}
}

func (c *Claude) Name() string { return c.client.Name() }

// Client is the model, for what else asks it.
func (c *Claude) Client() llm.Client { return c.client }

// Extract reads an article, as extraction rather than reasoning: with little effort.
func (c *Claude) Extract(ctx context.Context, article string) (store.Extraction, error) {
	return read(ctx, c.client, article)
}
