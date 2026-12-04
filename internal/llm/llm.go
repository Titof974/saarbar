// Package llm asks a model a question and has it answer in JSON that a schema constrains:
// a model an OpenAI-compatible server runs (vLLM, llama-server), one an Ollama server runs, or
// Claude through the Anthropic API.  What each answer cost is reported with it, a failed
// one included.
package llm

import (
	"context"
	"errors"

	"github.com/canarytech-io/saarbar/internal/store"
)

// ErrNoModel is answered by a client that stands in for a model and has none: no model
// is set for the task.
var ErrNoModel = errors.New("no model is set for this task")

// Request is what a model is asked: its instructions, the user's turn, and the JSON
// schema its answer has to follow.
type Request struct {
	System string
	User   string
	Schema map[string]any
	// Effort is how long a thinking model thinks first: none, low, medium or high; low
	// unless set.
	Effort string
}

// Answer is the text a model answered, and what answering cost.
type Answer struct {
	Text  string
	Usage store.ModelUsage
}

// Client asks a model.
type Client interface {
	// Name says which model answers, as kind:model.
	Name() string
	// Complete asks the model.  A failed request answers what it cost when the model
	// answered at all.
	Complete(ctx context.Context, r Request) (Answer, error)
}
