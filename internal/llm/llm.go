// Package llm asks a model a question and has it answer in JSON that a schema constrains:
// a model an OpenAI-compatible server runs (vLLM, llama-server), one an Ollama server runs, or
// Claude through the Anthropic API.  What each answer cost is reported with it, a failed
// one included.
package llm

import (
	"context"
	"errors"
	"strings"

	"github.com/canarytech-io/saarbar/internal/store"
)

// ErrRateLimited is in the error of a model server refusing to answer for now, 429 Too
// Many Requests: the request may be sent again later, and nothing is wrong with it.
var ErrRateLimited = errors.New("the model server refuses requests for now")

// limited marks a refusal for now, its message kept as the server gave it.
func limited(err error) error { return limitedError{err} }

type limitedError struct{ error }

func (e limitedError) Unwrap() []error { return []error{e.error, ErrRateLimited} }

// ErrUnavailable is in the error of a model server that could not answer: it failed, with
// a 5xx, or it was not reached, in time or at all.  Nothing is wrong with the request.
var ErrUnavailable = errors.New("the model server could not answer")

// unavailable marks a server's failure to answer, its message kept as it came.
func unavailable(err error) error { return unavailableError{err} }

type unavailableError struct{ error }

func (e unavailableError) Unwrap() []error { return []error{e.error, ErrUnavailable} }

// unloaded reports whether a server's answer says it has no model loaded to answer with, as
// LM Studio's 400 Bad Request does once it has unloaded an idle model: the server cannot
// answer for now, and nothing is wrong with the request.
func unloaded(message string) bool {
	return strings.Contains(strings.ToLower(message), "no models loaded")
}

// unreached marks a request that reached no answer, unless the caller gave it up: a
// cancelled request is no fault of the server's.
func unreached(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return err
	}
	return unavailable(err)
}

// Transient reports whether a request failed for the server's sake rather than its own: a
// refusal for now, or a failure to answer.  Another model may well answer it.
func Transient(err error) bool {
	return errors.Is(err, ErrRateLimited) || errors.Is(err, ErrUnavailable)
}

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
