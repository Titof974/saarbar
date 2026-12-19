package llm

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/anthropics/anthropic-sdk-go"
	"github.com/anthropics/anthropic-sdk-go/option"
	"github.com/anthropics/anthropic-sdk-go/shared/constant"

	"github.com/canarytech-io/saarbar/internal/fetch"
	"github.com/canarytech-io/saarbar/internal/store"
)

// Claude is a Claude model, through the Anthropic API.
type Claude struct {
	client anthropic.Client
	model  string
}

// NewClaude returns a client of the model, with the options ClaudeOptions gives.
func NewClaude(model, apiKey, address string) *Claude {
	return &Claude{client: anthropic.NewClient(ClaudeOptions(apiKey, address)...), model: model}
}

// ClaudeOptions are a client's options for a key and an address.  An empty address is the
// API's own, where an empty key leaves the SDK to find the credentials, in
// ANTHROPIC_API_KEY or an `ant auth login` profile.  An address of its own takes only the
// key given: the server's credentials are not sent to an address whoever sets up a
// provider may choose.
func ClaudeOptions(apiKey, address string) []option.RequestOption {
	// The address is an admin's to choose, so it is reached as any provider's is.  The SDK
	// bounds each request itself.
	opts := []option.RequestOption{option.WithHTTPClient(fetch.ServiceClient(0))}
	if address != "" {
		opts = append(opts, option.WithoutEnvironmentDefaults(), option.WithBaseURL(address))
	}
	if apiKey != "" {
		opts = append(opts, option.WithAPIKey(apiKey))
	}
	return opts
}

func (c *Claude) Name() string { return "claude:" + c.model }

// fallbackModels are the models a request can have served by another when a safety
// classifier declines it.  An article about an exploit can read like a request for one.
var fallbackModels = map[string]bool{
	"claude-fable-5-1": true, "claude-opus-5-5": true, "claude-opus-5": true, "claude-sonnet-5-5": true,
}

func (c *Claude) Complete(ctx context.Context, r Request) (Answer, error) {
	params := anthropic.BetaMessageNewParams{
		Model:     anthropic.Model(c.model),
		MaxTokens: 16000,
		System: []anthropic.BetaTextBlockParam{{
			Text:         r.System,
			CacheControl: anthropic.NewBetaCacheControlEphemeralParam(),
		}},
		Messages: []anthropic.BetaMessageParam{
			anthropic.NewBetaUserMessage(anthropic.NewBetaTextBlock(r.User)),
		},
		OutputConfig: anthropic.BetaOutputConfigParam{
			Effort: anthropic.BetaOutputConfigEffort(cmp.Or(r.Effort, "low")),
			Format: anthropic.BetaJSONOutputFormatParam{Schema: r.Schema},
		},
	}
	if fallbackModels[c.model] {
		params.Betas = []anthropic.AnthropicBeta{anthropic.AnthropicBetaServerSideFallback2026_07_01}
		params.Fallbacks = anthropic.BetaFallbacksParamUnion{OfDefault: constant.ValueOf[constant.Default]()}
	}
	msg, err := c.client.Beta.Messages.New(ctx, params)
	if err != nil {
		var apiErr *anthropic.Error
		if errors.As(err, &apiErr) {
			err = fmt.Errorf("anthropic API answered %d (request %s): %w", apiErr.StatusCode, apiErr.RequestID, err)
			switch {
			case apiErr.StatusCode == http.StatusTooManyRequests:
				err = limited(err)
			case apiErr.StatusCode >= http.StatusInternalServerError:
				err = unavailable(err)
			}
			return Answer{}, err
		}
		// What is not the API's answer is a request that reached none.
		return Answer{}, unreached(ctx, err)
	}
	// The prompt read from the cache, or written to it, is read all the same.
	out := Answer{Usage: store.ModelUsage{Model: string(msg.Model),
		InputTokens:  int(msg.Usage.InputTokens + msg.Usage.CacheCreationInputTokens + msg.Usage.CacheReadInputTokens),
		OutputTokens: int(msg.Usage.OutputTokens)}}
	switch msg.StopReason {
	case anthropic.BetaStopReasonRefusal:
		return out, fmt.Errorf("the model declined the request (%s)", msg.StopDetails.Category)
	case anthropic.BetaStopReasonMaxTokens:
		return out, errors.New("the model's answer ran past its token limit")
	}
	var text strings.Builder
	for _, block := range msg.Content {
		if t, ok := block.AsAny().(anthropic.BetaTextBlock); ok {
			text.WriteString(t.Text)
		}
	}
	out.Text = text.String()
	return out, nil
}
