package llm

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/canarytech-io/saarbar/internal/store"
)

// OpenAI is a model an OpenAI-compatible server runs, through its Chat Completions with a
// JSON-schema response format.
type OpenAI struct {
	// URL is the API up to and including /v1.
	URL    string
	Model  string
	APIKey string
	// Effort is the reasoning effort asked for when a request sets none.
	Effort string
	HTTP   *http.Client
}

func (o *OpenAI) Name() string { return "openai:" + o.Model }

func (o *OpenAI) Complete(ctx context.Context, r Request) (Answer, error) {
	request := map[string]any{
		"model": o.Model,
		"messages": []map[string]string{
			{"role": "system", "content": r.System},
			{"role": "user", "content": r.User},
		},
		"stream":      false,
		"temperature": 0,
		"response_format": map[string]any{
			"type": "json_schema",
			"json_schema": map[string]any{
				"name": "answer", "strict": true, "schema": r.Schema,
			},
		},
	}
	if effort := cmp.Or(r.Effort, o.Effort); effort != "" {
		request["reasoning_effort"] = effort
	}
	body, err := json.Marshal(request)
	if err != nil {
		return Answer{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		strings.TrimRight(o.URL, "/")+"/chat/completions", bytes.NewReader(body))
	if err != nil {
		return Answer{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	if o.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+o.APIKey)
	}
	res, err := o.HTTP.Do(req)
	if err != nil {
		return Answer{}, err
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if err != nil {
		return Answer{}, err
	}
	if res.StatusCode != http.StatusOK {
		var failure struct {
			Error struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		if json.Unmarshal(raw, &failure) == nil && failure.Error.Message != "" {
			return Answer{}, fmt.Errorf("the model server answered %s: %s", res.Status, failure.Error.Message)
		}
		return Answer{}, fmt.Errorf("the model server answered %s: %s", res.Status, bytes.TrimSpace(raw))
	}
	var answer struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
				Refusal string `json:"refusal"`
			} `json:"message"`
			FinishReason string `json:"finish_reason"`
		} `json:"choices"`
		// The model that answered, and what the server says of its build.
		Model       string `json:"model"`
		Fingerprint string `json:"system_fingerprint"`
		Usage       struct {
			Prompt     int `json:"prompt_tokens"`
			Completion int `json:"completion_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(raw, &answer); err != nil {
		return Answer{}, fmt.Errorf("parsing the model server's answer: %w", err)
	}
	// What the request cost is told whatever came of it.
	out := Answer{Usage: store.ModelUsage{Model: answer.Model,
		InputTokens: answer.Usage.Prompt, OutputTokens: answer.Usage.Completion}}
	if answer.Fingerprint != "" {
		out.Usage.Model += "@" + answer.Fingerprint
	}
	if len(answer.Choices) == 0 {
		return out, fmt.Errorf("the model server answered with no choice")
	}
	choice := answer.Choices[0]
	switch {
	case choice.Message.Refusal != "":
		return out, fmt.Errorf("the model refused: %s", choice.Message.Refusal)
	case choice.FinishReason == "length":
		return out, fmt.Errorf("the model's answer ran past its token limit")
	}
	out.Text = choice.Message.Content
	return out, nil
}
