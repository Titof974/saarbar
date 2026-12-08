package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/canarytech-io/saarbar/internal/store"
)

// Ollama is a model an Ollama server runs, through its chat API with a JSON-schema format.
type Ollama struct {
	URL   string
	Model string
	// Context is how many tokens the model is asked to read at once; Ollama's own default
	// otherwise, a few thousand.
	Context int
	// KeepAlive is how long Ollama keeps the model loaded after a request, so that one
	// unused for that long frees its memory; Ollama's own default, five minutes, otherwise.
	KeepAlive time.Duration
	HTTP      *http.Client
}

func (o *Ollama) Name() string { return "ollama:" + o.Model }

func (o *Ollama) Complete(ctx context.Context, r Request) (Answer, error) {
	options := map[string]any{"temperature": 0}
	if o.Context > 0 {
		options["num_ctx"] = o.Context
	}
	request := map[string]any{
		"model": o.Model,
		"messages": []map[string]string{
			{"role": "system", "content": r.System},
			{"role": "user", "content": r.User},
		},
		"stream":  false,
		"format":  r.Schema,
		"options": options,
	}
	if o.KeepAlive > 0 {
		// In seconds: Ollama reads a number as seconds, where a string would need its own
		// spelling of a duration.
		request["keep_alive"] = int64(o.KeepAlive / time.Second)
	}
	body, err := json.Marshal(request)
	if err != nil {
		return Answer{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		strings.TrimRight(o.URL, "/")+"/api/chat", bytes.NewReader(body))
	if err != nil {
		return Answer{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := o.HTTP.Do(req)
	if err != nil {
		return Answer{}, unreached(ctx, err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if err != nil {
		return Answer{}, unreached(ctx, err)
	}
	if res.StatusCode != http.StatusOK {
		err := fmt.Errorf("ollama answered %s: %s", res.Status, bytes.TrimSpace(raw))
		switch {
		case res.StatusCode == http.StatusTooManyRequests:
			err = limited(err)
		case res.StatusCode >= http.StatusInternalServerError:
			err = unavailable(err)
		}
		return Answer{}, err
	}
	var answer struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
		DoneReason string `json:"done_reason"`
		Model      string `json:"model"`
		Prompt     int    `json:"prompt_eval_count"`
		Eval       int    `json:"eval_count"`
	}
	if err := json.Unmarshal(raw, &answer); err != nil {
		return Answer{}, fmt.Errorf("parsing the ollama answer: %w", err)
	}
	out := Answer{Usage: store.ModelUsage{Model: answer.Model, InputTokens: answer.Prompt, OutputTokens: answer.Eval}}
	if answer.DoneReason == "length" {
		return out, fmt.Errorf("the model's answer ran past its token limit")
	}
	out.Text = answer.Message.Content
	return out, nil
}
