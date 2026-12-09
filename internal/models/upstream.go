package models

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/canarytech-io/saarbar/internal/store"
)

// maxUpstreams bounds how many upstream providers a task may name: OpenRouter lists a
// dozen at most for one model.
const maxUpstreams = 20

// upstreamTag is what an upstream provider's tag looks like: "deepinfra", "google-ai-studio",
// "together/fp8".
var upstreamTag = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,63}$`)

// checkUpstream refuses upstream providers a task cannot be routed to: any but an
// OpenAI-compatible provider's, for embeddings, past the bound, or malformed.
func checkUpstream(task string, p store.ModelProvider, o Options) error {
	if len(o.Upstream) == 0 {
		if o.UpstreamOnly {
			return invalid("only the upstream providers named needs one named at least")
		}
		return nil
	}
	if p.Kind != KindOpenAI || task == TaskEmbeddings {
		return invalid("upstream providers are OpenRouter's, for reading articles and answering questions")
	}
	if len(o.Upstream) > maxUpstreams {
		return invalid("%d upstream providers at most", maxUpstreams)
	}
	for _, tag := range o.Upstream {
		if !upstreamTag.MatchString(tag) {
			return invalid("%q is no upstream provider's tag", tag)
		}
	}
	return nil
}

// MaxKeepAlive is the longest a task may keep an Ollama's model loaded once unused.
const MaxKeepAlive = 24 * time.Hour

// checkKeepAlive refuses a keep-alive that is no duration from a minute to a day, or one
// asked of anything but an Ollama reading or answering: its embeddings go through the
// OpenAI-compatible API, which takes none.
func checkKeepAlive(task string, p store.ModelProvider, o Options) error {
	if o.KeepAlive == "" {
		return nil
	}
	if p.Kind != KindOllama || task == TaskEmbeddings {
		return invalid("unloading after a time is an Ollama's, for reading articles and answering questions")
	}
	d, err := time.ParseDuration(o.KeepAlive)
	if err != nil || d < time.Minute || d > MaxKeepAlive {
		return invalid("unload after a duration from 1m to 24h, such as 10m")
	}
	return nil
}

// Upstream is one of the providers OpenRouter sends a model's requests to.
type Upstream struct {
	// Tag is what a task names it by; Name is how OpenRouter shows it.
	Tag  string `json:"tag"`
	Name string `json:"name"`
	// Uptime is the share of requests it served in the last half hour, in percent; nil
	// where OpenRouter gives none.
	Uptime *float64 `json:"uptime,omitempty"`
}

// Upstreams asks an OpenAI-compatible provider which upstream providers serve a model, as
// OpenRouter answers at /models/{model}/endpoints.  A provider that answers no such list,
// being no OpenRouter, has none: the answer is empty, not an error.  Servers refuse the
// unknown route differently: 404, or 400 from LM Studio, 405 or 501 from others.
func (r *Registry) Upstreams(ctx context.Context, id int64, model string) ([]Upstream, error) {
	p, err := r.Store.ModelProvider(id)
	if err != nil {
		return nil, err
	}
	model = strings.TrimSpace(model)
	if p.Kind != KindOpenAI || model == "" {
		return []Upstream{}, nil
	}
	key, err := r.key(p)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	// The model's name keeps its slashes, which are part of the path OpenRouter routes.
	parts := strings.Split(model, "/")
	for i, part := range parts {
		parts[i] = url.PathEscape(part)
	}
	address := strings.TrimRight(p.URL, "/") + "/models/" + strings.Join(parts, "/") + "/endpoints"
	var out []Upstream
	_, err = listing(ctx, address, key, func(raw []byte) ([]string, error) {
		var answer struct {
			Data struct {
				Endpoints []struct {
					Tag    string   `json:"tag"`
					Name   string   `json:"provider_name"`
					Uptime *float64 `json:"uptime_last_30m"`
				} `json:"endpoints"`
			} `json:"data"`
		}
		if err := json.Unmarshal(raw, &answer); err != nil {
			return nil, err
		}
		for _, e := range answer.Data.Endpoints {
			if upstreamTag.MatchString(e.Tag) {
				out = append(out, Upstream{Tag: e.Tag, Name: e.Name, Uptime: e.Uptime})
			}
		}
		return nil, nil
	})
	var status statusError
	if errors.As(err, &status) && listsNoUpstreams(status.code) {
		return []Upstream{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%s did not list the providers of %s: %w", p.Name, model, err)
	}
	if out == nil {
		out = []Upstream{}
	}
	return out, nil
}

// listsNoUpstreams tells the answers of a server without OpenRouter's endpoint listing
// from a failure: a refused key (401, 403) or a limit (429) is still an error.
func listsNoUpstreams(code int) bool {
	switch code {
	case http.StatusBadRequest, http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusNotImplemented:
		return true
	}
	return false
}
