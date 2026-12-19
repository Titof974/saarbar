// Package models holds the model each task uses: reading articles, answering questions,
// and embeddings.  The settings page chooses them, among the providers it keeps, and a
// change applies at once: each task holds a stand-in from the registry, which asks the
// registry for the current model every time it is used.
package models

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/canarytech-io/saarbar/internal/articles"
	"github.com/canarytech-io/saarbar/internal/config"
	"github.com/canarytech-io/saarbar/internal/embed"
	"github.com/canarytech-io/saarbar/internal/fetch"
	"github.com/canarytech-io/saarbar/internal/llm"
	"github.com/canarytech-io/saarbar/internal/secrets"
	"github.com/canarytech-io/saarbar/internal/store"
)

// The tasks a model is given.
const (
	TaskRead       = "read_articles"
	TaskAnswer     = "answer_questions"
	TaskEmbeddings = "embeddings"
)

// Tasks are the tasks, in the order the settings page lists them.
var Tasks = []string{TaskRead, TaskAnswer, TaskEmbeddings}

// The kinds of provider: the protocols the server speaks.
const (
	KindOpenAI    = "openai"
	KindOllama    = "ollama"
	KindAnthropic = "anthropic"
)

// Kinds are the kinds of provider.
var Kinds = []string{KindOpenAI, KindOllama, KindAnthropic}

// Options are what a task sets of its model besides its name.
type Options struct {
	// Effort is how long a thinking model thinks before reading an article: none, minimal,
	// low, medium or high.  Low unless set, where the server is asked.
	Effort string `json:"effort,omitempty"`
	// Context is how many tokens the model reads at once: Ollama is asked for it, and an
	// article longer than it is cut.  config.DefaultContext unless set.
	Context int `json:"context,omitempty"`
	// Revision names an embedding model's revision: a change of it indexes everything anew.
	Revision string `json:"revision,omitempty"`
	// DocumentPrefix and QueryPrefix are what an embedding model reads a document and a
	// query with; unset, those it is known to need.
	DocumentPrefix *string `json:"document_prefix,omitempty"`
	QueryPrefix    *string `json:"query_prefix,omitempty"`
	// Upstream names, in order, the providers OpenRouter is asked to send a reading or an
	// answer to, by their tags; UpstreamOnly sends it to no other.  Empty, it chooses.
	Upstream     []string `json:"upstream,omitempty"`
	UpstreamOnly bool     `json:"upstream_only,omitempty"`
	// KeepAlive is how long an Ollama keeps the model loaded once it is unused, as a
	// duration ("10m"), so that a model on a small machine frees its memory between
	// readings.  Empty, Ollama's own default, five minutes.
	KeepAlive string `json:"keep_alive,omitempty"`
	// Parallel is how many calls the task's models answer at once, from 1 to MaxParallel:
	// a server that takes several reads several articles at once.  Unset, one.
	Parallel int `json:"parallel,omitempty"`
}

// ErrNoKey is answered when a key is to be kept and the server was given no secret key.
var ErrNoKey = errors.New("the server has no secret key, so it keeps no API key: " +
	"set secrets.key_file or " + config.SecretKeyVariable + ", then restart it")

// Registry builds each task's model from the providers kept, and hands out stand-ins
// that use whichever model is current.
type Registry struct {
	Store *store.Store
	// Sealer opens the providers' keys; nil when the server was given no secret key.
	Sealer *secrets.Sealer
	// ConfigKeys are the keys a provider may read from the configuration, by the name its
	// ConfigKey gives, for one the first start could not seal.
	ConfigKeys map[string]string
	// Config is the configuration, whose models the settings page compares with its own;
	// nil compares nothing.
	Config *config.Config
	Log    *slog.Logger

	mu       sync.RWMutex
	reader   articles.Extractor
	answerer llm.Client
	embedder embed.Provider
	// problems are why a task's model could not be built, by task.
	problems map[string]string
	// gates bound the calls at once to each model of a task, by task and place.
	gates map[string]gate
}

// Load builds every task's model from what is kept.  A task whose provider cannot be used,
// such as one whose key will not open, is left without a model, and why is kept for the
// settings page; Load fails only when the database does.
func (r *Registry) Load() error {
	tasks, err := r.Store.ModelTasks()
	if err != nil {
		return err
	}
	providers, err := r.Store.ModelProviders()
	if err != nil {
		return err
	}
	byID := map[int64]store.ModelProvider{}
	for _, p := range providers {
		byID[p.ID] = p
	}
	var reader articles.Extractor
	var answerer llm.Client
	var embedder embed.Provider
	problems := map[string]string{}
	for _, t := range tasks {
		var opts Options
		if err := json.Unmarshal([]byte(t.Options), &opts); err != nil {
			problems[t.Task] = err.Error()
			r.Log.Error("a task's options cannot be read", "task", t.Task, "err", err)
			continue
		}
		var said []string
		switch t.Task {
		case TaskRead:
			var built []articles.Extractor
			built, said = build(r, t.Task, links(t, opts, byID), newReader,
				func(place int, m articles.Extractor, o Options) articles.Extractor {
					return gatedReader{m, r.gateFor(t.Task, place, parallelOf(o))}
				})
			if len(built) > 0 {
				reader = readChain{built, r.Log}
			}
		case TaskAnswer:
			var built []llm.Client
			built, said = build(r, t.Task, links(t, opts, byID), newAnswerer,
				func(place int, m llm.Client, o Options) llm.Client {
					return gatedAnswerer{m, r.gateFor(t.Task, place, parallelOf(o))}
				})
			if len(built) > 0 {
				answerer = answerChain{built, r.Log}
			}
		case TaskEmbeddings:
			// Embeddings fall back on no other model, whose vectors would not compare
			// with those the index holds.
			var built []embed.Provider
			built, said = build(r, t.Task, links(t, opts, byID)[:1], newEmbedder, nil)
			if len(built) > 0 {
				embedder = built[0]
			}
		}
		if len(said) > 0 {
			problems[t.Task] = strings.Join(said, "; ")
		}
	}
	r.mu.Lock()
	r.reader, r.answerer, r.embedder, r.problems = reader, answerer, embedder, problems
	r.mu.Unlock()
	return nil
}

// key is the provider's API key in clear: opened, read from the configuration, or none.
func (r *Registry) key(p store.ModelProvider) (string, error) {
	switch {
	case p.APIKey != "":
		if r.Sealer == nil {
			return "", fmt.Errorf("its key was sealed, and the server now has no secret key to open it")
		}
		key, err := r.Sealer.Open(p.APIKey)
		if errors.Is(err, secrets.ErrOtherKey) {
			return "", fmt.Errorf("its key was sealed under another secret key than the server's: give it again")
		}
		return key, err
	case p.ConfigKey != "":
		return r.ConfigKeys[p.ConfigKey], nil
	}
	return "", nil
}

// Problem says why a task has no model although one is set, empty when it has one or none.
func (r *Registry) Problem(task string) string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.problems[task]
}

// newReader builds the model that reads articles.
func newReader(p store.ModelProvider, key, model string, o Options) (articles.Extractor, error) {
	switch p.Kind {
	case KindAnthropic:
		return articles.NewClaude(model, key, p.URL), nil
	case KindOllama:
		// A model on a laptop takes its time over a long article.
		return &articles.Ollama{URL: p.URL, Model: model, Context: contextOf(o), KeepAlive: keepAliveOf(o),
			HTTP: fetch.ServiceClient(15 * time.Minute)}, nil
	case KindOpenAI:
		return &articles.OpenAI{URL: p.URL, Model: model, APIKey: key, Effort: effortOf(o),
			Context: contextOf(o), Route: routeOf(o), HTTP: fetch.ServiceClient(15 * time.Minute)}, nil
	}
	return nil, fmt.Errorf("%q is no kind of provider", p.Kind)
}

// newAnswerer builds the model that answers questions.
func newAnswerer(p store.ModelProvider, key, model string, o Options) (llm.Client, error) {
	switch p.Kind {
	case KindAnthropic:
		return llm.NewClaude(model, key, p.URL), nil
	case KindOllama:
		return &llm.Ollama{URL: p.URL, Model: model, Context: contextOf(o), KeepAlive: keepAliveOf(o),
			HTTP: fetch.ServiceClient(15 * time.Minute)}, nil
	case KindOpenAI:
		return &llm.OpenAI{URL: p.URL, Model: model, APIKey: key, Effort: effortOf(o), Route: routeOf(o),
			HTTP: fetch.ServiceClient(15 * time.Minute)}, nil
	}
	return nil, fmt.Errorf("%q is no kind of provider", p.Kind)
}

// newEmbedder builds the embedding model.  Ollama serves its embeddings behind the
// OpenAI-compatible API it also answers, under /v1.
func newEmbedder(p store.ModelProvider, key, model string, o Options) (embed.Provider, error) {
	url := p.URL
	switch p.Kind {
	case KindOllama:
		url = strings.TrimRight(url, "/") + "/v1"
	case KindOpenAI:
	default:
		return nil, fmt.Errorf("a %s provider serves no embedding model", p.Kind)
	}
	document, query := embed.Prefixes(model)
	if o.DocumentPrefix != nil {
		document = *o.DocumentPrefix
	}
	if o.QueryPrefix != nil {
		query = *o.QueryPrefix
	}
	return &embed.OpenAI{URL: url, Model: model, Revision: o.Revision, APIKey: key,
		DocumentPrefix: document, QueryPrefix: query, HTTP: fetch.ServiceClient(2 * time.Minute)}, nil
}

func contextOf(o Options) int {
	if o.Context > 0 {
		return o.Context
	}
	return config.DefaultContext
}

// keepAliveOf is the options' keep-alive, zero where none is set; SetTask refused any that
// does not parse.
func keepAliveOf(o Options) time.Duration {
	d, _ := time.ParseDuration(o.KeepAlive)
	return d
}

func routeOf(o Options) llm.Route {
	return llm.Route{Order: o.Upstream, Only: o.UpstreamOnly}
}

func effortOf(o Options) string {
	if o.Effort != "" {
		return o.Effort
	}
	return "low"
}

// current returns the models as they stand.
func (r *Registry) current() (articles.Extractor, llm.Client, embed.Provider) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.reader, r.answerer, r.embedder
}

// encode writes options as a task keeps them.
func encode(o Options) string {
	raw, err := json.Marshal(o)
	if err != nil {
		// Options are strings, numbers and pointers to strings, which always encode.
		panic(err)
	}
	return string(raw)
}
