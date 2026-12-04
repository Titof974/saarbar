package models

import (
	"fmt"
	"log/slog"
	"strings"

	"github.com/canarytech-io/saarbar/internal/config"
	"github.com/canarytech-io/saarbar/internal/secrets"
	"github.com/canarytech-io/saarbar/internal/store"
)

// The configuration's keys a provider the first start made may read its key from.
const (
	ConfigExtractorKey  = "articles.extractor.api_key"
	ConfigEmbeddingsKey = "embeddings.api_key"
)

// seededBy is who the first start records as having set what it took from the
// configuration.
const seededBy = "config.yaml"

// ConfigKeys are the configuration's keys a provider may read in place of a sealed one.
func ConfigKeys(cfg *config.Config) map[string]string {
	return map[string]string{
		ConfigExtractorKey:  cfg.Articles.Extractor.APIKey,
		ConfigEmbeddingsKey: cfg.Embeddings.APIKey,
	}
}

// Seed turns the models the configuration names into providers and tasks, the first time
// it names any: from then on the settings page rules, and the configuration's models are
// only compared with what it holds.  A key the configuration gives is sealed when the
// server has a secret key, and otherwise read from the configuration by the provider.  It
// answers whether it seeded.
func Seed(db *store.Store, cfg *config.Config, sealer *secrets.Sealer) (bool, error) {
	if seeded, err := db.ModelsSeeded(); err != nil || seeded {
		return false, err
	}
	var providers []store.ModelProvider
	var tasks []store.ModelTask
	keyed := func(p store.ModelProvider, key, configKey string) (store.ModelProvider, error) {
		if key == "" {
			return p, nil
		}
		if sealer == nil {
			p.ConfigKey = configKey
			return p, nil
		}
		sealed, err := sealer.Seal(key)
		if err != nil {
			return p, err
		}
		p.APIKey, p.KeyHint = sealed, Hint(key)
		return p, nil
	}
	if e := cfg.Articles.Extractor; e.Kind != "" {
		p, err := keyed(store.ModelProvider{Name: extractorName(e.Kind), Kind: extractorKind(e.Kind), URL: e.URL,
			Origin: store.OriginConfig, CreatedBy: seededBy}, e.APIKey, ConfigExtractorKey)
		if err != nil {
			return false, err
		}
		providers = append(providers, p)
		opts := encode(Options{Effort: e.Effort, Context: e.Context})
		for _, task := range []string{TaskRead, TaskAnswer} {
			tasks = append(tasks, store.ModelTask{Task: task, ProviderName: p.Name, Model: e.Model,
				Options: opts, UpdatedBy: seededBy})
		}
	}
	if e := cfg.Embeddings; e.Enabled() {
		name := "Embeddings server"
		// An Ollama that reads the articles serves the embeddings at its /v1 too: one
		// provider holds both.
		if x := cfg.Articles.Extractor; x.Kind == config.ExtractorOllama &&
			strings.TrimSuffix(strings.TrimRight(e.URL, "/"), "/v1") == strings.TrimRight(x.URL, "/") {
			name = providers[0].Name
		} else {
			p, err := keyed(store.ModelProvider{Name: name, Kind: KindOpenAI, URL: e.URL,
				Origin: store.OriginConfig, CreatedBy: seededBy}, e.APIKey, ConfigEmbeddingsKey)
			if err != nil {
				return false, err
			}
			providers = append(providers, p)
		}
		tasks = append(tasks, store.ModelTask{Task: TaskEmbeddings, ProviderName: name, Model: e.Model,
			Options:   encode(Options{Revision: e.Revision, DocumentPrefix: e.DocumentPrefix, QueryPrefix: e.QueryPrefix}),
			UpdatedBy: seededBy})
	}
	if len(providers) == 0 {
		// Nothing to take: a model the configuration names later is taken then.
		return false, nil
	}
	return db.SeedModels(providers, tasks)
}

// extractorKind is the kind of provider an articles.extractor kind is.
func extractorKind(kind string) string {
	switch kind {
	case config.ExtractorClaude:
		return KindAnthropic
	case config.ExtractorOllama:
		return KindOllama
	}
	return KindOpenAI
}

func extractorName(kind string) string {
	switch kind {
	case config.ExtractorClaude:
		return "Anthropic"
	case config.ExtractorOllama:
		return "Ollama"
	}
	return "OpenAI-compatible server"
}

// Hint is what is shown of a key: its last four characters, when it is long enough that
// they give nothing away.
func Hint(key string) string {
	if len(key) < 16 {
		return ""
	}
	return key[len(key)-4:]
}

// Drift says where the configuration names another model than the settings give a task,
// once the settings rule: the settings apply, and the configuration is only out of date.
func Drift(cfg *config.Config, tasks []store.ModelTask, providers []store.ModelProvider) []string {
	byTask := map[string]store.ModelTask{}
	for _, t := range tasks {
		byTask[t.Task] = t
	}
	byID := map[int64]store.ModelProvider{}
	for _, p := range providers {
		byID[p.ID] = p
	}
	var out []string
	differs := func(section, task, model, url string) {
		t, ok := byTask[task]
		if !ok {
			out = append(out, fmt.Sprintf("config.yaml's %s names %s, and the settings give %s no model: the settings apply",
				section, model, TaskTitle(task)))
			return
		}
		p := byID[t.Provider]
		if t.Model != model || (url != "" && strings.TrimRight(p.URL, "/") != strings.TrimRight(url, "/") &&
			strings.TrimRight(p.URL, "/")+"/v1" != strings.TrimRight(url, "/")) {
			out = append(out, fmt.Sprintf("config.yaml's %s names %s, and the settings give %s %s of %s: the settings apply",
				section, model, TaskTitle(task), t.Model, p.Name))
		}
	}
	if e := cfg.Articles.Extractor; e.Kind != "" {
		differs("articles.extractor", TaskRead, e.Model, e.URL)
	}
	if e := cfg.Embeddings; e.Enabled() {
		differs("embeddings", TaskEmbeddings, e.Model, e.URL)
	}
	return out
}

// TaskTitle is how a task is named in a sentence.
func TaskTitle(task string) string {
	switch task {
	case TaskRead:
		return "reading articles"
	case TaskAnswer:
		return "answering questions"
	case TaskEmbeddings:
		return "embeddings"
	}
	return task
}

// Open makes the registry the server starts with: it takes the configuration's models the
// first time it names any, loads each task's model, and reads the settings, whose drift
// and tasks the start logs.  It answers whether it seeded.
func Open(db *store.Store, cfg *config.Config, sealer *secrets.Sealer, log *slog.Logger) (*Registry, Settings, bool, error) {
	seeded, err := Seed(db, cfg, sealer)
	if err != nil {
		return nil, Settings{}, false, fmt.Errorf("taking the configuration's models: %w", err)
	}
	r := &Registry{Store: db, Sealer: sealer, ConfigKeys: ConfigKeys(cfg), Config: cfg, Log: log}
	if err := r.Load(); err != nil {
		return nil, Settings{}, false, fmt.Errorf("loading the models: %w", err)
	}
	settings, err := r.Settings()
	return r, settings, seeded, err
}
