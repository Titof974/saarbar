package models

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	"github.com/canarytech-io/saarbar/internal/articles"
	"github.com/canarytech-io/saarbar/internal/config"
	"github.com/canarytech-io/saarbar/internal/embed"
	"github.com/canarytech-io/saarbar/internal/llm"
	"github.com/canarytech-io/saarbar/internal/secrets"
	"github.com/canarytech-io/saarbar/internal/store"
)

func openStore(t *testing.T) *store.Store {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

// testSealer seals under a key made for the tests.
func testSealer(t *testing.T) *secrets.Sealer {
	t.Helper()
	s, err := secrets.New(bytes.Repeat([]byte{9}, secrets.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func registry(t *testing.T, db *store.Store, sealer *secrets.Sealer, configKeys map[string]string) *Registry {
	t.Helper()
	r := &Registry{Store: db, Sealer: sealer, ConfigKeys: configKeys, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if err := r.Load(); err != nil {
		t.Fatal(err)
	}
	return r
}

func ptr[T any](v T) *T { return &v }

func TestSeedTakesTheConfigurationsModelsOnce(t *testing.T) {
	db := openStore(t)
	cfg := &config.Config{}
	if done, err := Seed(db, cfg, nil); err != nil || done {
		t.Fatalf("seeding a configuration naming no model = %v, %v", done, err)
	}
	if seeded, _ := db.ModelsSeeded(); seeded {
		t.Fatal("a configuration naming no model is recorded as seeded, so a model named later is never taken")
	}
	cfg.Articles.Extractor = config.Extractor{Kind: config.ExtractorOllama, URL: "http://localhost:11434",
		Model: "gpt-oss:20b", Context: 32768}
	cfg.Embeddings = config.Embeddings{URL: "http://localhost:11434/v1", Model: "nomic-embed-text", Revision: "r1"}
	if done, err := Seed(db, cfg, nil); err != nil || !done {
		t.Fatalf("seed = %v, %v", done, err)
	}
	providers, _ := db.ModelProviders()
	if len(providers) != 1 || providers[0].Name != "Ollama" || providers[0].Kind != KindOllama || providers[0].Origin != store.OriginConfig {
		t.Fatalf("providers = %+v; want one Ollama for the reading and the embeddings", providers)
	}
	tasks, _ := db.ModelTasks()
	if len(tasks) != 3 {
		t.Fatalf("tasks = %+v", tasks)
	}
	for _, task := range tasks {
		if task.ProviderName != "Ollama" || task.UpdatedBy != "config.yaml" {
			t.Errorf("task = %+v", task)
		}
	}
	if tasks[2].Task != TaskRead || tasks[2].Model != "gpt-oss:20b" || !strings.Contains(tasks[2].Options, `"context":32768`) {
		t.Errorf("reading = %+v", tasks[2])
	}
	if tasks[1].Task != TaskEmbeddings || !strings.Contains(tasks[1].Options, `"revision":"r1"`) {
		t.Errorf("embeddings = %+v", tasks[1])
	}
	if done, _ := Seed(db, cfg, nil); done {
		t.Error("seeded a second time")
	}
}

func TestSeedSealsAKeyOrLeavesItInTheConfiguration(t *testing.T) {
	const key = "test-key-0000-not-a-real-key"
	cfg := &config.Config{}
	cfg.Articles.Extractor = config.Extractor{Kind: config.ExtractorClaude, Model: "claude-opus-5-5", APIKey: key}
	cfg.Embeddings = config.Embeddings{URL: "https://embeddings.example.org/v1", Model: "e5", APIKey: key}

	sealed := openStore(t)
	sealer := testSealer(t)
	if _, err := Seed(sealed, cfg, sealer); err != nil {
		t.Fatal(err)
	}
	providers, _ := sealed.ModelProviders()
	if len(providers) != 2 || providers[0].Name != "Anthropic" || providers[1].Name != "Embeddings server" {
		t.Fatalf("providers = %+v", providers)
	}
	for _, p := range providers {
		if p.ConfigKey != "" || p.KeyHint != "-key" || strings.Contains(p.APIKey, key) {
			t.Errorf("provider = %+v; want its key sealed", p)
		}
		if open, err := sealer.Open(p.APIKey); err != nil || open != key {
			t.Errorf("the sealed key opens to %q, %v", open, err)
		}
	}

	kept := openStore(t)
	if _, err := Seed(kept, cfg, nil); err != nil {
		t.Fatal(err)
	}
	providers, _ = kept.ModelProviders()
	if providers[0].APIKey != "" || providers[0].ConfigKey != ConfigExtractorKey || providers[1].ConfigKey != ConfigEmbeddingsKey {
		t.Errorf("providers = %+v; want the keys read from the configuration", providers)
	}
	r := registry(t, kept, nil, ConfigKeys(cfg))
	if got, err := r.key(providers[0]); err != nil || got != key {
		t.Errorf("the configuration's key = %q, %v", got, err)
	}
	if !r.Reader().Ready() || r.Reader().Name() != "claude:claude-opus-5-5" || r.Answerer().Name() != "claude:claude-opus-5-5" {
		t.Errorf("reader %s, answerer %s", r.Reader().Name(), r.Answerer().Name())
	}
}

func TestATaskWithoutAModelSaysSo(t *testing.T) {
	r := registry(t, openStore(t), nil, nil)
	ctx := context.Background()
	if r.Reader().Ready() || r.Reader().Name() != "none" {
		t.Errorf("reader = %s", r.Reader().Name())
	}
	if _, err := r.Reader().Extract(ctx, "an article"); !errors.Is(err, articles.ErrNoModel) {
		t.Errorf("Extract = %v, want articles.ErrNoModel", err)
	}
	if r.Answerer().Ready() || r.Answerer().Name() != "none" {
		t.Errorf("answerer = %s", r.Answerer().Name())
	}
	if _, err := r.Answerer().Complete(ctx, llm.Request{}); !errors.Is(err, llm.ErrNoModel) {
		t.Errorf("Complete = %v, want llm.ErrNoModel", err)
	}
	e := r.Embedder()
	if e.Ready() || e.Info() != (embed.Info{}) {
		t.Errorf("embedder = %+v", e.Info())
	}
	for _, err := range []error{e.Probe(ctx), func() error { _, err := e.EmbedQuery(ctx, "q"); return err }(),
		func() error { _, err := e.EmbedDocuments(ctx, []string{"d"}); return err }()} {
		if !errors.Is(err, embed.ErrNoModel) {
			t.Errorf("embedder = %v, want embed.ErrNoModel", err)
		}
	}
}

func TestAChangedTaskTakesEffectAtOnce(t *testing.T) {
	db := openStore(t)
	r := registry(t, db, testSealer(t), nil)
	reader, answerer, embedder := r.Reader(), r.Answerer(), r.Embedder()
	local, err := r.AddProvider(ProviderInput{Name: "Local", Kind: KindOllama, URL: "http://localhost:11434"}, "ana")
	if err != nil {
		t.Fatal(err)
	}
	for task, model := range map[string]string{TaskRead: "gpt-oss:20b", TaskAnswer: "qwen3:30b-a3b", TaskEmbeddings: "nomic-embed-text"} {
		if err := r.SetTask(task, TaskInput{Provider: local.ID, Model: model}, "ana"); err != nil {
			t.Fatal(err)
		}
	}
	if reader.Name() != "ollama:gpt-oss:20b" || answerer.Name() != "ollama:qwen3:30b-a3b" {
		t.Errorf("reader %s, answerer %s: the stand-ins handed out before do not follow", reader.Name(), answerer.Name())
	}
	if info := embedder.Info(); info.Model != "nomic-embed-text" || !strings.Contains(info.Preprocessing, "search_document: ") {
		t.Errorf("embedder = %+v; want nomic-embed-text with its prefixes", info)
	}
	cloud, err := r.AddProvider(ProviderInput{Name: "Server", Kind: KindOpenAI, URL: "https://models.example.org/v1",
		APIKey: ptr("test-key-1111-not-a-real-key")}, "ana")
	if err != nil {
		t.Fatal(err)
	}
	if err := r.SetTask(TaskAnswer, TaskInput{Provider: cloud.ID, Model: "big", Options: Options{Effort: "medium"}}, "bob"); err != nil {
		t.Fatal(err)
	}
	if answerer.Name() != "openai:big" {
		t.Errorf("answerer = %s", answerer.Name())
	}
	if err := r.ClearTask(TaskRead); err != nil {
		t.Fatal(err)
	}
	if reader.Ready() {
		t.Error("a cleared task still has a model")
	}
}

func TestAKeyThatWillNotOpenLeavesItsTasksWithoutAModel(t *testing.T) {
	db := openStore(t)
	r := registry(t, db, testSealer(t), nil)
	p, err := r.AddProvider(ProviderInput{Name: "Cloud", Kind: KindAnthropic, APIKey: ptr("test-key-2222-not-a-real-key")}, "ana")
	if err != nil {
		t.Fatal(err)
	}
	if err := r.SetTask(TaskRead, TaskInput{Provider: p.ID, Model: "claude-opus-5-5"}, "ana"); err != nil {
		t.Fatal(err)
	}
	keyless := registry(t, db, nil, nil)
	if keyless.Reader().Ready() || !strings.Contains(keyless.Problem(TaskRead), "no secret key") {
		t.Errorf("without the secret key: ready %v, problem %q", keyless.Reader().Ready(), keyless.Problem(TaskRead))
	}
	other, _ := secrets.New(bytes.Repeat([]byte{8}, secrets.KeySize))
	rekeyed := registry(t, db, other, nil)
	if rekeyed.Reader().Ready() || !strings.Contains(rekeyed.Problem(TaskRead), "another secret key") {
		t.Errorf("under another key: ready %v, problem %q", rekeyed.Reader().Ready(), rekeyed.Problem(TaskRead))
	}
}

func TestTheSettingsRefuseWhatCannotBeKept(t *testing.T) {
	db := openStore(t)
	keyless := registry(t, db, nil, nil)
	if _, err := keyless.AddProvider(ProviderInput{Name: "Cloud", Kind: KindOpenAI, URL: "https://models.example.org/v1",
		APIKey: ptr("test-key-3333-not-a-real-key")}, "ana"); !errors.Is(err, ErrNoKey) {
		t.Errorf("a key without a secret key = %v, want ErrNoKey", err)
	}
	for _, in := range []ProviderInput{
		{Name: "", Kind: KindOllama, URL: "http://localhost:11434"},
		{Name: strings.Repeat("n", 61), Kind: KindOllama, URL: "http://localhost:11434"},
		{Name: "Other", Kind: "gemini", URL: "https://example.org"},
		{Name: "No address", Kind: KindOllama},
		{Name: "Not http", Kind: KindOpenAI, URL: "file:///etc/passwd"},
		{Name: "With a user", Kind: KindOpenAI, URL: "https://user:pass@example.org/v1"},
	} {
		if _, err := keyless.AddProvider(in, "ana"); !errors.Is(err, ErrInvalid) {
			t.Errorf("AddProvider(%+v) = %v, want ErrInvalid", in, err)
		}
	}
	local, err := keyless.AddProvider(ProviderInput{Name: "Local", Kind: KindOllama, URL: "http://localhost:11434"}, "ana")
	if err != nil {
		t.Fatal(err)
	}
	anthropic, err := keyless.AddProvider(ProviderInput{Name: "Anthropic", Kind: KindAnthropic}, "ana")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		task string
		in   TaskInput
	}{
		{"summarising", TaskInput{Provider: local.ID, Model: "m"}},
		{TaskRead, TaskInput{Provider: local.ID, Model: " "}},
		{TaskRead, TaskInput{Provider: local.ID, Model: "m", Options: Options{Effort: "max"}}},
		{TaskRead, TaskInput{Provider: local.ID, Model: "m", Options: Options{Context: 4096}}},
		{TaskEmbeddings, TaskInput{Provider: local.ID, Model: "m", Options: Options{QueryPrefix: ptr(strings.Repeat("p", 201))}}},
		{TaskEmbeddings, TaskInput{Provider: local.ID, Model: "m", Options: Options{Revision: strings.Repeat("r", 201)}}},
		{TaskEmbeddings, TaskInput{Provider: anthropic.ID, Model: "claude-opus-5-5"}},
	} {
		if err := keyless.SetTask(c.task, c.in, "ana"); !errors.Is(err, ErrInvalid) {
			t.Errorf("SetTask(%s, %+v) = %v, want ErrInvalid", c.task, c.in, err)
		}
	}
	if err := keyless.SetTask(TaskRead, TaskInput{Provider: 99, Model: "m"}, "ana"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("a task given a provider that is not = %v", err)
	}
	if err := keyless.ClearTask("summarising"); !errors.Is(err, ErrInvalid) {
		t.Errorf("clearing a task that is not = %v", err)
	}
	if _, err := keyless.ChangeProvider(99, ProviderInput{Name: "x"}, "ana"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("changing a provider that is not = %v", err)
	}
	if _, err := keyless.ChangeProvider(local.ID, ProviderInput{Name: "Local", URL: "nope"}, "ana"); !errors.Is(err, ErrInvalid) {
		t.Errorf("changing to a bad address = %v", err)
	}
}

func TestTheSettingsShowWhereEachKeyComesFrom(t *testing.T) {
	db := openStore(t)
	cfg := &config.Config{}
	cfg.Articles.Extractor = config.Extractor{Kind: config.ExtractorOpenAI, URL: "http://localhost:8080/v1", Model: "local-model",
		APIKey: "test-key-4444-not-a-real-key"}
	if _, err := Seed(db, cfg, nil); err != nil {
		t.Fatal(err)
	}
	r := registry(t, db, testSealer(t), ConfigKeys(cfg))
	sealed, err := r.AddProvider(ProviderInput{Name: "Sealed", Kind: KindOpenAI, URL: "https://models.example.org/v1",
		APIKey: ptr("test-key-5555-not-a-real-key")}, "ana")
	if err != nil || sealed.KeyHint != "-key" {
		t.Fatalf("added = %+v, %v", sealed, err)
	}
	if _, err := r.AddProvider(ProviderInput{Name: "Anthropic", Kind: KindAnthropic}, "ana"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.AddProvider(ProviderInput{Name: "Local", Kind: KindOllama, URL: "http://localhost:11434"}, "ana"); err != nil {
		t.Fatal(err)
	}
	r.Config = cfg
	s, err := r.Settings()
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]string{}
	for _, p := range s.Providers {
		keys[p.Name] = p.Key
	}
	if keys["OpenAI-compatible server"] != "config" || keys["Sealed"] != "sealed" || keys["Anthropic"] != "environment" || keys["Local"] != "none" {
		t.Errorf("keys = %v", keys)
	}
	if !s.Encryption || len(s.Tasks) != 3 || s.Tasks[0].Model != "local-model" || s.Tasks[2].Model != "" || len(s.Drift) != 0 {
		t.Errorf("settings = %+v", s)
	}
	if s.Providers[2].UsedBy == nil || len(s.Providers[2].UsedBy) != 2 {
		t.Errorf("used by = %+v", s.Providers[2])
	}

	// A new key replaces the configuration's, and an empty one removes it.
	seeded := s.Providers[2]
	changed, err := r.ChangeProvider(seeded.ID, ProviderInput{Name: "Mine", URL: seeded.URL, APIKey: ptr("test-key-6666-not-a-real-key")}, "bob")
	if err != nil || changed.ConfigKey != "" || changed.APIKey == "" || changed.Kind != KindOpenAI || changed.UpdatedBy != "bob" {
		t.Errorf("changed = %+v, %v", changed, err)
	}
	cleared, err := r.ChangeProvider(seeded.ID, ProviderInput{Name: "Mine", URL: seeded.URL, APIKey: ptr("")}, "bob")
	if err != nil || cleared.APIKey != "" || cleared.KeyHint != "" {
		t.Errorf("cleared = %+v, %v", cleared, err)
	}
	if err := r.RemoveProvider(seeded.ID); !errors.Is(err, store.ErrInUse) {
		t.Errorf("removing a provider in use = %v", err)
	}

	// The configuration later naming another model is drift: the settings apply.
	cfg.Articles.Extractor.Model = "another-model"
	cfg.Embeddings = config.Embeddings{URL: "http://localhost:11434/v1", Model: "nomic-embed-text"}
	s, _ = r.Settings()
	if len(s.Drift) != 2 || !strings.Contains(s.Drift[0], "another-model") || !strings.Contains(s.Drift[1], "no model") {
		t.Errorf("drift = %q", s.Drift)
	}
}

func TestOpenTakesTheConfigurationAndLoads(t *testing.T) {
	db := openStore(t)
	cfg := &config.Config{}
	cfg.Articles.Extractor = config.Extractor{Kind: config.ExtractorOllama, URL: "http://localhost:11434", Model: "gpt-oss:20b"}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	r, settings, seeded, err := Open(db, cfg, nil, log)
	if err != nil || !seeded || !r.Reader().Ready() || settings.Tasks[0].Model != "gpt-oss:20b" || settings.Encryption {
		t.Fatalf("open = %+v, %v, %v", settings, seeded, err)
	}
	if _, _, seeded, err := Open(db, cfg, nil, log); err != nil || seeded {
		t.Errorf("a second start seeded %v, %v", seeded, err)
	}
	closed := openStore(t)
	closed.Close()
	if _, _, _, err := Open(closed, cfg, nil, log); err == nil {
		t.Error("opened a database that does not answer")
	}
}
