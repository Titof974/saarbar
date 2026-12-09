package store

import (
	"errors"
	"testing"
)

func TestModelProvidersAreKeptAndChanged(t *testing.T) {
	s := open(t)
	p, err := s.AddModelProvider(ModelProvider{Name: " Local ", Kind: "ollama", URL: "http://localhost:11434", CreatedBy: "ana"})
	if err != nil {
		t.Fatal(err)
	}
	if p.ID == 0 || p.Name != "Local" || p.UpdatedBy != "ana" || p.CreatedAt == "" {
		t.Errorf("added = %+v", p)
	}
	if _, err := s.AddModelProvider(ModelProvider{Name: "Local", Kind: "openai", CreatedBy: "ana"}); !errors.Is(err, ErrExists) {
		t.Errorf("a second Local = %v, want ErrExists", err)
	}
	if _, err := s.AddModelProvider(ModelProvider{Name: "  ", CreatedBy: "ana"}); err == nil {
		t.Error("a provider without a name was kept")
	}
	cloud, err := s.AddModelProvider(ModelProvider{Name: "Cloud", Kind: "anthropic", APIKey: "v1:k:sealed", KeyHint: "0000", CreatedBy: "ana"})
	if err != nil {
		t.Fatal(err)
	}
	all, err := s.ModelProviders()
	if err != nil || len(all) != 2 || all[0].Name != "Cloud" || all[0].APIKey != "v1:k:sealed" {
		t.Fatalf("providers = %+v, %v", all, err)
	}

	cloud.Name, cloud.KeyHint, cloud.UpdatedBy = "Anthropic", "1111", "bob"
	if err := s.UpdateModelProvider(cloud); err != nil {
		t.Fatal(err)
	}
	got, err := s.ModelProvider(cloud.ID)
	if err != nil || got.Name != "Anthropic" || got.KeyHint != "1111" || got.UpdatedBy != "bob" || got.CreatedBy != "ana" {
		t.Errorf("changed = %+v, %v", got, err)
	}
	cloud.Name = "Local"
	if err := s.UpdateModelProvider(cloud); !errors.Is(err, ErrExists) {
		t.Errorf("renaming onto another = %v, want ErrExists", err)
	}
	cloud.Name = ""
	if err := s.UpdateModelProvider(cloud); err == nil {
		t.Error("a provider was renamed to nothing")
	}
	if err := s.UpdateModelProvider(ModelProvider{ID: 99, Name: "Gone"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("changing a provider that is not = %v, want ErrNotFound", err)
	}
	if _, err := s.ModelProvider(99); !errors.Is(err, ErrNotFound) {
		t.Errorf("reading a provider that is not = %v, want ErrNotFound", err)
	}
}

func TestATaskHoldsItsProvider(t *testing.T) {
	s := open(t)
	p, err := s.AddModelProvider(ModelProvider{Name: "Local", Kind: "ollama", CreatedBy: "ana"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetModelTask(ModelTask{Task: "read_articles", Provider: p.ID, Model: "gpt-oss:20b", UpdatedBy: "ana"}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetModelTask(ModelTask{Task: "read_articles", Provider: p.ID, Model: "qwen3:30b-a3b",
		Options: `{"effort":"low"}`, UpdatedBy: "bob"}); err != nil {
		t.Fatal(err)
	}
	tasks, err := s.ModelTasks()
	if err != nil || len(tasks) != 1 {
		t.Fatalf("tasks = %+v, %v", tasks, err)
	}
	if tk := tasks[0]; tk.ProviderName != "Local" || tk.Model != "qwen3:30b-a3b" || tk.Options != `{"effort":"low"}` || tk.UpdatedBy != "bob" {
		t.Errorf("task = %+v", tk)
	}
	if err := s.SetModelTask(ModelTask{Task: "embeddings", Provider: 99, Model: "m"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("a task given a provider that is not = %v, want ErrNotFound", err)
	}
	if err := s.DeleteModelProvider(p.ID); !errors.Is(err, ErrInUse) {
		t.Errorf("removing a provider a task uses = %v, want ErrInUse", err)
	}
	if err := s.ClearModelTask("read_articles"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteModelProvider(p.ID); err != nil {
		t.Errorf("removing a provider no task uses: %v", err)
	}
	if err := s.DeleteModelProvider(p.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("removing it again = %v, want ErrNotFound", err)
	}
}

func TestModelsAreSeededOnce(t *testing.T) {
	s := open(t)
	if seeded, err := s.ModelsSeeded(); err != nil || seeded {
		t.Fatalf("seeded before = %v, %v", seeded, err)
	}
	providers := []ModelProvider{{Name: "Ollama", Kind: "ollama", URL: "http://localhost:11434", Origin: OriginConfig, CreatedBy: "config.yaml"}}
	tasks := []ModelTask{
		{Task: "read_articles", ProviderName: "Ollama", Model: "gpt-oss:20b", UpdatedBy: "config.yaml"},
		{Task: "answer_questions", ProviderName: "Ollama", Model: "gpt-oss:20b", UpdatedBy: "config.yaml"},
	}
	done, err := s.SeedModels(providers, tasks)
	if err != nil || !done {
		t.Fatalf("seed = %v, %v", done, err)
	}
	got, _ := s.ModelTasks()
	if len(got) != 2 || got[0].ProviderName != "Ollama" || got[0].Options != "{}" {
		t.Errorf("seeded tasks = %+v", got)
	}
	// Once seeded, the configuration is not read again, even with nothing left.
	if err := s.ClearModelTask("read_articles"); err != nil {
		t.Fatal(err)
	}
	if done, err := s.SeedModels(providers, tasks); err != nil || done {
		t.Errorf("a second seed = %v, %v; want nothing done", done, err)
	}
	if seeded, _ := s.ModelsSeeded(); !seeded {
		t.Error("not recorded as seeded")
	}
}

func TestASeedNamingNoProviderIsUndone(t *testing.T) {
	s := open(t)
	_, err := s.SeedModels(nil, []ModelTask{{Task: "read_articles", ProviderName: "Gone", Model: "m"}})
	if err == nil {
		t.Fatal("a task naming no provider was seeded")
	}
	if seeded, _ := s.ModelsSeeded(); seeded {
		t.Error("a failed seed is recorded as done")
	}
	_, err = s.SeedModels([]ModelProvider{{Name: "A", Kind: "ollama"}, {Name: "A", Kind: "ollama"}}, nil)
	if err == nil {
		t.Error("two providers of one name were seeded")
	}
}

func TestATaskKeepsItsFallbacksInOrder(t *testing.T) {
	s := open(t)
	local, err := s.AddModelProvider(ModelProvider{Name: "Local", Kind: "ollama", CreatedBy: "ana"})
	if err != nil {
		t.Fatal(err)
	}
	cloud, err := s.AddModelProvider(ModelProvider{Name: "Cloud", Kind: "openai", CreatedBy: "ana"})
	if err != nil {
		t.Fatal(err)
	}
	task := ModelTask{Task: "read_articles", Provider: local.ID, Model: "gpt-oss:20b", UpdatedBy: "ana",
		Fallbacks: []ModelFallback{{Provider: cloud.ID, Model: "big", Options: `{"context":131072,"parallel":8}`},
			{Provider: local.ID, Model: "small"}}}
	if err := s.SetModelTask(task); err != nil {
		t.Fatal(err)
	}
	tasks, err := s.ModelTasks()
	if err != nil || len(tasks) != 1 {
		t.Fatalf("tasks = %+v, %v", tasks, err)
	}
	if f := tasks[0].Fallbacks; len(f) != 2 || f[0].ProviderName != "Cloud" || f[0].Model != "big" ||
		f[1].ProviderName != "Local" || f[1].Model != "small" {
		t.Errorf("fallbacks = %+v, want Cloud's big then Local's small", f)
	}
	// Each keeps its own options, none kept as none.
	if f := tasks[0].Fallbacks; f[0].Options != `{"context":131072,"parallel":8}` || f[1].Options != "{}" {
		t.Errorf("fallback options = %q and %q", f[0].Options, f[1].Options)
	}

	// A provider a task only falls back on is in use all the same.
	if err := s.DeleteModelProvider(cloud.ID); !errors.Is(err, ErrInUse) {
		t.Errorf("removing a provider a task falls back on = %v, want ErrInUse", err)
	}
	// A fallback on a provider that is not keeps nothing of the change.
	task.Fallbacks = []ModelFallback{{Provider: 99, Model: "gone"}}
	if err := s.SetModelTask(task); !errors.Is(err, ErrNotFound) {
		t.Errorf("a fallback on a provider that is not = %v, want ErrNotFound", err)
	}
	if tasks, _ := s.ModelTasks(); len(tasks[0].Fallbacks) != 2 {
		t.Errorf("a refused change left the fallbacks %+v", tasks[0].Fallbacks)
	}
	// Setting the task again replaces its fallbacks.
	task.Fallbacks = []ModelFallback{{Provider: local.ID, Model: "small"}}
	if err := s.SetModelTask(task); err != nil {
		t.Fatal(err)
	}
	if tasks, _ := s.ModelTasks(); len(tasks[0].Fallbacks) != 1 || tasks[0].Fallbacks[0].Model != "small" {
		t.Errorf("fallbacks after a change = %+v", tasks[0].Fallbacks)
	}
	if err := s.DeleteModelProvider(cloud.ID); err != nil {
		t.Errorf("removing a provider no task uses any more: %v", err)
	}
	if err := s.ClearModelTask("read_articles"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteModelProvider(local.ID); err != nil {
		t.Errorf("removing the provider of a cleared task and its fallback: %v", err)
	}
}
