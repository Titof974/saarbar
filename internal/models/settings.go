package models

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/canarytech-io/saarbar/internal/fetch"
	"github.com/canarytech-io/saarbar/internal/store"
)

// ErrInvalid wraps what a change asks that cannot be kept, which the caller answers as a
// bad request.
var ErrInvalid = errors.New("invalid")

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

// ProviderInput is a provider as the settings page sends it.  APIKey nil leaves the key
// as it is; empty removes it.
type ProviderInput struct {
	Name   string  `json:"name"`
	Kind   string  `json:"kind"`
	URL    string  `json:"url"`
	APIKey *string `json:"api_key"`
}

// TaskInput is a task's model as the settings page sends it, with the models it falls back
// on, in order, which replace those it had: none sent, it falls back on none.
type TaskInput struct {
	Provider  int64           `json:"provider"`
	Model     string          `json:"model"`
	Options   Options         `json:"options"`
	Fallbacks []FallbackInput `json:"fallbacks"`
}

// FallbackInput is a model a task falls back on, as the settings page sends it.  Its
// options are its own effort, context, keep-alive and calls at once, each the task's where
// it says none.
type FallbackInput struct {
	Provider int64   `json:"provider"`
	Model    string  `json:"model"`
	Options  Options `json:"options"`
}

// Fallback is a model a task falls back on, as the settings page shows it.
type Fallback struct {
	Provider     int64   `json:"provider"`
	ProviderName string  `json:"provider_name"`
	Model        string  `json:"model"`
	Options      Options `json:"options"`
}

// Settings is what the settings page shows.
type Settings struct {
	// Encryption says whether the server has a secret key, and so may keep API keys.
	Encryption bool       `json:"encryption"`
	Providers  []Provider `json:"providers"`
	Tasks      []Task     `json:"tasks"`
	// Drift is where the configuration names other models than the settings.
	Drift []string `json:"drift,omitempty"`
}

// Provider is a provider as the settings page shows it: never its key.
type Provider struct {
	store.ModelProvider
	// Key says where its key comes from: sealed, config, environment or none.
	Key    string   `json:"key"`
	UsedBy []string `json:"used_by"`
}

// Task is a task as the settings page shows it, with or without a model.
type Task struct {
	Task  string `json:"task"`
	Title string `json:"title"`
	// Model is empty when the task has none.
	Provider     int64   `json:"provider,omitempty"`
	ProviderName string  `json:"provider_name,omitempty"`
	Model        string  `json:"model,omitempty"`
	Options      Options `json:"options"`
	// Fallbacks are the models the task falls back on, in order, when its own refuses for
	// now or cannot be reached.
	Fallbacks []Fallback `json:"fallbacks,omitempty"`
	// Problem is why the model set cannot be used, empty when it can.
	Problem   string `json:"problem,omitempty"`
	UpdatedBy string `json:"updated_by,omitempty"`
	UpdatedAt string `json:"updated_at,omitempty"`
}

// Settings reads what the settings page shows, with where the configuration names other
// models.
func (r *Registry) Settings() (Settings, error) {
	providers, err := r.Store.ModelProviders()
	if err != nil {
		return Settings{}, err
	}
	tasks, err := r.Store.ModelTasks()
	if err != nil {
		return Settings{}, err
	}
	out := Settings{Encryption: r.Sealer != nil, Providers: []Provider{}}
	byTask := map[string]store.ModelTask{}
	for _, t := range tasks {
		byTask[t.Task] = t
	}
	for _, p := range providers {
		v := Provider{ModelProvider: p, Key: "none", UsedBy: []string{}}
		switch {
		case p.APIKey != "":
			v.Key = "sealed"
		case p.ConfigKey != "":
			v.Key = "config"
		case p.Kind == KindAnthropic && p.URL == "":
			// The SDK reads ANTHROPIC_API_KEY, or an `ant auth login` profile, for
			// Anthropic's own API only: see llm.ClaudeOptions.
			v.Key = "environment"
		}
		for _, t := range tasks {
			if t.Provider == p.ID || slices.ContainsFunc(t.Fallbacks, func(f store.ModelFallback) bool { return f.Provider == p.ID }) {
				v.UsedBy = append(v.UsedBy, t.Task)
			}
		}
		out.Providers = append(out.Providers, v)
	}
	for _, name := range Tasks {
		v := Task{Task: name, Title: TaskTitle(name)}
		if t, ok := byTask[name]; ok {
			v.Provider, v.ProviderName, v.Model = t.Provider, t.ProviderName, t.Model
			v.UpdatedBy, v.UpdatedAt = t.UpdatedBy, t.UpdatedAt
			_ = json.Unmarshal([]byte(t.Options), &v.Options)
			for _, f := range t.Fallbacks {
				shown := Fallback{Provider: f.Provider, ProviderName: f.ProviderName, Model: f.Model}
				_ = json.Unmarshal([]byte(f.Options), &shown.Options)
				v.Fallbacks = append(v.Fallbacks, shown)
			}
			v.Problem = r.Problem(name)
		}
		out.Tasks = append(out.Tasks, v)
	}
	if r.Config != nil {
		out.Drift = Drift(r.Config, tasks, providers)
	}
	return out, nil
}

// checkProvider validates what a provider is given.
func checkProvider(in ProviderInput) (ProviderInput, error) {
	in.Name, in.URL = strings.TrimSpace(in.Name), strings.TrimSpace(in.URL)
	if in.Name == "" || len(in.Name) > 60 {
		return in, invalid("a provider's name is 1 to 60 characters")
	}
	if !slices.Contains(Kinds, in.Kind) {
		return in, invalid("%q is none of %s", in.Kind, strings.Join(Kinds, ", "))
	}
	if in.URL == "" && in.Kind != KindAnthropic {
		return in, invalid("a %s provider needs its address", in.Kind)
	}
	if in.URL != "" {
		if err := fetch.CheckBase(in.URL); err != nil {
			return in, invalid("%v", err)
		}
		if u, _ := url.Parse(in.URL); u.User != nil {
			return in, invalid("a provider's address holds no user or password: give it a key")
		}
	}
	if in.APIKey != nil {
		key := strings.TrimSpace(*in.APIKey)
		in.APIKey = &key
	}
	return in, nil
}

// sameHost reports whether two addresses name the same scheme, host and port: a path
// changed on the same server keeps the key.  An empty address is Anthropic's own API.
func sameHost(a, b string) bool {
	if a == b {
		return true
	}
	ua, errA := url.Parse(a)
	ub, errB := url.Parse(b)
	return errA == nil && errB == nil && a != "" && b != "" &&
		strings.EqualFold(ua.Scheme, ub.Scheme) && strings.EqualFold(ua.Host, ub.Host)
}

// seal seals a key given, ErrNoKey when the server has no secret key to seal with.
func (r *Registry) seal(p *store.ModelProvider, key string) error {
	p.ConfigKey = ""
	if key == "" {
		p.APIKey, p.KeyHint = "", ""
		return nil
	}
	if r.Sealer == nil {
		return ErrNoKey
	}
	sealed, err := r.Sealer.Seal(key)
	if err != nil {
		return err
	}
	p.APIKey, p.KeyHint = sealed, Hint(key)
	return nil
}

// AddProvider keeps a new provider.
func (r *Registry) AddProvider(in ProviderInput, by string) (store.ModelProvider, error) {
	in, err := checkProvider(in)
	if err != nil {
		return store.ModelProvider{}, err
	}
	p := store.ModelProvider{Name: in.Name, Kind: in.Kind, URL: in.URL, CreatedBy: by}
	if in.APIKey != nil {
		if err := r.seal(&p, *in.APIKey); err != nil {
			return store.ModelProvider{}, err
		}
	}
	return r.Store.AddModelProvider(p)
}

// ChangeProvider changes a provider's name, address or key; its kind stays.  The tasks
// that use it take the change at once.
func (r *Registry) ChangeProvider(id int64, in ProviderInput, by string) (store.ModelProvider, error) {
	p, err := r.Store.ModelProvider(id)
	if err != nil {
		return store.ModelProvider{}, err
	}
	in.Kind = p.Kind
	if in, err = checkProvider(in); err != nil {
		return store.ModelProvider{}, err
	}
	// A key was given for an address: one that moves to another host goes without it,
	// unless a key comes with the move, so that whoever may change the address cannot
	// have the key sent where they choose.
	if in.APIKey == nil && !sameHost(p.URL, in.URL) {
		p.APIKey, p.KeyHint, p.ConfigKey = "", "", ""
	}
	p.Name, p.URL, p.UpdatedBy = in.Name, in.URL, by
	if in.APIKey != nil {
		if err := r.seal(&p, *in.APIKey); err != nil {
			return store.ModelProvider{}, err
		}
	}
	if err := r.Store.UpdateModelProvider(p); err != nil {
		return store.ModelProvider{}, err
	}
	return p, r.Load()
}

// RemoveProvider removes a provider no task uses.
func (r *Registry) RemoveProvider(id int64) error { return r.Store.DeleteModelProvider(id) }

// SetTask gives a task its model, which it uses from then on.
func (r *Registry) SetTask(task string, in TaskInput, by string) error {
	if !slices.Contains(Tasks, task) {
		return invalid("%q is no task: %s", task, strings.Join(Tasks, ", "))
	}
	in.Model = strings.TrimSpace(in.Model)
	if in.Model == "" || len(in.Model) > 200 {
		return invalid("a model's name is 1 to 200 characters")
	}
	p, err := r.Store.ModelProvider(in.Provider)
	if err != nil {
		return err
	}
	if task == TaskEmbeddings && p.Kind == KindAnthropic {
		return invalid("Anthropic serves no embedding model")
	}
	o := in.Options
	if err := checkOptions(task, p, o); err != nil {
		return err
	}
	fallbacks, err := r.checkFallbacks(task, in.Fallbacks)
	if err != nil {
		return err
	}
	if err := r.Store.SetModelTask(store.ModelTask{Task: task, Provider: p.ID, Model: in.Model,
		Options: encode(o), Fallbacks: fallbacks, UpdatedBy: by}); err != nil {
		return err
	}
	return r.Load()
}

// checkOptions refuses the options a task cannot give the model of a provider.
func checkOptions(task string, p store.ModelProvider, o Options) error {
	switch o.Effort {
	case "", "none", "minimal", "low", "medium", "high":
	default:
		return invalid("effort %q is none of none, minimal, low, medium and high", o.Effort)
	}
	if o.Context != 0 && (o.Context < 8192 || o.Context > 1<<21) {
		return invalid("a context of %d tokens is outside 8192 to 2097152", o.Context)
	}
	for _, prefix := range []*string{o.DocumentPrefix, o.QueryPrefix} {
		if prefix != nil && len(*prefix) > 200 {
			return invalid("a prefix is 200 characters at most")
		}
	}
	if len(o.Revision) > 200 {
		return invalid("a revision is 200 characters at most")
	}
	if err := checkUpstream(task, p, o); err != nil {
		return err
	}
	if err := checkKeepAlive(task, p, o); err != nil {
		return err
	}
	return checkParallel(task, o)
}

// checkFallbacks validates the models a task falls back on, and the options of each against
// its own provider: a keep-alive is an Ollama's, wherever the task's own model runs.  The
// upstream providers name the task's own model's, and an embedding's options are none of a
// fallback's.  Embeddings fall back on none: another model's vectors do not compare with
// those the index holds.
func (r *Registry) checkFallbacks(task string, in []FallbackInput) ([]store.ModelFallback, error) {
	if len(in) == 0 {
		return nil, nil
	}
	if task == TaskEmbeddings {
		return nil, invalid("embeddings fall back on no other model, whose vectors would not compare with the index's")
	}
	if len(in) > MaxFallbacks {
		return nil, invalid("a task falls back on %d models at most", MaxFallbacks)
	}
	out := make([]store.ModelFallback, len(in))
	for i, f := range in {
		f.Model = strings.TrimSpace(f.Model)
		if f.Model == "" || len(f.Model) > 200 {
			return nil, invalid("a fallback model's name is 1 to 200 characters")
		}
		o := f.Options
		if len(o.Upstream) > 0 || o.UpstreamOnly || o.Revision != "" || o.DocumentPrefix != nil || o.QueryPrefix != nil {
			return nil, invalid("a fallback takes an effort, a context, a keep-alive and calls at once, no other option")
		}
		p, err := r.Store.ModelProvider(f.Provider)
		if err != nil {
			return nil, err
		}
		if err := checkOptions(task, p, o); err != nil {
			return nil, fmt.Errorf("the fallback %s: %w", f.Model, err)
		}
		out[i] = store.ModelFallback{Provider: f.Provider, Model: f.Model, Options: encode(o)}
	}
	return out, nil
}

// ClearTask leaves a task without a model, which turns it off.
func (r *Registry) ClearTask(task string) error {
	if !slices.Contains(Tasks, task) {
		return invalid("%q is no task: %s", task, strings.Join(Tasks, ", "))
	}
	if err := r.Store.ClearModelTask(task); err != nil {
		return err
	}
	return r.Load()
}
