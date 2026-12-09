package store

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// ModelProvider is a server that runs models, as the settings page keeps it.
type ModelProvider struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
	// Kind is the protocol it speaks: openai, ollama or anthropic.
	Kind string `json:"kind"`
	// URL is where it answers; empty for Anthropic's own API.
	URL string `json:"url"`
	// APIKey is the key sealed under the server's secret key, empty for none.  It never
	// leaves the server.
	APIKey string `json:"-"`
	// KeyHint is the key's last characters, which say which key is held without giving it.
	KeyHint string `json:"key_hint,omitempty"`
	// ConfigKey names the configuration's key the provider reads its key from, when the
	// first start had no secret key to seal it with.
	ConfigKey string `json:"config_key,omitempty"`
	// Origin is "config" for a provider the first start made from the configuration.
	Origin    string `json:"origin,omitempty"`
	CreatedBy string `json:"created_by"`
	CreatedAt string `json:"created_at"`
	UpdatedBy string `json:"updated_by"`
	UpdatedAt string `json:"updated_at"`
}

// ModelTask is the model a task uses.
type ModelTask struct {
	Task     string `json:"task"`
	Provider int64  `json:"provider"`
	// ProviderName is the provider's name, which a read fills and a seed names it by.
	ProviderName string `json:"provider_name"`
	Model        string `json:"model"`
	// Options are the task's settings for the model, as JSON: its reasoning effort, its
	// context, an embedding model's revision and prefixes.
	Options string `json:"options"`
	// Fallbacks are the models the task falls back on, in order, when its own refuses for
	// now or cannot be reached.
	Fallbacks []ModelFallback `json:"fallbacks,omitempty"`
	UpdatedBy string          `json:"updated_by"`
	UpdatedAt string          `json:"updated_at"`
}

// ModelFallback is a model a task falls back on.
type ModelFallback struct {
	Provider     int64  `json:"provider"`
	ProviderName string `json:"provider_name"`
	Model        string `json:"model"`
	// Options are the fallback's own settings for its model, as JSON, each the task's
	// where it says none.
	Options string `json:"options"`
}

// OriginConfig marks a provider the first start made from the configuration.
const OriginConfig = "config"

const providerColumns = `id, name, kind, url, api_key, key_hint, config_key, origin,
	created_by, created_at, updated_by, updated_at`

func scanProvider(row interface{ Scan(...any) error }) (ModelProvider, error) {
	var p ModelProvider
	err := row.Scan(&p.ID, &p.Name, &p.Kind, &p.URL, &p.APIKey, &p.KeyHint, &p.ConfigKey, &p.Origin,
		&p.CreatedBy, &p.CreatedAt, &p.UpdatedBy, &p.UpdatedAt)
	return p, err
}

// ModelProviders reads every provider, by name.
func (s *Store) ModelProviders() ([]ModelProvider, error) {
	rows, err := s.db.Query(`SELECT ` + providerColumns + ` FROM model_provider ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ModelProvider
	for rows.Next() {
		p, err := scanProvider(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// ModelProvider reads one provider, ErrNotFound when there is none.
func (s *Store) ModelProvider(id int64) (ModelProvider, error) {
	p, err := scanProvider(s.db.QueryRow(`SELECT `+providerColumns+` FROM model_provider WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return ModelProvider{}, ErrNotFound
	}
	return p, err
}

// AddModelProvider keeps a new provider and returns it, ErrExists when its name is taken.
func (s *Store) AddModelProvider(p ModelProvider) (ModelProvider, error) {
	return addProvider(s.db, p)
}

func addProvider(db interface {
	Exec(string, ...any) (sql.Result, error)
}, p ModelProvider) (ModelProvider, error) {
	p.Name = strings.TrimSpace(p.Name)
	if p.Name == "" {
		return ModelProvider{}, errors.New("a provider needs a name")
	}
	now := Now()
	p.CreatedAt, p.UpdatedAt, p.UpdatedBy = now, now, p.CreatedBy
	res, err := db.Exec(`INSERT INTO model_provider (name, kind, url, api_key, key_hint, config_key, origin,
		created_by, created_at, updated_by, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(name) DO NOTHING`, p.Name, p.Kind, p.URL, p.APIKey, p.KeyHint, p.ConfigKey, p.Origin,
		p.CreatedBy, p.CreatedAt, p.UpdatedBy, p.UpdatedAt)
	if err != nil {
		return ModelProvider{}, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return ModelProvider{}, err
	} else if n == 0 {
		return ModelProvider{}, ErrExists
	}
	p.ID, err = res.LastInsertId()
	return p, err
}

// UpdateModelProvider replaces what can change of a provider: its name, address and key.
// ErrNotFound when it is gone, ErrExists when the new name is another's.
func (s *Store) UpdateModelProvider(p ModelProvider) error {
	p.Name = strings.TrimSpace(p.Name)
	if p.Name == "" {
		return errors.New("a provider needs a name")
	}
	var other int64
	err := s.db.QueryRow(`SELECT id FROM model_provider WHERE name = ? AND id != ?`, p.Name, p.ID).Scan(&other)
	if err == nil {
		return ErrExists
	} else if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	res, err := s.db.Exec(`UPDATE model_provider SET name = ?, url = ?, api_key = ?, key_hint = ?,
		config_key = ?, updated_by = ?, updated_at = ? WHERE id = ?`,
		p.Name, p.URL, p.APIKey, p.KeyHint, p.ConfigKey, p.UpdatedBy, Now(), p.ID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteModelProvider removes a provider no task uses, nor falls back on: ErrInUse when one does,
// ErrNotFound when there is none.
func (s *Store) DeleteModelProvider(id int64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var used int
	if err := tx.QueryRow(`SELECT (SELECT COUNT(*) FROM model_task WHERE provider = ?)
		+ (SELECT COUNT(*) FROM model_fallback WHERE provider = ?)`, id, id).Scan(&used); err != nil {
		return err
	}
	if used > 0 {
		return ErrInUse
	}
	res, err := tx.Exec(`DELETE FROM model_provider WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrNotFound
	}
	return tx.Commit()
}

// ModelTasks reads the model of every task that has one.
func (s *Store) ModelTasks() ([]ModelTask, error) {
	rows, err := s.db.Query(`SELECT t.task, t.provider, p.name, t.model, t.options, t.updated_by, t.updated_at
		FROM model_task t JOIN model_provider p ON p.id = t.provider ORDER BY t.task`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ModelTask
	for rows.Next() {
		var t ModelTask
		if err := rows.Scan(&t.Task, &t.Provider, &t.ProviderName, &t.Model, &t.Options,
			&t.UpdatedBy, &t.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	fallbacks, err := s.modelFallbacks()
	if err != nil {
		return nil, err
	}
	for i := range out {
		out[i].Fallbacks = fallbacks[out[i].Task]
	}
	return out, nil
}

// modelFallbacks reads every task's fallbacks, in their order, by task.
func (s *Store) modelFallbacks() (map[string][]ModelFallback, error) {
	rows, err := s.db.Query(`SELECT f.task, f.provider, p.name, f.model, f.options
		FROM model_fallback f JOIN model_provider p ON p.id = f.provider ORDER BY f.task, f.position`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]ModelFallback{}
	for rows.Next() {
		var task string
		var f ModelFallback
		if err := rows.Scan(&task, &f.Provider, &f.ProviderName, &f.Model, &f.Options); err != nil {
			return nil, err
		}
		out[task] = append(out[task], f)
	}
	return out, rows.Err()
}

// SetModelTask gives a task its model and its fallbacks, which replace those it had,
// ErrNotFound when a provider is gone.
func (s *Store) SetModelTask(t ModelTask) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := setTask(tx, t); err != nil {
		return err
	}
	return tx.Commit()
}

func setTask(tx *sql.Tx, t ModelTask) error {
	providers := []int64{t.Provider}
	for _, f := range t.Fallbacks {
		providers = append(providers, f.Provider)
	}
	for _, id := range providers {
		var exists int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM model_provider WHERE id = ?`, id).Scan(&exists); err != nil {
			return err
		}
		if exists == 0 {
			return ErrNotFound
		}
	}
	if t.Options == "" {
		t.Options = "{}"
	}
	_, err := tx.Exec(`INSERT INTO model_task (task, provider, model, options, updated_by, updated_at)
		VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(task) DO UPDATE SET provider = excluded.provider,
		model = excluded.model, options = excluded.options, updated_by = excluded.updated_by,
		updated_at = excluded.updated_at`, t.Task, t.Provider, t.Model, t.Options, t.UpdatedBy, Now())
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM model_fallback WHERE task = ?`, t.Task); err != nil {
		return err
	}
	for i, f := range t.Fallbacks {
		if f.Options == "" {
			f.Options = "{}"
		}
		if _, err := tx.Exec(`INSERT INTO model_fallback (task, position, provider, model, options) VALUES (?, ?, ?, ?, ?)`,
			t.Task, i, f.Provider, f.Model, f.Options); err != nil {
			return err
		}
	}
	return nil
}

// ClearModelTask leaves a task without a model, which turns it off, and without the
// models it fell back on.
func (s *Store) ClearModelTask(task string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM model_fallback WHERE task = ?`, task); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM model_task WHERE task = ?`, task); err != nil {
		return err
	}
	return tx.Commit()
}

// ModelsSeeded reports whether the configuration's models were once turned into providers.
func (s *Store) ModelsSeeded() (bool, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM model_settings`).Scan(&n)
	return n > 0, err
}

// SeedModels keeps the providers and tasks the configuration names, the tasks naming their
// provider by ProviderName, and records that it was done.  It does nothing, and answers
// false, when it was done before: the settings page rules from then on.
func (s *Store) SeedModels(providers []ModelProvider, tasks []ModelTask) (bool, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`INSERT INTO model_settings (id, seeded_at) VALUES (1, ?) ON CONFLICT(id) DO NOTHING`, Now())
	if err != nil {
		return false, err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return false, err
	}
	ids := map[string]int64{}
	for _, p := range providers {
		added, err := addProvider(tx, p)
		if err != nil {
			return false, fmt.Errorf("provider %s: %w", p.Name, err)
		}
		ids[added.Name] = added.ID
	}
	for _, t := range tasks {
		id, ok := ids[t.ProviderName]
		if !ok {
			return false, fmt.Errorf("task %s names no seeded provider %q", t.Task, t.ProviderName)
		}
		t.Provider = id
		if err := setTask(tx, t); err != nil {
			return false, fmt.Errorf("task %s: %w", t.Task, err)
		}
	}
	return true, tx.Commit()
}
