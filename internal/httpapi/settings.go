package httpapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/canarytech-io/saarbar/internal/models"
	"github.com/canarytech-io/saarbar/internal/store"
	"github.com/canarytech-io/saarbar/internal/webhooks"
)

// ModelSettings keeps the model providers and the model each task uses, which the settings
// page shows and changes.
type ModelSettings interface {
	Settings() (models.Settings, error)
	AddProvider(in models.ProviderInput, by string) (store.ModelProvider, error)
	ChangeProvider(id int64, in models.ProviderInput, by string) (store.ModelProvider, error)
	RemoveProvider(id int64) error
	SetTask(task string, in models.TaskInput, by string) error
	ClearTask(task string) error
	Catalog(ctx context.Context, id int64) ([]string, error)
	Upstreams(ctx context.Context, id int64, model string) ([]models.Upstream, error)
}

var errNoSettings = errors.New("this server keeps no model settings")

// settingsOnly answers a request an admin did not make, or one to a server without
// settings, and reports whether it may go on.
func (s *Server) settingsOnly(w http.ResponseWriter, r *http.Request) bool {
	if !s.adminOnly(w, r) {
		return false
	}
	if s.Models == nil {
		s.fail(w, http.StatusNotFound, errNoSettings)
		return false
	}
	return true
}

// failSettings answers a change the settings refused, by why.
func (s *Server) failSettings(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, models.ErrInvalid):
		s.fail(w, http.StatusBadRequest, err)
	case errors.Is(err, store.ErrNotFound):
		s.fail(w, http.StatusNotFound, errors.New("no such provider"))
	case errors.Is(err, store.ErrExists):
		s.fail(w, http.StatusConflict, errors.New("another provider has that name"))
	case errors.Is(err, store.ErrInUse):
		s.fail(w, http.StatusConflict, errors.New("a task uses this provider: give the task another first"))
	case errors.Is(err, models.ErrNoKey):
		s.fail(w, http.StatusConflict, err)
	default:
		s.fail(w, http.StatusInternalServerError, err)
	}
}

// providerID reads the provider's id from the path, answering the request when it is none.
func (s *Server) providerID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		s.fail(w, http.StatusNotFound, errors.New("no such provider"))
		return 0, false
	}
	return id, true
}

// handleModelSettings answers the providers, each task's model, and where the configuration
// names others: GET /v1/settings/models, for an admin.  No key is ever in it.
func (s *Server) handleModelSettings(w http.ResponseWriter, r *http.Request) {
	if !s.settingsOnly(w, r) {
		return
	}
	settings, err := s.Models.Settings()
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, settings)
}

// handleAddProvider keeps a new provider: POST /v1/settings/providers.
func (s *Server) handleAddProvider(w http.ResponseWriter, r *http.Request) {
	if !s.settingsOnly(w, r) {
		return
	}
	var in models.ProviderInput
	if !s.decode(w, r, &in) {
		return
	}
	p, err := s.Models.AddProvider(in, s.who(r))
	if err != nil {
		s.failSettings(w, err)
		return
	}
	s.Log.Info("model provider added", "provider", p.Name, "kind", p.Kind, "url", p.URL, "by", s.who(r))
	s.audit(store.AuditModels, s.who(r), r, fmt.Sprintf("provider %s added: %s at %s%s", p.Name, kindTitles[p.Kind], p.URL, keyNote(p)))
	writeJSON(w, http.StatusCreated, p)
}

// handleChangeProvider changes a provider's name, address or key: PATCH
// /v1/settings/providers/{id}.  A key left out stays; an empty one is removed.
func (s *Server) handleChangeProvider(w http.ResponseWriter, r *http.Request) {
	if !s.settingsOnly(w, r) {
		return
	}
	id, ok := s.providerID(w, r)
	if !ok {
		return
	}
	var in models.ProviderInput
	if !s.decode(w, r, &in) {
		return
	}
	p, err := s.Models.ChangeProvider(id, in, s.who(r))
	if err != nil {
		s.failSettings(w, err)
		return
	}
	s.Log.Info("model provider changed", "provider", p.Name, "url", p.URL, "key_changed", in.APIKey != nil, "by", s.who(r))
	detail := fmt.Sprintf("provider %s now at %s", p.Name, p.URL)
	if in.APIKey != nil {
		detail += ", its key " + map[bool]string{true: "removed", false: "replaced"}[*in.APIKey == ""]
	}
	s.audit(store.AuditModels, s.who(r), r, detail)
	writeJSON(w, http.StatusOK, p)
}

// handleRemoveProvider removes a provider no task uses: DELETE /v1/settings/providers/{id}.
func (s *Server) handleRemoveProvider(w http.ResponseWriter, r *http.Request) {
	if !s.settingsOnly(w, r) {
		return
	}
	id, ok := s.providerID(w, r)
	if !ok {
		return
	}
	if err := s.Models.RemoveProvider(id); err != nil {
		s.failSettings(w, err)
		return
	}
	s.Log.Info("model provider removed", "provider", id, "by", s.who(r))
	s.audit(store.AuditModels, s.who(r), r, fmt.Sprintf("provider %d removed", id))
	w.WriteHeader(http.StatusNoContent)
}

// handleProviderModels asks a provider which models it serves, which tests it: GET
// /v1/settings/providers/{id}/models.
func (s *Server) handleProviderModels(w http.ResponseWriter, r *http.Request) {
	if !s.settingsOnly(w, r) {
		return
	}
	id, ok := s.providerID(w, r)
	if !ok {
		return
	}
	names, err := s.Models.Catalog(r.Context(), id)
	switch {
	case errors.Is(err, store.ErrNotFound):
		s.failSettings(w, err)
	case err != nil:
		s.fail(w, http.StatusBadGateway, err)
	default:
		writeJSON(w, http.StatusOK, map[string]any{"models": names})
	}
}

// handleProviderUpstreams answers which upstream providers serve a model, as OpenRouter
// lists them: GET /v1/settings/providers/{id}/upstreams?model=.  A provider that lists none
// answers an empty list.
func (s *Server) handleProviderUpstreams(w http.ResponseWriter, r *http.Request) {
	if !s.settingsOnly(w, r) {
		return
	}
	id, ok := s.providerID(w, r)
	if !ok {
		return
	}
	upstreams, err := s.Models.Upstreams(r.Context(), id, r.URL.Query().Get("model"))
	switch {
	case errors.Is(err, store.ErrNotFound):
		s.failSettings(w, err)
	case err != nil:
		s.fail(w, http.StatusBadGateway, err)
	default:
		writeJSON(w, http.StatusOK, map[string]any{"upstreams": upstreams})
	}
}

// handleSetTask gives a task its model: PUT /v1/settings/tasks/{task}.  It is used from
// then on, without a restart.
func (s *Server) handleSetTask(w http.ResponseWriter, r *http.Request) {
	if !s.settingsOnly(w, r) {
		return
	}
	var in models.TaskInput
	if !s.decode(w, r, &in) {
		return
	}
	task := r.PathValue("task")
	if err := s.Models.SetTask(task, in, s.who(r)); err != nil {
		s.failSettings(w, err)
		return
	}
	detail := fmt.Sprintf("%s given %s of provider %d", task, in.Model, in.Provider)
	for i, f := range in.Fallbacks {
		joint := ", then "
		if i == 0 {
			joint = ", falling back on "
		}
		detail += joint + fmt.Sprintf("%s of provider %d", strings.TrimSpace(f.Model), f.Provider)
	}
	s.Log.Info("task given a model", "task", task, "provider", in.Provider, "model", in.Model,
		"fallbacks", len(in.Fallbacks), "by", s.who(r))
	s.audit(store.AuditModels, s.who(r), r, detail)
	s.handleModelSettings(w, r)
}

// handleClearTask leaves a task without a model, which turns it off: DELETE
// /v1/settings/tasks/{task}.
func (s *Server) handleClearTask(w http.ResponseWriter, r *http.Request) {
	if !s.settingsOnly(w, r) {
		return
	}
	task := r.PathValue("task")
	if err := s.Models.ClearTask(task); err != nil {
		s.failSettings(w, err)
		return
	}
	s.Log.Info("task left without a model", "task", task, "by", s.who(r))
	s.audit(store.AuditModels, s.who(r), r, task+" left without a model")
	s.handleModelSettings(w, r)
}

// keyNote says whether a provider holds a key, for the audit log: never the key.
func keyNote(p store.ModelProvider) string {
	if p.APIKey != "" {
		return ", with a key"
	}
	return ""
}

// handleSettingsDashboard serves the settings page, the admins'.
func (s *Server) handleSettingsDashboard(w http.ResponseWriter, r *http.Request) {
	if !s.adminOnly(w, r) {
		return
	}
	view := settingsView{pageHead: s.pageHead(), Origin: s.pageOrigin(r), SetsOutgoing: callerOf(r).owner,
		Connect: s.connectView(r), Tools: s.MCPTools}
	articles, err := s.articleSettings()
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	view.Articles = articles
	if view.Repositories, err = s.repositorySettings(); err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	if s.Logins != nil {
		if view.Registries, err = s.registrySettings(); err != nil {
			s.fail(w, http.StatusInternalServerError, err)
			return
		}
	}
	if s.Webhooks != nil {
		overview, err := s.Webhooks.Overview()
		if err != nil {
			s.fail(w, http.StatusInternalServerError, err)
			return
		}
		view.Webhooks = &overview
	}
	if s.Models == nil {
		view.Warning = "This server keeps no model settings."
		s.render(w, r, "settings.html", view)
		return
	}
	settings, err := s.Models.Settings()
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	view.Encryption, view.Drift, view.Kinds = settings.Encryption, settings.Drift, models.Kinds
	view.Efforts = []string{"", "none", "minimal", "low", "medium", "high"}
	if !settings.Encryption {
		view.Warning = "No secret key is set, so no API key can be kept: providers that need none, such as Ollama, " +
			"work as they are.  Make one with `openssl rand -base64 32`, name its file in `secrets.key_file` " +
			"or set `SAARBAR_SECRET_KEY`, then restart the server."
	}
	for _, p := range settings.Providers {
		view.Providers = append(view.Providers, providerView{Provider: p, KindTitle: kindTitles[p.Kind],
			KeyLine: keyLine(p), UsedBy: taskTitles(p.UsedBy)})
	}
	for _, t := range settings.Tasks {
		v := taskView{Task: t, What: taskWhat[t.Task], Reads: t.Task == models.TaskRead,
			Contexts: t.Task != models.TaskEmbeddings, Embeds: t.Task == models.TaskEmbeddings,
			Routes: t.Task != models.TaskEmbeddings, Upstream: strings.Join(t.Options.Upstream, ","),
			Parallels: t.Task != models.TaskEmbeddings, MaxParallel: models.MaxParallel}
		choices := func(selected int64) []providerChoice {
			var out []providerChoice
			for _, p := range settings.Providers {
				if t.Task == models.TaskEmbeddings && p.Kind == models.KindAnthropic {
					continue
				}
				out = append(out, providerChoice{ID: p.ID, Name: p.Name, Selected: p.ID == selected,
					Routes: p.Kind == models.KindOpenAI, Unloads: p.Kind == models.KindOllama})
			}
			return out
		}
		v.Choices = choices(t.Provider)
		v.Falls, v.MaxFallbacks = t.Task != models.TaskEmbeddings, models.MaxFallbacks
		row := fallbackView{Task: t.Task, Title: t.Title, Reads: t.Task == models.TaskRead,
			Efforts: view.Efforts, MaxParallel: models.MaxParallel}
		v.Blank = row
		v.Blank.Choices = choices(0)
		for _, f := range t.Fallbacks {
			fallback := row
			fallback.Model, fallback.Options, fallback.Choices = f.Model, f.Options, choices(f.Provider)
			v.FallbackRows = append(v.FallbackRows, fallback)
		}
		view.Tasks = append(view.Tasks, v)
	}
	s.render(w, r, "settings.html", view)
}

type settingsView struct {
	pageHead
	Encryption bool
	Drift      []string
	Kinds      []string
	// Efforts are the reasoning efforts offered, the first leaving the default.
	Efforts   []string
	Providers []providerView
	Tasks     []taskView
	// Articles is the article watch's section, nil where the server runs none.
	Articles *articleSettingsView
	// Repositories is the section of the repositories added by hand, nil where the server
	// adds none.
	Repositories *repositorySettingsView
	// Registries is the section of the registries' logins, nil where the server keeps none.
	Registries *registrySettingsView
	// Webhooks is the section of the webhooks, nil where the server keeps none; Origin is
	// the address a forge delivers to, before the path.
	Webhooks *webhooks.Overview
	Origin   string
	// SetsOutgoing is whether the reader may change where the webhook targets post: an
	// owner alone may.
	SetsOutgoing bool
	// Connect is the MCP tab's tokens and commands, and Tools what an agent connected may
	// call, none where the server was started without the list.
	Connect connectView
	Tools   []MCPTool
}

// registrySettingsView is the settings page's section of the logins registries are read
// with.  Encryption says whether the server has a secret key, without which it keeps none;
// Projects are those a login may be given to, what is in none last.
type registrySettingsView struct {
	Encryption bool
	Logins     []registryLogin
	Projects   []store.Project
}

func (s *Server) registrySettings() (*registrySettingsView, error) {
	logins, err := s.registryLogins()
	if err != nil {
		return nil, err
	}
	projects, err := s.Store.Projects()
	if err != nil {
		return nil, err
	}
	projects = append(projects, store.Project{ID: store.Unassigned, Slug: unassignedSlug, Name: "Unassigned"})
	return &registrySettingsView{Encryption: s.Logins.Sealer != nil, Logins: logins, Projects: projects}, nil
}

type providerView struct {
	models.Provider
	KindTitle, KeyLine, UsedBy string
}

type taskView struct {
	models.Task
	What                    string
	Reads, Contexts, Embeds bool
	// Routes offers the upstream providers OpenRouter sends the task's requests to, and
	// Upstream is those chosen, by tag, comma-separated.
	Routes   bool
	Upstream string
	// Parallels offers how many calls the task's models answer at once, up to MaxParallel.
	Parallels   bool
	MaxParallel int
	Choices     []providerChoice
	// Falls offers models to fall back on, FallbackRows those the task has, and Blank is the
	// row of one added on the page.
	Falls        bool
	FallbackRows []fallbackView
	Blank        fallbackView
	MaxFallbacks int
}

// fallbackView is a row of a model the task falls back on, with its own options: an empty
// one is the task's.  Reads offers an effort, among Efforts.
type fallbackView struct {
	Task, Title, Model string
	Options            models.Options
	Reads              bool
	Efforts            []string
	MaxParallel        int
	Choices            []providerChoice
}

type providerChoice struct {
	ID       int64
	Name     string
	Selected bool
	// Routes is an OpenAI-compatible provider's, which may be OpenRouter, listing upstreams;
	// Unloads an Ollama's, told how long to keep its model loaded.
	Routes, Unloads bool
}

var kindTitles = map[string]string{models.KindOpenAI: "OpenAI-compatible", models.KindOllama: "Ollama",
	models.KindAnthropic: "Anthropic"}

var taskWhat = map[string]string{
	models.TaskRead:       "the article watch, and research campaigns",
	models.TaskAnswer:     "ask, with the evidence it cites",
	models.TaskEmbeddings: "search by meaning, and grouping a story's articles",
}

// keyLine says where a provider's key comes from, never what it is.
func keyLine(p models.Provider) string {
	switch p.Key {
	case "sealed":
		if p.KeyHint != "" {
			return "kept, encrypted, ending in " + p.KeyHint
		}
		return "kept, encrypted"
	case "config":
		return "read from config.yaml's " + p.ConfigKey
	case "environment":
		return "ANTHROPIC_API_KEY, or the server's ant auth login"
	}
	return "none"
}

func taskTitles(tasks []string) string {
	titles := make([]string, len(tasks))
	for i, t := range tasks {
		titles[i] = models.TaskTitle(t)
	}
	return strings.Join(titles, ", ")
}
