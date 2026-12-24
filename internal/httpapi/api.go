// Package httpapi serves the admin API and the dashboards.
package httpapi

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/canarytech-io/saarbar/internal/dependencytrack"
	"github.com/canarytech-io/saarbar/internal/gitaccess"
	"github.com/canarytech-io/saarbar/internal/github"
	"github.com/canarytech-io/saarbar/internal/graph"
	"github.com/canarytech-io/saarbar/internal/images"
	"github.com/canarytech-io/saarbar/internal/logging"
	"github.com/canarytech-io/saarbar/internal/metrics"
	"github.com/canarytech-io/saarbar/internal/notify"
	"github.com/canarytech-io/saarbar/internal/quality"
	"github.com/canarytech-io/saarbar/internal/store"
	"github.com/canarytech-io/saarbar/internal/tagwatch"
	"github.com/canarytech-io/saarbar/internal/webhooks"
)

// Trigger queues an immediate check of a branch.  Follow queues one as a forge's delivery
// asks for it, after the one under way when there is one, which it reports with
// scheduler.ErrFollows.
type Trigger interface {
	Trigger(b store.Branch) (int64, error)
	Follow(b store.Branch, trigger, commit, pullRequest string) (int64, error)
}

// Server holds what the handlers need.
type Server struct {
	Store        *store.Store
	Trigger      Trigger
	Requester    Requester
	Token        string
	RequestToken string
	// MetricsToken is accepted by /metrics only, so a Prometheus server scraping it can
	// read no finding.  The token above is accepted there too.
	MetricsToken string
	// Webhooks keeps the forges whose deliveries are read and where a webhook target may
	// post, which the settings page changes; nil reads none and allows no webhook target.
	Webhooks *webhooks.Keeper
	// deliveries remembers those acted on, so that one repeated is not.
	deliveries seenDeliveries
	// Channels are the chat services beside Google Chat a branch may post to: Slack, Teams,
	// Discord, and Telegram when a bot is configured.
	Channels []notify.Channel
	// Notifier sends the test a branch's target is sent on request; nil, and none is.
	Notifier *notify.Notifier
	// tests bounds the tests sent.
	tests testLimit
	// DependencyTrack is the Dependency-Track connector, nil without one.
	DependencyTrack *dependencytrack.Connector
	// Metrics are the counters the server updates, which /metrics serves; nil counts
	// nothing.
	Metrics *metrics.Set
	// Owners are always let in by signing in, and add the other users; none, and no one is
	// let in by login: the token or a loopback address is.
	Owners []string
	// Integrations are the programs let in by a token of their own, on their routes alone.
	Integrations []Integration
	// Public is the listener behind the reverse proxy, where people sign in; nil for none.
	Public        *Public
	DefaultPeriod time.Duration
	// RetryDelay is what a failed check waits before the next, which the dashboard needs
	// to say when a failing branch is checked again.
	RetryDelay  time.Duration
	RequestWait time.Duration
	// Workdir is where the checkouts live, so a deleted branch takes its own with it.
	// Empty leaves them alone.
	Workdir string
	// Timezone is the zone the dashboards open on, until a reader chooses another.  The
	// dates themselves are served in UTC, the browser being what shows them in a zone.
	Timezone string
	// Org lists what the configured organization holds, which the dashboard offers when a
	// branch is added.  Nil where no organization is configured, and the dashboard then
	// offers no such control.
	Org github.Organization
	// AdvisoryPeriod is how often the advisory watch reads the feeds, zero when it is
	// disabled, which the pages that show its matches say.
	AdvisoryPeriod time.Duration
	// ExploitationPeriod is how often the exploitation watch reads CISA's catalog and
	// FIRST's scores, zero when it is disabled.
	ExploitationPeriod time.Duration
	// ArticleWatch describes the article watch and keeps its sources, nil where it does not run.
	ArticleWatch *ArticleWatch
	// Quality keeps the assessment of the sources and threats a while, rather than each
	// page reading a year of articles again; nil, each assesses anew.
	Quality *quality.Cache
	// Retrospective keeps how inventories are matched against the articles already read, nil
	// where they are not.
	Retrospective RetrospectiveKeeper
	// PublicReport opens the weekly report to anyone, signed in or not: a visitor sees the
	// vulnerabilities the articles reported, without the counts or what reached a branch.
	PublicReport bool
	// publicReports keeps a visitor's reports a while, so that the public does not have one
	// built for each request.
	publicReports reportCache
	// publicFeed keeps, for the same reason, the records the open feeds give a visitor.
	publicFeed feedCache
	// Gravatar fetches a project's icon from an address, nil where it is not fetched.
	Gravatar GravatarFetcher
	// Embeddings searches by meaning, nil when no embedding model is configured.
	Embeddings Embeddings
	// HighQuality is the threat quality a HIGH maturity needs, the default unless set;
	// Maturity records the changes of it, nil for none.
	HighQuality int
	Maturity    interface {
		Record(now time.Time) (int, error)
	}
	// Graph is the threat graph, nil when it is not built.
	Graph graph.Store
	// Ask answers questions about the threats, nil when they are not answered.
	Ask Asker
	// Research plans campaigns, nil when research is not enabled.
	Research Researcher
	// Models keeps the model providers and each task's model, which the settings page
	// changes; nil serves no settings.
	Models ModelSettings
	// Repositories reaches the repositories an admin adds by hand, on any git host, with
	// their own keys or credentials; nil adds none.
	Repositories *gitaccess.Keeper
	// Images reads the tags of the images watched; nil watches none.  Logins keeps the
	// logins registries are read with, which the settings page changes; nil keeps none.
	Images *images.Watcher
	Logins *images.Logins
	// Tags reads the tags of the git repositories watched; nil watches none.
	Tags *tagwatch.Watcher
	// MCPTools are the tools `saarbar mcp` serves, which the API page lists; Skills holds the
	// Claude Code skills it serves, a directory each.  Nil for none.
	MCPTools []MCPTool
	// MCP serves those tools over HTTP at /mcp, given the API to call in-process; nil
	// serves none.
	MCP    func(api http.Handler) http.Handler
	Skills fs.FS
	// Assets holds the web assets, read on each request in place of the embedded ones.
	// Nil serves the embedded ones.
	Assets fs.FS
	// Build returns the identity of what the server serves, which the dashboards compare
	// with the one they were loaded with.
	Build func() (string, error)
	Log   *slog.Logger

	// mcp is MCP's handler, made the first time it is called, since the API it calls is
	// this server's own routes.
	mcp struct {
		once    sync.Once
		handler http.Handler
	}
}

// defaultLimit and maxLimit bound a page of the check history.
const (
	defaultLimit = 50
	maxLimit     = 500
)

// Handler returns the router with authentication applied.  With no token, it answers only
// requests addressed to the loopback.
func (s *Server) Handler() http.Handler {
	h := s.wrap(s.routes().ServeMux, s.authenticate)
	if s.Token == "" {
		h = s.loopbackOnly(h)
	}
	return securityHeaders(h, false)
}

// routes are the routes both listeners serve.
func (s *Server) routes() *router {
	mux := newRouter()
	mux.HandleFunc("GET /metrics", s.handleMetrics)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"status": "ok", "version": logging.Version})
	})
	mux.HandleFunc("GET /v1/build", s.handleBuild)
	mux.HandleFunc("POST /mcp", s.handleMCP)
	mux.HandleFunc("POST /v1/checks", s.handleRequest)
	mux.HandleFunc("POST /v1/webhooks/{forge}", s.handleForgeHook)
	mux.HandleFunc("GET /v1/vulns", s.handleSummaries)
	mux.HandleFunc("POST /v1/vulns/{repository}/{branch}/check", s.handleCheck)
	mux.HandleFunc("POST /v1/vulns/{repository}/{branch}/disable", s.handleDisable)
	mux.HandleFunc("POST /v1/vulns/{repository}/{branch}/enable", s.handleEnable)
	mux.HandleFunc("DELETE /v1/vulns/{repository}/{branch}", s.handleDeleteBranch)
	mux.HandleFunc("GET /v1/vulns/{repository}/{branch}/notify", s.handleTargets)
	mux.HandleFunc("PUT /v1/vulns/{repository}/{branch}/notify", s.handleSetTargets)
	mux.HandleFunc("POST /v1/vulns/{repository}/{branch}/notify/test", s.handleTestTarget)
	mux.HandleFunc("POST /v1/vulns/{repository}/{branch}/notify/google_chat", s.handleAddWebhook)
	mux.HandleFunc("DELETE /v1/vulns/{repository}/{branch}/notify/google_chat/{id}", s.handleRemoveWebhook)
	mux.HandleFunc("POST /v1/vulns/{repository}/{branch}/notify/webhook", s.handleAddJSONWebhook)
	mux.HandleFunc("DELETE /v1/vulns/{repository}/{branch}/notify/webhook/{id}", s.handleRemoveJSONWebhook)
	mux.HandleFunc("POST /v1/vulns/{repository}/{branch}/notify/{medium}", s.handleAddChannelTarget)
	mux.HandleFunc("DELETE /v1/vulns/{repository}/{branch}/notify/{medium}/{id}", s.handleRemoveChannelTarget)
	mux.HandleFunc("GET /v1/vulns/{repository}/{branch}/checks", s.handleList)
	mux.HandleFunc("GET /v1/vulns/{repository}/{branch}/checks/{id}", s.handleCheckResult)
	mux.HandleFunc("GET /v1/vulns/{repository}/{branch}/checks/{id}/packages", s.handleCheckPackages)
	mux.HandleFunc("GET /v1/vulns/{repository}/{branch}/checks/{id}/sbom", s.handleCheckSBOM)
	mux.HandleFunc("GET /v1/vulns/{repository}/{branch}/checks/{id}/sbom/contents", s.handleCheckSBOMContents)
	mux.HandleFunc("GET /v1/vulns/{repository}/{branch}/checks/{id}/changes", s.handleChanges)
	mux.HandleFunc("PUT /v1/vulns/{repository}/{branch}/sbom", s.handlePutSBOM)
	mux.HandleFunc("GET /v1/vulns/{repository}/{branch}/sbom", s.handleGetSBOM)
	mux.HandleFunc("GET /v1/vulns/{repository}/{branch}/sbom/contents", s.handleSBOMContents)
	mux.HandleFunc("PUT /v1/vulns/{repository}/{branch}/vex", s.handlePutVEX)
	mux.HandleFunc("GET /v1/vulns/{repository}/{branch}/vex", s.handleGetVEX)
	mux.HandleFunc("DELETE /v1/vulns/{repository}/{branch}/vex", s.handleDeleteVEX)
	mux.HandleFunc("GET /v1/machines", s.handleMachines)
	mux.HandleFunc("POST /v1/machines", s.handleAddMachine)
	mux.HandleFunc("POST /v1/machines/{repository}/{branch}/token", s.handleMachineToken)
	mux.HandleFunc("GET /v1/machines/{repository}/{branch}/script", s.handleMachineScript)
	mux.HandleFunc("POST /v1/machines/{repository}/{branch}/report", s.handleMachineReport)
	mux.HandleFunc("/v1/vulns/{rest...}", s.unrouted)
	mux.HandleFunc("GET /v1/organization/repositories", s.handleOrgRepositories)
	mux.HandleFunc("GET /v1/organization/repositories/{repository}/branches", s.handleOrgBranches)
	mux.HandleFunc("POST /v1/branches", s.handleAddBranches)
	mux.HandleFunc("GET /v1/images", s.handleImageWatches)
	mux.HandleFunc("GET /v1/images/{name}", s.handleImageWatch)
	mux.HandleFunc("PUT /v1/images/{name}", s.handlePutImageWatch)
	mux.HandleFunc("DELETE /v1/images/{name}", s.handleDeleteImageWatch)
	mux.HandleFunc("GET /v1/tag-watches", s.handleTagWatches)
	mux.HandleFunc("GET /v1/tag-watches/{repository}", s.handleTagWatch)
	mux.HandleFunc("PUT /v1/tag-watches/{repository}", s.handlePutTagWatch)
	mux.HandleFunc("POST /v1/tag-watches/{repository}/preview", s.handlePreviewTagWatch)
	mux.HandleFunc("DELETE /v1/tag-watches/{repository}", s.handleDeleteTagWatch)
	mux.HandleFunc("GET /v1/inventory", s.handleInventory)
	mux.HandleFunc("GET /v1/advisories", s.handleAdvisories)
	mux.HandleFunc("GET /v1/articles", s.handleArticles)
	mux.HandleFunc("POST /v1/articles/{id}/read", s.handleReadArticle)
	mux.HandleFunc("POST /v1/articles/reconcile", s.handleReconcile)
	mux.HandleFunc("POST /v1/articles/reread", s.handleRereadArticles)
	mux.HandleFunc("POST /v1/articles/cleanup", s.handleCleanUpArticles)
	mux.HandleFunc("GET /v1/reports/weekly", s.handleWeeklyReport)
	mux.HandleFunc("GET /v1/feed/articles", s.handleArticleFeed)
	mux.HandleFunc("GET /v1/feed/atom", s.handleAtomFeed)
	mux.HandleFunc("GET /v1/feed/osv/all.zip", s.handleOSVArchive)
	mux.HandleFunc("GET /v1/feed/osv/{ecosystem}/all.zip", s.handleOSVArchive)
	mux.HandleFunc("GET /v1/feed/osv/{id}", s.handleOSVRecord)
	mux.HandleFunc("GET /v1/threats", s.handleThreats)
	mux.HandleFunc("GET /v1/threats/{id}", s.handleThreat)
	mux.HandleFunc("POST /v1/threats/{id}/notes", s.handleAddNote)
	mux.HandleFunc("PUT /v1/threats/{id}/follow", s.handleFollow)
	mux.HandleFunc("GET /v1/alerts", s.handleAlerts)
	mux.HandleFunc("GET /v1/connectors", s.handleConnectors)
	mux.HandleFunc("POST /v1/alerts/{id}/acknowledge", s.handleAlertState(store.AlertAcknowledged))
	mux.HandleFunc("POST /v1/alerts/{id}/resolve", s.handleAlertState(store.AlertResolved))
	mux.HandleFunc("POST /v1/alerts/{id}/reopen", s.handleAlertState(store.AlertOpen))
	mux.HandleFunc("GET /v1/search", s.handleSearch)
	mux.HandleFunc("GET /v1/find", s.handleFind)
	mux.HandleFunc("GET /v1/sources", s.handleSources)
	mux.HandleFunc("GET /v1/graph", s.handleGraph)
	mux.HandleFunc("POST /v1/ask", s.handleAsk)
	mux.HandleFunc("GET /v1/conversations", s.handleConversations)
	mux.HandleFunc("GET /v1/conversations/{id}", s.handleConversation)
	mux.HandleFunc("DELETE /v1/conversations/{id}", s.handleDeleteConversation)
	mux.HandleFunc("GET /v1/research", s.handleResearch)
	mux.HandleFunc("POST /v1/research", s.handleNewResearch)
	mux.HandleFunc("GET /v1/research/{id}", s.handleCampaign)
	mux.HandleFunc("POST /v1/research/{id}/run", s.handleRunCampaign)
	mux.HandleFunc("POST /v1/threats/triage", s.handleTriage)
	mux.HandleFunc("GET /v1/threats/history", s.handleTransitions)
	mux.HandleFunc("GET /v1/users", s.handleUsers)
	mux.HandleFunc("PUT /v1/users/{login}", s.handleAddUser)
	mux.HandleFunc("DELETE /v1/users/{login}", s.handleRemoveUser)
	mux.HandleFunc("GET /v1/me", s.handleMe)
	mux.HandleFunc("GET /v1/tokens", s.handleTokens)
	mux.HandleFunc("POST /v1/tokens", s.handleMakeToken)
	mux.HandleFunc("DELETE /v1/tokens/{id}", s.handleRevokeToken)
	mux.HandleFunc("GET /v1/projects", s.handleProjects)
	mux.HandleFunc("POST /v1/projects", s.handleAddProject)
	mux.HandleFunc("GET /v1/projects/{slug}", s.handleProject)
	mux.HandleFunc("PATCH /v1/projects/{slug}", s.handleChangeProject)
	mux.HandleFunc("DELETE /v1/projects/{slug}", s.handleDeleteProject)
	mux.HandleFunc("GET /v1/projects/{slug}/icon", s.handleProjectIcon)
	mux.HandleFunc("PUT /v1/projects/{slug}/icon", s.handlePutProjectIcon)
	mux.HandleFunc("DELETE /v1/projects/{slug}/icon", s.handleDeleteProjectIcon)
	mux.HandleFunc("PUT /v1/projects/{slug}/repositories/{repository}", s.handleMoveRepository)
	mux.HandleFunc("DELETE /v1/projects/{slug}/repositories/{repository}", s.handleMoveRepository)
	mux.HandleFunc("GET /v1/grants", s.handleGrants)
	mux.HandleFunc("POST /v1/grants", s.handleAddGrant)
	mux.HandleFunc("DELETE /v1/grants/{id}", s.handleRemoveGrant)
	mux.HandleFunc("GET /v1/roles", s.handleRoles)
	mux.HandleFunc("PUT /v1/roles/{name}", s.handlePutRole)
	mux.HandleFunc("DELETE /v1/roles/{name}", s.handleDeleteRole)
	mux.HandleFunc("GET /v1/groups", s.handleGroups)
	mux.HandleFunc("POST /v1/groups", s.handleAddGroup)
	mux.HandleFunc("DELETE /v1/groups/{name}", s.handleDeleteGroup)
	mux.HandleFunc("PUT /v1/groups/{name}/members/{login}", s.handleGroupMember)
	mux.HandleFunc("DELETE /v1/groups/{name}/members/{login}", s.handleGroupMember)
	mux.HandleFunc("PUT /v1/admins/{login}", s.handleAdmin)
	mux.HandleFunc("DELETE /v1/admins/{login}", s.handleAdmin)
	mux.HandleFunc("GET /v1/settings/models", s.handleModelSettings)
	mux.HandleFunc("POST /v1/settings/providers", s.handleAddProvider)
	mux.HandleFunc("PATCH /v1/settings/providers/{id}", s.handleChangeProvider)
	mux.HandleFunc("DELETE /v1/settings/providers/{id}", s.handleRemoveProvider)
	mux.HandleFunc("GET /v1/settings/providers/{id}/models", s.handleProviderModels)
	mux.HandleFunc("GET /v1/settings/providers/{id}/upstreams", s.handleProviderUpstreams)
	mux.HandleFunc("PUT /v1/settings/tasks/{task}", s.handleSetTask)
	mux.HandleFunc("DELETE /v1/settings/tasks/{task}", s.handleClearTask)
	mux.HandleFunc("GET /v1/settings/articles", s.handleArticleSettings)
	mux.HandleFunc("PUT /v1/settings/articles", s.handleSetArticleSettings)
	mux.HandleFunc("GET /v1/settings/articles/retrospective", s.handleRetrospectiveSettings)
	mux.HandleFunc("PUT /v1/settings/articles/retrospective", s.handleSetRetrospectiveSettings)
	mux.HandleFunc("PUT /v1/settings/articles/cleanup", s.handleSetArticleCleanup)
	mux.HandleFunc("POST /v1/settings/articles/sources", s.handleAddArticleSource)
	mux.HandleFunc("GET /v1/settings/articles/catalog", s.handleArticleCatalog)
	mux.HandleFunc("GET /v1/settings/articles/sources/export", s.handleExportArticleSources)
	mux.HandleFunc("POST /v1/settings/articles/sources/import", s.handleImportArticleSources)
	mux.HandleFunc("PATCH /v1/settings/articles/sources/{name}", s.handleChangeArticleSource)
	mux.HandleFunc("DELETE /v1/settings/articles/sources/{name}", s.handleRemoveArticleSource)
	mux.HandleFunc("POST /v1/settings/articles/engines", s.handleAddArticleEngine)
	mux.HandleFunc("PATCH /v1/settings/articles/engines/{name}", s.handleChangeArticleEngine)
	mux.HandleFunc("DELETE /v1/settings/articles/engines/{name}", s.handleRemoveArticleEngine)
	mux.HandleFunc("GET /v1/settings/webhooks", s.handleWebhookSettings)
	mux.HandleFunc("PUT /v1/settings/webhooks/incoming/{forge}", s.handleSetIncomingWebhook)
	mux.HandleFunc("DELETE /v1/settings/webhooks/incoming/{forge}", s.handleRemoveIncomingWebhook)
	mux.HandleFunc("PUT /v1/settings/webhooks/outgoing", s.handleSetOutgoingWebhooks)
	mux.HandleFunc("GET /v1/settings/registries", s.handleRegistryLogins)
	mux.HandleFunc("PUT /v1/settings/registries/{host}", s.handleSetRegistryLogin)
	mux.HandleFunc("DELETE /v1/settings/registries/{host}", s.handleRemoveRegistryLogin)
	mux.HandleFunc("GET /v1/settings/repositories", s.handleRepositories)
	mux.HandleFunc("POST /v1/settings/repositories", s.handleAddRepository)
	mux.HandleFunc("PATCH /v1/settings/repositories/{name}", s.handleChangeRepository)
	mux.HandleFunc("DELETE /v1/settings/repositories/{name}", s.handleRemoveRepository)
	mux.HandleFunc("POST /v1/settings/repositories/{name}/connect", s.handleConnectRepository)
	mux.HandleFunc("GET /v1/skills", s.handleSkills)
	mux.HandleFunc("GET /v1/skills/{name}", s.handleSkill)
	s.routeDashboards(mux)
	return mux
}

// wrap applies the authentication given, the cross-site protection and the request log.
func (s *Server) wrap(mux *http.ServeMux, authenticate func(http.Handler) http.Handler) http.Handler {
	// A browser sends what lets a request in, a cookie, whichever site asks it to, so a
	// request that changes something is refused when another site made it.  A client other
	// than a browser says nothing of where it comes from, and passes.
	cross := http.NewCrossOriginProtection()
	cross.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.fail(w, http.StatusForbidden, errors.New("refused: another site made this request"))
	}))
	var requests *metrics.Counter
	if s.Metrics != nil {
		requests = s.Metrics.Requests
	}
	inner := s.withCaller(mux)
	return logRequests(s.Log, requests, cross.Handler(s.admitIntegrations(mux, inner, authenticate(inner))))
}

// calls is the API as the MCP endpoint calls it, in-process: the routes both listeners
// serve, without the request log, which recorded the call to /mcp already, nor the
// cross-site check, which a call made here never needs.  It authenticates no one itself,
// since what the main listener lets in, everyone when it has no token, says nothing of who
// came by the public one: a call is answered as whoever OnBehalfOf says it is for, whom the
// listener let in, and refused when that is no one.  An integration's token is read again,
// so that its tools keep to the routes it names.
func (s *Server) calls() http.Handler {
	mux := s.routes().ServeMux
	inner := s.withCaller(mux)
	return s.admitIntegrations(mux, inner, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, person := viewer(r)
		if _, admitted := r.Context().Value(admittedKey{}).(admission); !person && !admitted {
			s.fail(w, http.StatusUnauthorized, errors.New("this call to the API is made for no one"))
			return
		}
		inner.ServeHTTP(w, r)
	}))
}

// OnBehalfOf has a call made to the API in-process carry who let the request it answers in:
// the person, and how they got in, or what admitted it otherwise.  An integration is not
// carried: its token, sent with the call, lets it in on its own routes alone.
func OnBehalfOf(call, of *http.Request) *http.Request {
	ctx := call.Context()
	for _, key := range []any{viewerKey{}, viaKey{}, admittedKey{}} {
		if v := of.Context().Value(key); v != nil {
			ctx = context.WithValue(ctx, key, v)
		}
	}
	return call.WithContext(ctx)
}

// handleMCP serves the MCP tools over streamable HTTP, to a caller already let in: a
// person by their personal token, or a program by a token.
func (s *Server) handleMCP(w http.ResponseWriter, r *http.Request) {
	if s.MCP == nil {
		s.fail(w, http.StatusNotFound, errors.New("this server serves no MCP endpoint"))
		return
	}
	s.mcp.once.Do(func() { s.mcp.handler = s.MCP(s.calls()) })
	s.mcp.handler.ServeHTTP(w, r)
}

// authenticate lets in a request carrying the bearer token, on every route but the liveness
// probe.  It is skipped entirely when no token is configured, which the configuration only
// permits on a loopback address.  People sign in on the public listener.
func (s *Server) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A forge's delivery carries no token: its signature lets it in, which its handler
		// checks.  A machine reporting carries its own token, which its handler checks
		// against the machine its path names.  Both are let through as no one, whatever else
		// is configured.
		if r.URL.Path == "/healthz" || isHook(r) || isMachineCall(r) {
			next.ServeHTTP(w, r)
			return
		}
		if s.Token == "" {
			next.ServeHTTP(w, admit(r, admittedOwner))
			return
		}
		// A Prometheus server's token opens /metrics alone.
		if r.URL.Path == "/metrics" && s.MetricsToken != "" {
			if token, _ := tokenOf(r); equal(token, s.MetricsToken) {
				next.ServeHTTP(w, r)
				return
			}
		}
		// A person's own token lets them in as themselves.
		switch r, outcome := s.personalToken(w, r); outcome {
		case allowed:
			next.ServeHTTP(w, r)
			return
		case refused:
			return
		}
		// Asking for a check is what a second, narrower token may do.  It uploads no SBOM: it
		// reaches every project, so whoever held it could replace any project's.  A pipeline
		// uploads with an integration's token held to its project.
		if r.URL.Path == "/v1/checks" {
			if !s.requestAuthorised(r) {
				w.Header().Set("WWW-Authenticate", "Bearer")
				clearToken(w, r)
				s.fail(w, http.StatusUnauthorized, errors.New(
					"invalid or missing bearer token"))
				return
			}
			how := admittedRequest
			if token, _ := tokenOf(r); equal(token, s.Token) {
				how = admittedOwner
			}
			next.ServeHTTP(w, admit(r, how))
			return
		}
		token, fromQuery := tokenOf(r)
		if !equal(token, s.Token) && s.openToAnyone(r) {
			next.ServeHTTP(w, r)
			return
		}
		if !equal(token, s.Token) {
			w.Header().Set("WWW-Authenticate", "Bearer")
			clearToken(w, r)
			s.fail(w, http.StatusUnauthorized, errors.New(
				"invalid or missing bearer token: send it as an Authorization header, "+
					"or append ?token=<token> once to authenticate a browser"))
			return
		}
		if fromQuery {
			storeToken(w, r, token)
			return
		}
		next.ServeHTTP(w, admit(r, admittedOwner))
	})
}

// unrouted answers a path under the vulnerability endpoints that names no route.  Every
// one of them names a repository and a branch, so the common mistake is omitting the branch,
// and the answer names the branches the repository has.
func (s *Server) unrouted(w http.ResponseWriter, r *http.Request) {
	segments := strings.Split(strings.Trim(r.PathValue("rest"), "/"), "/")
	if len(segments) == 2 && (segments[1] == "check" || segments[1] == "checks") {
		branches, err := s.branchesOf(callerOf(r).scope(), segments[0])
		if err != nil {
			s.fail(w, http.StatusInternalServerError, err)
			return
		}
		if len(branches) > 0 {
			writeJSON(w, http.StatusNotFound, map[string]any{
				"error":      "name the branch: /v1/vulns/" + segments[0] + "/<branch>/" + segments[1],
				"repository": segments[0],
				"branches":   branches,
			})
			return
		}
	}
	s.fail(w, http.StatusNotFound, errors.New("no such endpoint"))
}
