package httpapi

import "strings"

// A Route is one request the API answers, as the router names it, and what it does.
type Route struct{ Pattern, Summary string }

// Method is the route's method, such as GET.
func (r Route) Method() string { m, _, _ := strings.Cut(r.Pattern, " "); return m }

// Path is the route's path, its wildcards in braces.
func (r Route) Path() string { _, p, _ := strings.Cut(r.Pattern, " "); return p }

// A RouteGroup is the routes of one subject.
type RouteGroup struct {
	Title  string
	Routes []Route
}

// apiRoutes are the routes the API page lists.  TestTheAPIPageListsEveryRoute holds them
// to the router: a route added there and not here, or listed here and gone, fails it.
var apiRoutes = []RouteGroup{
	{"The server", []Route{
		{"GET /healthz", "Whether the server runs, and the commit it was built from.  No token is needed."},
		{"GET /metrics", "The Prometheus metrics, for the main token or the metrics token."},
		{"GET /v1/build", "The identity of the build served, which the pages compare with the one they were loaded with."},
		{"GET /v1/me", "Who the caller is, whether an admin, and its permissions on each project it sees."},
		{"GET /v1/tokens", "The caller's personal tokens, without the tokens themselves."},
		{"POST /v1/tokens", "Makes one, {\"name\"}, for someone signed in: the only answer holding the token.  Answers 201."},
		{"DELETE /v1/tokens/{id}", "Revokes one of the caller's."},
		{"POST /mcp", "The MCP server, over streamable HTTP, with a personal token: the tools below."},
	}},
	{"Branches and their checks", []Route{
		{"GET /v1/vulns", "Every branch the caller sees, with its last check and its counts per severity."},
		{"POST /v1/checks", "Checks a branch at a commit, {\"repository\", \"branch\", \"commit\", \"pull_request_url\"}, and waits for the result.  The request token may call it, and the branch is created when the repository has none of that name."},
		{"POST /v1/vulns/{repository}/{branch}/check", "Queues a check of the branch now.  Answers 202 and the check's id."},
		{"POST /v1/vulns/{repository}/{branch}/disable", "Stops the checks of a branch, keeping its history."},
		{"POST /v1/vulns/{repository}/{branch}/enable", "Checks the branch on its period again."},
		{"DELETE /v1/vulns/{repository}/{branch}", "Removes the branch and everything recorded against it."},
		{"GET /v1/vulns/{repository}/{branch}/checks", "The branch's checks, most recent first, a page at a time: limit, and before with the next_before of the page read."},
		{"GET /v1/vulns/{repository}/{branch}/checks/{id}", "One check and its findings; latest for the most recent."},
		{"GET /v1/vulns/{repository}/{branch}/checks/{id}/packages", "The packages a check found installed."},
		{"GET /v1/vulns/{repository}/{branch}/checks/{id}/sbom", "A succeeded check as a CycloneDX 1.6 SBOM, or SPDX 2.3 with format=spdx."},
		{"GET /v1/vulns/{repository}/{branch}/checks/{id}/sbom/contents", "What that SBOM holds, read as the SBOM page draws it, with what the check found on each component."},
		{"GET /v1/vulns/{repository}/{branch}/checks/{id}/changes", "What changed since an earlier check: packages added, removed and changed, vulnerabilities that appeared and went."},
		{"GET /v1/organization/repositories", "The repositories the configured organization holds, for whoever may add branches."},
		{"GET /v1/organization/repositories/{repository}/branches", "The branches of one of them."},
		{"POST /v1/branches", "Adds branches of a repository of the organization, or of one added by hand, with the addresses and webhooks to notify.  Answers 201."},
	}},
	{"SBOMs and VEX", []Route{
		{"PUT /v1/vulns/{repository}/{branch}/sbom", "Records the SBOM a subject is checked from, CycloneDX or SPDX 2 in JSON, and waits for its check.  A pipeline calls it with an integration's token held to its project."},
		{"GET /v1/vulns/{repository}/{branch}/sbom", "The SBOM a subject is checked from, as it was uploaded."},
		{"GET /v1/vulns/{repository}/{branch}/sbom/contents", "What that SBOM holds, CycloneDX or SPDX read alike: its components, their licences, hashes and dependencies, what it states, and what the latest check found on each component."},
		{"PUT /v1/vulns/{repository}/{branch}/vex", "Records the OpenVEX document a subject's checks apply, and checks it again."},
		{"GET /v1/vulns/{repository}/{branch}/vex", "That document, as it was uploaded."},
		{"DELETE /v1/vulns/{repository}/{branch}/vex", "Removes it, and checks the subject without it."},
	}},
	{"Notifications", []Route{
		{"GET /v1/vulns/{repository}/{branch}/notify", "The targets a branch notifies, a webhook by its label, never its address."},
		{"PUT /v1/vulns/{repository}/{branch}/notify", "Replaces the e-mail addresses it notifies."},
		{"POST /v1/vulns/{repository}/{branch}/notify/test", "Sends one target a test message."},
		{"POST /v1/vulns/{repository}/{branch}/notify/google_chat", "Adds a Google Chat webhook."},
		{"DELETE /v1/vulns/{repository}/{branch}/notify/google_chat/{id}", "Removes one."},
		{"POST /v1/vulns/{repository}/{branch}/notify/webhook", "Adds a webhook that receives every message as a JSON event, on a host the configuration allows."},
		{"DELETE /v1/vulns/{repository}/{branch}/notify/webhook/{id}", "Removes one."},
		{"POST /v1/vulns/{repository}/{branch}/notify/{medium}", "Adds a target of slack, teams, discord or telegram, {\"address\": …}."},
		{"DELETE /v1/vulns/{repository}/{branch}/notify/{medium}/{id}", "Removes one."},
	}},
	{"Threats and alerts", []Route{
		{"GET /v1/threats", "One threat per vulnerability affecting a branch the caller sees, from every kind of evidence."},
		{"GET /v1/threats/{id}", "One threat in full, by any of its names: each branch's impact and maturity, its evidence, decisions, notes and history."},
		{"GET /v1/threats/history", "How what the evidence establishes changed, of a branch or of a threat."},
		{"POST /v1/threats/triage", "Records a decision about a threat on a branch.  Answers 201."},
		{"POST /v1/threats/{id}/notes", "Adds a project's internal note to a threat, {\"body\", \"project\"}.  Answers 201."},
		{"PUT /v1/threats/{id}/follow", "Follows a threat, or stops, {\"followed\": true}."},
		{"GET /v1/alerts", "The alerts, the most recently opened first, of a branch or in some states."},
		{"POST /v1/alerts/{id}/acknowledge", "Acknowledges an alert, with an optional {\"note\": …}."},
		{"POST /v1/alerts/{id}/resolve", "Resolves it."},
		{"POST /v1/alerts/{id}/reopen", "Opens it again."},
		{"GET /v1/graph", "The threat graph around a node, node=<id or CVE>, or a branch's view of it, asset=<repository>/<branch>."},
	}},
	{"Packages and intelligence", []Route{
		{"GET /v1/inventory", "Where a package is installed across every branch: package, ecosystem, contains, introduced and fixed."},
		{"GET /v1/advisories", "What the advisory watch matched between checks."},
		{"GET /v1/articles", "What the article watch read and matched, ?limit=<n> articles at a time past ?offset=<n>: offset, and more when others come after."},
		{"GET /v1/reports/weekly", "What the article watch saw in a week, ?week=2026-W49 or the current one: counts, matches, vulnerabilities, packages, sources."},
		{"GET /v1/feed/articles", "The articles the model read after ?after=<seq>, in the order it read them, at most ?limit=<n> (100, up to 500), for another server to take: next, and more when more wait."},
		{"GET /v1/feed/atom", "The 50 vulnerabilities the articles report most recently found, as an Atom feed, each linking to its OSV record and its articles."},
		{"GET /v1/feed/osv/all.zip", "Every vulnerability the articles report, as a zip of OSV records, SAARBAR- ids, the form osv-scanner reads offline."},
		{"GET /v1/feed/osv/{ecosystem}/all.zip", "The same, of the vulnerabilities affecting a package of one ecosystem."},
		{"GET /v1/feed/osv/{id}", "One of them as an OSV record, by its id or any of its aliases."},
		{"POST /v1/articles/{id}/read", "Has the model read a pending or failed article at once, outside the budget: an admin's.  Answers the article."},
		{"POST /v1/articles/reread", "Puts back to be read, under the current instructions, the articles of the last {\"days\"} (1 to 90) read as no vulnerability under earlier ones or kept from the model by the prefilter: an admin's.  Answers 202 and how many."},
		{"POST /v1/articles/reconcile", "Reconciles now the inventories not yet matched against every article already read: an admin's.  Answers 202."},
		{"GET /v1/sources", "The quality of each source the article watch reads."},
		{"GET /v1/search", "The articles and threats closest in meaning to q, or to like=article:<id> or like=threat:<name>."},
		{"GET /v1/find", "The pages, projects, branches, threats and packages whose names hold q, as the finder lists them."},
		{"POST /v1/ask", "Answers a question from the evidence, citing it, {\"question\", \"threat\", \"conversation\"}: a person's is kept in a conversation, which a follow-up names."},
		{"GET /v1/conversations", "The caller's conversations with ask, the latest first."},
		{"GET /v1/conversations/{id}", "One of them, with its questions and answers; an answer drawn from a project no longer seen is hidden."},
		{"DELETE /v1/conversations/{id}", "Removes one."},
		{"GET /v1/research", "The research campaigns."},
		{"POST /v1/research", "Plans a campaign and has it run.  Answers 202."},
		{"GET /v1/research/{id}", "One campaign, its plan and what it found."},
		{"POST /v1/research/{id}/run", "Runs a campaign again."},
		{"GET /v1/connectors", "The connectors configured and how fresh what they hold is: an admin's."},
	}},
	{"Projects and access", []Route{
		{"GET /v1/projects", "The projects the caller sees, with its permissions on each."},
		{"POST /v1/projects", "Creates a project, {\"slug\", \"name\"}: an admin's.  Answers 201."},
		{"GET /v1/projects/{slug}", "A project, the roles granted on it and its repositories."},
		{"PATCH /v1/projects/{slug}", "Changes its name or its description."},
		{"DELETE /v1/projects/{slug}", "Deletes a project that holds no repository."},
		{"GET /v1/projects/{slug}/icon", "The project's icon, to whoever sees it."},
		{"PUT /v1/projects/{slug}/icon", "Sets it: the image as the body, or {\"gravatar\": …} as JSON."},
		{"DELETE /v1/projects/{slug}/icon", "Takes it away."},
		{"PUT /v1/projects/{slug}/repositories/{repository}", "Puts a repository in the project, with its branches."},
		{"DELETE /v1/projects/{slug}/repositories/{repository}", "Takes it out."},
		{"GET /v1/users", "Who may use the server: an admin's."},
		{"PUT /v1/users/{login}", "Lets someone in."},
		{"DELETE /v1/users/{login}", "No longer does."},
		{"PUT /v1/admins/{login}", "Makes someone an admin: an owner's."},
		{"DELETE /v1/admins/{login}", "No longer one."},
		{"GET /v1/roles", "The roles and the permissions there are."},
		{"PUT /v1/roles/{name}", "Creates or changes a role, {\"description\", \"permissions\"}."},
		{"DELETE /v1/roles/{name}", "Deletes a role no one is granted."},
		{"GET /v1/grants", "The roles granted."},
		{"POST /v1/grants", "Grants a role, {\"role\", \"login\" or \"group\", \"project\"}, every project without one.  Answers 201."},
		{"DELETE /v1/grants/{id}", "Takes it back."},
		{"GET /v1/groups", "The groups and their members."},
		{"POST /v1/groups", "Creates a group, {\"name\", \"description\"}."},
		{"DELETE /v1/groups/{name}", "Deletes it, with the roles granted to it."},
		{"PUT /v1/groups/{name}/members/{login}", "Puts someone in a group."},
		{"DELETE /v1/groups/{name}/members/{login}", "Takes them out."},
	}},
	{"Models", []Route{
		{"GET /v1/settings/models", "The model providers, never their keys, the model each task uses, and where config.yaml names others: an admin's."},
		{"POST /v1/settings/providers", "Adds a provider, {\"name\", \"kind\": openai, ollama or anthropic, \"url\", \"api_key\"}.  Answers 201."},
		{"PATCH /v1/settings/providers/{id}", "Changes its name, address or key; a key left out stays, an empty one is removed."},
		{"DELETE /v1/settings/providers/{id}", "Removes a provider no task uses."},
		{"GET /v1/settings/providers/{id}/models", "Asks the provider which models it serves, which tests it."},
		{"GET /v1/settings/providers/{id}/upstreams", "The upstream providers OpenRouter sends ?model= to, by tag, name and uptime; none for another server."},
		{"PUT /v1/settings/tasks/{task}", "Gives read_articles, answer_questions or embeddings its model, {\"provider\", \"model\", \"options\"}, used at once."},
		{"DELETE /v1/settings/tasks/{task}", "Leaves the task without a model, which turns it off."},
		{"GET /v1/settings/articles", "How the article watch reads, and every source with its last reading: an admin's."},
		{"PUT /v1/settings/articles", "Sets {\"period\": \"30m\", \"prefilter\", \"budget_articles\", \"budget_tokens\", \"rate_per_minute\"}, from the next reading."},
		{"GET /v1/settings/articles/retrospective", "How new inventories are matched against the articles already read, and how the last reconciliation went."},
		{"PUT /v1/settings/articles/retrospective", "Sets {\"enabled\", \"notify\", \"period\": \"24h\"}, the reconciliation's period from an hour to a week."},
		{"POST /v1/settings/articles/sources", "Adds a source, {\"name\", \"url\"}, once its address answers RSS or Atom.  Answers 201."},
		{"PATCH /v1/settings/articles/sources/{name}", "Changes its address, {\"url\"}, or pauses or resumes it, {\"paused\"}."},
		{"DELETE /v1/settings/articles/sources/{name}", "Removes a source; the articles read from it, and its record, stay."},
		{"POST /v1/settings/articles/engines", "Adds an engine, another saarbar whose article feed is taken, {\"name\", \"url\", \"token\"}, once its feed answers to the token.  Answers 201."},
		{"PATCH /v1/settings/articles/engines/{name}", "Changes its address or token, {\"url\", \"token\"}, or pauses or resumes it, {\"paused\"}."},
		{"DELETE /v1/settings/articles/engines/{name}", "Removes an engine; the articles taken from it stay."},
	}},
	{"Repositories added by hand", []Route{
		{"GET /v1/settings/repositories", "The repositories added by hand, on any git host, with their public keys and host keys, never a secret: an admin's."},
		{"POST /v1/settings/repositories", "Adds one, {\"address\", \"method\": ssh, token or password, \"host\": github, gitlab, gitea or forgejo, \"username\", \"secret\", \"name\", \"project\"}.  Over SSH it answers the public key to give the host; over HTTPS it checks the credentials first and answers the branches.  Answers 201."},
		{"POST /v1/settings/repositories/{name}/connect", "Checks that the server reaches it, keeping an SSH host's keys at the first contact, and answers its branches."},
		{"PATCH /v1/settings/repositories/{name}", "Changes how it is reached, {\"host\", \"username\", \"secret\"}, or {\"new_key\": true} or {\"forget_host_keys\": true} over SSH; new credentials are checked first."},
		{"DELETE /v1/settings/repositories/{name}", "Removes it, its branches with their history, its key or credentials, and its checkouts."},
	}},
	{"Claude Code skills", []Route{
		{"GET /v1/skills", "The skills the server carries, with what each is for."},
		{"GET /v1/skills/{name}", "A skill's SKILL.md, as Markdown, to install under ~/.claude/skills/<name>/."},
	}},
}
