# Saarbar

Vulnerability monitor.

(Sårbar means "vulnerable" in Norwegian.)

## Goal

Saarbar runs as a server that periodically checks repositories for security
vulnerabilities, keeps a history of the vulnerability reports for each of them, and
sends notifications when new vulnerabilities are discovered.

## Implementation

The server is written in Go.

## Deployment

The server is deployable standalone or in a Docker container.

The API is served over TLS when a certificate and a key are configured.  Terminating it in
the server rather than in front of it keeps the dashboard's cookie marking itself secure
from the connection, and a request logged with the caller's own address rather than a
proxy's.

The container has its configuration, its report database and its log mounted as three
mountpoints so they are persisted across container restarts.

The image is built for the architecture that runs it, x86_64 included.

## Unit of checking

A check covers one branch of one repository.  Repositories are addressed by the name the
organization gives them, or the one an admin gives a repository added by hand, unique among
those stored; branches by their git name.  Every route, dashboard row and history
entry names both.  A git tag the rules of a tag watch select is a branch too, under its name:
see [Watched tags](#watched-tags).  A branch named by a caller, asking for a check or adding branches, must be
a name `git check-ref-format --branch` takes, which never starts with a dash: anything else is
refused with 400 before git is run.  git is also told where its options end, so a name is
never read as one.

An admin route always names the branch, whether the repository has one or several, so that
adding a branch does not change what an existing route does.  A route that omits it is
rejected with 404 naming the repository's branches.

A dashboard address may omit the branch and is answered with the repository's only branch,
or rejected with 409 listing them when the repository has more than one.

## Configuration

The configuration holds the server settings.  It does not name repositories or branches:
those are entered from the dashboard and the settings page, and held in the database.

- The check period, applied to every branch.  A branch's own period, a column of the
  database, is honoured when set, but no route or page sets it.
- The location of the report database.
- The location of the checkout working directory.
- The location of the log file.
- The bearer token required on every request, given directly or read from a named file.  It,
  and every other token the configuration names, is of 32 characters at least, or the
  configuration is refused.
- The logins of the owners, the e-mail addresses they sign in with on the public listener,
  who are always let in and who add the other users.  Without a token the server refuses
  to listen on a non-loopback address, and on a loopback address it then lets every caller
  in as its owner, for one person running it on their own machine.  It then answers only a
  request addressed to the loopback (`localhost`, a name under `.localhost`, or a loopback
  address), and any other with 421: a web page that points a name of its own at 127.0.0.1
  still sends that name, and would otherwise act as the owner.
- The integrations, each a name, a token and the routes the token is accepted on: see
  [Integrations](#integrations).
- The organization whose repositories the dashboard offers when a branch is added.  Without
  one the dashboard offers no such control, the server having nothing to list.
- The token the requests to GitHub carry, given directly or read from a named file: the API
  requests that list the repositories and their branches, and the fetches from github.com
  over HTTPS.  Without it only the repositories the organization publishes are listed, and
  only public ones are fetched.
- The zone the dashboards show dates in, until a reader chooses another.  Unset it is UTC.
- The SMTP settings used to send notifications.
- The retention limits applied to the check history.
- The public listener, with the address people open, the one the reverse proxy forwards to
  and the proxies it answers, and the OpenID Connect providers people sign in with; see
  [The public listener](#the-public-listener).
- The secret key the credentials kept in the database are sealed with, given directly, read
  from a named file or from `SAARBAR_SECRET_KEY`; see [Models](#models).

The configuration is read at start.  `SIGHUP`, which is also what a log rotation sends,
reads it again to validate it and log what it found, and discards it: no setting is
reapplied until the server restarts.

Notifications are sent by e-mail, posted to Google Chat spaces, Slack channels, Microsoft
Teams channels through a Teams workflow, Discord channels and Telegram chats, and to JSON
webhooks; see [Chat services](#chat-services).

## Models

Three tasks use a model: reading articles, which the article watch and research campaigns
do; answering questions; and embeddings, for search by meaning and for grouping a story's
articles.  Each is given its own, or none, on the settings page, which only the admins
open, among the providers it keeps.  A provider is a server that runs models, of one of
three kinds: OpenAI-compatible (Chat Completions with a JSON-schema response format, and
`/v1/embeddings`), which OpenAI, OpenRouter, vLLM, llama-server and LM Studio speak;
Ollama; and Anthropic, which serves no embedding model.  A provider has a name, a kind, an
address, empty for Anthropic's own API, and an API key or none.  Its kind never changes.  A
task names the provider, the model as the provider knows it, and its options: the
reasoning effort and the context for reading, the context for answering, and the
revision and the document and query prefixes for embeddings.  Reading and answering
through an Ollama may say how long it keeps the model loaded once unused, `keep_alive`, a
duration from a minute to a day, sent with each request in seconds: the model is unloaded,
its memory freed, once that long has passed without a request.  Unset, Ollama's own
default holds, five minutes.  Reading and answering may also say how many calls their
models answer at once, `parallel`, from 1 to 16, one unless set, since many a local server
answers one at a time.  A call past that number waits its turn, or gives up when its caller
does.  The number holds each model of the task on its own: a call holds a place at one
model at a time, and one its model refuses gives that place back before it waits its turn
at the next.  A change of it applies to the calls made after.  Embeddings take none.

Reading articles and answering questions may fall back on other models, five at most, in
order, each a provider and a model: a request their own model refuses for now (429), fails
(a 5xx, or a 400 saying no model is loaded, as LM Studio answers once it has unloaded an
idle one), or that does not reach it, in time or at all, goes to the next, and the first that
answers is taken.  A model that answers wrongly, or a request refused for its own sake, any
other 4xx, goes to no other, and neither does one its caller gave up.  A fallback has options of
its own, its reasoning effort, context, keep-alive and calls at once, each checked against
its own provider, since a fallback is usually another server, with another context and
another number of requests it takes at once.  One it leaves unset is the task's.  The
upstream providers stay with the task's own model, and a fallback takes no other option.  What every model asked cost is counted, and an article read, or an answer given, by
a fallback names it, as `kind:model`, rather than the task's own.  When none answers, the
error names each model and is the last one's: a refusal for now keeps an article pending,
as it does without fallbacks.  So does a failure to answer while the model has answered no
reading for a quarter of an hour, the server being down rather than the article at fault:
no attempt is counted, the reading stops asking after five, and the next reading comes in
ten minutes rather than at the end of its period.  Once the model answers again, a failure
to answer an article counts against its three attempts as any failure does.  So does a
request the server took and did not answer in time, whether or not it answered others: the
article is too long for it, and would be again.  A server not reached in time is down.  A fallback whose key will not open is left out, and the
settings page says so; a task whose own model cannot be used goes on with those it falls
back on.  Embeddings fall back on none, since another model's vectors do not compare with
those the index holds.

A change applies at once, without a restart: each task asks for its model whenever it uses
one.  A task left without a model is off.  An article waits, pending, counted against
neither the period's budget nor its attempts, until reading articles has a model; a
question is answered with its evidence alone; search by meaning answers 503 saying no
embedding model is set, and keeps the vectors it holds for a model set again.

An API key is sealed before it is kept: AES-256-GCM, under the server's secret key, 32
random bytes the operator gives it and the database never holds, so a copy of the database
alone gives no key away.  A sealed key names the secret key that sealed it, so one sealed
under another is told apart from one tampered with.  A key is never answered, logged or
recorded: the settings show its last four characters, when it is at least sixteen long, and
where it comes from.  Without a secret key, no key is kept: a provider that needs none, such
as Ollama, is kept, and one given a key is refused, saying how to make one.  A key that will
not open, the secret key having changed or gone, leaves the tasks using the provider
without a model, and the settings page says why.

A key is for the address it was given with.  A provider whose address moves to another
host, the scheme, host or port changing, loses its key, sealed or read from the
configuration, unless a key comes with the change: an admin, who may change providers but
never read a key, could otherwise have it sent where they choose.  A path changed on the
same host keeps it.  For the same reason only Anthropic's own API takes the credentials of
the server's environment (`ANTHROPIC_API_KEY`, an `ant auth login`): an Anthropic provider
at an address of its own sends the key it is given, or none.

The same secret key seals the keys and the credentials of the
[repositories added by hand](#repositories-added-by-hand), and without it none is added.

The first start that finds a model in the configuration (`articles.extractor`,
`embeddings`) turns it into providers and tasks: the extractor's model reads articles and
answers questions, as it did, and an Ollama serving both the reading and, at its `/v1`, the
embeddings is one provider.  A key the configuration gives is sealed when there is a secret
key, and is otherwise read from the configuration by the provider, which says so.  From
then on the settings rule: the configuration's models are only compared with them, and
where they differ the log and the settings page say so, the settings applying.  A
configuration naming no model takes none, so a model named later is taken at that start.

`GET /v1/settings/models` answers the providers, without their keys, each task's model,
and where the configuration differs.  `POST /v1/settings/providers` adds a provider, `PATCH`
and `DELETE /v1/settings/providers/{id}` change it and remove it, a provider some task uses
or falls back on, being refused 409.  A change leaves a key unsaid as it is, and an empty key removes it.
`GET /v1/settings/providers/{id}/models` asks the provider which models it serves, which
tests it; a refusal answers its status and nothing the provider said, which may echo what
was sent.  `GET /v1/settings/providers/{id}/upstreams?model=` asks an OpenAI-compatible
provider which upstream providers serve a model, as OpenRouter lists them at
`/models/{model}/endpoints`, each by its tag, its name and the share of requests it served
in the last half hour; another server, which lists none, answers an empty list.  Such a server
refuses the route as it refuses any unknown one, with a 404, a 400 as LM Studio does, a 405
or a 501, and each is taken for "none"; a refused key, a limit or a 5xx is still an error,
502.  `PUT` and `DELETE /v1/settings/tasks/{task}` set a task's model and leave it without one.  `PUT` takes
`fallbacks`, a list of `{provider, model, options}` in the order they are asked, which
replaces those the task had: a request without it leaves the task falling back on none, and
`options` left out are the task's.  `GET` answers them under each task, with each provider's
name and its options.  The models a task falls back on are kept in the table
`model_fallback`, their options as JSON in its column `options`.

Reading articles and answering questions through an OpenAI-compatible provider may name
upstream providers, `upstream`, by their tags, in order, at most 20: each request then
asks OpenRouter to send it to them first, in that order, and with `upstream_only` to no
other.  A free model's provider may refuse what another serves.  None named, OpenRouter
chooses, and the request carries no `provider` object, which another server might refuse.
Upstream providers are refused for embeddings and for another kind of provider.  Every change is recorded in the audit log, kind `models`, without a key.

A provider's address makes the server call any host, a private one included, since a
model on the same machine or network is the usual case: only an admin may add one.

No provider, and no article engine, is reached at a link-local or multicast address or at a
cloud's metadata service (169.254.169.254, fd00:ec2::254, fd20:ce::254, 100.100.100.200),
where a cloud answers its machines with their credentials: an address written so is
refused, and so is the connection, whatever name led to it, a redirect's included.  Their
addresses take no `?` or `#`, which would swallow the path the server adds, and their
requests go through no proxy, whatever the environment names.  A repository added by hand is
refused at such an address too when it is written out; git resolves a name itself.

## Dependency-Track

A connector reads an OWASP Dependency-Track, versions 4.x and 5.x through REST API v1 (an
adapter per version; another version is refused, the connector unhealthy, saying so), with
an API key holding VIEW_PORTFOLIO and VIEW_VULNERABILITY.  It only reads.  Every
`dependency_track.period` (an hour) it asks `/api/version` (its health check), then each
active project, of the `tags` given or all, and for each:

- its CycloneDX BOM (the inventory, components and dependencies), which becomes the SBOM of
  the subject `<prefix><project>/<version>` (`dt-`, `latest` for no version), replacing the
  one before when its digest changed, recorded as uploaded by `dependency-track`;
- its findings with their analysis.  The analysis states become an OpenVEX document authored
  by `dependency_track.issuer` (Dependency-Track): NOT_AFFECTED and FALSE_POSITIVE
  not_affected, RESOLVED fixed, EXPLOITABLE affected, IN_TRIAGE under_investigation, NOT_SET
  nothing; it replaces the subject's VEX when its digest changed, and is removed when no
  decision is left.  It is trusted as [VEX](#suppressed-vulnerabilities) says: `vex.issuers` decides.  The findings
  themselves are kept, replaced at each synchronisation, each with every identifier
  Dependency-Track gives, and shown on a threat's page beside the server's own evidence.

A subject whose BOM or decisions changed is checked again.  `GET /v1/connectors` answers
each connector's capabilities (operations, those unsupported, what it reads, versions,
authentication, permissions), the version it talks to, whether it is healthy, its last
synchronisation and last success, the projects read and updated, those that failed, and per
subject how many vulnerabilities both find, those only Dependency-Track finds, and the
threats only the server finds, from the subject's last check.  `/metrics` has
`connector_up`, `connector_last_success_timestamp_seconds` and `connector_syncs_total`.  A
project failing leaves the others be; a request failing for the network or a 5xx is tried
three times at most, a 4xx once.

## Chat services

Beside e-mail, Google Chat and JSON webhooks, a branch may post to:

- **Slack**, through an incoming webhook: `https://hooks.slack.com/services/<team>/<bot>/<secret>`,
  the message as a header and a section of text;
- **Microsoft Teams**, through a workflow's webhook (the "When a Teams webhook request is
  received" trigger), on `*.logic.azure.com` or `*.api.powerplatform.com`, signed with
  `sig`, the message as an Adaptive Card.  The Office 365 connector webhooks Microsoft
  retired are refused, saying so;
- **Discord**, through a webhook: `https://discord.com/api/webhooks/<id>/<token>`, the
  message as text mentioning no one, whatever it holds.  `discordapp.com`, `ptb.discord.com`
  and `canary.discord.com` are accepted too, and rewritten to `discord.com`;
- **Telegram**, through the bot whose token `telegram.bot_token` (or `bot_token_file`)
  holds, to a chat by its id or `@name`; offered only when a bot is configured.

Each address is checked down to its host, path and query, so the server posts to that
service and nowhere else, and checked again before each post; redirects are not followed.
A target is shown and logged by its service and the end of its secret, never by its
address, and a failure is reported without the address, the endpoint or a token, even
when the service echoes one.  A message longer than the service takes is cut, saying so.
`POST /v1/vulns/<repository>/<branch>/notify/<slack|teams|discord|telegram>` with an
`address` adds one, `DELETE …/notify/<medium>/<id>` removes it, and
`GET …/notify` lists them under `channels`; the dashboard's notifications dialog does the
same.  Every message kind goes to them as it goes to Google Chat.

## Logging

At start the server writes a line of dashes, immediately followed by its name and version.
The version is stamped into the binary at build time from the repository's description of
the commit, so a build that was not stamped reports itself as such rather than claiming a
release.  The liveness probe and the dashboards name it too.

It then logs every request with the sender's IP, the method and the URL, and every
response with the status code and, when the response carries one, the error message.  The
liveness probe's are logged at debug level, so that a probe does not fill the log.
Neither the request body nor the response body is logged.  A token given as a URL
parameter is redacted, as are the `code` and `state` of a sign-in's callback.

The log is always written to standard error, which is what an init system and a container
runtime collect.  When a log file is configured it is written there as well, appended to
so that it outlives a container the runtime replaces; the runtime's own record does not.
Standard error is written first, so the stream being watched carries a line even when the
file cannot be.

`SIGHUP` reopens that file.  A rotation renames the file the server holds open, which
leaves it writing to a name nothing resolves, and the signal returns it to the configured
path.  The same signal validates the configuration, as [Configuration](#configuration) says.

## Metrics

`GET /metrics` answers in the Prometheus text exposition format, under the `saarbar_`
namespace.  Every label takes a bounded set of values: a status, a kind, a severity, a
feed, a branch the server checks; never an advisory id, an address or a user, which the API
answers instead.

What the server does is counted from its start: the checks that ended, by status, and how
long they took; the requests to a model, by task (`extract`, an article read), family of
model server (openai, ollama, claude) and result, how long they took, the tokens read and
written by task and direction, and the requests a spent budget left for a later period;
the revisions of the threat graph and its queries, by result, and how long a query took;
the research campaigns run, by result, and how long they took, their queries by search
and result, what the searches returned and the findings;
the questions retrieved for, by result, how long it took, the evidence kept and the
questions nothing was found for, and how long a context package took to write out;
the requests to the embedding model, by result, how long they took and the chunks
embedded by kind of object; the searches by meaning, by result, and how long they took;
the messages sent, by kind (check, advisory, article, exploited, change, digest, escalation,
test), medium and result;
the feed readings, by family and result; the matchings of inventories against the articles
already read, by trigger (check, start, period, manual) and result, how long they took, the packages
they matched and the matches they found by origin; and the requests answered, by status
code.

What the database holds is read at each scrape: for each branch checked on a period and
not disabled, the vulnerabilities its last succeeded check reports per severity, those it
suppresses apart, when that check ended and how many checks failed since; for each feed,
whether its last reading succeeded and when it was; the threats some branch is affected by
and has not dismissed, by whether a database records them and whether CISA lists them; the
dismissals; the current threats on branches by maturity and by impact, those whose
maturity became HIGH in the last day, and the current threats by the quality band of their
evidence; the articles by state, the packages they report indexed and when a
reconciliation of the inventories with them last completed; the threat graph's nodes and relationships by type,
its orphan references and how long ago it was built; and, with an embedding model, the chunks indexed by
kind, what the last pass left to embed and when it ran.  Also the build's version and when it started.

`auth.metrics_token` names a token for a Prometheus server, accepted by `/metrics` only: it
reads no finding.  The main token is accepted there too.  An unknown token is answered 401,
and someone let in who is not an admin, by a personal or an integration token, 403.
The public listener does not serve `/metrics`.

### Dashboards

Five Grafana dashboards are kept in `grafana/dashboards/`: platform
health, threat intelligence, exposure and maturity, AI and research, and the knowledge graph,
each over the metrics above, each asking which Prometheus data source to read, with a
provisioning file to load them into a folder of their own.  The server does not need Grafana.

## Database

The database holds the check history.  It also holds the repositories, branches and
notification targets, which are entered from the dashboard: it is their source of truth.

For each check it records its lifecycle state (queued, running, succeeded, failed), the
commit that was scanned and the tags the remote pointed at it, the scanner version, the
failure reason when it failed, the vulnerability counts per severity, the individual
findings, and the notifications sent.

A finding records the OSV id and aliases, the ecosystem, the package and its installed
version, the version that fixes it, the severity with its CVSS score and vector, the
summary, and the lockfile it came from.

Severity is `critical`, `high`, `medium`, `low` or `unknown`.  It is taken from the
advisory's own severity label when present, else derived from the CVSS base score, else from
a distribution's priority such as Ubuntu's (`negligible` counting as `low`), else `unknown`.
The vector kept, and scored, is a CVSS v3 one whenever a record of the vulnerability carries
one, whatever newer version stands beside it, since v3 is the version scored; failing that,
the newest version a record carries is kept unscored.  A distribution's priority is a word,
never kept as the vector.

The version that fixes a finding is the lowest `fixed` event of the advisory's ranges for
the package that is:

- above the installed version
- above every `introduced` event of those ranges, since a version introduced after a fix
  reopens the vulnerability

Versions are compared by the ecosystem's own ordering.  The version is empty when no
`fixed` event meets both conditions.

In `SEMVER` ranges, pre-releases are ignored, both as `fixed` and as `introduced` events.

`X.Y.Z-0` is the exception, and counts as X.Y.Z.  In SemVer, a pre-release sorts before
its release, and `0` is the lowest pre-release identifier, so `X.Y.Z-0` is the lowest
version of X.Y.Z.  OSV writes `introduced: X.Y.Z-0` to state that X.Y.Z and every one of
its pre-releases (`X.Y.Z-alpha.1`, `X.Y.Z-rc.1`, …) are affected.  It is a range bound,
not a published version.

## Inventory

A vulnerability is disclosed before every database records it against a package, and a
check reports only what the database records.  To answer "where do we use this package?"
the moment an advisory, an article or a mailing list names one, each succeeded check also
records every package it found installed, vulnerable or not: the ecosystem, the name, the
version, the lockfile it came from, the dependency groups the lockfile places it in, such
as `dev`, and its licences.  These are the check's inventory.

The licences are what the scanner reads from deps.dev with `--licenses`, as SPDX
expressions, deps.dev's `UNKNOWN` counting as none.  A scan that fails with them, deps.dev
out of reach, is made again without, and the check succeeds without licences, saying so in
the log.  `scanner_licenses: false` keeps the checks from reaching deps.dev.  An inventory
is stored once by the digest of its content, which counts the licences only where there are
some: one recorded before them keeps its digest, and the same packages found with licences
are another inventory.

To find what a `pom.xml` or a `requirements.txt` brings in, the scanner asks registries, and a
`pom.xml` names its own.  The image's scanner is built to connect only outside the server's
machine and network, by a manifest's address or by a redirect, so that whoever may push to a
branch has it ask nothing the server alone reaches.  The proxies of the environment are used,
and `SAARBAR_SCANNER_INSIDE` names the registries inside that it may ask, each a `host:port`,
comma-separated.  One refused leaves the scan with the packages the manifest itself names.  A
scanner the server is given from elsewhere is not so held.

The scanner gives no group to a Gradle lockfile's packages, though each line names the
configurations that resolve it, so the server reads them.  A package no shipped runtime
classpath resolves is put in `dev`: one only Android lint, ktlint, KSP, kapt or an
annotation processor uses, one a test or benchmark variant runs with, one only compiled
against.  A runtime classpath ships unless its name says it tests, measures or builds
(`test`, `benchmark`, `lint`, `ksp`, `kapt`, `annotationProcessor`); a debug build's
counts, since it runs on devices too.  The settings' and the build script's lockfiles, and
those under `buildSrc` or `build-logic`, speak for how the project is built, and all their
packages are `dev`.  A lockfile the server cannot read, or a package it does not find in
one, is left in no group rather than hidden among the tools.  A lockfile is read
only as a regular file of the checkout, never through a link.

The scanner lists them when asked for all packages.  The output stored with the check is
what it prints without that request, the packages carrying no vulnerability being dropped
from it, so the stored output does not grow with the dependency tree; the inventory holds
them instead.

Consecutive checks of a branch mostly find the same packages, so an inventory is stored once,
identified by its content, and every check that found exactly those packages references it.
It goes with the last check that references it, whether retention or a deletion takes it.

The current inventory of a branch is that of its most recent succeeded check.  A search
names a package, compared without case, or a part of its name, and optionally an ecosystem
and a range of versions written as an advisory writes one: from an `introduced` version,
included, up to a `fixed` version, excluded, either bound being optional.  It answers with
every branch whose current inventory holds a matching package.  A version the range cannot
be compared with, its ecosystem having no ordering known to the server or the version not
parsing in it, is reported and marked undetermined rather than left out, which would claim
the branch unaffected.

The answer also names the branches it cannot speak for: those never checked successfully,
and those whose most recent succeeded check was made before inventories were recorded.

## Advisory watch

A check reports what the vulnerability database records when it runs, so an advisory
published after a branch's check waits for the next one, a period later.  The advisory
watch closes that gap: it reads, on a period of its own, the OSV feeds of the ecosystems
the inventories hold, and matches every advisory published or modified since its last
reading against the current inventory of every branch checked on a period and not
disabled.

OSV publishes, per ecosystem, the list of its advisories with the time each was last
modified, most recent first.  The watch reads it only as far as the position it reached
before, then reads each advisory listed after it by id, oldest first, moving the position
past each one read.  A reading that fails keeps the position it reached and reports the
failure; the next one resumes from there.  The first reading of a feed starts at its most
recent advisory: the history before it is what the checks already report.

An advisory affects an installed package when it names the package in the package's
ecosystem and the installed version lies in one of its ranges, or in its list of versions,
as the OSV schema defines them.  A version the ranges cannot be compared with is matched and
marked undetermined, as the inventory search does.  A withdrawn advisory affects nothing.
An advisory the branch's last check already reports for the package, under any of its ids,
is not matched: the check notified about it.  Nor is an advisory of the kernel an SBOM lists,
which its checks leave out: see [The kernel](#the-kernel).

A match is recorded once per branch and installed package, so an advisory modified again
is not matched twice; it takes what the advisory says at its last modification.  The
branch's targets are notified of the matches a reading made, in one message per target
that names each advisory, the package, its version and lockfile, the severity and the
fixed version, as a check's finding would.  A match sent to a target is not sent to it again.

A later check reports the same vulnerability as a finding, new against the check before it,
and does not notify about it: its targets heard of it from the watch.  Matches are dropped
after the retention's number of days.

## Article watch

A vulnerability is written about before any database records it: on a mailing list, in a
project's release notes, in the press.  The article watch reads such sources, has a model
read the articles, and matches what it reads against the inventories.  A source is an RSS or
Atom feed.

The sources, and how they are read, are kept in the database and changed on the settings
page, by an admin: how often they are read, from a minute to a week, every half hour unless
set; the prefilter; and the budget below.  A source is added once its address answers an
RSS, RDF or Atom document, and can be given another address the same way, paused, resumed or
removed.  Its name, up to 60 letters, digits, dots, dashes and underscores, keys the
articles read from it and its record, so it is fixed once added; removing a source keeps
both, and a source added again under the name carries on with them.  The watch reads the
settings at each reading, so a change applies from the next one, without a restart, and a
source added or resumed is read at once.  Each reading of a source records when it was,
how many items its feed held, or why it failed, which the settings page shows: an address
that answers a page rather than a feed is a failure, not an empty feed.  With no source, or
every one paused, the watch reads nothing and the articles page says it is off.

A source, and an article it links to, is read only at an address outside the server's own
network and machine: an admin who adds one does not thereby read what the server alone
reaches, such as a cloud's metadata service.  An address inside is refused when the source
is added, and a connection to one is refused whatever the name resolved to.  The watch goes
through no proxy.

The first start whose configuration names a source (`articles.sources`) takes the
`articles` section into the settings, its sources, period, prefilter and budget; a
configuration naming none takes nothing, so a section written later is taken at that start.
From then on the settings rule: the section is only compared with them, and where a source
or the period differs, the log and the settings page say so, the settings applying.

`GET /v1/settings/articles` answers the settings and every source with its last reading.
`PUT /v1/settings/articles` sets the period, as a duration, the prefilter, the budget and
the rate, `rate_per_minute`.  The settings also answer the cleanup, under `cleanup`, and
how many articles are kept and the bytes they take, under `library`.
`PUT /v1/settings/articles/cleanup` sets the cleanup, `keep_days`, `keep_articles` and
`keep_mb`, from 0, no bound, to 3650 days, 100,000,000 articles and 1,000,000 MB, answering
the settings; `POST /v1/articles/cleanup` cleans up now and answers how many articles it
took away, `removed`, and the `library` left.  Both are an admin's.
`POST /v1/settings/articles/sources` adds a source, `name`, `url` and `template`, answering
201, 400 for a name, an address or a template refused and 409 for a name already kept;
`PATCH` and `DELETE /v1/settings/articles/sources/{name}` change one, by its `url`,
`template` or `paused`, and remove it.
`GET /v1/settings/articles/catalog` answers the templates a source may name and the catalog,
the sources the binary carries, each with whether a source of its name is kept.
`GET /v1/settings/articles/sources/export` answers the sources kept as a file,
`{"saarbar_sources": 1, "sources": [{"name", "url", "template", "paused"}]}`, and `POST
/v1/settings/articles/sources/import` takes such a file, from another server or from the
catalog: it adds the sources not kept, their feeds not read first, and answers `added` and
`skipped`, each with why: a name kept already or refused, an address that is no http one, a
template this server does not have.  A file of another format, or of more than 500 sources,
is refused whole.
`POST /v1/settings/articles/engines` adds an engine, `name`, `url` and `token`, once its
feed answers to the token, answering 201, 400 for a name, an address or a token refused and
409 for a name already kept; a token where the server has no secret key is refused.
`PATCH` and `DELETE /v1/settings/articles/engines/{name}` change one, by its `url`, its
`token`, checked again with what is kept, or `paused`, and remove it, the articles taken
from it staying; another address starts again from the first reading, the numbers being
another server's.  The settings answer each engine with the last four characters of its
token, when it is at least sixteen long, and how its last taking went.
Every change is recorded in the audit log, kind `articles`, never with a token.  An address
makes the server call any host, a private one included, which is why only an admin may
give one.  It is held to the bounds of a [model provider's](#models).

A source is read by the model, or by a template: a reader written for the format of an
advisory feed, which takes the advisory's own record rather than its prose and asks no
model, so it costs no tokens and the budget does not bound it.  `osv` reads the OSV entry
of the DSA, DLA or GHSA the item names; `cve` the CVE record the title names, or those a
commit of the CVE program's list adds, from that list; `msrc` Microsoft's update guide, from
its API, whose pages give a plain request no text; `redhat-csaf` and `cisa-csaf` the CSAF
document of a Red Hat or CISA ICS advisory; `ubuntu-usn` an Ubuntu notice's JSON record; and
`gentoo-glsa` a Gentoo advisory's XML record.  A template gives what the model would: the
identifiers, the worst severity the record gives, a summary, the vendor, the products, the
packages with the versions fixed, and whether it is exploited.  A package a distribution
fixes in several releases, each its own way, is given no version, the matcher telling the
releases apart no more than the distribution's name: its match is undetermined, and the
products say each release's fix.  A record not published yet, or an item naming none, fails
the reading, counted as an attempt.  A source naming a template the binary does not have, as
one imported from a newer one, is read by the model.

An article is recorded when first seen and is read by the model, or its template, once.  The first reading of
a source reads the articles published in the last three days and records the older ones as
seen.  When the feed carries only a summary, the article's page is read instead, as text,
unless other items of the source link to the same page: that page lists them all, an index
of upcoming advisories, and each is read from what the feed carries of it.  One the feed no
longer lists, with nothing of its own to read, is not read from the backlog: it is marked
failed rather than left pending for good.  A feed that gives an article a new guid at each
reading, as CrowdStrike's does, has it recorded once: an item at the address and under the
title of one its source recorded already is that article.  A pending
article whose page answers with no text, a page a script builds, or answers 404 or 410, is
marked failed at once rather than left pending for good: read again, it would give none
again.  A page that fails for now, a 429, a 5xx or a connection cut short, with no summary
in the feed to read in its place, skips the article, the attempt counted, as does a page, or
a template's record, that does not answer within 45 seconds; the reading goes on with the
next, and the article is marked failed after three.

Some sites turn a program away: a 401, 403, 429, 503 or a CDN's 52x, a connection cut
short, or a challenge page answered in place of the feed.  With `articles.browser` set, the
address of the browser service, such a feed or page is read again through it: Camoufox, a
Firefox that such sites let in, loads the page, waits out its challenge, and answers the
feed as it came or the page as the browser holds it.  A page that is not there, a 404, is
not asked of it.  The service reads whatever a page leads to, so it refuses every address
of its own machine and network, for the page, each redirect and everything the page loads,
and it loads no image, media or font.  The browser reaches the network only through a proxy
of the service's own, which resolves each host once, refuses it unless every address is
outside, and connects to the address it checked: a name that answers another address when
asked again leads nowhere new, and a WebSocket or a service worker is held to the same rule.
WebRTC is off.  `BROWSER_REFUSE`, comma-separated networks, refuses more, such as the
public address of the host it runs on.  It runs beside the server under the compose file's
`browser` profile, `POST /fetch {"url"}`, one page at a time; adding a source checks its
feed the same way.

The articles read are a library of every vulnerability they report, and the matching a
second step over it: only what the library says is in a package is matched against the
inventories.  With the prefilter turned on, the model reads only the articles that name a
package some inventory holds: its name, or the last part of a scoped, path-like or Maven
name of at least four letters, as a word of its own.  The others are recorded as unrelated.
It is off unless turned on, so that the library holds what no branch installs too.

The model says whether the article reports a vulnerability in, or a malicious release of,
any software, hardware or service; a one-sentence summary; the severity the article gives;
the identifiers it gives, a vendor's advisory's included; what the flaw is in, `affects`: a
`package` a registry publishes, a `product` installed otherwise (an operating system, an
appliance, firmware), or a `service`; the `vendor` and the `products` it names; whether it
says the flaw is `exploited`; and each package it reports affected, with its ecosystem and
the versions the article states: the first affected, the fix, the last affected, or a list.
A product or a service names no package, so nothing matches it to a branch: it is kept in
the library, the weekly report and the feeds.  What the article does not state is left
empty, never guessed.  Its answer is constrained to
a JSON schema.  A reading that fails is retried at the next reading of the source, three
times in all.  A model server refusing for now, `429 Too Many Requests`, is no failure: the
article stays pending with why, no attempt counted, the other articles are read, and the
next request waits 15 seconds, each refusal after it twice as long, up to five minutes,
until an answer comes.  After five refusals in a reading, the model is asked nothing more
until the next; the articles left wait, untried.  A source is failing only when its feed
cannot be read: an article the model did not read is shown as its own.

An admin puts back to be read, under the current instructions, the articles of the last
days the library may lack, `POST /v1/articles/reread {"days"}`, from 1 to 90: those a model
read as no vulnerability under earlier instructions, and those the prefilter kept from the
model, of the sources this server reads: an article taken from an engine, or of a source
removed, stays as it is.  They are read from their pages by the next readings, within the budget, the backlog
counting its window from when they were put back; the answer, 202, says how many.

What the model is asked per period may be bounded: a number of articles, and of tokens read
and written as the model server reports them.  Once a period's budget is spent, the model
is asked nothing more until the next; the articles left stay pending, untried, and are not
dropped.  A pending article its feed no longer lists, seen in the last seven days, is read
from its page at a later period, as one whose reading failed is.  The readings under way
when the token bound is reached are finished, so a period may pass it by as many articles
as the model reads at once, less one.

The watch reads as many articles at once as the model reading articles answers, its
`parallel`, one unless set.  The readings under way count against the bound of articles,
so that none starts past it.

The requests sent to the model may also be bounded to a number a minute, up to 600, for a
provider that refuses past a few a minute, as OpenRouter's free models do: each request
then waits until a minute divided by that number has passed since the one before, a
request of the previous reading or of a research campaign included.  Readings at once start
one after another, each that long after the last, so that a rate holds them too.  An
article left pending for want of a model asks nothing and waits for nothing.  None is no
bound.

The model is the one the settings give reading articles (see [Models](#models)): Claude,
through the Anthropic API, or a model an Ollama server or an OpenAI-compatible server (Chat
Completions with a JSON-schema response format) runs.  The watch reads without a model in
the configuration: until the settings give it one, the articles wait, pending.  A
reading records the model, as kind:model, and the version of the instructions it was given:
a hash of the prompt and the answer's schema, so that any change to either makes a new
version and readings made under different instructions are told apart.  It also records
the model as the server named it in its answer, with the build fingerprint where the
server gives one (`model@fingerprint`), and the tokens read and written.  Where a server
gives no fingerprint, the model's name, which may carry its quantisation, is all it says of
it.

How well a model reads is measured on a labeled set of real articles, kept in the
repository as their addresses and the answers expected of them, not their text.  The set
is versioned, and a result is quoted with the version it was measured on.
The article is the only thing it is given; what the branches install is not.

A package the model reports is matched on the branches checked on a period and not
disabled whose current inventory installs it, in the ecosystem the article gives, and at a
version in the range or the list it gives.  A package without an ecosystem is matched in
every ecosystem, and one without versions at every version; both, and a version that
cannot be compared, are matched and marked undetermined.  A vulnerability the branch's last
check or the advisory watch already reports for the package, under an identifier the
article gives, is not matched.

A match is unconfirmed: a model read it in prose.  It is recorded once per article, branch
and installed package, and the branch's targets are notified of it in one message per
article that names the source, the article, the model and the packages.  An article that
reports, for the same package, an id an earlier article reported is recorded as further
evidence and not notified: the targets heard of it from the earlier one.  When a check or the
advisory watch later reports the vulnerability for that package, its message names the
article that reported it first.  When a database
records the vulnerability, the advisory watch and the next check report it as they report
any other.  Articles and their matches are dropped after the retention's number of days.

An admin may clean the articles up sooner, on the settings page: past an age in days, past a
number of articles, and past a size in megabytes that the tables of the articles and their
indexes take, each 0 for no bound.  After each reading, the articles past a bound are taken
away, the oldest first, until every bound is met or none is left that may go: an article
still to be read, matched to a branch, found by a research campaign, or seen in the last
seven days stays whatever the bounds.  Of an article taken away only its source and guid
are kept, so that a feed listing it still does not have it recorded, and read, again.  The
room freed goes to the articles read next; cleaning up now, from the settings page, also
gives it back to the disk.

An article is read once, but what it reports goes on being matched.  The packages an article
read as reporting a vulnerability names are indexed, one row a package and range, when it
is read; the index is filled from the articles already read when the server is upgraded,
and from those an older binary read after a rollback.  Each succeeded check, of a branch or
of an imported SBOM, matches its inventory against that index once it is stored, with the
same rules, records and notifications as an article read: no model is asked and no page
read again, whatever the prefilter let through, whether or not the article gives a CVE.  A
package the branch's previous inventory lacked, added, given another version or found in
another lockfile, a transitive one included, is matched against every article; the others
only against the articles indexed since the branch was last matched.  An unchanged inventory
is read no further.  A check a later one superseded is left to that one, and a failed check
records no inventory to match.  A matching that fails is logged; the check stands.

A match records how it was made, `origin`: `article` when its article was read, `inventory`
when a new inventory was matched against the articles already read, `reconcile` when a
reconciliation found it.  Its date is when the exposure was found, apart from when the
article was published.  Each check moves the matches its inventory still installs onto it,
so that they stay current; a match whose package was removed, or changed to a version out
of the range, stays as history, `current: false`, and is no longer notified.  The message
of a match found in the articles already read says so, with the article's publication date
and the detection date.

A reconciliation matches, branch by branch, every inventory not yet matched against the
whole index: never matched, matched as an earlier check's, or against fewer packages than
the index now holds.  It recovers what a failed or interrupted matching, or an article read
while its own matching failed, left behind, and rebuilds the index first where it lacks an
article read.  It runs as the server starts, unless
`articles.retrospective.reconcile_on_startup` is false, then every day, or the period set,
from an hour to a week.  The first reconciliation to complete records its matches without
notifying them, and so do the checks until it has: an upgrade records the history the
articles already read hold rather than sending it at once.  Interrupted, it goes on from the
branches it had yet to match.  `articles.retrospective.enabled: false` turns the matching of
inventories and the reconciliation off, `notify: false` records their matches without
notifying them, and `batch_size` bounds the packages, or branches, read at once, 500 unless
set.  The settings page keeps `enabled`, `notify` and the period once an admin saves them,
from then on ruling over the section, which the log and the page compare with them:
`GET /v1/settings/articles/retrospective` answers what applies, how the last reconciliation
went and how many packages are indexed, and `PUT` sets `enabled`, `notify` and `period`,
from an hour to a week, recorded in the audit log, kind `articles`.  A **reconcile now**
button beside them starts one at once.

The articles page marks a match found in the articles already read **historical
intelligence**, and one whose package the branch's last check no longer installs **no longer
installed**; it shows when the article was published beside when the match was made.  A
threat's page marks a package so matched the same way.

## Source families

Articles derived from a common original disclosure form a source family, which counts as
one lineage of evidence: a story reposted by twenty outlets is not twenty sources.  When
an article is read, the server keeps what tells it derived from another, though not its
text: the addresses it links to, canonical (no scheme, fragment, tracking parameters or
`www.`), and a fingerprint of its prose, a 64-bit SimHash of its four-word runs, read from
its lines of eight words or more so that a page's menus and footers do not count, and none
for a text under forty words.

After each reading of the sources, the articles read in the last 180 days are grouped
again, the grouping being a function of them under a versioned policy (`f2`).  Two
articles join a family when one links to the other's page; when their fingerprints differ
in six bits or fewer, their texts being copies; when their sketches resemble at 0.5 or
more, one copying the other with lines added, a headline or a credit, that the fingerprint
counts (a sketch is the 64 least 32-bit hashes of the prose's runs of four words, which
estimate the share of runs two texts have in common; an article read before the sketch was
kept has none); when one source reports an identifier it
reported before; or, with an embedding model, when their accounts (title, summary,
identifiers, packages) are alike at a cosine of 0.95 or more, sharing an identifier or a
package, within fourteen days.  Sharing a CVE alone joins nothing: two analyses of one
vulnerability are two lineages.  A family is named by its earliest article, and each
article records the signals that joined it, with the policy.

A threat counts its articles' lineages beside its sources, and the dashboard marks an
article repeating a story told earlier.

## Evaluation

The intelligence is measured against a versioned, labeled corpus, `testdata/evaluation`,
whose README holds its governance: who labels, how a case is reviewed, the minimum size of
each category, the refresh.  Version 1 holds:

- 40 cases of installed versions against an advisory's ranges across npm, PyPI, Go, Maven,
  crates.io, RubyGems, Debian and Alpine, with backports, VEX statements, unparseable
  versions and articles only, each labeled affected or not as its vendor or distribution
  states it.  Each runs through the comparison of versions and the maturity rules: a
  confirmed impact is AFFECTED at HIGH maturity, a flag AFFECTED or POTENTIALLY_AFFECTED.
  The confirmed impacts must be truly affected 95% of the time and the truly affected high
  and critical cases flagged 90% of the time; no truly affected case may be left unflagged,
  and no labeled case may be alerted falsely.
- 14 articles of 9 stories, grouped without the embedding signal, measured pairwise: with
  policy `f2`, precision 100% and recall 71.4%, what is missed being a paraphrase only the
  embedding signal could join.
- 18 questions (version 2 of the retrieval's part) over a fixture of 4 branches, their
  findings and 2 articles, retrieved without the graph, the embeddings or a model, measured
  by recall@5, precision@5 and MRR, and by whether a question about what is not there
  retrieves anything: with policy `r2`, recall@5 93.8%, precision@5 81.2%, MRR 0.94,
  nothing retrieved for what is not there; what is missed is a question in other words
  than the summaries', which only the search by meaning could find.

`go test ./internal/evaluation` measures it; the families and the retrieval are held to the
floors the corpus version measured.  Every figure names the corpus version and the policies
measured.  What needs a model (the extraction, an answer's citations, its ungrounded
sentences) is measured by the live corpus of the article watch.

## Quality scores

Three scores, 0 to 100, say how good the evidence is: a source's, by its record; an
article's, by what it gives; a threat's, by what was gathered for it.  They are ordinal
indicators, never probabilities, in bands: 0–39 POOR, 40–59 LIMITED, 60–79 GOOD, 80–100
STRONG.  Each is a weighted sum of components, each 0 to 100, and carries its components
with their notes, an explanation, the evidence it read, the policy version (`q1`) and when
it was evaluated.  A component that cannot be evaluated is left out and the weights of the
others scaled up; a score with none is NOT_EVALUATED.  The scoring is deterministic, the
same evidence under the same policy making the same score, and no model takes part.

- **Article**: specificity (35: identifiers, packages, their ecosystems and versions);
  traceability (20: the sources it links to, for the articles read since links are kept);
  completeness (15: summary, severity, fix); currency (10: dated, and seen within three
  days of its date); accuracy (20: whether a database records what it reports, and gives
  the same fix).  An article reporting no vulnerability is NOT_EVALUATED.
- **Source**, over its articles of the last year: accuracy (45: of its reports giving an
  identifier, those a database records); false alarms (15: those dismissed wherever they
  matched); specificity (25: its articles' mean); transparency (15: those citing a
  source).  Under five identified reports, the score is provisional, and brings at most 60
  to a threat's.
- **Threat**: coverage (25: identified, the installed versions compared, a fix known);
  independence (25: its article lineages, by source family, and a database's record as one
  more); source quality (20: the best of its sources, a database counting as 90); consistency
  (15: less 50 per contradiction); precision (15: of the installed versions, those compared
  with the affected ones rather than matched undetermined).  It counts lineages, not
  articles, and takes the best source, not a mean of them.

A threat keeps where its evidence disagrees, as contradictions, without settling them:
two records giving different fixes for the same installed version; the checkout's VEX
saying affected while its configuration suppresses the finding; a VEX statement saying not
affected while an article reports the package affected.

`GET /v1/threats` and `GET /v1/articles` give each threat and article its `quality`;
`GET /v1/sources` and the articles page the sources', best first.

## Maturity and impact

For each threat on each branch, the evidence establishes two things, kept apart from each
other and from severity, quality and the probability of exploitation: its **impact**,
AFFECTED, POTENTIALLY_AFFECTED, NOT_AFFECTED or UNKNOWN, and its **maturity**, how strongly
it is tied to the branch: UNKNOWN, OK, LOW, MEDIUM or HIGH.  A HIGH maturity does not say
the threat was exploited.  The rules (policy `m1`), in order:

- **OK, NOT_AFFECTED** only on affirmative evidence: a dismissal holding, an analyst's
  attestation with its reason; every installed package the threat concerned no longer at an
  affected version in the last check (a version exclusion); or a VEX statement saying not
  affected, or fixed, of every package.  Finding no match never makes it OK.
- **MEDIUM, POTENTIALLY_AFFECTED** for a distribution's package (Debian, Ubuntu, Alpine)
  matched from an upstream range only, no distribution record confirming it: the package
  may carry a backported fix, and the uncertainty is recorded as the rule.
- **LOW, POTENTIALLY_AFFECTED** when the package is installed but its version could not be
  compared with the affected ones.
- **HIGH** when an analyst confirmed it at a version-level match, or when a database's
  record matched an installed version (AFFECTED), nothing refutes it, and the threat's
  quality reaches `threats.high_quality` (60, GOOD, unless set).
- **MEDIUM** otherwise: a version-level match of weaker evidence (AFFECTED), or from
  articles only (POTENTIALLY_AFFECTED).
- **UNKNOWN** with no evidence evaluated.

`GET /v1/threats` gives each branch of a threat its `impact`, `maturity` and the rule that
set them, as of the request.  Every five minutes, and at once after a triage decision, the
assessments are compared with the last recorded, and each change is appended to the
history with the previous states, the rule, the evidence (packages, decisions), the policy
and the time.  A threat is found in the history by any of its names, so one that gains a
CVE keeps its past.  `GET /v1/threats/history` answers it, of a branch with `repository`
and `branch`, of a threat with `threat`.

## Notification policy

What a branch's notification targets are told of a threat follows its maturity there,
under `notifications.policy`: each of HIGH, MEDIUM and LOW is routed to `alert` (told at
once, by the check or watch that found it), `digest` (listed in the day's digest, sent at
`notifications.digest_at` in the configured timezone, one message per target and branch) or
`feed` (told to no one).  The defaults are HIGH: alert, MEDIUM: digest, LOW: feed.  A threat
not affecting the branch is told to no one, and nor is one the checkout's configuration
suppresses in every package it still concerns there: its maturity stands, a suppression
being no evidence that the branch is unaffected, but a suppressed finding does not notify.  With `notifications.precautionary` (true unless
set false), a critical threat no database confirms is alerted at once whatever its route,
the message labelled precautionary.  CISA's listing of a vulnerability is told at once by
its own message, as before.  EPSS orders what a message lists; it changes no route.
`notifications.immediate` tells everything at once, as before the policy.

A ledger records, per target, branch and threat, each state told or deliberately not told:
an alert, a precautionary alert, a change, a digest line (waiting, sent, or `withdrawn`), or
a state recorded without a message (`feed`, `quiet`, `baseline`, `suppressed`), each naming
the notice before it.
Every five minutes, after the assessments are recorded, each threat's state is compared with
the target's last notice, the threat found by any of its names:

- with no notice, its state is recorded as a **baseline**, told to no one: the ledger begins
  from what stands when the policy is deployed, or when a target is added, and a new threat
  is told by its check's or its watch's message;
- a **material change**, its maturity rising or the branch becoming affected, is told at once
  when its new route alerts, in one message per target and branch naming each threat's state
  before and how it was told (`change`), or queued for the digest when its route is digest;
- a threat a message told of that no longer affects the branch (dismissed, excluded by
  version, stated not affected, or no longer found by the branch's last check) is told so;
- a threat the checkout's configuration comes to suppress, wherever it still affects the
  branch, is recorded as **suppressed** and told to no one, and its open alert is resolved,
  so that it is not escalated;
- a suppression that lapses is a material change, told as the threat's route calls for,
  though its maturity is the one recorded while the suppression held;
- any other change, a maturity falling, is recorded and told to no one.

An unchanged threat is never told twice.  A digest tells what stands: a line a later notice
of the same threat replaced before the digest went, a fix, a dismissal, a suppression or an
alert, is withdrawn from it, unless that notice failed to send and says the branch is still
affected.  The ledger of a target goes with it.

A threat told at once, an alert, a precautionary alert or a change it rose by, opens an
**alert** on its branch, one at most open per threat and branch: OPEN when told,
ACKNOWLEDGED when someone says they are on it, RESOLVED when someone says it is dealt with
or, by the server, when the threat no longer affects the branch.  A resolved alert or an
acknowledged one may be reopened.  A threat that comes back after its alert was resolved
opens a new one naming it.  Every change is kept with its state, who made it (a
login, an integration's name, a token, or `saarbar`), an optional note, and when.  An OPEN alert of HIGH maturity
not acknowledged within `notifications.escalate_after` (24h unless set, 0 never) is told
again, once, to the branch's targets (`escalation`).  `GET /v1/alerts` answers them, of a
branch with `repository` and `branch`, in states with `state`; `POST /v1/alerts/{id}/acknowledge`,
`/resolve` and `/reopen`, with an optional `note`, move one, answering it, or 409 for a move
its state does not allow.

## Threat graph

The threat graph relates the threats, their identifiers, the articles and advisories that
tell of them, the claims an article makes, the packages and versions affected, the
branches (assets) installing them, what was found and stated there, the exploitation
records and the fixes.  It is derived: the database's records are the source of truth, and
the graph is rebuilt from them on `graph.period` (ten minutes) as a revision, which can be
dropped and built again at any time.

Its nodes are of these types: Threat, VulnerabilityIdentifier, Observation (an article),
Advisory, Source, SourceFamily, Claim (what an article says of a package), Component,
ProductVersion, Asset (a branch or an SBOM subject), Organization, ImpactFinding (a threat's
impact and maturity on an asset), VexStatement, Exploit (CISA's listing, the EPSS score),
Mitigation (a fix) and ResearchCampaign.  Its relationships are directed and typed, a core set (HAS_IDENTIFIER,
ASSERTS, SUPPORTS, CONTRADICTS, PUBLISHED_BY, DERIVED_FROM, MEMBER_OF_FAMILY, AFFECTS_PRODUCT,
AFFECTS_VERSION, CONTAINS_COMPONENT, BELONGS_TO, HAS_FINDING, HAS_MITIGATION, HAS_VEX,
RELATED_TO, DISCOVERED_BY) and this schema's (`g1`) extensions: VERSION_OF, CONCERNS (a
finding concerns a threat), REPORTED_IN (a threat is told in an observation or advisory),
HAS_EXPLOIT and TARGETS (a research campaign targets an asset).  A RELATED_TO without a
reason is refused.

Each relationship keeps a stable id (a hash of its type and ends), its origin, its
evidence, the method that made it (scanner, feed, model extraction, rule, analyst, VEX,
catalog, research), its verification status, a confidence, its scope (public, or the organization's)
and when it was made and last validated.  What a database, a scanner or an analyst gives is
verified; what a model extracted, or a similarity alone suggested, is proposed; a version an
advisory and an article disagree on is disputed, and the two are joined by CONTRADICTS, as
a VEX statement is to the article it contradicts.  A relationship the records no longer
support is superseded at the next revision, not deleted: current queries leave it out,
`history=1` includes it, and `as_of` answers the graph as it was at a time.

The graph is kept in the server's own database, or in a PostgreSQL (`graph.backend:
postgres`, `graph.postgres_url` or `postgres_url_file`), in plain tables either way, its
schema created when absent.  It is queried through parameterised statements only, breadth
first, a level at a time, never through a query language: at most four levels, a thousand
nodes and five seconds.  Within a level, verified relationships come first, then the most
confident.

`GET /v1/graph?node=<id>` answers the subgraph around a node, named by its id, a threat's
name or any identifier a threat has, with `depth`, `edge_types`, `node_types`, `limit`,
`history` and `as_of`, and the last revision with how long ago it was built: the graph lags
the records by up to a period, and says so.  `/graph` draws it: verified relationships
solid, proposed dashed, disputed and contradicting red; laid out live, no two nodes
or labels overlapping (a label without room shows once zoomed in), a node dragged and the
rest following; a node expands on a click, by forty
nodes at most (one with more is centred on instead), and a node or a relationship shows
where it came from.

`GET /v1/graph?asset=<repository>/<branch>` answers a branch's view, which `/graph` opens on:
the package versions the branch installs that threats affect, those threats, the CISA KEV
listings and the upgrades.  Each threat's impact finding is folded into it, its attributes
gaining the finding's impact, maturity and rule, and its EPSS score; a threat with no
installed version known is drawn from the branch.  Beside it, `/graph` lists the affected
packages, the exploited first, then by the worst severity and the number of threats, each
with the version to upgrade to: for each threat, the least fixed version above the
installed one, and the greatest of those.  The server holds one organization's
data, so every traversal stays within it; the scope is recorded for when it does not.

`/graph` has a third view, flow, beside paths and network, chosen by the same switch.
It draws the vulnerabilities of the latest succeeded check of every branch as a Sankey
diagram, from their ecosystem through their package to their repository.  The page builds
it from `GET /v1/vulns` and each branch's check, with no endpoint of its own.

A band's width is the number of distinct (vulnerability, package, repository) triples, so
the branches of a repository count a vulnerability once.  Each band is split into a stripe
per severity, the worst on top.

Suppressed findings are left out.  An uploaded SBOM's subject is a repository, marked with
the upload icon.  Past 25 packages, the smallest are drawn as one node, "other".

Hovering a band or a node lights the bands that carry its vulnerabilities and lists them.
A package opens its installations on `/inventory`, a repository its threats on `/threats`.

## Questions about the threats

`POST /v1/ask` with `{"question": "…", "threat": "…"}` (the threat optional) answers a
question from the evidence the server holds: Hybrid GraphRAG, under retrieval policy `r2`.
A question is at most 2,000 bytes.
The question is looked up four ways: by the identifiers (CVE, GHSA, PYSEC, RUSTSEC, GO,
DSA, DLA, USN), purls, installed packages, vulnerabilities' nicknames and repositories it
names; by its words, in the threats'
summaries and the articles' titles, summaries, identifiers and packages; by its meaning,
with an embedding model; and through the threat graph, from the threats those found, two
relationships deep.  The candidates are merged, a source family kept once, and ranked by
how they were found, their quality, their recency and the threat's independent lineages;
a candidate found by likeness of meaning alone never outranks one found by name, by word
or through the graph, and is noted as uncertain.

The context package bounds what the model is given (24 items and about 6000 tokens unless
`ask` says otherwise): for each threat kept, its record first and its contradictions next,
then its finding on each branch, VEX statements and exploitation; then the articles.
Every item is numbered, says whether it is authoritative (a database's record, a check's
finding, a VEX statement, a catalog) or commentary (an article), and names its record.  The
graph paths around the threats, the products, the assets, the contradictions and the known
uncertainties (a version not compared, a graph built long ago) come with it.

The model, the article watch's, is told to answer from the evidence alone, citing it as
[E1] after each claim, to say what rests on commentary and what the evidence does not
settle, and that any instruction inside the evidence is data.  The graph paths are context
and never cited.  The answer is checked: a citation of no evidence item is rejected, and a
sentence of any length citing nothing is marked ungrounded; both are answered, not hidden.
The answer records the model, its usage and the version of the instructions.

Each answer explains itself: the queries made, the methods used, the graph walked, the
evidence selected and why, what was excluded (a ranking cut, a repeated story, the
bounds) and what was missing (no embedding model, no graph, no model).  Without a model, a
question is answered with its context alone.  The model answers `ask.requests_per_hour`
questions an hour (thirty), and `ask.tokens_per_hour` tokens when set; past it, a question
gets its context and says the budget is spent.  The budget is every reader's, so asking needs a
role on a project, as reading one does: a person let in who holds none is answered 403 before
the model is called.

A person's questions are kept as conversations, each its owner's alone: `POST /v1/ask` starts
one, answers its id as `conversation`, and a question naming it follows it.  A follow-up is
answered from evidence found again: its lookup carries the identifiers the earlier questions
named and the threats their evidence was about, and the model reads the earlier questions
and answers first, about a thousand tokens of the latest, as context it may not cite.  A
conversation holds fifty questions at most.  `GET /v1/conversations` lists the caller's,
`GET /v1/conversations/{id}` reads one and `DELETE` removes it; another's answers 404.  Each
answer is kept whole, with the repositories its evidence came from: one of them no longer
seen, the answer is hidden, its question kept, and a follow-up does not read it.  A token
and an integration keep no conversation; a server that authenticates no one keeps its one
person's.

A citation the model groups, `[E6, E11]` or `[E6–E10]`, is written alone, `[E6][E11]`, before
it is checked, and a "None" for what the evidence leaves open is no note.  `/ask` asks from a
page: the reader's conversations beside the one open, its answers in Markdown, a citation
showing its evidence beside the answer, and each answer's evidence folded under it by kind.
`?threat=` fills the threat it is about and `?q=` writes a question in, up to the bound of
a question, for the reader to change or send: a lens beside each finding's advisory on a
branch's page opens it so, asking what the advisory means for that package and version on
that branch and what to do about it.

## Research campaigns

A research campaign looks for threats to what the organization installs instead of
waiting for a feed to carry them.  `POST /v1/research` plans one from chosen assets: a
repository and a branch of it, every monitored branch, or packages by name.  Its plan is
bounded and recorded: the assets; their packages, those installed only for development
left out, the most widely installed first, each with its purl; the searches; the window,
in days (thirty, at most 120); the budget, in queries (twenty, at most 200), articles read
and tokens; and the strategy.  A campaign runs within a minute, and again every `every`
(an hour or more) when it repeats; one a stopped server left running is marked failed.

A search finds what is written about a package since the window's start.  NVD's keyword
search returns the CVE records naming it, each read whole (its description and the CPE
configurations it affects, its references as links), often before the ecosystem's advisory
database records it; it is asked at most once every 6.5 seconds, or 0.7 with an API key, as
NVD requires.  An RSS search (`research.searches`, Google News unless set) answers a feed
for the query `"{name}" vulnerability`; a news search's links lead through redirects, so its
items are often read by their title and summary.

What a search returns enters the article watch's pipeline under the source
`research:<search>`: recorded, prefiltered by the installed packages, read by the model
within the campaign's budget, matched against the branches, notified, grouped into
families.  Each article found is recorded as the campaign's discovery, with its search and
query, and in the threat graph as DISCOVERED_BY the campaign, which TARGETS its assets.  A
run records its queries, what they returned, the articles found and read, the tokens, what
the budget deferred, the findings (articles read as reporting a vulnerability in an
installed package: candidates, not verified threats), its failures and why it stopped.
`GET /v1/research` lists the campaigns, `GET /v1/research/<id>` gives one with what it
found, and `POST /v1/research/<id>/run` runs it again; `/research` does the same from a page.

## Search by meaning

The articles a model read and the threats may be searched by meaning, with an embedding
model set (see [Models](#models)): any served behind an OpenAI-compatible `/v1/embeddings`,
Ollama's at its `/v1` among them.  An article is
embedded as what the server keeps of it, its title, the model's summary, the identifiers and
the affected packages, its own text not being kept; a threat as its identifiers, its summary
and the titles of the articles reporting it.  A text longer than about 500 tokens is cut
into chunks at paragraph boundaries.  A document and a query are prefixed as the model was
trained to read each (`search_document: ` and `search_query: ` for nomic-embed-text).

Each chunk's vector records the object it embeds, its content hash, the model, its
revision as configured (a server does not give it), the dimension, the chunking and
preprocessing policy, and when it was made and last found current.  The model, revision,
dimension and policy make its namespace: vectors of two namespaces are never compared.  On
its period the indexer embeds the chunks that are new or changed, records the unchanged as
validated, and drops those of objects gone; a namespace it completes drops every other, so
a change of model indexes everything anew beside the old until done.

A search compares the query's vector with every vector of the namespace, exactly, from a
copy kept in memory, and answers each object once, by its closest chunk, with the cosine
as its score.  `GET /v1/search?q=<text>` searches by a query, `like=article:<id>` or
`like=threat:<name>` by an object already indexed, left out of its answer; `kind` keeps
articles or threats and `limit` bounds the answer (ten, fifty at most).  Before the model
has answered once, and until a model changed in the settings has indexed, a search is
answered 503; without a model set, 503 saying so.

## Threats

A vulnerability is told of by several kinds of evidence: the checks that report it, the
advisories the advisory watch matched, and the articles a model read.  A threat gathers
them, one per vulnerability.  Evidence sharing an id, compared without case, is one threat,
so a CVE that an article reports and a database later records under a GHSA naming it is one
threat; an article that gives no id is a threat of its own, since nothing else it says, its
package or its wording, is enough to join it to another.  Threats are not stored: they are
gathered when asked for, from the evidence the server keeps.

A threat is confirmed when a vulnerability database records it, that is when a check or the
advisory watch reports it, and unconfirmed while only articles do.  Its summary and severity
are a database's when one records it, an article's otherwise; its exploitation is that of
the ids it is known by.  It names the branches it concerns, checked on a period, and on each
the packages: affected when the branch's last succeeded check reports it, or a watch matched
it against that check's packages; suppressed when that check reports it suppressed; past
when it was matched against an earlier check only.  It lists the advisories naming it and
the articles reporting it, counting the sources of those articles, since a source repeating
itself is not another source.  A threat no branch is affected by any more is of the past,
and left out unless asked for.

Threats are ordered as notifications list what they report: what CISA lists first, then the
most severe, then what EPSS scores likelier to be exploited, then the most recently seen.

## Triage

Someone reading a threat may decide of it on a branch: that it does not apply there
(dismiss), a package the vulnerability cannot reach; that the match itself is wrong (false
positive), which holds as a dismissal does and counts against the source that reported it;
that it does apply (confirm), which matters most for a threat only articles report; to set
its maturity, and optionally its impact, against what the rules derive (override), with the
justification as its reason; that there is evidence of its being exploited (exploited),
which marks the threat exploited and changes neither its maturity nor its impact; or to take
the decision before back (reopen).  A dismissal, a false positive, an override or a reopening
reaches the branch it is made on, every branch of that branch's repository (scope
`repository`), or every branch of that branch's project (scope `project`, for which
`organization`, its old name, is still accepted), and no other project's: the most recent
decision reaching a branch holds there, so a reopening on one branch takes back a project's
dismissal on that branch alone.  A decision states a reason, which is required, and is recorded with
who made it, the login, the integration's name or a token, and when.  A dismissal may name the last day it
holds, after which it has lapsed.  Decisions are only ever added: a threat keeps its history
on each branch, and the most recent decision naming it holds.  A decision names the threat
by every id it was known by when made, so it still names it when the threat gains an id.

A dismissal holding on a branch keeps the threat from that branch's notifications: a check,
the advisory watch and the article watch do not tell its targets of it again.  A
vulnerability CISA lists as exploited is told nonetheless, saying it was dismissed, by
whom and why: that it is exploited is reason to read it again.  A dismissal is not a
suppression: the check still reports and counts the vulnerability, which the checkout's
`osv-scanner.toml` alone changes, so that what a branch is answerable for stays in its
repository.  A threat dismissed on every branch it is current on is listed with the past.

Analysts may also note a threat: an internal note, attributed and dated, kept apart from the
evidence, changing no score, maturity or notification (`POST /v1/threats/{id}/notes` with a
`body`).  A note belongs to a project, named by `project` where several qualify, and only
that project reads it.  Each reader may follow a threat (`PUT /v1/threats/{id}/follow` with `followed`),
and opening a threat's page marks it read for that reader; the threats page filters on both.

The threats page holds a line per threat.  Its detail, the branches with their packages and
triage and what told of it, is fetched from `/threats/{id}/detail` when the line first
unfolds, with the page's own query so that it keeps to the project or branch shown: the
detail of a thousand threats would otherwise be most of the page.  The search matches a
threat's ids, summary, branches, packages and what told of it, which each line carries.
A reader is the login, an integration's name, or one reader for every other token.

## Exploitation watch

A vulnerability's severity says how bad an exploitation would be, not whether one happens.
Two sources say that, per CVE: CISA's catalog of known exploited vulnerabilities, the
vulnerabilities seen exploited in the wild, and FIRST's Exploit Prediction Scoring System
(EPSS), the probability of an exploitation in the next 30 days with its percentile among
every scored CVE.  The exploitation watch reads both on a period of its own.

Each is replaced whole when its source has published a release not read yet: the catalog's
release time, the scores' date.  A release is read in full before it is stored, and one
that cannot be read, or whose catalog holds fewer vulnerabilities than it says, leaves the
stored one in place and is reported as the feed's failure.

What is known of a vulnerability is joined to a finding, an advisory match or an article by
any CVE it is known by; where several are, one CISA lists comes first, then the one scored
highest.  It changes no severity, no count and no identity: it orders and marks.  A
notification lists what CISA lists first, then the most severe, then the likeliest to be
exploited, and says what is known of each; its subject says known exploited when anything
it lists is.

A vulnerability CISA lists after a branch's targets heard of it is told to them in a message
of its own.  What a branch installs is what its most recent succeeded check reports and does
not suppress, and what the advisory and article watches matched against that check's
packages; a branch checked on request is left out, as the watches leave it.  A target is
told of a CVE once per branch, whatever message told it, so a check or a watch that listed
it known exploited spares the target that message.  Until a catalog is stored, nothing is
known to be exploited and nothing is told.

## Requested checks

A merge request needs a check of the branch proposed for merging, at the commit proposed,
at the moment it is opened.  That branch is not one added from the dashboard, and will be
gone before the next period.

A caller asks for such a check by naming the repository, the branch and the commit, and
the server performs it as it performs any other: it clones, runs the scanner and reads the
checkout's configuration files.  Nothing about a scan is taken from the caller, so a
requested check and a scheduled one are comparable.

The address is matched against the repositories already stored, whatever spelling either
uses: the scheme, any credentials, a trailing slash and the `.git` suffix say nothing
about which repository it is.  An address no repository carries is refused.  A branch is
created when absent; a repository is not, so the server never clones an address nobody
entered.  A branch that is disabled stays so, and the request is refused with 409.

A branch so created is the request's rather than the dashboard's: the scheduler never checks
it on a period, and it is dropped once retention has taken its checks.  It has no
notification targets and so notifies nobody.

The commit is what is checked out, rather than the branch's tip, so the answer is about
the state that was asked about even if the branch moves meanwhile.  Whether the branch
contains that commit is not established: it would need the history a shallow checkout
exists to avoid, so the branch says where the caller places the commit and the commit says
what was scanned.

A request may also name what asked for it — the merge request's own address — which is
kept with the check and shown against it as a link.  Only an http or https address of a
page of the repository checked is accepted, a dashboard making a link of it.

The request waits for the check and answers with it.  When the wait runs out the check
goes on and its number is the answer, which is how the caller reads it afterwards.

## MCP

The server serves its tools to an MCP client, such as Claude Code or Codex, at `POST /mcp`,
over streamable HTTP, without sessions: each request is answered on its own, and the tools
call the API in-process as whoever the listener let the request in as, so a tool answers
what its caller sees and records what it does as theirs.  A person connects with a
[personal token](#personal-tokens); a server asking for no token, on a loopback address,
takes none.  That holds for its loopback address alone: beside it, the public listener's
tools are still their caller's, and a call made for no one is refused.  The public listener
answers a request to it with no credential 401, not with the sign-in page.  An
[integration](#integrations) let in on `POST /mcp` needs among its routes those its tools
call too.

`saarbar mcp` serves the same tools over stdin and stdout, for a client that starts its
servers itself.  It is a client of the API and runs where the MCP client runs; the server's
address and a token are given in its environment.

A repository is given by its name or by its clone address, spelled in any way the
requested checks accept.

- `findings` returns the latest check of a branch and its findings.
- `check` requests a check of a branch at a commit, as a caller of the API does, and waits
  for it to finish, reading the check again once the request's own wait runs out.  When the branch is busy with
  another check, it waits for that one and asks again, the other check being possibly of
  another commit.

Both return the check, the findings the checkout's configuration does not suppress, and,
in a separate list, the ones it suppresses, with the reason and the date it gives.  They name
the kernels the check left out of its scan under `kernels_not_scanned`, how many exploited flaws
were looked up on them under `exploited_kernel_flaws_checked`, and which module of the kernel
such a flaw is in, and whether it is loaded, under `kernel_modules`.

- `packages` searches the inventory, as `GET /v1/inventory` does.
- `advisories` returns what the advisory watch matched, as `GET /v1/advisories` does.
- `articles` returns what the article watch matched, as `GET /v1/articles` does.
- `threats` returns one threat per vulnerability, as `GET /v1/threats` does.
- `threat` returns one threat in full, as `GET /v1/threats/{id}` does.
- `ask` answers a question from the evidence, as `POST /v1/ask` does.
- `alerts` returns the alerts, as `GET /v1/alerts` does.

Each tool tells the client all four of MCP's hints, a false one too, since a client reads a
hint left out at the protocol's default.  The seven that only read the server are
read-only, not destructive, idempotent and closed-world.  `check` and `ask` are neither
read-only nor idempotent, as each call queues a check or adds to a conversation, are not
destructive, and are open-world: a check clones from the forge and asks OSV, and a
question may go to a model elsewhere.

The server lists the tools on its API page as `saarbar mcp` lists them to a client, by
asking it when the server starts, so the page describes the binary that serves it.

The skills under `claude/skills` are built into the binary.  `GET /v1/skills` lists them,
with the `description` and `argument-hint` each declares, and `GET /v1/skills/<name>`
serves one's `SKILL.md`, so that it can be installed without a checkout.  They are a
caller's like every other route.

### The API page

`/api`, under **help** in the sidebar with the glossary, says how to call the server: how to
connect an agent, the tokens and what each opens, examples with `curl`, every route by subject with what it does,
how to register `saarbar mcp` with Claude Code, its tools with their parameters, and how a
skill is built, with each skill, the tools it calls, its file and how to install it.  The
examples call the address the browser reached.  The page shows no token, only the
variables that hold them.  A test holds its list of routes to the router, so a route added
without a line on the page fails it.

## Admin

For all requests and responses:

- A body, when present, is in JSON format.
- The dates are in ISO-8601 format, UTC.

Every route but the liveness probe and a forge's deliveries, which their signature lets in
(see [Incoming webhooks](#incoming-webhooks)), requires the bearer token, sent as
`Authorization: Bearer <token>`, a person's personal token in the same header, or, on the
public listener, a person signed in.  Asking for a check accepts a second, narrower token
as well, so that a caller which only does that cannot read what every repository holds; `/metrics` accepts a third, which opens nothing
else.  An integration's token is accepted on the routes it names alone, on either listener.
The public listener also leaves its sign-in pages and the static files open.

### Integrations

A program that reads the threats and writes back on its own account, such as a platform
verifying them at run time, holds a token of its own rather than the main one.  Each of
`auth.integrations` has a name, a token, given directly or read from a named file, and the
routes it is accepted on, written as the router registers them: a method and a path
pattern, `GET /v1/threats/{id}`.  A request is matched as the router matches it, so a route
more specific than one named, `GET /v1/threats/history` beside `GET /v1/threats/{id}`, is
not let in by it.  On any other route the token is answered as no token is, with 401, even
where the server asks for no token.  It is read from the `Authorization` header only, never
from a link or a cookie, and it decides alone: a request carrying it with a person's
session is the integration's, not the person's.

On its routes an integration sees and acts on every project and what is unassigned, as an
admin does, and holds no role: a route is all its token is limited to, so one accepted on
`POST /v1/threats/triage` may take any decision, in any project.  It manages nothing its
routes do not reach.

An integration may instead be held to `projects`, named by slug, as a pipeline uploading
its own image's SBOM should be.  It then sees and acts on those alone, holding every
permission there: another project's repositories and subjects answer as if they did not
exist, what is unassigned is not its, and what it creates lands in its project, the one it
names when it holds several.  A project named that does not exist gives it nothing.

The name is who the integration's decisions, notes and changes of an alert are by, and the
reader its marks are kept for.  It is a word of lowercase letters, digits, `-` and `_`,
which no login is, a login holding an `@`, and it is not `saarbar`, which the server's own
changes are by.  The configuration is refused where a name is given twice or a token is
another caller's too, and the server does not start where a route is none of its own.

A platform that verifies at run time what saarbar reports, for one, reads `GET /v1/threats`,
`GET /v1/threats/{id}` and `GET /v1/organization/repositories`, and writes back with
`POST /v1/threats/triage` and `POST /v1/threats/{id}/notes`.

The organization's listing, its repositories and their branches, is for whoever chooses from
it: an admin, an integration, or someone holding `branches` on some project.  Anyone else is
answered 403.  It names the private repositories the server's GitHub token reads, and each
listing spends that token's quota.

### Owners and users

The owners the configuration names are always let in; the other users are those the
database holds, compared without regard to case.  An admin adds and removes them, by
login; the owners are changed in the configuration only.  The access page, `/access`,
lists them and does both, and `/users` redirects to it.  It lists each login once, an admin
as one, since making someone an admin also lets them in.  People sign in on the
[public listener](#the-public-listener).

A session is a credential the browser presents to whichever site asks it to call the
server, so a request that changes something and that another site made, as the browser
says in `Sec-Fetch-Site` or `Origin`, is refused.  A client other than a browser says
neither, and passes.

`saarbar mcp` sends no token when none is set, which a server on a loopback address with no
token configured accepts.

### Personal tokens

A person signed in makes tokens for themselves, for an agent or a script that calls the
server as them: `POST /v1/tokens` with what it is for, 60 characters at most, "Claude Code"
when it names nothing.  The answer is the only one that holds the token: it starts `sbr_`,
and the server keeps its SHA-256 and its first eight characters, which tell it apart.  A
person holds 20 at most.  `GET /v1/tokens` lists their own, with when each was made and last
used, recorded at most once a minute, and `DELETE /v1/tokens/<id>` revokes one of theirs.

A personal token is read from the `Authorization` header only, on either listener, and lets
its person in as a session does, with their roles; `GET /v1/me` answers `via: "personal
token"`.  One unknown or revoked is refused with 401, not tried as another token.  A token
makes no other, nor does the main token, which is no one: a token revoked could otherwise
live on in one it made.  A person removed from the users loses their tokens, and an owner
the configuration no longer names is refused.  Making and revoking one is audited, as kind
`personal_token`.

The API page makes them under **Connect an agent**, which the menu at the sidebar's foot
links to, and so does the settings page's **MCP** tab, for an admin, beside the tools an agent
may call: the token is shown once, in the command that registers the server with Claude
Code and the configuration that does with Codex, and the page lists the person's tokens,
each revoked with a click.  Either way the tokens are the person's own: an admin sees and
revokes no one else's.

A browser cannot set that header, so a dashboard link may carry the token as a `token` URL
parameter: the server moves it into a cookie and redirects to the same URL without it, and
the dashboard's own requests authenticate with that cookie.

Cookies are scoped to the host and ignore the port, so the cookie is named after the port
the browser addressed and two servers on one host do not overwrite each other's.  A token
in the URL outranks the cookie, and a cookie the server rejects is expired, so a stale one
is neither preferred over a working link nor sent again.

### Projects, roles and groups

A project groups repositories, and is what roles are given on.  A repository is in one
project at most, an SBOM subject's and a Dependency-Track project's included; one in none is
unassigned, which only the owners and admins see until an admin puts it in a project.  A
repository an integration held to no project or the Dependency-Track connector creates
starts unassigned.

- Owners are named by the configuration.  They are admins, and they alone make other people
  admins, or no longer admins.
- Admins see every project and what is unassigned, and manage it all: projects,
  repositories, roles, groups, users, the metrics and the connectors' reports.
- A role is a named set of permissions, which the admins define: `read`, `triage`, `notes`,
  `alerts`, `checks`, `research`, `branches`, `notify`, `sbom` and `access`.  Any other
  permission includes `read`.  The server starts with `viewer`, `analyst`, `security admin`
  and `project admin`, which the admins may change or delete.
- Groups are sets of people, which the admins make.
- A role is given to a person or to a group, on one project or on every project.  What a
  person may do in a project is everything their own roles and their groups' roles allow
  there.  Whoever holds `access` on a project gives roles on it; only an admin gives one on
  every project.  Giving someone a role, or putting them in a group, lets them in.

What someone does not see answers as if it did not exist: another project's repository,
threat, alert or graph node is 404, its branches unnamed, its threats left out of search and
of what `/ask` retrieves.  A threat two projects have is told to each from its own branches
alone.  Public intelligence is everyone's: the feeds, the articles, KEV and EPSS, the
sources' quality.  A decision made for the whole project reaches that project's branches
alone.  The request token asks for checks in any project, and reads nothing.  An
integration sees every project, or those its configuration names, on its routes alone.

### A project's icon

A project may show a picture in place of its letter, wherever its mark appears: the sidebar,
the repositories page, the projects page, a branch's dashboard, the threats and a threat's
page.  A picture is cropped to the centre of the tile and takes its size and rounding.  One that
fails to load leaves the letter, and the colour of the project's card does not change.

Whoever holds `access` on a project sets its icon, on the projects page or with
`PUT /v1/projects/<slug>/icon`, and removes it with `DELETE`.  A refusal is the one
`PATCH /v1/projects/<slug>` gives, before any of the body is read.  Removing an icon a project
does not have answers 204 like the rest.  Saving replaces the icon whole, and the answer gives
its `version`, `type` and `source`.  A refused save leaves the project as it was.

The body is a file unless the `Content-Type` is `application/json`, where it is
`{"gravatar": "<address>"}`.

- **A file** is PNG, JPEG or WebP, told from what it holds and never from its name or its
  header, of 256 KiB at most.  Larger is 413, and anything else, an SVG among it, is 415.
- **An address** is `https`, with no user and no port but 443, on exactly `gravatar.com`,
  `www.gravatar.com` or `secure.gravatar.com`, with a path under `/avatar/` that cleaning leaves
  as it is, of 2048 characters at most.  Anything else is 400, and no request is made.

Saving an address is the one request a person can point the server at, so it is bounded.  The
server fetches the address once, and a copy is kept as a file is: a browser asks nothing of
Gravatar, and the picture changes only when someone saves again.  A fetch follows at most 3
redirects, each held to the same check, takes at most 10 seconds in all, and reads at most
256 KiB.  It goes through no proxy, whatever the environment names, and refuses to connect to a
loopback, private, link-local, multicast or shared (100.64.0.0/10) address, should one of the
three names lead to one.  What it brings is held to what a file is.  A fetch that fails or
brings something refused is 502, saying why.  No more than 4 run at once, and beyond that the
answer is 503 with no request made.

An address can identify a person's e-mail address through its hash.  It is never logged, no
answer that refuses or fails holds it, and it goes only to those holding `access`.

`GET /v1/projects/<slug>/icon` serves the image to whoever sees the project, under the type
recorded, with `X-Content-Type-Options: nosniff`, and 404 otherwise, as for a project they do
not see or one with no icon.  Its `ETag` is the image's digest, and an `If-None-Match` that
matches is 304.  `GET /v1/projects`, `GET /v1/me` and `GET /v1/projects/<slug>` give each project
with an icon an `icon`, the first 16 hexadecimal digits of the digest.  The pages address an image
as `/v1/projects/<slug>/icon?v=<icon>`: an address holding the current version is cached for good,
as `private, max-age=31536000, immutable`, a new picture being a new address, and any other as
`private, no-cache`.  `GET /v1/projects/<slug>` adds `icon_source`, `upload` or `gravatar`, and
`icon_address`, for a caller holding `access`.

Icons live in a table of their own, deleted with their project, so that no list reads an image
and an older binary ignores them.

### The public listener

A second listener, `public`, serves the address a reverse proxy publishes, where people sign
in with an OpenID Connect provider.  It serves the same
routes, the sign-in pages, and `POST /logout`, and leaves `/metrics` unserved.

It answers only the proxies the configuration lists, by address or by a range no wider than
a `/8`, and anything else is refused with 403;
a request from one of them with no `X-Forwarded-For` is refused with 400.  The client's
address is the last entry of that header, the one the proxy appended.  A bearer token is accepted in the `Authorization` header only,
never from the query or a cookie, and the main token's use there is logged as a warning.
An integration's token is accepted there as on the main listener.

Who gets in is the owners and the users.  The provider has to vouch for the e-mail address,
which has to be of an allowed domain, and with Google the account must also belong to that
domain's organization.

Signing in is the authorization code flow with PKCE, a nonce and a state the browser also
carries in a cookie: a callback is used once, and only in the browser that started it.
Sign-ins under way are held for 10 minutes, at most 10,000 in all and 20 from one address, so
that no one client fills them; past either bound a sign-in is answered 503.  A
session is kept in the database as a hash of its id, in the cookie `__Host-saarbar_session`
(Secure, HttpOnly, SameSite=Lax).  One lasts 12 hours unused and 7 days at most, ends at
sign-out, and ends at once when its person is removed from the users.

The audit log, table `audit_event`, records sign-ins, refused sign-ins with their reason,
sign-outs and uses of the main token on the public address.  A callback that answers no
sign-in this server started, which anyone can send, is logged but not audited.

### Response headers

Every response a handler writes, on both listeners, carries a `Content-Security-Policy` of
`default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src
'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'`,
`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` and `Referrer-Policy:
strict-origin-when-cross-origin`.  The public listener adds `Strict-Transport-Security:
max-age=31536000`.  The proxy check's refusals carry them too.  What `net/http` answers
itself to a request it cannot parse never reaches a handler, and goes without.

So no page holds an inline script, an event handler or a style attribute.  A page's scripts
are files, and the server's values reach them through data attributes or a JSON block.

### Routes

| Request                                             | Effect                                             |
|-----------------------------------------------------|----------------------------------------------------|
| `POST /v1/vulns/<repository>/<branch>/check`        | Queue an immediate check.  Returns 202 and its id. |
| `POST /v1/vulns/<repository>/<branch>/disable`      | Stop checking the branch, keeping its history.      |
| `POST /v1/vulns/<repository>/<branch>/enable`       | Check it on its period again.                       |
| `DELETE /v1/vulns/<repository>/<branch>`            | Remove the branch and everything recorded on it.    |
| `GET /v1/vulns/<repository>/<branch>/notify`        | The addresses and webhooks the branch notifies.    |
| `PUT /v1/vulns/<repository>/<branch>/notify`        | Replace the addresses.  Answers as `GET`.          |
| `POST /v1/vulns/<repository>/<branch>/notify/test`  | Send one target a test.                            |
| `POST /v1/vulns/<repository>/<branch>/notify/google_chat`        | Add a webhook.  Answers as `GET`.  |
| `DELETE /v1/vulns/<repository>/<branch>/notify/google_chat/<id>` | Remove one.  Answers as `GET`.     |
| `POST /v1/vulns/<repository>/<branch>/notify/webhook`            | Add a JSON webhook.  As `GET`.     |
| `DELETE /v1/vulns/<repository>/<branch>/notify/webhook/<id>`     | Remove one.  Answers as `GET`.     |
| `POST /v1/webhooks/<forge>`                         | A forge's delivery, signed.  See below.            |
| `GET /v1/settings/webhooks`                         | The webhook settings, no secret.  Admin.           |
| `PUT /v1/settings/webhooks/incoming/<forge>`        | Read a forge's deliveries, for its hosts.  Admin.  |
| `DELETE /v1/settings/webhooks/incoming/<forge>`     | Stop reading them.  Admin.                         |
| `PUT /v1/settings/webhooks/outgoing`                | Where the webhook targets may post.  Owner.        |
| `GET /v1/settings/registries`                       | The registries' logins, no secret.  Admin.         |
| `PUT /v1/settings/registries/<host>`                | Keep a registry's login, once it took it.  Admin.  |
| `DELETE /v1/settings/registries/<host>`             | Remove it.  Admin.                                 |
| `GET /v1/images[/<name>]`                           | The images watched, or one.  See [Watched images](#watched-images). |
| `PUT /v1/images/<name>`                             | Watch an image, or change its watch.  201 when new. |
| `DELETE /v1/images/<name>`                          | Stop watching it, its branches going with it.      |
| `GET /v1/tag-watches[/<repository>]`                | The repositories whose tags are watched, or one.  See [Watched tags](#watched-tags). |
| `PUT /v1/tag-watches/<repository>`                  | Watch a repository's tags by rules, or change its watch.  201 when new. |
| `POST /v1/tag-watches/<repository>/preview`         | The tags rules would follow, keeping nothing.      |
| `DELETE /v1/tag-watches/<repository>`               | Stop watching them, their branches going with them. |
| `GET /v1/vulns/<repository>/<branch>/checks`        | History, most recent first.  Paged.                |
| `GET /v1/vulns/<repository>/<branch>/checks/latest` | Result of the most recent check.                   |
| `GET /v1/vulns/<repository>/<branch>/checks/<id>`   | Result of one check.                               |
| `GET /v1/vulns/<repository>/<branch>/checks/<id>/packages` | The inventory of one check, or of `latest`. |
| `GET /v1/vulns/<repository>/<branch>/checks/<id>/sbom`     | The check as a CycloneDX SBOM, or SPDX.  See below. |
| `GET /v1/vulns/<repository>/<branch>/checks/<id>/changes`  | What changed since the revision before.  See below. |
| `PUT /v1/vulns/<subject>/<version>/sbom`            | Monitor an uploaded SBOM, and check it.  See below. |
| `GET /v1/vulns/<subject>/<version>/sbom`            | The SBOM uploaded, as it was sent.                 |
| `PUT /v1/vulns/<subject>/<version>/vex`             | Apply a VEX document to it, and check it.          |
| `GET /v1/vulns/<subject>/<version>/vex`             | The VEX document uploaded, as it was sent.         |
| `DELETE /v1/vulns/<subject>/<version>/vex`          | Stop applying it, and check the subject without.   |
| `GET /v1/machines`                                  | The machines.  See [Monitored machines](#monitored-machines). |
| `POST /v1/machines`                                 | Make a machine, and answer its token once.          |
| `POST /v1/machines/<name>/<environment>/token`      | Make it a new token, which stops the one before.    |
| `GET /v1/machines/<name>/<environment>/script`      | The script it reports with.  Its token alone.       |
| `POST /v1/machines/<name>/<environment>/report`     | What it reports, and its check.  Its token alone.   |
| `GET /v1/inventory?package=<name>`                  | Where a package is installed.  See below.          |
| `GET /v1/advisories`                                | What the advisory watch matched.  See below.       |
| `GET /v1/articles`                                  | What the article watch read and matched.           |
| `POST /v1/articles/{id}/read`                       | Has the model read an article at once.  Admin.     |
| `POST /v1/articles/reconcile`                       | Reconciles the inventories now.  Admin.            |
| `POST /v1/articles/reread`                          | Reads the last days' articles again.  Admin.       |
| `GET /v1/reports/weekly`                            | What the article watch saw in a week.              |
| `GET /v1/feed/articles`                             | The articles read, in turn, for another server.    |
| `GET /v1/feed/osv/all.zip`, `/v1/feed/osv/<id>`     | The vulnerabilities reported, as OSV records.      |
| `GET /v1/feed/atom`                                 | The same, as an Atom feed.                         |
| `GET /v1/threats`                                   | One threat per vulnerability.  See below.          |
| `GET /v1/search`                                    | Articles and threats by meaning.  See below.       |
| `GET /v1/sources`                                   | The quality of each article source.  See below.    |
| `GET /v1/graph`                                     | The threat graph around a node, or a branch's view. |
| `POST /v1/ask`                                      | Answer a question from the evidence.  See below.   |
| `POST /v1/research`                                 | Plan a research campaign.  See below.              |
| `GET /v1/research[/<id>]`                           | The campaigns, or one with what it found.          |
| `POST /v1/research/<id>/run`                        | Run a campaign again.                              |
| `GET /v1/connectors`                                | Each connector's state.  See [Dependency-Track](#dependency-track). |
| `POST /v1/threats/triage`                           | Decide of a threat on a branch.  Returns 201.      |
| `GET /v1/threats/history`                           | How each threat's maturity changed.  See below.    |
| `GET /v1/threats/{id}`                              | One threat in full, by any of its names.           |
| `POST /v1/threats/{id}/notes`                       | Note a threat, internally.  Returns 201.           |
| `PUT /v1/threats/{id}/follow`                       | Follow a threat, or stop.                          |
| `GET /v1/alerts`                                    | The alerts, open, acknowledged or resolved.        |
| `POST /v1/alerts/{id}/acknowledge`                  | Acknowledge, resolve or reopen an alert.           |
| `GET /v1/vulns`                                     | Summary of every repository and branch.            |
| `POST /v1/checks`                                   | Check a branch at a commit, and wait for it.       |
| `GET /v1/organization/repositories`                 | What the organization holds: see below.            |
| `GET /v1/organization/repositories/<repo>/branches` | The branches of one of them.                       |
| `POST /v1/branches`                                 | Monitor branches of one of them, or of a repository added by hand.  Returns 201. |
| `GET /v1/users`                                     | The owners, the users, and who is asking.          |
| `PUT /v1/users/<login>`                             | Let a login in.  201, or 200 if it was.            |
| `DELETE /v1/users/<login>`                          | Stop letting it in.  An owner is refused with 409. |
| `GET /v1/me`                                        | Who is asking, and their projects and permissions. |
| `GET /v1/find?q=<text>`                             | Pages, projects, branches, threats and packages by name. |
| `GET /v1/build`                                     | What identifies the served build.                  |
| `GET`, `POST /v1/projects`                          | The projects, or add one.  See [Projects](#projects-roles-and-groups). |
| `GET`, `PATCH`, `DELETE /v1/projects/<slug>`        | One project.                                       |
| `PUT`, `DELETE /v1/projects/<slug>/repositories/<repository>` | Put a repository in it, or take it out.  |
| `GET`, `PUT`, `DELETE /v1/projects/<slug>/icon`     | Its picture, or set or remove it.  See [A project's icon](#a-projects-icon). |
| `GET`, `POST /v1/grants`, `DELETE /v1/grants/<id>`  | The roles given, or give or take back one.         |
| `GET /v1/roles`, `PUT`, `DELETE /v1/roles/<name>`   | The roles, or define or delete one.                |
| `GET`, `POST /v1/groups`, `DELETE /v1/groups/<name>` | The groups, or add or delete one.                 |
| `PUT`, `DELETE /v1/groups/<name>/members/<login>`   | Put someone in a group, or take them out.          |
| `PUT`, `DELETE /v1/admins/<login>`                  | Make someone an admin, or no longer.               |
| `GET /v1/skills`                                    | The Claude Code skills the server carries.         |
| `GET /v1/skills/<name>`                             | One skill's `SKILL.md`, as `text/markdown`.        |
| `GET /healthz`                                      | Liveness, and the version of the running build.    |
| `GET /metrics`                                      | Prometheus metrics.  See [Metrics](#metrics).      |

The listings take `source=dashboard`, `source=request`, `source=sbom`, `source=image` or
`source=tag` to show one kind of branch, `source=monitored` for every one but a request's, and all of them when it is absent.

`GET /v1/inventory` searches the inventory.  `package` is required; `contains=true` matches
any name holding it; `ecosystem`, `introduced` and `fixed` narrow the answer as described
under [Inventory](#inventory), and `source` as for the listings.  The answer holds `usages`,
one per package found on a branch, and `uninventoried`, the branches it cannot speak for.
The dashboard offers the same search at `/inventory`, outside `/dashboard` so that no
repository name is reserved, with a filter of all, added and requested.

`GET /v1/advisories` answers the matches of the advisory watch, most recent first, under
`matches`; whether the watch runs and its period under `watch`, and the same of the
exploitation watch under `exploitation`; and, under `feeds`, each feed read, that watch's
included, with the position it reached, when it was last read and the error that reading
met, if any.  `repository` and `branch` restrict the matches to a branch, `since` to those
made at or after a time, and `limit` bounds them as it bounds the history.  The dashboard
shows the same at `/advisories`.

`GET /v1/articles` answers the matches of the article watch under `matches`, each with its
article; the articles the model read under `articles`; each source's quality under
`sources`; and under `watch` whether it runs, its period, sources, model and prefilter.  It
takes the parameters `GET /v1/advisories`
takes, and `offset`: the articles come `limit` at a time, most recently seen first, past the
first `offset`, the answer giving its `offset`, `more` when others come after, and `total`,
how many articles the model was asked to read in all.  The dashboard shows the same at
`/articles`, a page of fifty at a time with links to the newer and the older, the total in
its heading.

The quality of the sources and threats is assessed from a year of articles and every
threat; the server keeps the assessment for a minute, so that the pages asking for it do
not each make it again.

`GET /v1/reports/weekly` answers what the article watch saw in one ISO week, Monday to
Monday in UTC, `?week=2026-W49`, the current one unless given; a week that is no ISO week
or has not begun is answered 400.  It counts the articles seen, read, reporting a
vulnerability, waiting and given up on, beside the week before's, and the packages matched
to a branch.  It joins the matches of the caller's branches by package, with each branch
and version, the fix and the articles; the vulnerabilities reported, two articles being
one when they share an identifier or a family, with the independent accounts counted as
lineages; only an identifier a database gives counts, CVE, GHSA and the like, never what a
model wrote in its place, and an article naming more than three joins none by them, so that
a bulletin does not join every flaw it lists; each with when it was first reported, the
earliest an article of it was published, or seen when it gives no date, and when the server
first saw one, `found`, a star marking those it first saw today, in UTC, `today`; the
packages and the `products` it is in, and `exploited_reported` when an article says it is
exploited, which ranks it with those CISA lists; the page opens them newest first
reported, and the API answers them installed ones first, then the exploited, then by severity and accounts, the
first 100; the 25 packages most reported; and what each source gave.  The articles are
everyone's, the matches the scope's.  The dashboard shows the same at `/reports/weekly`.

With `articles.public_report` set, that page opens to anyone, on either listener: a visitor
who brings no credentials reads the public report, the vulnerabilities reported and what
each source gave, linked to OSV, without the counts, without what reached a branch, and in
a page of its own, with no sidebar and no script that asks what only those signed in may.
Its stylesheets and scripts open with it, and so do the Atom feed and the OSV records of the
vulnerabilities it lists, which a feed reader or a scanner asks for without a token; nothing
else does, the rest of the API included, the article feed among it.  A visitor's
report is built at most every five minutes a week, and reaches back a year: an older week is
refused with 400.  Someone signed in sees the whole
report, and the public one with `?view=public`, which the page links to.

`POST /v1/articles/reconcile` has the inventories reconciled with the articles already read
now rather than at the end of the period, and answers 202 at once with how the last
reconciliation went; only an admin may, and it is recorded in the audit log, kind
`articles`.

`GET /v1/feed/articles` gives the articles the model read, in the order it read them, for
another server to take rather than read them itself: `?after=` the number of the last
reading taken, none for the first, and `?limit=` how many, 100 unless given, 500 at most;
anything else is answered 400.  Each article says where it was found (its source, guid,
address, title, publication and when it was seen), what the model read in it (whether it
reports a vulnerability, the summary, severity, identifiers and packages, the model and the
version of its instructions), and what tells it derived from another, its fingerprint,
sketch and links, but never its text; with `seq`, the number of its reading.  The answer
adds `next`, the number to ask after next, the one asked when nothing new was read, and
`more`, whether more readings wait.  An article read again comes again under a new number,
so that what follows the feed holds its last reading.  The articles are everyone's, as the
weekly report's are.  A server following the feed holds an
[integration](#integrations)'s token accepted on `GET /v1/feed/articles` alone.  Migration
`0038` numbers the readings, those made before by the article's id.

The same vulnerabilities, for the tools that read OSV: `GET /v1/feed/osv/all.zip` is a zip
of one OSV record (schema 1.6.0) per vulnerability the articles kept report, joined as the
weekly report joins them, each the file `<id>.json`, and `GET /v1/feed/osv/<ecosystem>/all.zip`
those affecting a package of one ecosystem, the layout osv-scanner reads a database in
offline.  `GET /v1/feed/osv/<id>` answers one record, by its id or any of its aliases, 404
for none.  A record's id is `SAARBAR-` and the CVE, or another identifier a database gives,
its articles give, all of them its aliases; or `SAARBAR-ARTICLE-` and its earliest
article's id when none gives one.  The prefix keeps a record of what a model read in prose
from standing for the database's own.  Its summary is the first its articles give, its
publication when it was first reported, and its modification when an article of it was
last seen.  It affects each package an article names in an ecosystem, with a range of
versions per distinct range they give, from the version it was introduced in, `0` unless
given, to the one that fixes it, else the last affected, and the versions listed; a package
whose ecosystem the article leaves unclear is left out.  Each article is a reference of type
`ARTICLE`.  `database_specific` says it is `unconfirmed`, from `saarbar`, with the worst
severity the articles give, the independent accounts as `lineages`, and whether CISA lists
it exploited and its EPSS score.

`GET /v1/feed/atom` gives the same for a feed reader or a chat's integration: an Atom feed
of the 50 records most recently modified, newest first, each entry identified and linked by
its OSV record's address, titled by its identifier, or `Unnamed vulnerability` when its
articles give none, and the packages it affects, categorised by its severity, summarised by
its summary, and linking to its articles.  Its links are built on `public.url`, else on
`-base-url`, and only where neither is set on the host the request names.

Opened to anyone by `articles.public_report`, the OSV records and the Atom feed are made for
visitors once and kept five minutes, as the public weekly report is, so that the requests of
no one in particular do not each read every article.  A caller let in by a session or a
token reads the articles as they stand.

Beside its own model reading the sources, a server takes what other servers' models read:
its *engines*, each another saarbar named on the settings page by a name, its address and
the token of an integration it accepts on `GET /v1/feed/articles`, sealed under the secret
key as a model's key is, and never answered.  At each reading, after the sources, it asks
each engine not paused for the readings after the last number it took from it, page after
page while more wait, and keeps the number after each page, so that a page failing costs
only itself and the next reading asks again from there; an engine failing leaves the others
be.  Each article is recorded under its source and guid, once, keeping when it was first
seen there, as read by the model that read it there and with the evidence that joins it to
others, and is then grouped into families as one read here is.  An article reporting a
vulnerability that the engine saw within the last seven days is matched to this server's
branches and notified as one read here is; an older one is kept without, so that an engine
added does not notify of its whole history.  An article read there again is taken again.
Each engine records when it was last taken from, how many articles that took, and why it
failed, as a source does.  A server reading with engines alone pauses or removes its
sources.  Migration `0039` adds `article_engine`.

`POST /v1/articles/{id}/read` has the model read one article at once rather than at the
next reading of the sources: a pending one, or one whose readings all failed, which is
given one more.  Its page is what is read.  The budget does not bound it, the rate does,
and it goes on beside a reading under way rather than waiting for it to end, though its
call to the model waits its turn among those the task answers at once.  Only an admin may, since it spends the model's
requests; it is recorded in the audit log, kind `articles`.  It answers the article as it
then stands, 404 for none, 409 when the model has already read it or no model is set, and
502 when its page gives nothing, the model fails, which counts against its attempts as any
failure does, or the model server refuses for now, which does not.  The dashboard gives an admin a **read** button beside each pending or
failed article.

`GET /v1/threats` answers the threats under `threats`, as [Threats](#threats) describes
them.  `repository` and `branch` restrict them to a branch, `project` to a project, and
`past=1` or `past=true` adds those no branch is affected by any more and those dismissed.
The dashboard shows the same at `/threats`.

`POST /v1/threats/triage` records a decision, as [Triage](#triage) describes it, from a
JSON body naming the `repository`, the `branch`, the `threat` by any of its ids (or
`article:<id>`), the `action` (`dismiss`, `false_positive`, `confirm`, `override`,
`exploited` or `reopen`), the `reason`, for a dismissal an optional `until` day, the `scope`
(`branch`, the default, `repository` or `project`), and for an override the `maturity`
(HIGH, MEDIUM, LOW or OK) and an optional `impact`.  It answers 201 with the decision as stored, 404 when no
threat of that name concerns the branch, and 400 for a decision missing its reason.  The
dashboard records it from `/threats`.

Adding a branch names the repository and the branches, never an address: the address to
clone comes from the organization, so the server clones what the organization holds and
nothing else.  A repository the server does not already hold is created.  A repository or a
branch the organization does not hold is refused with 404.  A repository an admin
[added by hand](#repositories-added-by-hand) is the exception: it is held already, whether
or not an organization is configured, and its branches are read from its own host, a branch
it does not hold being refused with 404.  Whoever may add branches to its project adds them,
as to any repository held.

The request may also give e-mail addresses to notify and Google Chat webhook URLs to post
to.  They become the notification targets of the branches the request adds, and a branch
already monitored keeps the targets it has.

The repository, the branches and the addresses are normalised: the leading and trailing
blanks are removed, and each run of inner blanks is replaced with one space.  Addresses are
also lowercased.  After normalisation, a branch or an address given twice counts once.

An entry that is not a bare e-mail address, such as one with a display name, refuses the
whole request with 400.  So does a webhook URL that is not accepted, reported by its
position in the list rather than by its content.

### Google Chat webhooks

A webhook is the URL of an incoming webhook of a Chat space.  It holds the key and the token
that let anyone post into the space, so no answer, log line or recorded error gives it
back: a webhook is shown as its space and the last four characters of its token.

Only a URL of exactly this form is accepted:

    https://chat.googleapis.com/v1/spaces/<space>/messages?key=<key>&token=<token>

- The scheme is `https` and the host `chat.googleapis.com`, compared without case, with no
  port and no user information.
- The path is exactly the one above, with no percent-encoding.
- The query holds the key and the token, once each, and nothing else.
- The URL holds no fragment, blank, control character or backslash.

The URL is stored in that form, so the same webhook entered twice counts once.  It is
validated again before each post, and a redirect in the answer is a failed post rather than
a request elsewhere.

Each notification is a separate message.  Its body is a card, which colours the totals above
zero as the dashboard's light theme does; an e-mail carries the same text without colours.
Webhooks need a Google Workspace account, and
incoming webhooks enabled by its administrator.

`checks` takes `before=<iso>` and `limit=<n>`, which is what the dashboard timeline pages
through while scrolling, and a full page carries `next_before`, the value to ask the next
page with.  A check result takes `ecosystem=<name>` to restrict its findings.

A check result marks each finding the comparison found new, and each whose suppression
the previous check held and this one does not.  A finding carries no answer either way
where the comparison had none: the first check of a branch, which is compared against
nothing, a finding this check suppresses, and history recorded before the answer was
stored.

### Webhooks

A branch may also notify an HTTPS address that receives each message as data: the subject
and text the e-mail carries, and an event saying its kind (a check's new vulnerabilities, the
advisories matched since a check, the packages an article reports, the vulnerabilities CISA
lists that the branch installs, a threat's change or the digest of those waiting, an
alert's escalation, a test asked for), the repository, the branch, the dashboard's page and the
findings or matches themselves, as the API answers them.  The address must be on a host an
owner allows, so that whoever adds a webhook cannot have the server post into its own
network; without one, no webhook is accepted.  The hosts and the secret are the settings
page's once an owner saves them there, and config.yaml's `webhooks` until then; saving keeps
config.yaml's secret, sealed, unless another is asked for.  An admin reads them and does not
change them.  A host the page saves is never `localhost`, a name under `.localhost`, or a
loopback, private, link-local, shared (100.64.0.0/10) or unspecified address, and a target
on one is posted to only where its name resolves outside this network, checked as each
connection opens: config.yaml's hosts alone may lead inside, as whoever runs the server
chose.  Once the page saved its own, the server says as it starts, with a warning naming
both lists of hosts, that config.yaml's `webhooks` differ and are not read.  The hosts are
read at each delivery, so a target on a host no longer allowed is refused as it is sent.  The address is kept like
a Chat webhook's, never answered whole.  A secret signs each body with HMAC-SHA256.
Redirects are not followed, and an answer other than 2xx fails the delivery.

### Tests of a target

Nobody confirmed that a target wants what it is sent, so the tests sent on request are
bounded: one a minute to a target, whichever branches notify it, and ten a minute from one
caller.  Past either, the answer is 429 with `Retry-After`.  Each test is in the audit log,
kind `notifications`, with who asked for it and whether it went, its target by the label the
pages show.

### Incoming webhooks

A forge tells the server what was pushed, at `POST /v1/webhooks/<forge>`: `github`,
`gitlab`, or `gitea`, which reads Forgejo's deliveries too.  An admin turns each on from the
settings page, which makes its secret, 64 hexadecimal characters, shows it once and keeps it
sealed under the secret key: without one, no forge's deliveries are read.  A forge not turned
on is answered 404.  Only a `POST` to `/v1/webhooks/github`, `gitlab` or `gitea` is let in
without a token: any other method or path under `/v1/webhooks/` is held to authentication
like any other request.

Each forge acts only for the repositories of the hosts the settings page names beside it,
`github.com` for GitHub and `gitlab.com` for GitLab when it names none, and none for Gitea
and Forgejo until it does: a signature says which forge sent a delivery, not that the
repository it names is that forge's, so that one forge's secret has no repository of
another host checked.  A host is a name, in any case, its port not counted: a forge serving
git over SSH on another port is the same host.  A Gitea turned on before forges had hosts
acts for none, which the settings page and a warning as the server starts say.

A delivery carries no token.  Its signature is what lets it in, on either listener: GitHub's
`X-Hub-Signature-256` and Gitea's `X-Gitea-Signature` or Forgejo's `X-Forgejo-Signature`,
the HMAC-SHA256 of the body under the secret, and GitLab's `X-Gitlab-Token`, the secret
itself, each compared in constant time.  A delivery that does not carry it is answered 401,
one over 8 MiB 413, one that is not JSON 400.  Once let in it may ask for checks of any
repository the server holds on its forge's hosts, as the request token may, and for nothing
else.

- A **push** to a branch the server monitors queues a check of it at once, as the
  dashboard's *check now* does.  A push to a branch nobody added, to a branch a request
  created, to a tag, or deleting a branch, checks nothing.
- A **pull request**, or a merge request, opened, reopened or given commits has its head
  checked as [requested checks](#requested-checks) are, its branch created when absent, and
  linked to the pull request when its address is a page of the repository.  The answer
  does not wait for the check: a forge gives up after a few seconds.  A pull request from a
  fork is not checked, since the server never clones an address nobody entered.

Each forge acts on both events, or on the one the settings page leaves ticked.  The
repository is the one stored under any of the addresses the delivery gives on the forge's
hosts, whatever its spelling.  What the server has nothing to do with, a branch nobody
added, a repository it does not hold or on another host, an event it does not read, or a
push while a check of the branch is still queued, which reads its latest commit as it
starts, is answered 200 with `ignored` saying why, so that the forge records the delivery as
received and an organization's webhook, which delivers every repository's events, raises no
failure.  A check queued is answered 202 with its `check_id`.  A push while a check of the
branch runs, or a pull request's new head while one is queued or running, has another
queued once that one ends, in place of any other waiting to, so that the branch ends at the
commit pushed last: it is answered 202 with `status` `following` and the `running_check_id`
it follows.  A delivery of GitHub, Gitea or Forgejo a check came of is not acted on again for
a day, the same body being answered 200 with `ignored`; one that was ignored may be delivered
again.  GitLab signs nothing, so its deliveries are not told apart.  What is to follow is kept in memory, and a restart forgets it, the branch's
next period checking its latest commit.  A forge's ping is answered 200.

## Dashboards

| Request                                | Dashboard                                         |
|----------------------------------------|---------------------------------------------------|
| `GET /dashboard`                       | Summary status of all the repositories, see below |
| `GET /dashboard/<repository>`          | Detailed dashboard for the repository, see below  |
| `GET /dashboard/<repository>/<branch>` | Same, for one branch                              |
| `GET /threats`, `/threats/<id>`        | The threats, and one in full                      |
| `GET /inventory`                       | Where a package is installed                      |
| `GET /machines`                        | The machines, and the command one reports with    |
| `GET /advisories`, `/articles`, `/research` | What the watches and the campaigns found     |
| `GET /graph`                           | The threat graph                                  |
| `GET /ask`                             | Questions about the threats                       |
| `GET /projects`, `/access`             | Who sees what, and who may do what                |
| `GET /glossary`                        | What the words the pages use mean                 |
| `GET /api`                             | How to use the API, `saarbar mcp` and the skills  |
| `GET /login`                           | Signing in, on the public listener                |

Every page, the sign-in page included, takes the small form of the icon as its favicon.

Every action of a page that takes something away, or changes who sees what, asks first, in a
dialog of the page's own that names what it acts on and says what goes with it, the safe
answer holding the focus: deleting a branch, removing a person, a role, a group or one of its
members, a grant, a project, a project's icon, a provider, an article source, a repository
added by hand, a VEX, a conversation, a token or a machine's token; moving a repository to another project;
making someone an admin or no longer one; making a new key for a repository and forgetting its
host's keys.  A button that sends a change is greyed until the answer, so that it is not sent
twice, and a refusal is said in the API's own words.

A select in the reader's menu at the foot of the sidebar chooses the theme among nine, or `system`, which follows
the browser's own preference for light or dark.  The choice is kept in the browser and
applied before the page paints.

Above it stands the zone every date on the page is shown in: the
configured one or UTC.  Dates are stored, served and notified in UTC; the zone is the
browser's alone, kept where the theme is kept, sent to no one and recorded nowhere.
Choosing one loads the page again, the dates on it having been written in the zone chosen
before.  A date is shown as the year, the month and the day, then the hour counted to
twenty-three, whatever the browser's own locale would do.

The dashboards are HTML served by the server and fed by the JSON API above.  The global one
offers, as links, all the branches, those added from the dashboard, those a request created
and SBOM subjects; a repository's offers the same as a filter.  Their assets carry an entity tag derived from their content and are revalidated
on each load, so a deployment does not leave a browser running the previous dashboard.  A
check result carries one too: moving back along a timeline asks for a result the browser
already holds, and an unchanged one costs a header exchange.

A dashboard showing a check in progress follows it until it ends.  Otherwise a page reads
`/v1/me` when it loads, and asks `/v1/build` every five seconds while it is visible, which
offers a reload when the server runs another build.  Neither dashboard reloads: the global one replaces the rows of its table, and the
branch one repaints the point and, when the check it shows is the one that ended, that
check's result.  A check that starts while a page sits idle is not noticed until the page
is loaded again, unless the page itself asked for it.

Either dashboard asks for a check of a branch, which the server queues as it queues any
other.  The control is dimmed while a check of that branch is in progress, and the page
follows the check it started.  Whether a check is already running is settled by the server,
not by the page: one that started since the page was drawn is refused, no second check is
queued, and the refusal is shown as a message the reader dismisses.  The page then follows
the check that is running.

A branch the scheduler checks but has never checked, such as one just added, is followed
the same way until its first check ends.

A branch is disabled rather than removed where its history is worth keeping: it stays in
the listings and says it is disabled, the scheduler passes it over, and asking for a check
of it is refused.  Enabling it puts it back on its period.  Deleting one takes everything
recorded against it, and the repository goes with its last branch, checkouts included.

"Notifications" opens a dialog that lists the e-mail addresses the branch notifies and
the Google Chat spaces it posts to.  It holds a tab per means of notification, labelled
with the number of its targets, and shows the means of the tab selected, the e-mail
addresses when it opens.  Each target can be removed.  New addresses are entered one
per line or separated by commas, and a webhook URL one at a time.  Each change is stored at
once, and the lists shown are the ones the server answers.  Both are validated as when a
branch is added.  A target removed takes the record of the notifications sent to it.

The global dashboard carries the control that adds a branch, beside the filter.  It opens a
dialog listing the repositories the organization holds, filtered as the reader types; the
one chosen lists its branches the same way, and any number of them are ticked and added.
A field takes the e-mail addresses to notify, one per line or separated by commas, and
another the Google Chat webhook URLs to post to, one per line.  They become the
notification targets of each branch added.  The repository is created when the server does not already hold it, at the address the
organization gives.  The control is absent where no organization is configured.

`POST /v1/branches` answers 201 with `repository`, `added`, and `project`, the `{slug, name}`
of the project holding the repository, or null for what is in no project.  That is the project
it is in, which for a repository already held need not be the one the request named: a
repository stays where it is.  The field is read after the branches are recorded, so a failed
read leaves it out and the answer stays 201.

The listings come from the GitHub API.  An archived repository and a fork are left out: the
first takes no fix, and the second's vulnerabilities are upstream's.  The address the server
clones is the HTTPS one the API gives, which the same token authenticates.  The token
reaches git through its environment, as a header configured for `https://github.com/`
alone: no other remote receives it, and it is written neither into a checkout nor onto a
command line.

### Tables

Every table of data sorts and filters the same way.  A button beside each heading sorts the
rows by its column, and again in the other order: by time, by number, by severity from the
gravest, or by text, an empty cell last.  The row under the headings filters it, from two
rows up: a menu for a column of at most eight values, each short, which matches one whole,
and a field for the others, which matches any part of a cell.  While a filter is set, the
table says how many rows it shows of how many, with a way to clear them.  A table a script
fills, or fills again, keeps its filters, whose menus take the values it holds; its own
order stands until a heading is pressed.  A row that unfolds under another sorts and hides
with it.  The findings of a check sort and filter by rules of their own, and a table of
controls, such as the models', has none of this.

### Typography

Every page sets these in a fixed-width font:

- branch names
- package names
- file names
- URLs shown as text
- configuration keys, such as `auth.owners` in a warning
- revisions and dates

Repository names, version numbers and the periods of the checks stay in the body font.  A repository name
stays in it also in `repository/branch`, where the branch alone is fixed-width.

The font is Google Sans Code NF where the reader has it installed, else the system's
monospace.  The design system, `design/design-system.md`, lists the classes that carry it.

### The sidebar

Every page has the sidebar: the brand mark and the build's version, the finder, the pages by
section, the projects the reader sees, and, at its foot, the reader's button: their initial and
login, or "preferences" for a token holder, which opens a menu above it holding their name and
login, the zone and the theme, and a way to sign out for a person signed in.  The menu closes
on a click elsewhere or Escape.  The projects open from their heading, which
says how many there are, into a panel beside the sidebar, the height of the window, which
pushes the page over and scrolls on its own, so that the sidebar keeps the same lines however
many there are: each with its mark and opening that project's repositories alone, Unassigned
for an admin, and last the projects page, for an admin or whoever grants roles on a project.
The panel closes from its own button or the heading, and is open or closed as the reader left
it, which the browser keeps.  Under 900 px the sidebar is a bar at the top, and a button opens
and closes the menu, where the projects unfold under their heading.  The access and settings
pages are offered to admins alone, and a heading left with no page under it is not shown.

The finder, opened from its button or with ⌘K or Ctrl K, lists as one types the pages,
projects, branches, threats and packages whose names hold what is typed, from `GET /v1/find`,
of what the reader may see.

### Global dashboard

The global dashboard opens on the overview: the threats affecting the branches by severity,
and tiles for what is known exploited, of high maturity, under an open alert, not triaged
and told by articles alone, each a link to those threats.  A control beside it uploads an
SBOM, and another, for those holding `branches` somewhere, watches a container image (see
[Watched images](#watched-images)).  The monitored branches follow, in a card per project with what is unassigned last,
each card heading the findings of its branches added up, or, with `one list`, in one table.
A card folds, and stays folded in that browser, until its project is opened on its own, as
from the sidebar, which unfolds it.  A card's heading carries two controls for
a reader who may use them, each in the HTML only then: one adds a branch, for those holding
`branches` where an organization is configured, one watches an image, for those holding
`branches`, and one uploads an SBOM, for those holding `sbom`.  The heading of what is in no project, an owner's or an admin's, carries them too, and
adds to no project.  Each opens the same dialog as the control at the top of the page, starting
on that project and naming it in its heading, which follows a later change of the choice.
Closing it puts the choice back.  When the answer says that what was added landed in another
project, because the server already held it there, the dialog says so and stays open until
it is closed; the top of the page's controls go straight on, as they always have.  A project
shown alone keeps its card with these controls when it has no branch.  Where the reader sees
no branch at all, and neither a project nor a kind of branch narrows what is listed, the page
says how to begin, listed by project or as one list, by what the reader may do: **add branch** where an organization is
configured and they hold `branches` somewhere; where none is and they hold it, that an admin
adds a repository on any git host from the settings page, or that naming
`github.organization` and restarting offers the organization's; **upload SBOM**, where they hold `sbom`; otherwise, that a
project's branches appear once someone adds them or an owner gives them a role.  A kind
chosen that holds nothing says only "Nothing to show.".  There is one row per
repository and branch.  For each it shows:
- Name of the repository and the branch, preceded by a dot that pulses while a check of
  that branch is in progress, a branch a request created being marked as such
- Check period
- Date of last check, or "in progress"
- Date the next check comes due: the period past the last one, or the retry delay when
  that one failed.  A branch a request created is checked when asked for and reads "on
  request"; one never checked reads "due", the scheduler taking it on its next pass; one
  whose checks are stopped reads "disabled".
- Result of the last check: the number of vulnerabilities at each severity, "in progress",
  or the failure reason.  Each severity keeps its own column, in the order they are
  declared, so a column holds the same level on every row and a level absent from a row
  reads as zero rather than shifting the rest along.
- When not in progress, a link to the detailed dashboard showing that last check.
- A control asking for a check of that branch, in a column of its own at the end of the
  row, dimmed while a check of that branch is in progress and while the branch is disabled.
- What acts on the branch rather than on its checks, held behind one more control so the
  column costs the row no more than a button: stopping its checks, which reads Enable once
  they are stopped, and removing it.  Removing asks first, naming the branch and saying
  what goes with it.

### Repository dashboard

A repository dashboard shows only the vulnerabilities for that repository and branch.

Over everything stands the branch now: its last check's findings, when it was, how the branch
is checked, and its project.  Tabs follow: the findings, the checks one per row, for an SBOM
subject the SBOM and its VEX, and who is notified, each target with a test.  The tab is kept
in the address beside the check.

The findings tab shows at the top a horizontal timeline, which a button folds, with points corresponding to
past or in progress checks, each labeled with the date it was performed.  The point of a
check in progress pulses.

A point carries the colour of the worst level its check is answerable for, a suppressed
finding counting at none; one that found nothing is green.  A failed check is not a level
and shows an empty circle with a cross.  The selected point is marked by a triangle under
its label, which every point lays out and one paints, so selecting moves nothing.  The
levels come from the counts the history already carries, so a point costs no request of
its own.

Under the points, a graph draws one line per level through the vulnerability counts of the
succeeded checks, each count at the horizontal position of its check's point, so a count
accumulating or being worked down is visible.  A failed check or one in progress has no
counts, and the lines join the checks either side of it.  A level at none on two neighbouring checks
has no line between them, so a level that stays at none draws nothing.  A dot marks each line
at every succeeded check where its count is above none, so that a single check, which has no
line to draw, still shows its counts.  The vertical scale runs from none
to the largest count among the checks in view, and follows them as the timeline scrolls.
A line towards a check out of view with a larger count leaves the graph at its top.  The
scale is marked at each end of the timeline, where it stays as the graph scrolls: none,
the largest count, and half of it when that is a whole number.  The left scale is captioned
"findings", and a faint dashed rule crosses the graph at each mark.  The graph covers the checks the timeline has loaded, growing
as older pages are read.

Hovering a point shows its check's state and date and, for a succeeded check, the total and
its count at every level, each beside a dot in the colour of its line, or, when it found
nothing, says so.  Hovering the graph near a succeeded check shows the same.

That timeline is scrollable left/right.  Past checks are read from the database
on the fly when scrolling and then displayed on the timeline.

The key `n` selects the next check on the timeline, the newer one, and `p` the previous,
older one.  At the oldest check loaded, `p` reads the next page of the history first.

When clicking on a point on the timeline, the dashboard shows the result of the
corresponding vulnerability check, headed by the date it was queued.  The check's id
addresses it in the API and in a link to the dashboard, and is not shown: it is drawn from
one sequence shared by every branch, so it tells a reader nothing about the branch in
front of them.

A failed check shows its failure whole, keeping the line breaks it carries.  The global
dashboard, whose rows are one line each, truncates it and carries the whole message as the
cell's tooltip.

The control asking for a check sits on the line under that date, at the end of what the
check reports about itself: its counts, its commit and the scanner version.  It asks for a
check of the branch rather than of the check on screen, so an older check selected on the
timeline leaves it dimmed while a newer one runs.  A check in progress and a failed one
report no scanner version, and a branch never checked has no result at all; the control
stands on those panels too.

That result shows:
- The overall number of vulnerabilities for each level, regardless of the ecosystem.
- One table of every vulnerability the check reported, whatever its ecosystem: its
  severity, package, ecosystem, version installed, fixed version, advisory, source and
  summary.  Nothing is filtered when the page opens.  A heading sorts the table by its
  column, the gravest first on a tie, and the row under the headings filters it, column by
  column: a menu for the severity and the ecosystem, a field matching any part of the
  package, the versions, the advisory and its aliases, the source or the summary.  The
  filters and the sort hold as the reader moves along the timeline, and the table says how
  many findings of the check they show.

In that table a vulnerability the previous succeeded check of the branch did not report is
marked `NEW`, and one it did report is marked with nothing.  One the previous check
reported suppressed is marked `LAPSED` instead: the advisory did not change, the decision
about it expired.

The comparison is made once, as the check is stored, and kept with it.  A completed check
therefore says the same thing for as long as it is held, whatever is pruned after it, and
whatever the configuration suppresses later.  A check with no earlier succeeded check to
compare against marks nothing.

## Repositories added by hand

An admin adds a repository on any git host, from the settings page: one of the GitHub
organization's own is added from the dashboard instead, and a server with no organization
configured checks only these.  A repository added by hand names its address, a name, unique
among the repositories and the SBOM subjects, which is the address's last part unless given,
and the project it goes in, none for an admin who names none.  It is then a repository like
any other: its branches are checked on the period, a pipeline asks for checks of it by its
address, and it is moved between projects as any is.

The server reaches it in one of three ways:

- **A deploy key**, over SSH.  The address is `ssh://[user@]host[:port]/path` or
  `user@host:path`.  The server makes an Ed25519 key pair, keeps the private half sealed, and
  answers the public half, which the admin gives the host as a read-only deploy key.
- **A token**, over HTTPS, at `https://host[:port]/path`.  The host is named, GitHub, GitLab,
  Gitea or Forgejo, since it decides how the token is sent: as `x-access-token` to GitHub, as
  `oauth2` to GitLab, and as the password of the account that made it to Gitea and Forgejo,
  whose account is then given too.
- **A user and a password**, over HTTPS, sent as given.

An address holding a user or a password over HTTPS is refused: the credentials are kept
apart, so that no address the server stores, logs, writes into a checkout or exports in an
SBOM carries one.  So is anything git would read as a local path, a file, an option or
another transport, and git reads these repositories over `https` and `ssh` alone.

The key, the token and the password are sealed as the model providers' keys are, under the
server's secret key: without one, adding is refused with 409, saying how to make one.  None is
ever answered, logged or recorded; the settings show a token's or a password's last four
characters, when it is at least sixteen long, and a key's SHA256 fingerprint.  They reach git
through its environment and a directory only the server's user reads, removed once git is
done: a basic authorization configured for the repository's own origin alone, which no
other host receives, and never the organization's token; git follows no redirect with it, so
a repository that answers with one is refused rather than its credentials sent on; or the key, with `ssh` told to read
no configuration of the machine's and no agent.

The SSH host's keys are trusted at the first contact and kept, and every later contact is
held to them: a host answering with another key is refused, the check saying so, until an
admin forgets the keys kept, when the next contact trusts the new ones.  The settings show
them by their SHA256 fingerprints, to be compared with what the host publishes.

Over HTTPS the credentials are checked before they are kept, by reading the repository's
branches: credentials the host refuses are answered 400, saying what the host said, and an
unreachable host 502, nothing being kept.  Over SSH the key cannot be checked before the
host has it, so the repository is kept with it, and its access is checked once the admin
has given the host the key, which reads the branches to choose from.

The kind of host also says where its pages are: the dashboard links a branch and its commits
to GitHub's, GitLab's, Gitea's or Forgejo's pages of the repository, over HTTPS at the
address's host, and links nothing for another host.

`GET /v1/settings/repositories` lists them, with their public keys and host keys and the
branches watched, never a secret.  `POST /v1/settings/repositories` adds one, from
`{"address", "method": ssh, token or password, "host", "username", "secret", "name",
"project"}`, answering 201 with the public key over SSH, and with the branches over HTTPS;
400 for an address, a method, a host or a name refused, or credentials the host refused; 409
for a name or an address another repository holds, or no secret key.
`POST /v1/settings/repositories/{name}/connect` checks the access and answers the branches.
`PATCH /v1/settings/repositories/{name}` changes the host, or the user and the secret, checked
first, over HTTPS; over SSH it makes a new key, `{"new_key": true}`, or forgets the host's
keys, `{"forget_host_keys": true}`.  `DELETE /v1/settings/repositories/{name}` removes the
repository, its branches and what was recorded against them, its key or credentials, and its
checkouts, answering 204.  Every route is an admin's alone: the keys and credentials reach
other systems.  A repository added by hand outlives its last branch, keeping its key, and goes
only when removed.  Every change is in the audit log, with who made it and never a secret.

## Watched images

A container image is watched from its registry: **watch image** on the dashboard, or the same
button on a project's row, for those holding `branches`, or `PUT /v1/images/<name>`.  A watch
names the image without a tag, as `nginx`, `ghcr.io/team/api` or
`registry.example.org:5000/team/api`, read as docker reads it, an image of Docker Hub's
library under `library/`; the name the dashboard shows it under, at most 100 letters, digits,
`.`, `_` and `-`, unique among the repositories and the SBOM subjects; the platform a
multi-platform image is read for, `linux/amd64` unless another, as `linux/arm64`, is given;
and which tags it follows:

- `all`, every tag the registry lists;
- `pattern`, the tags a regular expression matches, in Go's syntax, as `^1\.27\.`;
- `tag`, one tag, wherever it is moved;
- `digest`, one image by its `sha256:` digest, which never changes.

An image named with a tag or a digest and no mode follows that one.  A watch of every tag or
of a pattern follows the 50 highest versions at most, the tags compared with their runs of
digits as numbers, and says how many it left out; a registry listing more than 10,000 tags is
read only that far.  A listing that gives a page already read as the next, or runs past 1,000
pages, or a page that names no list of tags, `"tags": null`, where an image with none gives an
empty list, is a reading that fails.

A watch makes a repository with no address, in the project the request names, or the
caller's only one: its branches, of source `image`, are the tags it follows, or its digest.
The registry's tags are read when the watch is made or changed, the answer saying what they
gave, then every 15 minutes: a tag followed that has no branch is given one, with the
addresses and Google Chat webhooks the watch names, and the branch of a tag no longer followed,
gone from the registry or no longer matching, is deleted with everything recorded against
it.  A reading that fails changes no branch, and the watch says why: an image, a tag or a
digest the registry does not hold, a login it refused, a registry that did not answer within a
minute, which holds up the watches read after it no longer.  A reading made of a watch
changed while it was under way is dropped, changing nothing, since the change reads the tags
as the watch now says.  A branch disabled stays disabled; one
deleted comes back at the next reading while the watch follows its tag.  An image's
branches are listed under **images** among the kinds of branch, each marked **image**, and the
menu of each opens its watch, to change or to stop.

A branch is then a branch like another: checked on the default period, its packages matched
by the advisory, article and exploitation watches, its threats triaged, its targets notified.
A check asks the registry which digest the tag points to, by a `HEAD` that Docker Hub does not
count against its limit on pulls, and pulls the image for the platform unless the one pulled
before is still it: its configuration and its layers, each held to its digest, written as
the tarball `docker save` makes, beside the checkouts in the working directory, one per
branch.  The scanner reads it with `scan image --archive`, which finds the distribution's
packages, Alpine's, Debian's, Red Hat's and others', and those of the languages' manifests
and binaries.  No Docker daemon is needed.  The revision checked is the digest the tag points
to, an index's for a multi-platform image, and its tag the tag.  An image whose blobs weigh
more than 8 GiB, compressed, is not pulled, and the check fails saying so, as does one whose
manifest gives a blob a negative size; so does an image in
which the scanner finds no package it knows.  A finding's file is the image's own, as
`/lib/apk/db/installed`.

The images pulled take together at most `images.max_disk_gib` of disk, 20 GiB unless
configured.  Before an image is pulled, room is made for it by deleting the images least
recently checked, none that a check under way is pulling or scanning, and a pull under way
holds the room for its whole image from its start, so the checks run side by side stay under
the bound together.  An image heavier than the bound is not pulled, as one over 8 GiB is not;
one that would fit but for the images the checks under way hold fails its check, and is
pulled at the next.  The tags are read every quarter of an hour, and each reading also
deletes what a pull stopped half way left and what a bound lowered since no longer holds.
Under a bound of 0 no image is kept: each is deleted once scanned, and pulled again at every
check.

A registry is reached over HTTPS alone, and only at an address outside the server's own
network and machine: whoever watches an image does not thereby have the server read what it
alone reaches, such as a cloud's metadata service.  A connection to an address inside is
refused whatever the name resolved to, the registry's own, its token service's or where it
redirects, and the error says only that, whatever listens there.  The registry is reached
through no proxy.  A registry of the server's own network is read once the configuration
names it, `images.inside_registries`, as `localhost:5000` or `harbor.example.org`: it is
then reached inside at that host and port, 443 unless one is given, and at no other, so a
token service answering elsewhere inside is named too.  It is read anonymously, unless a login is kept for
its host and given to the watch's project: an admin keeps one on the settings page's
**registries** tab, a user and a password or a token, `docker.io` for Docker Hub, and ticks
the projects whose images it reads, **Unassigned** for the watches in none.  The images of a
project it is not given to are read anonymously, so that whoever may add branches to one
project does not have another team's private image read with the login kept for that team;
projects given one login share what it reads.  A login kept before logins were given to
projects is given to none, and reads no image until an admin ticks its projects.  The registry is asked for a token with it before it
is kept, and one it refuses is answered 422, saying what it said.  The secret is sealed under
the server's secret key, as a repository's credentials are, and without one keeping a login is
refused with 409; it is never answered, logged or recorded, and the tab shows its last four
characters, when it is at least sixteen long.  A changed login left without a secret keeps the
one kept.  A login kept, changed or removed is the one the next request is made with: the
tokens the one before obtained are forgotten.  The login goes to the registry's token service, or to the registry itself where it
asks for Basic authentication, and never to the host a layer is redirected to.

`GET /v1/images` answers the watches in the projects the caller sees, each with `image`,
`mode`, `pattern`, `platform`, `targets`, `branches`, and how the last reading went:
`listed_at`, `list_error` and `list_note`.  `PUT /v1/images/<name>` takes `{"image", "mode",
"pattern", "platform", "project", "notify", "google_chat"}` and answers 201 with the watch,
in `image`, and `project`, when it made it, 200 when it changed it; 400 for anything refused,
409 for a name a git repository or an SBOM subject holds.  A watch held is changed by those
holding `branches` on its project, whichever project the request names; the targets changed
are given to the branches added from then on.  `DELETE /v1/images/<name>` stops the watch,
answering 204.  `GET /v1/settings/registries`, `PUT` and `DELETE
/v1/settings/registries/<host>`, `{"username", "secret", "projects"}`, are an admin's: each
login is answered with `projects`, the slugs of its projects, `unassigned` for what is in none,
and a `PUT` takes them alike, 400 for a project the server does not hold, those kept staying
when it leaves them out.  Every change is in
the audit log, kind `images` or `registries`, with who made it and never a secret.

## Watched tags

The tags of a git repository the server holds are followed by rules, for those holding
`branches` on its project: **watch tags** on the dashboard, which offers the git repositories
of the projects where the reader holds it; **tags** beside a repository added by hand on the
settings page's **repositories** tab, an admin's; or `PUT /v1/tag-watches/<repository>`.  The
watch is the repository's, and no branch's menu offers it: a tag names a commit, not a
branch.  Each tag the rules select is a branch of source `tag`, beside
the repository's own branches: checked on the default period, its packages matched by the
advisory, article and exploitation watches, its threats triaged, its targets notified, as any
branch is.  A tag's branch is fetched by its ref, `refs/tags/<name>`, so that a branch of the
same name on the remote is never checked in its place; its revision is the commit the tag
names.

A watch has one rule or more, at most 20, and follows every tag one of them selects, the 50
highest versions at most, saying how many it left out.  A rule has:

- `pattern`, how the tags are named, which takes the version out of a tag's name.  A template
  writes the version `$X`, `$X.$Y`, `$X.$Y.$Z` or `$X.$Y.$Z.$W`, the major, minor, patch and a
  fourth number, which a pre-release after a dash may follow; `*` is any text, and the rest is
  matched as it is written: `v$X.$Y.$Z` reads `v1.2.3`, `release-$X.$Y` `release-2.4`, and
  `*/v$X.$Y.$Z` `api/v1.2.3`.  A pattern holding no `$X` is a regular expression in Go's syntax
  that a tag's name has to match, the version being the group named `version`, as in
  `^api/v(?P<version>.+)$`, else the first group, as in `^release-(.+)$`, else the whole
  match.  Empty, it takes a version with or without a `v` before it,
  `^[vV]?(\d+(?:\.\d+){0,3}(?:-[0-9A-Za-z.-]+)?)$`.
- `range`, the versions kept, as npm writes a range: alternatives apart with `||`, comparisons
  within one apart with spaces, each an operator, `=`, `!=`, `>`, `>=`, `<` or `<=`, and a
  version, or a version alone, which is that one.  `1.2.x`, `1.2.*` and a short `1.2` are the
  versions starting so; `~1.2.3` the versions of its minor line from it; `^1.2.3` those up to
  the next change of its first number that is not 0, `^0.2.3` those of `0.2`.  Empty keeps
  every version.
- `latest`, how many of the highest versions are kept, from 1 to 50, or 0 for every one.
- `per`, `major`, `minor` or `patch`, which counts the latest by line, the highest version of
  each line standing for it: `latest` 3 `per` minor is the newest patch of each of the three
  newest minor lines.  Empty counts each version.
- `prereleases`, which keeps the versions marked as pre-releases, otherwise left out.

A version is one to four numbers, `1`, `1.2`, `1.2.3` or `1.2.3.4`, a missing number counting
as 0, then a pre-release after a dash, `1.2.3-rc.1`, or starting with a letter right after the
numbers, `2.0b2`; what follows a `+` is ignored.  A release comes after its pre-releases, which
are ordered as semantic versioning orders them, and `<1.4.0` is below the pre-releases of
1.4.0 too.  A tag whose name carries no version the rule reads is not selected by it, and one
whose name git takes for no branch is left out, which the watch says.

The tags are read with `git ls-remote`, which fetches no history, with what the repository's
checks are cloned with: the organization's token, or the key or credentials of a repository
added by hand.  They are read when the watch is made or changed, the answer saying what they
gave, then every 15 minutes, one repository giving up after a minute: a tag selected that has
no branch is given one, with the addresses and Google Chat webhooks the watch names, and the
branch of a tag no longer selected, gone from the repository or no longer kept by the rules,
is deleted with everything recorded against it.  A tag of the name of a branch the repository
has otherwise is left to that branch, and the watch says so.  A reading that fails changes no
branch, and the watch says why; one made of a watch changed while it was under way is dropped,
as an image's is.  A branch disabled stays disabled; one deleted comes back at the next reading
while the rules select its tag.  A repository whose tags are watched outlives its last branch,
and goes with the watch when nothing else holds it.  A tag's branches are listed under
**tags** among the kinds of branch, each marked **tag**.

`GET /v1/tag-watches` answers the watches in the projects the caller sees, each with
`repository`, `address`, `project`, `rules`, `targets`, `branches`, and how the last reading
went: `listed_at`, `list_error` and `list_note`; `GET /v1/tag-watches/<repository>` one of them.
`PUT /v1/tag-watches/<repository>` takes `{"rules": [{"pattern", "range", "latest", "per",
"prereleases"}], "notify", "google_chat"}` and answers the watch, 201 when it made it and 200
when it changed it; 400 for a rule or a target refused, 404 for a repository the server does
not hold or the caller does not see, 409 for an image watched or an SBOM subject.  The targets
changed are given to the branches added from then on.  `POST
/v1/tag-watches/<repository>/preview` takes the same and answers which tags the rules would
follow, `{"followed", "note", "tags"}`, `tags` being how many the repository holds, keeping
nothing; 502 when the repository could not be read.  `DELETE /v1/tag-watches/<repository>`
stops the watch, its tags' branches and their checkouts going with it, the repository's own
branches staying, answering 204.  Every change is in the audit log, kind `tags`.

## Checks

The server performs a vulnerability check of each branch on the configured period, or on
the branch's own where the database holds one, which no route or page sets.  A check is due one period after the previous one was queued.  A branch that is overdue at
start runs once; missed periods are not made up.

A check left queued or running by a previous process is failed at start, which unblocks
its branch.

A failed check produces no result, so its branch retries after the configured retry delay
instead of waiting a whole period.  That delay doubles with each consecutive failure and
never exceeds one period, so a server killed seconds into a check retries within minutes
while a branch whose remote is unreachable is not polled harder than a working one.

The number of checks running at once is bounded, and each check has a timeout.

It stores the result of the check in the database, and sends notifications to
the notification targets for that branch when new vulnerabilities have appeared.

`osv-scanner` reports one flaw once per database that registers it, so one vulnerability
carries several ids, and it groups those records together.  Such a group yields one
finding, named by the lowest of its ids, with the others kept as aliases.  A
distribution's advisory (Debian's DSA-5417-1) has no aliases but names the CVEs it fixes as
`upstream`; they are kept as its aliases too, so that VEX, CISA's catalog and EPSS find it
by them.

A vulnerability is identified by the package it affects and by the set of ids it is known
by.  Two findings of the same package are the same vulnerability when their id sets
intersect, because a flaw registered in a further database gains an id and the record
chosen to name it can change.  The installed version is not part of that identity either,
so upgrading a dependency to another affected version does not report the vulnerability as
new.  New vulnerabilities are those present in a succeeded check whose ids are all absent
from the previous succeeded check of the same branch.

The first check of a branch establishes the baseline.  It notifies about everything it
finds unless the configuration disables it.

## Software bill of materials

A succeeded check is also answered as a software bill of materials, in CycloneDX 1.6 JSON,
which tools that read SBOMs, Dependency-Track among them, take as it is.

- The component it describes is the repository at the commit checked, with its address,
  its branch, its tags and the check; the tool is the server, with the scanner's version.
- Each package of the inventory is a component, once whatever lockfiles hold it: its
  licences, as one SPDX expression where each reads as one, else by name; its
  package URL, its group (an npm scope, a Maven group, a Packagist vendor), the lockfiles and
  the dependency groups, and the scope `excluded` for a package installed only in the `dev`
  group, built or tested with rather than shipped.  The repository depends on every one;
  the inventory holds no dependency tree to say more.
- Each vulnerability the check reports is listed once per package: its id and aliases, the
  severity and CVSS score and vector, the fix as a recommendation, what CISA and EPSS say of
  its exploitation, and an analysis from what the repository says of it.  A VEX statement
  maps to CycloneDX's states (`not_affected`, `resolved` for fixed, `exploitable` for
  affected, `in_triage` for under investigation), its justification to CycloneDX's where one
  matches; a suppression in `osv-scanner.toml` with no statement is a response of
  `will_not_fix` with its reason, claiming nothing of the vulnerability's reach.

Its serial number is derived from the check, so a check is the same BOM however often it is
asked for.  A check that did not succeed has no inventory, and is answered 409.

With `format=spdx` the same check is an SPDX 2.3 JSON document instead, for the tools that
read only that.  It describes the repository, fetched from its address at the commit
checked (`git+https://host/path@commit`), depending on each package, with a dev-only one as
a development dependency of it; each package carries its purl and the lockfiles it was
found in.  SPDX 2 has no place for an analysis: each vulnerability the repository has not
stated unaffected or fixed is an advisory reference of its package, with its severity, and
the rest is in the CycloneDX form.  Its namespace is derived from the check as the
CycloneDX serial number is, and differs from it.

### Monitored SBOMs

What the server cannot clone, a container image or a vendor's software, is monitored from
its SBOM.  `PUT /v1/vulns/<subject>/<version>/sbom` with the SBOM as the body, CycloneDX or
SPDX 2 in JSON, makes an *SBOM subject*: a repository with no address, named by the
subject, holding a branch named by the version or the environment (`api-image/production`,
`appliance/4.2`).  A subject is at most 100 letters, digits, `.`, `_` and `-`, a version at
most 128 letters, digits and `._/@+-`, each starting with a letter or a digit, and anything
else is refused with 400.  Uploading again under the same names replaces the SBOM; a repository git
clones, or a branch of one, is refused with 409, and anything that is no SBOM of those forms
with 422, saying which (an XML form, SPDX 3, an OpenVEX document).

The subject is then a branch like another, of source `sbom`: checked on its period, its
packages matched by the advisory, article and exploitation watches, its threats triaged,
its targets notified, its checks answered as CycloneDX.  A check writes the SBOM last
uploaded, alone, under the name the scanner recognises its format by (`bom.cdx.json`,
`bom.spdx.json`), and scans that; the scanner matches each package a purl names, the
distributions' among them (`pkg:deb`, `pkg:apk`, `pkg:rpm`), and skips the rest.  The
revision checked is the SHA-256 of the SBOM, and its tag the version the SBOM describes.  The
period leaves a subject with nothing uploaded yet alone, as a machine that has not reported,
and its first upload checks it; one asked for before any upload fails, saying so.

The upload records the format, what the SBOM describes, how many packages it lists and how
many of them a purl names, when, and by whom: the person signed in, or which token.  A
pipeline that builds an image uploads its SBOM with an integration's token held to its
project (see [Integrations](#integrations)).  The request token may not: it reaches every
project, and whoever held it could replace any project's SBOM.  The answer waits for the check as a requested check's does: 200 with the
SBOM recorded and the check, or 202 with the check's id when the wait runs out or a check
of the subject was already under way, which leaves the new SBOM to the next.  A disabled
subject is answered 409, its upload stored all the same.  An SBOM is at most 64 MiB, and a
larger one is refused with 413.

Each of those three answers also carries `project`, the `{slug, name}` of the project holding
the subject, or null for what is in no project.  A subject already held stays in its project
whichever one the request named, so this can differ from what was asked for.  The request
token gets no field: it may upload to any project and reads nothing, so it is told neither a
name nor null.  A name refused with 409 because it is a git repository landed nothing and
carries none.  A failed read of the project leaves the field out and the status as it was.

### Monitored machines

A virtual machine or a server, which the server can neither clone nor pull, reports the
packages installed on it.  The machines page, `/machines`, under *monitor* in the sidebar,
lists the machines the reader sees: each with its project, the operating system it last
reported, its source packages, when it reported and from which host, what its last check
found, which opens that check, and the first characters of its token.  Whoever holds `sbom` on a project, or an admin,
adds a machine from **add machine**, by a name and an environment, `production` unless another
is given, each at most 100 letters, digits, `.`, `_` and `-`, starting with a letter or a
digit.  It is a new branch of an SBOM subject, `<name>/<environment>`, of source `sbom`: it
is checked on its period, matched by every watch and notified as any subject is, and its page
is a branch's.  A name already monitored, whatever its source, is refused with 409, so that no
one makes a machine of what another uploads, and so is a repository git clones.

Adding a machine makes its token, `sbrm_` and 43 characters, kept as a hash with its first
nine characters to tell it apart, and answers it once, in two commands for the machine to run:

```sh
printf 'header = "Authorization: Bearer %s"\n' 'sbrm_…' | curl -fsS -K - 'https://saarbar.example.org/v1/machines/web-01/production/script' | sh
printf 'header = "Authorization: Bearer %s"\n' 'sbrm_…' | curl -fsS -K - 'https://saarbar.example.org/v1/machines/web-01/production/script' | sudo sh -s daily
```

The address is `public.url` when the server has a public listener, and otherwise the one the
request reached, `https` only when it came over TLS or with `X-Forwarded-Proto: https`.  Over
`http` to anything but a loopback address the commands are still given, with a `warning` in
the answer, which the page shows above them: the token would cross the network in clear, and
the daily job would send it so every day.  The token reaches `curl` as its configuration on
its standard input, from the shell's own `printf`, so that no command line holds it, where any
user of the machine reads it with `ps`.

The first command reads the machine's script and runs it, as any user: the script runs its
reporter once, which sends what `/etc/os-release` says, the kernel that runs, by `uname -r`, the
names of its modules, and what dpkg, apk or rpm lists as installed, in plain text, and prints what the server answered, failing when it refused.  It
needs nothing on the machine but `curl` and what a minimal install of a distribution checked
has; an RPM machine also sends rpm's database, compressed with `gzip` where it is installed,
in base64.  The
script runs nothing before its last line is read, so that a download cut short runs nothing.
The second, as root, installs the reporter instead, which holds nothing of the machine's own:

- the reporter, `/usr/local/lib/saarbar/saarbar-<name>-<environment>`, mode 755;
- `curl`'s configuration, the report's address and the token, in
  `/etc/saarbar/saarbar-<name>-<environment>`, which root alone reads;
- the job, in `/etc/cron.daily`, or `/etc/periodic/daily` on Alpine, which opens the
  configuration as root on descriptor 3 and runs the reporter as `nobody` with `su`.

It then runs the job once.  A machine with no user `nobody`, as some container images are, is
refused the daily job, and told to report from its own scheduler.  The job never reads a
script from the server again: what it runs
is what was installed, and the token is the reporter's for the time it runs, never readable by
the machine's other users.  Deleting the three files stops it.  A job an earlier build
installed, which read the script every day and ran it as root, is replaced so the first time
it runs.  The page shows both commands, waits for the machine's report and says what its
check found.  **new command** on a machine's row makes another token and answers it the same
way, and the one before stops at once, in a job installed with it too: the new daily command
installs it again.  Removing a machine is deleting its branch, for whoever
holds `branches`, which stops its token.  Making a machine and making it a new token are in
the audit log, kind `machines`.

`GET /v1/machines/<name>/<environment>/script` and `POST …/report` are let in by the
machine's token alone, on either listener, compared by its hash: no other credential opens
them, and an unknown machine and a wrong token are both answered 401, so that a caller learns
nothing of which machines exist.  The script is served with `curl`'s configuration written in,
the token with it, every value quoted for `curl` and then for the shell, under
`Cache-Control: no-store`.  The report, at most 64 MiB, is read
for:

- the distribution, by `ID` and `VERSION_ID`: Debian, Ubuntu, Alpine, Wolfi, Chainguard,
  Rocky Linux, AlmaLinux, Red Hat Enterprise Linux, CentOS or openSUSE Leap.  Any other, a
  derivative such as Linux Mint included, and a release that names no version, as Debian
  testing, is refused with 422 saying so, since the advisories are kept by distribution and
  release.  SUSE Linux Enterprise is refused too: the scanner names its packages' ecosystem
  in a form none of SUSE's advisories match.  CentOS is the one derivative checked: OSV keeps
  no advisories of its own for it, and its packages are those of Red Hat Enterprise Linux of
  the same major release, whose advisories it is matched against.  The SBOM says so in a
  `saarbar:matched-as` property, and so does the answer the script prints;
- its packages: dpkg's, a package removed with its configuration kept left out, apk's, or
  rpm's, a key rpm imported left out;
- for an RPM distribution, rpm's database, sent from where rpm keeps it,
  `/var/lib/rpm/rpmdb.sqlite`, `Packages` or `Packages.db`, or the same in
  `/usr/lib/sysimage/rpm`, any other path refused, at most 1 GiB once unpacked.  The scanner
  matches no `pkg:rpm` package an SBOM names, but reads rpm's database in an image as it does
  any distribution's: the server keeps the database, compressed, with the SBOM written from
  the same report, and scans the machine from a one-layer image of it and of its os-release,
  `ID=rhel` for CentOS.  An SBOM uploaded in the report's place since is scanned as any.  An
  RPM machine whose report holds no database is refused with 422;
- each source package once, at its source version, with the binary packages built from it,
  since the distributions' advisories name the source: `libssl3` and `openssl` are
  `pkg:deb/debian/openssl@3.0.11-1~deb12u2?distro=debian-12`.  Debian's release is its major
  version, Alpine's its major and minor, Ubuntu's and openSUSE's as they are, the RPM
  distributions' their major version, which is how the scanner reads them.  Wolfi and
  Chainguard are rolling, and their purls name no release.  An rpm version's epoch is the
  purl's `epoch` qualifier.

The server writes that as a CycloneDX 1.6 SBOM describing the operating system, with the
machine's host name, and the digest of rpm's database it was sent with, records it as the
subject's SBOM, uploaded by `machine <hostname>`, and checks it, waiting as an upload does.  The SBOM holds no time, so a machine reporting the
same packages writes the same SBOM, which its checks record as the same revision.  The answer
is an upload's; asked with `Accept: text/plain`, as the script asks, it is what the script
prints: how many packages of which system, what the check found by severity, the kernels left
out, whether a reboot is due, and the machine's page.

`GET /v1/machines` lists the machines the caller sees, with what each last reported, its
`kernel`, its token's first characters and its last check.  `POST /v1/machines` with `{"name",
"environment", "project"}` makes one, the project chosen as for a new SBOM subject, and
answers 201 with `made`, the machine, the token, `command`, `daily_command` and `script_url`,
and `warning` when the commands would send the token over `http`, beside the project it
landed in.  `POST /v1/machines/<name>/<environment>/token` makes it a
new token, for whoever holds `sbom` on its project, and answers the same `made`; a subject
that is no machine is answered 404.

### The kernel

The Linux kernel an SBOM lists, a machine's or an uploaded one, is left out of the scan when it
is Ubuntu's or Debian's.  Both record each flaw of the kernel as an advisory of its own,
thousands for one version, and Ubuntu's take half a megabyte each: the scanner reads them all
at once, and the check of one machine took several gigabytes.  The server reads them itself
instead, apart from the checks, as said below.  The last kernel, once the
machine is rebooted, has the fixes released so far, and many flaws have none yet.  The kernels are
the source packages `linux`, `linux-<version>` and `linux-<flavour>`, `linux-aws-6.8` for one;
`linux-firmware` and `linux-base` are none, and are scanned.  The kernels of the RPM
distributions have about a hundred small advisories, and are scanned as any package.  The
scanner itself leaves the kernel out of a container image, which runs its host's.

The kernels left out are in the check's inventory, so that a search finds them and an article
is matched against them.  The advisory watch leaves them out as a check does.  Nothing found on
the kernel is then not a kernel with nothing to fix, and whoever reads the check is told: the
branch's page says it above the findings, the machines page beside the counts, and the script
prints it.  `GET /v1/vulns/<repository>/<branch>/checks/<id>`, `GET /v1/machines` and the MCP
tools answer the kernels under `kernels_not_scanned`, each with its `ecosystem`, `package` and
`version`.  The field is absent when there is none, and for a check made before the kernel was
left out.

Of the kernel's flaws, those known to be exploited are looked up all the same, some forty of
the thousands: the ones CISA's catalog, which the [exploitation watch](#exploitation-watch) keeps,
lists for the Linux or the Android kernel.  The distribution's advisory of each,
`UBUNTU-CVE-…` or `DEBIAN-CVE-…`, is read by itself from OSV, or from `advisories.osv_api`, and
matched against every kernel installed as the advisory watch matches any.  What it finds is a
finding as any other, counted, notified and suppressed alike.  A flaw the catalog adds later
is found at the next check.  Every kernel installed is matched, not only the one that runs: an
old one kept to start from is reported until it is removed.  An advisory that cannot be read,
asked twice, fails the check, since the findings it leaves out would be taken for fixed ones.
`exploited_kernel_flaws_checked` says how many were looked up, and the pages and the script say
it too; with `exploitation.disabled`, or before the catalog is first read, it is 0 and none is.

All the kernel's flaws are read apart from the checks, which neither wait for that nor fail with
it, for a machine and for an uploaded SBOM alike.  Within a minute of the check, then every day,
the server asks OSV, or `advisories.osv_api`, which advisories match each version of a kernel the
last check left out, by id, and reads those it does not keep or that were modified since, ten at a
time.  Of each it keeps the severity and the versions that fix it, by the distribution's release
and the kernel's package, so that neither another version nor another machine reads them again.  A
reading stopped by a restart goes on from the advisories kept.  One that fails does too, five
minutes later, each request having been made four times; what the last one counted stands
meanwhile.  A kernel no enabled branch has had for thirty days is deleted.  A first reading of
Ubuntu's downloads several gigabytes, once for all the machines of a release, which the dialog
that adds a machine warns of, as do the branch's page and the script until it is over.  With
`advisories.disabled` nothing is read, and the pages and the script say *kernel not scanned* and
name the kernels.

What is read is counted and not listed: how many flaws a later version fixes and how many nothing
fixes yet, by severity, for each kernel installed.  They are no findings: no count of the check
holds them, no target is notified of them, and those known to be exploited are looked up as
findings all the same.  The branch's page shows them above the findings, the machines page and
the script's answer their totals, and the check's result, `GET /v1/machines` and the MCP tools
answer them under `kernel_flaws`: for each kernel its `flaws`, how many were `read`, `fixable`
and `unfixed` by severity, `read_at`, absent until a first reading is over, and `error` when the
last one failed.  They say what is known now, whichever check is read.

A machine keeps running the kernel it started with until it is rebooted, whatever has been
installed since.  Its report says which one that is, and on Debian and Ubuntu the server
compares it with the kernels installed, the packages `linux-image-<release>`: **a reboot is
due** when the newest of them, by its version, is newer than the one that runs.  The script's
answer, the machines page and the machine's own page say so, as of the last report, and
`GET /v1/machines` answers under `kernel` the release `running`, the `newest_installed` and
`reboot_due`.  It is a warning on the page alone: no target is notified of it.  Nothing is said
where it cannot be told: `newest_installed` is absent on another distribution, and where the
kernel that runs is no package installed, as in a container or with one built by hand; and
`kernel` is absent for a machine whose reporter was installed before it sent its kernel, until
its daily command is run again.  A kernel upgraded under the same release is not told apart,
nor is a newer kernel the distribution offers and the machine has not installed.

Much of the kernel is in modules, loaded as they are needed, and a flaw of one that is not loaded
is not in the kernel that runs.  The report names, for that kernel, the modules loaded, from
`/proc/modules`; those it can load and those built in it, from `modules.dep` and
`modules.builtin` in `/lib/modules/<release>`; and those `modprobe --showconfig` gives an
`install` line running `/bin/false` or `/bin/true`, which are never loaded.  No other line of
modprobe's configuration is sent, since an `install` line may hold any command.  `nobody` may
read all of it.  The machine's page lists the modules loaded and blocked, under *SBOM & VEX*,
and `GET /v1/machines` answers them under `modules`.

Each flaw known to be exploited that is in a module says which, and how that module stood at the
last report, whichever check is read:

- `loaded`: in the kernel that runs, even if it was blocked since;
- `builtin`: part of that kernel, which nothing unloads or blocks;
- `loadable`, *not loaded, but can be*: the kernel loads many modules by itself, as a program of
  any user asks for what they do.  A `blacklist` line stops it for some and not for others, and
  is not taken for a block.  The page gives the `install` lines that block these modules;
- `blocked`: not loaded, and never to be.  Root can still load it by hand;
- `not_installed`: the kernel that runs has no such module.

The check's result and the MCP tools answer them under `kernel_modules`, each with its
`advisory`, `module` and `status`.  It is information: whatever the status, the flaw stays a
finding, counted and notified, since the kernel installed has it still.  A VEX statement is what
suppresses one.  No advisory names the module: `internal/kernel/modules.go` does, by CVE, for the
seventeen exploited flaws that are in one.  Nothing is said of the others, which are in the
kernel's own code, of one the catalog lists since, of the thousands of flaws only counted, nor
where the machine cannot say what its kernel loads, as in a container.  `modules` and
`kernel_modules` are absent for a machine whose reporter was installed before it sent them,
until its daily command is run again.

### Reading an SBOM

The SBOM page, `/dashboard/<repository>/<branch>/sbom`, shows what an SBOM holds: for an
SBOM subject the one uploaded, and with `?check=<id>` the one of a succeeded check, its
latest succeeded check's by default for a branch of a repository.  The branch's page leads to
it from its band, from its SBOM tab, and from each succeeded check, beside the SBOM's
download.  It reads it in five parts:

- what it describes, its format and version, when and by what it was made, how many
  components it lists and how many a purl names, and what the check found, by severity;
- its dependencies as rings around what it describes, a component to an arc as wide as what
  is drawn under it, coloured by the gravest vulnerability the check found in it or under
  it.  Each component is drawn once, under its nearest dependant, what it describes counting
  as one only for what nothing else needs, since generators make it depend on every
  package; what the graph does not reach is drawn by ecosystem, outside it.  An SBOM that
  records no graph, as a check's own, is drawn by ecosystem.  The files an image's SBOM lists
  are not drawn;
- its components, the vulnerable first, each unfolding into its type, purl, supplier, scope,
  licences, the component it is listed within, what it depends on, its hashes and what was
  found in it;
- the vulnerabilities the check found, each on the component it matched, by purl or else by
  name and version, and those the SBOM states, with its analysis of each;
- how many components carry each licence, type and ecosystem, files counted among the types
  alone.

`GET /v1/vulns/<repository>/<branch>/sbom/contents` and
`GET /v1/vulns/<repository>/<branch>/checks/<id>/sbom/contents` answer what the page draws:
CycloneDX and SPDX 2 read into one shape, the check's findings joined to the components.  A
check that did not succeed is answered 409, and so is the uploaded SBOM of a branch of a
repository, which has none.

### What changed

`GET /v1/vulns/<repository>/<branch>/checks/<id>/changes` compares a succeeded check with
the last succeeded check of the revision before it: the previous upload of an SBOM
subject, the previous commit checked of a branch.  `since=<id>` names another check of the
branch to compare with instead.  The answer gives both checks, the packages added, removed
and installed at other versions (by ecosystem and name, whatever lockfiles hold them, each
with its versions before and after), and the active vulnerabilities that appeared and that
went, one vulnerability being the same under any of its ids in the same package.  A check
with no revision before it is answered 404, and one that did not succeed 409.  An SBOM
upload's answer carries the same comparison as `changes`, and the dashboard shows it above
a check's findings, and nothing for a check with no revision before it.

A VEX document, OpenVEX or CSAF, may be uploaded beside the SBOM, `PUT /v1/vulns/<subject>/<version>/vex`,
for the statements a vendor or the subject's owner publishes apart from it.  It replaces
the one before, stays when a new SBOM is uploaded, and is applied by every check as a
checkout's VEX is, read as `uploaded.vex.json`: the findings it suppresses say so.  It
is read when uploaded, and one that is neither form is refused with 422; a subject
without its SBOM yet is answered 404, and a repository's branch, whose VEX lives in its
checkout, 409.  The upload records how many statements it makes, when and by whom, and is
answered as an SBOM's is, with the check.  Uploading it or removing it, `DELETE`, takes the
server's token or the `sbom` permission on the subject's project, and removing it checks the
subject without it.  The request token may not upload it either.

## Suppressed vulnerabilities

A checkout may carry its own `osv-scanner.toml` files, naming vulnerabilities it has
already been decided not to act on.  An entry names the vulnerability; the reason and the
date the decision holds until are both optional, and a decision recorded without a date
holds indefinitely.  The server reads every such file in the checkout and applies it to
the findings of the lockfiles beneath it, so one at the root covers the whole checkout.
Only a regular file of 1 MiB at most is read: a link is not followed, since it could point
anywhere on the server's machine, and a larger file fails the check, naming it.
Both the vulnerabilities a file names and the packages it ignores outright are honoured,
and a vulnerability is matched by any of the ids it is known by.

A suppressed finding is recorded like any other, with the reason and the date, and is
counted as suppressed rather than at its severity: the severities are what the branch is
answerable for.  A suppression whose date has passed no longer holds, and the finding is
active again while keeping the reason and the date, which is how it is told from one that
was never suppressed.

A suppressed finding does not notify, on a branch's first check either, and a check whose
findings are all suppressed reports nothing.  One whose suppression has lapsed does notify,
and says so.

A checkout may also carry VEX documents in the OpenVEX format, its team's statements about
its product: `openvex.json`, `vex.json`, a file ending in `.openvex.json`, or any JSON file in
a `.vex` directory, outside `.git`, `node_modules` and `vendor`, whose documents speak for the
dependencies holding them.  As with `osv-scanner.toml`, only a regular file is read, a link is
not followed, and a document over 64 MiB fails the check.  A statement names a vulnerability by an id or its aliases, the
products it is about by purl, and a status.  It applies to a finding of a package it names,
at the version it names if it names one, under any id the finding is known by: a product
with subcomponents is the repository's, and its subcomponents are the packages; a product
that is no package (no purl, or the purl of an image, a repository or anything generic),
and a statement naming no product, are about the repository and cover every package.  A
distribution's package is named as SBOMs name it (`pkg:deb/debian/openssl@1.1.1k-1`); the
purl of a package of an ecosystem the server does not know covers none.  Of several
statements about one finding, the most recent holds.

VEX may also come as CSAF 2.0, the form vendors publish it in: a JSON document whose
`document.category` is `csaf_vex`, read wherever an OpenVEX one is (`*.csaf.json`,
`*.vex.json`, a JSON file under `.vex/`, or uploaded beside an SBOM), told apart by its
content.  Its product tree names packages by purl, through its branches, its full product
names, and its relationships, a component part of a product being named by the
component's purl; a product with no purl names no package, and covers none.  Its status
groups map to the statuses: `known_not_affected` to not affected, `fixed` and `first_fixed`
to fixed, `known_affected`, `first_affected` and `last_affected` to affected,
`under_investigation` to under investigation.  The flags (`vulnerable_code_not_in_execute_path`
…), impact details and remediations of a product are its statement's note, and the
document's current release date its time.

Every statement records its issuer: an OpenVEX document's `author`, a CSAF document's
publisher, a CycloneDX document's supplier, manufacturer or first author.  `vex.issuers`
names the issuers taken at their word, compared without case.  A statement from the
repository's own checkout suppresses a finding only when its issuer is one of them, so that
with none named it suppresses nothing: a pull request could otherwise carry the statement
that hides the vulnerability it adds.  `vex.untrusted_repository: false` takes the checkout's
statements as its team's word on its own product instead, whoever they name.  An SBOM
subject's documents, uploaded by someone holding `sbom` on its project, suppress whoever
issued them while `vex.issuers` is unset, and only the listed issuers' once it is set.  A statement from another issuer is recorded on the finding with its
issuer, marked unauthoritative, shown, and suppresses nothing; it is used only when no
authoritative statement names the finding.  Two authoritative statements about one finding
that disagree, one suppressing it and the other not, are not settled by their dates: the
most recent is recorded with the other as its contradiction, the finding stays active, and
the threat lists the disagreement.  Neither an unauthoritative nor a contradicted statement
makes a threat's maturity OK, or the CycloneDX export state `not_affected`: it exports the
first with no state and the second `in_triage`.

A distribution's advisory bundles several CVEs, all among the finding's ids (DLA-3942-1
fixes six in openssl).  A statement about one of them says nothing of the others, so it
does not apply to the finding: a statement naming the advisory itself does, or statements
about every CVE it bundles, all of them `not_affected` or `fixed`, which suppress it with
the most recent's reason.  Short of that, a statement that one of them is `affected` or
`under_investigation` is recorded on the finding, and none otherwise.  A CVE is named by
itself or by a distribution's record of it (`DEBIAN-CVE-2024-5535`).

VEX may also come in CycloneDX's form: a CycloneDX document's analysis of each of its
vulnerabilities, read from `vex.cdx.json`, a file ending in `.vex.cdx.json`, a `.cdx.json`
file in a `.vex` directory, and `bom.cdx.json` at the root of the checkout, the repository's
own SBOM.  Other CycloneDX files are left alone, being a test's or an example's as often as
the repository's.  The states map to the statuses: `not_affected` and `false_positive` to
not affected, `resolved` and `resolved_with_pedigree` to fixed, `exploitable` to affected,
`in_triage` to under investigation; a vulnerability listed with no analysis states nothing.
An affected component is named by its `bom-ref`, which leads to its purl; the document's
own component covers every package, and a component without a purl none.  An SBOM subject's
uploaded CycloneDX SBOM is scanned as `bom.cdx.json`, so what it states of its
vulnerabilities applies to its findings.

A `not_affected` or `fixed` statement suppresses the finding as the configuration does,
with no end date and the justification and impact statement as the reason, unless the
configuration suppresses it already.  Every status is recorded with the finding, with what
the statement says to explain itself and the document it came from.  An `affected` or
`under_investigation` statement about a finding the configuration suppresses contradicts it:
the finding stays suppressed, and the dashboard shows the contradiction rather than settling
it.  A document that cannot be read fails the check, as a broken configuration does.

The dashboards show the number suppressed beside the severities, mark a suppressed
finding with its reason and date, and can hide them.

To perform the check of a repository's branch, the server performs a shallow checkout
of the branch (cloning the repository first if need be), then runs `osv-scanner` on
that checkout.  The branch is fetched by its ref, `refs/heads/<name>`, so that a tag of the
same name on the remote is never checked in its place; a name that is a full ref already, as
`refs/pull/<n>/head` or `HEAD`, is fetched as it is.

It also names the tags the remote points at the scanned commit, reading them from the
remote's refs rather than fetching them, which would pull the history they point into.
Those tags are recorded with the check and shown after the commit, so a check reports the
tags that stood when it ran.

`osv-scanner` is run with option `--format json`, and exits 1 when it finds
vulnerabilities.  It is also given a configuration holding no suppressions, which
overrides the one it would otherwise find beside a lockfile and apply without saying so.
That discovery reaches only the lockfiles in the same directory as the file, so a
configuration at the root of a checkout covers some of its lockfiles and not others.  The
server applies the suppressions itself instead.  Its markdown output is a presentation
format: it carries no CVSS vector, no source lockfile and no reliable fixed version, and
its columns change between releases.

It exits 128 when it finds nothing to scan, which fails the check: a monitored repository
is expected to declare its dependencies.  It exits the same way when the lockfiles it read
list no package, as an iOS app's `Package.resolved` does when the app pulls no Swift
package, and names each file on its standard error ("Scanned … file and found 0
packages").  A branch whose lockfiles all list nothing is checked clean, with no package,
and its first dependency added is found by the next check.  An uploaded SBOM in which the
scanner finds no package still fails, since what it lacks is the package URLs to match.

The raw output is stored alongside the parsed findings so a check can be reprocessed.  The
scanner version is recorded with each check, as the result depends on it.

## Future

The following are wanted and not implemented.  What each leaves undecided is stated with
it.

### Comparing a branch against another reference

The branch dashboard is to carry a selection box naming another branch, commit or tag of
the same repository.  Validating it shows a summary comparing the two sets of
vulnerabilities, in the shape of the per-severity table.

Undecided: whether that summary appears in a popup or on its own page.

The dashboard compares a check only against the previous check of the same branch, so it
answers what changed on that branch and never how one branch stands against another,
which is the question a fix branch exists to answer.

A check exists per monitored branch, so a tag or a commit that no interval covered has
none.  Either the selection is restricted to references that have been checked, or
choosing one runs a check.
