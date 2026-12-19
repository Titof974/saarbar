# Threats and intelligence

How Saarbar gathers every vulnerability affecting a branch, whatever told of it, ranks the evidence, and answers questions about it.

## Threats

`/threats` on the dashboard lists every vulnerability affecting a branch, one row each,
whatever told of it: the checks, the advisory watch, the articles a model read.  Evidence
sharing an id (a CVE, a GHSA, an OSV id) is one threat, so an article's CVE and the advisory
a database publishes for it later are one row.  Each says whether a vulnerability database
records it (**confirmed**) or only articles report it (**unconfirmed**), its severity and
exploitation, the branches and packages it concerns, and the advisories and articles that
tell of it, with the number of distinct sources.  The threats no branch is affected by any
more are hidden until asked for.  `GET /v1/threats` answers the same.  **export CSV** saves
the rows the filters leave shown as a spreadsheet, one threat a line.

Each threat's name opens its page, `/threats/<id>` by any of its names: its summary,
severity, confirmation, quality and exploitation; on each branch its impact and maturity
with the rule behind them, the packages with their fixed versions, VEX statements and
evidence, and the triage; every advisory and article telling of it, each article with its
quality and lineage; the components of its quality score; the history of its maturity on
each branch; and what each notification target was told of it.  `GET /v1/threats/<id>`
answers the same.

Under **triage**, a branch's line records a decision, always with a reason:

- **dismiss** a threat that does not apply there, optionally until a day;
- mark it a **false positive**, the match itself wrong, which also counts against the
  source that reported it;
- **confirm** one that does apply;
- **override** its maturity (and, if need be, its impact) against what the rules derive;
- record that it is **exploited**, which marks it so without changing its maturity;
- **reopen** to take a decision back.

A dismissal, a false positive or an override reaches this branch, every branch of the
repository, or every branch of the project, as chosen.  The decision says who made it and when, and
the earlier ones are kept beneath it.  A dismissed threat is not notified on that branch
again, unless CISA lists it as exploited, in which case the message says who dismissed it
and why; it is hidden with the past.  A dismissal is not a suppression: the check still
counts the vulnerability, which `osv-scanner.toml` in the repository alone changes.
`POST /v1/threats/triage` records the same.

A threat's page also takes **internal notes**: the team's discussion, attributed and dated,
which change no score, maturity or notification.  **Follow** a threat from its page, and
opening it marks it read; the threats page filters on what is unread and what you follow.

The evidence is gathered rather than repeated in the notifications too.  A second article
reporting a CVE already reported for the same package is kept as evidence and notifies no
one, and the advisory or check that confirms an article's report says which article reported
it first.

### Source families

A story often reaches the feeds many times: the disclosure, then outlets reposting or
quoting it.  Such articles form a source family and count once, so a threat says how many
independent lineages tell of it, not only how many articles.  Articles join one on explicit
signals: one links to the other, their texts are near copies, even with a headline or a
credit added (a fingerprint and a sketch of their prose are kept, not the text), an outlet
repeats itself, or, with embeddings, their accounts are
near identical.  Two write-ups of the same CVE are two lineages.  `GET /v1/articles` gives
each article's family and the signals that put it there.

### Quality

Each threat, article and source gets a quality score, 0–100, in bands (poor, limited, good,
strong), as an ordinal indicator rather than a probability.  An article scores by what it
gives (identifiers, versions, a fix, the sources it cites); a source by its record (how often
a database confirmed what it reported, how often it was dismissed); a threat by its
independent lineages, the best of its sources, how precisely it matches the installed
versions, and its contradictions, which are shown as they are.  The tooltip on a score
lists its components; `GET /v1/sources` lists the sources.

### Maturity and impact

On each branch a threat also carries its **impact** (affected, potentially affected, not
affected, unknown) and its **maturity**: OK when something affirmatively rules it out (a
dismissal, a VEX statement, the version no longer installed), LOW when only the package
matches, MEDIUM at a version-level match not yet strong, HIGH when a database's record
matches an installed version on good evidence, or an analyst confirmed it.  A distribution's
package matched by an upstream range stays potentially affected, a backported fix being
possible.  Every change is kept with its rule and evidence: `GET /v1/threats/history`.

## Known exploited vulnerabilities

A vulnerability's severity says how bad an exploitation would be, not whether anyone
exploits it.  Every 6 hours by default, the server reads two sources that say that much:

- CISA's [catalog of known exploited vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
  (KEV), the vulnerabilities seen exploited in the wild, some in ransomware;
- FIRST's [EPSS](https://www.first.org/epss/), the probability of a CVE being exploited in the
  next 30 days, and its percentile among every scored CVE.

Both are keyed by CVE, and joined to a finding, an advisory match or an article by any CVE
it is known by.  They change no severity and no count: they decide what is read first.

- A notification lists what CISA lists first, marked `[known exploited]`, then the most
  severe, then the likeliest to be exploited by EPSS; its subject starts with
  `known exploited` when anything in it is.  Each line says what is known, such as
  `CISA lists CVE-2021-44228 as exploited since 2021-12-10, in ransomware too; EPSS 99.9%,
  100th percentile`.
- When CISA lists a vulnerability a branch installs already, its targets are told in a
  message of its own, `known exploited, CVE-…`.  What a branch installs is what its last
  check reports and does not suppress, and what the advisory and article watches matched
  since.  A target hears of a CVE once, whatever message told it.  On its first reading, a
  catalog that lists vulnerabilities the branches already install sends that message about
  them.
- The dashboards mark what CISA lists `exploited`, with what is known in its tooltip, and
  show the EPSS beside the advisory.  The API answers both in an `exploitation` field.

`exploitation` in the configuration sets the period, disables the watch, or names mirrors.
The two feeds appear among the advisory watch's on `/advisories`.  The day's scores are
about 395,000 CVEs: they take some 15 MB of the database and a second to store.  The server
needs to reach `www.cisa.gov` and `epss.empiricalsecurity.com`.

## Advisory watch

Between checks, the server reads the OSV feeds of the ecosystems the branches install, every
15 minutes by default, and matches each advisory published or modified since against the
packages each branch's last check found.  An affected branch is notified at once rather
than at its next check, which then does not notify about it again.  `advisories` in the
configuration sets the period or disables the watch.

`/advisories` on the dashboard lists the matches and how far each feed has been read; a
feed whose last reading failed says why.  `GET /v1/advisories` answers the same.  A feed is
read once a check has recorded packages of its ecosystem, and its first reading starts at the
most recent advisory, so the watch reports nothing until something is published after it
started.  It needs to reach `osv-vulnerabilities.storage.googleapis.com` and `api.osv.dev`.

## Article watch

A vulnerability is written about before a database records it.  The server reads security
feeds (RSS or Atom), has a model read each new article that names a package some branch
installs, and notifies the branches installing an affected version.  These matches are **unconfirmed**: the message says so, and names the
article and the model that read it.  `/articles` on the dashboard lists them with the
articles read, counted in its heading; `GET /v1/articles` answers the same, the count as
`total`.  An admin's **read** button beside a
pending or failed article has the model read it at once, rather than at the next reading,
`POST /v1/articles/{id}/read` by the API.

An article goes on being matched after it is read.  Each check matches what it found
installed against the articles already read, without asking the model anything: a package
added or changed after its article was read is reported then, marked **historical
intelligence** on the page and in the message, with the date the article was published and
the date it was found.  A match whose package was removed or upgraded out of the range is
kept as history, no longer current, and no longer notified.  A reconciliation, as the
server starts and then every day, finds what a failed matching missed; the first one after
an upgrade records the history the articles hold without notifying it.  The **settings**
page, under *historical intelligence*, turns it off, keeps its matches quiet, sets how often
it reconciles, and has it reconcile now; `articles.retrospective` in `config.example.yaml`
applies until the page saves.

**weekly report**, `/reports/weekly`, sums up a week of articles, Monday to Monday in UTC:
how many were seen and read against the week before, the packages they reported that your
branches install, the vulnerabilities the most independent sources reported, the packages
most named, and what each source gave.  The arrows move from week to week;
`GET /v1/reports/weekly?week=2026-W49` answers the same.  With `articles.public_report:
true` in the configuration, anyone may read the report without signing in, without the
counts and what reached your branches; **as anyone sees it** shows you that version.

What the model read can be taken by another server or tool instead of read again by its
own model.  `GET /v1/feed/articles` gives the articles read, in the order they were read, a
page at a time: ask again with `?after=` the `next` it answered.  Give the other side an
integration's token accepted on that route alone:

```yaml
auth:
  integrations:
    - name: follower
      token_file: /run/secrets/follower-token
      routes: ["GET /v1/feed/articles"]
```

A server that reads articles only to share them has no branches to name a package, so it
leaves the prefilter off.

The same vulnerabilities come as OSV records, for osv-scanner and the tools that read OSV:
`GET /v1/feed/osv/all.zip`, `GET /v1/feed/osv/npm/all.zip` for one ecosystem, or
`GET /v1/feed/osv/CVE-2026-10007` for one.  Their ids begin `SAARBAR-` and each says it is
unconfirmed, since a model read it in prose.  An integration reading them names those routes.
`GET /v1/feed/atom` gives the 50 most recently found to a feed reader.  With
`articles.public_report: true`, the Atom feed and the OSV records open to anyone, as the
report does, and give a visitor what was read up to five minutes before.

To have one server read the articles for several, add it to each of the others as an
**engine**, on the **settings** page under *the article watch*: a name, its address, and the
token of its integration.  An engine is checked when added.  A server takes what each of its
engines read at every reading, beside what its own model reads from its sources, matches it
to its own branches and notifies as if it had read it.  An engine added notifies only of
what it saw in the last seven days, so that you are not told its whole history.  To read
with engines alone, pause or remove the sources.

The model is the one the **settings** page gives *reading articles*: an Ollama on this
machine, nothing leaving it, a model an OpenAI-compatible server runs, or Claude.  See
[Models](models.md).  Until one is set, the articles wait, pending.

The model is given the article and nothing else.  It reads every article, and keeps every
vulnerability reported, in a package or not: a flaw in an appliance, an operating system or
a hosted service is in the library and the weekly report, marked **product**, though no
branch can be matched to it.  Only packages are matched to your branches.  `prefilter: true`
has the model read only the articles that name an installed package, which keeps a source
of fifty articles a day to a few readings, and the library to what you install.

When the instructions the model is given change, an admin has the articles of the last days
read again, so that the library holds what the earlier instructions left out:

```sh
curl -H "$auth" -X POST -d '{"days": 30}' $SAARBAR_URL/v1/articles/reread
```

They are read within the budget over the next readings.  Some sites refuse to serve their pages to the
server; the summary their feed carries is read instead.

The sources are kept on the **settings** page, under *the article watch*, by the admins:
adding one reads its feed once and refuses an address that answers no feed, or one of the
server's own network, which the watch never reads; a source can be
paused, given another address, or removed, which keeps the articles read from it and its
record.  Each shows when it was last read, how many items its feed held, or why it failed.
A source's name keys its record, so it is fixed once added.  The same section sets how often
the sources are read, the prefilter, and a bound on what the model reads per reading,
keeping a burst of news from holding the GPU for hours.  A change applies from the next
reading, and a source added or resumed is read at once, without a restart.

Its **cleanup** keeps the library within bounds: the articles older than a number of days,
the oldest past a number of articles, and the oldest past a size in megabytes are taken away
after each reading.  An empty bound is none.  An article still to be read, matched to one of
your branches, found by a research campaign, or seen in the last week always stays, and one
taken away is not read again when its feed still lists it.  **Clean up now** applies the
saved bounds at once and gives the room back to the disk.

A server started with an `articles` section in its configuration takes it into the settings
once, the first time it names a source; from then on the settings page rules, and where the
section later differs the log and the page say so:

```yaml
articles:
  period: 30m
  sources:
    - {name: oss-security, url: "https://seclists.org/rss/oss-sec.rss"}
  budget:
    articles_per_cycle: 20       # articles per reading of the sources
    tokens_per_cycle: 400000     # tokens read and written, as the model server counts them
```

The same, by the API, for an admin:

```bash
SAARBAR_URL=http://localhost:8080                       # the server's address
auth="Authorization: Bearer $SAARBAR_TOKEN"             # a personal token, or the main one
curl -H "$auth" $SAARBAR_URL/v1/settings/articles
curl -H "$auth" -X POST -d '{"name": "oss-security", "url": "https://seclists.org/rss/oss-sec.rss"}' $SAARBAR_URL/v1/settings/articles/sources
curl -H "$auth" -X PATCH -d '{"paused": true}' $SAARBAR_URL/v1/settings/articles/sources/oss-security
curl -H "$auth" -X PATCH -d '{"template": "osv"}' $SAARBAR_URL/v1/settings/articles/sources/debian
curl -H "$auth" $SAARBAR_URL/v1/settings/articles/sources/export > sources.json
curl -H "$auth" -X POST --data-binary @sources.json $SAARBAR_URL/v1/settings/articles/sources/import
curl -H "$auth" -X PUT -d '{"period": "1h", "prefilter": true, "budget_articles": 20, "rate_per_minute": 15}' $SAARBAR_URL/v1/settings/articles
```

A source is read by the model or by a template.  A template reads the advisory's own record,
OSV, CSAF, a CVE record or Microsoft's API, rather than its prose: no model is asked, no token
spent, and the budget does not bound it.  The settings page lists the sources a template
reads apart from those the model reads, and each source's menu changes what reads it.  The
templates are `osv` (Debian's DSA and DLA, GitHub's GHSA), `cve` (the CVE program's list,
cvefeed), `msrc` (Microsoft's update guide), `redhat-csaf`, `cisa-csaf` (CISA's ICS
advisories), `ubuntu-usn` and `gentoo-glsa`.  **Take sources from the catalog** offers the
sources this binary carries, some seventy, advisory feeds marked with their template; **export
the sources** saves a file that **import a file** takes on another server.

Past a bound, the remaining articles wait, pending, for the next reading, read from their
page if the feed has moved on; nothing is dropped.  `saarbar_llm_tokens_total` and
`saarbar_llm_budget_exhaustions_total` show what the budget does, and each reading records
its tokens and the model that answered.

A provider that answers `429 Too Many Requests`, as OpenRouter's free models do past a few
requests a minute, costs an article none of its three attempts: it stays pending, the
others are read, and the watch waits longer before each next request, giving up for that
reading after five refusals.  The settings
page's "requests to the model a minute", `rate_per_minute` by the API, spaces the requests
out to stay under it: 15 sends one every four seconds.  It is kept in the settings only,
not in `config.yaml`.

### Measuring the intelligence

`testdata/evaluation` is a versioned, labeled corpus: whether installed versions are
affected (each ecosystem's ordering, backports, VEX, the maturity rules), which articles tell
one story, and what questions retrieve.  `go test ./internal/evaluation -v` measures the
server against it and prints the report: the precision of confirmed impacts and the recall of
the affected high and critical cases (targets 95% and 90%), the pairwise precision and recall
of the source families, recall@5, precision@5 and MRR of the retrieval, each with the corpus
version.  It fails below the targets, on any labeled false alert, and below the floors the
current version measured.  Its README says who labels it, how, and when it is refreshed.

### Measuring the extraction

`testdata/extraction/corpus.json` is a labeled set of real articles: for each, its address
and what a careful reader takes from it under the model's own rules (whether it reports a
vulnerability in a registry package, the ids, the packages and their fixes).  It holds no
article text, which is its publishers': running it fetches the pages into a cache,
`~/Library/Caches/saarbar/corpus` on a Mac, or `SAARBAR_CORPUS_CACHE`.  The text is the page's,
where the watch reads a feed's own text when it carries enough of it, so a model may see a
little more or less than it did in production.

`SAARBAR_CORPUS` names the extractor to measure, set up by the variables the live tests
read:

```sh
SAARBAR_CORPUS=openai SAARBAR_OPENAI_URL=http://localhost:8080/v1 \
  SAARBAR_OPENAI_MODEL=<model> SAARBAR_OPENAI_KEY=… \
  go test ./internal/articles -run 'TestCorpus$' -v -count=1
```

It prints, per article, what was found, missed and reported in excess, then the totals:
whether the vulnerability was told right, the recall and precision of the packages, the
fixes given right (an invented fix counts wrong), and the ids found, with the corpus
version, the model and the prompt version.  `SAARBAR_CORPUS=fetch` only fills the cache.
`ollama` and `claude` measure the other kinds; Claude's is billed per article.

The first measurement, on corpus 1 (27 articles, 11 reporting a registry package), of a
quantised `qwen3.8-flash-next` on one GPU, with a low reasoning effort, under prompt
`a5dad8bef144`, took eleven seconds an article:

| vulnerability told right | package recall | package precision | fixes right | ids found |
|---|---|---|---|---|
| 23/27 | 15/16 | 15/27 | 14/14 | 11/11 |

It finds what is affected and never invents a version; what it gets wrong is reporting too
much, mostly runtimes an article names (Node.js, Python) and packages through which a flaw in
a runtime is reached.  Prompts aimed at that excess cut it, but lost packages that were
expected, so the prompt was kept: a missed package goes unnoticed, a false alarm costs a
look.  Two runs of the same prompt differ by up to three packages, so a comparison needs
several runs, or more articles.  `SAARBAR_CORPUS_PAUSE=10s` waits between articles.

Each reading in production records the prompt version it was made under, shown on
`/articles` and served in `GET /v1/articles`: a change to the prompt or the schema is a new
version, and the corpus says whether it reads better.

## Threat graph

**graph** on the dashboard opens on a branch, chosen at the top: the packages it installs
that threats affect, those threats, sized by severity and ringed red when known exploited,
and beside them its affected packages, the exploited first, then the worst: how many
threats each brings, the worst of them and the version to upgrade to.  A package listed
shows its threats; `GET /v1/graph?asset=repository/branch` answers the same.

A branch is drawn as **paths** at first: the branch, its affected packages, their threats
and the upgrades that fix them, in four columns, a package level with its threats and an
upgrade with those it fixes.  Choosing a card lights its whole path and says what it is
beside; the line above names the upgrade that clears the most.  **network** draws every
relationship instead, **flow** the vulnerabilities of every branch by ecosystem, package and
repository, and the choice is kept in the browser.

In the network the layout is live: hover a node to fade all it does not touch, drag it and the rest follows.
Named instead, it draws the graph around a threat, an identifier or any node: its identifiers, the advisories and articles that tell of
it and their sources, the claims the articles make, the packages and versions it affects, the
branches installing them, the impact found there, VEX statements, exploitation and fixes.
Click a node to expand it, a line to see where it came from.  Solid lines are verified (a
database, a scanner, an analyst), dashed ones proposed (a model read it), red ones disputed
or contradicting.  `GET /v1/graph?node=CVE-2024-5535&depth=2` answers the same.

The graph is rebuilt from the records every ten minutes.  It lives in the server's database
unless it is to be kept in a PostgreSQL of yours:

```yaml
graph:
  backend: postgres
  postgres_url_file: /run/secrets/saarbar_graph_url   # postgres://saarbar:…@db:5432/saarbar
```

`SAARBAR_TEST_POSTGRES=postgres://… go test ./internal/graph` runs its tests against one.

## Asking about the threats

**ask** on the dashboard (or beside a threat) answers a question from what the server holds:
the threats, their advisories and articles, what each branch installs and what was found
there, VEX statements, exploitation.  The model the settings give *answering questions*
answers, citing the evidence
as [E1], [E2]… listed under the answer; a sentence citing nothing is marked, and so is a
citation of nothing given.  The answer says where the evidence disagrees and what it does
not settle, and **How it was found** shows the lookups, the graph walked, what was kept and
left out.  Without a model, the evidence alone is answered.  See [Models](models.md).  A question may name a threat by
its identifiers, by a nickname everyone uses (Log4Shell, Heartbleed, regreSSHion, Rapid
Reset…), by the packages it concerns, or a repository to ask what affects it now.

Questions are kept as conversations, listed beside the one open and the same on every
device: each is its asker's alone.  A follow-up such as "which of them is the most likely to
be exploited?" keeps to the conversation: the earlier questions and answers tell the model
what it refers to, and the evidence is found again, so each answer cites only what it was
given.  Choose a citation to see its evidence beside the answer, or as a sheet on a phone;
**evidence** under an answer unfolds all of it, by kind.  ⌘↵ sends a question.  An answer
whose evidence came from a project you no longer see is hidden, its question kept.  A token
keeps no conversation:

```sh
curl -s -H "Authorization: Bearer $SAARBAR_TOKEN" -X POST https://saarbar.example.org/v1/ask \
  -d '{"question": "Is any branch affected by CVE-2024-5535, and what fixes it?"}'
```

The model answers thirty questions an hour unless `ask.requests_per_hour` says otherwise.
That budget is shared, so only someone with a role on a project may ask.
`SAARBAR_OPENAI_MODEL=… SAARBAR_OPENAI_URL=… go test ./internal/rag -run ALiveModel -v` asks a
real model one and checks it cites only the evidence.

## Research

**research** on the dashboard plans a campaign: pick a branch (or every branch, or name
packages), a window and a budget, once, daily or weekly.  For each package, the most widely
installed first, it searches NVD's CVE records and a news search, and hands what it finds
to the article watch: read by its model, matched, notified like any article, under the
source `research:nvd` or `research:google-news`.  What research finds stays unconfirmed
until a vulnerability database records it; the campaign lists what it found and what each
became.  NVD answers five requests every thirty seconds without a key, so a campaign of
twenty packages takes a couple of minutes; `research.nvd_api_key_file` raises that.

## Search by meaning

With an embedding model set on the **settings** page, for instance Ollama's
`nomic-embed-text` (see [Models](models.md)), the articles the watch read and the threats are
turned into vectors, and searched by what they mean rather than by the words they use:

```sh
curl -s -H "Authorization: Bearer $SAARBAR_TOKEN" \
  "https://saarbar.example.org/v1/search?q=tls+memory+corruption&limit=5"
curl -s -H "Authorization: Bearer $SAARBAR_TOKEN" \
  "https://saarbar.example.org/v1/search?like=threat:CVE-2024-5535&kind=article"
```

`q` finds the closest to a query, `like` the closest to an article (`article:<id>`) or a
threat (`threat:<name>`) already indexed; `kind` keeps articles or threats.  The vectors are
brought in step every `embeddings.period` of the configuration (ten minutes): a new or changed object is embedded, an
unchanged one is not, a removed one is dropped.  Changing the model, its revision or the
prefixes indexes everything anew, and the old vectors go once the new ones are complete.

The pages' finder, opened by **⌘K** (Ctrl K elsewhere) or *Search* in the sidebar, reads
names rather than meaning, and needs no model: `GET /v1/find?q=lod` lists the pages,
projects, branches, threats and packages whose names hold the letters, six of each at most,
within what the caller sees.

The model does not need a GPU.  On a server's CPU, nomic-embed-text embeds about twenty
article-sized texts a second and answers a query in a tenth of one.  A test checks a real
model finds the right text for queries worded unlike it:

```sh
SAARBAR_EMBED_URL=http://localhost:11434/v1 go test ./internal/embed -run ARealModel -v
```
