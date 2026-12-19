# Contributing

`SPEC.md` says what Saarbar does, `README.md` and `guide/` how to run it, and `design/design-system.md` how it looks.  A change updates the ones it touches, in the same commit.

Everyone taking part follows the [code of conduct](CODE_OF_CONDUCT.md).

## Issues

Anyone may open an issue, from its template, to report a bug or suggest a change: CanaryTech maintains Saarbar and answers them.  A vulnerability in Saarbar itself is reported privately instead, as `SECURITY.md` says.  Pull requests come from the contributors we work with; if you would like to contribute code, say so in an issue first.

## Building

You need Go at the version `go.mod` names, and `git`.  Nothing else builds the server: the web assets are plain files embedded in the binary, with no front-end build step.

```sh
make build          # ./saarbar, with the version stamped from git describe
```

To run what you built, `config.example.yaml` describes every setting.  Without `auth.token` the server accepts a loopback address alone.  It asks `osv-scanner` for its version when it starts, so the binary must be on `PATH` or named by `scanner_path`.

The images are built from what is pinned by its content, which `cmd/saarbar/pins_test.go` holds them to.  A base image takes a fix by its new digest, which `docker buildx imagetools inspect <image>:<tag>` prints; osv-scanner moves by its version and its commit together; and `scripts/pin-browser.sh` chooses the browser image's Python packages again, with their hashes, from `browser/requirements.in`.

## Testing

```sh
make test           # the tests, with the race detector, one package at a time
make lint           # fails on unformatted code, and runs go vet
make e2e            # the pages in a browser, with Playwright
make security       # known vulnerabilities and leaked secrets; it reaches the network
```

`.github/workflows/checks.yml` runs `make lint`, `make test`, `make security` and CodeQL on a pull request, on `main`, and each week for the advisories that came out since.  `renovate.json` has Renovate, where it is installed, propose the new digest of a base image or an action, and the new version of a module.

To run the same thing by hand, one package at a time:

```sh
gofmt -l cmd internal
GOFLAGS=-p=1 go vet ./...
GOFLAGS=-p=1 go test -race ./...
```

`gofmt -l` prints nothing when the code is formatted.  The tests build their data in a temporary store and stub external services with `httptest`, so they reach no network.  They drive real `git`, and the real `osv-scanner` when it is installed; the scanner's tests are skipped when it is not.  The PostgreSQL contract runs when `SAARBAR_TEST_POSTGRES` holds a connection address, and is skipped otherwise.

A change to a page is checked in a browser too, at a phone's width and in a light and a dark theme, with nothing reported in the console.  `make e2e` runs the browser tests in `e2e/`, which need Node: the first run installs Playwright and its Chromium, and each builds the server from the checkout, starts it on a database of its own and fills it through the API.  A stand-in for `osv-scanner` gives every check the same findings, so they reach no network.  A run takes about two minutes, one of which waits for the threat graph to be built.  A fix to what a page does in a browser comes with a test there that fails without it.

## Proposing a Change

- Each change is its own commit, whose message says what changes and why.  A plan of several steps becomes one pull request per step.
- Pull requests are rebased onto `main`.
- Where no test pins the behaviour a change touches, add the tests first, in their own commit.
- If a user can see the change, add a line to `CHANGELOG.md`.
- Routes, JSON fields, configuration keys, the database schema and metric names are what people depend on: say so in the pull request if one has to change.
- A new Go dependency needs a reason, and there is no front-end build to add one to.

## Style

- `gofmt` for Go, and the idioms of the code around you.
- Comments say why, in full sentences, at the density of the code around them.
- Vanilla JavaScript in one file per page, one `app.css` built on the theme's tokens, `html/template` on the server.
- What every page does alike is written once, in `ui.js`: asking the API, a button busy while it waits, the question before taking something away, the tabs.  A button is a `.btn`, a dialog a `.modal`, a colour, a size or a layer a token; `design/design-system.md` names them, and `consistency_test.go` holds the pages to them.
- Never put a secret, a key or a token in a commit, a log or a test.  A test value looks like one: `example.com`, `192.0.2.1`, or a pattern nobody would take for a real credential.

## Coding Agents

`AGENTS.md` gives an AI coding agent the rules of this file in the form it reads them, and
`CLAUDE.md` points Claude Code to it.  A rule that changes here changes there too.

## Layout

| Path                 | Contents                                                      |
|----------------------|---------------------------------------------------------------|
| `cmd/saarbar`        | wiring and signal handling                                    |
| `internal/config`    | configuration file, validation, defaults                      |
| `internal/logging`   | the log destination and the start banner                      |
| `internal/store`     | schema, migrations, history queries                           |
| `internal/git`       | one shallow checkout per repository branch                    |
| `internal/gitaccess` | reaching a repository added by hand: key, credentials, links  |
| `internal/advisories`| reading the OSV feeds, matching them against the inventories  |
| `internal/articles`  | reading article feeds, having a model extract affected packages |
| `internal/exploitation` | reading CISA's KEV catalog and FIRST's EPSS scores, telling branches of newly listed CVEs |
| `internal/versions`  | whether a version lies in an advisory's range of versions     |
| `internal/scanner`   | running `osv-scanner`, parsing its JSON, CVSS scoring         |
| `internal/checker`   | one check end to end, and what it found that the last did not |
| `internal/sbom`      | a check as CycloneDX or SPDX, and what an uploaded SBOM is    |
| `internal/vex`       | reading OpenVEX and CSAF statements, and applying them        |
| `internal/ignores`   | what a checkout's scanner configuration suppresses            |
| `internal/embed`     | the embedding model, chunking, and keeping the vectors in step |
| `internal/families`  | grouping articles from one disclosure into source families     |
| `internal/quality`   | the quality scores of sources, articles and threats            |
| `internal/maturity`  | impact and maturity of each threat on each branch, and their history |
| `internal/graph`     | the threat graph: its model, SQLite and PostgreSQL storage, building |
| `internal/llm`       | asking a model: OpenAI-compatible servers, Ollama, the Anthropic API |
| `internal/rag`       | answering questions from the evidence, citing it                |
| `internal/research`  | research campaigns: plans, NVD and RSS searches, runs           |
| `internal/scheduler` | due branches, the worker pool, history pruning                |
| `internal/github`    | what the organization holds, which the dashboard offers       |
| `internal/notify`    | message rendering, and the transports of all seven media      |
| `internal/httpapi`   | the API, the dashboards and their embedded assets             |
| `internal/mcp`       | `saarbar mcp`: the findings served to an MCP client           |
| `internal/dependencytrack` | the connector that reads a Dependency-Track server      |
| `internal/metrics`   | the counters, and the Prometheus exposition                   |
| `internal/evaluation` | measuring applicability, source families and retrieval against the corpus |
| `internal/fetch`     | the GET requests the server sends to other services           |
| `internal/gravatar`  | fetching a project's icon from Gravatar, and only from there  |
| `internal/models`    | the model providers and tasks kept in the settings            |
| `internal/secrets`   | encrypting API keys and repository credentials                |
| `internal/periodic`  | the loops that run on a period                                |
| `browser/`          | the browser service: Camoufox behind a small Python server, for the sites that turn a plain request away; `python -m unittest` in it |
| `e2e/`              | the browser tests: Playwright, the server they start (`serve.sh`), what they fill it with (`seed.mjs`) and the stand-in scanner |
| `claude/skills`      | Claude Code skills that use `saarbar mcp`, which the server serves |
| `testdata/osv`       | captured scanner output, one file per case the parser handles |
| `testdata/evaluation`, `testdata/extraction` | what the evaluations measure against  |
| `scripts`            | asking for a check from CI, and checking the deployment       |
| `grafana`            | the five dashboards, and their provisioning                   |
| `design`             | the design system                                             |

## Reporting a Vulnerability

Not in a public issue: see `SECURITY.md`.
