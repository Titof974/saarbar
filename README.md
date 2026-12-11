<p align="center">
  <img src="internal/httpapi/web/static/appicon.svg" width="88" height="88" alt="">
</p>

<h1 align="center">Saarbar</h1>

<p align="center">
  <strong>Saarbar watches what your software installs and tells you which threats reach it.</strong>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#a-look-around">A look around</a> ·
  <a href="#documentation">Documentation</a> ·
  <a href="SPEC.md">Specification</a>
</p>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="guide/images/dashboard-dark.webp">
  <img src="guide/images/dashboard-light.webp" alt="The dashboard: every monitored branch in a card per project, each with its findings by severity, under tiles counting the threats, the known exploited, those of high maturity, the open alerts and what is not triaged yet.">
</picture>

It checks the branches of your repositories with [osv-scanner](https://github.com/google/osv-scanner),
on a period or when a pipeline asks, and monitors from their SBOM what it cannot clone, such
as container images.  Between checks it reads the advisory, exploitation and article feeds,
and matches them against what each branch installs.  It ranks what it finds by how far the
evidence can be relied on, lets people triage it per project, and tells them what matters.

## What it does

- **Checks** branches and uploaded SBOMs, keeps the history of every check, and says what
  changed since the last one.
- **Watches** OSV advisories, CISA's known exploited vulnerabilities, EPSS, and security
  articles read by a model of your choice, local or not, so a branch hears of a threat
  before its next check.
- **Ranks** each threat by its maturity on each branch, from a package that only matches to
  a database record matching an installed version, and by the quality of its sources.
- **Triages** per project, with roles, decisions that always carry a reason, notes, alerts,
  and VEX statements read from the repository.
- **Notifies** by e-mail, Google Chat, Slack, Microsoft Teams, Discord, Telegram and
  webhooks: at once for what is serious, in a daily digest for the rest.
- **Answers** through dashboards, a JSON API, an MCP server for Claude Code, and questions
  answered from its own evidence, citing it.

## A look around

The screenshots show Saarbar watching public repositories of
[OWASP Juice Shop](https://github.com/juice-shop), and follow your system's light or dark
theme, as the pages do.

### A branch, check by check

Each branch has its findings in one table to sort and filter by severity, package,
ecosystem, version, advisory, source or summary, with the version that fixes each and how
likely it is to be exploited, under a timeline of its checks.  A check can be read
again as it was, compared with the one before, or downloaded as a CycloneDX or SPDX SBOM.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="guide/images/branch-dark.webp">
  <img src="guide/images/branch-light.webp" alt="A branch's page: its findings by severity, a timeline of its checks drawing the count of each severity, and the vulnerable packages with the version installed, the version that fixes them, their EPSS and the lockfile they come from.">
</picture>

### Every threat, once

The threats page has one row per vulnerability, whatever told of it: the scanner, an
advisory, the exploitation feeds or an article.  Each carries its maturity, the branches it
reaches, its likelihood of exploitation and where its triage stands, and filters narrow it
to what is exploited, under an alert, or not triaged yet.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="guide/images/threats-dark.webp">
  <img src="guide/images/threats-light.webp" alt="The threats page, most severe first: each row a CVE with its severity, title, maturity, the branches it reaches, its EPSS and its status, under filters for the exploited, open alerts, the untriaged, the unconfirmed, the unread and the followed.">
</picture>

### The graph

The graph follows a threat from the ecosystem through the package to every repository it
reaches.  Beside this flow, a branch's paths lead from its packages through their threats to
the upgrades that clear them, and a network lays out every relationship.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="guide/images/flow-dark.webp">
  <img src="guide/images/flow-light.webp" alt="The graph's flow: the vulnerabilities of every branch run from their ecosystem, npm or Go, through the affected packages to the repositories that install them, each band coloured by severity.">
</picture>

## Quick start

With Docker:

```sh
mkdir -p deploy/config
cp config.example.yaml deploy/config/config.yaml        # then set github.organization and smtp
printf 'SAARBAR_TOKEN=%s\n' "$(openssl rand -hex 32)" > .env && chmod 600 .env
make up
scripts/open.sh                                          # opens the dashboard, signed in
```

Add branches from the dashboard, which offers the repositories of the configured GitHub
organization.  A GitHub token in `SAARBAR_GITHUB_TOKEN` lets it list and clone private ones.
It has to be an organization: a personal account's repositories are not listed.  Any other
repository, on GitLab, Gitea, Forgejo, a personal GitHub account or a plain git server, is
added by an admin on the settings page, with a deploy key the server makes or a token; the
organization is then optional.  See
[Repositories on any git host](guide/access.md#repositories-on-any-git-host).  What no
repository holds, such as a container image, is checked by uploading its SBOM: see
[Checks, SBOMs and VEX](guide/checks.md).

From source, with Go and `git`, for one person on their own machine, which needs no token and
no sign-in.  osv-scanner goes on `PATH` at the version the image pins, since what it reads
and how it groups findings change between versions:

```sh
make build
go install github.com/google/osv-scanner/v2/cmd/osv-scanner@v2.5.1
printf 'listen: 127.0.0.1:8080\ndatabase: ./saarbar.db\nworkdir: ./checkouts\ngithub:\n  organization: <your-org>\n' > config.yaml
./saarbar -config config.yaml -base-url http://127.0.0.1:8080
```

Replace `<your-org>` with the GitHub organization whose repositories you want checked.
Without one, try it on any project by uploading its SBOM, which osv-scanner makes:

```sh
osv-scanner scan source --recursive --format cyclonedx-1-5 path/to/project > project.cdx.json
curl -sf -X PUT --data-binary @project.cdx.json http://127.0.0.1:8080/v1/vulns/project/main/sbom
```

`config.example.yaml` describes the settings.  For a team, people sign in with an OpenID
Connect provider behind a reverse proxy: see [Access](guide/access.md#signing-in-on-a-public-address).

## Documentation

The guide covers each subject in turn:

| | |
|---|---|
| [Installing and running](guide/running.md) | building, the container, the log, checking the deployment itself |
| [Access](guide/access.md) | one person, tokens, owners, signing in, projects and roles, private repositories |
| [Checks, SBOMs and VEX](guide/checks.md) | asking for a check from CI or by a forge's webhook, monitoring an SBOM, suppressing a finding, Dependency-Track |
| [Threats and intelligence](guide/threats.md) | threats and triage, known exploited, the advisory and article watches, the graph, asking |
| [Models](guide/models.md) | which model reads, answers and embeds, and the providers, cloud or local |
| [Notifications](guide/notifications.md) | what is told and when, each medium, webhooks |
| [Metrics](guide/metrics.md) | Prometheus metrics and the Grafana dashboards |
| [Claude Code](guide/claude-code.md) | the MCP server and the skills |
| [Roadmap](guide/roadmap.md) | what is planned next |

The server also explains itself: **glossary** and **API**, under **help** in every page's
sidebar, define the terms the pages use and list every route, the MCP tools and the skills.

[`SPEC.md`](SPEC.md) says exactly what Saarbar does, [`CONTRIBUTING.md`](CONTRIBUTING.md) how
to take part, [`SECURITY.md`](SECURITY.md) how to report a vulnerability, and
[`design/design-system.md`](design/design-system.md) how the pages look.

## How it is made

Saarbar is written with [Claude Code](https://claude.com/claude-code), Anthropic's coding
agent.  Its maintainers decide what it does and how it should work, review what Claude Code
writes, and run and test it before it ships; Claude Code writes most of the code, the tests
and the documents.

## Thanks

Saarbar grew from a first draft of the project by [Damien Collard](https://github.com/damiencollard),
and from the initial specification [Titof974](https://github.com/Titof974) worked on.

## Licence

MIT: see [`LICENSE`](LICENSE).
