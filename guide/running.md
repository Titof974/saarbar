# Installing and running

How to build Saarbar, run it in a container or on a host, read its log, and check the deployment itself.

## Building

```sh
make build          # ./saarbar, with the version stamped from git describe
make test           # unit and integration tests
make lint
```

The tests drive real `git` and, when it is installed, the real `osv-scanner`; the scanner
tests are skipped when it is absent.

## Running

```sh
./saarbar -config config.yaml -base-url https://saarbar.example.org
```

`-config` names the configuration, `/etc/saarbar/config.yaml` unless given.  `-base-url` is
the address notification messages link back to, and `-v` logs at debug level.
Start from `config.example.yaml`, which describes the settings, all but `ask.candidates`,
`research.disabled`, `research.nvd_disabled`, an OpenID Connect provider's `scopes`, the key
of an embedding model (`embeddings.api_key`, `api_key_file`), and the inline forms of what it
gives as a file (`telegram.bot_token`, `dependency_track.api_key`, `graph.postgres_url`,
`research.nvd_api_key`, `secrets.key`).  `SIGHUP` reopens the log, and validates the file without applying
it: a changed setting takes a restart.

The repositories and branches to check are not configured: they are added from the global
dashboard, which offers what the configured organization holds.  Until one is, the dashboard
says how to begin, and that `github.organization` is missing where it is.

The first check of a branch notifies about everything it finds.  With
`notify_on_first_check: false` it only establishes the baseline, and later checks notify
about what it did not find.

Requirements on the host: `git`, and `osv-scanner` on `PATH` or named by `scanner_path`, at
the version the `Dockerfile` pins (`OSV_SCANNER_VERSION`), since what it reads and how it
groups findings change between versions:

```sh
go install github.com/google/osv-scanner/v2/cmd/osv-scanner@v2.5.1
```

## Container

The repository carries no deployment of its own: `deploy/` and any compose override are
ignored, so nothing tied to one machine is committed.

### Variables

Compose reads these from the shell that runs it, then from `.env`; the shell's value wins.
The configuration file names them as `${VAR}` and the server expands them when it reads the
file, so a change to one takes a recreated container (`make up`).

| Variable                | Required | Contents                                                           |
|-------------------------|----------|--------------------------------------------------------------------|
| `SAARBAR_TOKEN`         | yes      | The main token: dashboards, API, `saarbar mcp`.  Generated locally. |
| `SAARBAR_GITHUB_TOKEN`  | no       | A GitHub token, for listing and cloning the organization's private repositories |
| `SAARBAR_REQUEST_TOKEN` | no       | The token a CI workflow holds to ask for a check                   |
| `SAARBAR_BASE_URL`      | no       | The address notifications link to, the public one for a team; empty, they carry no link |
| `SAARBAR_SCANNER_INSIDE` | no      | The package registries on your own network a `pom.xml` may have the scanner ask, as `nexus.example.org:443`, comma-separated; any other address inside is refused |
| `SMTP_USERNAME`, `SMTP_PASSWORD` | no | The SMTP credentials                                       |
| `SAARBAR_IMAGE_DIGEST`  | no       | The image's digest, which the server logs at start, since it cannot read it from inside |

`config.example.yaml` also names `SAARBAR_METRICS_TOKEN`, `SAARBAR_GOOGLE_CLIENT_SECRET` and
`SAARBAR_WEBHOOK_SECRET`, which `docker-compose.yml` does not pass: in the container they
expand to nothing unless a compose override passes them.

`SAARBAR_TOKEN` and `SAARBAR_GITHUB_TOKEN` are unrelated: the first is Saarbar's own and
is generated, the second is issued by GitHub.

Every `docker compose` command interpolates the compose file, including `ps`, `logs` and
`kill`, and fails with `required variable SAARBAR_TOKEN is missing a value` when
`SAARBAR_TOKEN` is in neither place.  `docker logs saarbar-saarbar-1` needs no variable: the
container is named after the checkout's directory, `saarbar` here, which `docker ps` shows.

### Installation

1. Create the configuration and the main token:

   ```sh
   mkdir -p deploy/config
   cp config.example.yaml deploy/config/config.yaml
   printf 'SAARBAR_TOKEN=%s\n' "$(openssl rand -hex 32)" > .env && chmod 600 .env
   echo 'SAARBAR_BASE_URL=http://localhost:8080' >> .env
   ```

   Alternatively, `export` the variables from the shell profile (`~/.zshrc`) instead of
   `.env`.  `saarbar mcp` and the browser login below read `SAARBAR_TOKEN` from the shell, so
   keeping it there serves all three.

2. Edit `deploy/config/config.yaml`:
   - `github.organization`: the organization whose repositories the dashboard offers, in
     place of the example's `<your-org>`.  It has to be an organization, not a personal
     account.
   - `smtp`: the real server and sender, or notifications by e-mail fail.

3. Optionally, give a GitHub token, so the dashboard lists private repositories and the
   checks clone them.  Without it the dashboard shows "No GitHub token is configured".
   See [Private repositories](access.md#private-repositories) for the token to create.  Put it in
   `.env` or the shell profile as `SAARBAR_GITHUB_TOKEN`.

4. Build and start:

   ```sh
   make up             # or: SAARBAR_VERSION=$(git describe --tags --always --dirty) docker compose up --build
   docker compose ps   # the status turns to (healthy)
   ```

5. Open the dashboard as described in [Access](access.md), and add branches there: the
   GitHub organization's from the dashboard, and a repository on any other host from the
   settings page (see [Repositories on any git host](access.md#repositories-on-any-git-host)).

### A model server beside it

`docker-compose.yml` carries Ollama as a profile, off unless asked for, so that reading
articles, answering questions and search by meaning run on the same machine with nothing
leaving it.  Turn it on in `.env`, then `make up`:

```sh
COMPOSE_PROFILES=ollama
# SAARBAR_OLLAMA_MODELS="hf.co/LiquidAI/LFM2.5-1.2B-Instruct-GGUF:Q4_K_M hf.co/ggml-org/embeddinggemma-2-GGUF:Q8_0"
# SAARBAR_OLLAMA_KEEP_ALIVE=10m
```

`ollama` serves the models from the volume `ollama-models`; `ollama-models` downloads those
`SAARBAR_OLLAMA_MODELS` names, once Ollama answers, and stops.  The defaults are a small
model to read articles, LFM2.5 1.2B, and EmbeddingGemma 2 for search by meaning, about 2 GB
together; a larger reading model reads better.  Ollama publishes no port: on the settings
page, add an Ollama provider at `http://ollama:11434`, give it the tasks, and set **unload
after** on reading and answering.  `SAARBAR_OLLAMA_KEEP_ALIVE`, ten minutes unless set, is
how long a model stays loaded once unused where a request does not say, as embeddings do
not.  Ollama runs on the CPU; a GPU needs a compose override giving the service its device.

### A browser for the sites that turn programs away

Some sites answer a program with a 403, a cut connection or a challenge page, which a
browser gets past.  The compose file's `browser` profile runs Camoufox, a Firefox built to
look like a person's, behind a small service the article watch asks only when a plain
request is turned away.  Turn it on beside Ollama, and name it in the configuration:

```sh
COMPOSE_PROFILES=ollama,browser
```

```yaml
articles:
  browser: http://browser:8099
```

It publishes no port, so that only what shares its network can ask it for a page, with no
token: keep that network to Saarbar's own containers.  It refuses the addresses of its own network for whatever a page leads
it to, and reads one page at a time.  Its own network is all it knows of: to refuse the
public address of the host it runs on too, which a page could otherwise reach, name it in
`BROWSER_REFUSE` in the service's environment, with any other network, comma-separated.  Its image is about 1.5 GB.  These sites turn
programs away on purpose: read what they publish for everyone, at the pace a person would.

To build an image without starting it:

```sh
make image          # for this machine
make image-amd64    # for x86_64 hardware
```

To work on the pages, `scripts/restart-container.sh --dev` builds the image with `-watch` and
runs it from `docker-compose.dev.yml` over the compose file: the server reads the checkout's
web assets from disk, so a change shows on the next load, without a rebuild.  The script
takes the GitHub token from `gh`, which it needs, and without `--dev` it recreates the
container as `make up` does.

### Applying changes

| Changed                         | Applied by                                   |
|---------------------------------|----------------------------------------------|
| `deploy/config/config.yaml`     | `docker compose restart saarbar`             |
| a variable, the compose files   | `make up`                                    |
| the source                      | `make up`, which rebuilds the image          |

`docker compose kill -s HUP saarbar` checks a changed file without applying it: the server
validates it, logs what it read, and keeps running on the configuration it started with.

### Upgrading and backing up

There is no published image: an upgrade is a `git pull` and `make up`, which rebuilds it.
The server migrates its database when it starts, forward only, so back the database up
first.  SQLite's own backup reads it consistently while the server runs; in the container it
is `saarbar.db` in the volume `saarbar_saarbar-data`, named after the checkout's directory
as the container is (`docker volume ls` shows it), and a throwaway container brings `sqlite3`:

```sh
docker run --rm -v saarbar_saarbar-data:/data -v "$PWD":/out alpine:3.24 \
  sh -c 'apk add -q sqlite && sqlite3 /data/saarbar.db ".backup /out/saarbar-$(date +%F).db"'
```

A migration only adds tables and columns, so an older build still reads the database after
an upgrade, and going back is rebuilding it from the earlier commit.  Restoring the backup is
for when the data itself went wrong, the server stopped while the file is put back.  The
`checkouts` beside it are clones, made again by the next check, and need no backup.

### A failed check

The dashboard shows the check as failed; the log holds the reason:

```sh
docker logs saarbar-saarbar-1 2>&1 | grep 'check failed'
```

| Error in the log                                         | Cause                                                       |
|----------------------------------------------------------|-------------------------------------------------------------|
| `git fetch: … could not read Username for 'https://github.com'` | No GitHub token is configured, or GitHub refuses it: expired, revoked, or not yet approved by the organization |
| `git fetch: … Repository not found`                      | The token, or the SSH key's owner, has no access to the repository: for a fine-grained token, the repository is not among those it selects, or it lacks *Contents* |
| `git fetch: … Authentication failed`                     | A repository added by hand, and its host refuses the token or the password: give it again under its **credentials** on the settings page |
| `git fetch: … Permission denied (publickey)`             | A repository added by hand over SSH, and the host has not been given its deploy key, or it was removed: the key is under **key** on the settings page.  For one of the organization at an old SSH address, the SSH agent holds no key the host accepts |
| `git fetch: … Host key verification failed`              | A repository added by hand over SSH, and the host answered with another key than at the first contact: if the host did change its keys, **forget the host's keys** on the settings page |
| `no dependency manifest or lockfile found in the checkout` | The branch holds no file osv-scanner reads: commit a lockfile, check the branch that has one, or upload an SBOM.  A lockfile that lists no dependency is checked clean, not failed |

A check is asked for again from the branch's dashboard, or with:

```sh
curl -X POST -H "Authorization: Bearer $SAARBAR_TOKEN" \
    http://localhost:8080/v1/vulns/<repository>/<branch>/check
```

The image pins the `osv-scanner` version, since the findings a check reports depend on it.
It is built for the architecture that will run it: the base image is published for both,
and the scanner and the server are built from source and cross-compile, so building for the
other one runs at native speed rather than under emulation.

The build context holds the module files and the source, and not `.git`: the version is a
build argument, which `make up` passes as the working tree reports it, and an image built
without one says `dev`.  Everything else is kept out, so a secret or a local deployment never reaches a build
layer, and editing the documentation does not recompile anything.  The compilation keeps
its compiled packages in a cache that outlives its layer, so a change recompiles what it
touches rather than every dependency; each architecture keeps its own.

Three paths are mounted: `/etc/saarbar` for the configuration, `/var/lib/saarbar` for the
database and the checkouts, and `/var/log/saarbar` for the log.

The checkouts are a cache, one directory per branch of a repository.  A branch whose name
holds anything but lowercase letters, digits, `.`, `_` and `-`, such as `feature/x`, takes a
directory whose name ends in a hash, so that `feature/x` and `feature_x` never share one.  A
server that used to name it otherwise clones such a branch once more, and leaves the old
directory on disk until the repository is removed: nothing reads it, because a fetch forces
and cleans the tree it uses, but it counts towards the disk used.

## Logging

Every request is logged with its source IP, method and URL, and every response with its
status and error message, those of `/healthz` at debug level; no request or response body is
ever written.  Each run is
preceded by a line of dashes and the server identity, so the runs stay distinguishable.

The log always goes to standard error.  Under systemd that is the journal, and `log` is
best left unset.  In a container the runtime collects it, which is what `docker logs` and
Docker Desktop show; setting `log` as well keeps a copy in the mounted volume, which
outlives a container that a rebuild replaces where the runtime's record does not.

`SIGHUP` reopens the log file, so a rotation can rename it and signal the server.  The server
writes no pid file, so the signal goes by the process's name, or, in a container, through
`docker compose kill -s HUP saarbar`:

```conf
postrotate
    /usr/bin/pkill -HUP -x saarbar
endscript
```

Under systemd, let the unit create the directory with `LogsDirectory=saarbar` rather than
leaving the server to create it, which it cannot do as an unprivileged user under
`/var/log`.

## Checking the deployment itself

Saarbar scans the repositories it is told to.  Nothing scans what it runs on, and the two
things that go stale there are the pinned scanner and the image built around it:

```sh
make selfcheck
```

It checks the pinned `osv-scanner` release against the latest published one, and scans
the image `make image` builds for vulnerabilities; `make selfcheck IMAGE=<image>` scans
another, such as the one a deployment runs.  The scan uses the pinned scanner, the same one
the server runs.

| Exit code | Meaning                                                        |
|-----------|----------------------------------------------------------------|
| 1         | A newer release exists, or the image has known vulnerabilities |
| 2         | The check could not be made.                                   |

The target is for reading the report at a terminal.  `make` reports either status as a
failed recipe, so a caller that wants to act on the status should run
`scripts/saarbar-selfcheck.sh <image>` instead, which is what the systemd service below does.

What is reported is advisories against the dependencies of both binaries in the image:
the server's, cleared by upgrading its modules, and the scanner's.  The scanner is built
from its release's source with the current Go toolchain, so a Go release clears the
standard library's advisories at the next build; its modules with advisories are moved up
in the Dockerfile's `go get`, which changes what it is built with and not what it does.
An advisory nothing can clear yet is recorded in `scripts/image-scan.toml` with its reason
and an expiry, after which the scan reports it again.

`scripts/saarbar-selfcheck.sh --image-only <image>` scans the image without comparing the
release, for a pipeline that gates on the image it builds: a newer scanner is news, not a
defect of the change under test.

To have it asked on the first of each month, on the host the deployment runs on:

```sh
make selfcheck-install IMAGE=<image>    # install as a systemd service
make selfcheck-status                   # when it next fires, and what it last reported
```

To uninstall:

```sh
make selfcheck-uninstall
```

That is a systemd timer, rendered from `scripts/saarbar-selfcheck.service.in` and its
`.timer` with the paths of the checkout it is installed from and the image to scan, so
nothing naming one machine is committed.  The units are system ones, installed with `sudo`: the check reads
the docker socket, and a host running it has nobody logged in.  Its output goes to the
journal, so `journalctl -u saarbar-selfcheck` reads it and the usual rotation applies.

The schedule is `OnCalendar=monthly`, which is the first of the month, with
`Persistent=true` so a run the host was down for happens when it comes back.  A calendar
point holds its dates: an interval since the last run would push the next one back by
however long a run went late, and the lateness would accumulate.  A randomised delay of an
hour keeps every host from asking the release API on the same second.

The script needs only `sh`, `docker` and `curl`.

Neither Renovate nor Dependabot is configured here.  Either can watch the `Dockerfile`'s
`FROM` line for new tags, on a schedule of its own.
