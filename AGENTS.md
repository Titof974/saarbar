# Saarbar, for coding agents

This file is for an AI coding agent working in this repository: Claude Code, Codex, Copilot,
Cursor or another.  People start with `README.md` and `CONTRIBUTING.md`, which this file
assumes and does not repeat.  Where the two disagree, `CONTRIBUTING.md` is right and this
file is to be fixed.

Saarbar is one Go binary: it checks the branches of repositories with osv-scanner, keeps
what it finds in SQLite, and serves a dashboard, a JSON API and MCP tools.  `SPEC.md` says
what it does, `CONTRIBUTING.md` where each part lives.

## Before you change anything

- Read the code around the change, and the tests beside it.  Follow what you find there
  rather than what you would write elsewhere.
- Where no test pins the behaviour you are about to touch, write the tests that pin it first,
  against the unchanged code, in a commit of their own.
- Measure coverage before the first edit, `GOFLAGS=-p=1 go test -count=1 -cover ./...`, and
  again at the end.  No package may end below where it started; a fall that comes from code
  moved or removed is named in the commit, not hidden.

## Build and test

```sh
make build     # ./saarbar, never `go build ./cmd/saarbar` without -o
make lint      # gofmt and go vet
make test      # go test -race, one package at a time
```

Run Go one package at a time (`GOFLAGS=-p=1`): the race detector over every package at once
needs more memory than a small machine has.  The tests reach no network: they use a
temporary store, `httptest` for other services, real `git`, and the real `osv-scanner` only
when it is installed.

A change to a page is also checked in a browser, at a phone's width and in both themes, with
nothing reported in the console.  JavaScript has no tests and no linter, so the browser is
the check.

## Go

- `gofmt` and `go vet` are the whole lint.  No `nolint`, no TODO left in the code, no
  production file over 500 lines.
- Handlers are named `handle…`, one file per subject in `internal/httpapi`, and answer
  through the shared helpers: `fail`, `found`, `allow`, `decode`.
- Errors are wrapped and returned.  When one source fails, the others are still read.
- A component is a struct of exported fields, filled in `cmd/saarbar`; nil means "none".
- `store.Scope` is passed down explicitly, and its zero value shows nothing.  What a caller
  sees and may do comes from `callerOf(r)`: never skip it, and test it with a person who
  holds a role on one project only.
- A schema change is a new file `internal/store/migrations/NNNN_name.sql`, the next number in
  turn, with a comment at its head saying what it is for.  Migrations are forward-only, and an
  applied one never changes.  Add columns or tables rather than altering them, so that an
  older binary still reads the database after a rollback.
- A new Go dependency needs a reason in the pull request.

## Pages

- The Content-Security-Policy allows only the server's own origin: no inline script, no inline
  style, no `style=` attribute, no event-handler attribute.  `internal/httpapi/headers_test.go`
  and `pages_test.go` hold you to it.
- A value reaches a script through a `data-` attribute or a JSON block; a size or colour set
  by the server arrives through a class.
- Vanilla JavaScript, one file per page; one `app.css` built on the theme's tokens;
  `html/template` on the server; no front-end build.  Changes go by same-origin `fetch` to
  the JSON API, after which the page reads it again.
- What every page does alike is in `ui.js`: `apiCall`, `busy`, `confirmAction` before taking
  something away (never the browser's `confirm`), `tabs`, `make`.  A button is a `.btn`, a
  dialog a `.modal`, and a colour, size, radius or layer a token, which
  `design/design-system.md` names and `internal/httpapi/consistency_test.go` enforces.

## Writing

- Comments say why, in full sentences, at the density of the code around them.
- Documents and comments put two spaces between sentences.
- A change updates the documents it touches in the same commit: `SPEC.md`, `README.md`,
  `guide/`, `design/design-system.md`, `config.example.yaml`.
- A user-visible change adds a line to `CHANGELOG.md` under `## Unreleased`.

## Commits and pull requests

- A subject is a plain sentence in the imperative, with no type prefix and no closing
  period: "Let people in by login without Tailscale".  The body says why when the subject
  does not.
- One commit carries one change whole: its code, migration, tests and documents.
- Work on a short branch off `main` named by its kind: `feature/…`, `fix/…`, `refactor/…`.
  Pull requests are rebased onto `main` with every commit kept.
- Routes, JSON fields, configuration keys, the database schema and metric names are what
  people depend on.  A pull request that changes one says so.

## Never

- Put a secret, a key or a token in code, a test, a log, a document or a commit.  A test
  value looks like one: `example.com`, `example.org`, `192.0.2.1`.
- Commit, push or open a pull request unless the person you work for asked for it.
