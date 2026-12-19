# Claude Code

The MCP server that gives Claude Code the findings, and the skills built on it.

**API**, under **help** in the sidebar, is the server's own account of what follows: the
tokens, connecting an agent, every route with what it does, how to register `saarbar mcp`,
the tools with their parameters, and the skills, with how they are built.  Its examples call
the server's own address.

The server serves its findings to Claude Code, Codex and any MCP client as the tools
`findings` and `check`; its inventory as the tool `packages`, which says where a package is
installed across every branch; and what the advisory and article watches matched
as the tools `advisories` and `articles`; and every vulnerability, whatever told of it, as
the tool `threats`.  The tool `threat` reads one of them whole, by any of its ids: each
branch's impact and maturity, its evidence, decisions, notes, history and alerts.  The tool
`ask` puts a question to the server, which answers from its evidence, citing it, as
`/ask` does; and the tool `alerts` lists the alerts, of a branch or in a state.  Each of
them reads only, apart from `check`, which queues a check.

## Connecting an agent

The server serves the tools itself at `/mcp`, over streamable HTTP.  An agent connects with a
personal token, made by someone signed in: **API** → **Connect an agent**, **connect an
agent** in the menu at the sidebar's foot, or, for an admin, **Settings** → **MCP**, which
also lists the tools the agent may call.  Name what the token is for and make it: the page
shows, once, the command for Claude Code and the configuration for Codex, with the token in
them.

```sh
claude mcp add --transport http --scope user saarbar https://saarbar.example.org/mcp \
  --header "Authorization: Bearer sbr_…"
```

For Codex, in `~/.codex/config.toml`, with `SAARBAR_TOKEN` exported where Codex starts:

```toml
[mcp_servers.saarbar]
url = "https://saarbar.example.org/mcp"
bearer_token_env_var = "SAARBAR_TOKEN"
```

Any other MCP client takes the address and the header `Authorization: Bearer <token>`.

- **What it sees**: the agent is its person, with what their roles allow on each project,
  and what it does, a check asked for or a decision, is recorded as theirs.
- **The token** starts `sbr_`, is shown once, and only its hash is kept.  The page lists a
  person's tokens with when each was last used, and revokes one at once.  A token makes no
  other, and a person removed from the users loses theirs.  One person holds at most 20.
- **An integration** may be let in on `POST /mcp` too, and then names among its `routes`
  those its tools call as well, `GET /v1/threats` for `threats` say: a tool whose route is
  missing answers 401, though the agent is connected.
- **On the API too**: a personal token is accepted in the `Authorization` header by every
  route, on the main listener and the public one, as its person.
- A server on a loopback address that asks for no token takes the address alone:
  `claude mcp add --transport http --scope user saarbar http://127.0.0.1:8080/mcp`.

## saarbar mcp

`saarbar mcp` serves the same tools over stdin and stdout, for a client that starts its MCP
servers itself.  It runs where the client runs and calls the server's API, with a personal
token or the main token: the request token does not read findings.

```sh
make build
claude mcp add-json -s user saarbar "$(cat <<EOF
{"type": "stdio", "command": "$PWD/saarbar", "args": ["mcp"],
 "env": {"SAARBAR_URL": "https://saarbar.example.org",
         "SAARBAR_TOKEN": "\${SAARBAR_TOKEN}"}}
EOF
)"
make install-claude
```

The registration stores a reference to the variable `SAARBAR_TOKEN`, not the token.  Claude
Code expands `${SAARBAR_TOKEN}` when it starts the server, so the token appears neither on
the command line nor in Claude Code's configuration.  `-s user` registers the server for
every project.

`SAARBAR_URL` is the server's address, `http://localhost:8080` for the container on the same
machine.

`SAARBAR_TOKEN` must hold the token in the environment of the shell that starts Claude
Code, for example through an `export` in `~/.zshrc`.  Claude Code starts its MCP servers
when a session starts: restart it after registering the server or changing the variable.
In VS Code, quit the editor entirely: VS Code reads the shell profile when it starts, and
reloading a window does not read it again.

When only the VS Code extension is installed, `claude` is not on `PATH`; the extension
carries the binary:

```sh
ls ~/.vscode/extensions/anthropic.claude-code-*/resources/native-binary/claude
```

`claude mcp list` reports the server as connected even without the token.  While
`SAARBAR_TOKEN` is unset, it also warns `Missing environment variables: SAARBAR_TOKEN`.

When the variable is missing from Claude Code's environment, Claude Code passes the text
`${SAARBAR_TOKEN}` itself as the token, and every tool call fails with
`saarbar answered 401 Unauthorized`.  In VS Code this is the case until the editor is
quit and started again after the `export` is added.

A session started before the registration has no `saarbar` tools, and the skills below stop
saying the server is missing; start a new session.  The registration itself is shown by
`claude mcp get saarbar`.

Connected does not mean the server is reachable or the token accepted.  To check both,
call `findings` outside Claude Code, on a branch the server holds:

```sh
(printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"0"}}}' \
  '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"findings","arguments":{"repository":"<repository>","branch":"<branch>"}}}'
 sleep 3) | SAARBAR_URL=http://localhost:8080 ./saarbar mcp
```

The response with `"id":2` holds the branch's last check.  The `sleep` keeps the input
open until the server answers: it stops when its input closes.

`make install-claude` links the skills under `claude/skills` into `~/.claude/skills`.
Without a checkout, the server serves them: the API page gives the command that fetches
each from `GET /v1/skills/<name>`.
`/saarbar-fix [branch]`, run in a checkout of a repository the server holds, fixes what the
server reports on the branch, the current one by default.  It works in a separate worktree,
bumps the affected packages, adapts the code to the API changes, runs the tests, pushes a
`saarbar/fix/<branch>-<date>` branch and opens a pull request against the branch.  The
pull request lists what was fixed, what was left and why, and the result of a check of the
pushed commit.

`/saarbar-list [--ignored] [branch]` lists the vulnerabilities the server reports on the
branch, the current one by default, and counts the ones the checkout's configuration
suppresses.  `--ignored` also lists the suppressed ones.
