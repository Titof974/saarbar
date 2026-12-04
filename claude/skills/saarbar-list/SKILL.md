---
name: saarbar-list
description: List the vulnerabilities saarbar reports on a branch of the current repository, and the ones its scanner configuration suppresses.  Use when asked which vulnerabilities, CVEs or vulnerable dependencies a branch has.
argument-hint: "[--ignored] [branch]"
---

# List the vulnerabilities saarbar reports on a branch

This procedure requires the `saarbar` MCP server (`saarbar mcp`), whose tools are `findings`
and `check`.  Without it, stop and say so.

The arguments are `$ARGUMENTS`.  The flag `--ignored`, at any position, selects the listing
of the suppressed findings.  The branch B is the remaining argument; when there is none, it
is the output of `git branch --show-current`.  The repository R is the output of
`git remote get-url origin`.

## 1. Read the findings

1. `git fetch origin B`, and take H, the object name of `origin/B`.
2. Call `findings` with R and B.
3. When the check's status is not `succeeded`, or its revision is not H, call `check` with R,
   B and H, and use its result instead.
4. When the check's status is still not `succeeded`, report the status and stop.

## 2. Report

State the revision checked and the counts per severity.

List `findings` in a table, most severe first: id, severity, package, version, fixed
version, `source_path`, summary.  When it is empty, say that B has no vulnerability.

State the number of findings in `ignored`.  With `--ignored`, list them in a second table: id,
severity, package, version, `ignore_reason`, `ignore_until`.  Omit the table when `ignored` is
empty.
