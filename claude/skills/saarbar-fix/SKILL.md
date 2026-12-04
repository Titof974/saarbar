---
name: saarbar-fix
description: Fix the vulnerabilities saarbar reports on a branch of the current repository, in a separate worktree, and open a pull request against that branch.  Use when asked to fix, patch or remediate the vulnerabilities, CVEs or vulnerable dependencies of a branch.
argument-hint: "[branch]"
---

# Fix the vulnerabilities saarbar reports on a branch

This procedure requires the `saarbar` MCP server (`saarbar mcp`), whose tools are `findings`
and `check`.  Without it, stop and say so.

The branch B is `$ARGUMENTS`; when that is empty, it is the output of
`git branch --show-current`.  The repository R is the output of `git remote get-url origin`.

## 1. Read the findings

1. `git fetch origin B`, and take H, the object name of `origin/B`.
2. Call `findings` with R and B.
3. When the check's status is not `succeeded`, or its revision is not H, call `check` with R,
   B and H, and use its result instead.
4. When the result holds no findings, report that B has none and stop.  Suppressed findings
   are listed apart, under `ignored`, and are not to be fixed.

## 2. Create the branch in a worktree

Do not switch branches, stash, or touch the index in the user's working copy.

```sh
B2=saarbar/fix/B-$(date +%Y%m%d)
W="$TMPDIR/saarbar-fix/$(basename -s .git "$R")/$B2"
git worktree add -b "$B2" "$W" origin/B
```

When `B2` already exists, append `-2`, `-3`, … to it.  Every later command runs in `W`: give
absolute paths, and `git -C "$W"`.

## 3. Fix the findings

Group the findings by `source_path` and by package.  For each package:

1. Bump it, in the manifest that governs `source_path`, to the lowest released version at
   or above `fixed_version`, never a pre-release, with the ecosystem's own tool
   (`go get pkg@v`, `npm install pkg@v`, `pip`, `cargo update -p`, …), and let the tool
   rewrite the lockfile.
2. Read the release notes or the changelog between the installed version and the new one.
   List every removed, renamed or changed API and every change of behaviour.
3. Find the uses of those APIs in the project and adapt them.  Record each change made, and
   each change of behaviour that no code change covers.

Leave a finding unfixed, and record why, when it has no `fixed_version`, or when the fix
requires a major version whose changes the project cannot adopt within this procedure.

## 4. Build and test

Run the build, the linter and the tests as the project defines them: its Makefile, its CI
workflows, its package manifest.  When a failure comes from the bumps and cannot be resolved,
stop here: report the failure and the path of the worktree, and leave the worktree in place.

## 5. Push

Commit the changes in `W`, with a subject that lists the bumped packages, then
`git -C "$W" push -u origin "$B2"`.

## 6. Open the pull request

`gh pr create --base B --head "$B2"`, with a body that lists:

- the findings fixed: id, package, version before and after;
- the API changes assessed, and the code adapted for each;
- the changes of behaviour that no code change covers;
- the findings left unfixed, and why;
- the build and test results.

Then call `check` with R, `$B2`, the pushed commit and the pull request's address.  Add its
result to the pull request with `gh pr comment`, flagging every finding it still reports.

## 7. Clean up

`git worktree remove "$W"` and `git branch -D "$B2"`: the branch is on the remote.  Report
the pull request's address, the findings left unfixed and the problems flagged.
