# Security Policy

## Reporting a Vulnerability

Please report a vulnerability privately, not in a public issue or pull request.

Use GitHub's private vulnerability reporting: on the repository's **Security** tab, **Report a vulnerability**.  Only the maintainers see the report, and the advisory is drafted with you there.

Say what you found, how to reproduce it, and which version or commit it affects: `/healthz` reports the version a server runs, to anyone who asks, so that a deployment can be checked from outside.

## What Happens Next

The security contact acknowledges a report, works out how far it reaches, and agrees with you when a fix can be made public.  Please keep it private until then.

## Supported Versions

Only the latest commit of `main` is supported.  A fix goes there, and reaches a deployment when that deployment is next built from it.

## Scope

Saarbar runs a scanner over repositories it does not control, and reads feeds, articles and model answers it does not trust.  A way to reach the server's token or GitHub credential, to read a repository of a project the caller does not see, or to run code on the host from any of those inputs, is what we most want to hear about.

A vulnerability in a dependency that Saarbar itself reports is also welcome, with the path that reaches it.
