# Checks, images, SBOMs and VEX

What a check reads and reports, how a pipeline asks for one, how a forge's webhook does, how a repository's tags are followed by version, how a container image is watched from its registry or monitored from its SBOM, how a machine reports its packages, how a finding is suppressed, and how Dependency-Track is read.

## Asking for a check

A workflow asks the server to check the branch a merge request proposes; the server clones
and scans it itself, so the answer is comparable with the checks it makes on a period.

```sh
scripts/saarbar-check.sh https://saarbar.example.org
```

from a checkout, with `SAARBAR_TOKEN` set to the request token.  The script is Saarbar's
`scripts/saarbar-check.sh`, which needs `sh`, `git` and `curl`: copy it into the repository
that asks, as `scripts/saarbar-check.sh` below.  It reads the repository,
branch and commit from the checkout, waits for the result, prints it, and exits non-zero when
the server reports anything at or above `SAARBAR_FAIL_ON`, which defaults to `high`.  A
finding the checkout's own configuration suppresses is counted apart and does not fail it.

In a workflow, on a pull request:

```yaml
- uses: actions/checkout@v4
  with: {fetch-depth: 0}
- run: scripts/saarbar-check.sh ${{ vars.SAARBAR_URL }}
  env:
    SAARBAR_TOKEN:  ${{ secrets.SAARBAR_REQUEST_TOKEN }}
    SAARBAR_BRANCH: ${{ github.head_ref }}
    SAARBAR_COMMIT: ${{ github.event.pull_request.head.sha }}
    SAARBAR_PULL_REQUEST: ${{ github.event.pull_request.html_url }}
```

`SAARBAR_PULL_REQUEST` is optional and shown against the check in the dashboard, as a link
back to what asked for it.  It has to be a page of the repository being checked.

The repository has to be one the server holds; the branch does not, and is created on
demand.  A pull request from a fork proposes a branch the repository does not
carry, which GitHub publishes as `refs/pull/<n>/head` — name that as the branch, in full: any
name that does not start with `refs/`, `HEAD` aside, is a branch's, never a tag's.

## Checking on a push, by webhook

Rather than a workflow, a forge can tell the server itself what was pushed: GitHub, GitLab,
and Gitea or Forgejo.  A push to a branch the server monitors has it checked at once rather
than at its next period, and a pull request, or a merge request, opened, reopened or given
commits has its head checked, linked to it, as the script above would.

1. On the settings page, under **webhooks**, name the hosts of the forge's repositories in
   its **repositories on** field, then choose **read its webhooks**.  GitHub and GitLab act
   for `github.com` and `gitlab.com` when the field is left empty; GitHub Enterprise, a
   GitLab of your own, Gitea and Forgejo need theirs named, `gitea.example.org`.  The server
   makes a secret and shows it once, with the address to give the forge,
   `https://saarbar.example.org/v1/webhooks/github` (or `gitlab`, or `gitea`).
2. In the forge, add a webhook to the repository, or to the whole organization or group:
   - **GitHub**: *Settings*, *Webhooks*, *Add webhook*; the address as the payload URL, the
     content type `application/json`, the secret, and the events *Pushes* and *Pull
     requests*.
   - **GitLab**: *Settings*, *Webhooks*; the address as the URL, the secret as the *secret
     token*, and the triggers *Push events* and *Merge request events*.
   - **Gitea** and **Forgejo**: *Settings*, *Webhooks*, *Add webhook*, *Gitea* or
     *Forgejo*; the address, the content type `application/json`, the secret, and the
     events *Push* and *Pull request*.
3. The forge's test delivery, or its ping, answers 200.

The address has to reach the server: on a server behind a reverse proxy, the public address.
Each forge acts on pushes, pull requests or both, as the settings page ticks them; **new
secret** makes another, which the forge must be given before its deliveries are let in
again.

A forge acts only for the repositories of the hosts named beside it, so that a secret given
to one forge has no repository of another checked.  A Gitea turned on before forges had
hosts acts for none until they are named, which the settings page and the server's log, as
it starts, both say.

A delivery the server has nothing to do with, a branch nobody added, a repository it does
not hold or on another host, is answered 200 with `ignored` saying why, which the forge's
list of recent deliveries shows: an organization's webhook delivers every repository's
events.  A pull request from a fork is not checked, as the server never clones an address
nobody entered.  A push while the branch is being checked has it checked again once that
check ends, at the commit pushed last.

A delivery of GitHub or Gitea that had a branch checked does nothing when it is delivered
again within a day, so that a copy of one is of no use: have the branch checked from its page
instead.  One that was ignored may be redelivered once what it was ignored for is put right.

## Where a package is used

Every check records the packages it found, vulnerable or not.  When an advisory or an
article names a package before the scanner's database knows of it, ask where it is
installed, optionally within the advisory's range of versions:

```sh
curl -H "Authorization: Bearer $SAARBAR_TOKEN" \
    'http://localhost:8080/v1/inventory?package=xz&introduced=5.6.0&fixed=5.6.2'
```

or open `/inventory` in the browser, **packages** in the sidebar, which shows each package
found as a card of the versions installed, the latest first, each beside the branches that
install it.  The answer covers the most recent successful check of each branch.  A branch last checked before this was added is
listed apart as uninventoried until it is checked again; "check now" on the dashboard does
it at once.

## Software bill of materials

Every succeeded check is also a CycloneDX 1.6 SBOM: **SBOM** beside the revision on the
branch dashboard downloads it, and
`GET /v1/vulns/<repository>/<branch>/checks/latest/sbom` (or a check's id) answers it.
**SPDX**, or `?format=spdx`, answers the same packages as an SPDX 2.3 document, its
vulnerabilities as advisory references, SPDX 2 having nothing to hold an analysis.  It
lists the repository at the commit checked, every package installed with its package URL
and lockfiles (a dev-only one in the `excluded` scope: an npm development dependency, or a
package of a Gradle lockfile only the build's tools use, such as Android lint, ktlint or
KSP), and every vulnerability the check
reports with its severity, CVSS, fix, exploitation (CISA KEV, EPSS) and an analysis: what the
repository's VEX states, or the reason of its `osv-scanner.toml` suppression.  It validates
against the CycloneDX 1.6 schema and imports into Dependency-Track as it is.

```sh
curl -s -H "Authorization: Bearer $SAARBAR_TOKEN" \
  https://saarbar.example.org/v1/vulns/shop/main/checks/latest/sbom > shop-main.cdx.json
```

### Reading an SBOM

**view** beside a check's **SBOM**, the band's **SBOM**, or **view** on an SBOM subject's
**SBOM & VEX** tab opens the SBOM page.  It reads any SBOM the server holds, CycloneDX or
SPDX, the uploaded ones and every check's:

- **dependencies**: rings around what the SBOM describes, each component under what depends
  on it, in red to yellow where the check found a vulnerability in it or under it.  Point at
  an arc, or move to one with Tab, to see its component beside the chart.  A check's own SBOM
  holds no dependency tree, osv-scanner giving none, so it is drawn by ecosystem;
- **components**: every one, unfolding into its licences, hashes, supplier, dependencies and
  vulnerabilities;
- **vulnerabilities**: what the check found, on the component it matched, and what the SBOM
  itself states, with its analysis;
- **licences**: how many components carry each licence, type and ecosystem.

Every table there, as on every page, sorts from the button beside each heading and filters
from the row under them.  A check reads each package's licences from deps.dev, which a
check's SBOM then carries; `scanner_licenses: false` in the configuration turns that off for a
server that may not reach deps.dev, and a check made while deps.dev is out of reach succeeds
without them.

### Watching a container image

A container image is pulled from its registry and scanned, with no Docker daemon: **watch
image** on the dashboard, or the same button on a project's row, for whoever may add branches
there.  Name the image without a tag, `nginx`, `ghcr.io/team/api` or
`registry.example.org:5000/team/api`, the name the dashboard shows it under, and which tags
to follow:

| Tags followed | Follows | Example |
|---|---|---|
| every tag | each tag the registry lists, the 50 highest versions | a small image tagged by release |
| matching | the tags a regular expression matches, the 50 highest | `^1\.27\.`, `-alpine$` |
| one tag | one tag, wherever it is moved | `stable`, `latest` |
| one digest | one image, which never changes | `sha256:51b6…` |

Each tag followed is a branch, marked **image** and listed under **images**: checked on the
default period, matched by every watch, notified like a branch.  The registry's tags are read
when the watch is saved and every quarter of an hour: a tag pushed that the watch follows
becomes a branch, and one deleted, or no longer matching, goes with its history.  A reading
that fails, a registry that refuses, does not answer within a minute or lists no tags at all,
changes no branch, and the watch says why.  A check asks
which image the tag points to, and pulls it again only when it moved; its revision is the
image's digest.  A multi-platform image is read for `linux/amd64` unless the watch names
another platform, as `linux/arm64`.  The branch's menu opens the watch, to change or to stop.

```sh
curl -sf -X PUT -H "Authorization: Bearer $SAARBAR_PERSONAL_TOKEN" -H "Content-Type: application/json" \
  -d '{"image": "ghcr.io/team/api", "mode": "pattern", "pattern": "^2\\.", "project": "shop"}' \
  https://saarbar.example.org/v1/images/api
```

The registry is reached directly, through no proxy, and only at a public address unless
whoever runs the server names it in `config.yaml`: a registry on the server's own network or
machine, `localhost:5000`, a compose service or a Harbor at `10.0.0.5`, is refused otherwise,
by its name as by its address.

```yaml
images:
  inside_registries:
    - localhost:5000
    - harbor.example.org        # port 443
    - harbor.example.org:8443   # its token service, where it answers on another port
```

Each is reached at that host and port alone, so the rest of the network stays out of reach,
and over HTTPS: a registry serving plain HTTP is not read.

A private registry needs a login, which an admin keeps on the settings page's **registries**
tab: the registry's host, `docker.io` for Docker Hub, a user, a password or a token that
may only read, and the projects whose images it reads.  The images of any other project are
read anonymously, so that someone who may watch images in one project cannot have another
team's private image read with that team's login.  The registry has to take it before it is kept, sealed under the server's
secret key, and used from the next request on, as is a login changed or removed.  A login for Docker Hub also raises its limit on pulls, which an anonymous server
shares with everything else behind its address.

The images pulled are kept beside the checkouts, so that one whose tag did not move is not
pulled again, up to 20 GiB together.  The images least recently checked are deleted to make
room for another, never one a check is reading.  An image that cannot fit fails its check,
saying so.  Watching many large tags calls for more:

```yaml
images:
  max_disk_gib: 100   # 0 keeps no image once scanned, and pulls it again at every check
```

### Watching a repository's tags

A project that ships from tags is followed by rules rather than by hand, by whoever may add
branches to its project: **watch tags** on the dashboard, where the repository is chosen, or,
for an admin, **tags** beside a repository added by hand on the settings page.  The watch is the repository's: a tag names a
commit, whatever branch it was made on.  Each tag the rules select is a branch, marked **tag** and listed under **tags**,
beside the repository's own branches: checked on the default period, matched by every watch,
notified like a branch.

The tags are read when the watch is saved. Then, every 15 minutes, the server reads them again
with the same credentials it clones the repository with: the GitHub token, or the login
information given for a repository added by hand. A new tag that the rules select becomes a
branch, and a tag they no longer select has its branch deleted, history included.

**Preview** says what the rules would select before anything is kept.

A rule takes the version out of a tag's name, then keeps some versions:

| Field | Says | Example |
|---|---|---|
| tag pattern | how the tags are named, the version written `$X.$Y.$Z`: `$X` the major number, `$Y` the minor, `$Z` the patch, `$W` a fourth; `*` any text.  Empty, a version with or without a `v`.  A regular expression works too, its group named `version`, or its first, being the version | `v$X.$Y.$Z`, `release-$X.$Y`, `*/v$X.$Y.$Z`, `^api/v(?P<version>.+)$` |
| versions | the range kept, as npm writes one; empty keeps every version | `>=1.2.0 <1.4.0`, `2.x \|\| >=3.1`, `~1.4`, `^2.1.0` |
| latest | how many of the highest are kept, 0 or empty for all | `3` |
| counted | each version, or one per major, minor or patch line, its highest | per minor line |
| pre-releases | keeps `2.0.0-rc.1` and the like, otherwise left out | |

A version is up to four numbers, so `1.2.3.4` is one as `v1.2` is.  **latest** 3 counted **per
minor line** follows the newest patch of each of the three newest minor lines, `1.4.7`, `1.3.9`
and `1.2.12`; with no line, the three newest tags.  A watch may have several rules: a tag is
followed when any of them selects it, the 50 highest versions at most.  A tag of the name of a
branch the repository has otherwise is left to that branch, which the watch says.

```sh
curl -sf -X PUT -H "Authorization: Bearer $SAARBAR_PERSONAL_TOKEN" -H "Content-Type: application/json" \
  -d '{"rules": [{"range": ">=2.0.0", "latest": 3, "per": "minor"}, {"range": "1.9.4"}]}' \
  https://saarbar.example.org/v1/tag-watches/api
```

### Monitoring an SBOM

What the server cannot clone, a container image or a vendor's appliance, is monitored from
its SBOM, CycloneDX or SPDX 2 in JSON: **upload SBOM** on the dashboard, or the same button
on a project's row, or from the pipeline that builds the image, with the token of an
[integration held to its project](access.md#integrations), which may upload there and
nowhere else.  The request token reaches every project, so it uploads no SBOM:

```sh
syft registry.example.org/api:4.2 -o cyclonedx-json > api.cdx.json
curl -sf -X PUT -H "Authorization: Bearer $SAARBAR_SBOM_TOKEN" --data-binary @api.cdx.json \
  https://saarbar.example.org/v1/vulns/api-image/production/sbom
```

The two names are the subject and its version or environment; they appear on the dashboard
as a repository and a branch with an **SBOM** mark.  The answer waits for the check.  From
then on the SBOM is checked on the default period and matched by every watch like a branch;
uploading again under the same names replaces it, and the subject's page shows what was
uploaded, when and by whom, and downloads it back.  Only the packages a purl names can be
matched; the page says how many that is.

A vendor's or your own VEX published apart from the SBOM is uploaded beside it, as OpenVEX or
CSAF, and every check applies it (see [VEX](#vex)); it stays when the SBOM is replaced.  It is
uploaded by someone holding `sbom` on the project, with their personal token: a statement
hides a finding, so the pipeline's integration is better given the SBOM's route alone.

```sh
curl -sf -X PUT -H "Authorization: Bearer $SAARBAR_PERSONAL_TOKEN" --data-binary @api.openvex.json \
  https://saarbar.example.org/v1/vulns/api-image/production/vex
```

The subject's page shows it beside the SBOM, to download, replace or remove.

Each check also says what changed since the revision before, the previous upload here: the
packages added, removed and upgraded, and the vulnerabilities that came and went.  The
dashboard shows it above the findings, an upload's answer carries it as `changes`, and
`GET /v1/vulns/<subject>/<version>/checks/latest/changes` answers it, `?since=<check id>` to
compare with another check.  It works the same for a branch, between commits.

### Monitoring a machine

A virtual machine or a server reports the packages installed on it.  On **machines**, under
*monitor* in the sidebar, **add machine** asks for its name, its environment, `production`
unless you give another, and its project, and answers two commands holding the machine's
token, shown this once:

```sh
printf 'header = "Authorization: Bearer %s"\n' 'sbrm_…' | curl -fsS -K - 'https://saarbar.example.org/v1/machines/web-01/production/script' | sh
printf 'header = "Authorization: Bearer %s"\n' 'sbrm_…' | curl -fsS -K - 'https://saarbar.example.org/v1/machines/web-01/production/script' | sudo sh -s daily
```

Run the first on the machine, as any user: it sends `/etc/os-release`, the kernel that runs
with the names of its modules, and the packages dpkg or apk lists, and prints what the check found, with the machine's page.  The dialog that
showed the command says so too once the machine has reported.  The token goes to `curl` on its
standard input, so that the machine's other users do not see it in `ps`.

The second, as root, installs the reporter in `/usr/local/lib/saarbar/saarbar-web-01-production`,
the address and token in `/etc/saarbar/saarbar-web-01-production`, which root alone reads, and
the job `/etc/cron.daily/saarbar-web-01-production` (`/etc/periodic/daily` on Alpine), which
runs the reporter as `nobody` every day.  The job runs what was installed and never reads a
script from the server again.  The server checks the machine on its period between reports,
so a new advisory against what is installed is found without one, and the daily report keeps
up with upgrades.  Delete the three files to stop it.  The script needs nothing but `curl`;
read it first by running the command without its last `| sh`.

The commands name the server by `public.url` when it has one.  Otherwise they name it as your
browser reached it, and when that is `http` to another machine than the server's own, the
dialog warns you above them: the token would cross the network in clear, every day for the
daily job.  Set `public.url`, or have your reverse proxy send `X-Forwarded-Proto: https`.

Debian, Ubuntu, Alpine, Wolfi and Chainguard are checked by source package and release,
which is how their advisories are kept.  Rocky Linux, AlmaLinux, Red Hat Enterprise Linux and
openSUSE Leap are checked from rpm's database, which the script sends with the packages, since
the scanner matches RPM packages only there.  CentOS has no advisories of its own: it is
checked against Red Hat Enterprise Linux's of the same major release, and the script's answer
says so.  Another distribution, SUSE Linux Enterprise, a derivative such as Linux Mint, or
Debian testing, is refused with the reason, and the command fails.  A machine with no user
`nobody`, as some container images are, gets no daily job: report from its own scheduler.  The machine is
then a subject like an uploaded SBOM: its page shows the SBOM written from its report, what
changed since the one before, and takes a VEX.  **new command** on its row makes a new token,
which stops the old one at once, a daily job's included: run the new daily command to install
it again.  **remove** deletes it with its checks.

The Linux kernel of an Ubuntu or a Debian machine is scanned **apart from its checks**: its
advisories run to thousands, too many to read at once.  The server reads them a few at a time,
and the machine's page counts, for each kernel installed, the flaws a later version fixes and
those nothing fixes yet.  The first reading of an Ubuntu release's kernel downloads several
gigabytes and takes a quarter of an hour or more, which **add machine**, the machine's page and
the script's answer warn of; after it, only new and modified advisories are read, once
a day.  The flaws counted there are not findings, and notify no one.  With `advisories.disabled`
they are not read, and the pages say that the kernel is not scanned.

The kernel's flaws **known to be exploited**, some forty in CISA's catalog, are looked up at each
check on every kernel installed, and are findings as any other; none is when `exploitation` is
disabled.  An old kernel kept beside the new one is reported until you remove it.  Upgrade the
kernel with the system's packages and start the machine again.  The same goes for an SBOM you
upload that lists such a kernel.

On Debian and Ubuntu the pages and the script's answer also say when **a reboot is due**: a
newer kernel is installed than the one that ran at the last report.  A daily job installed
before the script sent the running kernel does not send it: use **new command** on the
machine's row and run the new daily command to have it do so.

A flaw known to be exploited may be in a **module** of the kernel, which does no harm while it is
not loaded.  The finding then names the module and says how it stood at the last report:
**loaded**, **part of the kernel**, **not loaded, but can be**, **blocked** or **not
installed**.  Not loaded is not out of reach: the kernel loads many modules by itself when a
program asks for what they do.  Until you can upgrade and reboot, block one that nothing on the
machine needs, with the line the page gives, in a file of `/etc/modprobe.d`:

```
install nf_tables /bin/false
```

Every module that depends on it is blocked too: without `hid`, for one, a USB keyboard no longer
works.  A `blacklist` line is not enough, and a module already loaded stays so until it is removed with
`modprobe -r` or the machine is rebooted.  The finding stays: upload a [VEX](#vex)
statement if you want it suppressed.  The modules loaded are listed on the machine's page, under
**SBOM & VEX**.  This too needs the new daily command to be run once.

## Suppressed vulnerabilities

A checkout's own `osv-scanner.toml` files are read by the server, not by the scanner: the
scanner is given an empty configuration so that it reports everything, since its own
discovery reaches only the lockfiles sitting beside such a file and applies them without
saying so.  A suppressed finding is kept with whatever reason and date the entry gives, counted
separately from the severities, and shown on the dashboards rather than dropped.  A suppression whose
date has passed leaves the finding active and notifies.

### VEX

The same decision can be written as VEX, the standard statement that a vulnerability does or
does not affect a product.  An OpenVEX document in the repository (`openvex.json`, `vex.json`,
`*.openvex.json`, or a JSON file under `.vex/`) is read by every check, and suppresses once
its author is among the issuers named below:

```json
{"@context": "https://openvex.dev/ns/v0.2.0", "author": "shop team",
 "timestamp": "2026-10-25T00:00:00Z", "version": 1, "statements": [
  {"vulnerability": {"name": "CVE-2021-44228"},
   "products": [{"@id": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}],
   "status": "not_affected", "justification": "vulnerable_code_not_in_execute_path",
   "impact_statement": "JNDI lookups are disabled"}]}
```

`not_affected` and `fixed` suppress the finding, with the justification as the reason.
`affected` and `under_investigation` are recorded and shown, a **VEX** mark on the finding
whose tooltip says what was stated and where; red where the statement contradicts a
suppression in `osv-scanner.toml`.  A product given by its purl, with or without a version,
names the package; one naming no package (the repository's own, or none) covers them all.
Documents under `node_modules` and `vendor` are not read: they speak for the dependencies.

CycloneDX's form of VEX, a document's `analysis` of each of its vulnerabilities, is read
from `vex.cdx.json`, `*.vex.cdx.json`, a `.cdx.json` file under `.vex/`, and the repository's
own `bom.cdx.json` at its root.  That is also how an uploaded SBOM is checked, so an image's
SBOM that says a vulnerability is `not_affected`, a `false_positive` or `resolved` has it
suppressed, as the dashboard shows:

```json
{"bomFormat": "CycloneDX", "specVersion": "1.6",
 "components": [{"bom-ref": "ssl", "name": "openssl",
   "purl": "pkg:deb/debian/openssl@1.1.1k-1?distro=debian-11"}],
 "vulnerabilities": [{"id": "CVE-2024-5535", "affects": [{"ref": "ssl"}],
   "analysis": {"state": "not_affected", "justification": "code_not_reachable",
                "detail": "the service never calls SSL_select_next_proto"}}]}
```

Vendors publish VEX as CSAF: a `*.csaf.json` (or any VEX document under `.vex/`, or one
uploaded beside an SBOM) is read whichever of OpenVEX and CSAF it is.  To decide whose word
suppresses a finding, name the issuers (an OpenVEX author, a CSAF publisher, a CycloneDX
supplier):

```yaml
vex:
  issuers: ["Red Hat Product Security", "Acme Product Security"]
```

A repository's own documents suppress only when their issuer is listed: with no issuer
named, they are shown and suppress nothing, since a pull request could otherwise carry the
statement that hides what it adds.  Where everyone who pushes to the repositories is trusted,
`untrusted_repository: false` takes a repository's own documents as its team's word,
whoever they name.  An SBOM's documents suppress whoever issued them until the list is set.
Another issuer's statement is shown, faded, and suppresses nothing.  When two statements the
server takes disagree, the finding stays active and both are shown, rather than the newer
winning.

A distribution's advisory often bundles several CVEs: Debian's DLA-3942-1 for openssl fixes
six, CVE-2024-5535 among them.  The statement above says nothing of the other five, so the
advisory stays.  It is suppressed by a statement naming it (`DLA-3942-1`), or by one about
each CVE it bundles; a statement that one of them is `affected` is shown on it.

## Dependency-Track

With `dependency_track` configured, the server reads an OWASP Dependency-Track (4.x or 5.x)
every hour, and only reads:

- each active project version (of the `tags` given, or all) becomes an SBOM subject,
  `dt-<project>/<version>`, checked from the CycloneDX BOM Dependency-Track gives, again
  whenever the BOM changes;
- its analysts' audit decisions become an OpenVEX document beside it, authored
  `Dependency-Track` (or `issuer`): NOT_AFFECTED and FALSE_POSITIVE say not affected,
  RESOLVED fixed, EXPLOITABLE affected, IN_TRIAGE under investigation.  They suppress a
  finding as any VEX does: always while `vex.issuers` is unset, and once it is set, only if it
  lists that author;
- its own findings are kept, and a threat's page shows what Dependency-Track reports of it
  and its analysis, beside what the server's checks find.

```yaml
dependency_track:
  url: https://dtrack.example.org          # the API server, without /api
  api_key_file: /run/secrets/dtrack_key    # a team's key: VIEW_PORTFOLIO, VIEW_VULNERABILITY
  # period: 1h
  # tags: [production]
```

`GET /v1/connectors` says what the connector can do, the version it talks to, when it last
synchronised and succeeded, what failed, and for each subject what both find, what only
Dependency-Track finds and what only the server does.  `/metrics` has
`saarbar_connector_up`, `saarbar_connector_last_success_timestamp_seconds` and
`saarbar_connector_syncs_total`.  A failure of one project leaves the others be; a request
failing for the network or the server is tried three times at most.
