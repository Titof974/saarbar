# Access

Who may reach the server and what each person sees: one person on their own machine, tokens, owners and users, signing in on a public address, projects and roles, integrations, and the GitHub token for private repositories.

## One person on their own machine

A server listening on a loopback address with no `auth.token` lets in
whoever reaches it, as its owner, with nothing to configure.  It answers only at a loopback
name, `http://127.0.0.1:8080` or `http://localhost:8080`, so that a web page cannot reach it
under a name of its own:

```yaml
listen: 127.0.0.1:8080
database: ./saarbar.db
workdir: ./checkouts
```

Every other address needs a token before the server starts.

## Tokens

People get in by signing in on the [public address](#signing-in-on-a-public-address): see
[Owners and users](#owners-and-users).  A program, such as a CI runner, takes a token.  An
agent or a script of someone's takes a personal token they make for themselves, which calls
the server as them: see [Claude Code](claude-code.md#connecting-an-agent).

Every route but `/healthz` requires the token, or on the public listener `/login`, `/auth/…`
and `/static/…` too, from `auth.token` or, keeping it out of the
process environment, from the file named by `auth.token_file`.  `auth.request_token` is a
second token accepted only for asking for a check, which is what a workflow holds.  A
pipeline that uploads its image's SBOM, or a program writing back, such as a platform that
verifies the threats at run time, gets one of [its own](#integrations):

```sh
curl -H "Authorization: Bearer $SAARBAR_TOKEN" localhost:8080/v1/vulns
```

A browser has no way to send that header, so a dashboard link may carry the token once as
`?token=...`; the server moves it into a cookie and redirects to the clean URL, and the
dashboard's own requests then authenticate with that cookie.  The server refuses to listen
on anything but a loopback address when no token is configured.

The main token opens everything, and over plain HTTP whoever is on the way reads it, in the
header, the link or the cookie.  Keep the main listener where no network carries it: on a
loopback address, or in a container whose port is published on one, as the compose file does
(`127.0.0.1:8080:8080`).  Anywhere else, give the server a certificate under `tls`, or put a
proxy that has one in front of it.  The server does not refuse such an address, as it cannot
tell a container's from one others reach.

The cookie's lifetime is set to 30 days, so the following is needed once at the beginning
and then every 30 days or when the browser's cookies are cleared.  From the root of the
project:

```sh
open "http://127.0.0.1:8080/dashboard?token=$(sed -n 's/^SAARBAR_TOKEN=//p' .env)"
open "http://127.0.0.1:8080/dashboard?token=$SAARBAR_TOKEN"   # the token exported from the shell
open -a "Google Chrome" "http://127.0.0.1:8080/dashboard?token=$SAARBAR_TOKEN"   # a given browser
```

`open` is macOS's.  `scripts/open.sh` opens the dashboard with the token in `.env`, on macOS
and with `xdg-open` elsewhere.

The cookie is per browser: run the command once for each browser used.  Setting
`SAARBAR_TOKEN` in a browser's environment does not authenticate it; a browser sends only
the URL and its cookies.  A cookie is scoped to the host name, so `localhost` and
`127.0.0.1` each need their own.

## Owners and users

Name the owners in the configuration by the e-mail address they sign in with.  They are
always let in, and they add the others on the dashboard's **access** page:

```yaml
auth:
  owners: [ana@example.com]
```

The **access** page lists the owners, the admins and the users, and the admins add and
remove users there.  A person not on it is refused, and told to ask whoever runs the server; the owners are not named.  What a
person sees once in is the projects where a role is given to them: see
[Projects, roles and groups](#projects-roles-and-groups).  People are let in by
[signing in on a public address](#signing-in-on-a-public-address).

## Signing in on a public address

A second listener, `public`, serves the address a reverse proxy publishes, where people
sign in with an OpenID Connect provider such as Google:

```yaml
public:
  url: https://saarbar.example.com
  listen: 192.0.2.22:8081           # what the proxy forwards to, on the private network
  trusted_proxies: [192.0.2.4]
auth:
  owners: [ana@example.com]
  oidc:
    providers:
      - name: google
        label: Google
        issuer: https://accounts.google.com
        client_id: 1234-abcd.apps.googleusercontent.com
        client_secret: ${SAARBAR_GOOGLE_CLIENT_SECRET}
        allowed_domains: [example.com]
```

- **Who gets in** is the owners and the users of the **access** page.  The main listener
  can stay on a loopback address, or take a token for the programs that call it.  With no
  token it lets in as its owner whoever is on the machine, and no one who comes by the
  public address, their agents' tools included.  The
  provider has to vouch for the e-mail address, which has to be of an allowed domain:
  `allowed_domains` is required.  With Google, the account must also belong to that domain's
  organization (its `hd` claim), since a personal Google account can be made with any
  address, so only Google Workspace accounts sign in with Google: a team on `@gmail.com`
  needs another provider.  Any other provider must send the `email` claim with
  `email_verified: true`, which some, such as Microsoft Entra ID, do not by default.
- **The flow** is the authorization code flow with PKCE, a nonce and a state that the
  browser also carries in a cookie: a callback is used once, and only in the browser that
  started it.  The Google client is a *Web application* whose redirect URI is
  `<url>/auth/google/callback`.
- **Sessions** are kept in the database as a hash of their id, in the cookie
  `__Host-saarbar_session` (Secure, HttpOnly, SameSite=Lax).  One lasts 12 hours unused and
  7 days at most, ends at **sign out**, and ends at once when its person is removed from the
  users.
- **The listener** answers only the proxies listed, takes the client's address from the last
  `X-Forwarded-For` entry.  `/metrics` is not
  served there.  A bearer token is accepted in the `Authorization` header only, never from
  the query or a cookie; the main token's use there is logged as a warning.
- **The audit log**, table `audit_event`, records sign-ins, refused sign-ins with their
  reason, sign-outs and uses of the main token on the public address.

### Behind a reverse proxy

The proxy is what people reach: it holds the certificate, since `public.url` must be `https`
and the session cookie is only ever sent over TLS, and it forwards to `public.listen`.  It
must append the client's address to `X-Forwarded-For`, which Saarbar reads its last entry
of, and pass on `Host`.  With Caddy, which does both by default and fetches the certificate:

```
saarbar.example.com {
	reverse_proxy 127.0.0.1:8081
}
```

With nginx, in a `server` block that terminates TLS for the name:

```nginx
location / {
    proxy_pass http://127.0.0.1:8081;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto https;
}
```

`trusted_proxies` names the address the proxy's requests arrive from, as Saarbar sees it:
any other caller is refused.  A range is taken too, but none wider than a `/8`: whoever it
covers could say where a request comes from.  Running from source, with the proxy on the same machine, that
is `127.0.0.1` and `public.listen` is `127.0.0.1:8081`.

In the container, the public listener has to listen on every interface of the container,
and its port has to be published to the host; the requests then arrive from the gateway of
the compose network, which Docker picks unless told.  A compose override fixes both, here
with a subnet nothing else on the host uses:

```yaml
# docker-compose.override.yml
services:
  saarbar:
    ports:
      - "127.0.0.1:8081:8081"
networks:
  default:
    ipam:
      config:
        - subnet: 172.30.30.0/24
```

```yaml
# deploy/config/config.yaml
public:
  url: https://saarbar.example.com
  listen: 0.0.0.0:8081
  trusted_proxies: [172.30.30.1]
```

Notifications link to the address `-base-url` names, which is separate from `public.url`:
for a team, set it to the public address too, with `SAARBAR_BASE_URL` in the container.

## Projects, roles and groups

A **project** groups repositories, a product or a client such as `storefront`, and is what
roles are given on.  Every repository is in one project at most, an SBOM subject's and a
Dependency-Track project's included; one in none is **unassigned**, which only the owners
and admins see until an admin puts it in a project.  A repository an integration held to no
project or the Dependency-Track connector creates starts unassigned.

- **Owners** are named by the configuration (`auth.owners`).  They are admins, and
  they alone make other people admins, or no longer admins.
- **Admins** see every project and what is unassigned, and manage it all: projects,
  repositories, roles, groups, users, the metrics and the connectors' reports.
- **A role** is a named set of permissions, which the admins define on the **access** page:

  | Permission | Allows, in the project |
  |---|---|
  | `read` | reading it, asking of it, following its threats (any other permission includes it) |
  | `triage` | triaging its threats |
  | `notes` | writing notes, which its readers alone read |
  | `alerts` | acknowledging, resolving and reopening alerts |
  | `checks` | asking for checks |
  | `research` | running research campaigns on its assets |
  | `branches` | adding, disabling and deleting branches |
  | `notify` | reading and changing who is notified (a chat webhook is a credential) |
  | `sbom` | uploading SBOMs and VEX documents |
  | `access` | giving and taking back roles on it |

  The server starts with `viewer`, `analyst`, `security admin` and `project admin`, which
  the admins change or delete as they see fit; a change reaches everyone the role is given
  to.
- **Groups** are sets of people, which the admins make on the access page.
- **A role is given** to a person or to a group, on one project or on every project.  What a
  person may do in a project is everything their own roles and their groups' roles allow
  there.  Whoever holds `access` on a project gives roles on it; only an admin gives one on
  every project.  Giving someone a role, or putting them in a group, lets them in.  Taking
  their last role back does not keep them out: they still sign in, and see nothing, until an
  admin removes them from the users.

What someone does not see answers as if it did not exist: another project's repository,
threat, alert or graph node is 404, its branches unnamed, its threats left out of search and
of what `/ask` retrieves.  A threat two projects have is told to each from its own branches
alone.  Public intelligence is everyone's: the feeds, the articles, KEV and EPSS, the
sources' quality.  A decision made for the whole project reaches that project's branches
alone, and a note is read by the project it was written in.  The request token asks for
checks in any project, and reads nothing.

The **repositories** page lists the branches in a card per project, what is unassigned last,
each card heading the findings of its branches added up; a card folds, and stays folded in
that browser.  **one list** lists the branches together instead, each marked with its
project.  A project chosen in the sidebar is shown alone, the overview counting that
project's threats only; the **threats** page and `GET /v1/threats` take the same `?project=storefront`
(`unassigned` for what is in none).  The **projects** page shows each project's repositories
and who has which role there, with a sentence saying what the project is, which whoever grants
roles on it writes, and how many members it has: the people given a role on it, themselves or
through a group, not counting those given one on every project; the **access** page, the admins', the users and admins, the
roles, the groups and the roles given on every project.

A project can show a picture in place of its letter, wherever its mark appears.  Whoever grants
roles on it sets one with **change icon** on the projects page: a PNG, JPEG or WebP of 256 KiB at
most, or a Gravatar address, of which the server keeps a copy, fetched once, so that saving
again is what refreshes it.  Saving an address is the one time a person points the server at
something.  It reaches `gravatar.com`, `www.gravatar.com` or `secure.gravatar.com` on port 443,
through no proxy, so a deployment that filters where the server goes needs to allow them for
this to work.

Through the API:

```sh
SAARBAR_URL=http://localhost:8080                       # the server's address
auth="Authorization: Bearer $SAARBAR_TOKEN"             # a personal token, or the main one
curl -H "$auth" -X POST -d '{"slug": "storefront", "name": "Storefront"}' $SAARBAR_URL/v1/projects        # admin
curl -H "$auth" -X PATCH -d '{"description": "The analytics product"}' $SAARBAR_URL/v1/projects/storefront # access on storefront
curl -H "$auth" -X PUT  --data-binary @logo.png $SAARBAR_URL/v1/projects/storefront/icon                   # access on storefront
curl -H "$auth" -X DELETE $SAARBAR_URL/v1/projects/storefront/icon                                         # access on storefront
curl -H "$auth" -X PUT  $SAARBAR_URL/v1/projects/storefront/repositories/billing                           # admin: puts it in
curl -H "$auth" -X DELETE $SAARBAR_URL/v1/projects/storefront/repositories/billing                         # admin: unassigns it
curl -H "$auth" -X PUT  -d '{"permissions": ["read", "triage"]}' $SAARBAR_URL/v1/roles/triager              # admin
curl -H "$auth" -X POST -d '{"name": "security team"}' $SAARBAR_URL/v1/groups                               # admin
curl -H "$auth" -X PUT  "$SAARBAR_URL/v1/groups/security%20team/members/ana@example.com"                   # admin
curl -H "$auth" -X POST -d '{"role": "analyst", "group": "security team"}' $SAARBAR_URL/v1/grants           # admin: every project
curl -H "$auth" -X POST -d '{"role": "viewer", "login": "bob@example.com", "project": "storefront"}' \
  $SAARBAR_URL/v1/grants                                                                         # access on storefront
curl -H "$auth" -X PUT  $SAARBAR_URL/v1/admins/ana@example.com                                             # owner
curl -H "$auth"         $SAARBAR_URL/v1/me                                                                   # your projects and permissions
```

Removing someone from the users takes back their roles, groups and admin.

## Integrations

A program that writes back what it found, such as a platform that verifies the threats at
run time, gets a token of its own rather
than the main one, accepted on the routes it names and nowhere else, and is recorded by its
name: its decisions and notes read `verifier`, not "a token", and it is a reader of its own.

```yaml
auth:
  integrations:
    - name: verifier
      token_file: /run/secrets/saarbar_verifier_token
      routes:
        - GET /v1/threats
        - GET /v1/threats/{id}
        - GET /v1/organization/repositories
        - POST /v1/threats/triage
        - POST /v1/threats/{id}/notes
```

A route is written as the router registers it and the API page, `/api`, lists it: the
method and the path with its `{id}`; one the server does not have stops it starting.
Any other route answers 401, as no token does, on the main listener and the public one
alike.  The token goes in the `Authorization` header only, and must differ from every other
token.  A name is a lowercase word, so that it is never a login, and not `saarbar`.

An integration holds no role: on its routes it sees every project and what is unassigned.
The route is the whole limit, so a token accepted on `POST /v1/threats/triage` may take any
decision, and keeping the program from dismissing is its own doing.

An integration can also be held to some projects, by their slugs: it then sees and acts on
those alone, and what it creates lands there.  That is the token for a pipeline that
uploads its own image's SBOM:

```yaml
auth:
  integrations:
    - name: shop-images
      token_file: /run/secrets/saarbar_shop_images_token
      routes:
        - PUT /v1/vulns/{repository}/{branch}/sbom
      projects: [shop]
```

## Private repositories

The repositories the dashboard offers are cloned over HTTPS, at the address the GitHub API
gives, and the GitHub token authenticates the clone as it does the listing.  One
fine-grained token (Settings → Developer settings → Fine-grained tokens) does both:

- Resource owner: the organization.  Where the organization approves fine-grained tokens,
  the token does nothing until an owner has.
- Repository access: the repositories to check.  Only those are listed.
- Repository permissions: *Contents*, read-only, which brings *Metadata*, read-only.
  Nothing else, and no organization permission.

Such a token reads those repositories and cannot write to any.  It reaches git through its
environment, as the header of the requests to `https://github.com/` and no other host, so
it is written neither into a checkout nor onto a command line.

### A repository of the organization at an SSH address

The dashboard adds every repository of the organization at its HTTPS address.  A repository
keeps the address it was added with, though, and one a database holds at an SSH address,
from before the clones moved to HTTPS, is fetched over SSH with whatever key and
`known_hosts` the container's `ssh` finds.  Removing it and adding it again from the
dashboard moves it to HTTPS and the token above.

## Repositories on any git host

A repository the GitHub organization does not hold, on GitLab, Gitea, Forgejo, another
GitHub account or a plain git server, is added by an admin on the settings page, under
**Repositories added by hand**.  A server with no `github.organization` checks only these.
The server keeps the key or the credentials sealed under its secret key, so it needs one
first: make it with `openssl rand -base64 32`, name its file in `secrets.key_file` or set
`SAARBAR_SECRET_KEY`, and restart (see [models](models.md#api-keys-and-the-secret-key)).

**add a repository** asks how the server reaches it:

- **Deploy key**, over SSH.  Give the SSH address, `git@gitlab.example.org:group/repo.git` or
  `ssh://git@git.example.org:2222/group/repo.git`.  The server makes a key pair and shows the
  public key: give it to the repository as a read-only deploy key, then **check access**.

  | Host    | Where the deploy key goes                                    |
  |---------|--------------------------------------------------------------|
  | GitHub  | the repository's Settings → Deploy keys → Add deploy key     |
  | GitLab  | the project's Settings → Repository → Deploy keys            |
  | Gitea   | the repository's Settings → Deploy keys → Add deploy key     |
  | Forgejo | the repository's Settings → Deploy keys → Add deploy key     |

  Leave write access off: the server only reads.  The host's own SSH keys are trusted at the
  first contact and held to from then on; the row shows their fingerprints, to compare with
  what the host publishes.  A host that changes its keys fails the checks until **key** →
  **forget the host's keys**, after which the next contact trusts the new ones.
- **Token**, over HTTPS.  Give the HTTPS address, `https://gitlab.example.org/group/repo.git`,
  the host, and a token that reads the repository: on GitHub a fine-grained token with
  *Contents* read-only, on GitLab a project or personal access token with `read_repository`,
  on Gitea and Forgejo an access token with *repository* read, given with the account that
  made it.  The server checks the token against the host before keeping it.
- **User and password**, over HTTPS, for a host that gives no token.

The address never holds the credentials: `https://user:token@…` is refused.  Once the access
is checked, the dialog lists the repository's branches to watch, and they are checked from
then on as any other.  A person who may add branches to the repository's project adds more
of them later, from the dashboard's API as from the settings page's **branches**; only an
admin adds a repository or changes its key or credentials.  **remove** removes the
repository, its branches and their history, and the key or the credentials.

A branch's page links the branch and its commits to the repository's pages on GitHub, GitLab,
Gitea or Forgejo; a plain git server gets no links.

