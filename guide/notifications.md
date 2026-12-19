# Notifications

What is told, when, and to whom: e-mail, Google Chat, Slack, Microsoft Teams, Discord, Telegram and webhooks.

## What is notified, and when

A notification's targets are told of a threat according to its **maturity** on the branch:
how strongly the evidence ties it there.  By default:

- **HIGH** (a database's record matches an installed version, on good evidence) is told at
  once, by the check or the watch that found it;
- **MEDIUM** (weaker evidence, articles only, a distribution's backport uncertain) waits for
  the day's **digest**, sent at 09:00 in the configured timezone, one message per branch;
- **LOW** (the package is installed, its version not confirmed affected) is told to no one
  and stays on the threats page;
- a **critical** threat no database confirms yet is told at once, labelled
  *precautionary*;
- what CISA lists as exploited is told at once, as before.

What each target was told is kept, per threat and branch, and a threat is told again only
on a **material change**: its maturity rising (MEDIUM to HIGH: told at once, naming the
digest it was in), the branch becoming affected, or a threat that was told no longer
affecting the branch (fixed, dismissed, or no longer found).  A change that is not material,
a maturity falling, is recorded and told to no one, and an unchanged threat is never told
twice.  These are checked every five minutes.  A target added to a branch starts from the
threats as they stand and is told only what changes after.  EPSS orders what a message
lists; it never changes a threat's maturity or its route.

A threat told at once opens an **alert** on its branch: **OPEN** until someone acknowledges
it from the threat's page, **RESOLVED** by hand or by itself when the threat no longer
affects the branch, and opened anew, naming the one before, if it comes back.  A HIGH alert
left unacknowledged for 24 hours is told again, once.  The dashboard counts the open
alerts, the threats page filters on them, and `GET /v1/alerts` lists them;
`POST /v1/alerts/<id>/acknowledge`, `/resolve` and `/reopen`, with an optional `note`, move
them, each change kept with who made it.

```yaml
notifications:
  policy: {HIGH: alert, MEDIUM: digest, LOW: feed}   # each: alert, digest or feed
  precautionary: true
  digest_at: "09:00"
  escalate_after: 24h      # 0 never
  # immediate: true        # tell everything at once, as before the policy
```

## Google Chat

A branch can post its new vulnerabilities to a Google Chat space through an incoming
webhook.  In the space, open the space's menu, then "Apps & integrations", "Webhooks", and
add one.  Paste the URL Chat gives into the "Notifications" dialog of the branch, or into
the dialog that adds branches.

The URL lets anyone post into the space; the dashboard never shows it again.

## Slack, Teams, Discord and Telegram

The "Notifications" dialog of a branch also posts to:

- **Slack**: in Slack, create an app with an incoming webhook for the channel and paste its
  `https://hooks.slack.com/services/…` URL;
- **Microsoft Teams**: in the channel, add the workflow "Post to a channel when a webhook
  request is received" and paste the URL it gives (the old Office 365 connector webhooks
  are retired by Microsoft, and refused);
- **Discord**: in the channel's settings, Integrations, create a webhook and paste its URL;
  the messages mention no one;
- **Telegram**: create a bot with BotFather, give the server its token under
  `telegram.bot_token_file`, add the bot to the chat, and enter the chat's id (or `@name`
  for a public channel).

Like a Chat webhook, a URL is never shown again, only its service and its last characters.
`POST /v1/vulns/<repository>/<branch>/notify/slack` (or `teams`, `discord`, `telegram`)
with `{"address": "…"}` adds one.

**Send a test**, beside each target in the dialog and on the branch page's notifications
tab, sends it a short message there and then, to see that it arrives; it is not recorded
with what was notified.  `POST /v1/vulns/<repository>/<branch>/notify/test` with the
target's `{"medium": "slack", "id": 3}` (or `{"medium": "email", "address": "…"}`) does the
same, answering 409 when the server has no way to send that medium and 502 when sending failed.
A target is sent one test a minute, and one person may send ten: past that the answer is 429
and says how long to wait.  Who sent each test is in the audit log.

## Webhooks

For another system to act on what Saarbar finds (a ticketing tool, an automation, a threat
intelligence platform), a branch can post every message as JSON to an HTTPS address.  The
server posts only to the hosts an owner allows, on the settings page under **webhooks**, or
in config.yaml under `webhooks.hosts` until the page saves its own, which the server warns
of as it starts once the two differ.  A host the page allows is held to the outside of the
server's network, whatever its name resolves to; only config.yaml's may lead inside.  The
"Notifications" dialog of a branch offers webhooks once one is allowed, and
`POST /v1/vulns/<repository>/<branch>/notify/webhook` adds one.  Like a Chat webhook, the URL
is never shown again, only its host and its last characters.

Each request is a POST of:

```json
{"subject": "[saarbar] shop/main: known exploited, 1 critical",
 "text": "the message as e-mail sends it",
 "event": {"kind": "check", "repository": "shop", "branch": "main",
           "url": "https://saarbar.example.org/dashboard/shop/main#check=42",
           "check": {…}, "findings": [{…, "exploitation": {…}}]},
 "sent_at": "2026-10-25T12:00:00Z"}
```

`event.kind` is `check` (with `check` and `findings`), `advisory` (with `advisories`),
`article` (with `article` and `packages`, unconfirmed), `exploited` (with `findings`),
`change` or `digest` (with `threats`: each threat's state as the ledger records it, a change
naming the notice before it in `previous_id`), `escalation` (with `alerts`), or `test` (a
test asked for, with nothing else), and is also sent
as `X-Saarbar-Event`.  With a secret, which the settings page makes and shows once, or
`webhooks.secret` until the page saves its own, `X-Saarbar-Signature` is
`sha256=` and the hex HMAC-SHA256 of the body under it, for the receiver to check.  A
delivery answered other than 2xx is a failed notification, as an e-mail refused is;
redirects are not followed.
