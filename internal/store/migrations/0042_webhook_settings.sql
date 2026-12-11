-- The webhooks as the settings page keeps them.  incoming_webhook is a forge whose
-- deliveries the server reads, at /v1/webhooks/<forge>: the secret they are signed with,
-- sealed with a key the database does not hold, and the events acted on, comma-separated.
-- outgoing_webhook_settings is where a branch's webhook targets may post and what signs
-- their bodies; until the page saves it, config.yaml's webhooks applies.  Tables of their
-- own, so that an older binary after a rollback ignores them, reading no delivery and
-- posting as config.yaml says.
CREATE TABLE incoming_webhook (
  forge       TEXT PRIMARY KEY,
  secret      TEXT NOT NULL,
  secret_hint TEXT NOT NULL,
  events      TEXT NOT NULL,
  updated_by  TEXT NOT NULL,
  updated_at  TEXT NOT NULL
);
CREATE TABLE outgoing_webhook_settings (
  id          INTEGER PRIMARY KEY CHECK (id = 1),
  hosts       TEXT NOT NULL,
  secret      TEXT NOT NULL DEFAULT '',
  secret_hint TEXT NOT NULL DEFAULT '',
  updated_by  TEXT NOT NULL,
  updated_at  TEXT NOT NULL
);
