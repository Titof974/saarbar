-- The model providers set on the settings page, and the model each task uses: reading
-- articles, answering questions, embeddings.  A provider's API key is sealed with a key the
-- database does not hold, and key_hint keeps its last characters to show; config_key names
-- the configuration's key a provider reads instead, when the server had none to seal with.
-- model_settings records that the first start turned the configuration's models into these
-- rows, so that removing them all later does not bring the configuration's back.  An older
-- binary after a rollback ignores the three tables and reads its models from the
-- configuration, as it did.
CREATE TABLE model_provider (
  id         INTEGER PRIMARY KEY,
  name       TEXT NOT NULL UNIQUE,
  kind       TEXT NOT NULL,
  url        TEXT NOT NULL DEFAULT '',
  api_key    TEXT NOT NULL DEFAULT '',
  key_hint   TEXT NOT NULL DEFAULT '',
  config_key TEXT NOT NULL DEFAULT '',
  origin     TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_by TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE model_task (
  task       TEXT PRIMARY KEY,
  provider   INTEGER NOT NULL REFERENCES model_provider(id),
  model      TEXT NOT NULL,
  options    TEXT NOT NULL DEFAULT '{}',
  updated_by TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE model_settings (
  id        INTEGER PRIMARY KEY CHECK (id = 1),
  seeded_at TEXT NOT NULL
);
