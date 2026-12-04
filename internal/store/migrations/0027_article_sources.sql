-- The article watch's sources and how it reads them, kept by the settings page.  The first
-- start fills them from config.yaml's articles section; from then on the page rules, and
-- article_settings, whose one row records that, keeps the removal of every source from
-- bringing the configuration's back.  A source's name keys the articles read from it and
-- their record, so removing the row keeps both.  read_* is the source's last reading, for
-- the page to show.  An older binary after a rollback ignores both tables and reads its
-- sources from the configuration, as it did.
CREATE TABLE article_source (
  name        TEXT PRIMARY KEY,
  url         TEXT NOT NULL,
  origin      TEXT NOT NULL DEFAULT '',
  added_by    TEXT NOT NULL,
  added_at    TEXT NOT NULL,
  paused_by   TEXT NOT NULL DEFAULT '',
  paused_at   TEXT NOT NULL DEFAULT '',
  read_at     TEXT NOT NULL DEFAULT '',
  read_items  INTEGER NOT NULL DEFAULT 0,
  read_error  TEXT NOT NULL DEFAULT '',
  read_ok_at  TEXT NOT NULL DEFAULT ''
);

CREATE TABLE article_settings (
  id              INTEGER PRIMARY KEY CHECK (id = 1),
  period_s        INTEGER NOT NULL,
  prefilter       INTEGER NOT NULL,
  budget_articles INTEGER NOT NULL DEFAULT 0,
  budget_tokens   INTEGER NOT NULL DEFAULT 0,
  updated_by      TEXT NOT NULL,
  updated_at      TEXT NOT NULL
);
