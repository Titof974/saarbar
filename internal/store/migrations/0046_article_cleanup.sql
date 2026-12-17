-- How the articles are cleaned up, as an admin sets it on the settings page: those seen more
-- than so many days ago, the oldest past so many articles, and the oldest past so many
-- megabytes the articles' tables take, each 0 for no bound.  And what is left of an article
-- cleaned up: its source and guid, so that a feed still listing it does not have it recorded
-- and read again as new.  Tables of their own, so that an older binary after a rollback
-- ignores them.
CREATE TABLE article_cleanup (
  id            INTEGER PRIMARY KEY CHECK (id = 1),
  keep_days     INTEGER NOT NULL DEFAULT 0,
  keep_articles INTEGER NOT NULL DEFAULT 0,
  keep_mb       INTEGER NOT NULL DEFAULT 0,
  updated_by    TEXT NOT NULL,
  updated_at    TEXT NOT NULL
);

CREATE TABLE article_pruned (
  source    TEXT NOT NULL,
  guid      TEXT NOT NULL,
  pruned_at TEXT NOT NULL,
  PRIMARY KEY (source, guid)
) WITHOUT ROWID;
