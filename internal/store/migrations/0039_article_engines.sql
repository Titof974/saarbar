-- The article engines: other saarbar servers whose article feed this one takes, beside or
-- in place of reading the sources with its own model, each as an admin adds it on the
-- settings page.  The token is sealed under the server's secret key.  After is the number
-- of the last reading taken, so that the next asks for what was read after; it starts
-- again from none when the address changes, the numbers being another server's.  A table
-- added, so that an older binary after a rollback still reads the database, and takes
-- nothing.
CREATE TABLE article_engine (
  name        TEXT PRIMARY KEY,
  url         TEXT NOT NULL,
  token       TEXT NOT NULL DEFAULT '',
  token_hint  TEXT NOT NULL DEFAULT '',
  after       INTEGER NOT NULL DEFAULT 0,
  added_by    TEXT NOT NULL,
  added_at    TEXT NOT NULL,
  paused_by   TEXT NOT NULL DEFAULT '',
  paused_at   TEXT NOT NULL DEFAULT '',
  taken_at    TEXT NOT NULL DEFAULT '',
  taken_items INTEGER NOT NULL DEFAULT 0,
  taken_error TEXT NOT NULL DEFAULT '',
  taken_ok_at TEXT NOT NULL DEFAULT ''
);
