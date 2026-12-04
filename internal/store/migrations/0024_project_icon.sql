-- A project's picture, in place of its letter.  It stands apart from project, which every page
-- reads, so no list reads an image, and an older binary after a rollback goes on ignoring it.
-- The body is the last column because SQLite reaches a column by walking what comes before
-- it, so the reads that leave the body out would otherwise read it anyway.
CREATE TABLE project_icon (
  project INTEGER PRIMARY KEY REFERENCES project(id) ON DELETE CASCADE,
  type    TEXT NOT NULL,
  digest  TEXT NOT NULL,
  source  TEXT NOT NULL,
  address TEXT,
  set_at  TEXT NOT NULL,
  body    BLOB NOT NULL
);
