-- The git repositories whose tags the server watches.
--
-- tag_watch gives a git repository the server holds branches, of source tag, that are its
-- tags the rules select: rules is a list of them, as JSON, each a regular expression taking
-- the version out of a tag's name, a range of versions, how many of the latest are kept, and
-- by which line, major, minor or patch, they are counted.  targets are the notification
-- targets each branch the watch adds is given, as JSON.  listed_at and list_error say how the
-- last reading of the repository's tags went, and list_note what it left out.
--
-- A table of its own, so that an older binary after a rollback ignores it: it goes on
-- checking the tags' branches, which git fetches by name, and adds or deletes none.
CREATE TABLE tag_watch (
  repository_id INTEGER PRIMARY KEY REFERENCES repository(id),
  rules         TEXT NOT NULL DEFAULT '[]',
  targets       TEXT NOT NULL DEFAULT '[]',
  listed_at     TEXT,
  list_error    TEXT,
  list_note     TEXT,
  created_by    TEXT NOT NULL,
  created_at    TEXT NOT NULL,
  updated_by    TEXT NOT NULL,
  updated_at    TEXT NOT NULL
);
