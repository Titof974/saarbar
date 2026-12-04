-- The embeddings of what the server holds, for search by meaning.  A namespace is a model,
-- its revision, the dimension and the preprocessing policy: vectors of two namespaces are
-- never compared, and a change of any of them indexes everything anew beside the old.
-- An object is an article or a threat, by its id; a long one is cut into chunks.
CREATE TABLE embedding (
  id           INTEGER PRIMARY KEY,
  namespace    TEXT NOT NULL,
  kind         TEXT NOT NULL,
  ref          TEXT NOT NULL,
  chunk        INTEGER NOT NULL,
  span         TEXT NOT NULL,
  content_hash TEXT NOT NULL,
  model        TEXT NOT NULL,
  revision     TEXT,
  dimension    INTEGER NOT NULL,
  policy       TEXT NOT NULL,
  vector       BLOB NOT NULL,
  created_at   TEXT NOT NULL,
  validated_at TEXT NOT NULL,
  UNIQUE (namespace, kind, ref, chunk)
);
