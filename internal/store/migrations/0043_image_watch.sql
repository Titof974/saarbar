-- The container images the server watches, and the logins it reads registries with.
--
-- image_watch makes a repository of an image, with no address: its branches, of source
-- image, are the image's tags it follows, or one digest, each pulled from the registry and
-- scanned by a check.  reference is the image without a tag, as docker.io/library/nginx;
-- mode is which tags are followed: all of them, those the regular expression in pattern
-- matches, the one tag in pattern, or the one digest in pattern.  platform is what a
-- multi-platform image is read for.  targets are the notification targets each branch the
-- watch adds is given, as JSON.  listed_at and list_error say how the last reading of the
-- registry's tags went, and list_note what it left out.
--
-- registry_login is a registry's host and the login it is read with: a user, and a password
-- or a token, sealed with a key the database does not hold.
--
-- Tables of their own, so that an older binary after a rollback ignores them: it fails the
-- checks of an image's branches, having nothing to clone, until it is back.
CREATE TABLE image_watch (
  repository_id INTEGER PRIMARY KEY REFERENCES repository(id),
  reference     TEXT NOT NULL,
  mode          TEXT NOT NULL,
  pattern       TEXT NOT NULL DEFAULT '',
  platform      TEXT NOT NULL,
  targets       TEXT NOT NULL DEFAULT '[]',
  listed_at     TEXT,
  list_error    TEXT,
  list_note     TEXT,
  created_by    TEXT NOT NULL,
  created_at    TEXT NOT NULL,
  updated_by    TEXT NOT NULL,
  updated_at    TEXT NOT NULL
);

CREATE TABLE registry_login (
  host        TEXT PRIMARY KEY,
  username    TEXT NOT NULL,
  secret      TEXT NOT NULL,
  secret_hint TEXT NOT NULL,
  updated_by  TEXT NOT NULL,
  updated_at  TEXT NOT NULL
);
