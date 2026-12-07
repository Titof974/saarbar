-- How the server reaches a repository an admin added by hand, on a host other than the
-- GitHub organization: over SSH with a key pair it made, or over HTTPS with a token or a
-- password.  secret is sealed with a key the database does not hold: the private key, the
-- token or the password.  host_keys are the SSH host's keys as found at the first contact,
-- which later contacts are held to.  A repository of the organization has no row here.  An
-- older binary after a rollback ignores the table, and fails to clone these repositories
-- until it is back.
CREATE TABLE repository_access (
  repository_id INTEGER PRIMARY KEY REFERENCES repository(id),
  method        TEXT NOT NULL,
  host          TEXT NOT NULL DEFAULT '',
  username      TEXT NOT NULL DEFAULT '',
  secret        TEXT NOT NULL DEFAULT '',
  secret_hint   TEXT NOT NULL DEFAULT '',
  public_key    TEXT NOT NULL DEFAULT '',
  host_keys     TEXT NOT NULL DEFAULT '',
  created_by    TEXT NOT NULL,
  created_at    TEXT NOT NULL,
  updated_by    TEXT NOT NULL,
  updated_at    TEXT NOT NULL
);
