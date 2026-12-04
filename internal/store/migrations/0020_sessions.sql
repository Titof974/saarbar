-- The sessions of the people signed in through an identity provider, on the public address.
-- Only a hash of a session's id is kept: the id itself is the cookie's value, and a copy of
-- the database is then no way into the server.
CREATE TABLE session (
  id_hash    TEXT PRIMARY KEY,
  login      TEXT NOT NULL COLLATE NOCASE,
  name       TEXT NOT NULL,
  provider   TEXT NOT NULL,
  created_at TEXT NOT NULL,
  seen_at    TEXT NOT NULL,
  expires_at TEXT NOT NULL
);
CREATE INDEX session_by_login ON session (login);

-- What happened to who may get in: sign-ins, the ones refused, sign-outs, and the main token
-- used from the public address.
CREATE TABLE audit_event (
  id      INTEGER PRIMARY KEY,
  at      TEXT NOT NULL,
  kind    TEXT NOT NULL,
  login   TEXT NOT NULL,
  address TEXT NOT NULL,
  detail  TEXT NOT NULL
);
CREATE INDEX audit_event_by_time ON audit_event (at);
