-- How far a decision reaches: the branch it was made on, every branch of that branch's
-- repository, or every branch.  An override names the maturity, and optionally the impact,
-- an analyst sets.
ALTER TABLE triage ADD COLUMN scope TEXT NOT NULL DEFAULT 'branch';
ALTER TABLE triage ADD COLUMN maturity TEXT;
ALTER TABLE triage ADD COLUMN impact TEXT;

-- An analyst's internal note on a threat: discussion, not evidence.
CREATE TABLE threat_note (
  id   INTEGER PRIMARY KEY,
  ids  TEXT NOT NULL,
  body TEXT NOT NULL,
  by   TEXT NOT NULL,
  at   TEXT NOT NULL
);

-- What a reader marked of a threat, by each of its names: read, and followed.
CREATE TABLE threat_mark (
  login    TEXT NOT NULL,
  name     TEXT NOT NULL,
  read_at  TEXT,
  followed INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (login, name)
);
