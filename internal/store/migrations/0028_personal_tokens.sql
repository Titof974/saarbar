-- The tokens people make for themselves, to call the API and the MCP endpoint as who they
-- are, with what their roles allow: Claude Code, Codex or a script of theirs.  Only a hash
-- of each is kept, with the first characters to tell it apart by.  An older binary after a
-- rollback ignores the table, and the tokens let no one in until it is back.
CREATE TABLE personal_token (
  id           INTEGER PRIMARY KEY,
  login        TEXT NOT NULL COLLATE NOCASE,
  name         TEXT NOT NULL,
  hash         TEXT NOT NULL UNIQUE,
  hint         TEXT NOT NULL,
  created_at   TEXT NOT NULL,
  last_used_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX personal_token_by_login ON personal_token (login);
