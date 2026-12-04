-- The conversations people have with ask: a question and its follow-ups, each answer kept
-- whole, as JSON, with the repositories its evidence came from, so that an answer is shown
-- only while its asker still sees them.  A conversation is its owner's alone.  An older
-- binary after a rollback ignores both tables and answers one question at a time, as it did.
CREATE TABLE conversation (
  id         INTEGER PRIMARY KEY,
  owner      TEXT NOT NULL,
  title      TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX conversation_by_owner ON conversation (owner, updated_at);

CREATE TABLE conversation_turn (
  conversation INTEGER NOT NULL REFERENCES conversation(id) ON DELETE CASCADE,
  position     INTEGER NOT NULL,
  question     TEXT NOT NULL,
  focus        TEXT NOT NULL DEFAULT '',
  repositories TEXT NOT NULL DEFAULT '[]',
  asked_at     TEXT NOT NULL,
  answer       TEXT NOT NULL,
  PRIMARY KEY (conversation, position)
);
