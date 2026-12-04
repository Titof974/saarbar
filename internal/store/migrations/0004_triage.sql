-- What someone decided of a threat on a branch: that it does not apply to it (dismiss),
-- that it does (confirm), or to take a decision back (reopen).  Decisions are only ever
-- added, so a threat's history is kept; the most recent one naming the threat holds.
CREATE TABLE triage (
  id        INTEGER PRIMARY KEY,
  branch_id INTEGER NOT NULL REFERENCES branch(id) ON DELETE CASCADE,
  -- The ids the threat was known by when decided, as a JSON list compared without case.
  ids       TEXT NOT NULL,
  action    TEXT NOT NULL,
  reason    TEXT NOT NULL,
  -- A dismissal holds until the end of this day, and indefinitely without one.
  until     TEXT,
  by        TEXT NOT NULL,
  at        TEXT NOT NULL
);
CREATE INDEX triage_by_branch ON triage (branch_id, at DESC, id DESC);
