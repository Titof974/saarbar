-- Every change of what the evidence establishes of a threat on a branch: its impact and
-- maturity, from what to what, by which rule of which policy, on what evidence, when.
-- Appended to, never rewritten: the history is the audit.
CREATE TABLE maturity_transition (
  id                INTEGER PRIMARY KEY,
  branch_id         INTEGER NOT NULL REFERENCES branch(id) ON DELETE CASCADE,
  threat            TEXT NOT NULL,
  names             TEXT NOT NULL,
  impact            TEXT NOT NULL,
  maturity          TEXT NOT NULL,
  previous_impact   TEXT,
  previous_maturity TEXT,
  rule              TEXT NOT NULL,
  evidence          TEXT NOT NULL,
  policy            TEXT NOT NULL,
  at                TEXT NOT NULL
);
CREATE INDEX maturity_transition_by_branch ON maturity_transition (branch_id, id);
