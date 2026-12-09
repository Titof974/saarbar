-- How the reconciliation of the inventories with the articles already read last went, in
-- one row: when the first one completed, whose matches are recorded without notifying them
-- so that an upgrade does not send every match a history of articles holds at once; when
-- one last completed; and why the last one failed, empty when it did not.
CREATE TABLE retrospective_state (
  id              INTEGER PRIMARY KEY CHECK (id = 1),
  bootstrapped_at TEXT,
  last_success_at TEXT,
  last_run_at     TEXT,
  last_error      TEXT NOT NULL DEFAULT ''
);
