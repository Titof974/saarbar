-- An alert is the life of an actionable notification: a threat told at once on a branch,
-- OPEN until someone acknowledges it, RESOLVED when the threat no longer affects the
-- branch or someone says it is dealt with.  One open per threat and branch at most; one
-- that rises again after being resolved opens anew, naming the one before.
CREATE TABLE threat_alert (
  id              INTEGER PRIMARY KEY,
  branch_id       INTEGER NOT NULL REFERENCES branch(id) ON DELETE CASCADE,
  threat          TEXT NOT NULL,
  names           TEXT NOT NULL,
  severity        TEXT NOT NULL,
  summary         TEXT NOT NULL,
  maturity        TEXT NOT NULL,
  state           TEXT NOT NULL,
  opened_at       TEXT NOT NULL,
  acknowledged_by TEXT,
  acknowledged_at TEXT,
  resolved_by     TEXT,
  resolved_at     TEXT,
  escalated_at    TEXT,
  previous_id     INTEGER REFERENCES threat_alert(id) ON DELETE SET NULL
);
CREATE INDEX threat_alert_by_state ON threat_alert (state, branch_id);

-- Every change of an alert's state, by whom, why: the audit.
CREATE TABLE threat_alert_event (
  id       INTEGER PRIMARY KEY,
  alert_id INTEGER NOT NULL REFERENCES threat_alert(id) ON DELETE CASCADE,
  state    TEXT NOT NULL,
  by       TEXT NOT NULL,
  note     TEXT NOT NULL,
  at       TEXT NOT NULL
);
CREATE INDEX threat_alert_event_by_alert ON threat_alert_event (alert_id, id);
