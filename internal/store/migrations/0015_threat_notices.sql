-- What each notification target was told, or deliberately not told, of each threat on a
-- branch, and at which maturity and impact: an alert sent at once, a change re-notified,
-- a line of a digest, or a state recorded without a message (the feed, a baseline).  A
-- later change is measured against the last of these, and names the one before it.
CREATE TABLE threat_notice (
  id          INTEGER PRIMARY KEY,
  target_id   INTEGER NOT NULL REFERENCES notification_target(id) ON DELETE CASCADE,
  branch_id   INTEGER NOT NULL REFERENCES branch(id) ON DELETE CASCADE,
  threat      TEXT NOT NULL,
  names       TEXT NOT NULL,
  severity    TEXT NOT NULL,
  summary     TEXT NOT NULL,
  maturity    TEXT NOT NULL,
  impact      TEXT NOT NULL,
  rule        TEXT NOT NULL,
  kind        TEXT NOT NULL,
  previous_id INTEGER REFERENCES threat_notice(id) ON DELETE SET NULL,
  created_at  TEXT NOT NULL,
  sent_at     TEXT,
  error       TEXT
);
CREATE INDEX threat_notice_by_target ON threat_notice (target_id, branch_id, id);
CREATE INDEX threat_notice_pending ON threat_notice (kind, sent_at);
