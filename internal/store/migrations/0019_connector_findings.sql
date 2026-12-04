-- What a connector's platform reports of a branch: each vulnerability it finds in a
-- component, with the identifiers it gives, and its own analysis.  Replaced whole at each
-- synchronization, and compared with what the server's own checks find.
CREATE TABLE connector_finding (
  id            INTEGER PRIMARY KEY,
  connector     TEXT NOT NULL,
  branch_id     INTEGER NOT NULL REFERENCES branch(id) ON DELETE CASCADE,
  vulnerability TEXT NOT NULL,
  source        TEXT NOT NULL,
  names         TEXT NOT NULL,
  component     TEXT NOT NULL,
  version       TEXT NOT NULL,
  purl          TEXT NOT NULL,
  severity      TEXT NOT NULL,
  analysis      TEXT NOT NULL,
  suppressed    INTEGER NOT NULL,
  synced_at     TEXT NOT NULL
);
CREATE INDEX connector_finding_by_branch ON connector_finding (branch_id, connector);
