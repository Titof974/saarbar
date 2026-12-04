CREATE TABLE repository (
  id          INTEGER PRIMARY KEY,
  name        TEXT NOT NULL UNIQUE,
  repo_url    TEXT NOT NULL,
  disabled_at TEXT
);

-- A branch is the dashboard's, which the scheduler checks on a period, or a request's,
-- which it leaves alone.
CREATE TABLE branch (
  id             INTEGER PRIMARY KEY,
  repository_id  INTEGER NOT NULL REFERENCES repository(id),
  name           TEXT NOT NULL,
  check_period_s INTEGER,
  disabled_at    TEXT,
  source         TEXT NOT NULL,
  UNIQUE (repository_id, name)
);

CREATE TABLE notification_target (
  id        INTEGER PRIMARY KEY,
  branch_id INTEGER NOT NULL REFERENCES branch(id),
  medium    TEXT NOT NULL,
  address   TEXT NOT NULL,
  UNIQUE (branch_id, medium, address)
);

-- The packages a check found, vulnerable or not.  Consecutive checks of a branch mostly
-- find the same packages, so an inventory is stored once under the digest of its content
-- and every check that found exactly it references it.
CREATE TABLE inventory (
  id     INTEGER PRIMARY KEY,
  digest TEXT NOT NULL UNIQUE
);

CREATE TABLE inventory_package (
  inventory_id      INTEGER NOT NULL REFERENCES inventory(id) ON DELETE CASCADE,
  ecosystem         TEXT NOT NULL,
  name              TEXT NOT NULL,
  version           TEXT NOT NULL,
  source_path       TEXT NOT NULL DEFAULT '',
  dependency_groups TEXT,
  PRIMARY KEY (inventory_id, ecosystem, name, version, source_path)
) WITHOUT ROWID;
CREATE INDEX inventory_package_by_name ON inventory_package (name COLLATE NOCASE, ecosystem);

-- The revision is what a check scanned, whatever kind of subject was scanned.
-- inventory_id is null for a check that failed.
CREATE TABLE check_run (
  id               INTEGER PRIMARY KEY,
  branch_id        INTEGER NOT NULL REFERENCES branch(id),
  status           TEXT NOT NULL,
  trigger          TEXT NOT NULL,
  queued_at        TEXT NOT NULL,
  started_at       TEXT,
  finished_at      TEXT,
  revision         TEXT,
  commit_tags      TEXT,
  scanner_version  TEXT,
  error            TEXT,
  pull_request_url TEXT,
  n_critical       INTEGER NOT NULL DEFAULT 0,
  n_high           INTEGER NOT NULL DEFAULT 0,
  n_medium         INTEGER NOT NULL DEFAULT 0,
  n_low            INTEGER NOT NULL DEFAULT 0,
  n_unknown        INTEGER NOT NULL DEFAULT 0,
  n_ignored        INTEGER NOT NULL DEFAULT 0,
  raw_output       BLOB,
  inventory_id     INTEGER REFERENCES inventory(id)
);
CREATE INDEX check_run_timeline ON check_run (branch_id, queued_at DESC);
CREATE INDEX check_run_inventory ON check_run (inventory_id);

-- new and lapsed are null where a finding has nothing to be compared against: the first
-- check of a branch, which is neither new nor not new, and a finding the checkout's
-- configuration suppresses.
CREATE TABLE finding (
  id            INTEGER PRIMARY KEY,
  check_run_id  INTEGER NOT NULL REFERENCES check_run(id) ON DELETE CASCADE,
  osv_id        TEXT NOT NULL,
  aliases       TEXT,
  ecosystem     TEXT NOT NULL,
  package       TEXT NOT NULL,
  version       TEXT NOT NULL,
  fixed_version TEXT,
  severity      TEXT NOT NULL,
  cvss_score    REAL,
  cvss_vector   TEXT,
  summary       TEXT,
  source_path   TEXT,
  ignored       INTEGER NOT NULL DEFAULT 0,
  ignore_reason TEXT,
  ignore_until  TEXT,
  new           INTEGER,
  lapsed        INTEGER,
  UNIQUE (check_run_id, osv_id, ecosystem, package, version, source_path)
);
CREATE INDEX finding_by_ecosystem ON finding (check_run_id, ecosystem);
CREATE INDEX finding_identity     ON finding (check_run_id, ecosystem, package, osv_id);

CREATE TABLE notification (
  id           INTEGER PRIMARY KEY,
  check_run_id INTEGER NOT NULL REFERENCES check_run(id) ON DELETE CASCADE,
  target_id    INTEGER NOT NULL REFERENCES notification_target(id),
  new_findings INTEGER NOT NULL,
  sent_at      TEXT,
  error        TEXT,
  UNIQUE (check_run_id, target_id)
);

-- Where each advisory feed was last read up to, and how its last reading went.
CREATE TABLE feed (
  name      TEXT PRIMARY KEY,
  position  TEXT,
  polled_at TEXT,
  error     TEXT
);

-- An advisory found to affect a package in the current inventory of a branch, between two
-- checks.  One row per branch and installed package, so an advisory modified again is not
-- matched, nor notified, twice.
CREATE TABLE advisory_match (
  id            INTEGER PRIMARY KEY,
  branch_id     INTEGER NOT NULL REFERENCES branch(id) ON DELETE CASCADE,
  check_run_id  INTEGER REFERENCES check_run(id) ON DELETE SET NULL,
  osv_id        TEXT NOT NULL,
  aliases       TEXT,
  modified      TEXT,
  ecosystem     TEXT NOT NULL,
  package       TEXT NOT NULL,
  version       TEXT NOT NULL,
  source_path   TEXT NOT NULL DEFAULT '',
  fixed_version TEXT,
  severity      TEXT NOT NULL,
  cvss_score    REAL,
  cvss_vector   TEXT,
  summary       TEXT,
  undetermined  INTEGER NOT NULL DEFAULT 0,
  matched_at    TEXT NOT NULL,
  UNIQUE (branch_id, osv_id, ecosystem, package, version, source_path)
);
CREATE INDEX advisory_match_recent ON advisory_match (matched_at DESC);

CREATE TABLE advisory_notification (
  match_id  INTEGER NOT NULL REFERENCES advisory_match(id) ON DELETE CASCADE,
  target_id INTEGER NOT NULL REFERENCES notification_target(id) ON DELETE CASCADE,
  sent_at   TEXT,
  error     TEXT,
  PRIMARY KEY (match_id, target_id)
);

-- An article of a source, once seen.  What a model extracted from it is kept with it, so
-- the dashboard can show why a branch was or was not matched.
CREATE TABLE article (
  id            INTEGER PRIMARY KEY,
  source        TEXT NOT NULL,
  guid          TEXT NOT NULL,
  url           TEXT,
  title         TEXT,
  published     TEXT,
  seen_at       TEXT NOT NULL,
  -- baseline: older than the first reading reaches; unrelated: names no installed
  -- package; pending: to be read by the model; extracted; failed.
  state         TEXT NOT NULL,
  attempts      INTEGER NOT NULL DEFAULT 0,
  error         TEXT,
  extractor     TEXT,
  vulnerability INTEGER,
  summary       TEXT,
  severity      TEXT,
  ids           TEXT,
  packages      TEXT,
  UNIQUE (source, guid)
);
CREATE INDEX article_recent ON article (seen_at DESC);

-- A package an article reports affected, installed in the current inventory of a branch.
CREATE TABLE article_match (
  id            INTEGER PRIMARY KEY,
  article_id    INTEGER NOT NULL REFERENCES article(id) ON DELETE CASCADE,
  branch_id     INTEGER NOT NULL REFERENCES branch(id) ON DELETE CASCADE,
  check_run_id  INTEGER REFERENCES check_run(id) ON DELETE SET NULL,
  ecosystem     TEXT NOT NULL,
  package       TEXT NOT NULL,
  version       TEXT NOT NULL,
  source_path   TEXT NOT NULL DEFAULT '',
  fixed_version TEXT,
  undetermined  INTEGER NOT NULL DEFAULT 0,
  matched_at    TEXT NOT NULL,
  UNIQUE (article_id, branch_id, ecosystem, package, version, source_path)
);
CREATE INDEX article_match_recent ON article_match (matched_at DESC);

CREATE TABLE article_notification (
  match_id  INTEGER NOT NULL REFERENCES article_match(id) ON DELETE CASCADE,
  target_id INTEGER NOT NULL REFERENCES notification_target(id) ON DELETE CASCADE,
  sent_at   TEXT,
  error     TEXT,
  PRIMARY KEY (match_id, target_id)
);
