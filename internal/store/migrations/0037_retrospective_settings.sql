-- How the inventories are matched against the articles already read, as the settings page
-- keeps it: whether they are, whether a match so found is notified, and how often every
-- inventory is reconciled.  Until the page saves it, config.yaml's articles.retrospective
-- applies.  A table of its own, so that an older binary after a rollback ignores it.
CREATE TABLE retrospective_settings (
  id         INTEGER PRIMARY KEY CHECK (id = 1),
  enabled    INTEGER NOT NULL,
  notify     INTEGER NOT NULL,
  period_s   INTEGER NOT NULL,
  updated_by TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
