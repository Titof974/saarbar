-- A research campaign: a bounded plan of searches about the packages of chosen assets, run
-- once or on a schedule, and what it found.  Its discoveries are the articles a search
-- returned, which the article watch took through its pipeline.
CREATE TABLE research_campaign (
  id          INTEGER PRIMARY KEY,
  name        TEXT NOT NULL,
  plan        TEXT NOT NULL,
  every_s     INTEGER NOT NULL DEFAULT 0,
  state       TEXT NOT NULL,
  created_by  TEXT,
  created_at  TEXT NOT NULL,
  started_at  TEXT,
  finished_at TEXT,
  next_at     TEXT,
  results     TEXT,
  error       TEXT
);

CREATE TABLE research_discovery (
  campaign_id INTEGER NOT NULL REFERENCES research_campaign(id) ON DELETE CASCADE,
  article_id  INTEGER NOT NULL REFERENCES article(id) ON DELETE CASCADE,
  search      TEXT NOT NULL,
  query       TEXT NOT NULL,
  found_at    TEXT NOT NULL,
  PRIMARY KEY (campaign_id, article_id)
);
