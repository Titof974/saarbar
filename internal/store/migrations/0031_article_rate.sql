-- How many requests a minute the article watch may send the model that reads articles, 0
-- for no bound: a free model's provider refuses past a few a minute, and a refusal costs
-- an article one of its attempts.  A column added, so that an older binary after a
-- rollback still reads the settings, without the bound.
ALTER TABLE article_settings ADD COLUMN rate_per_minute INTEGER NOT NULL DEFAULT 0;
