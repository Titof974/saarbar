-- The articles read are a library of every vulnerability they report, not only those in a
-- package a registry publishes: what the flaw is in (a package, a product or a service),
-- the vendor and products it names, and whether the article says it is exploited.  Only
-- packages are matched against the inventories; the rest is kept to be read.  Queued_at is
-- when an article was put back to be read again, so that the backlog's window runs from
-- then rather than from when it was first seen.  Columns added, so that an older binary
-- after a rollback still reads the articles.
ALTER TABLE article ADD COLUMN affects TEXT;
ALTER TABLE article ADD COLUMN vendor TEXT;
ALTER TABLE article ADD COLUMN products TEXT;
ALTER TABLE article ADD COLUMN exploited INTEGER;
ALTER TABLE article ADD COLUMN queued_at TEXT;
