-- What the checkout's own VEX documents state of a finding: the status, what explains it,
-- and the document it came from.  A not_affected or fixed statement also suppresses it.
ALTER TABLE finding ADD COLUMN vex_status TEXT;
ALTER TABLE finding ADD COLUMN vex_note TEXT;
ALTER TABLE finding ADD COLUMN vex_file TEXT;
