-- How an article match was made: an article read matched against the inventories
-- (article), a new inventory matched against the articles already read (inventory), or a
-- reconciliation that found what both missed (reconcile).  A column added, so that an older
-- binary after a rollback still reads the matches, all of them as an article's.
ALTER TABLE article_match ADD COLUMN origin TEXT NOT NULL DEFAULT 'article';

-- What each branch's inventory was last matched against the articles already read: the
-- check whose inventory it was, that inventory's digest, which a later one is compared with
-- to match only what it adds, and the highest package of the index it was matched against.
-- A branch whose inventory or the index has moved on since is matched again.  The digest is
-- kept rather than the inventory's id, which an inventory no check references gives up.
CREATE TABLE branch_reconciliation (
  branch_id        INTEGER PRIMARY KEY REFERENCES branch(id) ON DELETE CASCADE,
  check_run_id     INTEGER NOT NULL,
  inventory_digest TEXT NOT NULL,
  package_mark     INTEGER NOT NULL,
  reconciled_at    TEXT NOT NULL
);
