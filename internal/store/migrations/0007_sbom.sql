-- The SBOM an SBOM subject is checked from: the last one uploaded, which every check of
-- the branch scans until another replaces it.  Such a branch belongs to a repository with
-- no address, there being nothing to clone.
CREATE TABLE sbom (
  branch_id   INTEGER PRIMARY KEY REFERENCES branch(id) ON DELETE CASCADE,
  format      TEXT NOT NULL,
  spec        TEXT NOT NULL,
  name        TEXT,
  version     TEXT,
  components  INTEGER NOT NULL,
  identified  INTEGER NOT NULL,
  digest      TEXT NOT NULL,
  uploaded_at TEXT NOT NULL,
  uploaded_by TEXT,
  body        BLOB NOT NULL
);
