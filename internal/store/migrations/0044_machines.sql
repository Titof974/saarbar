-- The machines that report the packages installed on them, a virtual machine or a server,
-- which the server can neither clone nor pull.  Each is the branch of an SBOM subject,
-- checked from the SBOM the server writes from the machine's last report.  This table holds
-- what makes the branch a machine: the token it reports with, kept as a hash with the first
-- characters to tell it apart by, who made the machine, and who last made its token.
--
-- A table of its own, so that an older binary after a rollback ignores it: the branch stays
-- an SBOM subject checked from the last report, and the machine's reports are refused until
-- the binary is back.
CREATE TABLE machine (
  branch_id     INTEGER PRIMARY KEY REFERENCES branch(id) ON DELETE CASCADE,
  token_hash    TEXT NOT NULL UNIQUE,
  token_hint    TEXT NOT NULL,
  created_by    TEXT NOT NULL,
  created_at    TEXT NOT NULL,
  token_made_by TEXT NOT NULL,
  token_made_at TEXT NOT NULL
);
