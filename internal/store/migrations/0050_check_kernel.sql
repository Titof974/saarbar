-- The checks that left the kernel of an SBOM out of their scan, and how many flaws of the
-- kernel known to be exploited each looked up in its place, 0 when the catalog holding them
-- is not read.  A check with no row left nothing out: one of a subject that lists no kernel,
-- or one made before the kernel was left out, whose findings on it stand.
--
-- A table of its own, so that an older binary after a rollback ignores it.
CREATE TABLE check_kernel (
  check_run_id INTEGER PRIMARY KEY REFERENCES check_run(id) ON DELETE CASCADE,
  exploited    INTEGER NOT NULL
);
