-- The modules of the kernel a machine runs, from its last report, so that a flaw of one is
-- told to be loaded, able to be, or blocked: the modules loaded, those installed for it, those
-- built in it, and those modprobe is told never to load.  Each is a list of names separated by
-- spaces.  A machine whose script does not send them has no row.
--
-- A table of its own, so that an older binary after a rollback ignores it.
CREATE TABLE machine_modules (
  branch_id INTEGER PRIMARY KEY REFERENCES machine(branch_id) ON DELETE CASCADE,
  loaded    TEXT NOT NULL,
  installed TEXT NOT NULL,
  builtin   TEXT NOT NULL,
  blocked   TEXT NOT NULL
);
