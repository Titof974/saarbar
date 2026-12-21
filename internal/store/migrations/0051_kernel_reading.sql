-- Every flaw of the kernels the checks leave out of their scan, read apart from them: a kernel
-- has thousands of advisories, several gigabytes to download the first time for Ubuntu's.
--
-- kernel_advisory keeps the little a summary needs of each advisory, by the distribution's
-- release and the kernel's source package, so that only what is new or modified is downloaded
-- again.  fixed is the versions that fix it, separated by spaces, empty while none does.
--
-- kernel_reading is one version of a kernel, whichever machines have it: how many flaws it
-- has, how many of their advisories are read, and once all are, how many of each severity a
-- later version fixes and how many nothing fixes yet, as JSON.
--
-- Tables of their own, so that an older binary after a rollback ignores them.
CREATE TABLE kernel_advisory (
  ecosystem TEXT NOT NULL,
  package   TEXT NOT NULL,
  id        TEXT NOT NULL,
  modified  TEXT NOT NULL,
  severity  TEXT NOT NULL,
  fixed     TEXT NOT NULL,
  PRIMARY KEY (ecosystem, package, id)
) WITHOUT ROWID;
CREATE TABLE kernel_reading (
  ecosystem  TEXT NOT NULL,
  package    TEXT NOT NULL,
  version    TEXT NOT NULL,
  flaws      INTEGER NOT NULL DEFAULT 0,
  read       INTEGER NOT NULL DEFAULT 0,
  fixable    TEXT NOT NULL DEFAULT '{}',
  unfixed    TEXT NOT NULL DEFAULT '{}',
  started_at TEXT NOT NULL,
  read_at    TEXT NOT NULL DEFAULT '',
  error      TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (ecosystem, package, version)
) WITHOUT ROWID;
