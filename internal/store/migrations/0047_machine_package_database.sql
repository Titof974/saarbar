-- rpm's database as an RPM machine last reported it, which the machine is scanned from:
-- osv-scanner matches no rpm purl an SBOM names, but reads the database in an image the
-- server builds of it and of os_release, the os-release the scanner is to read.  body is the
-- database compressed with gzip, size and digest what it holds uncompressed.  sbom_digest is
-- the digest of the SBOM written from the same report: an SBOM uploaded in its place since is
-- scanned as any other.
--
-- A table of its own, so that an older binary after a rollback ignores it: an RPM machine's
-- checks then fail, its SBOM holding no package the scanner matches, until the binary is back.
CREATE TABLE machine_package_database (
  branch_id   INTEGER PRIMARY KEY REFERENCES machine(branch_id) ON DELETE CASCADE,
  path        TEXT NOT NULL,
  body        BLOB NOT NULL,
  size        INTEGER NOT NULL,
  digest      TEXT NOT NULL,
  os_release  TEXT NOT NULL,
  sbom_digest TEXT NOT NULL,
  received_at TEXT NOT NULL
);
