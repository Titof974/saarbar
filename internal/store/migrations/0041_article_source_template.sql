-- How a source's articles are read: by a template, a reader written for the source's format
-- that takes the advisory's own record (OSV, CSAF, a CVE record, a vendor's API) with no
-- model asked, or, empty, by the model.  A column added, so that an older binary after a
-- rollback still reads the sources, and has the model read them all, as it did.
ALTER TABLE article_source ADD COLUMN template TEXT NOT NULL DEFAULT '';
