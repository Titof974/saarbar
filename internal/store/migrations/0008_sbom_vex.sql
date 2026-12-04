-- An OpenVEX document uploaded for an SBOM subject, beside its SBOM: what the subject's
-- owner states of its vulnerabilities, which every check of it applies.  It outlives a
-- new SBOM, a vendor's VEX being published apart from its SBOMs.
ALTER TABLE sbom ADD COLUMN vex BLOB;
ALTER TABLE sbom ADD COLUMN vex_statements INTEGER;
ALTER TABLE sbom ADD COLUMN vex_digest TEXT;
ALTER TABLE sbom ADD COLUMN vex_uploaded_at TEXT;
ALTER TABLE sbom ADD COLUMN vex_uploaded_by TEXT;
