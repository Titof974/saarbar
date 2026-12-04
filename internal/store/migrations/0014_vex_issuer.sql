-- Who made a finding's VEX statement, whether the configuration takes that issuer's word,
-- and another statement contradicting it, which leaves the finding active.
ALTER TABLE finding ADD COLUMN vex_issuer TEXT;
ALTER TABLE finding ADD COLUMN vex_unauthoritative INTEGER NOT NULL DEFAULT 0;
ALTER TABLE finding ADD COLUMN vex_contradiction TEXT;

-- Who issued the VEX document uploaded beside an SBOM.
ALTER TABLE sbom ADD COLUMN vex_issuer TEXT;
