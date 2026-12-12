-- A digest of the rows the catalog gave a blocked service when they were last
-- written, so a start rewrites them only once the catalog has changed and
-- leaves the user's edits to them alone otherwise. NULL for a block made
-- before this column: the first start rewrites it once.
ALTER TABLE blocked_services ADD COLUMN rules_fingerprint TEXT;
