-- Reverses 000035. An exposure that differs only by CVE from another cannot survive the old key,
-- so the extra rows of an issue that held several CVEs are dropped.
DELETE FROM psirt_exposures e USING psirt_cases c
 WHERE e.case_id = c.id AND e.cve <> c.issue_key;
ALTER TABLE psirt_exposures DROP CONSTRAINT IF EXISTS psirt_exposures_pkey;
ALTER TABLE psirt_exposures ADD CONSTRAINT psirt_exposures_pkey PRIMARY KEY (case_id, product_id, release_id, component_key);
ALTER TABLE psirt_exposures DROP COLUMN IF EXISTS cve;
DROP INDEX IF EXISTS idx_psirt_cases_issue;
ALTER TABLE psirt_cases DROP COLUMN IF EXISTS issue_id;
DROP TABLE IF EXISTS psirt_issue_merges;
DROP TABLE IF EXISTS psirt_issue_identifiers;
DROP TABLE IF EXISTS psirt_issues;
