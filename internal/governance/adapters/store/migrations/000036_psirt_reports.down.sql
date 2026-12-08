-- Reverses 000036. Report-sourced exposures, report identifiers and cases opened on a report
-- cannot survive the old checks, so they are dropped with the report tables.
DROP TABLE IF EXISTS psirt_issue_case_required;
DELETE FROM psirt_exposures WHERE ref <> '';
ALTER TABLE psirt_exposures DROP CONSTRAINT IF EXISTS psirt_exposures_pkey;
ALTER TABLE psirt_exposures ADD CONSTRAINT psirt_exposures_pkey PRIMARY KEY (case_id, product_id, release_id, component_key, cve);
ALTER TABLE psirt_exposures DROP CONSTRAINT IF EXISTS psirt_exposures_report_check;
ALTER TABLE psirt_exposures DROP COLUMN IF EXISTS identity_source;
ALTER TABLE psirt_exposures DROP COLUMN IF EXISTS replaced_by;
ALTER TABLE psirt_exposures DROP COLUMN IF EXISTS replaces;
ALTER TABLE psirt_exposures DROP COLUMN IF EXISTS outcome_reason;
ALTER TABLE psirt_exposures DROP COLUMN IF EXISTS outcome_at;
ALTER TABLE psirt_exposures DROP COLUMN IF EXISTS outcome_by;
ALTER TABLE psirt_exposures DROP COLUMN IF EXISTS outcome;
ALTER TABLE psirt_exposures DROP COLUMN IF EXISTS report_id;
ALTER TABLE psirt_exposures DROP COLUMN IF EXISTS ref;
ALTER TABLE psirt_exposures DROP CONSTRAINT IF EXISTS psirt_exposures_evidence_check;
ALTER TABLE psirt_exposures ADD CONSTRAINT psirt_exposures_evidence_check CHECK (evidence IN ('match', 'identity', 'alias', 'name'));

-- The cases opened on a report, with everything they hold.
DELETE FROM psirt_workstream_dispositions WHERE case_id IN (SELECT id FROM psirt_cases WHERE issue_kind = 'report');
DELETE FROM psirt_exposures WHERE case_id IN (SELECT id FROM psirt_cases WHERE issue_kind = 'report');
DELETE FROM psirt_workstreams WHERE case_id IN (SELECT id FROM psirt_cases WHERE issue_kind = 'report');
DELETE FROM psirt_case_events WHERE case_id IN (SELECT id FROM psirt_cases WHERE issue_kind = 'report');
DELETE FROM psirt_cases WHERE issue_kind = 'report';
ALTER TABLE psirt_cases DROP CONSTRAINT IF EXISTS psirt_cases_opened_on_check;
ALTER TABLE psirt_cases ADD CONSTRAINT psirt_cases_opened_on_check CHECK (opened_on IN ('match', 'candidate', 'nothing'));
ALTER TABLE psirt_cases DROP CONSTRAINT IF EXISTS psirt_cases_issue_kind_check;
ALTER TABLE psirt_cases ADD CONSTRAINT psirt_cases_issue_kind_check CHECK (issue_kind IN ('cve'));

-- Issues founded on a report, and the report identifiers of other issues.
DELETE FROM psirt_issue_merges WHERE survivor_id IN (SELECT issue_id FROM psirt_issue_identifiers WHERE kind = 'report' AND founding)
   OR absorbed_id IN (SELECT issue_id FROM psirt_issue_identifiers WHERE kind = 'report' AND founding);
DROP TABLE IF EXISTS psirt_reports;
DELETE FROM psirt_issue_identifiers
 WHERE issue_id IN (SELECT issue_id FROM psirt_issue_identifiers WHERE kind = 'report' AND founding);
DELETE FROM psirt_issue_identifiers WHERE kind = 'report';
DELETE FROM psirt_issues i WHERE NOT EXISTS (SELECT 1 FROM psirt_issue_identifiers x WHERE x.issue_id = i.id);
ALTER TABLE psirt_issue_identifiers DROP CONSTRAINT IF EXISTS psirt_issue_identifiers_kind_check;
ALTER TABLE psirt_issue_identifiers ADD CONSTRAINT psirt_issue_identifiers_kind_check CHECK (kind IN ('cve', 'advisory'));
