DROP INDEX IF EXISTS idx_findings_cve;
ALTER TABLE finding_components DROP COLUMN IF EXISTS verdict_reason_code;
DROP TABLE IF EXISTS psirt_triage_states;
DROP TABLE IF EXISTS psirt_workstream_dispositions;
DROP TABLE IF EXISTS psirt_exposures;
DROP TABLE IF EXISTS psirt_workstreams;
DROP TABLE IF EXISTS psirt_case_events;
DROP TABLE IF EXISTS psirt_cases;
