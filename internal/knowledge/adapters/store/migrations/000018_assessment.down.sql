ALTER TABLE faultline_matches
    DROP COLUMN IF EXISTS detection_origin,
    DROP COLUMN IF EXISTS verdict_reason_code,
    DROP COLUMN IF EXISTS verdict_evidence_id,
    DROP COLUMN IF EXISTS verdict_inventory_version,
    DROP COLUMN IF EXISTS assessment_input_digest,
    DROP COLUMN IF EXISTS assessment_generation;
DROP TABLE IF EXISTS verdict_fence_audit;
DROP TABLE IF EXISTS active_verdict_generation;
DROP TABLE IF EXISTS release_inventory_versions;
