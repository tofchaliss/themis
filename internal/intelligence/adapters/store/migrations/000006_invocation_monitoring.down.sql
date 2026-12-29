ALTER TABLE invocation_log DROP COLUMN IF EXISTS confidence;
ALTER TABLE invocation_log DROP COLUMN IF EXISTS stance;
ALTER TABLE invocation_log DROP COLUMN IF EXISTS prompt_cut;
ALTER TABLE invocation_log DROP COLUMN IF EXISTS output_tokens;
ALTER TABLE invocation_log DROP COLUMN IF EXISTS prompt_tokens;
ALTER TABLE invocation_log DROP COLUMN IF EXISTS input_bytes;
ALTER TABLE invocation_log DROP COLUMN IF EXISTS duration_ms;
ALTER TABLE invocation_log DROP COLUMN IF EXISTS subject_id;
