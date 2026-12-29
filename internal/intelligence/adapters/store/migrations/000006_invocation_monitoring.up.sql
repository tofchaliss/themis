-- AI monitoring: what one invocation cost, how long it took, what the model answered and what it
-- was about, so speed, failures and the share of answers a person accepts can be counted per
-- prompt version. Columns, because the captured JSON is redacted text and cannot be queried.
--
-- The measurements are NULL on a row written before this migration: "not measured" must not
-- read as "took 0 ms". subject_id is the join to the decision in Governance.
ALTER TABLE invocation_log ADD COLUMN IF NOT EXISTS subject_id    TEXT NOT NULL DEFAULT '';
ALTER TABLE invocation_log ADD COLUMN IF NOT EXISTS duration_ms   BIGINT;
ALTER TABLE invocation_log ADD COLUMN IF NOT EXISTS input_bytes   INTEGER;
ALTER TABLE invocation_log ADD COLUMN IF NOT EXISTS prompt_tokens INTEGER;
ALTER TABLE invocation_log ADD COLUMN IF NOT EXISTS output_tokens INTEGER;
ALTER TABLE invocation_log ADD COLUMN IF NOT EXISTS prompt_cut    BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE invocation_log ADD COLUMN IF NOT EXISTS stance        TEXT NOT NULL DEFAULT '';
ALTER TABLE invocation_log ADD COLUMN IF NOT EXISTS confidence    DOUBLE PRECISION;
