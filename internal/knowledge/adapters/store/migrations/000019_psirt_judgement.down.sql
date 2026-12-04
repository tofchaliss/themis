DROP INDEX IF EXISTS idx_psirt_associations_judgeable;
ALTER TABLE psirt_associations
    DROP COLUMN IF EXISTS judge_tried_at,
    DROP COLUMN IF EXISTS judge_pending,
    DROP COLUMN IF EXISTS judged_generation,
    DROP COLUMN IF EXISTS judged_inventory_version,
    DROP COLUMN IF EXISTS judged_card_version,
    DROP COLUMN IF EXISTS judged_reason,
    DROP COLUMN IF EXISTS judged_code,
    DROP COLUMN IF EXISTS judged_at,
    DROP COLUMN IF EXISTS check_requested_by,
    DROP COLUMN IF EXISTS check_requested_at;
DROP TABLE IF EXISTS psirt_card_gathers;
