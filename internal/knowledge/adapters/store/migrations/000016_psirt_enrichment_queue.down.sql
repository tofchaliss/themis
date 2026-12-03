DROP INDEX IF EXISTS idx_psirt_source_statements_enrich;
ALTER TABLE psirt_source_statements
    DROP COLUMN IF EXISTS enrichment_next_at,
    DROP COLUMN IF EXISTS enrichment_at,
    DROP COLUMN IF EXISTS enrichment_error,
    DROP COLUMN IF EXISTS enrichment_failures;
UPDATE psirt_source_statements SET enrichment_state = 'none' WHERE enrichment_state <> 'none';
