-- The enrichment queue of the PSIRT world index (EDR-PSIRT-02 D3.7, step I2). A current source
-- record that states no score, or no affected names, waits until a second source was asked
-- about its CVE. The queue is the record row itself: enrichment_state (migration 000015) says
-- whether it waits, and these columns say how the asking went. All of it is class 2 of D2 —
-- what Themis did, outside the digest — so updating it writes no history row.
--
--   enrichment_state     none | pending (waits for a first answer) | recheck (answered, still
--                        lacking, asked again later) | done
--   enrichment_failures  failed lookups in a row; 0 after an answer
--   enrichment_error     the last failed lookup's error, '' after an answer
--   enrichment_at        when the record was last asked about
--   enrichment_next_at   when it is due again; NULL = due now

ALTER TABLE psirt_source_statements
    ADD COLUMN IF NOT EXISTS enrichment_failures INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS enrichment_error    TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS enrichment_at       TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS enrichment_next_at  TIMESTAMPTZ;

-- The waiting records, for the worker's pick and the queue length on every read.
CREATE INDEX IF NOT EXISTS idx_psirt_source_statements_enrich
    ON psirt_source_statements (enrichment_state)
    WHERE superseded_at IS NULL AND enrichment_state IN ('pending', 'recheck');

-- The records stored before this step: every current, live NVD record without a score or
-- without affected names waits. It is the rule of domain.SourceStatement.NeedsEnrichment, said
-- once in SQL for the rows that were written before the rule existed (the canonical content
-- omits an absent field, so a record with no names has no "affected" key).
UPDATE psirt_source_statements
   SET enrichment_state = 'pending'
 WHERE superseded_at IS NULL
   AND source = 'nvd'
   AND status = 'published'
   AND enrichment_state = 'none'
   AND (score = 0 OR NOT (content::jsonb ? 'affected'));
