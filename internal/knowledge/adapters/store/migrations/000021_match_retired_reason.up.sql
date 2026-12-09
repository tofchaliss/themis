-- Why an occurrence was retired (EDR-EVIDENCE-01 D11).
--
-- Until now one reason existed, KN-SCAN-4(b)'s duplicate identity, and it is final. A document's
-- withdrawal adds a second, and that one is REVERSIBLE: when a document still in force names the
-- component again, the occurrence comes back. The restore path must tell the two apart, so the
-- reason is stored on the row instead of living only on the event.
--
--   retired_reason  '' while active; 'duplicate_identity' (final) or 'evidence_withdrawn'
--                   (restorable) once retired
ALTER TABLE faultline_matches ADD COLUMN IF NOT EXISTS retired_reason TEXT NOT NULL DEFAULT '';

-- Every row retired before this step was retired as a duplicate: that was the only reason.
UPDATE faultline_matches SET retired_reason = 'duplicate_identity'
WHERE retired_at IS NOT NULL AND retired_reason = '';
