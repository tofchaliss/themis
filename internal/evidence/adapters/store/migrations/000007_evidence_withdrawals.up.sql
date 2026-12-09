-- EDR-EVIDENCE-01 D10: a document uploaded in error is WITHDRAWN, never deleted. The raw
-- document and its inventory stay in `evidence` forever (CON-0007); this table records that a
-- named person said the document does not describe the release, and why. One row per
-- document: a withdrawal is final, and a corrected document is a new upload.
--
--   evidence_id   the withdrawn document (an SBOM; the app refuses any other kind)
--   actor_id      who withdrew it (a person, never a rule)
--   reason        why, in their words (required)
--   withdrawn_at  when
CREATE TABLE IF NOT EXISTS evidence_withdrawals (
    evidence_id  TEXT PRIMARY KEY REFERENCES evidence (id),
    actor_id     TEXT NOT NULL,
    reason       TEXT NOT NULL,
    withdrawn_at TIMESTAMPTZ NOT NULL
);
