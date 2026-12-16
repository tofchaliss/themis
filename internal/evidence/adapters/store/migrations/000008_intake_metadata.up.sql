-- EDR-INTAKE-01 B9 (owner, 2026-12-16): the key:value labels a pipeline sends beside an
-- upload (`metadata`), kept in their OWN table, apart from the document and apart from the
-- intake receipt (receipts are purged after their retention; these labels are not).
-- One row per filed intake attempt that sent labels. Labelling only: nothing in Themis
-- decides anything from them.
--
--   intake_id    the intake attempt that sent them (its receipt may later be purged)
--   evidence_id  the document the attempt filed (or the one a byte-identical retry dedup'd to)
--   release_id   the release it was filed under
--   build_id     the attempt's build_id, as sent
--   metadata     the labels: a JSON object of string values
--   recorded_at  when they were saved
CREATE TABLE IF NOT EXISTS intake_metadata (
    intake_id   TEXT PRIMARY KEY,
    evidence_id TEXT NOT NULL REFERENCES evidence (id),
    release_id  TEXT NOT NULL,
    build_id    TEXT NOT NULL DEFAULT '',
    metadata    JSONB NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_intake_metadata_evidence ON intake_metadata (evidence_id);
CREATE INDEX IF NOT EXISTS idx_intake_metadata_release ON intake_metadata (release_id);
