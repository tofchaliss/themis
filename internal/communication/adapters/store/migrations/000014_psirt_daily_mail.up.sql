-- EDR-PSIRT-02 section 26 (owner's choice 2026-12-09): one PSIRT mail a day with every release.
-- A sent notice keeps the release's name its summary said, so the daily mail can name the
-- release without asking the Registry again, and the daily mail reads notices by when they went.
ALTER TABLE psirt_notices ADD COLUMN IF NOT EXISTS release_label TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_psirt_notices_sent ON psirt_notices (sent_at) WHERE sent_at IS NOT NULL;
