-- EDR-PSIRT-02 step I9 part 3a: the disposition codes (F2) and duplicate consolidation (D14).

-- The code of a workstream's account at a close, from the closed set the owner agreed on
-- 2026-12-08. '' only on an account recorded before the codes existed: it is never guessed.
ALTER TABLE psirt_workstream_dispositions ADD COLUMN IF NOT EXISTS code TEXT NOT NULL DEFAULT ''
    CHECK (code IN ('', 'work_in_tickets', 'out_of_support', 'exposure_not_confirmed',
                    'superseded_by_release', 'covered_by_position', 'no_action_required'));

-- An exposure a consolidation linked in names the case it came from (D14 rule 4).
ALTER TABLE psirt_exposures ADD COLUMN IF NOT EXISTS linked_from TEXT NOT NULL DEFAULT '';

-- One row per consolidation: the case that stays, the duplicate that closed into it, who and
-- why. Undoing it (a split of the merge behind it) ends the row; nothing is deleted.
CREATE TABLE IF NOT EXISTS psirt_case_consolidations (
    id             BIGINT      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    survivor_case  TEXT        NOT NULL REFERENCES psirt_cases (id),
    duplicate_case TEXT        NOT NULL REFERENCES psirt_cases (id),
    reason         TEXT        NOT NULL,
    by_actor       TEXT        NOT NULL,
    at             TIMESTAMPTZ NOT NULL,
    undone_by      TEXT        NOT NULL DEFAULT '',
    undone_at      TIMESTAMPTZ,
    undone_reason  TEXT        NOT NULL DEFAULT '',
    CONSTRAINT psirt_case_consolidations_check CHECK (survivor_case <> duplicate_case
        AND (undone_at IS NULL) = (undone_by = '') AND (undone_at IS NULL) = (undone_reason = ''))
);

-- A case is the duplicate of at most one consolidation in force.
CREATE UNIQUE INDEX IF NOT EXISTS psirt_case_consolidations_duplicate
    ON psirt_case_consolidations (duplicate_case) WHERE undone_at IS NULL;
