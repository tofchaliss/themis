-- A candidate becomes a card, and the engine judges it (EDR-PSIRT-02 D5; step I4, part 2).
--
-- Step I3 stored the ties between the world index and the estate's components, with their
-- rung. A tie said "may be present" and nothing followed. From this step a tie on rung 2 (the
-- same package) or rung 3 (a name a person confirmed) has the CVE's card FETCHED, and the
-- engine then gives the version verdict; a tie on rung 4 (a name that only looks alike) waits
-- for a person's action first. Fetching is never judging, and a rung never decides what a card
-- applies to.

-- What was asked of the sources for one CVE because a tie named it. One row per CVE.
--
--   state            found      a card exists after the fetch
--                    not_found  every source answered, none has a usable record yet
--                    failed     no card, and at least one source could not be asked
--   attempts         how often the sources were asked
--   next_attempt_at  when they are asked again; NULL once a card was found
--   last_requester   'pass' for the background pass, else the key of the person who asked
--
-- It exists so that a CVE no source has yet is not asked on every pass, and so that "asked,
-- nothing there" is on record apart from "never asked".
CREATE TABLE IF NOT EXISTS psirt_card_gathers (
    cve_id           TEXT PRIMARY KEY,
    state            TEXT NOT NULL CHECK (state IN ('found', 'not_found', 'failed')),
    attempts         INT NOT NULL CHECK (attempts >= 1),
    first_attempt_at TIMESTAMPTZ NOT NULL,
    last_attempt_at  TIMESTAMPTZ NOT NULL,
    next_attempt_at  TIMESTAMPTZ,
    last_error       TEXT NOT NULL DEFAULT '',
    last_requester   TEXT NOT NULL DEFAULT ''
);

-- The engine's answer about one tie, and a person's request to check it.
--
--   check_requested_at / _by  a person's action on a rung-4 tie: "fetch the card and let the
--                             engine look". NULL / '' when nobody asked
--   judged_at                 when the engine answered; NULL while there is no answer
--   judged_code               the closed reason code of that answer (O8); the version status
--                             (affected, not affected, cannot tell) is read from it and never
--                             stored apart from it
--   judged_reason             the premise in words, where the engine states one
--   judged_card_version       the three stamps the answer was computed from. A pass asks
--   judged_inventory_version  again when the card, the release's inventory or the judging
--   judged_generation         logic has moved since
--   judge_pending             why the last pass could not answer ('card', 'card_not_found',
--                             'card_failed', 'inventory'); '' when it answered
--   judge_tried_at            when a pass last looked at the tie, so that ties that keep
--                             waiting do not hold the front of every pass
--
-- An answer "affected" or "cannot tell" is ALSO recorded as an occurrence in faultline_matches
-- (detection_origin 'psirt'), which is what opens a Finding. An answer "not affected" is kept
-- here only: with no Finding yet, a not-affected answer creates none.
ALTER TABLE psirt_associations
    ADD COLUMN IF NOT EXISTS check_requested_at       TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS check_requested_by       TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS judged_at                TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS judged_code              TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS judged_reason            TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS judged_card_version      INT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS judged_inventory_version BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS judged_generation        INT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS judge_pending            TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS judge_tried_at           TIMESTAMPTZ;

-- The ties a judging pass looks at: in force, and on a rung that fetches by itself or asked
-- for by a person.
CREATE INDEX IF NOT EXISTS idx_psirt_associations_judgeable
    ON psirt_associations (judge_tried_at)
    WHERE retired_at IS NULL AND (rung IN (2, 3) OR (rung = 4 AND check_requested_at IS NOT NULL));
