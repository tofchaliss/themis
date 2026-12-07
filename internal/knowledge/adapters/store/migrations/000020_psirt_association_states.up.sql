-- The states a tie entered (EDR-PSIRT-02 D9; step I8 part 1).
--
-- One row per entry of a tie into a state, written in the transaction that changes the state.
-- The key is (association_id, state_key): a state is entered ONCE, ever, so a tie that flaps
-- between two rungs, or is retired and reactivated, records and tells nothing the second time.
-- Every entry is recorded, told or not; whether it was told is decided when it is written (the
-- owner's answer to O7) and kept here, so widening what is told later replays nothing.
--
--   state_key    match | candidate:2 | candidate:3 | candidate:4 for the rung the tie entered;
--                verdict:<affected|not_affected|cannot_tell|unknown>@<assessment_generation>
--                for a verdict of a rung-1 tie (the generation is the occurrence's, minted)
--   announce_seq 0 for the entry itself; 1, 2, ... for each time a person asked to tell the
--                state again (admin only, with a reason). Nothing else writes a higher one
--   announced    whether this entry published knowledge.psirt_associated
--   seeded       true for the entries this migration wrote for the ties that existed before
--                it: they record the state as it stood and told nobody
--   actor_id, reason  who asked to tell it again and why; '' on an entry the engine wrote
CREATE TABLE IF NOT EXISTS psirt_association_states (
    association_id BIGINT      NOT NULL REFERENCES psirt_associations (association_id),
    state_key      TEXT        NOT NULL,
    announce_seq   INT         NOT NULL DEFAULT 0 CHECK (announce_seq >= 0),
    entered_at     TIMESTAMPTZ NOT NULL,
    announced      BOOLEAN     NOT NULL,
    seeded         BOOLEAN     NOT NULL DEFAULT FALSE,
    actor_id       TEXT        NOT NULL DEFAULT '',
    reason         TEXT        NOT NULL DEFAULT '',
    PRIMARY KEY (association_id, state_key, announce_seq),
    CONSTRAINT psirt_association_states_reannounce_check
        CHECK (announce_seq = 0 OR (actor_id <> '' AND reason <> ''))
);

-- SEEDING (D9): every tie that exists gets the entry of the state it is in now, told to
-- nobody, so switching this on tells people what happens next instead of replaying the
-- estate's backlog. A retired tie is seeded too, with the rung it was retired on: a
-- reactivation is the same tie and tells nothing it already held.
INSERT INTO psirt_association_states (association_id, state_key, entered_at, announced, seeded)
SELECT association_id,
       CASE WHEN rung = 1 THEN 'match' ELSE 'candidate:' || rung END,
       now(), FALSE, TRUE
  FROM psirt_associations
ON CONFLICT DO NOTHING;

-- And the current verdict of every rung-1 tie that has its engine match, at the occurrence's
-- assessment generation. The status is the reason code's (domain.VerdictReasonCode.Status).
INSERT INTO psirt_association_states (association_id, state_key, entered_at, announced, seeded)
SELECT a.association_id,
       'verdict:' || CASE
           WHEN m.verdict_reason_code IN ('vendor_fix_present', 'out_of_range') THEN 'not_affected'
           WHEN m.verdict_reason_code IN ('below_vendor_fix', 'in_range', 'source_matched') THEN 'affected'
           WHEN m.verdict_reason_code IN ('version_unreadable', 'no_range', 'no_range_for_world') THEN 'cannot_tell'
           ELSE 'unknown' END
       || '@' || m.assessment_generation,
       now(), FALSE, TRUE
  FROM psirt_associations a
  JOIN faultlines f ON f.cve = a.cve_id
  JOIN faultline_matches m ON m.faultline_id = f.id AND m.release_id = a.release_id
       AND m.component_purl = a.component_purl AND m.retired_at IS NULL
 WHERE a.rung = 1
ON CONFLICT DO NOTHING;
