-- The assessment contract of EDR-PSIRT-02 D9 (gate F4; step I4, part 1).
--
-- Until this step an occurrence verdict was written by whoever got to the row last. The row lock
-- serialized the writers and said nothing about whether the verdict being written was computed
-- from inputs that were still current: an older read of the inventory could overwrite a newer
-- one, a card could move between the check and the commit, and two binaries on different
-- judging logic could both write. D9 closes that with three stamps that are HELD, not sampled:
-- the card's version, a per-release inventory version, and one fence row for the logic
-- generation. This migration adds the two that did not exist, and what an assessment records
-- about itself.

-- The INVENTORY STAMP. One row per release: which SBOM Knowledge judges that release from, and
-- the ordinal of it. It means "the inventory Knowledge judges from", never "the newest bytes
-- Evidence holds": Evidence being ahead is lag, not inconsistency.
--
--   inventory_version  advances by one each time a different SBOM becomes the release's
--                      assessment inventory; never goes back. 0 = the release has no SBOM
--                      inventory (a release only a scanner report named)
--   evidence_id        that SBOM; '' while inventory_version is 0
--
-- The row and its stamp change in ONE transaction that takes this row exclusively, and an
-- assessment holds it shared from its currency check to its commit.
CREATE TABLE IF NOT EXISTS release_inventory_versions (
    release_id        TEXT PRIMARY KEY,
    inventory_version BIGINT NOT NULL DEFAULT 0,
    evidence_id       TEXT NOT NULL DEFAULT '',
    advanced_at       TIMESTAMPTZ NOT NULL
);

-- Every release correlation has already run for starts at ordinal 1, on the SBOM the
-- re-discovery ledger holds for it. A release that ledger holds with no SBOM (a scanner report
-- named it) starts at 0, like a release nobody has seen yet.
INSERT INTO release_inventory_versions (release_id, inventory_version, evidence_id, advanced_at)
SELECT release_id, CASE WHEN evidence_id = '' THEN 0 ELSE 1 END, evidence_id, last_discovered_at
FROM correlated_releases
ON CONFLICT (release_id) DO NOTHING;

-- The FENCE. The judging-logic generation that is authoritative for this estate, as a ROW, so
-- that it can be locked like the other two stamps. The binary's own generation becomes a claim
-- a process makes, not the authority it acts on.
--
--   generation       the authoritative generation. Startup advances it (compare-and-advance
--                    under the row lock); nothing in a startup path can lower it
--   pinned           true when a person set this value deliberately (a rollback). While pinned
--                    only a process at exactly this generation assesses, and nothing advances
--   pinned_by, pinned_at, pinned_reason
--                    who, when and why; '' / NULL while not pinned
--
-- Exactly one row can exist: one fixed key, and a check that admits no other.
CREATE TABLE IF NOT EXISTS active_verdict_generation (
    id            SMALLINT PRIMARY KEY CHECK (id = 1),
    generation    INT NOT NULL CHECK (generation >= 1),
    advanced_at   TIMESTAMPTZ NOT NULL,
    pinned        BOOLEAN NOT NULL DEFAULT FALSE,
    pinned_by     TEXT NOT NULL DEFAULT '',
    pinned_at     TIMESTAMPTZ,
    pinned_reason TEXT NOT NULL DEFAULT ''
);

-- Every deliberate change of the fence by a person, written in the transaction that makes the
-- change. A refused change writes no row.
--
--   action    lowered (the fence was set to a lower or the same generation, and pinned) |
--             unpinned (the pin was cleared; the generation did not move)
CREATE TABLE IF NOT EXISTS verdict_fence_audit (
    audit_id        BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    action          TEXT NOT NULL CHECK (action IN ('lowered', 'unpinned')),
    from_generation INT NOT NULL,
    to_generation   INT NOT NULL,
    pinned          BOOLEAN NOT NULL,
    actor_id        TEXT NOT NULL,
    reason          TEXT NOT NULL,
    at              TIMESTAMPTZ NOT NULL
);

-- What an assessment records on the occurrence, beside the verdict it already stores.
--
--   assessment_generation      a per-occurrence counter, minted when the inputs of the
--                              assessment moved or its verdict did. Never reused, never
--                              decreasing; 0 = not assessed under this contract yet
--   assessment_input_digest    the digest of the input set that generation was minted for.
--                              It is for COMPARISON; the generation is the identity. A return
--                              to earlier inputs repeats a digest and still mints
--   verdict_inventory_version  the inventory stamp the verdict was judged against (the third
--                              staleness stamp, beside verdict_card_version and
--                              verdict_generation)
--   verdict_evidence_id        the SBOM the release was judged from when this verdict was
--                              written (the evidence_id of that inventory stamp); '' when none
--   verdict_reason_code        the closed reason code of the verdict (EDR-PSIRT-02 O8), so
--                              that "cannot tell" can be labelled and filtered. '' on a row
--                              judged before this step
--   detection_origin           which engine first named this occurrence: discovery,
--                              scanner/<name> or psirt. '' on a row recorded before this step.
--                              The reason code depends on it, and a re-judgement has no other
--                              way to know
ALTER TABLE faultline_matches
    ADD COLUMN IF NOT EXISTS assessment_generation     BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS assessment_input_digest   TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS verdict_inventory_version BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS verdict_evidence_id       TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS verdict_reason_code       TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS detection_origin          TEXT NOT NULL DEFAULT '';
