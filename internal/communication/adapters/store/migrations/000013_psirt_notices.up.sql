-- EDR-PSIRT-02 D9, step I8 part 2: what Knowledge told about a PSIRT tie
-- (knowledge.psirt_associated.v1), kept here until the release's hourly summary sends it.
--
-- One row per event. The reader only writes the row (no other system is read on the reader
-- path, so a Registry outage can never stop the knowledge stream). The summary worker resolves
-- the release's names; when it cannot, the rows wait and say for how long. A row leaves the
-- waiting set in exactly two ways: it is sent in a summary (digest_id), or a person resolves it
-- as undeliverable, with who and why. Nothing expires on its own.
CREATE TABLE IF NOT EXISTS psirt_notices (
    event_id                TEXT PRIMARY KEY,
    release_id              TEXT NOT NULL,
    faultline_id            TEXT NOT NULL DEFAULT '',
    cve                     TEXT NOT NULL,
    association_id          BIGINT NOT NULL,
    association_state       TEXT NOT NULL,
    rung                    INT NOT NULL,
    previous_rung           INT NOT NULL DEFAULT 0,
    state_key               TEXT NOT NULL,
    evidence                TEXT NOT NULL DEFAULT '',
    version_status          TEXT NOT NULL DEFAULT '',
    previous_version_status TEXT NOT NULL DEFAULT '',
    reannounced             BOOLEAN NOT NULL DEFAULT FALSE,
    reannounce_reason       TEXT NOT NULL DEFAULT '',
    occurred_at             TIMESTAMPTZ NOT NULL,
    recorded_at             TIMESTAMPTZ NOT NULL,
    -- The release's names could not be read: how often, since when, why, and when to try again.
    resolve_attempts        INT NOT NULL DEFAULT 0,
    first_failed_at         TIMESTAMPTZ,
    last_error              TEXT NOT NULL DEFAULT '',
    next_attempt_at         TIMESTAMPTZ,
    -- Sent in a summary.
    digest_id               TEXT,
    sent_at                 TIMESTAMPTZ,
    -- Resolved by a person as undeliverable: nobody is told, and why.
    undeliverable_at        TIMESTAMPTZ,
    resolved_by             TEXT NOT NULL DEFAULT '',
    resolved_reason         TEXT NOT NULL DEFAULT '',
    CONSTRAINT psirt_notices_sent_or_closed CHECK (digest_id IS NULL OR undeliverable_at IS NULL),
    CONSTRAINT psirt_notices_closed_by_person CHECK (
        undeliverable_at IS NULL OR (resolved_by <> '' AND resolved_reason <> ''))
);
CREATE INDEX IF NOT EXISTS idx_psirt_notices_waiting ON psirt_notices (release_id, recorded_at)
    WHERE digest_id IS NULL AND undeliverable_at IS NULL;
