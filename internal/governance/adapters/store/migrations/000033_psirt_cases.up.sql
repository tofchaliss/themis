-- EDR-PSIRT-02 step I5 (D7, D13, D14): the PSIRT Case.
--
-- A Finding is one CVE on one release. A case holds one ISSUE across products. Five things are
-- kept apart, each with its own state and none a copy of another: the case lifecycle, the
-- product workstream, the release exposure, the Position (unchanged, on the Finding) and the
-- triage state. Nothing here holds a decision about applicability: only a Position does.

-- One case per issue. Until step I9 gives an issue an identity of its own, the issue is the CVE.
-- The row records what opened the case (D13) and, while it is closed, the close (D14).
CREATE TABLE IF NOT EXISTS psirt_cases (
    id                  TEXT        PRIMARY KEY,
    issue_kind          TEXT        NOT NULL CHECK (issue_kind IN ('cve')),
    issue_key           TEXT        NOT NULL,
    state               TEXT        NOT NULL
        CHECK (state IN ('intake', 'investigation', 'assessment', 'remediation_coordination', 'closed')),
    owner               TEXT        NOT NULL DEFAULT '',
    opened_how          TEXT        NOT NULL CHECK (opened_how IN ('person', 'rule')),
    opened_by           TEXT        NOT NULL,
    opened_at           TIMESTAMPTZ NOT NULL,
    opened_on           TEXT        NOT NULL CHECK (opened_on IN ('match', 'candidate', 'nothing')),
    opened_note         TEXT        NOT NULL DEFAULT '',
    opened_rule         TEXT        NOT NULL DEFAULT '',
    opened_trigger      TEXT        NOT NULL DEFAULT '' CHECK (opened_trigger IN ('', 'severity', 'known_exploited')),
    opened_value        TEXT        NOT NULL DEFAULT '',
    opened_read_from    TEXT        NOT NULL DEFAULT '',
    closed_reason       TEXT        NOT NULL DEFAULT ''
        CHECK (closed_reason IN ('', 'no_exposure_confirmed', 'all_not_affected', 'remediation_in_tickets', 'duplicate')),
    closed_evidence     TEXT        NOT NULL DEFAULT '',
    closed_duplicate_of TEXT        NOT NULL DEFAULT '',
    closed_by           TEXT        NOT NULL DEFAULT '',
    closed_at           TIMESTAMPTZ,
    version             INT         NOT NULL,
    updated_at          TIMESTAMPTZ NOT NULL,
    UNIQUE (issue_kind, issue_key)
);

CREATE INDEX IF NOT EXISTS idx_psirt_cases_state ON psirt_cases (state, opened_at DESC);

-- The case's history: append-only, one row per thing that happened, in order.
CREATE TABLE IF NOT EXISTS psirt_case_events (
    case_id    TEXT        NOT NULL REFERENCES psirt_cases (id),
    seq        INT         NOT NULL,
    at         TIMESTAMPTZ NOT NULL,
    actor      TEXT        NOT NULL,
    kind       TEXT        NOT NULL,
    product_id TEXT        NOT NULL DEFAULT '',
    from_value TEXT        NOT NULL DEFAULT '',
    to_value   TEXT        NOT NULL DEFAULT '',
    note       TEXT        NOT NULL DEFAULT '',
    PRIMARY KEY (case_id, seq)
);

-- One workstream per associated product: its owner, how far the work is, and the ticket the
-- remediation lives in. The states are progress, never a decision.
CREATE TABLE IF NOT EXISTS psirt_workstreams (
    case_id      TEXT        NOT NULL REFERENCES psirt_cases (id),
    product_id   TEXT        NOT NULL,
    product_name TEXT        NOT NULL DEFAULT '',
    owner        TEXT        NOT NULL DEFAULT '',
    state        TEXT        NOT NULL CHECK (state IN ('open', 'assessed', 'remediation_linked', 'done')),
    ticket       TEXT        NOT NULL DEFAULT '',
    added_at     TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (case_id, product_id)
);

-- One exposure per component of a release: how it came into the case and what the engine says
-- about its version. finding_id is '' for a candidate, and that is not a missing row. A row is
-- never deleted: ended_at says the tie is no longer in force.
CREATE TABLE IF NOT EXISTS psirt_exposures (
    case_id        TEXT        NOT NULL,
    product_id     TEXT        NOT NULL,
    release_id     TEXT        NOT NULL,
    component_key  TEXT        NOT NULL,
    component_name TEXT        NOT NULL DEFAULT '',
    component_purl TEXT        NOT NULL DEFAULT '',
    evidence       TEXT        NOT NULL CHECK (evidence IN ('match', 'identity', 'alias', 'name')),
    version_status TEXT        NOT NULL CHECK (version_status IN ('affected', 'not_affected', 'cannot_tell', 'unknown')),
    finding_id     TEXT        NOT NULL DEFAULT '',
    added_at       TIMESTAMPTZ NOT NULL,
    ended_at       TIMESTAMPTZ,
    PRIMARY KEY (case_id, product_id, release_id, component_key),
    FOREIGN KEY (case_id, product_id) REFERENCES psirt_workstreams (case_id, product_id)
);

CREATE INDEX IF NOT EXISTS idx_psirt_exposures_finding ON psirt_exposures (finding_id) WHERE finding_id <> '';

-- The case owner's account of a workstream that was not done when the case closed (D14). It is
-- a closure record, never the workstream's state, and it is never edited: a correction is a
-- new version, and reopening the case marks the one in force superseded and keeps it.
CREATE TABLE IF NOT EXISTS psirt_workstream_dispositions (
    case_id        TEXT        NOT NULL,
    product_id     TEXT        NOT NULL,
    version        INT         NOT NULL,
    state_at_close TEXT        NOT NULL,
    reason         TEXT        NOT NULL,
    evidence_refs  TEXT[]      NOT NULL DEFAULT '{}',
    source         TEXT        NOT NULL DEFAULT '',
    recorded_by    TEXT        NOT NULL,
    recorded_at    TIMESTAMPTZ NOT NULL,
    superseded_at  TIMESTAMPTZ,
    PRIMARY KEY (case_id, product_id, version),
    FOREIGN KEY (case_id, product_id) REFERENCES psirt_workstreams (case_id, product_id)
);

-- The triage state of an issue as a person set it: append-only, the newest row is the one in
-- force. An issue with no row is awaiting triage.
CREATE TABLE IF NOT EXISTS psirt_triage_states (
    id         BIGSERIAL   PRIMARY KEY,
    issue_kind TEXT        NOT NULL CHECK (issue_kind IN ('cve')),
    issue_key  TEXT        NOT NULL,
    state      TEXT        NOT NULL CHECK (state IN ('awaiting_triage', 'under_investigation', 'triaged')),
    set_by     TEXT        NOT NULL,
    set_at     TIMESTAMPTZ NOT NULL,
    note       TEXT        NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_psirt_triage_issue ON psirt_triage_states (issue_kind, issue_key, id DESC);

-- The closed reason code Knowledge states beside an occurrence verdict (EDR-PSIRT-02 O8),
-- mirrored like the verdict itself. It tells "the engine could not tell" apart from "affected".
-- Rows mirrored before this step keep '' until Knowledge announces a verdict for them again.
ALTER TABLE finding_components ADD COLUMN IF NOT EXISTS verdict_reason_code TEXT NOT NULL DEFAULT '';

-- A case reads the Findings of its CVE.
CREATE INDEX IF NOT EXISTS idx_findings_cve ON findings (cve) WHERE cve <> '';
