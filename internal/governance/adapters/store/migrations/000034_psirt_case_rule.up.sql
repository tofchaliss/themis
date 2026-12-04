-- EDR-PSIRT-02 step I5 part 2 (D13, D14): the rule that opens a PSIRT case without a person,
-- and the signals a case or the rule has to look at.

-- The settings of the rule. Append-only: the newest row is in force, and no row means the rule
-- is off. A case a rule opened names the version (psirt_cases.opened_rule).
CREATE TABLE IF NOT EXISTS psirt_case_rules (
    version            INT         GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    enabled            BOOLEAN     NOT NULL,
    on_severity        BOOLEAN     NOT NULL,
    on_known_exploited BOOLEAN     NOT NULL,
    set_by             TEXT        NOT NULL,
    set_at             TIMESTAMPTZ NOT NULL,
    note               TEXT        NOT NULL DEFAULT '',
    CONSTRAINT psirt_case_rules_trigger_check CHECK (NOT enabled OR on_severity OR on_known_exploited)
);

-- The queue. A row is written in the same transaction as the Knowledge event that causes it,
-- and only when somebody will read it: the CVE has a case, or the rule is on. The worker closes
-- a row with what came of it.
--
--   kind        match: the engine recorded a new match (finding_id says which Finding)
--               known_exploited / severity: the value changed, from_value -> to_value
--   outcome     opened: the rule opened a case      refreshed: an open case was brought in line
--               reopened: a closed case reopened on a new exposure
--               noted: shown on a closed case       none: nothing to do, with the reason
CREATE TABLE IF NOT EXISTS psirt_case_signals (
    id         BIGINT      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    cve        TEXT        NOT NULL,
    finding_id TEXT        NOT NULL DEFAULT '',
    kind       TEXT        NOT NULL CHECK (kind IN ('match', 'known_exploited', 'severity')),
    from_value TEXT        NOT NULL DEFAULT '',
    to_value   TEXT        NOT NULL DEFAULT '',
    noted_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    settled_at TIMESTAMPTZ,
    outcome    TEXT        CHECK (outcome IN ('opened', 'refreshed', 'reopened', 'noted', 'none')),
    reason     TEXT        NOT NULL DEFAULT '',
    case_id    TEXT        NOT NULL DEFAULT '',
    CONSTRAINT psirt_case_signals_settled_check CHECK ((settled_at IS NULL) = (outcome IS NULL))
);

CREATE INDEX IF NOT EXISTS psirt_case_signals_pending_idx
    ON psirt_case_signals (noted_at, id) WHERE settled_at IS NULL;
CREATE INDEX IF NOT EXISTS psirt_case_signals_cve_idx
    ON psirt_case_signals (cve, id DESC);
