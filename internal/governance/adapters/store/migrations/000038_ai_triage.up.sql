-- EDR-AITRIAGE-01: the AI first look at a Finding that breached its SLA.
--
-- One row per (Finding, SLA period): the single recorded outcome of the first look (D6).
--   proposed  : the AI answered; proposal_id names the proposal the breach worker asked for.
--               This row is the stored origin of that proposal (D10); the proposal is unchanged.
--   skipped   : the Finding was not asked; reason says why (D5).
--   no_answer : the AI was asked and produced nothing usable; reason is the Gateway's reason.
-- An AI outage writes no row, so the Finding keeps its one try.
--
-- The breach sweep never writes here (EDR-REMEDIATION-01 S1); only the triage worker does.
CREATE TABLE IF NOT EXISTS ai_triage_outcomes (
    finding_id   TEXT        NOT NULL REFERENCES findings (id),
    period_start TIMESTAMPTZ NOT NULL,
    outcome      TEXT        NOT NULL CHECK (outcome IN ('proposed', 'skipped', 'no_answer')),
    reason       TEXT        NOT NULL DEFAULT '',
    detail       TEXT        NOT NULL DEFAULT '',
    proposal_id  TEXT        NOT NULL DEFAULT '',
    recorded_at  TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (finding_id, period_start)
);

-- The daily limit and the outcome read both ask "what was recorded since T".
CREATE INDEX IF NOT EXISTS idx_ai_triage_outcomes_recorded ON ai_triage_outcomes (recorded_at);
