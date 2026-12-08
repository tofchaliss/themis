-- EDR-PSIRT-02 step I9 part 2 (D15, F3): customer reports.
--
-- A report is a source record of its own, kept verbatim with who filed it and never edited. It
-- joins a Security Issue as an identifier of kind 'report': as the founding identifier of a new
-- issue, or joined to an existing one by the person who filed it. What the reporter named and
-- could not be placed stays on the report, verbatim.

CREATE TABLE IF NOT EXISTS psirt_reports (
    id              TEXT        PRIMARY KEY,
    title           TEXT        NOT NULL CHECK (title <> ''),
    body            TEXT        NOT NULL CHECK (body <> ''),
    reporter        TEXT        NOT NULL DEFAULT '',
    received_at     TIMESTAMPTZ,
    named_product   TEXT        NOT NULL DEFAULT '',
    named_release   TEXT        NOT NULL DEFAULT '',
    named_component TEXT        NOT NULL DEFAULT '',
    unplaced        TEXT[]      NOT NULL DEFAULT '{}',
    issue_id        TEXT        NOT NULL REFERENCES psirt_issues (id),
    effect          TEXT        NOT NULL CHECK (effect IN ('new_case', 'attached', 'reopened', 'case_required')),
    filed_by        TEXT        NOT NULL CHECK (filed_by <> ''),
    filed_at        TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_psirt_reports_named ON psirt_reports (named_product, named_release);

-- A report is the third kind of identifier.
ALTER TABLE psirt_issue_identifiers DROP CONSTRAINT IF EXISTS psirt_issue_identifiers_kind_check;
ALTER TABLE psirt_issue_identifiers ADD CONSTRAINT psirt_issue_identifiers_kind_check
    CHECK (kind IN ('cve', 'advisory', 'report'));

-- A case can be opened on a report: an issue with no CVE.
ALTER TABLE psirt_cases DROP CONSTRAINT IF EXISTS psirt_cases_issue_kind_check;
ALTER TABLE psirt_cases ADD CONSTRAINT psirt_cases_issue_kind_check CHECK (issue_kind IN ('cve', 'report'));
ALTER TABLE psirt_cases DROP CONSTRAINT IF EXISTS psirt_cases_opened_on_check;
ALTER TABLE psirt_cases ADD CONSTRAINT psirt_cases_opened_on_check
    CHECK (opened_on IN ('match', 'candidate', 'nothing', 'report'));

-- A report-sourced exposure: evidence 'report', its own reference in the case (ref), the report
-- it came from, and how it ended. The original is never rewritten: a correction or a completion
-- is a replacement row, linked both ways (replaces / replaced_by), with who says the component
-- is this one (identity_source). An engine exposure has ref ''.
ALTER TABLE psirt_exposures DROP CONSTRAINT IF EXISTS psirt_exposures_evidence_check;
ALTER TABLE psirt_exposures ADD CONSTRAINT psirt_exposures_evidence_check
    CHECK (evidence IN ('match', 'identity', 'alias', 'name', 'report'));
ALTER TABLE psirt_exposures ADD COLUMN IF NOT EXISTS ref             TEXT NOT NULL DEFAULT '';
ALTER TABLE psirt_exposures ADD COLUMN IF NOT EXISTS report_id       TEXT NOT NULL DEFAULT '';
ALTER TABLE psirt_exposures ADD COLUMN IF NOT EXISTS outcome         TEXT NOT NULL DEFAULT ''
    CHECK (outcome IN ('', 'confirmed', 'corrected', 'disproved', 'completed'));
ALTER TABLE psirt_exposures ADD COLUMN IF NOT EXISTS outcome_by      TEXT NOT NULL DEFAULT '';
ALTER TABLE psirt_exposures ADD COLUMN IF NOT EXISTS outcome_at      TIMESTAMPTZ;
ALTER TABLE psirt_exposures ADD COLUMN IF NOT EXISTS outcome_reason  TEXT NOT NULL DEFAULT '';
ALTER TABLE psirt_exposures ADD COLUMN IF NOT EXISTS replaces        TEXT NOT NULL DEFAULT '';
ALTER TABLE psirt_exposures ADD COLUMN IF NOT EXISTS replaced_by     TEXT NOT NULL DEFAULT '';
ALTER TABLE psirt_exposures ADD COLUMN IF NOT EXISTS identity_source TEXT NOT NULL DEFAULT '';
ALTER TABLE psirt_exposures ADD CONSTRAINT psirt_exposures_report_check
    CHECK ((ref = '') = (evidence <> 'report') AND (ref = '') = (report_id = '')
       AND (outcome = '') = (outcome_at IS NULL) AND (outcome = '' OR outcome_reason <> ''));
ALTER TABLE psirt_exposures DROP CONSTRAINT IF EXISTS psirt_exposures_pkey;
ALTER TABLE psirt_exposures ADD CONSTRAINT psirt_exposures_pkey
    PRIMARY KEY (case_id, product_id, release_id, component_key, cve, ref);

-- The obligation a report raises on an issue that has no case: a person must open one. It is
-- met only by a case being opened, and the row stays.
CREATE TABLE IF NOT EXISTS psirt_issue_case_required (
    id        BIGINT      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    issue_id  TEXT        NOT NULL REFERENCES psirt_issues (id),
    report_id TEXT        NOT NULL REFERENCES psirt_reports (id),
    raised_by TEXT        NOT NULL,
    raised_at TIMESTAMPTZ NOT NULL,
    met_by    TEXT        NOT NULL DEFAULT '',
    met_at    TIMESTAMPTZ,
    met_case  TEXT        NOT NULL DEFAULT '',
    CONSTRAINT psirt_issue_case_required_met_check CHECK ((met_at IS NULL) = (met_by = '') AND (met_at IS NULL) = (met_case = ''))
);

CREATE INDEX IF NOT EXISTS idx_psirt_issue_case_required_open ON psirt_issue_case_required (issue_id) WHERE met_at IS NULL;
