-- EDR-PSIRT-02 step I1: the slim source records, their history, and the world CVE index built
-- from them. A source record is what ONE source published about ONE of its own identifiers. It
-- is not a card: nothing here is reconciled, and nothing in Governance reads it.
--
-- One row is one STATEMENT (one version of a source record). The table is append-only on
-- statement_id: an immutable id given when the row is written, never derived from the content.
-- `content` is the canonical class-1 JSON exactly as it was digested, so sha256(content) =
-- digest can be checked at any time. The other columns are either copies of content for
-- querying (published_at, modified_at, status, score, severity) or Themis's own observation
-- (first_seen_at, last_seen_at, read_count, enrichment_state), which is NOT in the digest.
CREATE TABLE IF NOT EXISTS psirt_source_statements (
    statement_id     BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    source           TEXT NOT NULL,
    source_id        TEXT NOT NULL,
    digest           TEXT NOT NULL,
    content          TEXT NOT NULL,
    published_at     TIMESTAMPTZ,
    modified_at      TIMESTAMPTZ,
    status           TEXT NOT NULL,
    score            DOUBLE PRECISION NOT NULL DEFAULT 0,
    severity         TEXT NOT NULL DEFAULT '',
    first_seen_at    TIMESTAMPTZ NOT NULL,
    last_seen_at     TIMESTAMPTZ NOT NULL,
    read_count       BIGINT NOT NULL DEFAULT 1,
    enrichment_state TEXT NOT NULL DEFAULT 'none',
    superseded_at    TIMESTAMPTZ
);

-- One statement in force per source record, every earlier one kept: the same shape as
-- idx_finding_owner_severities_current (governance 000027).
CREATE UNIQUE INDEX IF NOT EXISTS idx_psirt_source_statements_current
    ON psirt_source_statements (source, source_id) WHERE superseded_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_psirt_source_statements_record
    ON psirt_source_statements (source, source_id, statement_id);
CREATE INDEX IF NOT EXISTS idx_psirt_source_statements_published
    ON psirt_source_statements (published_at) WHERE superseded_at IS NULL;

-- Which CVE identifiers a statement names: zero, one or many. Append-only, one row per
-- (statement, CVE), never updated. The current links of the index are DERIVED from it: the
-- assertions of each record's current statement.
CREATE TABLE IF NOT EXISTS psirt_statement_cves (
    statement_id BIGINT NOT NULL REFERENCES psirt_source_statements (statement_id),
    cve_id       TEXT NOT NULL,
    PRIMARY KEY (statement_id, cve_id)
);
CREATE INDEX IF NOT EXISTS idx_psirt_statement_cves_cve ON psirt_statement_cves (cve_id);

-- The world CVE index: one line per CVE IDENTIFIER, whoever named it first. A line is a listing,
-- never a join, and it is never deleted. Who first named the identifier is a fact of the line.
CREATE TABLE IF NOT EXISTS psirt_index_lines (
    cve_id                   TEXT PRIMARY KEY,
    first_named_source       TEXT NOT NULL,
    first_named_statement_id BIGINT NOT NULL REFERENCES psirt_source_statements (statement_id),
    first_named_at           TIMESTAMPTZ NOT NULL
);

-- How far each walk of each source has been STORED. It moves only after a slice was read to
-- its end and written, so a failed slice is retried and never skipped.
CREATE TABLE IF NOT EXISTS psirt_ingest_checkpoints (
    source        TEXT NOT NULL,
    walk          TEXT NOT NULL,
    covered_from  TIMESTAMPTZ NOT NULL,
    covered_up_to TIMESTAMPTZ NOT NULL,
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (source, walk)
);

-- The run state of each source's worker. Coverage (above) and this are per source: a current
-- NVD walk says nothing about any other source.
CREATE TABLE IF NOT EXISTS psirt_ingest_health (
    source               TEXT PRIMARY KEY,
    last_attempt_at      TIMESTAMPTZ,
    last_success_at      TIMESTAMPTZ,
    last_reconciled_at   TIMESTAMPTZ,
    last_error           TEXT NOT NULL DEFAULT '',
    consecutive_failures INTEGER NOT NULL DEFAULT 0
);
