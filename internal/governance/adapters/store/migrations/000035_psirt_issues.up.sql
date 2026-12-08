-- EDR-PSIRT-02 step I9 part 1 (D11, D12): the Security Issue.
--
-- An issue has an id of its own. A CVE id or a vendor advisory id is an IDENTIFIER of it, kept
-- with the source that stated it and the person who joined it. A join is a person's act; so are
-- a merge of two issues and the undoing of either (a split). Nothing here is ever deleted: a
-- split ends a row and keeps it, so who joined what, when and why can always be read back.
-- The engine's alias handling of its CVE cards (Knowledge) is a different thing and is untouched.

CREATE TABLE IF NOT EXISTS psirt_issues (
    id         TEXT        PRIMARY KEY,
    created_by TEXT        NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);

-- The identifiers of an issue. founding: the identifier the issue was created with (the CVE a
-- case was opened on); it is not a join and cannot be split. An identifier is in force on one
-- issue at a time.
CREATE TABLE IF NOT EXISTS psirt_issue_identifiers (
    id           BIGINT      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    issue_id     TEXT        NOT NULL REFERENCES psirt_issues (id),
    kind         TEXT        NOT NULL CHECK (kind IN ('cve', 'advisory')),
    key          TEXT        NOT NULL,
    source       TEXT        NOT NULL,
    statement    TEXT        NOT NULL DEFAULT '',
    founding     BOOLEAN     NOT NULL DEFAULT false,
    joined_by    TEXT        NOT NULL,
    joined_at    TIMESTAMPTZ NOT NULL,
    reason       TEXT        NOT NULL DEFAULT '',
    ended_by     TEXT        NOT NULL DEFAULT '',
    ended_at     TIMESTAMPTZ,
    ended_reason TEXT        NOT NULL DEFAULT '',
    CONSTRAINT psirt_issue_identifiers_join_check CHECK (founding OR reason <> ''),
    CONSTRAINT psirt_issue_identifiers_end_check CHECK ((ended_at IS NULL) = (ended_by = '')
        AND (ended_at IS NULL OR (ended_reason <> '' AND NOT founding)))
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_psirt_issue_identifiers_in_force
    ON psirt_issue_identifiers (kind, key) WHERE ended_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_psirt_issue_identifiers_issue ON psirt_issue_identifiers (issue_id, id);

-- A merge says that one issue (absorbed) is the same as another (survivor). Nothing is moved:
-- the absorbed issue keeps its identifiers and its case, and a read follows the merge. A split
-- ends the merge and so restores both issues as they were.
CREATE TABLE IF NOT EXISTS psirt_issue_merges (
    id           BIGINT      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    survivor_id  TEXT        NOT NULL REFERENCES psirt_issues (id),
    absorbed_id  TEXT        NOT NULL REFERENCES psirt_issues (id),
    merged_by    TEXT        NOT NULL,
    merged_at    TIMESTAMPTZ NOT NULL,
    reason       TEXT        NOT NULL CHECK (reason <> ''),
    split_by     TEXT        NOT NULL DEFAULT '',
    split_at     TIMESTAMPTZ,
    split_reason TEXT        NOT NULL DEFAULT '',
    CONSTRAINT psirt_issue_merges_self_check CHECK (survivor_id <> absorbed_id),
    CONSTRAINT psirt_issue_merges_split_check CHECK ((split_at IS NULL) = (split_by = '')
        AND (split_at IS NULL OR split_reason <> ''))
);

-- An issue is absorbed by at most one survivor at a time.
CREATE UNIQUE INDEX IF NOT EXISTS idx_psirt_issue_merges_absorbed_in_force
    ON psirt_issue_merges (absorbed_id) WHERE split_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_psirt_issue_merges_survivor
    ON psirt_issue_merges (survivor_id) WHERE split_at IS NULL;

-- A case points at its issue. issue_kind and issue_key stay: they are the CVE the case was
-- opened on.
ALTER TABLE psirt_cases ADD COLUMN IF NOT EXISTS issue_id TEXT NOT NULL DEFAULT '';

-- Every case opened before this step gets an issue of its own, with the case's id as the
-- issue's id and the case's CVE as its founding identifier, written by the case's opener.
INSERT INTO psirt_issues (id, created_by, created_at)
SELECT c.id, c.opened_by, c.opened_at FROM psirt_cases c WHERE c.issue_id = ''
ON CONFLICT (id) DO NOTHING;
INSERT INTO psirt_issue_identifiers (issue_id, kind, key, source, statement, founding, joined_by, joined_at)
SELECT c.id, 'cve', c.issue_key, 'case', 'the CVE the case was opened on', true, c.opened_by, c.opened_at
  FROM psirt_cases c
 WHERE c.issue_id = ''
   AND NOT EXISTS (SELECT 1 FROM psirt_issue_identifiers i WHERE i.kind = 'cve' AND i.key = c.issue_key AND i.ended_at IS NULL);
UPDATE psirt_cases SET issue_id = id WHERE issue_id = '';

CREATE INDEX IF NOT EXISTS idx_psirt_cases_issue ON psirt_cases (issue_id);

-- An exposure names the CVE of the issue it came from: an issue can hold several CVEs, and the
-- same component can be exposed to more than one of them, each with its own Finding.
ALTER TABLE psirt_exposures ADD COLUMN IF NOT EXISTS cve TEXT NOT NULL DEFAULT '';
UPDATE psirt_exposures e SET cve = c.issue_key FROM psirt_cases c WHERE e.case_id = c.id AND e.cve = '';
ALTER TABLE psirt_exposures DROP CONSTRAINT IF EXISTS psirt_exposures_pkey;
ALTER TABLE psirt_exposures ADD CONSTRAINT psirt_exposures_pkey PRIMARY KEY (case_id, product_id, release_id, component_key, cve);
