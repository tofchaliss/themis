-- EDR-KERNEL-01 D6: one row per project merge. A merge moves every release of a source project
-- under another project of the same product and removes the emptied source row, so this table
-- is the only place that still knows the source existed: its id, its name, which releases moved
-- and which of its own settings stopped applying. Insert only. It is the audit record and the
-- list a person needs to put a merge back by hand.
CREATE TABLE IF NOT EXISTS registry_project_merges (
    seq                BIGSERIAL PRIMARY KEY,
    product_id         TEXT        NOT NULL,
    source_project_id  TEXT        NOT NULL,
    source_name        TEXT        NOT NULL,
    target_project_id  TEXT        NOT NULL,
    target_name        TEXT        NOT NULL,
    moved_release_ids  TEXT[]      NOT NULL,
    moved_versions     TEXT[]      NOT NULL,
    dropped_tags       TEXT[]      NOT NULL DEFAULT '{}',
    had_requirements   BOOLEAN     NOT NULL DEFAULT false,
    had_build_profile  BOOLEAN     NOT NULL DEFAULT false,
    actor              TEXT        NOT NULL CHECK (char_length(actor) > 0),
    via                TEXT        NOT NULL DEFAULT '',
    merged_at          TIMESTAMPTZ NOT NULL,
    CONSTRAINT registry_project_merges_distinct CHECK (source_project_id <> target_project_id)
);
CREATE INDEX IF NOT EXISTS idx_registry_project_merges_target ON registry_project_merges (target_project_id);
