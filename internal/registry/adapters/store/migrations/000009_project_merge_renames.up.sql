-- EDR-KERNEL-01 D6 C1b (owner, 2026-12-21): a merge no longer refuses a version both projects
-- have; the moved release takes `<version>-merged` instead. The audit row keeps the new name of
-- each moved release beside its old one, '' where the version did not change, in the same
-- order as moved_release_ids and moved_versions. Old rows (no renames possible then) read '{}'.
ALTER TABLE registry_project_merges
    ADD COLUMN IF NOT EXISTS moved_new_versions TEXT[] NOT NULL DEFAULT '{}';
