-- The alias list and the stored associations of the PSIRT ladder (EDR-PSIRT-02 D4, D5, D6;
-- step I3). Until this step the alert tied a CVE to components by name on every page read and
-- stored nothing, so a false alarm came back forever and no tie had a date or an identity.

-- An ALIAS is a statement about names: "this source name means this component of ours" (D6).
-- It is about no CVE, so it is reused across releases and products. A statement is never
-- rewritten or deleted: a later statement about the same pair ends it, and both stay.
--
--   source_vendor, source_name  the source's name, in the ladder's own spelling
--                               (lower case, "-" for "_" and spaces); the vendor may be ''
--   component_identity          our side: the package identity "type/namespace/name" of a
--                               component with a purl, else "name:" and its normalized name
--   state                       proposed (changes nothing) | confirmed (raises every tie of
--                               the pair to rung 3) | rejected (removes the pair from the
--                               name rung for good)
--   actor_id                    who said it: "key:<key id>" resolved server-side, or
--                               "dev:unauthenticated" on a node with auth off
--   set_at, reason              when, and why in the writer's words (required)
--   ended_at, ended_by,         how the statement stopped being in force; NULL / '' while it
--   end_cause                   is the one that counts
CREATE TABLE IF NOT EXISTS psirt_aliases (
    alias_id           BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    source_vendor      TEXT NOT NULL DEFAULT '',
    source_name        TEXT NOT NULL,
    component_identity TEXT NOT NULL,
    state              TEXT NOT NULL CHECK (state IN ('proposed', 'confirmed', 'rejected')),
    actor_id           TEXT NOT NULL,
    set_at             TIMESTAMPTZ NOT NULL,
    reason             TEXT NOT NULL,
    ended_at           TIMESTAMPTZ,
    ended_by           TEXT NOT NULL DEFAULT '',
    end_cause          TEXT NOT NULL DEFAULT ''
);

-- One statement per pair is in force; the history stays.
CREATE UNIQUE INDEX IF NOT EXISTS idx_psirt_aliases_in_force
    ON psirt_aliases (source_vendor, source_name, component_identity) WHERE ended_at IS NULL;

-- An ASSOCIATION is a stored tie between a CVE of the world index and one component of one
-- release, with its rung (D4, D5). association_id is given once and never changes: the rung
-- moves, the row is retired and reactivated, the identity stays (D9). A row is never deleted.
--
--   cve_id, release_id,   what makes a tie the same one or a new one. component_key is the
--   component_key         component's purl as its SBOM wrote it, else "name:" and its name
--   component_identity    the component's version-free identity (what an alias is about)
--   product_id,           the release's product as the last pass read it: shown, and no
--   product_name          part of the identity
--   rung                  1 match (the engine) | 2 identity | 3 alias | 4 name
--   previous_rung         the rung before the last change of rung; 0 = never changed
--   matched_on            what the source said that matched ("themis" for an engine match)
--   matched_field         which side of ours it matched: engine | package_identity | alias |
--                         name | source_package | path
--   source_vendor,        the source's name pair, when a name was what matched: what an
--   source_name           alias statement about this tie would be about
--   first_associated_at   when the tie was first found; never the CVE's publish date
--   rung_since            since when it is on its present rung
--   retired_at,           NULL = in force. no_longer_tied | alias_rejected | release_gone
--   retire_cause
CREATE TABLE IF NOT EXISTS psirt_associations (
    association_id      BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    cve_id              TEXT NOT NULL REFERENCES psirt_index_lines (cve_id),
    release_id          TEXT NOT NULL,
    component_key       TEXT NOT NULL,
    component_name      TEXT NOT NULL DEFAULT '',
    component_purl      TEXT NOT NULL DEFAULT '',
    component_identity  TEXT NOT NULL DEFAULT '',
    product_id          TEXT NOT NULL DEFAULT '',
    product_name        TEXT NOT NULL DEFAULT '',
    rung                SMALLINT NOT NULL CHECK (rung BETWEEN 1 AND 4),
    previous_rung       SMALLINT NOT NULL DEFAULT 0,
    matched_on          TEXT NOT NULL DEFAULT '',
    matched_field       TEXT NOT NULL DEFAULT '',
    source_vendor       TEXT NOT NULL DEFAULT '',
    source_name         TEXT NOT NULL DEFAULT '',
    first_associated_at TIMESTAMPTZ NOT NULL,
    rung_since          TIMESTAMPTZ NOT NULL,
    retired_at          TIMESTAMPTZ,
    retire_cause        TEXT NOT NULL DEFAULT '',
    UNIQUE (cve_id, release_id, component_key)
);

-- The ties in force of the CVEs a page lists.
CREATE INDEX IF NOT EXISTS idx_psirt_associations_active
    ON psirt_associations (cve_id) WHERE retired_at IS NULL;
