-- EDR-REBUILD-01 D47: the build connection of a Product: which build server builds its images,
-- which jobs on it the Product may start and which parameters each job takes. A person sets it
-- in the GUI and a build connector reads it. It holds no secret. Append-only, like the build
-- profile: every change is a new row with its actor and revision, a removal is a row too
-- (removed = true, no connection), and the current value of a Product is its latest row. One
-- Product has one current row, so one build server (owner rule, 2026-11-30). TEXT and not
-- JSONB, so that what is served and hashed is byte for byte what was stored.
CREATE TABLE IF NOT EXISTS registry_build_connections (
    seq         BIGSERIAL PRIMARY KEY,
    product_id  TEXT        NOT NULL,
    revision    INTEGER     NOT NULL CHECK (revision > 0),
    connection  TEXT,
    removed     BOOLEAN     NOT NULL DEFAULT false,
    actor       TEXT        NOT NULL CHECK (char_length(actor) > 0),
    via         TEXT        NOT NULL DEFAULT '',
    recorded_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT registry_build_connections_revision UNIQUE (product_id, revision),
    CONSTRAINT registry_build_connections_removed_check CHECK (removed = (connection IS NULL)),
    CONSTRAINT registry_build_connections_size_check CHECK (connection IS NULL OR octet_length(connection) <= 65536)
);
