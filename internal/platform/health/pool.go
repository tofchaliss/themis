package health

import (
	"context"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
)

// A node that cannot get a database connection cannot serve, and the way a whole installation
// ran out of them was not load: pgx sizes a pool by the host's CPU count, every node holds up
// to three pools (its own database, the bus, the auth store), and Postgres allows 100
// connections by default. On a 24-CPU host seven nodes could ask for about 400, an unused
// connection is kept for half an hour, and one busy minute left no slot for anyone else
// (found on the test VM, 2026-12-03, backlog OPS-PGPOOL-1). So a pool's size is a number the
// installation states, never the size of the machine.

const (
	// PoolMaxEnv names the setting that bounds a node's pool on its OWN database.
	PoolMaxEnv = "THEMIS_DB_POOL_MAX"
	// DefaultPoolMax is that bound when the setting is absent. Six nodes at 8, with the side
	// pools below, stay under Postgres's default of 100 with room for a person's psql.
	DefaultPoolMax = 8
	// SidePoolMax bounds a node's pool on a database it only passes through: the bus (short
	// statements from a relay and a few readers) and the auth store (one read per request).
	SidePoolMax = 3
)

// PoolMax reads the value of THEMIS_DB_POOL_MAX. Anything that is not a whole number above
// zero selects the default: a mistyped setting must not leave a node with no connection.
func PoolMax(value string) int {
	if n, err := strconv.Atoi(strings.TrimSpace(value)); err == nil && n > 0 {
		return n
	}
	return DefaultPoolMax
}

// OpenPool opens a pgx pool on dsn that never holds more than maxConns connections
// (maxConns < 1 selects DefaultPoolMax). It connects lazily, as pgxpool.New does. The bound
// is set here and not as `pool_max_conns` on the DSN, because the same DSN is also given to
// the migration runner and to the fresh-connection credential check, and both hand an unknown
// DSN parameter to Postgres, which refuses it.
func OpenPool(ctx context.Context, dsn string, maxConns int) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, err
	}
	if maxConns < 1 {
		maxConns = DefaultPoolMax
	}
	cfg.MaxConns = int32(maxConns)
	return pgxpool.NewWithConfig(ctx, cfg)
}
