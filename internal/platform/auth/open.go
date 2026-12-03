package auth

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

// PoolMaxConns bounds the pool Open builds: a request makes one short read of the key table,
// so a few connections serve any number of requests.
const PoolMaxConns = 3

// Open builds an Authenticator backed by the shared `auth` database at dsn — the single
// composition helper each context service uses to wire inbound authentication (mirrors the
// per-service openBus pattern). Services only READ the auth store; the schema is created once
// by the authadmin CLI / operator (THEMIS_AUTH_MIGRATE), never migrated per service boot.
// The returned close function releases the pool.
//
// The pool is bounded at PoolMaxConns. pgx's own default is the host's CPU count, and every
// node holds one of these pools on the SAME database, so on a large host the auth store alone
// held half of Postgres's connections (test VM, 2026-12-03, backlog OPS-PGPOOL-1).
func Open(ctx context.Context, dsn string) (*Authenticator, func(), error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, nil, err
	}
	cfg.MaxConns = PoolMaxConns
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, nil, err
	}
	return &Authenticator{Keys: NewStore(pool)}, pool.Close, nil
}
