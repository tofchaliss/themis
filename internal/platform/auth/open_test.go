package auth

import (
	"context"
	"testing"
)

func TestOpen(t *testing.T) {
	// A well-formed DSN parses (pgxpool connects lazily, so no server is needed here).
	a, closeFn, err := Open(context.Background(), "postgres://u:p@localhost:5432/authdb?sslmode=disable")
	if err != nil {
		t.Fatalf("Open valid dsn: %v", err)
	}
	if a == nil || a.Keys == nil {
		t.Fatalf("Open returned an Authenticator without a key store")
	}
	// The pool is bounded by a stated number, never by the host's CPU count (OPS-PGPOOL-1).
	if got := a.Keys.(*Store).pool.Config().MaxConns; got != PoolMaxConns {
		t.Errorf("auth pool max connections = %d, want %d", got, PoolMaxConns)
	}
	closeFn()

	// A malformed DSN fails at config parse.
	if _, _, err := Open(context.Background(), "://not-a-dsn"); err == nil {
		t.Errorf("Open malformed dsn: want error, got nil")
	}
}
