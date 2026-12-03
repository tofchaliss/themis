package health

import (
	"context"
	"testing"
)

func TestPoolMax(t *testing.T) {
	for value, want := range map[string]int{
		"": DefaultPoolMax, "12": 12, " 5 ": 5, "1": 1,
		"0": DefaultPoolMax, "-4": DefaultPoolMax, "many": DefaultPoolMax, "2.5": DefaultPoolMax,
	} {
		if got := PoolMax(value); got != want {
			t.Errorf("PoolMax(%q) = %d, want %d", value, got, want)
		}
	}
}

// The bound is the number given, never the host's CPU count; pgxpool connects lazily, so no
// server is needed to read what the pool was configured with.
func TestOpenPool(t *testing.T) {
	const dsn = "postgres://u:p@localhost:5432/db?sslmode=disable"
	for given, want := range map[int]int32{5: 5, SidePoolMax: SidePoolMax, 0: DefaultPoolMax, -1: DefaultPoolMax} {
		pool, err := OpenPool(context.Background(), dsn, given)
		if err != nil {
			t.Fatalf("OpenPool(%d): %v", given, err)
		}
		if got := pool.Config().MaxConns; got != want {
			t.Errorf("OpenPool(%d) max connections = %d, want %d", given, got, want)
		}
		pool.Close()
	}
	if _, err := OpenPool(context.Background(), "://not-a-dsn", 5); err == nil {
		t.Error("a malformed DSN must fail")
	}
}
