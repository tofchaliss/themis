//go:build integration

package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/themis-project/themis/internal/registry/adapters/store"
	"github.com/themis-project/themis/internal/registry/domain"
)

const connJSON = `{"server_url":"https://ci.example/","jobs":{"team/build":{"parameters":{"BRANCH":{"rule":"branch","required":true}}}}}`

// TestBuildConnectionsAppendOnly: each change of one Product is its next revision, a removal
// is a row with no connection, the history reads newest first, and the current list holds the
// latest row of each Product unless that row is a removal (EDR-REBUILD-01 D47).
func TestBuildConnectionsAppendOnly(t *testing.T) {
	ctx := context.Background()
	s := store.New(newPool(t))
	at := time.Unix(1_700_000_000, 0).UTC()
	add := func(product, actor string, d time.Duration) domain.BuildConnectionRecord {
		t.Helper()
		rec, err := domain.NewBuildConnectionRecord(product, []byte(connJSON), actor, "gui", at.Add(d))
		must(t, err)
		got, err := s.AppendBuildConnection(ctx, rec)
		must(t, err)
		return got
	}
	a1 := add("prod-a", "alice", 0)
	a2 := add("prod-a", "bob", time.Hour)
	b1 := add("prod-b", "alice", 0)
	if a1.Revision != 1 || a2.Revision != 2 || b1.Revision != 1 {
		t.Fatalf("revisions = %d %d %d", a1.Revision, a2.Revision, b1.Revision)
	}
	cur, err := s.CurrentBuildConnections(ctx)
	must(t, err)
	if len(cur) != 2 || cur[0].ProductID != "prod-a" || cur[0].Revision != 2 || cur[0].Actor != "bob" || cur[1].ProductID != "prod-b" ||
		cur[0].SHA256() != a1.SHA256() || cur[0].Via != "gui" || !cur[0].At.Equal(at.Add(time.Hour)) {
		t.Fatalf("current: %+v", cur)
	}

	gone, err := domain.NewBuildConnectionRemoval("prod-b", "bob", "", at.Add(2*time.Hour))
	must(t, err)
	if r, err := s.AppendBuildConnection(ctx, gone); err != nil || r.Revision != 2 {
		t.Fatalf("removal: %+v %v", r, err)
	}
	cur, err = s.CurrentBuildConnections(ctx)
	must(t, err)
	if len(cur) != 1 || cur[0].ProductID != "prod-a" {
		t.Fatalf("current after removal: %+v", cur)
	}
	hist, err := s.BuildConnectionHistory(ctx, "prod-b")
	must(t, err)
	if len(hist) != 2 || !hist[0].Removed || hist[0].Connection != nil || hist[1].Revision != 1 || len(hist[1].Connection) == 0 {
		t.Fatalf("history: %+v", hist)
	}
	if none, err := s.BuildConnectionHistory(ctx, "prod-none"); err != nil || len(none) != 0 {
		t.Errorf("unknown product: %+v %v", none, err)
	}
}

// A cancelled call fails instead of returning an empty answer.
func TestBuildConnectionsStoreFaults(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := store.New(newPool(t))
	rec, err := domain.NewBuildConnectionRecord("prod-a", []byte(connJSON), "alice", "", time.Now())
	must(t, err)
	if _, err := s.AppendBuildConnection(ctx, rec); err == nil {
		t.Error("append on a cancelled call: want an error")
	}
	if _, err := s.BuildConnectionHistory(ctx, "prod-a"); err == nil {
		t.Error("history on a cancelled call: want an error")
	}
	if _, err := s.CurrentBuildConnections(ctx); err == nil {
		t.Error("current on a cancelled call: want an error")
	}
}
