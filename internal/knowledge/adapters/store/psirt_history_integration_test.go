//go:build integration

package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/themis-project/themis/internal/knowledge/adapters/store"
	"github.com/themis-project/themis/internal/knowledge/app"
	"github.com/themis-project/themis/internal/knowledge/domain"
)

// PSIRT-BACKFILL-1 + PSIRT-IDENTITY-BACKFILL-1 on real Postgres: the CVE.org records go back into
// the queue once (a waiting one is left as it is), the publish walk's covered start moves back to
// the day and never forward, the older record is stored and waits for enrichment, the marker is
// no coverage, and the changes walk then takes in changes of the older record.
func TestPSIRTHistory_OnPostgres(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()
	now := time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)
	noPause := func(context.Context, int) error { return nil }

	// Two CVE.org records: one done, one still waiting.
	for _, id := range []string{"CVE-2026-9301", "CVE-2026-9302"} {
		applyOne(t, st, sourceStatement(t, domain.SourceStatement{Source: "cveorg", SourceID: id, CVEs: []string{id}, Score: 5}, "2026-12-01T00:00:00Z", ""), now)
	}
	if _, err := pool.Exec(ctx, `UPDATE psirt_source_statements SET enrichment_state = CASE source_id WHEN 'CVE-2026-9301' THEN 'done' ELSE 'recheck' END,
		enrichment_failures = 2, enrichment_next_at = $1 WHERE source = 'cveorg'`, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	// The worker's first run covers the last 2 days.
	world := &slicedWorld{byDay: map[string][]domain.SourceStatement{
		"published:2026-12-04": {sourceStatement(t, domain.SourceStatement{Source: "nvd", SourceID: "CVE-2026-9303", CVEs: []string{"CVE-2026-9303"}},
			"2026-12-04T05:00:00Z", "2026-12-04T05:00:00Z")},
	}}
	ingest := app.NewPSIRTIngestService("nvd", world, st, fixedClock{now}, 2, 1).WithPause(noPause)
	if _, err := ingest.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	h := app.NewPSIRTHistoryService(ingest, st, "cveorg", time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC), 10)
	rep, err := h.RunOnce(ctx)
	if err != nil || rep.IdentityRequeued != 1 || !rep.Done || rep.Slices != 2 || rep.Created != 1 || !rep.CoveredFrom.Equal(time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("history = %+v, %v", rep, err)
	}
	var state string
	var failures int
	if err := pool.QueryRow(ctx, `SELECT enrichment_state, enrichment_failures FROM psirt_source_statements WHERE source = 'cveorg' AND source_id = 'CVE-2026-9301'`).Scan(&state, &failures); err != nil || state != "pending" || failures != 0 {
		t.Errorf("done record requeued = %s %d, %v", state, failures, err)
	}
	if err := pool.QueryRow(ctx, `SELECT enrichment_state, enrichment_failures FROM psirt_source_statements WHERE source = 'cveorg' AND source_id = 'CVE-2026-9302'`).Scan(&state, &failures); err != nil || state != "recheck" || failures != 2 {
		t.Errorf("waiting record = %s %d, %v", state, failures, err)
	}
	if err := pool.QueryRow(ctx, `SELECT enrichment_state FROM psirt_source_statements WHERE source = 'nvd' AND source_id = 'CVE-2026-9303'`).Scan(&state); err != nil || state != "pending" {
		t.Errorf("older record = %s, %v; want pending", state, err)
	}
	cp, _, _ := st.IngestCheckpoint(ctx, "nvd", app.WalkPublished)
	if !cp.CoveredFrom.Equal(time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)) || !cp.CoveredUpTo.Equal(now) {
		t.Fatalf("checkpoint = %+v", cp)
	}
	// Back only: a later start is ignored.
	if err := st.ExtendIngestCheckpointBack(ctx, "nvd", app.WalkPublished, now); err != nil {
		t.Fatal(err)
	}
	if cp, _, _ := st.IngestCheckpoint(ctx, "nvd", app.WalkPublished); !cp.CoveredFrom.Equal(time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("moved forward: %+v", cp)
	}
	// Once: a second run requeues nothing.
	if rep, err := h.RunOnce(ctx); err != nil || rep.IdentityRequeued != 0 || rep.IdentityRequeuedAt.IsZero() {
		t.Fatalf("second run = %+v, %v", rep, err)
	}
	cov, err := app.NewWorldIndexService(st, fixedClock{now}, true, time.Hour).Coverage(ctx)
	if err != nil || len(cov) != 1 || cov[0].Source != "nvd" {
		t.Fatalf("coverage = %+v, %v", cov, err)
	}
	if _, err := st.RequeueForEnrichment(cancelledCtx(), "cveorg"); err == nil {
		t.Error("a failed requeue must surface")
	}
}
