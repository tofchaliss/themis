//go:build integration

package store_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/golang-migrate/migrate/v4"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/themis-project/themis/internal/knowledge/adapters/store"
	"github.com/themis-project/themis/internal/knowledge/app"
	"github.com/themis-project/themis/internal/knowledge/domain"
)

// applyWaiting stores one statement the way the ingest worker does: it waits in the enrichment
// queue when it lacks a score or names.
func applyWaiting(t *testing.T, st *store.Store, s domain.SourceStatement, at time.Time) {
	t.Helper()
	if _, err := st.ApplyStatements(context.Background(), []app.StatementWrite{{Statement: s, Enrich: s.NeedsEnrichment()}}, at); err != nil {
		t.Fatal(err)
	}
}

func enrichState(t *testing.T, pool *pgxpool.Pool, source, sourceID string) []string {
	t.Helper()
	rows, err := pool.Query(context.Background(), `SELECT enrichment_state FROM psirt_source_statements
		WHERE source = $1 AND source_id = $2 ORDER BY statement_id`, source, sourceID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	return out
}

func dueCVEs(t *testing.T, st *store.Store, now time.Time, limit int) []string {
	t.Helper()
	items, err := st.EnrichDue(context.Background(), now, limit)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, it := range items {
		out = append(out, it.CVE)
	}
	return out
}

// EDR-PSIRT-02 D3.7 on real Postgres: which rows wait, the total order they are asked in, the
// limit, the due time, and what a lookup leaves on the row.
func TestEnrichQueue_OrderDueAndResults(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()
	at := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	nvd := func(id string, score float64, published, modified string, names ...string) domain.SourceStatement {
		return sourceStatement(t, domain.SourceStatement{Source: "nvd", SourceID: id, CVEs: []string{id}, Score: score, Affected: names}, published, modified)
	}
	// Written in an order that is NOT the queue's order, so the order below is the query's.
	applyWaiting(t, st, nvd("CVE-2026-9304", 0, "2026-12-02T00:00:00Z", "2026-12-02T00:00:00Z"), at)
	applyWaiting(t, st, nvd("CVE-2026-9303", 0, "2026-12-02T00:00:00Z", "2026-12-02T00:00:00Z"), at)
	applyWaiting(t, st, nvd("CVE-2026-9305", 0, "2026-12-02T00:00:00Z", "2026-12-02T06:00:00Z", "vendor-a:product-a"), at)
	applyWaiting(t, st, nvd("CVE-2026-9306", 7.0, "2026-12-02T12:00:00Z", "2026-12-02T12:00:00Z"), at)
	applyWaiting(t, st, nvd("CVE-2026-9301", 9.1, "2026-12-01T00:00:00Z", "2026-12-01T00:00:00Z"), at)
	applyWaiting(t, st, nvd("CVE-2026-9302", 9.1, "2026-12-02T00:00:00Z", "2026-12-02T00:00:00Z"), at)
	// These never wait: a complete record, a rejected one, and a second source's own answer.
	applyWaiting(t, st, nvd("CVE-2026-9307", 8.0, "2026-12-02T00:00:00Z", "2026-12-02T00:00:00Z", "vendor-a:product-a"), at)
	rejected := sourceStatement(t, domain.SourceStatement{Source: "nvd", SourceID: "CVE-2026-9308", CVEs: []string{"CVE-2026-9308"},
		Status: domain.SourceStatusRejected}, "2026-12-02T00:00:00Z", "2026-12-02T00:00:00Z")
	applyWaiting(t, st, rejected, at)
	applyOne(t, st, sourceStatement(t, domain.SourceStatement{Source: "cveorg", SourceID: "CVE-2026-9304", CVEs: []string{"CVE-2026-9304"}},
		"2026-12-02T00:00:00Z", "2026-12-02T00:00:00Z"), at)

	// Scored before unscored; score descending; published descending; modified descending; id.
	want := "[CVE-2026-9302 CVE-2026-9301 CVE-2026-9306 CVE-2026-9305 CVE-2026-9303 CVE-2026-9304]"
	if got := dueCVEs(t, st, at, 100); fmt.Sprint(got) != want {
		t.Fatalf("queue order = %v\n       want %v", got, want)
	}
	if got := dueCVEs(t, st, at, 2); fmt.Sprint(got) != "[CVE-2026-9302 CVE-2026-9301]" {
		t.Fatalf("limit 2 = %v", got)
	}
	items, err := st.EnrichDue(ctx, at, 100)
	if err != nil {
		t.Fatal(err)
	}
	first := items[0]
	if first.StatementID == 0 || first.State != domain.EnrichPending || first.Failures != 0 ||
		first.Target.Source != "nvd" || first.Target.Score != 9.1 || !first.Target.Published.Ordered {
		t.Fatalf("item = %+v", first)
	}
	if c, err := st.EnrichCounts(ctx); err != nil || c != (app.EnrichCounts{Pending: 6}) {
		t.Fatalf("counts = %+v, %v", c, err)
	}

	// A failed lookup: the row keeps waiting, with the error, and is not due until its time.
	failAt := at.Add(time.Minute)
	if err := st.SaveEnrichResult(ctx, app.EnrichResult{StatementID: first.StatementID, State: domain.EnrichPending,
		Failures: 1, Error: "http 503", At: failAt, NextAt: failAt.Add(5 * time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if got := dueCVEs(t, st, failAt, 100); len(got) != 5 || got[0] != "CVE-2026-9301" {
		t.Fatalf("a failed lookup is not asked again before its time: %v", got)
	}
	items, _ = st.EnrichDue(ctx, failAt.Add(5*time.Minute), 100)
	if len(items) != 6 || items[0].CVE != "CVE-2026-9302" || items[0].Failures != 1 {
		t.Fatalf("due again after the wait: %+v", items)
	}
	// An answer that fills the gap: the row leaves the queue. One that does not: asked later.
	if err := st.SaveEnrichResult(ctx, app.EnrichResult{StatementID: items[1].StatementID, State: domain.EnrichDone, At: failAt}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveEnrichResult(ctx, app.EnrichResult{StatementID: items[2].StatementID, State: domain.EnrichRecheck,
		At: failAt, NextAt: failAt.Add(domain.EnrichRecheckEvery)}); err != nil {
		t.Fatal(err)
	}
	if c, _ := st.EnrichCounts(ctx); c != (app.EnrichCounts{Pending: 4, Recheck: 1, Failing: 1}) {
		t.Fatalf("counts after three lookups = %+v", c)
	}
	if got := enrichState(t, pool, "nvd", "CVE-2026-9301"); fmt.Sprint(got) != "[done]" {
		t.Errorf("answered row = %v", got)
	}
	var failures int
	var errText string
	var askedAt, nextAt time.Time
	if err := pool.QueryRow(ctx, `SELECT enrichment_failures, enrichment_error, enrichment_at, enrichment_next_at
		FROM psirt_source_statements WHERE statement_id = $1`, first.StatementID).Scan(&failures, &errText, &askedAt, &nextAt); err != nil {
		t.Fatal(err)
	}
	if failures != 1 || errText != "http 503" || !askedAt.Equal(failAt) || !nextAt.Equal(failAt.Add(5*time.Minute)) {
		t.Errorf("failed row = %d %q %v %v", failures, errText, askedAt, nextAt)
	}
	// The queue state is Themis's own observation: no history row was written for any of it.
	if n := count(t, pool, `SELECT count(*) FROM psirt_source_statements WHERE source = 'nvd'`); n != 8 {
		t.Errorf("statement rows = %d, want 8: a lookup's result opens no history row", n)
	}
}

// A revision takes the place of the row that waited: the old row is history and is never asked
// about again, the new row waits only if it still lacks something, and an older statement
// written late is history from the start and never waits.
func TestEnrichQueue_RevisionAndHistory(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()
	at := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	rec := domain.SourceStatement{Source: "nvd", SourceID: "CVE-2026-9401", CVEs: []string{"CVE-2026-9401"}}
	applyWaiting(t, st, sourceStatement(t, rec, "2026-12-01T00:00:00Z", "2026-12-01T00:00:00Z"), at)
	items, err := st.EnrichDue(ctx, at, 10)
	if err != nil || len(items) != 1 {
		t.Fatalf("first statement waits: %+v, %v", items, err)
	}
	old := items[0].StatementID

	// Revised, still without a score: the new row waits, the old one does not.
	applyWaiting(t, st, sourceStatement(t, rec, "2026-12-01T00:00:00Z", "2026-12-02T00:00:00Z"), at.Add(time.Hour))
	items, _ = st.EnrichDue(ctx, at.Add(time.Hour), 10)
	if len(items) != 1 || items[0].StatementID == old {
		t.Fatalf("after a revision the current row waits: %+v", items)
	}
	// A result for the superseded row is dropped: its successor waits in its own right.
	if err := st.SaveEnrichResult(ctx, app.EnrichResult{StatementID: old, State: domain.EnrichDone, At: at.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if got := enrichState(t, pool, "nvd", "CVE-2026-9401"); fmt.Sprint(got) != "[pending pending]" {
		t.Fatalf("states = %v", got)
	}
	// An older statement arriving late is history and does not wait.
	applyWaiting(t, st, sourceStatement(t, rec, "2026-12-01T00:00:00Z", "2026-12-01T12:00:00Z"), at.Add(2*time.Hour))
	if got := enrichState(t, pool, "nvd", "CVE-2026-9401"); fmt.Sprint(got) != "[pending pending none]" {
		t.Fatalf("states with a late older statement = %v", got)
	}
	// Revised again, now complete: nothing waits.
	rec.Score, rec.Severity, rec.Affected = 8.8, "high", []string{"vendor-a:product-a"}
	applyWaiting(t, st, sourceStatement(t, rec, "2026-12-01T00:00:00Z", "2026-12-03T00:00:00Z"), at.Add(3*time.Hour))
	if got := dueCVEs(t, st, at.Add(3*time.Hour), 10); len(got) != 0 {
		t.Fatalf("a complete record does not wait: %v", got)
	}
	if c, _ := st.EnrichCounts(ctx); c != (app.EnrichCounts{}) {
		t.Fatalf("counts = %+v", c)
	}
}

type answeringSource struct {
	answers map[string]domain.SourceStatement
	down    map[string]bool
	asked   []string
}

func (s *answeringSource) Record(_ context.Context, cve string) (domain.SourceStatement, bool, error) {
	s.asked = append(s.asked, cve)
	if s.down[cve] {
		return domain.SourceStatement{}, false, errors.New("http 503")
	}
	st, ok := s.answers[cve]
	return st, ok, nil
}

// The worker over the real store: the second source's answer is stored as its OWN record beside
// the first, the alert line reads its score, the queue's state is on the listing, and the
// answering source is not listed as a walked source.
func TestPSIRTEnrich_OverPostgres(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()
	now := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	nvd := func(id string) domain.SourceStatement {
		return sourceStatement(t, domain.SourceStatement{Source: "nvd", SourceID: id, CVEs: []string{id}}, "2026-12-02T00:00:00Z", "2026-12-02T00:00:00Z")
	}
	for _, id := range []string{"CVE-2026-9501", "CVE-2026-9502", "CVE-2026-9503"} {
		applyWaiting(t, st, nvd(id), now)
	}
	src := &answeringSource{
		answers: map[string]domain.SourceStatement{
			"CVE-2026-9501": sourceStatement(t, domain.SourceStatement{Source: "cveorg", SourceID: "CVE-2026-9501", CVEs: []string{"CVE-2026-9501"},
				Score: 8.8, Severity: "high", Affected: []string{"vendor-a:product-a"}}, "2026-12-02T00:00:00Z", "2026-12-02T03:00:00Z"),
		},
		down: map[string]bool{"CVE-2026-9503": true},
	}
	noWait := func(context.Context, time.Duration) error { return nil }
	worker := app.NewPSIRTEnrichService("cveorg", src, st, fixedClock{now}, 0).WithWait(noWait)
	rep, err := worker.RunOnce(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Picked != 3 || rep.Answered != 1 || rep.NotFound != 1 || rep.Failed != 1 || rep.Done != 1 || rep.Recheck != 1 || rep.Created != 1 || rep.Waiting != 1 {
		t.Fatalf("report = %+v", rep)
	}
	if got := enrichState(t, pool, "cveorg", "CVE-2026-9501"); fmt.Sprint(got) != "[none]" {
		t.Errorf("the answer is its own record and does not wait: %v", got)
	}
	if n := count(t, pool, `SELECT count(*) FROM psirt_source_statements WHERE source = 'nvd' AND source_id = 'CVE-2026-9501' AND score = 0`); n != 1 {
		t.Errorf("the first source's record is untouched, got %d", n)
	}
	for id, want := range map[string]string{"CVE-2026-9501": "[done]", "CVE-2026-9502": "[recheck]", "CVE-2026-9503": "[pending]"} {
		if got := enrichState(t, pool, "nvd", id); fmt.Sprint(got) != want {
			t.Errorf("%s = %v, want %s", id, got, want)
		}
	}

	listing, err := app.NewWorldIndexService(st, fixedClock{now.Add(time.Minute)}, true, time.Hour).WithEnrichment("cveorg").Listing(ctx, 7)
	if err != nil {
		t.Fatal(err)
	}
	seen := false
	for _, l := range listing.Lines {
		if l.CVE == "CVE-2026-9501" {
			seen = true
			if l.Score != 8.8 || l.ScoreSource != "cveorg" || len(l.Sources) != 2 {
				t.Errorf("enriched line = %+v", l)
			}
		}
	}
	if !seen {
		t.Fatalf("the enriched line is not listed: %+v", listing.Lines)
	}
	e := listing.Enrichment
	if e == nil || e.Source != "cveorg" || e.Pending != 1 || e.Failing != 1 || !e.LastSuccessAt.Equal(now) || e.LastError != "" {
		t.Fatalf("queue state = %+v", e)
	}
	for _, c := range listing.Coverage {
		if c.Source == "cveorg" {
			t.Errorf("the answering source has no slices and is not in the coverage: %+v", c)
		}
	}

	// The next pass an hour later: only the failed record is due (the unanswered one waits a
	// day), the source is well again, and the same answer stored twice writes nothing new.
	src.down = nil
	rep, err = app.NewPSIRTEnrichService("cveorg", src, st, fixedClock{now.Add(time.Hour)}, 0).WithWait(noWait).RunOnce(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Picked != 1 || rep.NotFound != 1 || rep.Recheck != 1 || rep.Waiting != 0 || fmt.Sprint(src.asked[3:]) != "[CVE-2026-9503]" {
		t.Fatalf("second pass = %+v, asked %v", rep, src.asked)
	}
	if c, _ := st.EnrichCounts(ctx); c != (app.EnrichCounts{Recheck: 2}) {
		t.Fatalf("counts after the second pass = %+v", c)
	}
}

// Migration 000016 marks the rows that were stored before the queue existed: a current, live
// NVD record without a score or without names waits; nothing else does. Down takes it away.
func TestMigration_EnrichmentBackfill(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	at := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	m, err := migrate.New(migrationsDir(), testDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	t.Cleanup(func() {
		if err := migrateUp(testDSN); err != nil {
			t.Errorf("restore the schema: %v", err)
		}
	})
	rec := func(source, id string, score float64, status string, names ...string) domain.SourceStatement {
		return sourceStatement(t, domain.SourceStatement{Source: source, SourceID: id, CVEs: []string{id}, Score: score, Status: status, Affected: names},
			"2026-12-02T00:00:00Z", "2026-12-02T00:00:00Z")
	}
	// Stored as step I1 stored them: nothing waits.
	applyOne(t, st, rec("nvd", "CVE-2026-9601", 0, "", "vendor-a:product-a"), at) // no score
	applyOne(t, st, rec("nvd", "CVE-2026-9602", 7.5, ""), at)                     // no names
	applyOne(t, st, rec("nvd", "CVE-2026-9603", 7.5, "", "vendor-a:product-a"), at)
	applyOne(t, st, rec("nvd", "CVE-2026-9604", 0, domain.SourceStatusRejected), at)
	applyOne(t, st, rec("vendor-a", "ADV-2026-002", 0, ""), at)
	older := rec("nvd", "CVE-2026-9605", 0, "")
	applyOne(t, st, older, at)
	older.Score, older.Affected = 9.0, []string{"vendor-a:product-a"}
	applyOne(t, st, sourceStatement(t, older, "2026-12-02T00:00:00Z", "2026-12-03T00:00:00Z"), at.Add(time.Hour))

	// Down to the version before 000016, whatever later migrations exist.
	if err := m.Migrate(15); err != nil {
		t.Fatalf("down to 15: %v", err)
	}
	if n := count(t, pool, `SELECT count(*) FROM information_schema.columns
		WHERE table_name = 'psirt_source_statements' AND column_name LIKE 'enrichment\_%' AND column_name <> 'enrichment_state'`); n != 0 {
		t.Fatalf("down leaves %d queue columns", n)
	}
	if err := m.Migrate(16); err != nil {
		t.Fatalf("up to 16: %v", err)
	}
	want := map[string]string{
		"CVE-2026-9601": "[pending]", "CVE-2026-9602": "[pending]", "CVE-2026-9603": "[none]",
		"CVE-2026-9604": "[none]", "CVE-2026-9605": "[none none]",
	}
	for id, w := range want {
		if got := enrichState(t, pool, "nvd", id); fmt.Sprint(got) != w {
			t.Errorf("%s = %v, want %s", id, got, w)
		}
	}
	if got := enrichState(t, pool, "vendor-a", "ADV-2026-002"); fmt.Sprint(got) != "[none]" {
		t.Errorf("another source's record = %v", got)
	}
	if got := dueCVEs(t, st, at, 10); fmt.Sprint(got) != "[CVE-2026-9602 CVE-2026-9601]" {
		t.Errorf("the backfilled queue = %v", got)
	}
	// Down again with rows waiting: the state goes back to none and the columns go.
	if err := m.Migrate(15); err != nil {
		t.Fatalf("down with a filled queue: %v", err)
	}
	if n := count(t, pool, `SELECT count(*) FROM psirt_source_statements WHERE enrichment_state <> 'none'`); n != 0 {
		t.Errorf("down leaves %d rows waiting", n)
	}
}

// EDR-PSIRT-02 I7 on real Postgres: a vendor advisory waits as one item per CVE it names, all
// with the one statement id, each saying how many CVEs the advisory names and whether the
// CVE's own record is already stored. One result ends the wait for all of them.
func TestEnrichQueue_AnAdvisoryIsOneItemPerCVE(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()
	at := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	advisory := sourceStatement(t, domain.SourceStatement{Source: "vendor-a", SourceID: "ADV-1", Severity: "important",
		CVEs: []string{"CVE-2026-9503", "CVE-2026-9501", "CVE-2026-9502"}, Affected: []string{"vendor-a:product-a"}}, "2026-12-02T00:00:00Z", "")
	applyWaiting(t, st, advisory, at)
	// The own record of one of the three is already stored, complete, so it does not wait.
	applyWaiting(t, st, sourceStatement(t, domain.SourceStatement{Source: "nvd", SourceID: "CVE-2026-9501", CVEs: []string{"CVE-2026-9501"},
		Score: 8.0, Affected: []string{"vendor-a:product-a"}}, "2026-11-01T00:00:00Z", "2026-11-01T00:00:00Z"), at)

	items, err := st.EnrichDue(ctx, at, 100)
	if err != nil || len(items) != 3 {
		t.Fatalf("items = %+v, %v", items, err)
	}
	for i, it := range items {
		cve := fmt.Sprintf("CVE-2026-950%d", i+1)
		if it.CVE != cve || it.StatementID != items[0].StatementID || it.Siblings != 3 || it.HasOwnRecord != (i == 0) ||
			it.Target.SourceID != "ADV-1" || it.Target.OwnRecordOf(cve) {
			t.Errorf("item %d = %+v", i, it)
		}
	}
	if c, err := st.EnrichCounts(ctx); err != nil || c != (app.EnrichCounts{Pending: 1}) {
		t.Fatalf("the advisory is one waiting record: %+v, %v", c, err)
	}
	if err := st.SaveEnrichResult(ctx, app.EnrichResult{StatementID: items[0].StatementID, State: domain.EnrichDone, At: at}); err != nil {
		t.Fatal(err)
	}
	if got := dueCVEs(t, st, at.Add(time.Hour), 100); len(got) != 0 {
		t.Errorf("after its one result the advisory no longer waits: %v", got)
	}
}
