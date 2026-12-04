//go:build integration

package store_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/themis-project/themis/internal/kernel/value"
	"github.com/themis-project/themis/internal/knowledge/adapters/store"
	"github.com/themis-project/themis/internal/knowledge/app"
	"github.com/themis-project/themis/internal/knowledge/domain"
)

func sourceStatement(t *testing.T, s domain.SourceStatement, published, modified string) domain.SourceStatement {
	t.Helper()
	s.Published, s.Modified = domain.CanonicalTime(published), domain.CanonicalTime(modified)
	out, err := domain.NewSourceStatement(s)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func applyOne(t *testing.T, st *store.Store, s domain.SourceStatement, at time.Time) app.ApplyCounts {
	t.Helper()
	c, err := st.ApplyStatements(context.Background(), []app.StatementWrite{{Statement: s}}, at)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

type statementRow struct {
	id         int64
	digest     string
	superseded bool
	lastSeen   time.Time
	reads      int
}

func statementRows(t *testing.T, pool *pgxpool.Pool, source, sourceID string) []statementRow {
	t.Helper()
	rows, err := pool.Query(context.Background(), `SELECT statement_id, digest, superseded_at IS NOT NULL, last_seen_at, read_count
		FROM psirt_source_statements WHERE source = $1 AND source_id = $2 ORDER BY statement_id`, source, sourceID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []statementRow
	for rows.Next() {
		var r statementRow
		if err := rows.Scan(&r.id, &r.digest, &r.superseded, &r.lastSeen, &r.reads); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

// EDR-PSIRT-02 D3.3 on real Postgres: a retry moves last_seen_at and writes nothing else; a
// newer statement supersedes the current one; an older one is kept as history and does not
// become current, and is not written twice; a digest can repeat, so the statement id — not the
// digest — is the key; and exactly one statement per record is current throughout.
func TestSourceStatements_CurrentAndHistory(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()
	at := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	base := domain.SourceStatement{Source: "nvd", SourceID: "CVE-2026-9001", CVEs: []string{"CVE-2026-9001"}, Summary: "first text"}

	s1 := sourceStatement(t, base, "2026-11-19T07:17:11.740Z", "2026-11-19T07:17:11.740Z")
	if c := applyOne(t, st, s1, at); c != (app.ApplyCounts{Created: 1}) {
		t.Fatalf("create: %+v", c)
	}
	if c := applyOne(t, st, s1, at.Add(time.Hour)); c != (app.ApplyCounts{Unchanged: 1}) {
		t.Fatalf("retry: %+v", c)
	}
	rows := statementRows(t, pool, "nvd", "CVE-2026-9001")
	if len(rows) != 1 || rows[0].superseded || rows[0].reads != 2 || !rows[0].lastSeen.Equal(at.Add(time.Hour)) || rows[0].digest != s1.Digest() {
		t.Fatalf("after a retry: %+v", rows)
	}

	scored := base
	scored.Score, scored.Severity = 7.4, "high"
	s2 := sourceStatement(t, scored, "2026-11-19T07:17:11.740Z", "2026-11-25T10:00:00.000Z")
	if c := applyOne(t, st, s2, at.Add(2*time.Hour)); c != (app.ApplyCounts{Revised: 1}) {
		t.Fatalf("revision: %+v", c)
	}
	// A sub-second step in modified is a revision too: precision is never cut.
	s3 := sourceStatement(t, scored, "2026-11-19T07:17:11.740Z", "2026-11-25T10:00:00.001Z")
	if c := applyOne(t, st, s3, at.Add(3*time.Hour)); c != (app.ApplyCounts{Revised: 1}) {
		t.Fatalf("sub-second revision: %+v", c)
	}

	old := base
	old.Summary = "an older text"
	sOld := sourceStatement(t, old, "2026-11-19T07:17:11.740Z", "2026-11-20T00:00:00Z")
	if c := applyOne(t, st, sOld, at.Add(4*time.Hour)); c != (app.ApplyCounts{History: 1}) {
		t.Fatalf("older statement: %+v", c)
	}
	if c := applyOne(t, st, sOld, at.Add(5*time.Hour)); c != (app.ApplyCounts{Repeated: 1}) {
		t.Fatalf("older statement again: %+v", c)
	}
	// The first content again, with its first (older) modified: stored as history, and the
	// digest now appears on two rows.
	if c := applyOne(t, st, s1, at.Add(6*time.Hour)); c != (app.ApplyCounts{History: 1}) {
		t.Fatalf("old content again: %+v", c)
	}
	rows = statementRows(t, pool, "nvd", "CVE-2026-9001")
	if len(rows) != 5 {
		t.Fatalf("rows = %+v", rows)
	}
	current := 0
	for i, r := range rows {
		if !r.superseded {
			current++
			if i != 2 || r.digest != s3.Digest() {
				t.Errorf("the current statement is row %d (%s), want the newest by modified", i, r.digest)
			}
		}
	}
	if current != 1 {
		t.Fatalf("%d current statements, want exactly one", current)
	}
	if rows[0].digest != rows[4].digest || rows[0].id == rows[4].id {
		t.Errorf("a repeated digest must be two statements: %+v", rows)
	}
	if rows[3].reads != 2 || !rows[3].lastSeen.Equal(at.Add(5*time.Hour)) {
		t.Errorf("the repeated older statement was not counted as read: %+v", rows[3])
	}
	// What is stored is exactly what was digested.
	if n := count(t, pool, `SELECT count(*) FROM psirt_source_statements WHERE encode(sha256(convert_to(content, 'UTF8')), 'hex') <> digest`); n != 0 {
		t.Errorf("%d stored statements do not match their digest", n)
	}

	// A record with no modified: the later read wins, so a revert becomes current again as a
	// NEW statement.
	plain := domain.SourceStatement{Source: "vendor-a", SourceID: "ADV-9", Summary: "a"}
	sa := sourceStatement(t, plain, "", "")
	plain.Summary = "b"
	sb := sourceStatement(t, plain, "", "")
	for i, s := range []domain.SourceStatement{sa, sb, sa} {
		want := app.ApplyCounts{Revised: 1}
		if i == 0 {
			want = app.ApplyCounts{Created: 1}
		}
		if c := applyOne(t, st, s, at.Add(time.Duration(i)*time.Minute)); c != want {
			t.Fatalf("revert step %d: %+v", i, c)
		}
	}
	rows = statementRows(t, pool, "vendor-a", "ADV-9")
	if len(rows) != 3 || !rows[0].superseded || !rows[1].superseded || rows[2].superseded || rows[2].digest != rows[0].digest {
		t.Fatalf("revert: %+v", rows)
	}

	// A known-only write updates a record Themis holds and takes no new record in.
	revised := scored
	revised.Summary = "a later text"
	s4 := sourceStatement(t, revised, "2026-11-19T07:17:11.740Z", "2026-11-26T00:00:00Z")
	unknown := sourceStatement(t, domain.SourceStatement{Source: "nvd", SourceID: "CVE-2019-1", CVEs: []string{"CVE-2019-1"}}, "2019-01-01T00:00:00Z", "2026-11-26T00:00:00Z")
	c, err := st.ApplyStatements(ctx, []app.StatementWrite{{Statement: s4, KnownOnly: true}, {Statement: unknown, KnownOnly: true}}, at.Add(7*time.Hour))
	if err != nil || c != (app.ApplyCounts{Revised: 1, Skipped: 1}) {
		t.Fatalf("known-only: %+v, %v", c, err)
	}
	if n := count(t, pool, `SELECT count(*) FROM psirt_source_statements WHERE source_id = 'CVE-2019-1'`); n != 0 {
		t.Errorf("an unknown record came in through a known-only write")
	}
	if c, err := st.ApplyStatements(ctx, nil, at); err != nil || c != (app.ApplyCounts{}) {
		t.Errorf("an empty batch: %+v, %v", c, err)
	}
}

// EDR-PSIRT-02 D2 on real Postgres: one advisory naming three CVEs is ONE record with one
// history and three index lines; a revision that drops one CVE and adds another changes the
// current links only; a line is never deleted and keeps who named it first; and a second
// source's record for one of the CVEs sits beside the advisory on the same line.
func TestWorldIndex_LinesAndLinks(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()
	at := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	adv := domain.SourceStatement{Source: "vendor-a", SourceID: "ADV-2026-001", Severity: "important",
		CVEs: []string{"CVE-2026-9101", "CVE-2026-9102", "CVE-2026-9103"}}
	if c := applyOne(t, st, sourceStatement(t, adv, "2026-12-01T00:00:00Z", "2026-12-01T00:00:00Z"), at); c.Created != 1 {
		t.Fatalf("advisory: %+v", c)
	}
	if n := count(t, pool, `SELECT count(*) FROM psirt_source_statements WHERE source = 'vendor-a'`); n != 1 {
		t.Fatalf("an advisory is stored once, got %d rows", n)
	}
	if n := count(t, pool, `SELECT count(*) FROM psirt_index_lines`); n != 3 {
		t.Fatalf("index lines = %d, want 3", n)
	}
	adv.CVEs = []string{"CVE-2026-9101", "CVE-2026-9102", "CVE-2026-9104"}
	if c := applyOne(t, st, sourceStatement(t, adv, "2026-12-01T00:00:00Z", "2026-12-02T00:00:00Z"), at.Add(time.Hour)); c.Revised != 1 {
		t.Fatalf("advisory revision: %+v", c)
	}
	nvd := domain.SourceStatement{Source: "nvd", SourceID: "CVE-2026-9101", CVEs: []string{"CVE-2026-9101"}, Score: 8.1, Severity: "high",
		Affected: []string{"vendor-a:product-a"}, CWEs: []string{"CWE-79"}}
	applyOne(t, st, sourceStatement(t, nvd, "2026-12-02T12:00:00Z", "2026-12-02T12:00:00Z"), at.Add(2*time.Hour))
	rejected := domain.SourceStatement{Source: "nvd", SourceID: "CVE-2026-9105", CVEs: []string{"CVE-2026-9105"}, Status: domain.SourceStatusRejected}
	applyOne(t, st, sourceStatement(t, rejected, "2026-12-02T12:00:00Z", "2026-12-02T12:00:00Z"), at.Add(2*time.Hour))

	if n := count(t, pool, `SELECT count(*) FROM psirt_index_lines`); n != 5 {
		t.Errorf("index lines = %d, want 5: a dropped CVE keeps its line", n)
	}
	if n := count(t, pool, `SELECT count(*) FROM psirt_statement_cves`); n != 8 {
		t.Errorf("assertions = %d, want 8 (3 + 3 + 1 + 1, none removed)", n)
	}
	recs, err := st.WorldRecordsPublishedSince(ctx, time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range recs {
		got = append(got, r.CVE+"@"+r.Statement.Source)
		if r.CVE == "CVE-2026-9101" && (r.FirstNamedBy != "vendor-a" || !r.FirstNamedAt.Equal(at)) {
			t.Errorf("the line forgot who named it first: %+v", r)
		}
		if r.StatementID == 0 || r.FirstSeenAt.IsZero() || r.LastSeenAt.IsZero() {
			t.Errorf("observation missing: %+v", r)
		}
	}
	want := "[CVE-2026-9101@nvd CVE-2026-9101@vendor-a CVE-2026-9102@vendor-a CVE-2026-9104@vendor-a CVE-2026-9105@nvd]"
	if fmt.Sprint(got) != want {
		t.Fatalf("current links = %v\n want %v", got, want)
	}
	// A window that starts after the advisory still shows it beside the NVD record of the CVE
	// NVD published inside the window.
	recs, _ = st.WorldRecordsPublishedSince(ctx, time.Date(2026, 12, 2, 6, 0, 0, 0, time.UTC))
	if len(recs) != 3 || recs[0].CVE != "CVE-2026-9101" || recs[1].CVE != "CVE-2026-9101" || recs[2].CVE != "CVE-2026-9105" {
		t.Errorf("later window = %+v", recs)
	}

	// The listing over the real store: the rejected line is left out, the card is marked.
	if _, _, err := service(pool).FoldProposal(ctx, cveID(t, "CVE-2026-9101"), vulnFacts(t, "nvd", value.SeverityHigh)); err != nil {
		t.Fatal(err)
	}
	listing, err := app.NewWorldIndexService(st, fixedClock{at.Add(3 * time.Hour)}, true, time.Hour).Listing(ctx, 7)
	if err != nil {
		t.Fatal(err)
	}
	if len(listing.Lines) != 3 {
		t.Fatalf("listing = %+v", listing.Lines)
	}
	for _, l := range listing.Lines {
		if l.CVE == "CVE-2026-9105" {
			t.Error("a rejected record is not an alert line")
		}
		if l.CVE == "CVE-2026-9101" && (!l.Carded || l.Score != 8.1 || l.ScoreSource != "nvd" || len(l.Sources) != 2) {
			t.Errorf("line = %+v", l)
		}
		if l.CVE != "CVE-2026-9101" && l.Carded {
			t.Errorf("%s is not carded", l.CVE)
		}
	}
	if set, err := st.CardedCVEs(ctx, nil); err != nil || len(set) != 0 {
		t.Errorf("no CVEs asked: %v, %v", set, err)
	}
}

// EDR-PSIRT-02 D8 (step I6): the lines of the two other windows, the record that still waits
// for its second source, and what the card says about exploitation, over the real database.
func TestWorldIndex_WindowsAndWhatTheCardSays(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()
	at := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	nvd := func(cve string) domain.SourceStatement {
		return domain.SourceStatement{Source: "nvd", SourceID: cve, CVEs: []string{cve}}
	}
	// Published long ago and changed in the window; it still waits for its second source.
	if _, err := st.ApplyStatements(ctx, []app.StatementWrite{
		{Statement: sourceStatement(t, nvd("CVE-2026-9201"), "2026-10-01T00:00:00Z", "2026-12-02T00:00:00Z"), Enrich: true},
		// Published in the window.
		{Statement: sourceStatement(t, nvd("CVE-2026-9202"), "2026-12-01T00:00:00Z", "2026-12-01T00:00:00Z")},
		// Old, and not changed since.
		{Statement: sourceStatement(t, nvd("CVE-2026-9203"), "2026-10-01T00:00:00Z", "2026-10-02T00:00:00Z")},
	}, at); err != nil {
		t.Fatal(err)
	}
	since := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
	changed, err := st.WorldRecordsModifiedSince(ctx, since)
	if err != nil || len(changed) != 2 || changed[0].CVE != "CVE-2026-9201" || !changed[0].Waiting || changed[1].CVE != "CVE-2026-9202" || changed[1].Waiting {
		t.Fatalf("changed since = %+v, %v", changed, err)
	}
	of, err := st.WorldRecordsOf(ctx, []string{"CVE-2026-9203", "CVE-2026-9201", "CVE-2026-0000"})
	if err != nil || len(of) != 2 || of[0].CVE != "CVE-2026-9201" || of[1].CVE != "CVE-2026-9203" {
		t.Fatalf("records of = %+v, %v", of, err)
	}
	if none, err := st.WorldRecordsOf(ctx, nil); err != nil || none != nil {
		t.Errorf("no CVEs asked = %v, %v", none, err)
	}

	// Two cards; the exploit signals of one say known exploited.
	svc := service(pool)
	for _, cve := range []string{"CVE-2026-9201", "CVE-2026-9202"} {
		if _, _, err := svc.FoldProposal(ctx, cveID(t, cve), vulnFacts(t, "nvd", value.SeverityHigh)); err != nil {
			t.Fatal(err)
		}
	}
	signal, err := domain.NewExploitSignalProposal("epsskev", at, domain.ExploitSignal{KEV: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.FoldProposal(ctx, cveID(t, "CVE-2026-9201"), signal); err != nil {
		t.Fatal(err)
	}
	known, err := st.KnownExploitedCVEs(ctx, []string{"CVE-2026-9201", "CVE-2026-9202", "CVE-2026-9203"})
	if err != nil || len(known) != 1 {
		t.Fatalf("known exploited = %v, %v", known, err)
	}
	if _, ok := known["CVE-2026-9201"]; !ok {
		t.Errorf("known exploited = %v", known)
	}
	if none, err := st.KnownExploitedCVEs(ctx, nil); err != nil || len(none) != 0 {
		t.Errorf("no CVEs asked = %v, %v", none, err)
	}

	// The two windows over the real store: "updated" has only the changed old CVE, and the
	// lines of named CVEs carry what the card says.
	world := app.NewWorldIndexService(st, fixedClock{at}, true, time.Hour)
	updated, err := world.ListingUpdated(ctx, 7)
	if err != nil || len(updated.Lines) != 1 || updated.Lines[0].CVE != "CVE-2026-9201" || !updated.Lines[0].Incomplete || !updated.Lines[0].KnownExploited {
		t.Errorf("updated = %+v, %v", updated.Lines, err)
	}
	named, err := world.ListingOf(ctx, []string{"CVE-2026-9202", "CVE-2026-9203"})
	if err != nil || len(named.Lines) != 2 || named.Lines[0].CVE != "CVE-2026-9202" || !named.Lines[0].Carded || named.Lines[0].KnownExploited || named.Lines[1].Carded {
		t.Errorf("named = %+v, %v", named.Lines, err)
	}

	for name, call := range map[string]func(context.Context) error{
		"WorldRecordsModifiedSince": func(c context.Context) error { _, err := st.WorldRecordsModifiedSince(c, since); return err },
		"WorldRecordsOf": func(c context.Context) error {
			_, err := st.WorldRecordsOf(c, []string{"CVE-2026-9201"})
			return err
		},
		"KnownExploitedCVEs": func(c context.Context) error {
			_, err := st.KnownExploitedCVEs(c, []string{"CVE-2026-9201"})
			return err
		},
	} {
		if err := call(cancelledCtx()); err == nil {
			t.Errorf("%s: a failed query must surface", name)
		}
	}
}

type fixedClock struct{ now time.Time }

func (c fixedClock) Now() time.Time { return c.now }

type slicedWorld struct {
	byDay map[string][]domain.SourceStatement
	fail  string
	calls int
}

func (w *slicedWorld) Page(_ context.Context, walk app.IngestWalk, from, _ time.Time, _ int) (app.WorldPage, error) {
	w.calls++
	key := string(walk) + ":" + from.Format("2006-01-02")
	if key == w.fail {
		return app.WorldPage{}, fmt.Errorf("stream reset")
	}
	sts := w.byDay[key]
	return app.WorldPage{Statements: sts, Total: len(sts), Next: len(sts)}, nil
}

// The worker over the real store: the checkpoint moves only past stored slices, a failed slice
// is retried by the next run and not skipped, the checkpoint survives a restart (a new service
// on the same database), health says what happened, and coverage is stated per source.
func TestPSIRTIngest_CheckpointAndHealthOnPostgres(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()
	now := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	mk := func(id, published string) domain.SourceStatement {
		return sourceStatement(t, domain.SourceStatement{Source: "nvd", SourceID: id, CVEs: []string{id}, Score: 7.5, Severity: "high"}, published, published)
	}
	world := &slicedWorld{fail: "published:2026-12-02", byDay: map[string][]domain.SourceStatement{
		"published:2026-11-30": {mk("CVE-2026-9201", "2026-11-30T05:00:00Z")},
		"published:2026-12-01": {mk("CVE-2026-9202", "2026-12-01T05:00:00Z")},
		"published:2026-12-02": {mk("CVE-2026-9203", "2026-12-02T05:00:00Z")},
	}}
	noPause := func(context.Context, int) error { return nil }
	if _, found, err := st.IngestCheckpoint(ctx, "nvd", app.WalkPublished); err != nil || found {
		t.Fatalf("before the first run: %v, %v", found, err)
	}
	if _, found, err := st.IngestHealth(ctx, "nvd"); err != nil || found {
		t.Fatalf("health before the first run: %v, %v", found, err)
	}

	first := app.NewPSIRTIngestService("nvd", world, st, fixedClock{now}, 3, 2).WithPause(noPause)
	if _, err := first.RunOnce(ctx); err == nil {
		t.Fatal("the run must report the failed slice")
	}
	cp, found, err := st.IngestCheckpoint(ctx, "nvd", app.WalkPublished)
	if err != nil || !found || !cp.CoveredFrom.Equal(now.Add(-72*time.Hour)) || !cp.CoveredUpTo.Equal(now.Add(-24*time.Hour)) {
		t.Fatalf("checkpoint after a failed slice = %+v, %v, %v", cp, found, err)
	}
	h, found, err := st.IngestHealth(ctx, "nvd")
	if err != nil || !found || h.ConsecutiveFailures != 1 || h.LastError == "" || !h.LastSuccessAt.IsZero() || !h.LastAttemptAt.Equal(now) {
		t.Fatalf("health after a failed slice = %+v, %v, %v", h, found, err)
	}
	index := app.NewWorldIndexService(st, fixedClock{now}, true, time.Hour)
	cov, err := index.Coverage(ctx)
	if err != nil || len(cov) != 1 || cov[0].Status != app.CoverageFailing || !cov[0].CoveredUpTo.Equal(now.Add(-24*time.Hour)) {
		t.Fatalf("coverage after a failed slice = %+v, %v", cov, err)
	}

	// "Restart": a new service on the same database, an hour later, the source well again.
	world.fail = ""
	later := now.Add(time.Hour)
	rep, err := app.NewPSIRTIngestService("nvd", world, st, fixedClock{later}, 3, 2).WithPause(noPause).RunOnce(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if rep.FirstBackfill {
		t.Error("the second run must resume from the stored checkpoint, not backfill again")
	}
	cp, _, _ = st.IngestCheckpoint(ctx, "nvd", app.WalkPublished)
	if !cp.CoveredFrom.Equal(now.Add(-72*time.Hour)) || !cp.CoveredUpTo.Equal(later) {
		t.Fatalf("checkpoint after recovery = %+v", cp)
	}
	if err := st.SaveIngestCheckpoint(ctx, app.IngestCheckpoint{Source: "nvd", Walk: app.WalkPublished, CoveredFrom: later, CoveredUpTo: now}); err != nil {
		t.Fatal(err)
	}
	if again, _, _ := st.IngestCheckpoint(ctx, "nvd", app.WalkPublished); !again.CoveredUpTo.Equal(later) || !again.CoveredFrom.Equal(cp.CoveredFrom) {
		t.Errorf("a checkpoint must never move back: %+v", again)
	}
	if n := count(t, pool, `SELECT count(*) FROM psirt_source_statements WHERE superseded_at IS NULL`); n != 3 {
		t.Errorf("current records = %d, want 3: no row lost, none doubled", n)
	}
	listing, err := app.NewWorldIndexService(st, fixedClock{later}, true, time.Hour).Listing(ctx, 7)
	if err != nil || len(listing.Lines) != 3 || len(listing.Coverage) != 1 || listing.Coverage[0].Status != app.CoverageOK {
		t.Fatalf("listing = %+v, %v", listing, err)
	}
	if c := listing.Coverage[0]; !c.ChangesUpTo.Equal(later) || !c.LastSuccessAt.Equal(later) || c.LastError != "" {
		t.Errorf("coverage = %+v", c)
	}
	cps, err := st.IngestCheckpoints(ctx)
	if err != nil || len(cps) != 2 || cps[0].Walk != app.WalkModified || cps[1].Walk != app.WalkPublished {
		t.Errorf("checkpoints = %+v, %v", cps, err)
	}
	rows, err := st.IngestHealthRows(ctx)
	if err != nil || len(rows) != 1 || rows[0].ConsecutiveFailures != 0 || !rows[0].LastReconciledAt.Equal(later) {
		t.Errorf("health rows = %+v, %v", rows, err)
	}
}
