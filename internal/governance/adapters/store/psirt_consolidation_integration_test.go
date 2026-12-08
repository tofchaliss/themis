//go:build integration

package store_test

import (
	"context"
	"errors"
	"testing"

	"github.com/golang-migrate/migrate/v4"

	"github.com/themis-project/themis/internal/governance/adapters/store"
	"github.com/themis-project/themis/internal/governance/app"
	"github.com/themis-project/themis/internal/governance/domain"
)

// consolidatedPair writes two cases on two issues, merges the second issue into the first and
// consolidates case-2 into case-1, as the service does.
func consolidatedPair(t *testing.T, st *store.Store) (domain.Case, domain.Case, app.Consolidation) {
	t.Helper()
	ctx := context.Background()
	s := caseWithIssue(t, st, "case-1", "CVE-2026-0001")
	d := caseWithIssue(t, st, "case-2", "CVE-2026-0002")
	mustMerge(t, st, "case-1", "case-2")
	if err := s.LinkFrom(d, "same flaw", "key:k-1", caseMinute(30)); err != nil {
		t.Fatal(err)
	}
	if err := d.CloseConsolidated(s.ID, "same flaw", "key:k-1", caseMinute(30)); err != nil {
		t.Fatal(err)
	}
	k := app.Consolidation{Survivor: s.ID, Duplicate: d.ID, Reason: "same flaw", By: "key:k-1", At: caseMinute(30)}
	if _, err := st.SaveConsolidation(ctx, s, d, k); err != nil {
		t.Fatalf("SaveConsolidation: %v", err)
	}
	list, err := st.Consolidations(ctx, []domain.CaseID{"case-2"})
	if err != nil || len(list) != 1 {
		t.Fatalf("Consolidations = %+v, %v", list, err)
	}
	return mustGetCase(t, st, "case-1"), mustGetCase(t, st, "case-2"), list[0]
}

// EDR-PSIRT-02 D14 over Postgres: one transaction for both cases and the row; the duplicate
// stops answering for its CVEs and its issue; a split's undo brings it back.
func TestPSIRTConsolidation_Store(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()

	// Before: each case reads its own CVE, and case-2 answers for CVE-2026-0002.
	caseWithIssue(t, st, "case-1", "CVE-2026-0001")
	caseWithIssue(t, st, "case-2", "CVE-2026-0002")
	mustMerge(t, st, "case-1", "case-2")
	if cves, _ := st.IssueCVEs(ctx, "case-1"); len(cves) != 1 {
		t.Fatalf("survivor reads before = %v", cves)
	}
	if id, _ := caseOfCVE(t, st, "CVE-2026-0002"); id != "case-2" {
		t.Fatalf("case of CVE-2 before = %s", id)
	}
	if _, err := pool.Exec(ctx, `TRUNCATE psirt_issue_merges, psirt_issue_identifiers, psirt_issues, psirt_case_events, psirt_exposures, psirt_workstreams, psirt_cases RESTART IDENTITY CASCADE`); err != nil {
		t.Fatal(err)
	}

	s, d, k := consolidatedPair(t, st)
	if k.SurvivorIssue != "case-1" || k.DuplicateIssue != "case-2" || k.Reason != "same flaw" || !k.At.Equal(caseMinute(30)) {
		t.Fatalf("row = %+v", k)
	}
	linked := 0
	for _, w := range s.Workstreams {
		for _, e := range w.Exposures {
			if e.LinkedFrom == "case-2" {
				linked++
			}
		}
	}
	if linked != 2 || d.State != domain.CaseClosed || d.Closure.DuplicateOf != "case-1" {
		t.Fatalf("linked %d, duplicate %+v", linked, d.Closure)
	}
	// After: the survivor reads the duplicate's CVE, and answers for it and for its issue.
	if cves, _ := st.IssueCVEs(ctx, "case-1"); len(cves) != 2 {
		t.Fatalf("survivor reads after = %v", cves)
	}
	if id, _ := caseOfCVE(t, st, "CVE-2026-0002"); id != "case-1" {
		t.Fatalf("case of CVE-2 after = %s", id)
	}
	if c, found, err := st.CaseOfIssue(ctx, "case-2"); err != nil || !found || c.ID != "case-1" {
		t.Fatalf("case of issue case-2 = %s %v %v", c.ID, found, err)
	}
	// A second consolidation of the same duplicate is refused.
	if _, err := st.SaveConsolidation(ctx, s, d, k); !errors.Is(err, app.ErrConcurrent) {
		t.Fatalf("again: %v", err)
	}
	// A stale case is refused too, and writes nothing.
	stale := s
	stale.Version--
	if _, err := st.SaveConsolidation(ctx, stale, d, k); !errors.Is(err, app.ErrConcurrent) {
		t.Fatalf("stale survivor: %v", err)
	}
	staleDup := d
	staleDup.Version--
	if _, err := st.SaveConsolidation(ctx, s, staleDup, k); !errors.Is(err, app.ErrConcurrent) {
		t.Fatalf("stale duplicate: %v", err)
	}

	// Undo: the links end, the duplicate reopens, the row ends; once only.
	if err := s.Unlink("case-2", "two flaws", "key:k-2", caseMinute(40)); err != nil {
		t.Fatal(err)
	}
	if err := d.Reopen("the merge was split", "key:k-2", caseMinute(40)); err != nil {
		t.Fatal(err)
	}
	k.UndoneBy, k.UndoneAt, k.UndoneReason = "key:k-2", caseMinute(40), "two flaws"
	if err := st.UndoConsolidation(ctx, s, d, k); err != nil {
		t.Fatalf("UndoConsolidation: %v", err)
	}
	if err := st.UndoConsolidation(ctx, s, d, k); !errors.Is(err, app.ErrConcurrent) {
		t.Fatalf("undo twice: %v", err)
	}
	if list, _ := st.Consolidations(ctx, []domain.CaseID{"case-1"}); len(list) != 0 {
		t.Fatalf("in force after undo = %+v", list)
	}
	if id, _ := caseOfCVE(t, st, "CVE-2026-0002"); id != "case-2" {
		t.Fatalf("case of CVE-2 after undo = %s", id)
	}
	if got := mustGetCase(t, st, "case-2"); got.State != domain.CaseInvestigation {
		t.Fatalf("duplicate after undo = %s", got.State)
	}
	if n := count(t, pool, `SELECT count(*) FROM psirt_exposures WHERE case_id = 'case-1' AND linked_from = 'case-2' AND ended_at IS NOT NULL`); n != 2 {
		t.Fatalf("ended links = %d", n)
	}
}

// A disposition keeps its code; an account recorded before the codes reads back with none.
func TestPSIRTConsolidation_DispositionCode(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	c := caseWithIssue(t, st, "case-1", "CVE-2026-0001")
	err := c.Close(domain.CaseCloseInput{Reason: domain.ClosureNoExposureConfirmed, Evidence: "not reproduced", Actor: "key:k-1", At: caseMinute(5),
		Dispositions: []domain.DispositionInput{
			{ProductID: "p1", Code: domain.DispositionOutOfSupport, Reason: "end of life"},
			{ProductID: "p2", Code: domain.DispositionExposureNotConfirmed, Reason: "name only"},
		}}, map[domain.FindingID]domain.FindingDecision{"f1": {Decided: true, Stance: domain.StanceNotAffected}})
	if err != nil {
		t.Fatal(err)
	}
	mustSaveCase(t, st, c)
	got := mustGetCase(t, st, "case-1")
	if len(got.Dispositions) != 2 || got.Dispositions[0].Code != domain.DispositionOutOfSupport || got.Dispositions[1].Code != domain.DispositionExposureNotConfirmed {
		t.Fatalf("dispositions = %+v", got.Dispositions)
	}
	if _, err := pool.Exec(context.Background(), `UPDATE psirt_workstream_dispositions SET code = ''`); err != nil {
		t.Fatal(err)
	}
	if got := mustGetCase(t, st, "case-1"); got.Dispositions[0].Code != "" {
		t.Fatalf("an old account = %+v", got.Dispositions[0])
	}
	if _, err := pool.Exec(context.Background(), `UPDATE psirt_workstream_dispositions SET code = 'moved'`); err == nil {
		t.Fatal("a code outside the set was stored")
	}
}

func TestMigration_PSIRTConsolidation(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	consolidatedPair(t, st)
	m, err := migrate.New(migrationsDir(), testDSN)
	if err != nil {
		t.Fatalf("migrate.New: %v", err)
	}
	defer m.Close()
	if err := m.Migrate(36); err != nil {
		t.Fatalf("down to 36: %v", err)
	}
	if n := count(t, pool, `SELECT count(*) FROM information_schema.tables WHERE table_name = 'psirt_case_consolidations'`); n != 0 {
		t.Fatal("the consolidation table is still there")
	}
	if n := count(t, pool, `SELECT count(*) FROM information_schema.columns WHERE column_name IN ('linked_from', 'code') AND table_name IN ('psirt_exposures', 'psirt_workstream_dispositions')`); n != 0 {
		t.Fatalf("columns left = %d", n)
	}
	if err := m.Up(); err != nil {
		t.Fatalf("up again: %v", err)
	}
	if got := mustGetCase(t, st, "case-1"); len(got.Workstreams) != 2 {
		t.Fatalf("case after up = %+v", got.Workstreams)
	}
}
