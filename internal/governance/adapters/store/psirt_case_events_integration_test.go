//go:build integration

package store_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/themis-project/themis/internal/governance/adapters/store"
	"github.com/themis-project/themis/internal/governance/app"
	"github.com/themis-project/themis/internal/governance/domain"
)

// EDR-PSIRT-02 D9, gate F1 over Postgres: an opening, a closing and a reopening each write one
// outbox row in the case's transaction, keyed by the case, and a save that adds no lifecycle
// entry writes none; a filing on an issue with no case writes the case-required row.
func TestPSIRTCaseEvents_Outbox(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()
	rows := func(typ string) int {
		return count(t, pool, "SELECT count(*) FROM governance_outbox WHERE event_type = $1", typ)
	}

	c := caseWithIssue(t, st, "case-1", "CVE-2026-0001")
	if rows(app.EventPSIRTCaseOpened) != 1 {
		t.Fatalf("opened rows = %d", rows(app.EventPSIRTCaseOpened))
	}
	var subject, ref, payload string
	if err := pool.QueryRow(ctx, "SELECT subject, schema_ref, payload FROM governance_outbox WHERE event_type = $1",
		app.EventPSIRTCaseOpened).Scan(&subject, &ref, &payload); err != nil {
		t.Fatal(err)
	}
	var opened domain.CaseOpenedFact
	if err := json.Unmarshal([]byte(payload), &opened); err != nil {
		t.Fatal(err)
	}
	if subject != "case-1" || ref != "governance.psirt_case_opened.v1" || opened.CaseID != "case-1" || opened.SecurityIssueID != "case-1" ||
		opened.CaseVersion != 1 || opened.Actor != "key:k-1" || len(opened.Workstreams) != 2 {
		t.Fatalf("opened row = %s %s %+v", subject, ref, opened)
	}

	// Work inside the case: no event.
	if err := c.SetOwner("bob", "key:k-1", caseMinute(5)); err != nil {
		t.Fatal(err)
	}
	c = mustSaveCase(t, st, c)
	if n := count(t, pool, "SELECT count(*) FROM governance_outbox"); n != 1 {
		t.Fatalf("rows after an owner change = %d", n)
	}

	// A close and a reopen: one each, never again on a later save.
	if err := c.CloseConsolidated("case-0", "same flaw", "key:k-1", caseMinute(6)); err != nil {
		t.Fatal(err)
	}
	c = mustSaveCase(t, st, c)
	if err := c.ReopenFor(domain.ReopenConsolidationUndone, "split", "key:k-1", caseMinute(7)); err != nil {
		t.Fatal(err)
	}
	c = mustSaveCase(t, st, c)
	if err := c.SetOwner("carol", "key:k-1", caseMinute(8)); err != nil {
		t.Fatal(err)
	}
	mustSaveCase(t, st, c)
	if rows(app.EventPSIRTCaseClosed) != 1 || rows(app.EventPSIRTCaseReopened) != 1 || rows(app.EventPSIRTCaseOpened) != 1 {
		t.Fatalf("rows: closed %d, reopened %d", rows(app.EventPSIRTCaseClosed), rows(app.EventPSIRTCaseReopened))
	}
	if err := pool.QueryRow(ctx, "SELECT payload FROM governance_outbox WHERE event_type = $1", app.EventPSIRTCaseReopened).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	var reopened domain.CaseReopenedFact
	if err := json.Unmarshal([]byte(payload), &reopened); err != nil || reopened.Cause != domain.ReopenConsolidationUndone || reopened.Reason != "split" {
		t.Fatalf("reopened = %+v, %v", reopened, err)
	}

	// A filing that needs a case tells it; one that does not, does not.
	r := newReport(t, "r9", "", "", "")
	held := mustGetIssue(t, st, "case-1")
	join, err := held.JoinReport(r.ID, r.Title, "names it", "key:k-1", caseMinute(9))
	if err != nil {
		t.Fatal(err)
	}
	note := app.OutboxNote{EventType: app.EventPSIRTCaseRequired, Event: domain.NewCaseRequired("case-1", r), OccurredAt: r.FiledAt}
	if _, err := st.FileReport(ctx, app.ReportFiling{Report: r, IssueID: "case-1", Join: join, Effect: app.ReportCaseRequired, Required: &note}); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, "SELECT subject, schema_ref, payload FROM governance_outbox WHERE event_type = $1",
		app.EventPSIRTCaseRequired).Scan(&subject, &ref, &payload); err != nil {
		t.Fatal(err)
	}
	var required domain.CaseRequiredFact
	if err := json.Unmarshal([]byte(payload), &required); err != nil || subject != "case-1" || ref != "governance.psirt_case_required.v1" ||
		required.ReportSourceRecordID != "r9" {
		t.Fatalf("required row = %s %s %+v %v", subject, ref, required, err)
	}
}
