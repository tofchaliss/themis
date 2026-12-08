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

// PSIRT-RETAIN-1 (EDR-PSIRT-02 O1, O5) on real Postgres: an old record nothing points at goes
// with every version and its line; a referenced row survives at any age — a tie (even a retired
// one), a card fetch, a CVE or an advisory Governance points at — and so does every record that
// names a line that stays, and the own record of a CVE such a record names.
func TestPSIRTRetain_PrunesOnlyWhatNothingPointsAt(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()
	old := time.Date(2024, 6, 1, 9, 0, 0, 0, time.UTC)
	recent := time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)
	nvd := func(cve, summary string) domain.SourceStatement {
		return sourceStatement(t, domain.SourceStatement{Source: "nvd", SourceID: cve, CVEs: []string{cve}, Summary: summary},
			"2024-05-01T00:00:00Z", "2024-05-02T00:00:00Z")
	}
	advisory := func(id string, cves ...string) domain.SourceStatement {
		return sourceStatement(t, domain.SourceStatement{Source: "redhat", SourceID: id, CVEs: cves, Summary: "advisory"},
			"2024-05-01T00:00:00Z", "")
	}
	// A: old, two versions, nothing points at it.
	applyOne(t, st, nvd("CVE-2024-0001", "first"), old)
	applyOne(t, st, sourceStatement(t, domain.SourceStatement{Source: "nvd", SourceID: "CVE-2024-0001", CVEs: []string{"CVE-2024-0001"}, Summary: "second"},
		"2024-05-01T00:00:00Z", "2024-05-03T00:00:00Z"), old)
	// B: a retired tie. C: Governance's CVE. D: a card fetch.
	applyOne(t, st, nvd("CVE-2024-0002", "b"), old)
	applyOne(t, st, nvd("CVE-2024-0003", "c"), old)
	applyOne(t, st, nvd("CVE-2024-0004", "d"), old)
	// E: an old advisory naming B's CVE and 0005, whose own record is old too: both stay.
	applyOne(t, st, nvd("CVE-2024-0005", "e"), old)
	applyOne(t, st, advisory("ADV-1", "CVE-2024-0002", "CVE-2024-0005"), old)
	// F: an advisory Governance points at; it keeps 0006 and 0006's own record.
	applyOne(t, st, nvd("CVE-2024-0006", "f"), old)
	applyOne(t, st, advisory("ADV-2", "CVE-2024-0006"), old)
	// G: an old record read again recently is not old.
	applyOne(t, st, nvd("CVE-2024-0007", "g"), recent)

	if _, err := pool.Exec(ctx, `INSERT INTO psirt_associations (cve_id, release_id, component_key, rung, first_associated_at, rung_since, retired_at, retire_cause)
		VALUES ('CVE-2024-0002', 'rel-1', 'name:lib', 4, $1, $1, $1, 'no_longer_tied')`, old); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO psirt_card_gathers (cve_id, state, attempts, first_attempt_at, last_attempt_at)
		VALUES ('CVE-2024-0004', 'not_found', 1, $1, $1)`, old); err != nil {
		t.Fatal(err)
	}
	keep := app.PSIRTReferences{CVEs: []string{"CVE-2024-0003"}, Advisories: []app.AdvisoryRef{{Source: "redhat", ID: "ADV-2"}}}
	cutoff := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	rep, err := st.PruneIndex(ctx, cutoff, keep)
	if err != nil || rep.Records != 1 || rep.Statements != 2 || rep.Lines != 1 {
		t.Fatalf("prune = %+v, %v", rep, err)
	}
	if rows := statementRows(t, pool, "nvd", "CVE-2024-0001"); len(rows) != 0 {
		t.Errorf("A still has %d versions", len(rows))
	}
	var lines, links int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM psirt_index_lines WHERE cve_id = 'CVE-2024-0001'`).Scan(&lines); err != nil || lines != 0 {
		t.Errorf("A's line = %d, %v", lines, err)
	}
	for _, kept := range []struct{ source, id string }{
		{"nvd", "CVE-2024-0002"}, {"nvd", "CVE-2024-0003"}, {"nvd", "CVE-2024-0004"}, {"nvd", "CVE-2024-0005"},
		{"redhat", "ADV-1"}, {"nvd", "CVE-2024-0006"}, {"redhat", "ADV-2"}, {"nvd", "CVE-2024-0007"},
	} {
		if rows := statementRows(t, pool, kept.source, kept.id); len(rows) != 1 {
			t.Errorf("%s %s: %d versions, want it kept", kept.source, kept.id, len(rows))
		}
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM psirt_index_lines`).Scan(&lines); err != nil || lines != 6 {
		t.Errorf("lines left = %d, %v; want 6", lines, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM psirt_statement_cves`).Scan(&links); err != nil || links != 9 {
		t.Errorf("links left = %d, %v; want 9", links, err)
	}

	// Once the references go, the rest goes too — except the tie and the card fetch, which
	// stay, and ADV-1, which names the tied CVE.
	rep, err = st.PruneIndex(ctx, cutoff, app.PSIRTReferences{})
	if err != nil || rep.Records != 3 || rep.Lines != 2 {
		t.Fatalf("second prune = %+v, %v", rep, err)
	}
	// Nothing left to prune is a pass that removes nothing.
	if rep, err := st.PruneIndex(ctx, cutoff, app.PSIRTReferences{}); err != nil || rep != (app.PruneReport{}) {
		t.Fatalf("third prune = %+v, %v", rep, err)
	}
	// A failing step rolls the whole pass back.
	if _, err := pool.Exec(ctx, `ALTER TABLE psirt_card_gathers RENAME TO psirt_card_gathers_x`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.PruneIndex(ctx, cutoff, app.PSIRTReferences{}); err == nil {
		t.Error("a missing table must fail the pass")
	}
	if _, err := pool.Exec(ctx, `ALTER TABLE psirt_card_gathers_x RENAME TO psirt_card_gathers`); err != nil {
		t.Fatal(err)
	}
}
