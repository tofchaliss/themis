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

// caseWithIssue saves a case together with the issue it founds, the way the case service does.
func caseWithIssue(t *testing.T, st *store.Store, id, cve string) domain.Case {
	t.Helper()
	c := twoProductCase(t, id, cve)
	issue := domain.IssueOfCase(c)
	if err := st.CreateIssue(context.Background(), issue); err != nil {
		t.Fatalf("CreateIssue %s: %v", id, err)
	}
	c.IssueID = issue.ID
	return mustSaveCase(t, st, c)
}

func mustGetIssue(t *testing.T, st *store.Store, id domain.IssueID) domain.Issue {
	t.Helper()
	i, found, err := st.GetIssue(context.Background(), id)
	if err != nil || !found {
		t.Fatalf("GetIssue %s: found %v, err %v", id, found, err)
	}
	return i
}

func mustJoin(t *testing.T, st *store.Store, id domain.IssueID, kind, key string) domain.IssueIdentifier {
	t.Helper()
	issue := mustGetIssue(t, st, id)
	x, err := issue.Join(domain.JoinInput{Kind: kind, Key: key, Source: "person", Reason: "same flaw"}, "key:k-1", caseMinute(10))
	if err != nil {
		t.Fatalf("Join %s: %v", key, err)
	}
	saved, err := st.AddIdentifier(context.Background(), id, x)
	if err != nil {
		t.Fatalf("AddIdentifier %s: %v", key, err)
	}
	return saved
}

func mustMerge(t *testing.T, st *store.Store, survivor, absorbed domain.IssueID) domain.IssueMerge {
	t.Helper()
	m, err := domain.NewMerge(survivor, absorbed, "one flaw", "key:k-1", caseMinute(20))
	if err != nil {
		t.Fatal(err)
	}
	saved, err := st.SaveMerge(context.Background(), m)
	if err != nil {
		t.Fatalf("SaveMerge: %v", err)
	}
	return saved
}

func caseOfCVE(t *testing.T, st *store.Store, cve string) (domain.CaseID, bool) {
	t.Helper()
	c, found, err := st.CaseByIssue(context.Background(), issueOf(t, cve))
	if err != nil {
		t.Fatalf("CaseByIssue %s: %v", cve, err)
	}
	return c.ID, found
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// EDR-PSIRT-02 step I9 part 1 (D11, D12): an issue holds identifiers; a case finds every CVE
// of its issue and of the issues merged into it that have no case of their own; splits end a
// row and keep it.
func TestSecurityIssue_Store(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()

	caseWithIssue(t, st, "case-1", "CVE-2026-0001")
	caseWithIssue(t, st, "case-2", "CVE-2026-0002")
	lone, err := domain.NewIssueFromCVE("issue-3", "CVE-2026-0003", "key:k-1", caseDay)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CreateIssue(ctx, lone); err != nil {
		t.Fatal(err)
	}

	// The case reads back its issue, and the issue its founding CVE.
	if c := mustGetCase(t, st, "case-1"); c.IssueID != "case-1" {
		t.Fatalf("case issue = %q", c.IssueID)
	}
	if i := mustGetIssue(t, st, "case-1"); len(i.Identifiers) != 1 || !i.Identifiers[0].Founding ||
		i.Identifiers[0].Key != "CVE-2026-0001" || i.Identifiers[0].Source != domain.IdentifierSourceCase || !i.CreatedAt.Equal(caseDay) {
		t.Fatalf("issue = %+v", i)
	}
	if _, found, err := st.GetIssue(ctx, "nope"); err != nil || found {
		t.Errorf("unknown issue: %v, %v", found, err)
	}

	// An identifier is in force on one issue at a time.
	again, _ := domain.NewIssueFromCVE("issue-9", "CVE-2026-0001", "key:k-1", caseDay)
	var taken *app.IdentifierTakenError
	if err := st.CreateIssue(ctx, again); !errors.As(err, &taken) || taken.Issue != "case-1" {
		t.Fatalf("a second issue on a held CVE: %v", err)
	}
	if _, found, _ := st.GetIssue(ctx, "issue-9"); found {
		t.Fatal("a refused issue leaves nothing behind")
	}

	// A joined CVE and advisory: the case of the issue now reads them.
	cve4 := mustJoin(t, st, "case-1", domain.IdentifierCVE, "CVE-2026-0004")
	mustJoin(t, st, "case-1", domain.IdentifierAdvisory, "RHSA-2026:0001")
	if id, found := caseOfCVE(t, st, "CVE-2026-0004"); !found || id != "case-1" {
		t.Fatalf("case of a joined CVE = %q, %v", id, found)
	}
	if holder, found, err := st.IssueByIdentifier(ctx, domain.IdentifierAdvisory, "RHSA-2026:0001"); err != nil || !found || holder != "case-1" {
		t.Errorf("advisory holder = %q, %v, %v", holder, found, err)
	}
	issue2 := mustGetIssue(t, st, "case-2")
	x, err := issue2.Join(domain.JoinInput{Kind: domain.IdentifierCVE, Key: "CVE-2026-0004", Source: "person", Reason: "r"}, "key:k-1", caseMinute(11))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddIdentifier(ctx, "case-2", x); !errors.As(err, &taken) || taken.Issue != "case-1" {
		t.Fatalf("joining a held CVE: %v", err)
	}

	// Merge the lone issue into case-1: its CVE is read by case-1.
	mustMerge(t, st, "case-1", "issue-3")
	if cves, err := st.IssueCVEs(ctx, "case-1"); err != nil || !sameStrings(cves, []string{"CVE-2026-0001", "CVE-2026-0004", "CVE-2026-0003"}) {
		t.Fatalf("IssueCVEs = %v, %v", cves, err)
	}
	if id, found := caseOfCVE(t, st, "CVE-2026-0003"); !found || id != "case-1" {
		t.Fatalf("case of an absorbed CVE = %q, %v", id, found)
	}
	if up, found, err := st.IssueSurvivor(ctx, "issue-3"); err != nil || !found || up != "case-1" {
		t.Errorf("survivor = %q, %v, %v", up, found, err)
	}
	if _, found, err := st.IssueSurvivor(ctx, "case-1"); err != nil || found {
		t.Errorf("a root has no survivor: %v, %v", found, err)
	}
	m, _ := domain.NewMerge("case-2", "issue-3", "r", "key:k-1", caseMinute(21))
	var absorbed *app.IssueAbsorbedError
	if _, err := st.SaveMerge(ctx, m); !errors.As(err, &absorbed) || absorbed.Survivor != "case-1" {
		t.Fatalf("a second merge of an absorbed issue: %v", err)
	}

	// Merge case-2 into case-1: two open cases, one issue. Case-2 keeps reading its own CVE.
	pair := mustMerge(t, st, "case-1", "case-2")
	counters, err := st.OverviewCounters(ctx)
	if err != nil || counters.OpenCases != 2 || counters.IssuesWithOpenCase != 1 {
		t.Fatalf("counters = %+v, %v", counters, err)
	}
	if cves, _ := st.IssueCVEs(ctx, "case-1"); sameStrings(cves, nil) || len(cves) != 3 {
		t.Errorf("an absorbed issue with a case keeps its CVEs: %v", cves)
	}
	if id, _ := caseOfCVE(t, st, "CVE-2026-0002"); id != "case-2" {
		t.Errorf("the nearest case reads a CVE: %q", id)
	}
	family, err := st.IssueFamily(ctx, "case-1")
	if err != nil || len(family) != 3 || family[0] != "case-1" {
		t.Errorf("family = %v, %v", family, err)
	}
	if merges, err := st.IssueMerges(ctx, family); err != nil || len(merges) != 2 || merges[1].ID != pair.ID || !merges[1].InForce() {
		t.Errorf("merges = %+v, %v", merges, err)
	}
	if cases, err := st.IssueCases(ctx, family); err != nil || len(cases) != 2 || cases[0].IssueID == "" {
		t.Errorf("issue cases = %+v, %v", cases, err)
	}
	if list, err := st.ListCases(ctx, "", "CVE-2026-0004"); err != nil || len(list) != 1 || list[0].ID != "case-1" {
		t.Errorf("ListCases by a joined CVE = %+v, %v", list, err)
	}
	cases, err := st.OverviewCases(ctx, []string{"CVE-2026-0003", "CVE-2026-0004"})
	if err != nil || len(cases) != 2 || cases[0].ID != "case-1" || cases[1].ID != "case-1" {
		t.Errorf("OverviewCases = %+v, %v", cases, err)
	}

	// Split the joined CVE: no case reads it, the row is kept, and it can be joined elsewhere.
	issue1 := mustGetIssue(t, st, "case-1")
	ended, err := issue1.Split(cve4.Seq, "a different flaw", "key:k-2", caseMinute(30))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.EndIdentifier(ctx, "case-1", ended); err != nil {
		t.Fatal(err)
	}
	if err := st.EndIdentifier(ctx, "case-1", ended); !errors.Is(err, app.ErrConcurrent) {
		t.Errorf("a second split: %v", err)
	}
	if _, found := caseOfCVE(t, st, "CVE-2026-0004"); found {
		t.Error("a split CVE has no case")
	}
	if kept := mustGetIssue(t, st, "case-1"); len(kept.Identifiers) != 3 || kept.Identifiers[1].InForce() ||
		kept.Identifiers[1].EndedReason != "a different flaw" || !kept.Identifiers[1].EndedAt.Equal(caseMinute(30)) {
		t.Errorf("after the split = %+v", kept.Identifiers)
	}
	mustJoin(t, st, "case-2", domain.IdentifierCVE, "CVE-2026-0004")

	// Split the pair: two issues again, and a second split loses.
	if err := pair.Split("not the same", "key:k-2", caseMinute(40)); err != nil {
		t.Fatal(err)
	}
	if err := st.SplitMerge(ctx, pair); err != nil {
		t.Fatal(err)
	}
	if err := st.SplitMerge(ctx, pair); !errors.Is(err, app.ErrConcurrent) {
		t.Errorf("a second split of a merge: %v", err)
	}
	if got, found, err := st.GetMerge(ctx, pair.ID); err != nil || !found || got.InForce() || got.SplitReason != "not the same" {
		t.Errorf("GetMerge = %+v, %v, %v", got, found, err)
	}
	if _, found, err := st.GetMerge(ctx, 9999); err != nil || found {
		t.Errorf("unknown merge: %v, %v", found, err)
	}
	if counters, _ := st.OverviewCounters(ctx); counters.IssuesWithOpenCase != 2 {
		t.Errorf("after the split: %+v", counters)
	}

	// Every read and write surfaces a failed query.
	gone, cancel := context.WithCancel(ctx)
	cancel()
	if err := st.CreateIssue(gone, lone); err == nil {
		t.Error("CreateIssue")
	}
	if _, _, err := st.GetIssue(gone, "case-1"); err == nil {
		t.Error("GetIssue")
	}
	if _, _, err := st.IssueByIdentifier(gone, "cve", "CVE-2026-0001"); err == nil {
		t.Error("IssueByIdentifier")
	}
	if _, err := st.AddIdentifier(gone, "case-1", cve4); err == nil {
		t.Error("AddIdentifier")
	}
	if err := st.EndIdentifier(gone, "case-1", ended); err == nil {
		t.Error("EndIdentifier")
	}
	if _, err := st.SaveMerge(gone, pair); err == nil {
		t.Error("SaveMerge")
	}
	if _, _, err := st.GetMerge(gone, pair.ID); err == nil {
		t.Error("GetMerge")
	}
	if err := st.SplitMerge(gone, pair); err == nil {
		t.Error("SplitMerge")
	}
	if _, _, err := st.IssueSurvivor(gone, "case-1"); err == nil {
		t.Error("IssueSurvivor")
	}
	if _, err := st.IssueFamily(gone, "case-1"); err == nil {
		t.Error("IssueFamily")
	}
	if _, err := st.IssueMerges(gone, family); err == nil {
		t.Error("IssueMerges")
	}
	if _, err := st.IssueCVEs(gone, "case-1"); err == nil {
		t.Error("IssueCVEs")
	}
	if _, _, err := st.CaseByIssue(gone, issueOf(t, "CVE-2026-0001")); err == nil {
		t.Error("CaseByIssue")
	}
}

// Two CVEs of one issue expose the same component: two rows, each with its CVE.
func TestSecurityIssue_ExposurePerCVE(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	c := caseWithIssue(t, st, "case-1", "CVE-2026-0001")
	if _, err := c.Observe(domain.Observation{CandidatesRead: true, Seen: []domain.SeenExposure{
		{ProductID: "p1", ProductName: "first", ReleaseID: "rel-a", ComponentKey: "pkg:generic/lib@1.0", ComponentName: "lib",
			ComponentPURL: "pkg:generic/lib@1.0", Evidence: domain.EvidenceMatch, VersionStatus: domain.VersionAffected, FindingID: "f1"},
		{ProductID: "p1", ProductName: "first", ReleaseID: "rel-a", ComponentKey: "pkg:generic/lib@1.0", ComponentName: "lib",
			ComponentPURL: "pkg:generic/lib@1.0", Evidence: domain.EvidenceMatch, VersionStatus: domain.VersionAffected, FindingID: "f2", CVE: "CVE-2026-0004"},
	}}, "system:test", caseMinute(5)); err != nil {
		t.Fatal(err)
	}
	mustSaveCase(t, st, c)
	got := mustGetCase(t, st, "case-1")
	if ex := got.Workstreams[0].Exposures; len(ex) != 2 || ex[0].CVE != "CVE-2026-0001" || ex[1].CVE != "CVE-2026-0004" || ex[1].FindingID != "f2" {
		t.Fatalf("exposures = %+v", ex)
	}

	// PSIRT-RETAIN-1: the references hold the case's CVE, the exposure's CVE and a joined
	// advisory; a split advisory is released.
	mustJoin(t, st, "case-1", domain.IdentifierAdvisory, "ADV-1")
	split := mustJoin(t, st, "case-1", domain.IdentifierAdvisory, "ADV-2")
	issue := mustGetIssue(t, st, "case-1")
	ended, err := issue.Split(split.Seq, "not the same", "key:k-1", caseMinute(30))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.EndIdentifier(context.Background(), "case-1", ended); err != nil {
		t.Fatal(err)
	}
	refs, err := st.References(context.Background())
	if err != nil || len(refs.CVEs) != 2 || refs.CVEs[0] != "CVE-2026-0001" || refs.CVEs[1] != "CVE-2026-0004" ||
		len(refs.Advisories) != 1 || refs.Advisories[0] != (app.AdvisoryRef{Source: "person", Key: "ADV-1"}) {
		t.Fatalf("references = %+v, %v", refs, err)
	}
}

// Migration 35 goes down and comes back: a case written before issues existed gets an issue
// with the case's id and its CVE as the founding identifier, and its exposures their CVE.
func TestMigration_PSIRTIssues(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()
	caseWithIssue(t, st, "case-1", "CVE-2026-0001")
	mustJoin(t, st, "case-1", domain.IdentifierCVE, "CVE-2026-0004")

	m, err := migrate.New(migrationsDir(), testDSN)
	if err != nil {
		t.Fatalf("migrate.New: %v", err)
	}
	defer m.Close()
	const tables = `SELECT count(*) FROM information_schema.tables WHERE table_name LIKE 'psirt\_issue%'`
	const columns = `SELECT count(*) FROM information_schema.columns
		WHERE (table_name = 'psirt_cases' AND column_name = 'issue_id') OR (table_name = 'psirt_exposures' AND column_name = 'cve')`

	if err := m.Migrate(34); err != nil {
		t.Fatalf("down to 34: %v", err)
	}
	if count(t, pool, tables) != 0 || count(t, pool, columns) != 0 {
		t.Fatal("after the down the issue tables and columns are gone")
	}
	if n := count(t, pool, `SELECT count(*) FROM psirt_exposures`); n != 2 {
		t.Fatalf("exposures = %d, want 2: the down keeps the case's own", n)
	}
	if err := m.Migrate(35); err != nil {
		t.Fatalf("up to 35: %v", err)
	}
	if n := count(t, pool, tables); n != 3 {
		t.Fatalf("issue tables = %d, want 3", n)
	}
	// The later migrations come back too, so the case reads with today's columns.
	if err := m.Up(); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		t.Fatalf("up: %v", err)
	}
	c := mustGetCase(t, st, "case-1")
	if c.IssueID != "case-1" || c.Workstreams[0].Exposures[0].CVE != "CVE-2026-0001" {
		t.Fatalf("backfilled case = %+v", c)
	}
	if i := mustGetIssue(t, st, "case-1"); len(i.Identifiers) != 1 || i.Identifiers[0].Key != "CVE-2026-0001" ||
		!i.Identifiers[0].Founding || i.CreatedBy != "key:k-1" {
		t.Fatalf("backfilled issue = %+v", i)
	}
	if id, found := caseOfCVE(t, st, "CVE-2026-0001"); !found || id != "case-1" {
		t.Fatalf("case after the backfill = %q, %v", id, found)
	}
	if err := m.Up(); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		t.Fatalf("up: %v", err)
	}
	_ = ctx
}
