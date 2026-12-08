//go:build integration

package store_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/golang-migrate/migrate/v4"

	"github.com/themis-project/themis/internal/governance/adapters/store"
	"github.com/themis-project/themis/internal/governance/app"
	"github.com/themis-project/themis/internal/governance/domain"
)

func newReport(t *testing.T, id, product, release, component string) domain.Report {
	t.Helper()
	r, err := domain.NewReport(domain.Report{ID: domain.ReportID(id), Title: "lib crashes " + id, Body: "the customer says so",
		Reporter: "customer A", NamedProduct: product, NamedRelease: release, NamedComponent: component, FiledBy: "key:k-1", FiledAt: caseMinute(1)})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// fileNew files a report as a new issue, opens the report's case with what it names, and meets
// the obligation, as the service does.
func fileNew(t *testing.T, st *store.Store, r domain.Report, p domain.ReportPlacement) domain.Case {
	t.Helper()
	ctx := context.Background()
	issue, err := domain.NewIssueFromReport(domain.IssueID("issue-"+string(r.ID)), r)
	if err != nil {
		t.Fatal(err)
	}
	required, err := st.FileReport(ctx, app.ReportFiling{Report: r, Unplaced: p.Unplaced, IssueID: issue.ID, NewIssue: &issue, Effect: app.ReportNewCase})
	if err != nil {
		t.Fatalf("FileReport: %v", err)
	}
	ci, _ := domain.ReportIssue(r.ID)
	c, err := domain.OpenCase(domain.CaseID("case-"+string(r.ID)), ci,
		domain.CaseOpening{How: domain.OpenedByPerson, By: r.FiledBy, At: r.FiledAt, Note: r.Title}, "", domain.Observation{})
	if err != nil {
		t.Fatal(err)
	}
	c.IssueID = issue.ID
	if err := c.AttachReport(r, p, "key:k-1", caseMinute(2)); err != nil {
		t.Fatal(err)
	}
	saved := mustSaveCase(t, st, c)
	if err := st.MeetCaseRequired(ctx, []int64{required}, saved.ID, "key:k-1", caseMinute(2)); err != nil {
		t.Fatal(err)
	}
	return saved
}

// EDR-PSIRT-02 step I9 part 2 (D15, F3): a report, its issue and its obligation are written
// together; report exposures and their outcomes are kept whole; nothing is rewritten.
func TestPSIRTReport_Store(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()

	// A new issue from a report: the report reads back as filed.
	r1 := newReport(t, "r1", "p1", "rel-a", "")
	c := fileNew(t, st, r1, domain.ReportPlacement{ProductID: "p1", ProductName: "first", ReleaseID: "rel-a", Unplaced: []string{"component x (no release named)"}})
	got, found, err := st.GetReport(ctx, "r1")
	if err != nil || !found || got.Report.Title != r1.Title || got.Report.Body != r1.Body || got.Report.NamedRelease != "rel-a" ||
		got.IssueID != "issue-r1" || got.Effect != app.ReportNewCase || len(got.Unplaced) != 1 || !got.Report.FiledAt.Equal(r1.FiledAt) ||
		!got.Report.ReceivedAt.IsZero() {
		t.Fatalf("GetReport = %+v, %v, %v", got, found, err)
	}
	if _, found, err := st.GetReport(ctx, "nope"); err != nil || found {
		t.Errorf("unknown report: %v %v", found, err)
	}
	if i := mustGetIssue(t, st, "issue-r1"); i.Founding().Kind != domain.IdentifierReport || i.Founding().Key != "r1" {
		t.Fatalf("issue = %+v", i)
	}

	// The incomplete exposure reads back whole; a completion writes the replacement and marks
	// the original, which keeps what was reported.
	loaded := mustGetCase(t, st, c.ID)
	if loaded.Issue.Kind != domain.IssueKindReport || loaded.Opening.On != domain.OpenedOnReport {
		t.Fatalf("case = %+v", loaded)
	}
	e := loaded.Workstreams[0].Exposures[0]
	if e.Ref != "r1.1" || e.Report != "r1" || e.Evidence != domain.EvidenceReport || e.ComponentKey != "" || e.CVE != "" {
		t.Fatalf("exposure = %+v", e)
	}
	if err := loaded.RecordReportOutcome(domain.ReportOutcomeInput{Ref: "r1.1", Outcome: domain.OutcomeCompleted, Reason: "found it",
		Component: "lib", IdentitySource: "sbom of rel-a", Actor: "key:k-2", At: caseMinute(5)}); err != nil {
		t.Fatal(err)
	}
	mustSaveCase(t, st, loaded)
	again := mustGetCase(t, st, c.ID)
	orig, done := again.Workstreams[0].Exposures[0], again.Workstreams[0].Exposures[1]
	if orig.Ref != "r1.1" || orig.ComponentKey != "" || orig.InForce() || orig.Outcome != domain.OutcomeCompleted || orig.ReplacedBy != "r1.2" ||
		orig.OutcomeBy != "key:k-2" || !orig.OutcomeAt.Equal(caseMinute(5)) || orig.OutcomeReason != "found it" {
		t.Errorf("original = %+v", orig)
	}
	if done.Ref != "r1.2" || done.Replaces != "r1.1" || done.IdentitySource != "sbom of rel-a" || done.ComponentKey != "name:lib" || !done.InForce() {
		t.Errorf("replacement = %+v", done)
	}
	if again.Version != 2 {
		t.Errorf("version = %d", again.Version)
	}

	// An existing issue with a case: the report joins it, and the case is the issue's.
	caseWithIssue(t, st, "case-1", "CVE-2026-0001")
	issue := mustGetIssue(t, st, "case-1")
	r2 := newReport(t, "r2", "p2", "", "lib")
	join, err := issue.JoinReport("r2", r2.Title, "same crash", "key:k-1", caseMinute(3))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.FileReport(ctx, app.ReportFiling{Report: r2, IssueID: "case-1", Join: join, Effect: app.ReportAttached}); err != nil {
		t.Fatal(err)
	}
	if holder, found, _ := st.IssueByIdentifier(ctx, domain.IdentifierReport, "r2"); !found || holder != "case-1" {
		t.Errorf("report holder = %q", holder)
	}
	if of, found, err := st.CaseOfIssue(ctx, "case-1"); err != nil || !found || of.ID != "case-1" {
		t.Errorf("CaseOfIssue = %v, %v, %v", of.ID, found, err)
	}
	// The same report id joined elsewhere is refused by the identifier, naming its holder.
	other := mustGetIssue(t, st, "issue-r1")
	dup, _ := other.JoinReport("r2", "t", "r", "key:k-1", caseMinute(3))
	var taken *app.IdentifierTakenError
	if _, err := st.FileReport(ctx, app.ReportFiling{Report: newReport(t, "r2", "", "", ""), IssueID: "issue-r1", Join: dup, Effect: app.ReportAttached}); !errors.As(err, &taken) || taken.Issue != "case-1" {
		t.Fatalf("a held report: %v", err)
	}

	// An issue with no case: the obligation waits in the queue until a case meets it.
	lone, _ := domain.NewIssueFromCVE("lone", "CVE-2026-0009", "key:k-1", caseDay)
	if err := st.CreateIssue(ctx, lone); err != nil {
		t.Fatal(err)
	}
	r3 := newReport(t, "r3", "", "", "")
	j3, _ := lone.JoinReport("r3", r3.Title, "it names this CVE", "key:k-1", caseMinute(4))
	required, err := st.FileReport(ctx, app.ReportFiling{Report: r3, IssueID: "lone", Join: j3, Effect: app.ReportCaseRequired})
	if err != nil {
		t.Fatal(err)
	}
	queue, err := st.CaseRequiredQueue(ctx)
	// r2's obligation was never met by this test either: both wait, oldest first.
	if err != nil || len(queue) != 2 || queue[1].IssueID != "lone" || queue[1].ReportID != "r3" || queue[1].Title != r3.Title || !queue[1].Open() {
		t.Fatalf("queue = %+v, %v", queue, err)
	}
	if _, found, _ := st.CaseOfIssue(ctx, "lone"); found {
		t.Error("a lone issue has no case")
	}
	open, err := st.OpenCaseRequired(ctx, []domain.IssueID{"lone", "case-1"})
	if err != nil || len(open) != 2 {
		t.Fatalf("OpenCaseRequired = %+v, %v", open, err)
	}
	if err := st.MeetCaseRequired(ctx, []int64{required}, "case-9", "key:k-2", caseMinute(6)); err != nil {
		t.Fatal(err)
	}
	if err := st.MeetCaseRequired(ctx, []int64{required}, "case-8", "key:k-3", caseMinute(7)); err != nil {
		t.Fatal(err)
	}
	if n := count(t, pool, `SELECT count(*) FROM psirt_issue_case_required WHERE met_case = 'case-9' AND met_by = 'key:k-2'`); n != 1 {
		t.Errorf("met rows = %d: the first meeting stays", n)
	}
	if q, _ := st.CaseRequiredQueue(ctx); len(q) != 1 {
		t.Errorf("queue after = %+v", q)
	}
	// An absorbed issue's case is its survivor's.
	mustMerge(t, st, "case-1", "lone")
	if of, found, _ := st.CaseOfIssue(ctx, "lone"); !found || of.ID != "case-1" {
		t.Errorf("survivor's case = %v %v", of.ID, found)
	}

	// Duplicates: by release, component and product of the cases, and by earlier reports.
	dups, err := st.ReportDuplicates(ctx, "p2", "rel-a", "LIB")
	if err != nil {
		t.Fatal(err)
	}
	var why []string
	for _, d := range dups {
		why = append(why, string(d.IssueID)+"/"+d.Why)
	}
	want := "case-1/component,case-1/earlier report,case-1/product,case-1/release,issue-r1/component,issue-r1/earlier report,issue-r1/release"
	if strings.Join(why, ",") != want {
		t.Errorf("duplicates = %v, want %s", why, want)
	}
	if none, err := st.ReportDuplicates(ctx, "", "", ""); err != nil || len(none) != 0 {
		t.Errorf("nothing named: %+v, %v", none, err)
	}

	gone, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := st.FileReport(gone, app.ReportFiling{Report: r3}); err == nil {
		t.Error("FileReport")
	}
	if _, _, err := st.GetReport(gone, "r1"); err == nil {
		t.Error("GetReport")
	}
	if _, err := st.ReportDuplicates(gone, "p1", "", ""); err == nil {
		t.Error("ReportDuplicates")
	}
	if _, _, err := st.CaseOfIssue(gone, "case-1"); err == nil {
		t.Error("CaseOfIssue")
	}
	if _, err := st.OpenCaseRequired(gone, nil); err == nil {
		t.Error("OpenCaseRequired")
	}
	if err := st.MeetCaseRequired(gone, nil, "c", "k", caseDay); err == nil {
		t.Error("MeetCaseRequired")
	}
	if _, err := st.CaseRequiredQueue(gone); err == nil {
		t.Error("CaseRequiredQueue")
	}
}

// Writes the database refuses: a report with no title, an obligation for no report.
func TestPSIRTReport_Refusals(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()
	r := newReport(t, "r1", "", "", "")
	issue, _ := domain.NewIssueFromReport("i1", r)
	bad := r
	bad.Title = ""
	if _, err := st.FileReport(ctx, app.ReportFiling{Report: bad, IssueID: "i1", NewIssue: &issue, Effect: app.ReportNewCase}); err == nil {
		t.Fatal("a report with no title is refused")
	}
	if _, found, _ := st.GetIssue(ctx, "i1"); found {
		t.Error("a refused report leaves no issue")
	}
	if _, err := st.FileReport(ctx, app.ReportFiling{Report: r, IssueID: "i1", NewIssue: &issue, Effect: "nope"}); err == nil {
		t.Error("an unknown effect is refused")
	}
	if _, err := st.FileReport(ctx, app.ReportFiling{Report: newReport(t, "r2", "", "", ""), IssueID: "i1", NewIssue: &issue, Effect: app.ReportNewCase}); err != nil {
		t.Fatal(err)
	}
	// The same new issue id again.
	again, _ := domain.NewIssueFromReport("i1", newReport(t, "r5", "", "", ""))
	if _, err := st.FileReport(ctx, app.ReportFiling{Report: newReport(t, "r5", "", "", ""), IssueID: "i1", NewIssue: &again, Effect: app.ReportNewCase}); err == nil {
		t.Error("an issue id twice is refused")
	}
	if n := count(t, pool, `SELECT count(*) FROM psirt_reports`); n != 1 {
		t.Errorf("reports = %d", n)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO psirt_exposures (case_id, product_id, release_id, component_key, evidence, version_status, added_at, cve, ref)
		VALUES ('c','p','r','k','match','unknown',now(),'','x')`); err == nil {
		t.Error("a ref on an engine exposure is refused")
	}
}

// Migration 36 goes down and comes back: cases opened on a report, report exposures and report
// identifiers leave with it; a CVE case and its engine exposures stay.
func TestMigration_PSIRTReports(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()
	cveCase := caseWithIssue(t, st, "case-1", "CVE-2026-0001")
	r := newReport(t, "r1", "p1", "rel-a", "lib")
	fileNew(t, st, r, domain.ReportPlacement{ProductID: "p1", ReleaseID: "rel-a", Component: "lib"})
	issue := mustGetIssue(t, st, "case-1")
	r2 := newReport(t, "r2", "", "", "")
	j, _ := issue.JoinReport("r2", r2.Title, "r", "key:k-1", caseMinute(3))
	if _, err := st.FileReport(ctx, app.ReportFiling{Report: r2, IssueID: "case-1", Join: j, Effect: app.ReportAttached}); err != nil {
		t.Fatal(err)
	}
	if err := cveCase.AttachReport(r2, domain.ReportPlacement{ProductID: "p1", ReleaseID: "rel-z"}, "key:k-1", caseMinute(4)); err != nil {
		t.Fatal(err)
	}
	mustSaveCase(t, st, cveCase)

	m, err := migrate.New(migrationsDir(), testDSN)
	if err != nil {
		t.Fatalf("migrate.New: %v", err)
	}
	defer m.Close()
	if err := m.Migrate(35); err != nil {
		t.Fatalf("down to 35: %v", err)
	}
	if n := count(t, pool, `SELECT count(*) FROM information_schema.tables WHERE table_name IN ('psirt_reports', 'psirt_issue_case_required')`); n != 0 {
		t.Fatal("the report tables are gone")
	}
	if n := count(t, pool, `SELECT count(*) FROM psirt_cases`); n != 1 {
		t.Fatalf("cases = %d, want the CVE case only", n)
	}
	if n := count(t, pool, `SELECT count(*) FROM psirt_exposures`); n != 2 {
		t.Fatalf("exposures = %d, want the CVE case's two engine exposures", n)
	}
	if n := count(t, pool, `SELECT count(*) FROM psirt_issues`); n != 1 {
		t.Fatalf("issues = %d, want the CVE case's", n)
	}
	if n := count(t, pool, `SELECT count(*) FROM psirt_issue_identifiers`); n != 1 {
		t.Fatalf("identifiers = %d, want the founding CVE", n)
	}
	if err := m.Migrate(36); err != nil {
		t.Fatalf("up to 36: %v", err)
	}
	if c := mustGetCase(t, st, "case-1"); len(c.Workstreams[0].Exposures) != 1 || c.Workstreams[0].Exposures[0].IsReport() {
		t.Fatalf("after the round trip = %+v", c.Workstreams)
	}
	if err := m.Up(); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		t.Fatalf("up: %v", err)
	}
}
