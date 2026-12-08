//go:build integration

package store_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/golang-migrate/migrate/v4"

	"github.com/themis-project/themis/internal/governance/adapters/store"
	"github.com/themis-project/themis/internal/governance/app"
	"github.com/themis-project/themis/internal/governance/domain"
	"github.com/themis-project/themis/internal/kernel/value"
)

var caseDay = time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC)

func caseMinute(n int) time.Time { return caseDay.Add(time.Duration(n) * time.Minute) }

func issueOf(t *testing.T, cve string) domain.CaseIssue {
	t.Helper()
	issue, err := domain.CVEIssue(cve)
	if err != nil {
		t.Fatal(err)
	}
	return issue
}

// twoProductCase opens a case over two products: P1 has an engine match with a Finding, P2 a
// name candidate.
func twoProductCase(t *testing.T, id, cve string) domain.Case {
	t.Helper()
	c, err := domain.OpenCase(domain.CaseID(id), issueOf(t, cve),
		domain.CaseOpening{How: domain.OpenedByPerson, By: "key:k-1", At: caseDay, Note: "from the queue"}, "alice",
		domain.Observation{CandidatesRead: true, Seen: []domain.SeenExposure{
			{ProductID: "p1", ProductName: "first", ReleaseID: "rel-a", ComponentKey: "pkg:generic/lib@1.0", ComponentName: "lib",
				ComponentPURL: "pkg:generic/lib@1.0", Evidence: domain.EvidenceMatch, VersionStatus: domain.VersionAffected, FindingID: "f1"},
			{ProductID: "p2", ProductName: "second", ReleaseID: "rel-b", ComponentKey: "name:lib", ComponentName: "lib",
				Evidence: domain.EvidenceName, VersionStatus: domain.VersionUnknown},
		}})
	if err != nil {
		t.Fatalf("OpenCase: %v", err)
	}
	return c
}

func mustSaveCase(t *testing.T, st *store.Store, c domain.Case) domain.Case {
	t.Helper()
	saved, err := st.SaveCase(context.Background(), c)
	if err != nil {
		t.Fatalf("SaveCase: %v", err)
	}
	return saved
}

func mustGetCase(t *testing.T, st *store.Store, id domain.CaseID) domain.Case {
	t.Helper()
	c, found, err := st.GetCase(context.Background(), id)
	if err != nil || !found {
		t.Fatalf("GetCase %s: found %v, err %v", id, found, err)
	}
	return c
}

// EDR-PSIRT-02 step I5: a case is stored whole and read back as it was: what opened it, the
// workstream per product, the exposures, the history in order. One issue has one case, and a
// save is guarded by the version.
func TestPSIRTCase_SaveAndLoad(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()

	saved := mustSaveCase(t, st, twoProductCase(t, "case-1", "CVE-2026-0001"))
	if saved.Version != 1 {
		t.Fatalf("version = %d, want 1", saved.Version)
	}
	got := mustGetCase(t, st, "case-1")
	if got.ID != "case-1" || got.Issue != issueOf(t, "CVE-2026-0001") || got.State != domain.CaseIntake || got.Owner != "alice" || got.Version != 1 {
		t.Fatalf("case = %+v", got)
	}
	if o := got.Opening; o.How != domain.OpenedByPerson || o.By != "key:k-1" || !o.At.Equal(caseDay) || o.On != domain.OpenedOnMatch ||
		o.Note != "from the queue" || o.Rule != "" || o.Trigger != "" {
		t.Errorf("opening = %+v", o)
	}
	if got.Closure != (domain.CaseClosure{}) || len(got.Dispositions) != 0 {
		t.Errorf("an open case has no closure and no disposition: %+v %+v", got.Closure, got.Dispositions)
	}
	if len(got.Workstreams) != 2 || got.Workstreams[0].ProductID != "p1" || got.Workstreams[0].ProductName != "first" ||
		got.Workstreams[0].State != domain.WorkstreamOpen || !got.Workstreams[0].AddedAt.Equal(caseDay) || got.Workstreams[1].ProductID != "p2" {
		t.Fatalf("workstreams = %+v", got.Workstreams)
	}
	match := got.Workstreams[0].Exposures[0]
	if match.ReleaseID != "rel-a" || match.ComponentKey != "pkg:generic/lib@1.0" || match.ComponentName != "lib" ||
		match.ComponentPURL != "pkg:generic/lib@1.0" || match.Evidence != domain.EvidenceMatch || match.VersionStatus != domain.VersionAffected ||
		match.FindingID != "f1" || !match.InForce() || !match.AddedAt.Equal(caseDay) {
		t.Errorf("match = %+v", match)
	}
	if candidate := got.Workstreams[1].Exposures[0]; candidate.Evidence != domain.EvidenceName || candidate.FindingID != "" ||
		candidate.VersionStatus != domain.VersionUnknown {
		t.Errorf("candidate = %+v", candidate)
	}
	if len(got.History) != len(saved.History) || got.History[0].Kind != domain.CaseEventOpened || got.History[0].Note != "from the queue" {
		t.Fatalf("history = %+v", got.History)
	}
	for i, e := range got.History {
		if e != saved.History[i] {
			t.Errorf("event %d = %+v, want %+v", i, e, saved.History[i])
		}
	}

	// By issue; and what is not there is not found, without an error.
	byIssue, found, err := st.CaseByIssue(ctx, issueOf(t, "CVE-2026-0001"))
	if err != nil || !found || byIssue.ID != "case-1" {
		t.Fatalf("CaseByIssue: %+v, %v, %v", byIssue.ID, found, err)
	}
	if _, found, err := st.CaseByIssue(ctx, issueOf(t, "CVE-2026-0009")); err != nil || found {
		t.Errorf("an issue with no case: found %v, err %v", found, err)
	}
	if _, found, err := st.GetCase(ctx, "nope"); err != nil || found {
		t.Errorf("an unknown case: found %v, err %v", found, err)
	}

	// One issue has one case, whatever id the second one carries.
	if _, err := st.SaveCase(ctx, twoProductCase(t, "case-2", "CVE-2026-0001")); !errors.Is(err, app.ErrCaseExists) {
		t.Fatalf("a second case for the issue: %v, want ErrCaseExists", err)
	}
	if n := count(t, pool, `SELECT count(*) FROM psirt_cases`); n != 1 {
		t.Fatalf("cases = %d, want 1: a refused save leaves nothing behind", n)
	}
	if n := count(t, pool, `SELECT count(*) FROM psirt_workstreams`); n != 2 {
		t.Fatalf("workstreams = %d, want 2", n)
	}

	// A save from a copy that is behind loses.
	stale := got
	if err := got.SetOwner("bob", "key:k-1", caseMinute(1)); err != nil {
		t.Fatal(err)
	}
	got = mustSaveCase(t, st, got)
	if err := stale.SetOwner("carol", "key:k-2", caseMinute(2)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.SaveCase(ctx, stale); !errors.Is(err, app.ErrConcurrent) {
		t.Fatalf("a stale save: %v, want ErrConcurrent", err)
	}
	if again := mustGetCase(t, st, "case-1"); again.Owner != "bob" || again.Version != 2 {
		t.Fatalf("after the stale save: %+v", again)
	}
}

// The whole life of a case over the store: a workstream changes, an exposure ends, the case
// closes with a disposition per open workstream, a correction supersedes one, and a reopening
// supersedes the rest. Nothing is ever deleted.
func TestPSIRTCase_CloseReopenIsKept(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	c := mustSaveCase(t, st, twoProductCase(t, "case-1", "CVE-2026-0001"))

	ticket, linked := "T-1", domain.WorkstreamRemediationLinked
	if err := c.ChangeWorkstream("p1", domain.WorkstreamChange{Ticket: &ticket, State: &linked}, "key:k-1", caseMinute(1)); err != nil {
		t.Fatal(err)
	}
	if err := c.Move(domain.CaseAssessment, "the facts are in", "key:k-1", caseMinute(1)); err != nil {
		t.Fatal(err)
	}
	// The candidate is no longer tied; the product is renamed.
	if _, err := c.Observe(domain.Observation{CandidatesRead: true, Seen: []domain.SeenExposure{
		{ProductID: "p1", ProductName: "first, renamed", ReleaseID: "rel-a", ComponentKey: "pkg:generic/lib@1.0", ComponentName: "lib",
			ComponentPURL: "pkg:generic/lib@1.0", Evidence: domain.EvidenceMatch, VersionStatus: domain.VersionCannotTell, FindingID: "f1"},
	}}, "key:k-1", caseMinute(2)); err != nil {
		t.Fatal(err)
	}
	c = mustSaveCase(t, st, c)
	got := mustGetCase(t, st, "case-1")
	if w := got.Workstreams[0]; w.ProductName != "first, renamed" || w.Ticket != "T-1" || w.State != domain.WorkstreamRemediationLinked ||
		w.Exposures[0].VersionStatus != domain.VersionCannotTell {
		t.Fatalf("p1 = %+v", w)
	}
	if e := got.Workstreams[1].Exposures[0]; e.InForce() || !e.EndedAt.Equal(caseMinute(2)) {
		t.Fatalf("the ended exposure = %+v", e)
	}
	if got.State != domain.CaseAssessment {
		t.Fatalf("state = %s", got.State)
	}

	// Close: the reason, the evidence, and an account for each workstream that is not done.
	err := c.Close(domain.CaseCloseInput{
		Reason: domain.ClosureRemediationInTickets, Evidence: "the ticket carries the fix", Actor: "key:k-1", At: caseMinute(3),
		Dispositions: []domain.DispositionInput{
			{ProductID: "p1", Code: domain.DispositionWorkInTickets, Reason: "tracked in the ticket", EvidenceRefs: []string{"T-1", "finding:f1"}, Source: "dana"},
			{ProductID: "p2", Code: domain.DispositionExposureNotConfirmed, Reason: "the name match was not confirmed"},
		},
	}, map[domain.FindingID]domain.FindingDecision{"f1": {Decided: true, Stance: domain.StanceAffected}})
	if err != nil {
		t.Fatalf("Close: %v", err)
	}
	c = mustSaveCase(t, st, c)
	got = mustGetCase(t, st, "case-1")
	if got.State != domain.CaseClosed || got.Closure.Reason != domain.ClosureRemediationInTickets ||
		got.Closure.Evidence != "the ticket carries the fix" || got.Closure.By != "key:k-1" || !got.Closure.At.Equal(caseMinute(3)) {
		t.Fatalf("closure = %+v", got.Closure)
	}
	if len(got.Dispositions) != 2 {
		t.Fatalf("dispositions = %+v", got.Dispositions)
	}
	byProduct := map[string]domain.WorkstreamDisposition{}
	for _, d := range got.Dispositions {
		byProduct[d.ProductID] = d
	}
	if d := byProduct["p1"]; d.Version != 1 || d.StateAtClose != domain.WorkstreamRemediationLinked || d.Reason != "tracked in the ticket" ||
		strings.Join(d.EvidenceRefs, ",") != "T-1,finding:f1" || d.Source != "dana" || d.RecordedBy != "key:k-1" ||
		!d.RecordedAt.Equal(caseMinute(3)) || !d.Current() {
		t.Errorf("p1 disposition = %+v", d)
	}
	if d := byProduct["p2"]; len(d.EvidenceRefs) != 0 || d.Source != "" || !d.Current() {
		t.Errorf("p2 disposition = %+v", d)
	}

	// A correction is a new version; the one before it stays, marked superseded.
	if err := c.CorrectDisposition(domain.DispositionInput{ProductID: "p2", Code: domain.DispositionNoActionRequired, Reason: "the product is out of support"}, "key:k-2", caseMinute(4)); err != nil {
		t.Fatal(err)
	}
	c = mustSaveCase(t, st, c)
	// A reopening supersedes what was in force and keeps every row.
	if err := c.Reopen("a new release carries it", "key:k-2", caseMinute(5)); err != nil {
		t.Fatal(err)
	}
	c = mustSaveCase(t, st, c)
	got = mustGetCase(t, st, "case-1")
	if got.State != domain.CaseInvestigation || got.Closure != (domain.CaseClosure{}) || got.Version != c.Version {
		t.Fatalf("after reopening: %s %+v v%d", got.State, got.Closure, got.Version)
	}
	if len(got.Dispositions) != 3 {
		t.Fatalf("dispositions = %+v", got.Dispositions)
	}
	for _, d := range got.Dispositions {
		if d.Current() {
			t.Errorf("a disposition is in force after reopening: %+v", d)
		}
		if d.ProductID == "p2" && d.Version == 1 && !d.SupersededAt.Equal(caseMinute(4)) {
			t.Errorf("the corrected disposition keeps the time it was superseded: %+v", d)
		}
		if d.ProductID == "p2" && d.Version == 2 && (d.Reason != "the product is out of support" || d.RecordedBy != "key:k-2") {
			t.Errorf("the correction = %+v", d)
		}
	}
	if n := count(t, pool, `SELECT count(*) FROM psirt_case_events WHERE case_id = 'case-1'`); n != len(c.History) {
		t.Errorf("events = %d, want %d: the history only grows", n, len(c.History))
	}
	if n := count(t, pool, `SELECT count(*) FROM psirt_exposures WHERE case_id = 'case-1'`); n != 2 {
		t.Errorf("exposures = %d, want 2: an ended exposure is kept", n)
	}
	// A disposition is never edited: a save that carries another reason for a stored version
	// changes nothing but when it was superseded.
	c.Dispositions[0].Reason = "rewritten"
	mustSaveCase(t, st, c)
	var reason string
	if err := pool.QueryRow(context.Background(),
		`SELECT reason FROM psirt_workstream_dispositions WHERE case_id = 'case-1' AND product_id = $1 AND version = $2`,
		c.Dispositions[0].ProductID, c.Dispositions[0].Version).Scan(&reason); err != nil {
		t.Fatal(err)
	}
	if reason == "rewritten" {
		t.Error("a stored disposition was rewritten")
	}
}

// The list: open cases before closed ones, the newest opening first, with the counts of each
// and the two filters.
func TestPSIRTCase_List(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()

	older := twoProductCase(t, "case-old", "CVE-2026-0001")
	older = mustSaveCase(t, st, older)
	newer := twoProductCase(t, "case-new", "CVE-2026-0002")
	newer.Opening.At = caseMinute(30)
	mustSaveCase(t, st, newer)
	closing := twoProductCase(t, "case-closed", "CVE-2026-0003")
	closing.Opening.At = caseMinute(60)
	done := domain.WorkstreamDone
	if err := closing.ChangeWorkstream("p2", domain.WorkstreamChange{State: &done}, "key:k-1", caseMinute(61)); err != nil {
		t.Fatal(err)
	}
	if err := closing.Close(domain.CaseCloseInput{Reason: domain.ClosureAllNotAffected, Evidence: "x", Actor: "key:k-1", At: caseMinute(62),
		Dispositions: []domain.DispositionInput{{ProductID: "p1", Code: domain.DispositionNoActionRequired, Reason: "x"}}},
		map[domain.FindingID]domain.FindingDecision{"f1": {Decided: true, Stance: domain.StanceNotAffected}}); err != nil {
		t.Fatal(err)
	}
	mustSaveCase(t, st, closing)

	all, err := st.ListCases(ctx, "", "")
	if err != nil || len(all) != 3 {
		t.Fatalf("ListCases: %+v, %v", all, err)
	}
	if all[0].ID != "case-new" || all[1].ID != "case-old" || all[2].ID != "case-closed" {
		t.Fatalf("order = %s, %s, %s", all[0].ID, all[1].ID, all[2].ID)
	}
	open := all[1]
	if open.Issue != issueOf(t, "CVE-2026-0001") || open.State != domain.CaseIntake || open.Owner != "alice" || open.OpenedHow != domain.OpenedByPerson ||
		!open.OpenedAt.Equal(caseDay) || open.ClosedReason != "" || !open.ClosedAt.IsZero() || open.UpdatedAt.IsZero() ||
		open.Workstreams != 2 || open.WorkstreamsNotDone != 2 || open.Exposures != 2 || open.Findings != 1 {
		t.Errorf("open summary = %+v", open)
	}
	closed := all[2]
	if closed.State != domain.CaseClosed || closed.ClosedReason != domain.ClosureAllNotAffected || !closed.ClosedAt.Equal(caseMinute(62)) ||
		closed.WorkstreamsNotDone != 1 || !closed.UpdatedAt.Equal(caseMinute(62)) {
		t.Errorf("closed summary = %+v", closed)
	}

	if list, err := st.ListCases(ctx, domain.CaseClosed, ""); err != nil || len(list) != 1 || list[0].ID != "case-closed" {
		t.Errorf("by state: %+v, %v", list, err)
	}
	if list, err := st.ListCases(ctx, "", "CVE-2026-0002"); err != nil || len(list) != 1 || list[0].ID != "case-new" {
		t.Errorf("by CVE: %+v, %v", list, err)
	}
	if list, err := st.ListCases(ctx, domain.CaseClosed, "CVE-2026-0002"); err != nil || len(list) != 0 {
		t.Errorf("both filters: %+v, %v", list, err)
	}

	// An ended exposure is not counted.
	if _, err := older.Observe(domain.Observation{CandidatesRead: true}, "key:k-1", caseMinute(90)); err != nil {
		t.Fatal(err)
	}
	mustSaveCase(t, st, older)
	list, err := st.ListCases(ctx, "", "CVE-2026-0001")
	if err != nil || len(list) != 1 || list[0].Exposures != 0 || list[0].Findings != 0 || list[0].Workstreams != 2 {
		t.Errorf("after the exposures ended: %+v, %v", list, err)
	}
}

// A case reads the Findings of its CVE: one per release that carries it.
func TestFindingsByCVE(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()
	for _, f := range []domain.Finding{
		newFinding(t, "fnd-b", "rel-2", "fl-1", "CVE-2026-0001"),
		newFinding(t, "fnd-a", "rel-1", "fl-1", "CVE-2026-0001"),
		newFinding(t, "fnd-c", "rel-1", "fl-2", "CVE-2026-0002"),
	} {
		if err := st.Save(ctx, f, true, 0, nil); err != nil {
			t.Fatal(err)
		}
	}
	ids, err := st.FindingsByCVE(ctx, "CVE-2026-0001")
	if err != nil || len(ids) != 2 || ids[0] != "fnd-a" || ids[1] != "fnd-b" {
		t.Fatalf("FindingsByCVE: %v, %v", ids, err)
	}
	if ids, err := st.FindingsByCVE(ctx, "CVE-2026-0009"); err != nil || len(ids) != 0 {
		t.Errorf("a CVE with no Finding: %v, %v", ids, err)
	}
}

// EDR-PSIRT-02 D8 (step I6): the three reads of the Overview. The case of each CVE asked, the
// Findings with the stance of the Position ("" while undecided), and the case counters, each
// its own measure over every case.
func TestPSIRTOverview_Reads(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()

	if c, err := st.OverviewCounters(ctx); err != nil || c != (app.OverviewCounters{}) {
		t.Fatalf("no cases: %+v, %v", c, err)
	}
	mustSaveCase(t, st, twoProductCase(t, "case-1", "CVE-2026-0001"))
	moved := twoProductCase(t, "case-2", "CVE-2026-0002")
	if err := moved.Move(domain.CaseRemediationCoordination, "", "key:k-1", caseMinute(5)); err != nil {
		t.Fatal(err)
	}
	mustSaveCase(t, st, moved)
	closing := twoProductCase(t, "case-3", "CVE-2026-0003")
	done := domain.WorkstreamDone
	if err := closing.ChangeWorkstream("p2", domain.WorkstreamChange{State: &done}, "key:k-1", caseMinute(61)); err != nil {
		t.Fatal(err)
	}
	if err := closing.Close(domain.CaseCloseInput{Reason: domain.ClosureAllNotAffected, Evidence: "x", Actor: "key:k-1", At: caseMinute(62),
		Dispositions: []domain.DispositionInput{{ProductID: "p1", Code: domain.DispositionNoActionRequired, Reason: "x"}}},
		map[domain.FindingID]domain.FindingDecision{"f1": {Decided: true, Stance: domain.StanceNotAffected}}); err != nil {
		t.Fatal(err)
	}
	mustSaveCase(t, st, closing)

	counters, err := st.OverviewCounters(ctx)
	if err != nil || counters != (app.OverviewCounters{OpenCases: 2, IssuesWithOpenCase: 2, InRemediationCoordination: 1}) {
		t.Errorf("counters = %+v, %v", counters, err)
	}
	cases, err := st.OverviewCases(ctx, []string{"CVE-2026-0003", "CVE-2026-0002", "CVE-2026-0009"})
	if err != nil || len(cases) != 2 || cases[0] != (app.OverviewCase{CVE: "CVE-2026-0002", ID: "case-2", State: domain.CaseRemediationCoordination}) ||
		cases[1] != (app.OverviewCase{CVE: "CVE-2026-0003", ID: "case-3", State: domain.CaseClosed}) {
		t.Errorf("cases = %+v, %v", cases, err)
	}
	if none, err := st.OverviewCases(ctx, nil); err != nil || len(none) != 0 {
		t.Errorf("no CVEs asked: %+v, %v", none, err)
	}

	// Two Findings of one CVE, one decided; a third of another CVE that is not asked for.
	decided := newFinding(t, "fnd-b", "rel-2", "fl-1", "CVE-2026-0001")
	p, _ := domain.NewGovernanceProposal("p1", human, domain.StanceNotAffected, "x", epoch, value.TrustAsserted)
	if err := decided.RaiseProposal(p); err != nil {
		t.Fatal(err)
	}
	if _, err := decided.AcceptProposal("p1", human, epoch); err != nil {
		t.Fatal(err)
	}
	for _, f := range []domain.Finding{decided, newFinding(t, "fnd-a", "rel-1", "fl-1", "CVE-2026-0001"), newFinding(t, "fnd-c", "rel-1", "fl-2", "CVE-2026-0002")} {
		if err := st.Save(ctx, f, true, 0, nil); err != nil {
			t.Fatal(err)
		}
	}
	findings, err := st.OverviewFindings(ctx, []string{"CVE-2026-0001", "CVE-2026-0009"})
	if err != nil || len(findings) != 2 {
		t.Fatalf("findings = %+v, %v", findings, err)
	}
	if open := findings[0]; open != (app.OverviewFinding{CVE: "CVE-2026-0001", FindingID: "fnd-a", ReleaseID: "rel-1", Stage: domain.StageIdentified}) {
		t.Errorf("an undecided Finding = %+v", open)
	}
	if ruled := findings[1]; ruled.FindingID != "fnd-b" || ruled.ReleaseID != "rel-2" || ruled.Stage != domain.StagePositionEstablished || ruled.Stance != string(domain.StanceNotAffected) {
		t.Errorf("a decided Finding = %+v", ruled)
	}

	gone, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := st.OverviewCases(gone, []string{"CVE-2026-0001"}); err == nil {
		t.Error("OverviewCases: a failed query must surface")
	}
	if _, err := st.OverviewFindings(gone, []string{"CVE-2026-0001"}); err == nil {
		t.Error("OverviewFindings: a failed query must surface")
	}
	if _, err := st.OverviewCounters(gone); err == nil {
		t.Error("OverviewCounters: a failed query must surface")
	}
}

// The triage state is append-only: every setting is kept and the newest is the one in force.
func TestPSIRTTriage_NewestIsInForce(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()
	set := func(cve string, state domain.TriageState, note string, minute int) {
		t.Helper()
		tr, err := domain.NewTriage(issueOf(t, cve), state, note, "key:k-1", caseMinute(minute))
		if err != nil {
			t.Fatal(err)
		}
		if err := st.SaveTriage(ctx, tr); err != nil {
			t.Fatalf("SaveTriage: %v", err)
		}
	}
	set("CVE-2026-0001", domain.TriageUnderInvestigation, "looking", 1)
	set("CVE-2026-0001", domain.TriageTriaged, "done looking", 2)
	set("CVE-2026-0002", domain.TriageUnderInvestigation, "", 3)

	if n := count(t, pool, `SELECT count(*) FROM psirt_triage_states`); n != 3 {
		t.Fatalf("rows = %d, want 3: every setting is kept", n)
	}
	all, err := st.Triages(ctx, nil)
	if err != nil || len(all) != 2 {
		t.Fatalf("Triages: %+v, %v", all, err)
	}
	if first := all[0]; first.Issue != issueOf(t, "CVE-2026-0001") || first.State != domain.TriageTriaged || first.Note != "done looking" ||
		first.By != "key:k-1" || !first.At.Equal(caseMinute(2)) {
		t.Errorf("in force = %+v", first)
	}
	one, err := st.Triages(ctx, []string{"CVE-2026-0002", "CVE-2026-0009"})
	if err != nil || len(one) != 1 || one[0].Issue.Key != "CVE-2026-0002" {
		t.Errorf("by CVE: %+v, %v", one, err)
	}
}

// The reason code rides with the verdict it explains (EDR-PSIRT-02 O8): it is stored, read back
// on the aggregate and on the posture, never blanked by a payload that states no verdict or the
// same verdict with no code, and dropped when a verdict of another state arrives without one.
func TestComponentReasonCodeMirror(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()
	const purl = "pkg:generic/lib@1.0"
	code := func() string {
		t.Helper()
		var c string
		if err := pool.QueryRow(ctx, `SELECT verdict_reason_code FROM finding_components WHERE purl = $1`, purl).Scan(&c); err != nil {
			t.Fatal(err)
		}
		return c
	}
	// resave writes the Finding again with the component as a later payload states it.
	resave := func(c domain.MatchedComponent) {
		t.Helper()
		f, _, _ := load(t, st, "fnd-1")
		again := domain.ReconstituteFinding(f.ID(), f.ReleaseID(), f.FaultlineID(), f.CVE(), []domain.MatchedComponent{c},
			f.Stage(), f.Proposals(), f.Positions(), f.Version()+1)
		if err := st.Save(ctx, again, false, f.Version(), nil); err != nil {
			t.Fatalf("resave: %v", err)
		}
	}

	f := newFinding(t, "fnd-1", "rel-1", "fl-1", "CVE-2026-0001")
	if _, err := f.AbsorbComponent(domain.MatchedComponent{PURL: purl, Name: "lib", VerdictState: "open", VerdictReasonCode: "no_range"}); err != nil {
		t.Fatal(err)
	}
	if err := st.Save(ctx, f, true, 0, nil); err != nil {
		t.Fatal(err)
	}
	got, _, _ := load(t, st, "fnd-1")
	if c := got.Components()[0]; c.VerdictReasonCode != "no_range" || domain.VersionStatusOf(c.VerdictState, c.VerdictReasonCode) != domain.VersionCannotTell {
		t.Fatalf("round trip = %+v", c)
	}
	posture, err := st.ReleasePosture(ctx, "rel-1")
	if err != nil || len(posture) != 1 || len(posture[0].Components) != 1 || posture[0].Components[0].VerdictReasonCode != "no_range" {
		t.Fatalf("posture = %+v, %v", posture, err)
	}

	// No verdict stated: nothing changes. The same state with no code: the code stays.
	resave(domain.MatchedComponent{PURL: purl, Name: "lib"})
	if got := code(); got != "no_range" {
		t.Errorf("after a payload with no verdict = %q, want no_range", got)
	}
	resave(domain.MatchedComponent{PURL: purl, Name: "lib", VerdictState: "open"})
	if got := code(); got != "no_range" {
		t.Errorf("after the same state with no code = %q, want no_range", got)
	}
	// Another state with no code: the old code would explain a verdict that no longer stands.
	resave(domain.MatchedComponent{PURL: purl, Name: "lib", VerdictState: "cleared_vendor_fix"})
	if got := code(); got != "" {
		t.Errorf("after another state with no code = %q, want none", got)
	}
	resave(domain.MatchedComponent{PURL: purl, Name: "lib", VerdictState: "open", VerdictReasonCode: "in_range"})
	if got := code(); got != "in_range" {
		t.Errorf("after a stated code = %q, want in_range", got)
	}

	// The mirror of a re-judged verdict follows the same three rules.
	mirror := func(state, reasonCode string) {
		t.Helper()
		if err := st.SetComponentVerdict(ctx, "rel-1", "fl-1", domain.MatchedComponent{PURL: purl, VerdictState: state, VerdictReasonCode: reasonCode}); err != nil {
			t.Fatalf("SetComponentVerdict: %v", err)
		}
	}
	mirror("open", "")
	if got := code(); got != "in_range" {
		t.Errorf("mirror, same state, no code = %q, want in_range", got)
	}
	mirror("cleared_vendor_fix", "vendor_fix_present")
	if got := code(); got != "vendor_fix_present" {
		t.Errorf("mirror with a code = %q, want vendor_fix_present", got)
	}
	mirror("open", "")
	if got := code(); got != "" {
		t.Errorf("mirror, another state, no code = %q, want none", got)
	}
}

// Migration 33 goes down and comes back: the case tables and the reason-code column leave with
// it, and the Findings stay.
func TestMigration_PSIRTCases(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()
	if err := st.Save(ctx, newFinding(t, "fnd-1", "rel-1", "fl-1", "CVE-2026-0001"), true, 0, nil); err != nil {
		t.Fatal(err)
	}
	mustSaveCase(t, st, twoProductCase(t, "case-1", "CVE-2026-0001"))

	m, err := migrate.New(migrationsDir(), testDSN)
	if err != nil {
		t.Fatalf("migrate.New: %v", err)
	}
	defer m.Close()
	has := func(query string) bool {
		t.Helper()
		return count(t, pool, query) > 0
	}
	const tables = `SELECT count(*) FROM information_schema.tables WHERE table_name LIKE 'psirt\_%'`
	const column = `SELECT count(*) FROM information_schema.columns WHERE table_name = 'finding_components' AND column_name = 'verdict_reason_code'`

	if err := m.Migrate(32); err != nil {
		t.Fatalf("down to 32: %v", err)
	}
	if has(tables) || has(column) {
		t.Fatal("after the down the case tables and the reason-code column are gone")
	}
	if n := count(t, pool, `SELECT count(*) FROM findings`); n != 1 {
		t.Fatalf("findings = %d, want 1: the down leaves the Findings alone", n)
	}
	if err := m.Migrate(33); err != nil {
		t.Fatalf("up to 33: %v", err)
	}
	if n := count(t, pool, tables); n != 6 {
		t.Fatalf("case tables = %d, want 6", n)
	}
	if !has(column) {
		t.Fatal("the reason-code column is back")
	}
	if n := count(t, pool, `SELECT count(*) FROM psirt_cases`); n != 0 {
		t.Fatalf("cases = %d, want 0: the tables come back empty", n)
	}
	if err := m.Up(); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		t.Fatalf("up: %v", err)
	}
}
