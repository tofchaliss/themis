package app_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/themis-project/themis/internal/governance/app"
	"github.com/themis-project/themis/internal/governance/domain"
)

var errReportDB = errors.New("report db down")

// memReports is the report store in memory. It finds the case of an issue in the case store,
// walking up the merges of the issue store, as the real one does.
type memReports struct {
	cases    *memCases
	issues   *memIssues
	reports  map[domain.ReportID]app.StoredReport
	required []domain.CaseRequired
	dups     []app.DuplicateRow
	asked    []string
	told     []app.OutboxNote // the case-required notes filings carried
	// fail makes one operation fail by name; drop makes GetReport lose a report.
	fail map[string]error
	drop domain.ReportID
}

func newMemReports(cases *memCases, issues *memIssues) *memReports {
	return &memReports{cases: cases, issues: issues, reports: map[domain.ReportID]app.StoredReport{}, fail: map[string]error{}}
}

func (m *memReports) FileReport(_ context.Context, f app.ReportFiling) (int64, error) {
	if err := m.fail["file"]; err != nil {
		return 0, err
	}
	if f.NewIssue != nil {
		m.issues.put(*f.NewIssue)
	} else {
		i := m.issues.issues[f.IssueID]
		i.Identifiers = append(i.Identifiers, f.Join)
		m.issues.put(i)
	}
	m.reports[f.Report.ID] = app.StoredReport{Report: f.Report, Unplaced: f.Unplaced, IssueID: f.IssueID, Effect: f.Effect}
	if f.Required != nil {
		m.told = append(m.told, *f.Required)
	}
	id := int64(len(m.required) + 1)
	m.required = append(m.required, domain.CaseRequired{ID: id, IssueID: f.IssueID, ReportID: f.Report.ID, RaisedBy: f.Report.FiledBy, RaisedAt: f.Report.FiledAt})
	return id, nil
}

func (m *memReports) GetReport(_ context.Context, id domain.ReportID) (app.StoredReport, bool, error) {
	if err := m.fail["get"]; err != nil {
		return app.StoredReport{}, false, err
	}
	if id == m.drop {
		return app.StoredReport{}, false, nil
	}
	r, ok := m.reports[id]
	return r, ok, nil
}

func (m *memReports) ReportDuplicates(_ context.Context, product, release, component string) ([]app.DuplicateRow, error) {
	m.asked = []string{product, release, component}
	return m.dups, m.fail["dups"]
}

func (m *memReports) CaseOfIssue(ctx context.Context, id domain.IssueID) (domain.Case, bool, error) {
	if err := m.fail["caseOf"]; err != nil {
		return domain.Case{}, false, err
	}
	for range 10 {
		for _, cid := range m.cases.order {
			if c := m.cases.byID[cid]; c.IssueID == id {
				return c, true, nil
			}
		}
		up, ok, _ := m.issues.IssueSurvivor(ctx, id)
		if !ok {
			break
		}
		id = up
	}
	return domain.Case{}, false, nil
}

func (m *memReports) OpenCaseRequired(_ context.Context, issues []domain.IssueID) ([]domain.CaseRequired, error) {
	if err := m.fail["open"]; err != nil {
		return nil, err
	}
	var out []domain.CaseRequired
	for _, r := range m.required {
		for _, id := range issues {
			if r.Open() && r.IssueID == id {
				out = append(out, r)
			}
		}
	}
	return out, nil
}

func (m *memReports) MeetCaseRequired(_ context.Context, ids []int64, c domain.CaseID, by string, at time.Time) error {
	if err := m.fail["meet"]; err != nil {
		return err
	}
	for _, id := range ids {
		r := &m.required[id-1]
		r.MetBy, r.MetAt, r.MetCase = by, at, c
	}
	return nil
}

func (m *memReports) CaseRequiredQueue(context.Context) ([]app.CaseRequiredItem, error) {
	var out []app.CaseRequiredItem
	for _, r := range m.required {
		if r.Open() {
			out = append(out, app.CaseRequiredItem{CaseRequired: r, Title: m.reports[r.ReportID].Report.Title})
		}
	}
	return out, m.fail["queue"]
}

// reportWorld is the case world with issues and report intake wired.
type reportWorld struct {
	*caseWorld
	issues  *memIssues
	reports *memReports
}

func newReportWorld(t *testing.T) *reportWorld {
	t.Helper()
	w := &reportWorld{caseWorld: newCaseWorld(t), issues: newMemIssues()}
	w.reports = newMemReports(w.store, w.issues)
	w.estate.m["rel-c"] = app.ProductRef{ID: "p1", Name: "first"}
	w.svc.WithIssues(w.issues).WithReports(w.reports)
	return w
}

func report(product, release, component string) domain.Report {
	return domain.Report{Title: "lib crashes", Body: "the customer says lib crashes on bad input", Reporter: "customer A",
		NamedProduct: product, NamedRelease: release, NamedComponent: component}
}

func (w *reportWorld) file(t *testing.T, in app.FileReportInput) app.ReportResult {
	t.Helper()
	if in.Actor == "" {
		in.Actor = "key:k1"
	}
	res, err := w.svc.FileReport(context.Background(), in)
	if err != nil {
		t.Fatalf("FileReport: %v", err)
	}
	return res
}

func reportExposure(c domain.Case) (domain.Exposure, bool) {
	for _, ws := range c.Workstreams {
		for _, e := range ws.Exposures {
			if e.IsReport() {
				return e, true
			}
		}
	}
	return domain.Exposure{}, false
}

func openRequired(m *memReports) int {
	n := 0
	for _, r := range m.required {
		if r.Open() {
			n++
		}
	}
	return n
}

// D15, a new issue: the issue, its case and what the report names, in one step.
func TestReport_NewIssue(t *testing.T) {
	w := newReportWorld(t)
	res := w.file(t, app.FileReportInput{Report: report("", "rel-a", "lib"), Issue: "new", Owner: "alice"})
	if res.Effect != app.ReportNewCase || res.Case == nil || len(res.Unplaced) != 0 {
		t.Fatalf("result = %+v", res)
	}
	c := *res.Case
	if c.Issue.Kind != domain.IssueKindReport || c.Issue.Key != string(res.Report.ID) || c.IssueID != res.IssueID ||
		string(c.ID) != string(res.IssueID) || c.Owner != "alice" || c.Opening.On != domain.OpenedOnReport {
		t.Fatalf("case = %+v", c)
	}
	e, ok := reportExposure(c)
	if !ok || e.ReleaseID != "rel-a" || e.ComponentKey != "name:lib" || len(c.Workstreams) != 1 || c.Workstreams[0].ProductID != "p1" {
		t.Fatalf("placed = %+v", c.Workstreams)
	}
	if i := w.issues.issues[res.IssueID]; i.Founding().Kind != domain.IdentifierReport {
		t.Errorf("issue = %+v", i)
	}
	if openRequired(w.reports) != 0 || w.reports.required[0].MetCase != c.ID {
		t.Errorf("the obligation is met by the case: %+v", w.reports.required)
	}
	// A component alone and an unknown release stay on the report.
	res = w.file(t, app.FileReportInput{Report: report("", "rel-x", ""), Issue: "new"})
	if len(res.Unplaced) != 1 || len(res.Case.Workstreams) != 0 {
		t.Errorf("unplaced = %+v, %+v", res.Unplaced, res.Case.Workstreams)
	}
	// A refresh of a case opened on a report reads no CVE and keeps the report's exposure.
	got, _, err := w.svc.Refresh(context.Background(), c.ID, "key:k1")
	if _, ok := reportExposure(got); err != nil || !ok {
		t.Errorf("refresh: %v", err)
	}
}

// D15's three branches on an existing issue: an open case takes it, a closed one is reopened,
// and an issue with no case waits for a person.
func TestReport_ExistingIssue(t *testing.T) {
	w := newReportWorld(t)
	ctx := context.Background()
	opened := w.open(t) // the CVE's case; with issues wired it founds its issue
	if opened.IssueID == "" {
		t.Fatal("the case founded no issue")
	}

	res := w.file(t, app.FileReportInput{Report: report("p1", "rel-c", ""), Issue: string(opened.IssueID), Reason: "same crash"})
	if res.Effect != app.ReportAttached || res.Case == nil || res.Case.ID != opened.ID {
		t.Fatalf("attached = %+v", res)
	}
	if e, ok := reportExposure(*res.Case); !ok || e.ComponentKey != "" || e.ReleaseID != "rel-c" {
		t.Errorf("incomplete exposure = %+v", res.Case.Workstreams)
	}
	if held := w.issues.issues[opened.IssueID].Identifiers; held[len(held)-1].Kind != domain.IdentifierReport {
		t.Errorf("the report is an identifier of the issue: %+v", held)
	}

	// Closed: reopened for the report.
	c := w.store.byID[opened.ID]
	c.State = domain.CaseClosed
	w.store.byID[opened.ID] = c
	res = w.file(t, app.FileReportInput{Report: report("p1", "", ""), Issue: string(opened.IssueID), Reason: "again"})
	if res.Effect != app.ReportReopened || res.Case.State != domain.CaseInvestigation ||
		!strings.Contains(res.Case.History[len(res.Case.History)-2].Note, "lib crashes") {
		t.Fatalf("reopened = %+v", res.Case.History[len(res.Case.History)-3:])
	}

	// No case: the obligation waits, and stays until a person opens the case.
	bare := w.issues.put(issueOn(t, "bare", "CVE-2026-0009"))
	res = w.file(t, app.FileReportInput{Report: report("p2", "rel-b", "other"), Issue: string(bare.ID), Reason: "it names this CVE"})
	if res.Effect != app.ReportCaseRequired || res.Case != nil {
		t.Fatalf("case required = %+v", res)
	}
	// Only this filing tells that a case is required (F1); the others opened or touched a case.
	if len(w.reports.told) != 1 || w.reports.told[0].EventType != app.EventPSIRTCaseRequired {
		t.Fatalf("told = %+v", w.reports.told)
	}
	if f := w.reports.told[0].Event.(domain.CaseRequiredFact); f.SecurityIssueID != "bare" || f.ReportSourceRecordID != string(res.Report.ID) ||
		f.ReasonCode != domain.CaseRequiredReportOnIssueWithoutCase {
		t.Fatalf("required = %+v", f)
	}
	queue, err := w.svc.CaseRequired(ctx)
	if err != nil || len(queue) != 1 || queue[0].IssueID != "bare" || queue[0].Title != "lib crashes" {
		t.Fatalf("queue = %+v, %v", queue, err)
	}
	// Opening a case on the issue's CVE meets it: the case takes the report.
	w.findings.put(domain.ReconstituteFinding("f9", "rel-a", "fl-9", "CVE-2026-0009",
		[]domain.MatchedComponent{{PURL: "pkg:generic/lib@1.0", Name: "lib"}}, domain.StageIdentified, nil, nil, 1))
	got, _, err := w.svc.OpenOnIssue(ctx, "bare", "bob", "", "key:k2")
	if err != nil || got.IssueID != "bare" || got.Issue.Key != "CVE-2026-0009" || got.Owner != "bob" {
		t.Fatalf("OpenOnIssue = %+v, %v", got, err)
	}
	if e, ok := reportExposure(got); !ok || e.ReleaseID != "rel-b" {
		t.Errorf("the case took the report: %+v", got.Workstreams)
	}
	if q, _ := w.svc.CaseRequired(ctx); len(q) != 0 {
		t.Errorf("queue after the case = %+v", q)
	}
	// Opening again: the issue has a case and nothing waits.
	if _, _, err := w.svc.OpenOnIssue(ctx, "bare", "", "", "key:k2"); !errors.Is(err, app.ErrCaseExists) {
		t.Errorf("a second opening: %v", err)
	}
}

// An obligation that was not met because the case write failed is met by "open the case" on
// the issue: the case that exists takes the waiting report.
func TestReport_OpenOnIssueTakesWaitingReports(t *testing.T) {
	w := newReportWorld(t)
	ctx := context.Background()
	opened := w.open(t)
	w.store.saveErr = errCaseDB
	if _, err := w.svc.FileReport(ctx, app.FileReportInput{Report: report("p1", "rel-c", ""), Issue: string(opened.IssueID), Reason: "r", Actor: "key:k1"}); !errors.Is(err, errCaseDB) {
		t.Fatalf("a failed case write: %v", err)
	}
	w.store.saveErr = nil
	if openRequired(w.reports) != 1 {
		t.Fatal("the obligation stays when the case was not written")
	}
	got, _, err := w.svc.OpenOnIssue(ctx, opened.IssueID, "", "", "key:k2")
	if _, ok := reportExposure(got); err != nil || !ok || openRequired(w.reports) != 0 {
		t.Fatalf("taken up: %+v, %v", got.Workstreams, err)
	}
	// A closed case is reopened with the person's note.
	c := w.store.byID[opened.ID]
	c.State = domain.CaseClosed
	w.store.byID[opened.ID] = c
	w.store.saveErr = errCaseDB
	_, _ = w.svc.FileReport(ctx, app.FileReportInput{Report: report("", "", ""), Issue: string(opened.IssueID), Reason: "r", Actor: "key:k1"})
	w.store.saveErr = nil
	got, _, err = w.svc.OpenOnIssue(ctx, opened.IssueID, "", "a customer called", "key:k2")
	if err != nil || got.State != domain.CaseInvestigation {
		t.Fatalf("reopened: %+v, %v", got, err)
	}
	for _, e := range got.History {
		if e.Kind == domain.CaseEventReopened && !strings.HasPrefix(e.Note, "a customer called (new report ") {
			t.Errorf("reopen note = %q", e.Note)
		}
	}
}

// A new report on an issue founded by a report that never got its case: opening the case reads
// the report's title as what prompted it, and reads no CVE.
func TestReport_OpenOnReportIssue(t *testing.T) {
	w := newReportWorld(t)
	ctx := context.Background()
	r, _ := domain.NewReport(domain.Report{ID: "r0", Title: "a crash nobody opened", Body: "b", FiledBy: "key:k1", FiledAt: fixedClock{}.Now()})
	issue, _ := domain.NewIssueFromReport("i0", r)
	w.issues.put(issue)
	got, _, err := w.svc.OpenOnIssue(ctx, "i0", "", "", "key:k2")
	if err != nil || got.Issue.Kind != domain.IssueKindReport || got.Opening.Note != "a crash nobody opened" {
		t.Fatalf("OpenOnIssue = %+v, %v", got, err)
	}
}

func TestReport_Refusals(t *testing.T) {
	ctx := context.Background()
	bare := newCaseWorld(t)
	if _, err := bare.svc.FileReport(ctx, app.FileReportInput{}); err == nil {
		t.Error("FileReport with no intake")
	}
	if _, err := bare.svc.Duplicates(ctx, app.ReportDraft{}); err == nil {
		t.Error("Duplicates with no intake")
	}
	if _, _, err := bare.svc.OpenOnIssue(ctx, "x", "", "", "a"); err == nil {
		t.Error("OpenOnIssue with no intake")
	}
	if _, err := bare.svc.GetReport(ctx, "x"); err == nil {
		t.Error("GetReport with no intake")
	}
	if _, err := bare.svc.CaseRequired(ctx); err == nil {
		t.Error("CaseRequired with no intake")
	}
	bare.svc.WithReports(newMemReports(bare.store, nil))
	if _, err := bare.svc.CaseRequired(ctx); err == nil {
		t.Error("CaseRequired with no issues")
	}

	w := newReportWorld(t)
	opened := w.open(t)
	w.issues.put(issueOn(t, "other", "CVE-2026-0008"))
	w.issues.merges = append(w.issues.merges, domain.IssueMerge{ID: 1, Survivor: opened.IssueID, Absorbed: "other"})
	for name, tc := range map[string]struct {
		in   app.FileReportInput
		want error
	}{
		"no title":        {app.FileReportInput{Report: domain.Report{Body: "b"}, Issue: "new", Actor: "a"}, domain.ErrReportInvalid},
		"no decision":     {app.FileReportInput{Report: report("", "", ""), Actor: "a"}, domain.ErrReportInvalid},
		"unknown issue":   {app.FileReportInput{Report: report("", "", ""), Issue: "nope", Reason: "r", Actor: "a"}, app.ErrIssueNotFound},
		"absorbed issue":  {app.FileReportInput{Report: report("", "", ""), Issue: "other", Reason: "r", Actor: "a"}, app.ErrIssueAbsorbed},
		"no reason":       {app.FileReportInput{Report: report("", "", ""), Issue: string(opened.IssueID), Actor: "a"}, domain.ErrIssueInvalid},
		"no actor at all": {app.FileReportInput{Report: report("", "", ""), Issue: "new"}, domain.ErrReportInvalid},
	} {
		if _, err := w.svc.FileReport(ctx, tc.in); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
	}
	if _, _, err := w.svc.OpenOnIssue(ctx, "nope", "", "", "a"); !errors.Is(err, app.ErrIssueNotFound) {
		t.Errorf("open on an unknown issue: %v", err)
	}
	w.issues.put(issueOn(t, "absorbed", "CVE-2026-0007"))
	w.issues.put(issueOn(t, "root", "CVE-2026-0006"))
	w.issues.merges = append(w.issues.merges, domain.IssueMerge{ID: 2, Survivor: "root", Absorbed: "absorbed"})
	if _, _, err := w.svc.OpenOnIssue(ctx, "absorbed", "", "", "a"); !errors.Is(err, app.ErrIssueAbsorbed) {
		t.Errorf("open on an absorbed issue: %v", err)
	}
	w.issues.put(domain.Issue{ID: "empty"})
	if _, _, err := w.svc.OpenOnIssue(ctx, "empty", "", "", "a"); !errors.Is(err, domain.ErrCaseIssue) {
		t.Errorf("an issue with no founding identifier: %v", err)
	}
	w.issues.put(issueOn(t, "quiet", "CVE-2026-0005"))
	w.findings.byID, w.findings.order, w.ties.ties = map[domain.FindingID]domain.Finding{}, nil, nil
	if _, _, err := w.svc.OpenOnIssue(ctx, "quiet", "", "", "a"); !errors.Is(err, domain.ErrCaseInvalid) {
		t.Errorf("a CVE tied to nothing with no note: %v", err)
	}
	if _, err := w.svc.GetReport(ctx, "nope"); !errors.Is(err, app.ErrReportNotFound) {
		t.Errorf("unknown report: %v", err)
	}
}

func TestReport_StoreFailures(t *testing.T) {
	ctx := context.Background()
	fresh := func() (*reportWorld, domain.Case) {
		w := newReportWorld(t)
		return w, w.open(t)
	}
	fileTo := func(w *reportWorld, issue domain.IssueID) error {
		_, err := w.svc.FileReport(ctx, app.FileReportInput{Report: report("p1", "rel-c", ""), Issue: string(issue), Reason: "r", Actor: "key:k1"})
		return err
	}
	for _, op := range []string{"file", "caseOf", "open", "get", "meet"} {
		w, c := fresh()
		w.reports.fail[op] = errReportDB
		if err := fileTo(w, c.IssueID); !errors.Is(err, errReportDB) {
			t.Errorf("%s: %v", op, err)
		}
	}
	for _, op := range []string{"get", "survivor", "family"} {
		w, c := fresh()
		w.issues.fail[op] = errIssueDB
		if err := fileTo(w, c.IssueID); !errors.Is(err, errIssueDB) {
			t.Errorf("issues %s: %v", op, err)
		}
	}
	// A report of an obligation that is gone.
	w, c := fresh()
	w.store.saveErr = errCaseDB
	_ = fileTo(w, c.IssueID)
	w.store.saveErr = nil
	for id := range w.reports.reports {
		w.reports.drop = id
	}
	if _, _, err := w.svc.OpenOnIssue(ctx, c.IssueID, "", "", "key:k2"); err == nil || !strings.Contains(err.Error(), "is gone") {
		t.Errorf("a lost report: %v", err)
	}
	// The Registry failing, at filing and at taking up.
	w, c = fresh()
	w.estate.err = errCaseDB
	if err := fileTo(w, c.IssueID); !errors.Is(err, errCaseDB) {
		t.Errorf("registry at filing: %v", err)
	}
	w, c = fresh()
	w.store.saveErr = errCaseDB
	_ = fileTo(w, c.IssueID)
	w.store.saveErr, w.estate.err = nil, errCaseDB
	if _, _, err := w.svc.OpenOnIssue(ctx, c.IssueID, "", "", "key:k2"); !errors.Is(err, errCaseDB) {
		t.Errorf("registry at take-up: %v", err)
	}
	// No actor: attaching to an open case refuses; reopening a closed one refuses.
	w, c = fresh()
	if _, err := w.svc.FileReport(ctx, app.FileReportInput{Report: domain.Report{Title: "t", Body: "b"}, Issue: string(c.IssueID), Reason: "r", Actor: " "}); err == nil {
		t.Error("no actor")
	}
	// No actor at take-up: an open case refuses the report, a closed one refuses to reopen.
	w, c = fresh()
	w.store.saveErr = errCaseDB
	_ = fileTo(w, c.IssueID)
	w.store.saveErr = nil
	if _, _, err := w.svc.OpenOnIssue(ctx, c.IssueID, "", "", " "); !errors.Is(err, domain.ErrCaseInvalid) {
		t.Errorf("attach with no actor: %v", err)
	}
	closedCase := w.store.byID[c.ID]
	closedCase.State = domain.CaseClosed
	w.store.byID[c.ID] = closedCase
	if _, _, err := w.svc.OpenOnIssue(ctx, c.IssueID, "", "", " "); !errors.Is(err, domain.ErrCaseInvalid) {
		t.Errorf("reopen with no actor: %v", err)
	}
	// Reopening for a report reads the sources, and a failed read is said.
	w, c = fresh()
	closed := w.store.byID[c.ID]
	closed.State = domain.CaseClosed
	w.store.byID[c.ID] = closed
	w.findings.byCVEErr = errCaseDB
	if err := fileTo(w, c.IssueID); !errors.Is(err, errCaseDB) {
		t.Errorf("read at reopening: %v", err)
	}
	// OpenOnIssue's own reads.
	for _, op := range []string{"caseOf", "open"} {
		w, c := fresh()
		w.store.saveErr = errCaseDB
		_ = fileTo(w, c.IssueID)
		w.store.saveErr = nil
		w.reports.fail[op] = errReportDB
		if _, _, err := w.svc.OpenOnIssue(ctx, c.IssueID, "", "", "key:k2"); !errors.Is(err, errReportDB) {
			t.Errorf("OpenOnIssue %s: %v", op, err)
		}
	}
	for _, op := range []string{"get", "family", "survivor"} {
		w, c := fresh()
		if op == "survivor" {
			w.issues.put(issueOn(t, "new-one", "CVE-2026-0005"))
			c.IssueID = "new-one"
		}
		w.issues.fail[op] = errIssueDB
		if _, _, err := w.svc.OpenOnIssue(ctx, c.IssueID, "", "", "key:k2"); !errors.Is(err, errIssueDB) {
			t.Errorf("OpenOnIssue issues %s: %v", op, err)
		}
	}
	// OpenOnIssue: the read and the write of a new case.
	w = newReportWorld(t)
	w.issues.put(issueOn(t, "fresh", caseCVE))
	w.findings.byCVEErr = errCaseDB
	if _, _, err := w.svc.OpenOnIssue(ctx, "fresh", "", "", "key:k2"); !errors.Is(err, errCaseDB) {
		t.Errorf("OpenOnIssue read: %v", err)
	}
	w.findings.byCVEErr = nil
	w.store.saveErr = errCaseDB
	if _, _, err := w.svc.OpenOnIssue(ctx, "fresh", "", "", "key:k2"); !errors.Is(err, errCaseDB) {
		t.Errorf("OpenOnIssue write: %v", err)
	}
	// GetReport and the queue.
	w = newReportWorld(t)
	w.reports.fail["get"] = errReportDB
	if _, err := w.svc.GetReport(ctx, "r"); !errors.Is(err, errReportDB) {
		t.Errorf("GetReport: %v", err)
	}
	w.reports.fail["queue"] = errReportDB
	if _, err := w.svc.CaseRequired(ctx); !errors.Is(err, errReportDB) {
		t.Errorf("queue: %v", err)
	}
}

func TestReport_Get(t *testing.T) {
	w := newReportWorld(t)
	res := w.file(t, app.FileReportInput{Report: report("p1", "", "lib"), Issue: "new"})
	got, err := w.svc.GetReport(context.Background(), res.Report.ID)
	if err != nil || got.Report.Title != "lib crashes" || got.Effect != app.ReportNewCase || len(got.Unplaced) != 1 || got.IssueID != res.IssueID {
		t.Fatalf("GetReport = %+v, %v", got, err)
	}
	if res.Case.Workstreams[0].ProductName != "first" {
		t.Errorf("the product's name is the Registry's: %+v", res.Case.Workstreams)
	}
	res = w.file(t, app.FileReportInput{Report: report("p9", "", ""), Issue: "new"})
	if res.Case.Workstreams[0].ProductName != "" {
		t.Errorf("a product the Registry has no release of has no name: %+v", res.Case.Workstreams)
	}
	// With no Registry, a named release stays on the report.
	w.svc.WithEstate(nil)
	res = w.file(t, app.FileReportInput{Report: report("", "rel-a", ""), Issue: "new"})
	if len(res.Unplaced) != 1 {
		t.Errorf("no registry: %+v", res.Unplaced)
	}
}

func TestReport_Duplicates(t *testing.T) {
	w := newReportWorld(t)
	ctx := context.Background()
	if got, err := w.svc.Duplicates(ctx, app.ReportDraft{Product: " "}); err != nil || len(got) != 0 || w.reports.asked != nil {
		t.Fatalf("nothing named: %+v, %v", got, err)
	}
	w.reports.dups = []app.DuplicateRow{
		{IssueID: "i1", Label: "an earlier report", Why: "earlier report"},
		{IssueID: "i2", CaseID: "c2", CaseState: domain.CaseIntake, Label: "CVE-2026-0002", Why: "product"},
		{IssueID: "i1", CaseID: "c1", CaseState: domain.CaseClosed, Label: "CVE-2026-0001", Why: "release"},
		{IssueID: "i1", CaseID: "c1", CaseState: domain.CaseClosed, Label: "CVE-2026-0001", Why: "release"},
	}
	got, err := w.svc.Duplicates(ctx, app.ReportDraft{Product: " p1 ", Release: "rel-a", Component: "lib"})
	if err != nil || len(got) != 2 || strings.Join(w.reports.asked, ",") != "p1,rel-a,lib" {
		t.Fatalf("duplicates = %+v, %v", got, err)
	}
	if d := got[0]; d.IssueID != "i1" || d.CaseID != "c1" || d.CaseState != domain.CaseClosed || d.Label != "an earlier report" ||
		strings.Join(d.Why, ",") != "earlier report,release" {
		t.Errorf("first = %+v", d)
	}
	w.reports.fail["dups"] = errReportDB
	if _, err := w.svc.Duplicates(ctx, app.ReportDraft{Product: "p1"}); !errors.Is(err, errReportDB) {
		t.Errorf("store: %v", err)
	}
}

func TestReport_Outcome(t *testing.T) {
	w := newReportWorld(t)
	ctx := context.Background()
	res := w.file(t, app.FileReportInput{Report: report("p1", "rel-a", "lib"), Issue: "new"})
	e, _ := reportExposure(*res.Case)
	got, err := w.svc.ReportOutcome(ctx, res.Case.ID, domain.ReportOutcomeInput{
		Ref: e.Ref, Outcome: domain.OutcomeCorrected, Reason: "it was rel-b", ReleaseID: "rel-b", Component: "lib", IdentitySource: "sbom", Actor: "key:k2",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Workstreams) != 2 || got.Workstreams[1].ProductID != "p2" || got.Workstreams[1].ProductName != "second" {
		t.Fatalf("corrected into the release's product: %+v", got.Workstreams)
	}
	if _, err := w.svc.ReportOutcome(ctx, res.Case.ID, domain.ReportOutcomeInput{
		Ref: e.Ref + "x", Outcome: domain.OutcomeCorrected, Reason: "r", ReleaseID: "rel-x", IdentitySource: "s", Actor: "key:k2",
	}); !errors.Is(err, domain.ErrCaseInvalid) {
		t.Errorf("an unknown release: %v", err)
	}
	w.estate.err = errCaseDB
	if _, err := w.svc.ReportOutcome(ctx, res.Case.ID, domain.ReportOutcomeInput{
		Ref: e.Ref, Outcome: domain.OutcomeCorrected, Reason: "r", ReleaseID: "rel-b", IdentitySource: "s", Actor: "key:k2",
	}); !errors.Is(err, errCaseDB) {
		t.Errorf("registry: %v", err)
	}
	// A disproval needs no Registry.
	w.estate.err = nil
	res = w.file(t, app.FileReportInput{Report: report("p1", "", ""), Issue: "new"})
	if _, err := w.svc.ReportOutcome(ctx, res.Case.ID, domain.ReportOutcomeInput{Ref: "none", Outcome: domain.OutcomeDisproved, Reason: "r", Actor: "key:k2"}); !errors.Is(err, domain.ErrCaseInvalid) {
		t.Errorf("no such exposure: %v", err)
	}
}
