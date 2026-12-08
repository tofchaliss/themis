package http_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	govhttp "github.com/themis-project/themis/internal/governance/adapters/http"
	"github.com/themis-project/themis/internal/governance/app"
	"github.com/themis-project/themis/internal/governance/domain"
	"github.com/themis-project/themis/internal/platform/auth"
)

// memReportStore is the report store in memory, over the fixture's case and issue stores: the
// case of an issue is found up the merges, as the real store does.
type memReportStore struct {
	cases    *memCaseStore
	issues   *memIssueStore
	reports  map[domain.ReportID]app.StoredReport
	required []domain.CaseRequired
	dups     []app.DuplicateRow
	err      error // every read and the filing
	meetErr  error // only meeting an obligation
}

func (m *memReportStore) FileReport(_ context.Context, f app.ReportFiling) (int64, error) {
	if m.err != nil {
		return 0, m.err
	}
	if f.NewIssue != nil {
		m.issues.issues[f.NewIssue.ID] = *f.NewIssue
	} else if _, err := m.issues.AddIdentifier(context.Background(), f.IssueID, f.Join); err != nil {
		return 0, err
	}
	m.reports[f.Report.ID] = app.StoredReport{Report: f.Report, Unplaced: f.Unplaced, IssueID: f.IssueID, Effect: f.Effect}
	id := int64(len(m.required) + 1)
	m.required = append(m.required, domain.CaseRequired{ID: id, IssueID: f.IssueID, ReportID: f.Report.ID, RaisedBy: f.Report.FiledBy, RaisedAt: f.Report.FiledAt})
	return id, nil
}

func (m *memReportStore) GetReport(_ context.Context, id domain.ReportID) (app.StoredReport, bool, error) {
	r, ok := m.reports[id]
	return r, ok, m.err
}

func (m *memReportStore) ReportDuplicates(context.Context, string, string, string) ([]app.DuplicateRow, error) {
	return m.dups, m.err
}

func (m *memReportStore) CaseOfIssue(ctx context.Context, id domain.IssueID) (domain.Case, bool, error) {
	for range 10 {
		for _, cid := range m.cases.order {
			if c := m.cases.byID[cid]; c.IssueID == id {
				return c, true, m.err
			}
		}
		up, ok, _ := m.issues.IssueSurvivor(ctx, id)
		if !ok {
			break
		}
		id = up
	}
	return domain.Case{}, false, m.err
}

func (m *memReportStore) OpenCaseRequired(_ context.Context, issues []domain.IssueID) ([]domain.CaseRequired, error) {
	var out []domain.CaseRequired
	for _, r := range m.required {
		for _, id := range issues {
			if r.Open() && r.IssueID == id {
				out = append(out, r)
			}
		}
	}
	return out, m.err
}

func (m *memReportStore) MeetCaseRequired(_ context.Context, ids []int64, c domain.CaseID, by string, at time.Time) error {
	if m.meetErr != nil {
		return m.meetErr
	}
	for _, id := range ids {
		r := &m.required[id-1]
		r.MetBy, r.MetAt, r.MetCase = by, at, c
	}
	return nil
}

func (m *memReportStore) CaseRequiredQueue(context.Context) ([]app.CaseRequiredItem, error) {
	var out []app.CaseRequiredItem
	for _, r := range m.required {
		if r.Open() {
			out = append(out, app.CaseRequiredItem{CaseRequired: r, Title: m.reports[r.ReportID].Report.Title})
		}
	}
	return out, m.err
}

// reportFixture serves the cases, the issues and report intake over one set of stores.
type reportFixture struct {
	*issueFixture
	reports *memReportStore
}

func newReportFixture() *reportFixture {
	fx := newIssueFixture()
	return &reportFixture{issueFixture: fx, reports: &memReportStore{
		cases: fx.store, issues: fx.issues, reports: map[domain.ReportID]app.StoredReport{}}}
}

// serve wires report intake when reports is true; wired false leaves the case service out.
func (f *reportFixture) serve(t *testing.T, scopes []string, wired, reports bool) *httptest.Server {
	t.Helper()
	repo := newRepo()
	h := govhttp.NewHandler(app.NewFindingService(repo, &seqIDs{}, fixedClock{}), app.NewReadService(repo, fakeProjection{}, nil, 0))
	if wired {
		estate := caseEstate{"rel-a": {ID: "p1", Name: "first"}, "rel-b": {ID: "p2", Name: "second"}}
		cases := app.NewCaseService(f.store, f.findings, &seqIDs{}, fixedClock{}).WithEstate(estate).WithIssues(f.issues)
		if reports {
			cases = cases.WithReports(f.reports)
		}
		h = h.WithCases(cases)
	}
	router := h.Router()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if scopes != nil {
			r = r.WithContext(auth.WithPrincipal(r.Context(), auth.Principal{KeyID: "k-1", Name: "ci-key", Scopes: scopes}))
		}
		router.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv
}

type reportFiledDTO struct {
	Report struct {
		ID       string   `json:"id"`
		IssueID  string   `json:"issue_id"`
		Effect   string   `json:"effect"`
		Unplaced []string `json:"unplaced"`
		Reporter *string  `json:"reporter"`
	} `json:"report"`
	Case *struct {
		ID          string `json:"id"`
		State       string `json:"state"`
		Workstreams []struct {
			ProductID string `json:"product_id"`
			Exposures []struct {
				Ref      *string `json:"ref"`
				ReportID *string `json:"report_id"`
				Evidence string  `json:"evidence"`
				Outcome  *string `json:"outcome"`
			} `json:"exposures"`
		} `json:"workstreams"`
	} `json:"case"`
}

func file(t *testing.T, url string, body map[string]any, want int) reportFiledDTO {
	t.Helper()
	s, b := call(t, http.MethodPost, url+"/psirt/reports", body)
	if s != want {
		t.Fatalf("file %v = %d, want %d: %s", body, s, want, b)
	}
	var out reportFiledDTO
	_ = json.Unmarshal(b, &out)
	return out
}

// EDR-PSIRT-02 D15 (step I9 part 2): a report filed as new opens its own case; a second one
// filed onto that issue joins the case; a report filed onto an issue with no case waits in the
// queue until a person opens the case; an outcome is recorded on a report exposure.
func TestPSIRTReports_API(t *testing.T) {
	fx := newReportFixture()
	srv := fx.serve(t, []string{auth.ScopeAdmin}, true, true)

	first := file(t, srv.URL, map[string]any{"title": "crash on upload", "body": "steps", "reporter": "customer-1",
		"issue": "new", "release_id": "rel-a", "component": "lib", "received_at": "2026-12-01T10:00:00Z"}, http.StatusCreated)
	if first.Report.Effect != "new_case" || first.Case == nil || first.Case.ID != first.Report.IssueID ||
		first.Report.Reporter == nil || len(first.Report.Unplaced) != 0 {
		t.Fatalf("first = %+v", first)
	}
	exp := first.Case.Workstreams[0].Exposures[0]
	if first.Case.Workstreams[0].ProductID != "p1" || exp.Ref == nil || exp.ReportID == nil || *exp.ReportID != first.Report.ID ||
		exp.Evidence != "report" || exp.Outcome != nil {
		t.Fatalf("first case = %+v", first.Case)
	}

	// The report reads back; an unknown one is 404.
	if s, b := call(t, http.MethodGet, srv.URL+"/psirt/reports/"+first.Report.ID, nil); s != http.StatusOK ||
		!strings.Contains(string(b), `"effect":"new_case"`) || !strings.Contains(string(b), `"received_at"`) {
		t.Fatalf("get = %d %s", s, b)
	}
	if s, _ := call(t, http.MethodGet, srv.URL+"/psirt/reports/nope", nil); s != http.StatusNotFound {
		t.Fatalf("unknown report = %d", s)
	}

	// A second report onto the issue joins its open case; what cannot be placed stays verbatim.
	second := file(t, srv.URL, map[string]any{"title": "same crash", "body": "b", "issue": first.Report.IssueID,
		"reason": "same stack", "component": "lib"}, http.StatusCreated)
	if second.Report.Effect != "attached" || second.Case == nil || second.Case.ID != first.Case.ID ||
		len(second.Report.Unplaced) != 1 {
		t.Fatalf("second = %+v", second)
	}

	// The possible duplicates group by issue; nothing named is an empty list.
	fx.reports.dups = []app.DuplicateRow{
		{IssueID: "i-x", CaseID: "i-x", CaseState: domain.CaseIntake, Label: "crash", Why: "release"},
		{IssueID: "i-x", Why: "component"},
		{IssueID: "i-y", Label: "older", Why: "earlier report"},
	}
	s, b := call(t, http.MethodGet, srv.URL+"/psirt/reports/duplicates?release_id=rel-a&component=lib", nil)
	var dups []struct {
		IssueID string   `json:"issue_id"`
		CaseID  *string  `json:"case_id"`
		Why     []string `json:"why"`
	}
	_ = json.Unmarshal(b, &dups)
	if s != http.StatusOK || len(dups) != 2 || dups[0].IssueID != "i-x" || len(dups[0].Why) != 2 || dups[1].CaseID != nil {
		t.Fatalf("dups = %d %s", s, b)
	}
	if s, b := call(t, http.MethodGet, srv.URL+"/psirt/reports/duplicates", nil); s != http.StatusOK || string(b) != "[]\n" && string(b) != "[]" {
		t.Fatalf("empty dups = %d %q", s, b)
	}

	// An issue with no case: the report waits in the queue until a person opens the case.
	free, err := domain.NewIssueFromCVE("iss-free", "CVE-2026-0009", "seed", fixedClock{}.Now())
	if err != nil {
		t.Fatal(err)
	}
	fx.issues.issues[free.ID] = free
	waiting := file(t, srv.URL, map[string]any{"title": "seen in the field", "body": "b", "issue": "iss-free", "reason": "r"}, http.StatusCreated)
	if waiting.Report.Effect != "case_required" || waiting.Case != nil {
		t.Fatalf("waiting = %+v", waiting)
	}
	s, b = call(t, http.MethodGet, srv.URL+"/psirt/case-required", nil)
	if s != http.StatusOK || !strings.Contains(string(b), `"issue_id":"iss-free"`) || !strings.Contains(string(b), "seen in the field") {
		t.Fatalf("queue = %d %s", s, b)
	}
	s, b = call(t, http.MethodPost, srv.URL+"/psirt/issues/iss-free/case", map[string]any{"owner": "o-1", "note": "n"})
	if s != http.StatusCreated || !strings.Contains(string(b), `"kind":"report_attached"`) || !strings.Contains(string(b), `"to":"`+waiting.Report.ID+`"`) {
		t.Fatalf("open on issue = %d %s", s, b)
	}
	if s, b := call(t, http.MethodGet, srv.URL+"/psirt/case-required", nil); s != http.StatusOK || string(b) != "[]\n" && string(b) != "[]" {
		t.Fatalf("queue after = %d %s", s, b)
	}
	// Opening again, with nothing waiting, is the case that exists.
	s, b = call(t, http.MethodPost, srv.URL+"/psirt/issues/iss-free/case", map[string]any{})
	if s != http.StatusConflict || !strings.Contains(string(b), `"case_id"`) {
		t.Fatalf("open again = %d %s", s, b)
	}
	if s, _ := call(t, http.MethodPost, srv.URL+"/psirt/issues/nope/case", map[string]any{}); s != http.StatusNotFound {
		t.Fatalf("open on unknown = %d", s)
	}

	// Outcomes: a correction is placed through the Registry; a disproof needs a reason.
	ref := *exp.Ref
	outcome := func(r string, body map[string]any) (int, []byte) {
		return call(t, http.MethodPost, srv.URL+"/psirt/cases/"+first.Case.ID+"/report-exposures/"+r+"/outcome", body)
	}
	if s, b := outcome(ref, map[string]any{"outcome": "corrected", "reason": "wrong release", "release_id": "nope"}); s != http.StatusBadRequest {
		t.Fatalf("corrected to an unknown release = %d %s", s, b)
	}
	if s, b := outcome(ref, map[string]any{"outcome": "disproved", "reason": ""}); s != http.StatusBadRequest {
		t.Fatalf("disproved without reason = %d %s", s, b)
	}
	if s, b := outcome("x.9", map[string]any{"outcome": "disproved", "reason": "r"}); s != http.StatusNotFound && s != http.StatusBadRequest {
		t.Fatalf("unknown ref = %d %s", s, b)
	}
	s, b = outcome(ref, map[string]any{"outcome": "corrected", "reason": "wrong release", "release_id": "rel-b",
		"component": "lib", "identity_source": "customer ticket"})
	if s != http.StatusOK || !strings.Contains(string(b), `"outcome":"corrected"`) || !strings.Contains(string(b), `"replaced_by"`) ||
		!strings.Contains(string(b), `"identity_source":"customer ticket"`) {
		t.Fatalf("corrected = %d %s", s, b)
	}
}

func TestPSIRTReports_Refusals(t *testing.T) {
	fx := newReportFixture()
	srv := fx.serve(t, []string{auth.ScopeAdmin}, true, true)

	file(t, srv.URL, map[string]any{"title": "t", "body": "b", "issue": ""}, http.StatusBadRequest)
	file(t, srv.URL, map[string]any{"title": " ", "body": "b", "issue": "new"}, http.StatusBadRequest)
	file(t, srv.URL, map[string]any{"title": "t", "body": "b", "issue": "nope"}, http.StatusNotFound)

	// An issue absorbed by a merge takes no report: the survivor does.
	for _, id := range []domain.IssueID{"iss-a", "iss-b"} {
		i, err := domain.NewIssueFromCVE(id, "CVE-2026-00"+map[domain.IssueID]string{"iss-a": "21", "iss-b": "22"}[id], "seed", fixedClock{}.Now())
		if err != nil {
			t.Fatal(err)
		}
		fx.issues.issues[id] = i
	}
	fx.issues.merges = append(fx.issues.merges, domain.IssueMerge{ID: 1, Survivor: "iss-a", Absorbed: "iss-b", By: "x", At: fixedClock{}.Now()})
	file(t, srv.URL, map[string]any{"title": "t", "body": "b", "issue": "iss-b", "reason": "r"}, http.StatusConflict)
	if s, b := call(t, http.MethodPost, srv.URL+"/psirt/issues/iss-b/case", map[string]any{}); s != http.StatusConflict {
		t.Fatalf("open on absorbed = %d %s", s, b)
	}

	// The report is filed but its case could not be written: the answer names the issue.
	fx.reports.meetErr = errors.New("db down")
	s, b := call(t, http.MethodPost, srv.URL+"/psirt/reports", map[string]any{"title": "t", "body": "b", "issue": "new"})
	if s != http.StatusInternalServerError || !strings.Contains(string(b), "the report is filed (issue") {
		t.Fatalf("filed, case failed = %d %s", s, b)
	}
	fx.reports.meetErr = nil

	// The store is down: every route is 500.
	fx.reports.err = errors.New("db down")
	for _, path := range []string{"/psirt/reports/x", "/psirt/case-required", "/psirt/reports/duplicates?component=lib"} {
		if s, _ := call(t, http.MethodGet, srv.URL+path, nil); s != http.StatusInternalServerError {
			t.Errorf("store down %s = %d, want 500", path, s)
		}
	}
	file(t, srv.URL, map[string]any{"title": "t", "body": "b", "issue": "new"}, http.StatusInternalServerError)
	if s, _ := call(t, http.MethodPost, srv.URL+"/psirt/issues/iss-a/case", map[string]any{}); s != http.StatusInternalServerError {
		t.Errorf("store down open on issue = %d", s)
	}
}

func TestPSIRTReports_Gates(t *testing.T) {
	fx := newReportFixture()
	admin := fx.serve(t, []string{auth.ScopeAdmin}, true, true)
	filed := file(t, admin.URL, map[string]any{"title": "t", "body": "b", "issue": "new", "release_id": "rel-a"}, http.StatusCreated)
	ref := *filed.Case.Workstreams[0].Exposures[0].Ref
	writes := []struct {
		url  string
		body any
	}{
		{"/psirt/reports", map[string]any{"title": "t", "body": "b", "issue": "new"}},
		{"/psirt/issues/" + filed.Report.IssueID + "/case", map[string]any{}},
		{"/psirt/cases/" + filed.Case.ID + "/report-exposures/" + ref + "/outcome", map[string]any{"outcome": "disproved", "reason": "r"}},
	}
	reads := []string{"/psirt/reports/" + filed.Report.ID, "/psirt/case-required", "/psirt/reports/duplicates?component=lib"}

	reader := fx.serve(t, []string{auth.ScopeRead}, true, true)
	authOff := fx.serve(t, nil, true, true)
	bare := fx.serve(t, []string{auth.ScopeAdmin}, false, false)
	noReports := fx.serve(t, []string{auth.ScopeAdmin}, true, false)
	for _, w := range writes {
		if s, _ := call(t, http.MethodPost, reader.URL+w.url, w.body); s != http.StatusForbidden {
			t.Errorf("read key %s = %d, want 403", w.url, s)
		}
		if s, _ := call(t, http.MethodPost, authOff.URL+w.url, w.body); s != http.StatusBadRequest {
			t.Errorf("no actor %s = %d, want 400", w.url, s)
		}
		if s, _ := call(t, http.MethodPost, bare.URL+w.url, w.body); s != http.StatusServiceUnavailable {
			t.Errorf("not wired %s = %d, want 503", w.url, s)
		}
		if s, _ := call(t, http.MethodPost, admin.URL+w.url, "{"); s != http.StatusBadRequest {
			t.Errorf("bad body %s = %d, want 400", w.url, s)
		}
	}
	for _, w := range writes[:2] {
		if s, _ := call(t, http.MethodPost, noReports.URL+w.url, w.body); s != http.StatusServiceUnavailable {
			t.Errorf("reports not wired %s = %d, want 503", w.url, s)
		}
	}
	for _, path := range reads {
		if s, _ := call(t, http.MethodGet, reader.URL+path, nil); s != http.StatusOK {
			t.Errorf("read key %s = %d, want 200", path, s)
		}
		if s, _ := call(t, http.MethodGet, bare.URL+path, nil); s != http.StatusServiceUnavailable {
			t.Errorf("not wired %s = %d, want 503", path, s)
		}
		if s, _ := call(t, http.MethodGet, noReports.URL+path, nil); s != http.StatusServiceUnavailable {
			t.Errorf("reports not wired %s = %d, want 503", path, s)
		}
	}
	// With auth off, the declared actor files the report (a fresh node: its ids start again).
	fresh := newReportFixture().serve(t, nil, true, true)
	if s, b := call(t, http.MethodPost, fresh.URL+"/psirt/reports",
		map[string]any{"title": "t", "body": "b", "issue": "new", "actor_id": "dev-1"}); s != http.StatusCreated ||
		!strings.Contains(string(b), `"filed_by":"dev:dev-1"`) {
		t.Fatalf("auth off file = %d %s", s, b)
	}
}
