package http

import (
	"errors"
	"net/http"

	"github.com/themis-project/themis/internal/governance/adapters/http/gen"
	"github.com/themis-project/themis/internal/governance/app"
	"github.com/themis-project/themis/internal/governance/domain"
)

// Customer report intake (EDR-PSIRT-02 D15, F3; step I9 part 2). Reads need any key; filing a
// report, opening the case of an issue and an outcome are admin, like every case write.

// writeReportErr maps the report errors on top of the case and issue errors.
func writeReportErr(w http.ResponseWriter, title string, err error) {
	switch {
	case errors.Is(err, app.ErrReportsUnavailable):
		writeProblem(w, http.StatusServiceUnavailable, title, err.Error())
	case errors.Is(err, app.ErrReportNotFound), errors.Is(err, app.ErrIssueNotFound):
		writeProblem(w, http.StatusNotFound, title, err.Error())
	case errors.Is(err, domain.ErrReportInvalid), errors.Is(err, domain.ErrIssueInvalid):
		writeProblem(w, http.StatusBadRequest, title, err.Error())
	case errors.Is(err, app.ErrIssueAbsorbed), errors.Is(err, app.ErrIdentifierTaken), errors.Is(err, domain.ErrIdentifierHeld):
		writeProblem(w, http.StatusConflict, title, err.Error())
	default:
		writeCaseErr(w, title, err)
	}
}

// GetPSIRTReportDuplicates handles GET /psirt/reports/duplicates.
func (h *Handler) GetPSIRTReportDuplicates(w http.ResponseWriter, r *http.Request, params gen.GetPSIRTReportDuplicatesParams) {
	if !h.casesReady(w) {
		return
	}
	list, err := h.cases.Duplicates(r.Context(), app.ReportDraft{
		Product: derefStr(params.ProductId), Release: derefStr(params.ReleaseId), Component: derefStr(params.Component)})
	if err != nil {
		writeReportErr(w, "cannot read the possible duplicates", err)
		return
	}
	out := make([]gen.PSIRTReportDuplicate, 0, len(list))
	for _, d := range list {
		why := make([]gen.PSIRTReportDuplicateWhy, 0, len(d.Why))
		for _, x := range d.Why {
			why = append(why, gen.PSIRTReportDuplicateWhy(x))
		}
		out = append(out, gen.PSIRTReportDuplicate{
			IssueId: string(d.IssueID), CaseId: optStr(string(d.CaseID)), CaseState: optStr(string(d.CaseState)), Label: d.Label, Why: why})
	}
	writeJSON(w, http.StatusOK, out)
}

// FilePSIRTReport handles POST /psirt/reports.
func (h *Handler) FilePSIRTReport(w http.ResponseWriter, r *http.Request) {
	var body gen.PSIRTReportInput
	if !decode(w, r, &body) {
		return
	}
	actor, ok := h.caseWrite(w, r, body.ActorId)
	if !ok {
		return
	}
	report := domain.Report{
		Title: body.Title, Body: body.Body, Reporter: derefStr(body.Reporter),
		NamedProduct: derefStr(body.ProductId), NamedRelease: derefStr(body.ReleaseId), NamedComponent: derefStr(body.Component),
	}
	if body.ReceivedAt != nil {
		report.ReceivedAt = *body.ReceivedAt
	}
	res, err := h.cases.FileReport(r.Context(), app.FileReportInput{
		Report: report, Issue: body.Issue, Reason: derefStr(body.Reason), Owner: derefStr(body.Owner), Actor: actor})
	if err != nil && res.Report.ID == "" {
		writeReportErr(w, "cannot file the report", err)
		return
	}
	if err != nil {
		// The report is filed and its obligation stands; only the case write failed. The
		// person opens the case of the issue to give it the report.
		writeReportErr(w, "the report is filed (issue "+string(res.IssueID)+"), but its case could not be written; open the case of the issue", err)
		return
	}
	out := gen.PSIRTReportFiled{Report: toReport(app.StoredReport{Report: res.Report, Unplaced: res.Unplaced, IssueID: res.IssueID, Effect: res.Effect})}
	if res.Case != nil {
		c := toCaseView(*res.Case)
		out.Case = &c
	}
	writeJSON(w, http.StatusCreated, out)
}

// GetPSIRTReport handles GET /psirt/reports/{reportId}.
func (h *Handler) GetPSIRTReport(w http.ResponseWriter, r *http.Request, reportID string) {
	if !h.casesReady(w) {
		return
	}
	got, err := h.cases.GetReport(r.Context(), domain.ReportID(reportID))
	if err != nil {
		writeReportErr(w, "cannot read the report", err)
		return
	}
	writeJSON(w, http.StatusOK, toReport(got))
}

// GetPSIRTCaseRequired handles GET /psirt/case-required.
func (h *Handler) GetPSIRTCaseRequired(w http.ResponseWriter, r *http.Request) {
	if !h.casesReady(w) {
		return
	}
	list, err := h.cases.CaseRequired(r.Context())
	if err != nil {
		writeReportErr(w, "cannot read the issues awaiting a case", err)
		return
	}
	out := make([]gen.PSIRTCaseRequired, 0, len(list))
	for _, it := range list {
		out = append(out, gen.PSIRTCaseRequired{
			IssueId: string(it.IssueID), ReportId: string(it.ReportID), Title: it.Title, RaisedBy: it.RaisedBy, RaisedAt: it.RaisedAt})
	}
	writeJSON(w, http.StatusOK, out)
}

// OpenPSIRTCaseOnIssue handles POST /psirt/issues/{issueId}/case.
func (h *Handler) OpenPSIRTCaseOnIssue(w http.ResponseWriter, r *http.Request, issueID gen.SecurityIssueId) {
	var body gen.PSIRTIssueCaseOpen
	if !decode(w, r, &body) {
		return
	}
	actor, ok := h.caseWrite(w, r, body.ActorId)
	if !ok {
		return
	}
	c, src, err := h.cases.OpenOnIssue(r.Context(), domain.IssueID(issueID), derefStr(body.Owner), derefStr(body.Note), actor)
	if errors.Is(err, app.ErrCaseExists) {
		writeJSON(w, http.StatusConflict, gen.PSIRTCaseExists{
			Title: "the issue already has a PSIRT case", Detail: "the issue has a case and no report waits for one",
			CaseId: string(c.ID), State: string(c.State)})
		return
	}
	if err != nil {
		writeReportErr(w, "cannot open the case of the issue", err)
		return
	}
	writeJSON(w, http.StatusCreated, toCaseResult(c, src))
}

// RecordPSIRTReportOutcome handles POST /psirt/cases/{caseId}/report-exposures/{ref}/outcome.
func (h *Handler) RecordPSIRTReportOutcome(w http.ResponseWriter, r *http.Request, caseID gen.PSIRTCaseId, ref string) {
	var body gen.PSIRTReportOutcome
	if !decode(w, r, &body) {
		return
	}
	actor, ok := h.caseWrite(w, r, body.ActorId)
	if !ok {
		return
	}
	c, err := h.cases.ReportOutcome(r.Context(), domain.CaseID(caseID), domain.ReportOutcomeInput{
		Ref: ref, Outcome: domain.ReportOutcome(body.Outcome), Reason: body.Reason, ReleaseID: derefStr(body.ReleaseId),
		Component: derefStr(body.Component), IdentitySource: derefStr(body.IdentitySource), Actor: actor,
	})
	if err != nil {
		writeReportErr(w, "cannot record the outcome", err)
		return
	}
	writeJSON(w, http.StatusOK, toCaseView(c))
}

func toReport(s app.StoredReport) gen.PSIRTReport {
	r := s.Report
	return gen.PSIRTReport{
		Id: string(r.ID), Title: r.Title, Body: r.Body, Reporter: optStr(r.Reporter), ReceivedAt: timeptrIf(r.ReceivedAt),
		ProductId: optStr(r.NamedProduct), ReleaseId: optStr(r.NamedRelease), Component: optStr(r.NamedComponent),
		Unplaced: nonNil(s.Unplaced), IssueId: string(s.IssueID), Effect: gen.PSIRTReportEffect(s.Effect),
		FiledBy: r.FiledBy, FiledAt: r.FiledAt,
	}
}

func outcomePtr(o domain.ReportOutcome) *gen.PSIRTExposureOutcome {
	if o == domain.OutcomeOpen {
		return nil
	}
	v := gen.PSIRTExposureOutcome(o)
	return &v
}

