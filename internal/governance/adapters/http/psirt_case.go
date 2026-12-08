package http

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/themis-project/themis/internal/governance/adapters/http/gen"
	"github.com/themis-project/themis/internal/governance/app"
	"github.com/themis-project/themis/internal/governance/domain"
	"github.com/themis-project/themis/internal/platform/auth"
)

// The PSIRT Case surface (EDR-PSIRT-02 D7, D13, D14; step I5). Reads need any key. Every write
// is admin: a case holds one issue across products, and a key confined to one product must not
// open, move or close something that spans others.

// WithCases attaches the case service behind /psirt/cases and /psirt/triage. Nil ⇒ 503.
func (h *Handler) WithCases(c *app.CaseService) *Handler {
	h.cases = c
	return h
}

func (h *Handler) casesReady(w http.ResponseWriter) bool {
	if h.cases == nil {
		writeProblem(w, http.StatusServiceUnavailable, "PSIRT cases unavailable", "the PSIRT case service is not wired on this node")
		return false
	}
	return true
}

// caseWrite is the gate of every case write: the service is wired, the caller is an admin (no
// principal means auth is disabled), and somebody is named as the actor. It returns the actor
// the record is attributed to.
func (h *Handler) caseWrite(w http.ResponseWriter, r *http.Request, declared *string) (string, bool) {
	if p, ok := auth.PrincipalFrom(r.Context()); ok && !p.IsAdmin() {
		writeProblem(w, http.StatusForbidden, "Forbidden", "writing a PSIRT case or a triage state requires "+auth.ScopeAdmin)
		return "", false
	}
	if !h.casesReady(w) {
		return "", false
	}
	actor, ok := actorProvenance(r.Context(), derefStr(declared))
	if !ok {
		writeProblem(w, http.StatusBadRequest, "invalid actor", "actor_id is required when authentication is disabled")
		return "", false
	}
	return actor, true
}

// writeCaseErr maps the case errors to 400 / 404 / 409; anything else is a 500.
func writeCaseErr(w http.ResponseWriter, title string, err error) {
	switch {
	case errors.Is(err, app.ErrCaseNotFound), errors.Is(err, domain.ErrCaseNoWorkstream):
		writeProblem(w, http.StatusNotFound, title, err.Error())
	case errors.Is(err, domain.ErrCaseIssue), errors.Is(err, domain.ErrCaseInvalid), errors.Is(err, domain.ErrWorkstreamNeedsTicket):
		writeProblem(w, http.StatusBadRequest, title, err.Error())
	case errors.Is(err, app.ErrConsolidationsUnavailable):
		writeProblem(w, http.StatusServiceUnavailable, title, err.Error())
	case errors.Is(err, domain.ErrCaseClosed), errors.Is(err, domain.ErrCaseOpen), errors.Is(err, app.ErrConcurrent),
		errors.Is(err, app.ErrNotDuplicates), errors.Is(err, app.ErrConsolidated):
		writeProblem(w, http.StatusConflict, title, err.Error())
	default:
		writeProblem(w, http.StatusInternalServerError, title, err.Error())
	}
}

// ListPSIRTCases handles GET /psirt/cases.
func (h *Handler) ListPSIRTCases(w http.ResponseWriter, r *http.Request, params gen.ListPSIRTCasesParams) {
	if !h.casesReady(w) {
		return
	}
	state := ""
	if params.State != nil {
		state = string(*params.State)
	}
	list, err := h.cases.List(r.Context(), state, derefStr(params.Cve))
	if err != nil {
		writeCaseErr(w, "cannot list PSIRT cases", err)
		return
	}
	writeJSON(w, http.StatusOK, toCaseSummaries(list))
}

func toCaseSummaries(list []app.CaseSummary) []gen.PSIRTCaseSummary {
	out := make([]gen.PSIRTCaseSummary, 0, len(list))
	for _, c := range list {
		v := gen.PSIRTCaseSummary{
			IssueId: optStr(string(c.IssueID)),
			Id:      string(c.ID), Issue: gen.PSIRTIssue{Kind: gen.PSIRTIssueKind(c.Issue.Kind), Key: c.Issue.Key},
			State: gen.PSIRTCaseSummaryState(c.State), Owner: c.Owner, OpenedHow: gen.PSIRTCaseSummaryOpenedHow(c.OpenedHow),
			OpenedAt: c.OpenedAt, ClosedAt: timeptrIf(c.ClosedAt), UpdatedAt: c.UpdatedAt,
			Workstreams: c.Workstreams, WorkstreamsNotDone: c.WorkstreamsNotDone, Exposures: c.Exposures, Findings: c.Findings,
		}
		if c.ClosedReason != "" {
			reason := gen.PSIRTCaseSummaryClosedReason(c.ClosedReason)
			v.ClosedReason = &reason
		}
		out = append(out, v)
	}
	return out
}

// OpenPSIRTCase handles POST /psirt/cases.
func (h *Handler) OpenPSIRTCase(w http.ResponseWriter, r *http.Request) {
	var body gen.PSIRTCaseOpen
	if !decode(w, r, &body) {
		return
	}
	actor, ok := h.caseWrite(w, r, body.ActorId)
	if !ok {
		return
	}
	c, src, err := h.cases.Open(r.Context(), app.OpenCaseInput{CVE: body.Cve, Owner: derefStr(body.Owner), Note: derefStr(body.Note), Actor: actor})
	if errors.Is(err, app.ErrCaseExists) {
		detail := "this CVE already has a case; one issue has one case"
		if c.State == domain.CaseClosed {
			detail = "this CVE already has a case, which is closed; reopen it instead of opening a second one"
		}
		writeJSON(w, http.StatusConflict, gen.PSIRTCaseExists{
			Title: "the issue already has a PSIRT case", Detail: detail, CaseId: string(c.ID), State: string(c.State)})
		return
	}
	if err != nil {
		writeCaseErr(w, "cannot open the PSIRT case", err)
		return
	}
	writeJSON(w, http.StatusCreated, toCaseResult(c, src))
}

// GetPSIRTCase handles GET /psirt/cases/{caseId}.
func (h *Handler) GetPSIRTCase(w http.ResponseWriter, r *http.Request, caseID gen.PSIRTCaseId) {
	if !h.casesReady(w) {
		return
	}
	c, err := h.cases.Get(r.Context(), domain.CaseID(caseID))
	if err != nil {
		writeCaseErr(w, "cannot read the PSIRT case", err)
		return
	}
	v := toCaseView(c)
	// The other open cases of the issue (D14): read when the case is read, and a failure to read
	// them never hides the case.
	if dups, err := h.cases.DuplicateCases(r.Context(), c); err == nil && len(dups) > 0 {
		refs := make([]gen.PSIRTCaseRef, 0, len(dups))
		for _, d := range dups {
			refs = append(refs, gen.PSIRTCaseRef{Id: string(d.ID), IssueId: optStr(string(d.IssueID)), State: gen.PSIRTCaseRefState(d.State), Owner: optStr(d.Owner)})
		}
		v.OpenDuplicates = &refs
	}
	writeJSON(w, http.StatusOK, v)
}

// ConsolidatePSIRTCase handles POST /psirt/cases/{caseId}/consolidate.
func (h *Handler) ConsolidatePSIRTCase(w http.ResponseWriter, r *http.Request, caseID gen.PSIRTCaseId) {
	var body gen.PSIRTCaseConsolidate
	if !decode(w, r, &body) {
		return
	}
	actor, ok := h.caseWrite(w, r, body.ActorId)
	if !ok {
		return
	}
	c, err := h.cases.Consolidate(r.Context(), domain.CaseID(caseID), domain.CaseID(body.DuplicateCase), body.Reason, actor)
	if err != nil {
		writeCaseErr(w, "cannot consolidate the cases", err)
		return
	}
	writeJSON(w, http.StatusOK, toCaseView(c))
}

// SetPSIRTCaseOwner handles POST /psirt/cases/{caseId}/owner.
func (h *Handler) SetPSIRTCaseOwner(w http.ResponseWriter, r *http.Request, caseID gen.PSIRTCaseId) {
	var body gen.PSIRTCaseOwnerSet
	if !decode(w, r, &body) {
		return
	}
	actor, ok := h.caseWrite(w, r, body.ActorId)
	if !ok {
		return
	}
	c, err := h.cases.SetOwner(r.Context(), domain.CaseID(caseID), body.Owner, actor)
	if err != nil {
		writeCaseErr(w, "cannot set the owner of the PSIRT case", err)
		return
	}
	writeJSON(w, http.StatusOK, toCaseView(c))
}

// MovePSIRTCase handles POST /psirt/cases/{caseId}/state.
func (h *Handler) MovePSIRTCase(w http.ResponseWriter, r *http.Request, caseID gen.PSIRTCaseId) {
	var body gen.PSIRTCaseMove
	if !decode(w, r, &body) {
		return
	}
	actor, ok := h.caseWrite(w, r, body.ActorId)
	if !ok {
		return
	}
	c, err := h.cases.Move(r.Context(), domain.CaseID(caseID), domain.CaseState(body.State), derefStr(body.Note), actor)
	if err != nil {
		writeCaseErr(w, "cannot move the PSIRT case", err)
		return
	}
	writeJSON(w, http.StatusOK, toCaseView(c))
}

// RefreshPSIRTCase handles POST /psirt/cases/{caseId}/refresh. The body is optional: it only
// carries the development identity.
func (h *Handler) RefreshPSIRTCase(w http.ResponseWriter, r *http.Request, caseID gen.PSIRTCaseId) {
	var body gen.PSIRTCaseAct
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
		writeProblem(w, http.StatusBadRequest, "invalid request body", err.Error())
		return
	}
	actor, ok := h.caseWrite(w, r, body.ActorId)
	if !ok {
		return
	}
	c, src, err := h.cases.Refresh(r.Context(), domain.CaseID(caseID), actor)
	if err != nil {
		writeCaseErr(w, "cannot refresh the PSIRT case", err)
		return
	}
	writeJSON(w, http.StatusOK, toCaseResult(c, src))
}

func toDispositionInput(in gen.PSIRTDispositionInput, productID string) domain.DispositionInput {
	d := domain.DispositionInput{ProductID: productID, Code: domain.DispositionCode(in.Code), Reason: in.Reason, Source: derefStr(in.Source)}
	if in.EvidenceRefs != nil {
		d.EvidenceRefs = *in.EvidenceRefs
	}
	return d
}

// ClosePSIRTCase handles POST /psirt/cases/{caseId}/close.
func (h *Handler) ClosePSIRTCase(w http.ResponseWriter, r *http.Request, caseID gen.PSIRTCaseId) {
	var body gen.PSIRTCaseClose
	if !decode(w, r, &body) {
		return
	}
	actor, ok := h.caseWrite(w, r, body.ActorId)
	if !ok {
		return
	}
	in := app.CloseCaseInput{Reason: domain.CaseClosureReason(body.Reason), Evidence: body.Evidence,
		DuplicateOf: domain.CaseID(strings.TrimSpace(derefStr(body.DuplicateOf))), Actor: actor}
	if body.Dispositions != nil {
		for _, d := range *body.Dispositions {
			in.Dispositions = append(in.Dispositions, toDispositionInput(d, derefStr(d.ProductId)))
		}
	}
	c, src, err := h.cases.Close(r.Context(), domain.CaseID(caseID), in)
	var refusal *domain.CaseCloseRefusal
	if errors.As(err, &refusal) {
		undecided := make([]string, 0, len(refusal.Undecided))
		for _, id := range refusal.Undecided {
			undecided = append(undecided, string(id))
		}
		writeJSON(w, http.StatusConflict, gen.PSIRTCaseCloseRefused{
			Title: "the PSIRT case cannot be closed", Detail: refusal.Error(), NoOwner: refusal.NoOwner,
			UndecidedFindings: undecided, ProductsWithoutTicket: nonNil(refusal.NoTicket), WorkstreamsUnaccounted: nonNil(refusal.Unaccounted),
		})
		return
	}
	if err != nil {
		writeCaseErr(w, "cannot close the PSIRT case", err)
		return
	}
	writeJSON(w, http.StatusOK, toCaseResult(c, src))
}

// ReopenPSIRTCase handles POST /psirt/cases/{caseId}/reopen.
func (h *Handler) ReopenPSIRTCase(w http.ResponseWriter, r *http.Request, caseID gen.PSIRTCaseId) {
	var body gen.PSIRTCaseReopen
	if !decode(w, r, &body) {
		return
	}
	actor, ok := h.caseWrite(w, r, body.ActorId)
	if !ok {
		return
	}
	c, src, err := h.cases.Reopen(r.Context(), domain.CaseID(caseID), body.Reason, actor)
	if err != nil {
		writeCaseErr(w, "cannot reopen the PSIRT case", err)
		return
	}
	writeJSON(w, http.StatusOK, toCaseResult(c, src))
}

// ChangePSIRTWorkstream handles POST /psirt/cases/{caseId}/workstreams/{productId}.
func (h *Handler) ChangePSIRTWorkstream(w http.ResponseWriter, r *http.Request, caseID gen.PSIRTCaseId, productID gen.PSIRTProductId) {
	var body gen.PSIRTWorkstreamChange
	if !decode(w, r, &body) {
		return
	}
	actor, ok := h.caseWrite(w, r, body.ActorId)
	if !ok {
		return
	}
	ch := domain.WorkstreamChange{Owner: body.Owner, Ticket: body.Ticket, Note: derefStr(body.Note)}
	if body.State != nil {
		st := domain.WorkstreamState(*body.State)
		ch.State = &st
	}
	c, err := h.cases.ChangeWorkstream(r.Context(), domain.CaseID(caseID), productID, ch, actor)
	if err != nil {
		writeCaseErr(w, "cannot change the workstream", err)
		return
	}
	writeJSON(w, http.StatusOK, toCaseView(c))
}

// CorrectPSIRTDisposition handles POST /psirt/cases/{caseId}/workstreams/{productId}/disposition.
func (h *Handler) CorrectPSIRTDisposition(w http.ResponseWriter, r *http.Request, caseID gen.PSIRTCaseId, productID gen.PSIRTProductId) {
	var body gen.PSIRTDispositionInput
	if !decode(w, r, &body) {
		return
	}
	actor, ok := h.caseWrite(w, r, body.ActorId)
	if !ok {
		return
	}
	c, err := h.cases.CorrectDisposition(r.Context(), domain.CaseID(caseID), toDispositionInput(body, productID), actor)
	if err != nil {
		writeCaseErr(w, "cannot record the disposition", err)
		return
	}
	writeJSON(w, http.StatusOK, toCaseView(c))
}

// ListPSIRTTriage handles GET /psirt/triage.
func (h *Handler) ListPSIRTTriage(w http.ResponseWriter, r *http.Request, params gen.ListPSIRTTriageParams) {
	if !h.casesReady(w) {
		return
	}
	var cves []string
	for _, c := range strings.Split(derefStr(params.Cves), ",") {
		if c = strings.TrimSpace(c); c != "" {
			cves = append(cves, c)
		}
	}
	list, err := h.cases.Triage(r.Context(), cves)
	if err != nil {
		writeCaseErr(w, "cannot read the triage states", err)
		return
	}
	out := make([]gen.PSIRTTriage, 0, len(list))
	for _, t := range list {
		out = append(out, toTriageView(t))
	}
	writeJSON(w, http.StatusOK, out)
}

// GetPSIRTOverview handles GET /psirt/overview: what Governance holds about the CVEs a page
// of the Overview shows (EDR-PSIRT-02 D8). Stored rows only.
func (h *Handler) GetPSIRTOverview(w http.ResponseWriter, r *http.Request, params gen.GetPSIRTOverviewParams) {
	if !h.casesReady(w) {
		return
	}
	var cves []string
	for _, c := range strings.Split(derefStr(params.Cves), ",") {
		if c = strings.TrimSpace(c); c != "" {
			cves = append(cves, c)
		}
	}
	ov, err := h.cases.Overview(r.Context(), cves)
	if err != nil {
		writeCaseErr(w, "cannot read the PSIRT overview", err)
		return
	}
	out := gen.PSIRTOverview{
		Issues: make([]gen.PSIRTOverviewIssue, 0, len(ov.Issues)),
		Counters: gen.PSIRTOverviewCounters{
			OpenCases: ov.Counters.OpenCases, IssuesWithOpenCase: ov.Counters.IssuesWithOpenCase,
			InRemediationCoordination: ov.Counters.InRemediationCoordination,
		},
	}
	for _, i := range ov.Issues {
		item := gen.PSIRTOverviewIssue{Cve: i.CVE, Triage: toTriageView(i.Triage), Findings: make([]gen.PSIRTOverviewFinding, 0, len(i.Findings))}
		if i.Case != nil {
			item.Case = &gen.PSIRTOverviewCase{Id: string(i.Case.ID), State: gen.PSIRTOverviewCaseState(i.Case.State)}
		}
		for _, f := range i.Findings {
			// The Position is absent while nobody has decided: "undecided" is not a stance.
			item.Findings = append(item.Findings, gen.PSIRTOverviewFinding{
				FindingId: string(f.FindingID), ReleaseId: f.ReleaseID, Stage: string(f.Stage), Position: optStr(f.Stance)})
		}
		out.Issues = append(out.Issues, item)
	}
	writeJSON(w, http.StatusOK, out)
}

// SetPSIRTTriage handles PUT /psirt/triage/{cve}.
func (h *Handler) SetPSIRTTriage(w http.ResponseWriter, r *http.Request, cve string) {
	var body gen.PSIRTTriageSet
	if !decode(w, r, &body) {
		return
	}
	actor, ok := h.caseWrite(w, r, body.ActorId)
	if !ok {
		return
	}
	t, err := h.cases.SetTriage(r.Context(), cve, domain.TriageState(body.State), derefStr(body.Note), actor)
	if err != nil {
		writeCaseErr(w, "cannot set the triage state", err)
		return
	}
	writeJSON(w, http.StatusOK, toTriageView(t))
}

func toTriageView(t domain.Triage) gen.PSIRTTriage {
	return gen.PSIRTTriage{Cve: t.Issue.Key, State: gen.PSIRTTriageState(t.State), SetBy: optStr(t.By), SetAt: timeptrIf(t.At), Note: optStr(t.Note)}
}

func toCaseResult(c domain.Case, src app.CaseSources) gen.PSIRTCaseResult {
	unplaced := make([]string, 0, len(src.Unplaced))
	for _, id := range src.Unplaced {
		unplaced = append(unplaced, string(id))
	}
	return gen.PSIRTCaseResult{Case: toCaseView(c), Sources: gen.PSIRTCaseSources{
		CandidatesRead: src.CandidatesRead, CandidatesError: optStr(src.CandidatesError), UnplacedFindings: unplaced}}
}

func toCaseView(c domain.Case) gen.PSIRTCase {
	v := gen.PSIRTCase{
		IssueId: optStr(string(c.IssueID)),
		Id:      string(c.ID), Issue: gen.PSIRTIssue{Kind: gen.PSIRTIssueKind(c.Issue.Kind), Key: c.Issue.Key},
		State: gen.PSIRTCaseState(c.State), Owner: c.Owner, Version: c.Version,
		Opening: gen.PSIRTCaseOpening{
			How: gen.PSIRTCaseOpeningHow(c.Opening.How), By: c.Opening.By, At: c.Opening.At, On: gen.PSIRTCaseOpeningOn(c.Opening.On),
			Note: optStr(c.Opening.Note), Rule: optStr(c.Opening.Rule), Value: optStr(c.Opening.Value), ReadFrom: optStr(c.Opening.ReadFrom),
		},
		Workstreams:  make([]gen.PSIRTWorkstream, 0, len(c.Workstreams)),
		Dispositions: make([]gen.PSIRTDisposition, 0, len(c.Dispositions)),
		History:      make([]gen.PSIRTCaseEvent, 0, len(c.History)),
	}
	if c.Opening.Trigger != "" {
		trigger := gen.PSIRTCaseOpeningTrigger(c.Opening.Trigger)
		v.Opening.Trigger = &trigger
	}
	if c.Closure.Reason != "" {
		v.Closure = &gen.PSIRTCaseClosure{
			Reason: gen.PSIRTCaseClosureReason(c.Closure.Reason), Evidence: c.Closure.Evidence,
			DuplicateOf: optStr(string(c.Closure.DuplicateOf)), By: c.Closure.By, At: c.Closure.At,
		}
	}
	for _, ws := range c.Workstreams {
		wv := gen.PSIRTWorkstream{
			ProductId: ws.ProductID, ProductName: ws.ProductName, Owner: ws.Owner, State: gen.PSIRTWorkstreamState(ws.State),
			Ticket: ws.Ticket, AddedAt: ws.AddedAt, Exposures: make([]gen.PSIRTExposure, 0, len(ws.Exposures)),
		}
		for _, e := range ws.Exposures {
			wv.Exposures = append(wv.Exposures, gen.PSIRTExposure{
				Cve: optStr(e.CVE), ReleaseId: e.ReleaseID, ComponentKey: e.ComponentKey, ComponentName: optStr(e.ComponentName), ComponentPurl: optStr(e.ComponentPURL),
				Evidence: gen.PSIRTExposureEvidence(e.Evidence), VersionStatus: gen.PSIRTExposureVersionStatus(e.VersionStatus),
				FindingId: optStr(string(e.FindingID)), InForce: e.InForce(), AddedAt: e.AddedAt, EndedAt: timeptrIf(e.EndedAt),
				Ref: optStr(e.Ref), ReportId: optStr(string(e.Report)), Outcome: outcomePtr(e.Outcome), OutcomeBy: optStr(e.OutcomeBy),
				OutcomeAt: timeptrIf(e.OutcomeAt), OutcomeReason: optStr(e.OutcomeReason), Replaces: optStr(e.Replaces),
				ReplacedBy: optStr(e.ReplacedBy), IdentitySource: optStr(e.IdentitySource), LinkedFrom: optStr(string(e.LinkedFrom)),
			})
		}
		v.Workstreams = append(v.Workstreams, wv)
	}
	for _, d := range c.Dispositions {
		var code *gen.PSIRTDispositionCode
		if d.Code != "" {
			x := gen.PSIRTDispositionCode(d.Code)
			code = &x
		}
		v.Dispositions = append(v.Dispositions, gen.PSIRTDisposition{
			Code:      code,
			ProductId: d.ProductID, Version: d.Version, StateAtClose: gen.PSIRTDispositionStateAtClose(d.StateAtClose),
			Reason: d.Reason, EvidenceRefs: nonNil(d.EvidenceRefs), Source: optStr(d.Source),
			RecordedBy: d.RecordedBy, RecordedAt: d.RecordedAt, SupersededAt: timeptrIf(d.SupersededAt), Current: d.Current(),
		})
	}
	for _, e := range c.History {
		v.History = append(v.History, gen.PSIRTCaseEvent{
			Seq: e.Seq, At: e.At, Actor: e.Actor, Kind: e.Kind, ProductId: optStr(e.ProductID),
			From: optStr(e.From), To: optStr(e.To), Note: optStr(e.Note),
		})
	}
	return v
}
