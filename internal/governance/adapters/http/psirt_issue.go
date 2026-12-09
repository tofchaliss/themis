package http

import (
	"errors"
	"net/http"

	"github.com/themis-project/themis/internal/governance/adapters/http/gen"
	"github.com/themis-project/themis/internal/governance/app"
	"github.com/themis-project/themis/internal/governance/domain"
	"github.com/themis-project/themis/internal/platform/auth"
)

// The Security Issue surface (EDR-PSIRT-02 D11, D12; step I9 part 1). Reads need any key. Every
// write is admin: a join, a merge or a split changes what is shown together across products.

// WithIssues attaches the issue service behind /psirt/issues. Nil ⇒ 503.
func (h *Handler) WithIssues(i *app.IssueService) *Handler {
	h.issues = i
	return h
}

func (h *Handler) issuesReady(w http.ResponseWriter) bool {
	if h.issues == nil {
		writeProblem(w, http.StatusServiceUnavailable, "security issues unavailable", "the security issue service is not wired on this node")
		return false
	}
	return true
}

// issueWrite is the gate of every issue write, as caseWrite is for a case.
func (h *Handler) issueWrite(w http.ResponseWriter, r *http.Request, declared *string) (string, bool) {
	if p, ok := auth.PrincipalFrom(r.Context()); ok && !p.IsAdmin() {
		writeProblem(w, http.StatusForbidden, "Forbidden", "joining, merging or splitting a security issue requires "+auth.ScopeAdmin)
		return "", false
	}
	if !h.issuesReady(w) {
		return "", false
	}
	actor, ok := actorProvenance(r.Context(), derefStr(declared))
	if !ok {
		writeProblem(w, http.StatusBadRequest, "invalid actor", "actor_id is required when authentication is disabled")
		return "", false
	}
	return actor, true
}

// writeIssueErr maps the issue errors to 400 / 404 / 409; anything else is a 500.
func writeIssueErr(w http.ResponseWriter, title string, err error) {
	switch {
	case errors.Is(err, app.ErrIssueNotFound), errors.Is(err, app.ErrMergeNotFound), errors.Is(err, domain.ErrIdentifierUnknown):
		writeProblem(w, http.StatusNotFound, title, err.Error())
	case errors.Is(err, domain.ErrIssueInvalid):
		writeProblem(w, http.StatusBadRequest, title, err.Error())
	case errors.Is(err, app.ErrIssueAbsorbed), errors.Is(err, app.ErrIdentifierTaken), errors.Is(err, domain.ErrIdentifierHeld),
		errors.Is(err, domain.ErrIdentifierFounding), errors.Is(err, domain.ErrIdentifierEnded), errors.Is(err, domain.ErrMergeEnded),
		errors.Is(err, app.ErrConcurrent):
		writeProblem(w, http.StatusConflict, title, err.Error())
	default:
		writeProblem(w, http.StatusInternalServerError, title, err.Error())
	}
}

// GetSecurityIssueByCVE handles GET /psirt/issues?cve=.
func (h *Handler) GetSecurityIssueByCVE(w http.ResponseWriter, r *http.Request, params gen.GetSecurityIssueByCVEParams) {
	if !h.issuesReady(w) {
		return
	}
	v, err := h.issues.ByCVE(r.Context(), params.Cve)
	if err != nil {
		writeIssueErr(w, "cannot read the security issue", err)
		return
	}
	writeJSON(w, http.StatusOK, toIssueView(v))
}

// GetPSIRTReferences handles GET /psirt/references: what the issues and cases point at, read by
// Knowledge's retention of the PSIRT index (PSIRT-RETAIN-1).
func (h *Handler) GetPSIRTReferences(w http.ResponseWriter, r *http.Request) {
	if !h.issuesReady(w) {
		return
	}
	refs, err := h.issues.References(r.Context())
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "cannot read the PSIRT references", err.Error())
		return
	}
	out := gen.PSIRTReferences{Cves: append([]string{}, refs.CVEs...), Advisories: []gen.PSIRTAdvisoryRef{}}
	for _, a := range refs.Advisories {
		out.Advisories = append(out.Advisories, gen.PSIRTAdvisoryRef{Source: a.Source, Key: a.Key})
	}
	writeJSON(w, http.StatusOK, out)
}

// GetSecurityIssue handles GET /psirt/issues/{issueId}.
func (h *Handler) GetSecurityIssue(w http.ResponseWriter, r *http.Request, issueID gen.SecurityIssueId) {
	if !h.issuesReady(w) {
		return
	}
	v, err := h.issues.Get(r.Context(), domain.IssueID(issueID))
	if err != nil {
		writeIssueErr(w, "cannot read the security issue", err)
		return
	}
	writeJSON(w, http.StatusOK, toIssueView(v))
}

// JoinSecurityIssueIdentifier handles POST /psirt/issues/{issueId}/identifiers.
func (h *Handler) JoinSecurityIssueIdentifier(w http.ResponseWriter, r *http.Request, issueID gen.SecurityIssueId) {
	var body gen.SecurityIssueJoin
	if !decode(w, r, &body) {
		return
	}
	actor, ok := h.issueWrite(w, r, body.ActorId)
	if !ok {
		return
	}
	v, err := h.issues.Join(r.Context(), domain.IssueID(issueID), domain.JoinInput{
		Kind: string(body.Kind), Key: body.Key, Source: body.Source, Statement: derefStr(body.Statement), Reason: body.Reason,
	}, actor)
	if err != nil {
		writeIssueErr(w, "cannot join the identifier", err)
		return
	}
	writeJSON(w, http.StatusOK, toIssueView(v))
}

// SplitSecurityIssueIdentifier handles POST /psirt/issues/{issueId}/identifiers/{identifierId}/split.
func (h *Handler) SplitSecurityIssueIdentifier(w http.ResponseWriter, r *http.Request, issueID gen.SecurityIssueId, identifierID int64) {
	var body gen.SecurityIssueSplit
	if !decode(w, r, &body) {
		return
	}
	actor, ok := h.issueWrite(w, r, body.ActorId)
	if !ok {
		return
	}
	v, err := h.issues.SplitIdentifier(r.Context(), domain.IssueID(issueID), identifierID, body.Reason, actor)
	if err != nil {
		writeIssueErr(w, "cannot split the identifier", err)
		return
	}
	writeJSON(w, http.StatusOK, toIssueView(v))
}

// MergeSecurityIssues handles POST /psirt/issues/{issueId}/merges.
func (h *Handler) MergeSecurityIssues(w http.ResponseWriter, r *http.Request, issueID gen.SecurityIssueId) {
	var body gen.SecurityIssueMergeInput
	if !decode(w, r, &body) {
		return
	}
	actor, ok := h.issueWrite(w, r, body.ActorId)
	if !ok {
		return
	}
	v, err := h.issues.Merge(r.Context(), domain.IssueID(issueID), domain.IssueID(body.Absorb), body.Reason, actor)
	if err != nil {
		writeIssueErr(w, "cannot merge the issues", err)
		return
	}
	writeJSON(w, http.StatusOK, toIssueView(v))
}

// SplitSecurityIssueMerge handles POST /psirt/issue-merges/{mergeId}/split.
func (h *Handler) SplitSecurityIssueMerge(w http.ResponseWriter, r *http.Request, mergeID int64) {
	var body gen.SecurityIssueSplit
	if !decode(w, r, &body) {
		return
	}
	actor, ok := h.issueWrite(w, r, body.ActorId)
	if !ok {
		return
	}
	v, err := h.issues.SplitMerge(r.Context(), mergeID, body.Reason, actor)
	if err != nil {
		writeIssueErr(w, "cannot split the merge", err)
		return
	}
	writeJSON(w, http.StatusOK, toIssueView(v))
}

func toIssue(i domain.Issue) gen.SecurityIssue {
	out := gen.SecurityIssue{Id: string(i.ID), CreatedBy: i.CreatedBy, CreatedAt: i.CreatedAt,
		Identifiers: make([]gen.SecurityIssueIdentifier, 0, len(i.Identifiers))}
	for _, x := range i.Identifiers {
		out.Identifiers = append(out.Identifiers, gen.SecurityIssueIdentifier{
			Id: x.Seq, Kind: gen.SecurityIssueIdentifierKind(x.Kind), Key: x.Key, Source: x.Source, Statement: optStr(x.Statement),
			Founding: x.Founding, JoinedBy: x.JoinedBy, JoinedAt: x.JoinedAt, Reason: optStr(x.Reason), InForce: x.InForce(),
			EndedBy: optStr(x.EndedBy), EndedAt: timeptrIf(x.EndedAt), EndedReason: optStr(x.EndedReason),
		})
	}
	return out
}

func toIssueView(v app.IssueView) gen.SecurityIssueView {
	out := gen.SecurityIssueView{
		Issue: toIssue(v.Issue), Root: string(v.Root), Family: make([]gen.SecurityIssue, 0, len(v.Family)),
		Merges: make([]gen.SecurityIssueMerge, 0, len(v.Merges)), Cases: toCaseSummaries(v.Cases), Cves: nonNil(v.CVEs),
		OpenCases: v.OpenCases, Proposals: make([]gen.SecurityIssueProposal, 0, len(v.Proposals)),
		ProposalsRead: v.ProposalsRead, ProposalsError: optStr(v.ProposalsError),
	}
	for _, i := range v.Family {
		out.Family = append(out.Family, toIssue(i))
	}
	for _, m := range v.Merges {
		out.Merges = append(out.Merges, gen.SecurityIssueMerge{
			Id: m.ID, Survivor: string(m.Survivor), Absorbed: string(m.Absorbed), By: m.By, At: m.At, Reason: m.Reason,
			InForce: m.InForce(), SplitBy: optStr(m.SplitBy), SplitAt: timeptrIf(m.SplitAt), SplitReason: optStr(m.SplitReason),
		})
	}
	for _, p := range v.Proposals {
		out.Proposals = append(out.Proposals, gen.SecurityIssueProposal{
			Kind: gen.SecurityIssueProposalKind(p.Kind), Key: p.Key, Source: p.Source, Statement: p.Statement, NamesCve: p.NamesCVE,
			Severity: optStr(p.Severity), PublishedAt: timeptrIf(p.Published), HeldBy: optStr(string(p.HeldBy)),
		})
	}
	return out
}
