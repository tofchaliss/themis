// Package http exposes the Governance context's triage + read API over REST, implementing
// the oapi-codegen server interface (package gen) over the app services. Writes drive the
// governed decision workflow (raise / accept / reject a proposal, lifecycle transitions);
// reads serve Findings, Positions, and the release-posture / blast-radius rollups. Renders
// a Problem error envelope. The ADR-fixed rule (only a human or a Governance-owned policy may
// decide) is enforced in the app (D11).
//
// The deciding actor is DERIVED FROM THE AUTHENTICATED PRINCIPAL, not from the request body —
// see actorProvenance. This doc comment used to say "a real deployment derives it from auth
// middleware", describing an intention nothing implemented: the recorded decider was whatever
// string the caller sent, and 138 rejections were eventually recorded against a pasted
// placeholder before anyone noticed (DEF_GOV_DECIDER_UNVERIFIED).
package http

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/themis-project/themis/internal/governance/adapters/http/gen"
	"github.com/themis-project/themis/internal/governance/adapters/store"
	"github.com/themis-project/themis/internal/governance/app"
	"github.com/themis-project/themis/internal/governance/domain"
	"github.com/themis-project/themis/internal/kernel/value"
	"github.com/themis-project/themis/internal/platform/auth"
	"github.com/themis-project/themis/internal/platform/observability"
)

// Handler implements gen.ServerInterface over the Governance write + read services.
type Handler struct {
	write *app.FindingService
	read  *app.ReadService
	// products resolves a release's owning product for write-scope confinement. Nil ⇒ the
	// seam is unconfigured, and a product-scoped key can then write NOTHING (fail-closed);
	// admin is unaffected, so a node without the Registry seam still operates.
	products ProductResolver
	// aiTriage serves the AI first-look read (EDR-AITRIAGE-01). Nil ⇒ /ai-triage answers 503.
	aiTriage *app.AITriageService
	// sla serves the SLA policy (EDR-REMEDIATION-01 D1). Nil ⇒ /sla-policy answers 503.
	sla *app.SLAService
	// rebuild serves the installation rebuild policy (EDR-REBUILD-01 step R1). Nil ⇒
	// /rebuild-policy answers 503.
	rebuild *app.RebuildPolicyService
	// rebuildEval answers the rebuild judgement for one Release (step R2 part 1, a dry run).
	// Nil ⇒ the read answers 503.
	rebuildEval *app.RebuildEvaluationService
	// rebuildDecisions reads the recorded rebuild triggers and decisions (step R2 part 2). A
	// nil reader answers 503.
	rebuildDecisions *app.RebuildDecisionReader
	// rebuildApproval reads recommendations and approves them (step R4). A nil service
	// answers 503.
	rebuildApproval *app.RebuildApprovalService
	// metrics serves the remediation metrics (D6). Nil ⇒ /metrics/remediation answers 503.
	metrics *app.MetricsService
	// scope previews who a scoped decision reaches (EDR-SYNC-01 D7). Nil ⇒ no Registry seam, and
	// /findings/{id}/scope-targets answers 503: "nobody" must not stand in for "cannot tell".
	scope *app.ScopePropagation
	// watches serves the Watch list and its table (EDR-INCIDENT-01 D2). Nil ⇒ /watches answers 503.
	watches *app.WatchService
	// scores serves GET /findings/{id}/score (EDR-SCORING-01 S4). Nil ⇒ 503.
	scores *app.ScoreService
	// severity serves the owner-set severity (EDR-SCORING-01 section 7.1). Nil ⇒ 503.
	severity *app.SeverityService
	// cases serves the PSIRT cases and the triage state (EDR-PSIRT-02 step I5). Nil ⇒ 503.
	cases    *app.CaseService
	issues   *app.IssueService
	caseRule *app.CaseRuleService
	// now stamps generated_at; replaceable in tests.
	now func() time.Time
	// logger carries the DETAIL of an authorization refusal, which the HTTP response
	// deliberately does not (R1; see authorizeGovernanceWrite). Never nil.
	logger *observability.Logger
}

// ProductResolver is the read seam behind product-scope confinement: which product owns a
// release (EDR-DELIVERY-01 N-M0). Declared here, at the consumer, so this package needs no
// import of the Registry client adapter; the composition root supplies it.
type ProductResolver interface {
	ProductOfRelease(ctx context.Context, releaseID string) (string, error)
}

// NewHandler builds a Handler. Logging is off until WithLogger is called (a no-op logger, as in
// the Intelligence handler), so a test needs no observability wiring.
func NewHandler(write *app.FindingService, read *app.ReadService) *Handler {
	return &Handler{write: write, read: read, logger: observability.Nop(), now: func() time.Time { return time.Now().UTC() }}
}

// WithProductResolver attaches the Registry read seam that confines a `product:<id>` key to its
// own product's Findings. Without it, only `admin` may write (EDR-DELIVERY-01 N-M0) — the
// refusal is deliberate: a scope that cannot be checked must not be honoured.
func (h *Handler) WithProductResolver(pr ProductResolver) *Handler {
	h.products = pr
	return h
}

// WithMetrics attaches the remediation metrics read (EDR-REMEDIATION-01 D6).
func (h *Handler) WithMetrics(m *app.MetricsService) *Handler {
	h.metrics = m
	return h
}

// WithScopePropagation attaches the scope preview behind /findings/{id}/scope-targets.
func (h *Handler) WithScopePropagation(sp *app.ScopePropagation) *Handler {
	h.scope = sp
	return h
}

// WithAITriage attaches the AI first-look read behind /ai-triage (EDR-AITRIAGE-01).
func (h *Handler) WithAITriage(t *app.AITriageService) *Handler {
	h.aiTriage = t
	return h
}

// WithSLA attaches the SLA policy service behind /sla-policy.
func (h *Handler) WithSLA(sla *app.SLAService) *Handler {
	h.sla = sla
	return h
}

// WithRebuildPolicy attaches the rebuild policy service behind /rebuild-policy.
func (h *Handler) WithRebuildPolicy(rp *app.RebuildPolicyService) *Handler {
	h.rebuild = rp
	return h
}

// WithRebuildEvaluation attaches the rebuild judgement behind /releases/{id}/rebuild-evaluation.
func (h *Handler) WithRebuildEvaluation(e *app.RebuildEvaluationService) *Handler {
	h.rebuildEval = e
	return h
}

// WithLogger attaches the shared logger (R1: console + OTel from one call). A nil logger keeps
// the no-op. It is what makes the deliberately vague authorization refusals diagnosable: the
// caller is told only that the write was refused, the operator is told exactly why.
func (h *Handler) WithLogger(l *observability.Logger) *Handler {
	if l != nil {
		h.logger = l
	}
	return h
}

// Router returns an http.Handler serving the Governance routes; mount it under the OpenAPI
// base path (/api/v1).
func (h *Handler) Router() http.Handler { return gen.Handler(h) }

// --- reads ---------------------------------------------------------------------------

// GetFinding handles GET /findings/{id}.
func (h *Handler) GetFinding(w http.ResponseWriter, r *http.Request, id string) {
	f, err := h.read.GetFinding(r.Context(), domain.FindingID(id))
	if err != nil {
		writeErr(w, "cannot read finding", err)
		return
	}
	view := toFindingView(f)
	h.markProposalOrigins(r.Context(), domain.FindingID(id), &view)
	writeJSON(w, http.StatusOK, view)
}

// markProposalOrigins says, on a Finding view, which proposals the breach worker asked for
// (EDR-AITRIAGE-01 D10). Best-effort: a Finding read never fails because this mark could not
// be read, and without the service wired no proposal carries an origin.
func (h *Handler) markProposalOrigins(ctx context.Context, id domain.FindingID, view *gen.FindingView) {
	if h.aiTriage == nil || view == nil || view.Proposals == nil {
		return
	}
	origins, err := h.aiTriage.ProposalOrigins(ctx, id)
	if err != nil {
		return
	}
	for i, p := range *view.Proposals {
		if origin, ok := origins[domain.ProposalID(derefStr(p.Id))]; ok {
			o := gen.ProposalViewOrigin(origin)
			(*view.Proposals)[i].Origin = &o
		}
	}
}

// GetFindingAssessment handles GET /findings/{id}/assessment — the FindingAssessment Domain
// Projection (EDR-TRUST-01 T10).
func (h *Handler) GetFindingAssessment(w http.ResponseWriter, r *http.Request, id string) {
	a, err := h.read.GetFindingAssessment(r.Context(), domain.FindingID(id))
	if err != nil {
		writeErr(w, "cannot read finding assessment", err)
		return
	}
	out := toFindingAssessment(a)
	h.markProposalOrigins(r.Context(), domain.FindingID(id), out.Finding)
	writeJSON(w, http.StatusOK, out)
}

// toFindingAssessment maps the projection onto the wire. The knowledge half is omitted when
// it is absent, so a consumer can tell "Knowledge was unreachable" from "the CVE has no
// enrichment" — collapsing both into zero values would hide an outage.
func toFindingAssessment(a app.FindingAssessment) gen.FindingAssessment {
	view := toFindingView(a.Finding)
	out := gen.FindingAssessment{Finding: &view}
	if a.ReleaseScope.Known() {
		out.ReleaseScope = &struct {
			Family *string `json:"family,omitempty"`
			Major  *string `json:"major,omitempty"`
		}{Family: strptr(a.ReleaseScope.Family), Major: strptr(a.ReleaseScope.Major)}
	}
	// The vendor statements ride REGARDLESS of whether the knowledge half resolved, and before
	// the early return below: a blocked statement's whole purpose is to stay visible
	// (EDR-VEX-02 D2), so it must not be lost to an unrelated absence.
	if len(a.VendorStatements) > 0 {
		vs := make([]gen.VendorStatement, 0, len(a.VendorStatements))
		for _, v := range a.VendorStatements {
			status := gen.VendorStatementStatus(v.Status)
			stmt := gen.VendorStatement{
				Package: strptr(v.Package), Status: &status,
				Justification: strptr(v.Justification),
				ScopeFamily:   strptr(v.ScopeFamily), ScopeMajor: strptr(v.ScopeMajor),
				Applicability: (*gen.VendorStatementApplicability)(strptr(v.Applicability)),
			}
			covers := v.CoversComponent
			stmt.CoversComponent = &covers
			if v.Advisory != "" {
				stmt.Advisory = strptr(v.Advisory)
			}
			if v.FixedVersion != "" {
				stmt.FixedVersion = strptr(v.FixedVersion)
			}
			vs = append(vs, stmt)
		}
		out.VendorStatements = &vs
	}
	if v := a.VendorNotAffected; v != nil {
		out.VendorNotAffected = &gen.VendorNotAffected{SettlesFinding: v.SettlesFinding}
		if v.Gap != "" {
			out.VendorNotAffected.Gap = strptr(v.Gap)
		}
	}
	// Attribution rides beside the vendor statements and for the same reason: an unresolved
	// attribution is precisely the case where the rest of the drawer has least to say, so it
	// must not depend on anything else resolving (EDR-ATTRIBUTION-01 D10). Omitted only when it
	// could not be derived at all — an absent status means Knowledge was unreachable, not that
	// the carrier question was answered.
	if a.Attribution.Status != "" {
		att := gen.Attribution{
			Status:     (*gen.AttributionStatus)(strptr(a.Attribution.Status)),
			Carriers:   &a.Attribution.Carriers,
			Components: &a.Attribution.Components,
		}
		if len(a.Attribution.UnresolvedBecause) > 0 {
			att.UnresolvedBecause = &a.Attribution.UnresolvedBecause
		}
		out.Attribution = &att
	}
	k := a.Knowledge
	if k.FaultlineID == "" {
		return out
	}
	ranges, fixes := k.AffectedRanges, k.FixedVersions
	carriers := k.CarrierProducts
	kev, pub := k.KEV, k.ExploitPublic
	cvss, epss := float32(k.CVSSScore), float32(k.EPSS)
	kn := gen.FaultlineKnowledge{
		FaultlineId: strptr(k.FaultlineID), Cve: strptr(k.CVE), Severity: strptr(k.Severity),
		Summary:   strptr(k.Summary),
		CvssScore: &cvss, Epss: &epss, Kev: &kev, ExploitPublic: &pub,
		AffectedRanges: &ranges, FixedVersions: &fixes,
		CarrierProducts: &carriers,
	}
	// The package-attributed selection and the count of what could not be attributed
	// (AI-GROUND-1). Both ride out so a consumer can distinguish "no fix published" from
	// "fixes exist but none of them is yours".
	type attributedFix = struct {
		Advisory *string `json:"advisory,omitempty"`
		Package  *string `json:"package,omitempty"`
		Vendor   *string `json:"vendor,omitempty"`
		Version  *string `json:"version,omitempty"`
	}
	attributed := make([]attributedFix, 0, len(k.Fixes))
	for _, f := range k.Fixes {
		pkg, ver := f.Package, f.Version
		fix := attributedFix{Package: &pkg, Version: &ver}
		if f.Vendor != "" {
			vendor := f.Vendor
			fix.Vendor = &vendor
		}
		if f.Advisory != "" {
			advisory := f.Advisory
			fix.Advisory = &advisory
		}
		attributed = append(attributed, fix)
	}
	unattributed := k.UnattributedFixes
	kn.Fixes, kn.UnattributedFixes = &attributed, &unattributed
	if k.RangeTrust != "" {
		rt := gen.FaultlineKnowledgeRangeTrust(k.RangeTrust)
		kn.RangeTrust = &rt
	}
	out.Knowledge = &kn
	return out
}

// GetFindingByKey handles GET /findings?release=&faultline=.
func (h *Handler) GetFindingByKey(w http.ResponseWriter, r *http.Request, params gen.GetFindingByKeyParams) {
	f, found, err := h.read.GetFindingByKey(r.Context(), params.Release, params.Faultline)
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "cannot read finding", err.Error())
		return
	}
	if !found {
		writeProblem(w, http.StatusNotFound, "finding not found", "no finding for that (release, faultline)")
		return
	}
	writeJSON(w, http.StatusOK, toFindingView(f))
}

// GetPosition handles GET /findings/{id}/position?version=.
func (h *Handler) GetPosition(w http.ResponseWriter, r *http.Request, id string, params gen.GetPositionParams) {
	version := 0
	if params.Version != nil {
		version = *params.Version
	}
	pos, ok, err := h.read.GetPosition(r.Context(), domain.FindingID(id), version)
	if err != nil {
		writeErr(w, "cannot read position", err)
		return
	}
	if !ok {
		writeProblem(w, http.StatusNotFound, "position not found", "no such Enterprise Position")
		return
	}
	writeJSON(w, http.StatusOK, toPositionView(pos))
}

// GetScopeTargets handles GET /findings/{id}/scope-targets — the preview of who a decision of
// the given scope on this Finding would reach now (EDR-SYNC-01 D7). Read-only; the same list
// the sweep applies to.
func (h *Handler) GetScopeTargets(w http.ResponseWriter, r *http.Request, id string, params gen.GetScopeTargetsParams) {
	scope, err := domain.ParseDecisionScope(string(params.Scope))
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid scope", err.Error())
		return
	}
	if h.scope == nil {
		writeProblem(w, http.StatusServiceUnavailable, "scope preview unavailable",
			"no Registry seam is configured (THEMIS_REGISTRY_URL), so the owners of the releases cannot be resolved")
		return
	}
	if params.All != nil && *params.All {
		h.writeCopyCandidates(w, r, id, scope)
		return
	}
	targets, err := h.scope.Targets(r.Context(), domain.FindingID(id), scope)
	if err != nil {
		writeErr(w, "cannot preview scope targets", err)
		return
	}
	out := make([]gen.ScopeTargetView, 0, len(targets))
	projects := map[string]bool{}
	for _, t := range targets {
		projects[t.ProjectID] = true
		level := gen.ScopeTargetViewLevel(t.Level)
		out = append(out, gen.ScopeTargetView{
			FindingId: strptr(string(t.FindingID)), ReleaseId: strptr(t.ReleaseID),
			ProductId: strptr(t.ProductID), ProjectId: strptr(t.ProjectID),
			ProductName: strptr(t.ProductName), ProjectName: strptr(t.ProjectName), Version: strptr(t.Version),
			Level: &level,
		})
	}
	count, nProjects := len(out), len(projects)
	sc := gen.ScopeTargetsViewScope(scope)
	writeJSON(w, http.StatusOK, gen.ScopeTargetsView{
		FindingId: strptr(id), Scope: &sc, Count: &count, Projects: &nProjects, Targets: &out,
	})
}

// writeCopyCandidates answers the pick list of a decision copy (EDR-SYNC-01 D10): every other
// Finding of the same CVE in the same product, decided or not, with its level and the decision
// it carries now. The same list CheckCopyTargets judges a pick against.
func (h *Handler) writeCopyCandidates(w http.ResponseWriter, r *http.Request, id string, scope domain.DecisionScope) {
	if scope != domain.ScopeProduct {
		writeProblem(w, http.StatusBadRequest, "invalid scope", "all=true lists a whole product: scope must be product")
		return
	}
	candidates, err := h.scope.CopyCandidates(r.Context(), domain.FindingID(id))
	if err != nil {
		writeErr(w, "cannot list copy targets", err)
		return
	}
	out := make([]gen.ScopeTargetView, 0, len(candidates))
	projects := map[string]bool{}
	copyable, decided := 0, 0
	for _, c := range candidates {
		projects[c.ProjectID] = true
		level := gen.ScopeTargetViewLevel(c.Level)
		v := gen.ScopeTargetView{
			FindingId: strptr(string(c.FindingID)), ReleaseId: strptr(c.ReleaseID),
			ProductId: strptr(c.ProductID), ProjectId: strptr(c.ProjectID),
			ProductName: strptr(c.ProductName), ProjectName: strptr(c.ProjectName), Version: strptr(c.Version),
			Level: &level,
		}
		if c.Decided {
			at := c.DecidedAt
			v.Decision = &struct {
				DecidedAt     *time.Time `json:"decided_at,omitempty"`
				DecidedById   *string    `json:"decided_by_id,omitempty"`
				DecidedByKind *string    `json:"decided_by_kind,omitempty"`
				Stance        *string    `json:"stance,omitempty"`
			}{DecidedAt: &at, DecidedById: strptr(c.DecidedBy.ID), DecidedByKind: strptr(string(c.DecidedBy.Kind)), Stance: strptr(string(c.Stance))}
		}
		if c.Copyable() {
			copyable++
			if c.Decided {
				decided++
			}
		}
		out = append(out, v)
	}
	count, nProjects := len(out), len(projects)
	sc := gen.ScopeTargetsViewScope(scope)
	writeJSON(w, http.StatusOK, gen.ScopeTargetsView{
		FindingId: strptr(id), Scope: &sc, Count: &count, Projects: &nProjects, Targets: &out,
		Copyable: &copyable, Decided: &decided,
	})
}

// GetReleasePosture handles GET /releases/{releaseId}/posture.
func (h *Handler) GetReleasePosture(w http.ResponseWriter, r *http.Request, releaseID string) {
	entries, err := h.read.ReleasePosture(r.Context(), releaseID)
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "cannot read release posture", err.Error())
		return
	}
	out := make([]gen.PostureEntry, 0, len(entries))
	for _, e := range entries {
		out = append(out, toPostureEntry(e))
	}
	writeJSON(w, http.StatusOK, out)
}

// GetFaultlineFindings handles GET /faultlines/{faultlineId}/findings — every release's
// Finding for one CVE (EDR-GUI-02 D13), as posture rows.
func (h *Handler) GetFaultlineFindings(w http.ResponseWriter, r *http.Request, faultlineID string) {
	entries, err := h.read.FaultlineFindings(r.Context(), faultlineID)
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "cannot read the faultline's findings", err.Error())
		return
	}
	out := make([]gen.PostureEntry, 0, len(entries))
	for _, e := range entries {
		out = append(out, toPostureEntry(e))
	}
	writeJSON(w, http.StatusOK, out)
}

// GetReleaseEvaluatedEvents handles GET /events/release-evaluated — the cursor read of the
// release-evaluated feed (EDR-DELIVERY-01 M2-4 / N-M2d). Paging rules (default, cap, negative
// cursor) are the app's; this maps the wire. A node with no feed wired answers 503, never an
// empty page: "nothing happened" and "cannot tell" must not look alike to a subscriber.
func (h *Handler) GetReleaseEvaluatedEvents(w http.ResponseWriter, r *http.Request, params gen.GetReleaseEvaluatedEventsParams) {
	var after int64
	if params.After != nil {
		after = *params.After
	}
	limit := 0
	if params.Limit != nil {
		limit = *params.Limit
	}
	page, err := h.read.ReleaseEvaluatedEvents(r.Context(), after, limit)
	if err != nil {
		if errors.Is(err, app.ErrEventFeedUnavailable) {
			writeProblem(w, http.StatusServiceUnavailable, "release-evaluated feed unavailable", err.Error())
			return
		}
		writeProblem(w, http.StatusInternalServerError, "cannot read release-evaluated events", err.Error())
		return
	}
	out := gen.ReleaseEvaluatedEventsPage{Items: make([]gen.ReleaseEvaluatedEvent, 0, len(page.Items)), Next: page.Next}
	for _, e := range page.Items {
		body := map[string]interface{}{}
		if len(e.Body) > 0 {
			if err := json.Unmarshal(e.Body, &body); err != nil {
				writeProblem(w, http.StatusInternalServerError, "cannot read release-evaluated events",
					"stored event "+e.EventID+" is not a JSON object: "+err.Error())
				return
			}
		}
		out.Items = append(out.Items, gen.ReleaseEvaluatedEvent{
			Seq: e.Seq, EventId: e.EventID, Name: e.Name, OccurredAt: e.OccurredAt, Body: body,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

// CompareReleases handles GET /releases/{releaseId}/compare/{candidateId} — the
// cross-release posture diff (D16). The honesty guard maps to explicit statuses: 422 when a
// side has no evidence (absence proves nothing yet), 502 when Evidence cannot be asked —
// never a silent empty diff, which would read as "everything fixed".
func (h *Handler) CompareReleases(w http.ResponseWriter, r *http.Request, releaseID, candidateID string) {
	cmp, err := h.read.CompareReleases(r.Context(), releaseID, candidateID)
	if err != nil {
		var noEv *app.NoEvidenceError
		switch {
		case errors.As(err, &noEv):
			writeProblem(w, http.StatusUnprocessableEntity, "release has no evidence", err.Error())
		case errors.Is(err, app.ErrEvidenceUnavailable):
			writeProblem(w, http.StatusBadGateway, "cannot verify evidence", err.Error())
		default:
			writeProblem(w, http.StatusInternalServerError, "cannot compare releases", err.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, toReleaseComparison(cmp))
}

func toReleaseComparison(c app.ReleaseComparison) gen.ReleaseComparison {
	bucket := func(entries []app.PostureEntry) *[]gen.PostureEntry {
		out := make([]gen.PostureEntry, 0, len(entries))
		for _, e := range entries {
			out = append(out, toPostureEntry(e))
		}
		return &out
	}
	return gen.ReleaseComparison{
		BaselineReleaseId:  strptr(c.BaselineReleaseID),
		CandidateReleaseId: strptr(c.CandidateReleaseID),
		Fixed:              bucket(c.Fixed),
		New:                bucket(c.New),
		Persisting:         bucket(c.Persisting),
	}
}

// GetBlastRadius handles GET /faultlines/{faultlineId}/blast-radius.
func (h *Handler) GetBlastRadius(w http.ResponseWriter, r *http.Request, faultlineID string) {
	releases, err := h.read.FaultlineBlastRadius(r.Context(), faultlineID)
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "cannot read blast radius", err.Error())
		return
	}
	if releases == nil {
		releases = []string{}
	}
	writeJSON(w, http.StatusOK, releases)
}

// --- write-scope authorization (EDR-DELIVERY-01 N-M0) --------------------------------

// authorizeGovernanceWrite is the EXPLICIT gate in front of every Governance mutation. It
// replaces `auth.Principal.AuthorizeWrite()` as the authorization decision for this context
// (N-M0, runtime-side D-N-6) and answers one question per write, in this order:
//
//  1. `delivery:callback` → REFUSED, always. A credential an outward delivery target holds must
//     never be able to raise, accept, reject, commission or resolve anything, even if the same
//     key also carries admin — the refusal is on the SCOPE, not on what is missing beside it.
//  2. `admin` → allowed, with no Registry read at all.
//  3. `product:<id>` → allowed only for the product that owns THIS Finding's release. The
//     Finding is loaded and the release resolved to its product before the answer; anything
//     else (read-only keys, and any scope outside the closed vocabulary) is refused.
//
// Two properties make it safe rather than merely correct. It is FAIL-CLOSED: if the product
// cannot be resolved — no Registry seam wired, Registry unreachable, a blank hop — a
// product-scoped key is refused, because an unverifiable confinement is not a confinement.
// And it is SILENT when auth is disabled at the inbound edge (no principal on the context):
// that mode is dev-only by design and already open, so this gate neither invents an identity
// nor blocks the path (same posture as actorProvenance).
//
// Why it lives per-route rather than in middleware: the decision needs the RESOURCE, and only
// the route knows which Finding is being written. `AuthorizeWrite` sees a principal and no
// resource, which is exactly why it could never confine a product key (EDR-SECURITY-01 D4
// realization note; the gap EDR-HARNESS-01 D4 carried forward).
//
// WHAT THE CALLER IS TOLD. A refusal states the RULE and never the estate: which product owns
// the Finding, whether Registry answered, what a transport error said — all of it goes to the
// log (R1, with the key id, Finding, release and correlation id) and none of it to the response.
// A 403 body is the one surface an unauthorized caller is guaranteed to read; "cannot resolve
// product for release X: dial tcp 10.0.3.7:8082: connection refused" answers questions they were
// refused permission to ask. The operator loses nothing — they have the log line, which carries
// strictly more.
//
// Returns true when the request may proceed; it has already written the Problem envelope
// otherwise.
func (h *Handler) authorizeGovernanceWrite(w http.ResponseWriter, r *http.Request, findingID string) bool {
	p, ok := auth.PrincipalFrom(r.Context())
	if !ok {
		return true
	}
	refusal := writeRefusal{principal: p, findingID: findingID}
	if p.IsDeliveryCallback() {
		refusal.reason = "delivery-callback key on a Governance write"
		h.logRefusal(w, r, refusal)
		writeProblem(w, http.StatusForbidden, "Forbidden",
			"a "+auth.ScopeDeliveryCallback+" key may not write to Governance")
		return false
	}
	if p.IsAdmin() {
		return true
	}
	if !p.HasScopePrefix(auth.ProductScopePrefix) {
		refusal.reason = "key holds neither admin nor a product scope"
		h.logRefusal(w, r, refusal)
		writeProblem(w, http.StatusForbidden, "Forbidden",
			"this write requires "+auth.ScopeAdmin+" or "+auth.ProductScopePrefix+"<product-id>")
		return false
	}
	productID, releaseID, err := h.productOfFinding(r.Context(), findingID)
	refusal.releaseID, refusal.productID = releaseID, productID
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeProblem(w, http.StatusNotFound, "finding not found", "no such Finding")
			return false
		}
		refusal.reason, refusal.err = "product could not be resolved (fail-closed)", err
		h.logRefusal(w, r, refusal)
		// Deliberately incurious about WHY, on the wire. An operator reading the log line knows
		// whether to fix Registry or the key; the caller learns only that Themis would not act.
		writeProblem(w, http.StatusForbidden, "Forbidden",
			"the product this Finding belongs to could not be established, so the write was refused")
		return false
	}
	if !p.HasProductScope(productID) {
		refusal.reason = "key is scoped to a different product"
		h.logRefusal(w, r, refusal)
		writeProblem(w, http.StatusForbidden, "Forbidden",
			"this key is not scoped to the product this Finding belongs to")
		return false
	}
	return true
}

// writeRefusal is what the log is told about a refused write and the response is not. A struct
// rather than six positional strings: `findingID`, `releaseID`, `productID` and `reason` are all
// strings, so a swapped pair would compile and quietly mislabel an audit line.
type writeRefusal struct {
	principal auth.Principal
	findingID string
	releaseID string
	productID string // the product that owns the Finding — set only once it resolved
	reason    string
	err       error
}

// logRefusal records the half of an authorization refusal the response withholds (R1: one call
// tees console + OTel). Only the key ID identifies the caller — never the token, and no field
// here carries anything the principal itself supplied.
func (h *Handler) logRefusal(w http.ResponseWriter, r *http.Request, ref writeRefusal) {
	fields := []observability.Field{
		observability.String("reason", ref.reason),
		observability.String("key_id", ref.principal.KeyID),
		observability.String("finding_id", ref.findingID),
		observability.String("method", r.Method),
		observability.String("path", r.URL.Path),
		observability.String("correlation_id", correlationID(w, r)),
	}
	if ref.releaseID != "" {
		fields = append(fields, observability.String("release_id", ref.releaseID))
	}
	// The owning product goes to the LOG and never to the wire: "which product would have been
	// required" is the operator's whole question on a wrong-product refusal, and is exactly what
	// the caller may not be told.
	if ref.productID != "" {
		fields = append(fields, observability.String("owning_product_id", ref.productID))
	}
	if ref.err != nil {
		fields = append(fields, observability.Err(ref.err))
	}
	// Warn, not Error: a refused write is the gate working. It becomes an operator's problem only
	// when it repeats, which is what makes it worth a level above Info.
	h.logger.Warn("governance write refused", fields...)
}

// correlationID reads the id RequestLogger derived for this request (it echoes it on the
// response before the handler runs) and falls back to whatever the caller sent, so a refusal can
// be lined up with the request record even on a node that mounts no request logger.
func correlationID(w http.ResponseWriter, r *http.Request) string {
	if cid := w.Header().Get(observability.CorrelationHeader); cid != "" {
		return cid
	}
	return r.Header.Get(observability.CorrelationHeader)
}

// productOfFinding resolves the product a Finding belongs to: Finding → release → product. The
// first hop is Governance's own store, the second the Registry read seam. The release id is
// returned beside the product because a fail-closed refusal is logged with it — the operator's
// first question is which release could not be resolved.
func (h *Handler) productOfFinding(ctx context.Context, findingID string) (product, release string, err error) {
	f, err := h.read.GetFinding(ctx, domain.FindingID(findingID))
	if err != nil {
		return "", "", err
	}
	if h.products == nil {
		return "", f.ReleaseID(), errors.New("the Registry read seam is not configured on this node")
	}
	product, err = h.products.ProductOfRelease(ctx, f.ReleaseID())
	return product, f.ReleaseID(), err
}

// --- writes (triage) -----------------------------------------------------------------

// RaiseProposal handles POST /findings/{id}/proposals.
func (h *Handler) RaiseProposal(w http.ResponseWriter, r *http.Request, id string) {
	if !h.authorizeGovernanceWrite(w, r, id) {
		return
	}
	var body gen.RaiseProposalRequest
	if !decode(w, r, &body) {
		return
	}
	if !domain.Stance(body.Stance).Valid() {
		writeProblem(w, http.StatusBadRequest, "invalid stance", "unknown stance "+body.Stance)
		return
	}
	proposer, err := proposerFrom(r.Context(), body)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid proposer", err.Error())
		return
	}
	rationale := ""
	if body.Rationale != nil {
		rationale = *body.Rationale
	}
	// A human's proposal is Asserted: a declaration Themis cannot re-derive. It changes no
	// behaviour today — a non-system proposal is never policy-auto-accepted regardless — but
	// it states the evidence honestly rather than leaving it unset.
	var pid domain.ProposalID
	if body.Evidence != nil {
		// EDR-HARNESS-01 (D-I-5): a HUMAN proposal whose evidence basis is a
		// commissioned harness execution. The trust class is the one the
		// intake DERIVED; Governance refuses any other. The service checks
		// the commission correspondence and Business-Verifies the refs.
		pid, err = h.write.RaiseHarnessProposal(r.Context(), domain.FindingID(id), proposer, domain.Stance(body.Stance), rationale, fromHarnessEvidence(*body.Evidence), harnessTrust(body))
		if err != nil {
			writeHarnessErr(w, "cannot raise proposal", err)
			return
		}
	} else {
		// The evidence class follows the proposer (audit 2026-10-14, A2): a human's word is
		// Asserted; a model's is Inferred, the class the constitutional bar keys on (EDR-TRUST-01
		// T4). Stamping an AI proposal Asserted left only the proposer check between it and
		// auto-accept, and recorded a different class than RecommendPosition does for the same claim.
		trust := value.TrustAsserted
		if proposer.Kind == domain.ActorAI {
			trust = value.TrustInferred
		}
		pid, err = h.write.RaiseProposal(r.Context(), domain.FindingID(id), proposer, domain.Stance(body.Stance), rationale, trust)
		if err != nil {
			writeErr(w, "cannot raise proposal", err)
			return
		}
	}
	pidStr := string(pid)
	writeJSON(w, http.StatusCreated, gen.RaiseProposalResponse{ProposalId: &pidStr})
}

// AcceptProposal handles POST /findings/{id}/proposals/{proposalId}/accept.
func (h *Handler) AcceptProposal(w http.ResponseWriter, r *http.Request, id, proposalID string) {
	if !h.authorizeGovernanceWrite(w, r, id) {
		return
	}
	decider, terms, ok := decisionFrom(w, r)
	if !ok {
		return
	}
	if len(terms.CopyTo) > 0 {
		// Every pick is judged BEFORE the decision is recorded (EDR-SYNC-01 D9): one Finding
		// outside the product refuses the whole request, so nothing is half done.
		if h.scope == nil {
			writeProblem(w, http.StatusServiceUnavailable, "copy unavailable",
				"no Registry seam is configured (THEMIS_REGISTRY_URL), so the product of the copy targets cannot be checked")
			return
		}
		if err := h.scope.CheckCopyTargets(r.Context(), domain.FindingID(id), terms.CopyTo); err != nil {
			writeErr(w, "cannot copy the decision", err)
			return
		}
	}
	if err := h.write.AcceptProposalWith(r.Context(), domain.FindingID(id), domain.ProposalID(proposalID), decider, terms); err != nil {
		writeErr(w, "cannot accept proposal", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// RejectProposal handles POST /findings/{id}/proposals/{proposalId}/reject.
func (h *Handler) RejectProposal(w http.ResponseWriter, r *http.Request, id, proposalID string) {
	if !h.authorizeGovernanceWrite(w, r, id) {
		return
	}
	decider, ok := deciderFrom(w, r)
	if !ok {
		return
	}
	if err := h.write.RejectProposal(r.Context(), domain.FindingID(id), domain.ProposalID(proposalID), decider); err != nil {
		writeErr(w, "cannot reject proposal", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ResolveFinding handles POST /findings/{id}/resolve.
func (h *Handler) ResolveFinding(w http.ResponseWriter, r *http.Request, id string) {
	if !h.authorizeGovernanceWrite(w, r, id) {
		return
	}
	if err := h.write.ResolveFinding(r.Context(), domain.FindingID(id)); err != nil {
		writeErr(w, "cannot resolve finding", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ReopenFinding handles POST /findings/{id}/reopen.
func (h *Handler) ReopenFinding(w http.ResponseWriter, r *http.Request, id string) {
	if !h.authorizeGovernanceWrite(w, r, id) {
		return
	}
	if err := h.write.ReopenFinding(r.Context(), domain.FindingID(id)); err != nil {
		writeErr(w, "cannot reopen finding", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ArchiveFinding handles POST /findings/{id}/archive.
func (h *Handler) ArchiveFinding(w http.ResponseWriter, r *http.Request, id string) {
	if !h.authorizeGovernanceWrite(w, r, id) {
		return
	}
	if err := h.write.ArchiveFinding(r.Context(), domain.FindingID(id)); err != nil {
		writeErr(w, "cannot archive finding", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// The two headers carrying why no proposal was produced on a 204 (AI-204-1). Advisory metadata,
// not a contract: an absent header simply means an older node. They are the SAME two headers the
// Gateway sets, re-emitted unflattened — a consumer switches on the reason and displays the
// detail, and neither has to parse the other out of one string.
const (
	aiReasonHeader = "X-Themis-AI-Reason"
	aiDetailHeader = "X-Themis-AI-Detail"
)

// RecommendPosition handles POST /findings/{id}/recommend — the on-demand AI seam
// (D8/D13, Revision 2). It invokes the Intelligence Gateway (when enabled) and records
// an ADVISORY AI proposal, never auto-accepted. When AI is disabled, unavailable, or
// declines, it returns 204 (no proposal) — the pipeline is unaffected.
func (h *Handler) RecommendPosition(w http.ResponseWriter, r *http.Request, id string) {
	// Gated like any other write: it RECORDS an advisory AI proposal on the Finding.
	if !h.authorizeGovernanceWrite(w, r, id) {
		return
	}
	pid, produced, no, err := h.write.RecommendPosition(r.Context(), domain.FindingID(id))
	if err != nil {
		writeErr(w, "cannot recommend position", err)
		return
	}
	if !produced {
		// WHY, on the 204 (AI-204-1). "the model correctly declined" and "the provider is down"
		// are the same status code and opposite operator actions; a caller that ignores the
		// headers behaves exactly as before.
		if no.Reason != "" {
			w.Header().Set(aiReasonHeader, no.Reason)
		}
		if d := headerText(no.Detail); d != "" {
			w.Header().Set(aiDetailHeader, d)
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	pidStr := string(pid)
	writeJSON(w, http.StatusCreated, gen.RaiseProposalResponse{ProposalId: &pidStr})
}

// --- mappers + helpers ---------------------------------------------------------------

func toFindingView(f domain.Finding) gen.FindingView {
	id, rel, fl, cve, stage := string(f.ID()), f.ReleaseID(), f.FaultlineID(), f.CVE(), string(f.Stage())

	// ACTIVE components only. This view feeds the drawer and, through the assessment, the AI's
	// grounding — a withdrawn twin in either is a match the estate has already retracted
	// (KN-SCAN-4(b)). The aggregate keeps the row; no projection shows it.
	comps := toComponents(f.ActiveComponents())
	positions := make([]gen.PositionView, 0, len(f.Positions()))
	for _, p := range f.Positions() {
		positions = append(positions, toPositionView(p))
	}
	proposals := make([]gen.ProposalView, 0, len(f.Proposals()))
	for _, p := range f.Proposals() {
		proposals = append(proposals, toProposalView(p))
	}
	commissions := make([]gen.CommissionView, 0, len(f.Commissions()))
	for _, c := range f.Commissions() {
		commissions = append(commissions, toCommissionView(c))
	}

	view := gen.FindingView{
		Id: &id, ReleaseId: &rel, FaultlineId: &fl, Cve: &cve, Stage: &stage,
		Components: &comps, Positions: &positions, Proposals: &proposals, Commissions: &commissions,
	}
	if cur, ok := f.CurrentPosition(); ok {
		cv := toPositionView(cur)
		view.CurrentPosition = &cv
	}
	if since, reason, ok := f.DispositionStale(); ok {
		view.DispositionStale = &gen.DispositionStale{Since: since, Reason: reason}
	}
	return view
}

func toPositionView(p domain.Position) gen.PositionView {
	version := p.Version()
	at := p.EstablishedAt()
	v := gen.PositionView{
		Version:            &version,
		Stance:             strptr(string(p.Stance())),
		Rationale:          strptr(p.Rationale()),
		ActorKind:          strptr(string(p.Actor().Kind)),
		ActorId:            strptr(p.Actor().ID),
		AcceptedProposalId: strptr(string(p.Inputs().AcceptedProposalID)),
		FaultlineRef:       strptr(p.Inputs().FaultlineRef),
		EstablishedAt:      &at,
	}
	in := p.Inputs()
	if !in.ReviewBy.IsZero() {
		rb := in.ReviewBy
		v.ReviewBy = &rb
	}
	if in.Owner != "" {
		v.Owner = strptr(in.Owner)
	}
	if in.Treatment != "" {
		tr := gen.PositionViewTreatment(in.Treatment)
		v.Treatment = &tr
	}
	if in.Proof != "" {
		v.Proof = strptr(in.Proof)
	}
	scope := gen.PositionViewScope(p.Scope())
	v.Scope = &scope
	if src, ok := p.PropagatedFrom(); ok {
		v.PropagatedFromFindingId = strptr(string(src.FindingID))
		ver := src.Version
		v.PropagatedFromVersion = &ver
	}
	return v
}

func toProposalView(p domain.GovernanceProposal) gen.ProposalView {
	raised := p.RaisedAt()
	v := gen.ProposalView{
		Id:           strptr(string(p.ID())),
		ProposerKind: strptr(string(p.Proposer().Kind)),
		ProposerId:   strptr(p.Proposer().ID),
		Stance:       strptr(string(p.Stance())),
		Rationale:    strptr(p.Rationale()),
		RaisedAt:     &raised,
		Status:       strptr(string(p.Status())),
		DecidedKind:  strptr(string(p.DecidedBy().Kind)),
		DecidedId:    strptr(p.DecidedBy().ID),
		// The trust class this proposal rests on (T2/T3). It is what the constitutional check
		// (T4) turns on, and it was invisible: a human was shown an AI proposal and a system
		// proposal side by side with nothing distinguishing re-derivable fact from a model's
		// reasoning. A guarantee nobody can see is one nobody can act on.
		EvidenceTrust: strptr(string(p.EvidenceTrust())),
	}
	if ev := p.HarnessEvidence(); ev != nil {
		v.CommissionId = strptr(string(ev.CommissionID))
		v.HarnessEvidence = toHarnessEvidenceView(ev)
	}
	return v
}

// toComponents maps matched components to the wire shape, carrying `source` — the only key that
// joins a component to its published fix (AI-GROUND-1).
func toComponents(in []domain.MatchedComponent) []gen.Component {
	out := make([]gen.Component, 0, len(in))
	for _, c := range in {
		out = append(out, gen.Component{
			Purl: strptr(c.PURL), Name: strptr(c.Name), Version: strptr(c.Version),
			Ecosystem: strptr(c.Ecosystem), Source: strptr(c.Source),
			ClaimClass: strptr(c.ClaimClass), DetectionOrigin: strptr(c.DetectionOrigin),
			VerdictState: verdictStatePtr(c.VerdictState), VerdictGrade: verdictGradePtr(c.VerdictGrade),
			VerdictReason:     strptr(c.VerdictReason),
			VerdictReasonCode: verdictReasonCodePtr(c.VerdictReasonCode),
			VersionStatus:     versionStatusPtr(c),
		})
	}
	return out
}

// toFixedVersions maps the selected fixes to the wire shape, carrying the fix's WORLD so a
// consumer can pair each fix with the occurrence it applies to (EDR-VERDICT-01 D8) instead of
// guessing from version shape.
func toFixedVersions(in []app.FixedVersion) []gen.FixedVersion {
	out := make([]gen.FixedVersion, 0, len(in))
	for _, f := range in {
		pkg, ver := f.Package, f.Version
		fv := gen.FixedVersion{Package: &pkg, Version: &ver}
		if f.Ecosystem != "" {
			eco := f.Ecosystem
			fv.Ecosystem = &eco
		}
		if f.Vendor != "" {
			vendor := f.Vendor
			fv.Vendor = &vendor
		}
		out = append(out, fv)
	}
	return out
}

func toPostureEntry(e app.PostureEntry) gen.PostureEntry {
	has := e.HasPosition
	base := e.BaseScore
	mult := float32(e.Multiplier)
	eff := e.EffectivePriority
	res := e.ResidualPriority
	open := e.OpenCarriers
	out := gen.PostureEntry{
		FindingId:         strptr(string(e.FindingID)),
		FaultlineId:       strptr(e.FaultlineID),
		Cve:               strptr(e.CVE),
		Stage:             strptr(string(e.Stage)),
		Stance:            strptr(string(e.Stance)),
		HasPosition:       &has,
		BaseScore:         &base,
		BlastMultiplier:   &mult,
		EffectivePriority: &eff,
		ResidualPriority:  &res,
		OpenCarriers:      &open,
	}
	if e.PositionVersion > 0 {
		pv := e.PositionVersion
		out.PositionVersion = &pv
	}
	if !e.StaleSince.IsZero() {
		since, reason := e.StaleSince, e.StaleReason
		out.DispositionStale = &gen.DispositionStale{Since: since, Reason: reason}
	}
	if e.PositionRationale != "" {
		pr := e.PositionRationale
		out.PositionRationale = &pr
	}
	if e.ReleaseID != "" {
		out.ReleaseId = strptr(e.ReleaseID)
	}
	if e.DecidedByKind != "" {
		out.DecidedByKind = strptr(string(e.DecidedByKind))
	}
	// The two severities of the CVE list (EDR-GUI-02 D13 amendment): the source's and Themis's,
	// each with its qualitative rating so every consumer reads the same band for the same number.
	if e.OriginalScore != nil {
		v := *e.OriginalScore
		out.OriginalScore, out.OriginalSeverity = &v, strptr(domain.ScoreBand(v))
	}
	if e.ExpertScore != nil {
		v := *e.ExpertScore
		out.ExpertScore, out.ExpertSeverity = &v, strptr(domain.ScoreBand(v))
	}
	if e.OwnerSeverity != nil {
		o := toOwnerSeverity(*e.OwnerSeverity)
		if e.SeverityReview != "" {
			o.ReviewReason = strptr(e.SeverityReview)
		}
		out.OwnerSeverity = &o
	}
	if e.ExpertStatus != "" {
		out.ExpertStatus = strptr(e.ExpertStatus)
	}
	if e.ScoreState != "" {
		out.ScoreState = strptr(e.ScoreState)
	}
	if !e.DecidedAt.IsZero() {
		at := e.DecidedAt
		out.DecidedAt = &at
	}
	if e.SLA != nil {
		sla := toSLAStatus(*e.SLA)
		out.Sla = &sla
	}
	if e.AITriage != nil {
		out.AiTriage = &gen.AITriageMark{
			Outcome: gen.AITriageMarkOutcome(e.AITriage.Outcome), Reason: optStr(e.AITriage.Reason),
			ProposalId: optStr(string(e.AITriage.ProposalID)), RecordedAt: e.AITriage.RecordedAt,
		}
	}
	if len(e.Components) > 0 {
		comps := toComponents(e.Components)
		out.Components = &comps
	}
	// The band and the per-component fix selection (DASH-2 / PLAN-3): what turns this rollup from
	// a list of ids into something a dashboard can render in one call.
	if e.Band != "" {
		band := e.Band
		out.Band = &band
	}
	if len(e.Fixes) > 0 {
		fixes := toFixedVersions(e.Fixes)
		out.Fixes = &fixes
	}
	// Omitted when the Position rests on Observed evidence — an absent reservation reads as
	// "nothing to caveat", which is exactly right, and keeps the common row unchanged.
	if e.Reservation != "" {
		r := gen.PostureEntryReservation(e.Reservation)
		out.Reservation = &r
	}
	return out
}

// Actor-id provenance prefixes (EDR-SECURITY-01 D10, DEF_GOV_DECIDER_UNVERIFIED). Every actor id
// Governance records through the API carries one, so the recorded provenance is machine-readable
// and a decision can never be mistaken for authenticated when authentication did not happen.
const (
	// authenticatedActorPrefix marks an id derived from the AUTHENTICATED principal. Only the
	// server can produce it — no request body reaches this form.
	authenticatedActorPrefix = "key:"
	// unauthenticatedActorPrefix marks a caller-declared id accepted because auth is disabled
	// (single-context dev). It is deliberately ugly: an unverified identity must not be able to
	// look like a verified one, and the prefix is applied whatever the caller sends, so a body
	// claiming "key:…" becomes "dev:key:…" rather than forging provenance.
	unauthenticatedActorPrefix = "dev:"
)

// actorProvenance resolves the identity a Governance record is attributed to, binding it to the
// authenticated principal wherever one exists.
//
// WHY THIS EXISTS. Until 2026-09-21 the recorded actor was whatever string the caller sent. The
// API key authenticated the CALLER and the audit trail recorded a self-declaration, with nothing
// relating the two — so any string at all landed as the person who authorized a governed change.
// It was found the way these things are found: a cleanup command was pasted with its example
// value intact and 138 rejections were recorded as decided by `your.name@example.com`.
//
// The identity was already there and already named for this: `auth.Principal.KeyID` is documented
// as "the auditable actor id (CON-0016 traceability)". The gap was that this package never read it.
//
// The invariant: every recorded actor id is explicit, machine-identifiable, and states whether
// authentication actually happened. Auth is optional by design (`THEMIS_AUTH_DATABASE_DSN` unset
// = disabled for single-context dev), so the unauthenticated path is supported rather than
// refused — but it is MARKED, never silently dressed up as a production identity. `ok` is false
// only when nothing at all identifies the actor.
func actorProvenance(ctx context.Context, declared string) (string, bool) {
	if p, ok := auth.PrincipalFrom(ctx); ok && p.KeyID != "" {
		// The principal wins outright and the declared value is ignored: a value the server
		// cannot verify must not be able to overwrite one it can.
		return authenticatedActorPrefix + p.KeyID, true
	}
	declared = strings.TrimSpace(declared)
	if declared == "" {
		return "", false
	}
	return unauthenticatedActorPrefix + declared, true
}

// proposerFrom builds the proposer actor from the request (human by default; ai allowed).
// system/policy are internal-only proposers and are refused at the API boundary.
//
// The proposer is bound to the authenticated principal for the same reason the decider is: a
// raised proposal is an audit record too, and this function used to DEFAULT the id to the literal
// "api" — provenance fabricated from no input whatever. Unlike the decider path it still accepts
// a missing id, because proposal-raising has always worked without one and breaking that is not
// this change's business; what it records instead is `dev:api`, which is honest about being an
// unauthenticated caller that declared nothing.
func proposerFrom(ctx context.Context, body gen.RaiseProposalRequest) (domain.Actor, error) {
	kind := domain.ActorHuman
	if body.ProposerKind != nil && *body.ProposerKind != "" {
		switch domain.ActorKind(*body.ProposerKind) {
		case domain.ActorHuman:
			kind = domain.ActorHuman
		case domain.ActorAI:
			kind = domain.ActorAI
		default:
			return domain.Actor{}, errors.New("proposer must be human or ai")
		}
	}
	declared := "api"
	if body.ProposerId != nil && *body.ProposerId != "" {
		declared = *body.ProposerId
	}
	id, ok := actorProvenance(ctx, declared)
	if !ok {
		return domain.Actor{}, errors.New("proposer identity could not be established")
	}
	return domain.Actor{Kind: kind, ID: id}, nil
}

// deciderFrom builds the deciding actor from the request body — the authorization-hook
// seam. Only a human decider is accepted via the API; a missing actor id is a bad request.
func deciderFrom(w http.ResponseWriter, r *http.Request) (domain.Actor, bool) {
	actor, _, ok := decisionFrom(w, r)
	return actor, ok
}

// decisionFrom decodes the decider AND the acceptance terms: the optional review-by date, and
// for an acceptance the owner, treatment and proof (EDR-REMEDIATION-01 D2). Kept separate from
// deciderFrom so the reject path — which has no shelf life to state — is not handed fields it
// would have to ignore. The domain judges the terms; this only carries them.
func decisionFrom(w http.ResponseWriter, r *http.Request) (domain.Actor, domain.AcceptanceTerms, bool) {
	var body gen.DecisionRequest
	if !decode(w, r, &body) {
		return domain.Actor{}, domain.AcceptanceTerms{}, false
	}
	var terms domain.AcceptanceTerms
	if body.ReviewBy != nil && !body.ReviewBy.IsZero() {
		terms.ReviewBy = body.ReviewBy.UTC()
	}
	if body.Owner != nil {
		terms.Owner = *body.Owner
	}
	if body.Treatment != nil {
		terms.Treatment = domain.Treatment(*body.Treatment)
	}
	if body.Proof != nil {
		terms.Proof = *body.Proof
	}
	if body.Scope != nil {
		// Validated by the domain (ErrInvalidScope → 400): the wire enum is advisory, the closed
		// set is the aggregate's.
		terms.Scope = domain.DecisionScope(*body.Scope)
	}
	if body.CopyTo != nil {
		for _, id := range *body.CopyTo {
			terms.CopyTo = append(terms.CopyTo, domain.FindingID(id))
		}
	}
	actor, ok := deciderActorFrom(w, r, &body)
	return actor, terms, ok
}

func deciderActorFrom(w http.ResponseWriter, r *http.Request, body *gen.DecisionRequest) (domain.Actor, bool) {
	// Bound to the authenticated principal when there is one; `actor_id` is then ignored, because
	// the server must not record an identity it cannot verify over one it can. With auth disabled
	// the declared id is accepted and marked `dev:`.
	id, ok := actorProvenance(r.Context(), body.ActorId)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "invalid decider",
			"actor_id is required when authentication is disabled")
		return domain.Actor{}, false
	}
	// The API accepts only human or ai deciders; policy/system are internal-only. The
	// ADR-fixed authority rule (only a human or a Governance-owned policy may decide —
	// D11) is enforced in the app, so an ai decider is refused there with 403.
	kind := domain.ActorHuman
	if body.ActorKind != nil && *body.ActorKind != "" {
		switch domain.ActorKind(*body.ActorKind) {
		case domain.ActorHuman:
			kind = domain.ActorHuman
		case domain.ActorAI:
			kind = domain.ActorAI
		default:
			writeProblem(w, http.StatusBadRequest, "invalid decider", "decider must be human or ai")
			return domain.Actor{}, false
		}
	}
	return domain.Actor{Kind: kind, ID: id}, true
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid request body", err.Error())
		return false
	}
	return true
}

// writeErr maps a service error to the Problem envelope with the right status.
func writeErr(w http.ResponseWriter, title string, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound), errors.Is(err, domain.ErrProposalNotFound):
		writeProblem(w, http.StatusNotFound, title, err.Error())
	case errors.Is(err, app.ErrUnauthorized):
		writeProblem(w, http.StatusForbidden, title, err.Error())
	case errors.Is(err, domain.ErrOwnerRequired), errors.Is(err, domain.ErrInvalidTreatment),
		errors.Is(err, domain.ErrTermsNotApplicable), errors.Is(err, domain.ErrInvalidScope),
		errors.Is(err, domain.ErrScopeAndCopy), errors.Is(err, app.ErrCopyTargetInvalid):
		writeProblem(w, http.StatusBadRequest, title, err.Error())
	case errors.Is(err, domain.ErrIllegalTransition),
		errors.Is(err, domain.ErrProposalNotOpen),
		errors.Is(err, domain.ErrDuplicateProposal):
		writeProblem(w, http.StatusConflict, title, err.Error())
	default:
		writeProblem(w, http.StatusInternalServerError, title, err.Error())
	}
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func writeProblem(w http.ResponseWriter, status int, title, detail string) {
	writeJSON(w, status, gen.Problem{Title: &title, Detail: &detail})
}

func strptr(s string) *string { return &s }

// verdictStatePtr / verdictGradePtr map the mirrored verdict onto the wire enums, omitting
// empty values so a pre-feature row serializes exactly as before (absent = open, fail-safe).
func verdictStatePtr(s string) *gen.ComponentVerdictState {
	if s == "" {
		return nil
	}
	v := gen.ComponentVerdictState(s)
	return &v
}

func verdictReasonCodePtr(s string) *gen.ComponentVerdictReasonCode {
	if s == "" {
		return nil
	}
	v := gen.ComponentVerdictReasonCode(s)
	return &v
}

// versionStatusPtr states the engine's word about a component's version (EDR-PSIRT-02 D5): the
// label that tells "cannot tell" apart from "affected" on an open occurrence.
func versionStatusPtr(c domain.MatchedComponent) *gen.ComponentVersionStatus {
	v := gen.ComponentVersionStatus(domain.VersionStatusOf(c.VerdictState, c.VerdictReasonCode))
	return &v
}

func verdictGradePtr(s string) *gen.ComponentVerdictGrade {
	if s == "" {
		return nil
	}
	v := gen.ComponentVerdictGrade(s)
	return &v
}

// headerText makes a free-text diagnostic safe to carry in an HTTP header VALUE.
//
// Header values are effectively latin-1 at the browser boundary (RFC 9110 leaves non-ASCII
// opaque), so UTF-8 punctuation arrives mangled. Measured on the deployment 2026-09-22: the
// dashboard rendered "zero carriers) â no evidence any component carries the flaw" for a
// detail whose JSON-delivered twin on the same page was perfect. The domain writes good UTF-8;
// it is the TRANSPORT that cannot carry it, so the folding belongs at this boundary and nowhere
// else — the log keeps the original text either way.
//
// The reason header needs none of this: it is a closed ASCII taxonomy by construction.
//
// Duplicated from the Intelligence adapter DELIBERATELY: the two are different bounded
// contexts and may not import each other, and a shared package for twenty lines of
// transport hygiene would be a worse trade than the copy.
func headerText(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\u2014' || r == '\u2013' || r == '\u2212':
			b.WriteByte('-')
		case r == '\u2019' || r == '\u2018':
			b.WriteByte('\'')
		case r == '\u201c' || r == '\u201d':
			b.WriteByte('"')
		case r == '\u2026':
			b.WriteString("...")
		case r < 0x20 || r > 0x7e:
			// Anything else outside printable ASCII is dropped rather than mangled. A header is
			// a diagnostic pointer, not the record; mojibake in the operator's face is worse
			// than a missing glyph, and the full string is in the telemetry.
			continue
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}
