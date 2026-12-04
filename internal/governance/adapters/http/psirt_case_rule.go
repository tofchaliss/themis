package http

import (
	"net/http"

	"github.com/themis-project/themis/internal/governance/adapters/http/gen"
	"github.com/themis-project/themis/internal/governance/app"
	"github.com/themis-project/themis/internal/governance/domain"
	"github.com/themis-project/themis/internal/platform/auth"
)

// The case rule surface (EDR-PSIRT-02 D13; step I5 part 2). Reading the rule and what it did
// needs any key. Setting it is admin: the rule opens cases across every product.

// WithCaseRule attaches the rule service behind /psirt/case-rule and /psirt/case-signals.
// Nil ⇒ 503.
func (h *Handler) WithCaseRule(s *app.CaseRuleService) *Handler {
	h.caseRule = s
	return h
}

func (h *Handler) caseRuleReady(w http.ResponseWriter) bool {
	if h.caseRule == nil {
		writeProblem(w, http.StatusServiceUnavailable, "PSIRT case rule unavailable", "the PSIRT case rule is not wired on this node")
		return false
	}
	return true
}

// GetPSIRTCaseRule handles GET /psirt/case-rule.
func (h *Handler) GetPSIRTCaseRule(w http.ResponseWriter, r *http.Request) {
	if h.caseRuleReady(w) {
		h.writeCaseRule(w, r)
	}
}

// writeCaseRule answers the setting in force with the settings before it.
func (h *Handler) writeCaseRule(w http.ResponseWriter, r *http.Request) {
	inForce, err := h.caseRule.InForce(r.Context())
	if err != nil {
		writeCaseErr(w, "cannot read the case rule", err)
		return
	}
	history, err := h.caseRule.History(r.Context())
	if err != nil {
		writeCaseErr(w, "cannot read the case rule", err)
		return
	}
	out := gen.PSIRTCaseRule{InForce: toCaseRuleView(inForce), History: make([]gen.PSIRTCaseRuleVersion, 0, len(history))}
	for _, v := range history {
		out.History = append(out.History, toCaseRuleView(v))
	}
	writeJSON(w, http.StatusOK, out)
}

// PutPSIRTCaseRule handles PUT /psirt/case-rule.
func (h *Handler) PutPSIRTCaseRule(w http.ResponseWriter, r *http.Request) {
	var body gen.PSIRTCaseRuleSet
	if !decode(w, r, &body) {
		return
	}
	if p, ok := auth.PrincipalFrom(r.Context()); ok && !p.IsAdmin() {
		writeProblem(w, http.StatusForbidden, "Forbidden", "setting the PSIRT case rule requires "+auth.ScopeAdmin)
		return
	}
	if !h.caseRuleReady(w) {
		return
	}
	actor, ok := actorProvenance(r.Context(), derefStr(body.ActorId))
	if !ok {
		writeProblem(w, http.StatusBadRequest, "invalid actor", "actor_id is required when authentication is disabled")
		return
	}
	rule := domain.CaseRule{Enabled: body.Enabled, OnSeverity: derefBool(body.OnSeverity), OnKnownExploited: derefBool(body.OnKnownExploited)}
	if _, err := h.caseRule.Set(r.Context(), rule, derefStr(body.Note), actor); err != nil {
		writeCaseErr(w, "cannot set the case rule", err)
		return
	}
	h.writeCaseRule(w, r)
}

// ListPSIRTCaseSignals handles GET /psirt/case-signals.
func (h *Handler) ListPSIRTCaseSignals(w http.ResponseWriter, r *http.Request, params gen.ListPSIRTCaseSignalsParams) {
	if !h.caseRuleReady(w) {
		return
	}
	limit := 0
	if params.Limit != nil {
		limit = *params.Limit
	}
	list, err := h.caseRule.Signals(r.Context(), derefStr(params.Cve), limit)
	if err != nil {
		writeCaseErr(w, "cannot read the case signals", err)
		return
	}
	out := make([]gen.PSIRTCaseSignal, 0, len(list))
	for _, s := range list {
		item := gen.PSIRTCaseSignal{
			Id: s.ID, Cve: s.CVE, Kind: gen.PSIRTCaseSignalKind(s.Kind), NotedAt: s.NotedAt, Settled: s.Settled,
			FindingId: optStr(string(s.FindingID)), From: optStr(s.From), To: optStr(s.To),
			Reason: optStr(s.Reason), CaseId: optStr(string(s.CaseID)),
		}
		if s.Settled {
			outcome := gen.PSIRTCaseSignalOutcome(s.Outcome)
			item.Outcome, item.SettledAt = &outcome, timeptrIf(s.SettledAt)
		}
		out = append(out, item)
	}
	writeJSON(w, http.StatusOK, out)
}

func toCaseRuleView(v domain.CaseRuleVersion) gen.PSIRTCaseRuleVersion {
	return gen.PSIRTCaseRuleVersion{
		Version: v.Version, Enabled: v.Rule.Enabled, OnSeverity: v.Rule.OnSeverity, OnKnownExploited: v.Rule.OnKnownExploited,
		SetBy: optStr(v.SetBy), SetAt: timeptrIf(v.SetAt), Note: optStr(v.Note),
	}
}

func derefBool(p *bool) bool { return p != nil && *p }
