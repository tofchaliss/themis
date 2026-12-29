package http

import (
	"net/http"

	"github.com/themis-project/themis/internal/intelligence/adapters/http/gen"
	"github.com/themis-project/themis/internal/platform/observability"
)

const (
	defaultMonitoringDays = 7
	maxMonitoringDays     = 90
)

// GetMonitoring handles GET /monitoring, the numbers behind the AI health page.
func (h *Handler) GetMonitoring(w http.ResponseWriter, r *http.Request, params gen.GetMonitoringParams) {
	if h.monitor == nil {
		writeProblem(w, http.StatusNotFound, "AI monitoring not enabled",
			"this node runs without a database; set THEMIS_DATABASE_DSN on the Intelligence node")
		return
	}
	days := defaultMonitoringDays
	if params.Days != nil {
		days = *params.Days
	}
	if days < 1 || days > maxMonitoringDays {
		writeProblem(w, http.StatusBadRequest, "days out of range", "days must be 1 to 90")
		return
	}
	rep, err := h.monitor.Report(r.Context(), days)
	if err != nil {
		h.logger.Error("AI monitoring report failed", observability.Err(err))
		writeProblem(w, http.StatusInternalServerError, "the AI call log could not be read", "")
		return
	}
	out := gen.Monitoring{
		Days: rep.Days, MaxP95Seconds: rep.MaxP95Seconds, MaxErrorPercent: rep.MaxErrorPercent,
		Calls: rep.Totals.Calls, Failed: rep.Totals.Failed, Cut: rep.Totals.Cut,
		RecommendP95Seconds: rep.Totals.RecommendP95Seconds, FindingsUnread: rep.FindingsUnread,
		// Built non-nil, so an empty report serializes as [] and not null.
		Prompts:   make([]gen.PromptUse, 0, len(rep.Groups)),
		Decisions: make([]gen.PromptDecisions, 0, len(rep.Decisions)),
		Warnings:  make([]gen.MonitoringWarning, 0, len(rep.Warnings)),
	}
	for _, g := range rep.Groups {
		out.Prompts = append(out.Prompts, gen.PromptUse{
			Capability: g.Capability, PromptVersion: g.PromptVersion, Model: g.Model,
			Calls: g.Calls, Answered: g.Answered, Declined: g.Declined, Failed: g.Failed, Cut: g.Cut,
			TypicalSeconds: g.TypicalSeconds, P95Seconds: g.P95Seconds, AverageTokens: g.AverageToks, LastUsed: g.LastUsed,
		})
	}
	for _, d := range rep.Decisions {
		out.Decisions = append(out.Decisions, gen.PromptDecisions{
			PromptVersion: d.PromptVersion, Proposed: d.Proposed, Accepted: d.Accepted, Rejected: d.Rejected, Waiting: d.Waiting,
			ConfidenceAccepted: d.ConfidenceAccepted, ConfidenceRejected: d.ConfidenceRejected,
		})
	}
	for _, x := range rep.Warnings {
		out.Warnings = append(out.Warnings, gen.MonitoringWarning{Code: gen.MonitoringWarningCode(x.Code), Message: x.Message})
	}
	writeJSON(w, http.StatusOK, out)
}
