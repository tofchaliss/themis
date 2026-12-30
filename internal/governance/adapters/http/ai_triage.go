package http

import (
	"net/http"
	"time"

	"github.com/themis-project/themis/internal/governance/adapters/http/gen"
	"github.com/themis-project/themis/internal/governance/app"
)

// The AI first-look read (EDR-AITRIAGE-01): the worker's switch, the use of its daily limit,
// who still waits, and the one outcome per (Finding, SLA period). Read-only, any key.

// GetAITriage serves the status and the outcomes recorded since `since`.
func (h *Handler) GetAITriage(w http.ResponseWriter, r *http.Request, params gen.GetAITriageParams) {
	if h.aiTriage == nil {
		writeProblem(w, http.StatusServiceUnavailable, "AI triage unavailable", "the AI triage service is not wired on this node")
		return
	}
	var since time.Time
	if params.Since != nil {
		since = *params.Since
	}
	limit := 0
	if params.Limit != nil {
		limit = *params.Limit
	}
	st, err := h.aiTriage.Status(r.Context(), since, limit)
	if err != nil {
		writeErr(w, "read AI triage", err)
		return
	}
	out := gen.AITriageStatus{
		Enabled: st.Enabled, DailyLimit: st.DailyLimit, AskedInWindow: st.AskedInWindow, Waiting: st.Waiting, Since: st.Since,
		Counts: gen.AITriageCounts{
			Proposed: st.Counts[app.AITriageProposed], Skipped: st.Counts[app.AITriageSkipped], NoAnswer: st.Counts[app.AITriageNoAnswer],
		},
		Outcomes: make([]gen.AITriageOutcome, 0, len(st.Outcomes)),
	}
	for _, o := range st.Outcomes {
		out.Outcomes = append(out.Outcomes, gen.AITriageOutcome{
			FindingId: string(o.FindingID), ReleaseId: o.ReleaseID, Cve: o.CVE, Bucket: o.Bucket,
			PeriodStart: o.PeriodStart, Outcome: gen.AITriageOutcomeOutcome(o.Outcome),
			Reason: optStr(o.Reason), Detail: optStr(o.Detail), ProposalId: optStr(string(o.ProposalID)),
			RecordedAt: o.RecordedAt,
		})
	}
	writeJSON(w, http.StatusOK, out)
}
