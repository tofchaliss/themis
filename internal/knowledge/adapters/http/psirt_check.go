package http

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/themis-project/themis/internal/knowledge/adapters/http/gen"
	"github.com/themis-project/themis/internal/knowledge/app"
)

// What follows a match (EDR-PSIRT-02 D5; step I4 part 2): the background judging as the
// composition root runs it, and a person's "check this name match now".

// WithCandidateJudge wires the judging of the stored matches.
func (h *Handler) WithCandidateJudge(j *app.CandidateJudgeService) *Handler {
	h.judge = j
	return h
}

// JudgePSIRT returns one pass of the background judging as the composition root runs it: the
// pass itself, and then, when it gave another answer than was stored, the kept alert answers
// are dropped so that the next read shows the matches as they are now.
func (h *Handler) JudgePSIRT(j *app.CandidateJudgeService) func(ctx context.Context) (app.JudgeReport, error) {
	return func(ctx context.Context) (app.JudgeReport, error) {
		rep, err := j.RunOnce(ctx)
		// Also after a failure: the ties judged before it are stored.
		if rep.Changed > 0 {
			h.psirtCache.clear()
		}
		return rep, err
	}
}

// CheckPSIRTMatch handles POST /psirt/checks: a person asks the engine to look at a name-only
// match. It is admin-only like the alias list, and for the same reason: a product-scoped key
// asking for a CVE's card changes what every other product's page shows. A process the verdict
// fence holds out judges nothing, so it refuses instead of recording a request it cannot serve.
func (h *Handler) CheckPSIRTMatch(w http.ResponseWriter, r *http.Request) {
	if h.judge == nil {
		writeProblem(w, http.StatusServiceUnavailable, "no check wired", "this node does not judge PSIRT matches")
		return
	}
	adminOnly(w, r, h.checkMatch)
}

func (h *Handler) checkMatch(w http.ResponseWriter, r *http.Request) {
	var in gen.PSIRTCheckInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid request body", err.Error())
		return
	}
	if h.fence != nil && !h.fence.Assesses() {
		writeProblem(w, http.StatusConflict, "this process does not assess",
			"the verdict fence holds this process out (GET /verdict-fence); a process on the estate's judging generation serves the check")
		return
	}
	rep, err := h.judge.Check(r.Context(), in.Cve, in.ComponentIdentity, aliasActor(r.Context()))
	// Whatever was judged before a failure is stored, so the kept answers are stale either way.
	if rep.Changed > 0 {
		h.psirtCache.clear()
	}
	switch {
	case errors.Is(err, app.ErrCheckInvalid):
		writeProblem(w, http.StatusBadRequest, "invalid check", err.Error())
	case errors.Is(err, app.ErrNoSuchTie):
		writeProblem(w, http.StatusNotFound, "no such match", err.Error())
	case errors.Is(err, app.ErrAssessmentFenced):
		writeProblem(w, http.StatusConflict, "this process does not assess", err.Error())
	case err != nil:
		writeProblem(w, http.StatusInternalServerError, "cannot check the match", err.Error())
	default:
		// The request itself is a change a page shows ("asked to check"), also when the engine
		// answered nothing new.
		h.psirtCache.clear()
		writeJSON(w, http.StatusOK, gen.PSIRTCheckResult{
			Matches: rep.Ties, Fetched: rep.Fetched, Affected: rep.Affected, NotAffected: rep.NotAffected,
			CannotTell: rep.CannotTell, Waiting: rep.Waiting,
		})
	}
}
