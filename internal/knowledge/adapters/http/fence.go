package http

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/themis-project/themis/internal/knowledge/adapters/http/gen"
	"github.com/themis-project/themis/internal/knowledge/app"
	"github.com/themis-project/themis/internal/knowledge/domain"
	"github.com/themis-project/themis/internal/platform/auth"
)

// The judging-generation fence's HTTP edge (EDR-PSIRT-02 D9, step I4). Reading it follows the
// node's read scope. Changing it needs the admin scope and nothing less — the inbound write
// gate also lets a product-scoped key write, and lowering the fence decides which judging logic
// the whole estate runs.

// WithFence wires the fence.
func (h *Handler) WithFence(f *app.FenceService) *Handler {
	h.fence = f
	return h
}

func (h *Handler) fenceWired(w http.ResponseWriter) bool {
	if h.fence == nil {
		writeProblem(w, http.StatusServiceUnavailable, "no verdict fence wired", "this node does not serve the verdict-generation fence")
		return false
	}
	return true
}

func toGenFence(s app.FenceStatus) gen.VerdictFence {
	out := gen.VerdictFence{
		Seeded: s.Seeded, ImplementedGeneration: s.Implemented, Assesses: s.Assesses,
		Audit: make([]gen.VerdictFenceAudit, 0, len(s.Audit)),
	}
	if s.Startup != "" {
		startup := gen.VerdictFenceStartup(s.Startup)
		out.Startup = &startup
	}
	if s.Seeded {
		generation, pinned := s.Fence.Generation, s.Fence.Pinned
		out.Generation, out.Pinned, out.AdvancedAt = &generation, &pinned, timeptr(s.Fence.AdvancedAt)
		if pinned {
			out.PinnedBy, out.PinnedReason, out.PinnedAt = strptr(s.Fence.PinnedBy), strptr(s.Fence.PinnedReason), timeptr(s.Fence.PinnedAt)
		}
	}
	for _, e := range s.Audit {
		out.Audit = append(out.Audit, gen.VerdictFenceAudit{
			Id: e.ID, Action: gen.VerdictFenceAuditAction(e.Action),
			FromGeneration: e.FromGeneration, ToGeneration: e.ToGeneration, Pinned: e.Pinned,
			ActorId: e.ActorID, Reason: e.Reason, At: e.At,
		})
	}
	return out
}

// GetVerdictFence handles GET /verdict-fence.
func (h *Handler) GetVerdictFence(w http.ResponseWriter, r *http.Request) {
	if !h.fenceWired(w) {
		return
	}
	status, err := h.fence.Status(r.Context())
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "cannot read the verdict fence", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, toGenFence(status))
}

// adminOnly runs next behind RequireScope(ScopeAdmin) when the node authenticates: admin
// passes, a product-scoped key does not. With auth off there is no principal and the node is
// open by design (EDR-SECURITY-01 F1).
func adminOnly(w http.ResponseWriter, r *http.Request, next http.HandlerFunc) {
	if _, authed := auth.PrincipalFrom(r.Context()); !authed {
		next.ServeHTTP(w, r)
		return
	}
	auth.RequireScope(auth.ScopeAdmin)(next).ServeHTTP(w, r)
}

// LowerVerdictFence handles POST /verdict-fence/lower.
func (h *Handler) LowerVerdictFence(w http.ResponseWriter, r *http.Request) {
	if !h.fenceWired(w) {
		return
	}
	adminOnly(w, r, func(w http.ResponseWriter, r *http.Request) {
		var in gen.VerdictFenceLowerInput
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			writeProblem(w, http.StatusBadRequest, "invalid request body", err.Error())
			return
		}
		// The actor is the one the edge resolved, never a field of the body.
		status, err := h.fence.Lower(r.Context(), in.ExpectedGeneration, in.ToGeneration, in.Reason, aliasActor(r.Context()))
		writeFenceChange(w, status, err)
	})
}

// UnpinVerdictFence handles POST /verdict-fence/unpin.
func (h *Handler) UnpinVerdictFence(w http.ResponseWriter, r *http.Request) {
	if !h.fenceWired(w) {
		return
	}
	adminOnly(w, r, func(w http.ResponseWriter, r *http.Request) {
		var in gen.VerdictFenceUnpinInput
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			writeProblem(w, http.StatusBadRequest, "invalid request body", err.Error())
			return
		}
		status, err := h.fence.Unpin(r.Context(), in.ExpectedGeneration, in.Reason, aliasActor(r.Context()))
		writeFenceChange(w, status, err)
	})
}

// writeFenceChange answers a deliberate change. A refusal is the caller's to resolve — the
// request was malformed (400), or it was about a fence that is no longer in the state the
// operator saw (409) — and in both cases nothing was written.
func writeFenceChange(w http.ResponseWriter, status app.FenceStatus, err error) {
	switch {
	case errors.Is(err, domain.ErrFenceInvalid):
		writeProblem(w, http.StatusBadRequest, "invalid fence change", err.Error())
	case errors.Is(err, domain.ErrFenceExpectation), errors.Is(err, domain.ErrFenceRaise), errors.Is(err, domain.ErrFenceNotPinned):
		writeProblem(w, http.StatusConflict, "fence change refused", err.Error())
	case err != nil:
		writeProblem(w, http.StatusInternalServerError, "cannot change the verdict fence", err.Error())
	default:
		writeJSON(w, http.StatusOK, toGenFence(status))
	}
}
