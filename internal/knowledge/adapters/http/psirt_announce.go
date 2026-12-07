package http

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/themis-project/themis/internal/knowledge/adapters/http/gen"
	"github.com/themis-project/themis/internal/knowledge/app"
	"github.com/themis-project/themis/internal/knowledge/domain"
)

// Telling a tie's state again (EDR-PSIRT-02 D9 operation 1; step I8 part 1).

// WithAnnounce wires the request to tell one tie's state again.
func (h *Handler) WithAnnounce(a *app.AnnounceService) *Handler {
	h.announce = a
	return h
}

// ReannouncePSIRTAssociation handles POST /psirt/associations/{id}/announce: admin only, one
// tie, with a reason, recorded against the key that asked.
func (h *Handler) ReannouncePSIRTAssociation(w http.ResponseWriter, r *http.Request, id int64) {
	if h.announce == nil {
		writeProblem(w, http.StatusServiceUnavailable, "no announcement wired", "this node does not announce PSIRT ties")
		return
	}
	adminOnly(w, r, func(w http.ResponseWriter, r *http.Request) { h.reannounce(w, r, id) })
}

func (h *Handler) reannounce(w http.ResponseWriter, r *http.Request, id int64) {
	var in gen.PSIRTReannounceInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid request body", err.Error())
		return
	}
	ev, err := h.announce.Reannounce(r.Context(), id, aliasActor(r.Context()), in.Reason)
	switch {
	case errors.Is(err, domain.ErrReannounceInvalid):
		writeProblem(w, http.StatusBadRequest, "invalid request", err.Error())
	case errors.Is(err, app.ErrAssociationNotFound):
		writeProblem(w, http.StatusNotFound, "no such association", err.Error())
	case errors.Is(err, app.ErrAssociationRetired):
		writeProblem(w, http.StatusConflict, "the association is retired", err.Error())
	case err != nil:
		writeProblem(w, http.StatusInternalServerError, "cannot announce the association", err.Error())
	default:
		out := gen.PSIRTAnnouncement{
			AssociationId: ev.AssociationID, ReleaseId: ev.ReleaseID, Cve: ev.CVE,
			AssociationState: gen.PSIRTAnnouncementAssociationState(ev.AssociationState), Rung: ev.Rung,
			StateKey: ev.StateKey, VersionStatus: gen.PSIRTAnnouncementVersionStatus(ev.VersionStatus),
			OccurredAt: ev.OccurredAt,
		}
		if ev.FaultlineID != "" {
			out.FaultlineId = strptr(ev.FaultlineID)
		}
		if ev.Evidence != "" {
			out.Evidence = strptr(ev.Evidence)
		}
		writeJSON(w, http.StatusOK, out)
	}
}

// int64ptr is an id for an optional wire field: nil when there is none.
func int64ptr(v int64) *int64 {
	if v == 0 {
		return nil
	}
	return &v
}
