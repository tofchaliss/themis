package http

import (
	"errors"
	"net/http"
	"strings"

	"github.com/themis-project/themis/internal/communication/adapters/http/gen"
	"github.com/themis-project/themis/internal/communication/app"
	"github.com/themis-project/themis/internal/platform/auth"
)

// The PSIRT notices waiting for their release's summary (EDR-PSIRT-02 D9, step I8 part 2): the
// read that shows how long they waited, and the one way a person closes them unsent.

// The actor recorded on a close: the key that asked, or the dev marker when auth is off.
const (
	psirtActorKeyPrefix   = "key:"
	psirtActorUnauthedDev = "dev:unauthenticated"
)

// WithPSIRTNotices wires the PSIRT summary's waiting read and close.
func (h *Handler) WithPSIRTNotices(d *app.PSIRTDigest) *Handler {
	h.psirt = d
	return h
}

// GetPSIRTNoticesWaiting handles GET /psirt-notices/waiting.
func (h *Handler) GetPSIRTNoticesWaiting(w http.ResponseWriter, r *http.Request) {
	if h.psirt == nil {
		writeProblem(w, http.StatusServiceUnavailable, "PSIRT notices unavailable", app.ErrPSIRTNoticesUnavailable.Error())
		return
	}
	ws, err := h.psirt.Waiting(r.Context())
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "read waiting PSIRT notices", err.Error())
		return
	}
	out := make([]gen.PSIRTWaitingRelease, 0, len(ws))
	for _, x := range ws {
		v := gen.PSIRTWaitingRelease{
			ReleaseId: x.ReleaseID, Notices: x.Notices, OldestRecordedAt: x.OldestRecorded,
			ResolveAttempts: x.ResolveAttempts, Stuck: x.Stuck,
			FirstFailedAt: timeOrNil(x.FirstFailedAt), NextAttemptAt: timeOrNil(x.NextAttemptAt),
		}
		if x.LastError != "" {
			e := x.LastError
			v.LastError = &e
		}
		if !x.FirstFailedAt.IsZero() {
			secs := int(x.FailingFor.Seconds())
			v.FailingForSeconds = &secs
		}
		out = append(out, v)
	}
	writeJSON(w, http.StatusOK, out)
}

// ClosePSIRTNoticesUndeliverable handles POST /psirt-notices/releases/{release_id}/undeliverable:
// admin only, with a reason, recorded against the key that asked.
func (h *Handler) ClosePSIRTNoticesUndeliverable(w http.ResponseWriter, r *http.Request, releaseID string) {
	if h.psirt == nil {
		writeProblem(w, http.StatusServiceUnavailable, "PSIRT notices unavailable", app.ErrPSIRTNoticesUnavailable.Error())
		return
	}
	actor := psirtActorUnauthedDev
	if p, ok := auth.PrincipalFrom(r.Context()); ok {
		if !p.IsAdmin() {
			writeProblem(w, http.StatusForbidden, "admin only", "closing PSIRT notices unsent needs an admin key")
			return
		}
		actor = psirtActorKeyPrefix + p.KeyID
	}
	var body gen.PSIRTCloseInput
	if !decode(w, r, &body) {
		return
	}
	n, err := h.psirt.CloseUndeliverable(r.Context(), releaseID, actor, body.Reason)
	switch {
	case errors.Is(err, app.ErrPSIRTResolveInvalid):
		writeProblem(w, http.StatusBadRequest, "invalid request", err.Error())
	case errors.Is(err, app.ErrPSIRTNothingWaiting):
		writeProblem(w, http.StatusNotFound, "nothing waiting", err.Error())
	case err != nil:
		writeProblem(w, http.StatusInternalServerError, "cannot close PSIRT notices", err.Error())
	default:
		writeJSON(w, http.StatusOK, gen.PSIRTCloseResult{ReleaseId: strings.TrimSpace(releaseID), Closed: n})
	}
}
