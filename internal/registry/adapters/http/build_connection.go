package http

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/themis-project/themis/internal/registry/adapters/http/gen"
	"github.com/themis-project/themis/internal/registry/app"
	"github.com/themis-project/themis/internal/registry/domain"
)

// The build connection of a Product (EDR-REBUILD-01 D47): the build server, the jobs the
// Product may start and their parameters. Writing one is a product write: admin, or a key
// scoped to the Product. Reading needs no more than any read. It holds no secret.

// buildConnectionBodyLimit bounds the request body. It is above the 64 KiB a connection may
// have, so that one that is too large is answered by the domain's own message.
const buildConnectionBodyLimit = 128 * 1024

// GetProductBuildConnection handles GET /products/{id}/build-connection.
func (h *Handler) GetProductBuildConnection(w http.ResponseWriter, r *http.Request, id string) {
	hist, err := h.svc.BuildConnectionHistory(r.Context(), id)
	if err != nil {
		writeBuildConnectionError(w, err)
		return
	}
	out := gen.BuildConnectionHistory{History: toBuildConnectionRecords(hist)}
	if len(hist) > 0 && !hist[0].Removed {
		out.Current = &out.History[0]
	}
	writeJSON(w, http.StatusOK, out)
}

// PutProductBuildConnection handles PUT /products/{id}/build-connection.
func (h *Handler) PutProductBuildConnection(w http.ResponseWriter, r *http.Request, id string) {
	if !authorizeProduct(w, r, id) {
		return
	}
	// The connection is taken as raw JSON so that the domain sees exactly what was sent and
	// refuses a field it does not know, instead of the decoder dropping it without a word.
	var body struct {
		Connection json.RawMessage `json:"connection"`
		Actor      string          `json:"actor"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, buildConnectionBodyLimit)).Decode(&body); err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid request body", err.Error())
		return
	}
	rec, err := h.svc.SetBuildConnection(r.Context(), id, body.Connection, body.Actor, keyName(r))
	if err != nil {
		writeBuildConnectionError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, toBuildConnectionRecord(rec))
}

// DeleteProductBuildConnection handles DELETE /products/{id}/build-connection.
func (h *Handler) DeleteProductBuildConnection(w http.ResponseWriter, r *http.Request, id string, params gen.DeleteProductBuildConnectionParams) {
	if !authorizeProduct(w, r, id) {
		return
	}
	rec, err := h.svc.RemoveBuildConnection(r.Context(), id, params.Actor, keyName(r))
	if err != nil {
		writeBuildConnectionError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, toBuildConnectionRecord(rec))
}

// ListBuildConnections handles GET /build-connections.
func (h *Handler) ListBuildConnections(w http.ResponseWriter, r *http.Request) {
	recs, err := h.svc.BuildConnections(r.Context())
	if err != nil {
		writeBuildConnectionError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, gen.BuildConnectionList{Connections: toBuildConnectionRecords(recs)})
}

func toBuildConnectionRecords(recs []domain.BuildConnectionRecord) []gen.BuildConnectionRecord {
	out := make([]gen.BuildConnectionRecord, 0, len(recs))
	for _, rec := range recs {
		out = append(out, toBuildConnectionRecord(rec))
	}
	return out
}

func toBuildConnectionRecord(r domain.BuildConnectionRecord) gen.BuildConnectionRecord {
	out := gen.BuildConnectionRecord{
		ProductId: r.ProductID, Revision: r.Revision, Removed: r.Removed, Actor: r.Actor, RecordedAt: r.At,
	}
	if !r.Removed {
		var c gen.BuildConnection
		_ = json.Unmarshal(r.Connection, &c) // stored bytes are the domain's own normalized form
		sum := r.SHA256()
		out.Connection, out.Sha256 = &c, &sum
	}
	if r.Via != "" {
		via := r.Via
		out.Via = &via
	}
	return out
}

func writeBuildConnectionError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, domain.ErrInvalidBuildConnection):
		writeProblem(w, http.StatusBadRequest, "invalid build connection", err.Error())
	case errors.Is(err, app.ErrBuildConnectionsUnavailable):
		writeProblem(w, http.StatusServiceUnavailable, "build connections unavailable", err.Error())
	case errors.Is(err, app.ErrNoBuildConnection), errors.Is(err, app.ErrUnknownProduct):
		writeProblem(w, http.StatusNotFound, "not found", err.Error())
	default:
		writeProblem(w, http.StatusInternalServerError, "build connection", err.Error())
	}
}
