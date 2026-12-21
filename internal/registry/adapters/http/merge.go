package http

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/themis-project/themis/internal/registry/adapters/http/gen"
	"github.com/themis-project/themis/internal/registry/app"
	"github.com/themis-project/themis/internal/registry/domain"
)

// mergeAdminDetail answers a non-admin key on POST /projects/{id}/merge. Like a rename, a merge
// is an estate decision a person makes, never a CI bot's (EDR-KERNEL-01 D6).
const mergeAdminDetail = "merging projects requires an admin key"

// MergeProject handles POST /projects/{id}/merge — move every release of the project under
// another project of the same product (EDR-KERNEL-01 D6).
func (h *Handler) MergeProject(w http.ResponseWriter, r *http.Request, id string) {
	if _, confined := confinedPrincipal(r); confined {
		writeProblem(w, http.StatusForbidden, "unauthorized", mergeAdminDetail)
		return
	}
	var body gen.MergeProjectRequest
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid request body", err.Error())
		return
	}
	dryRun := body.DryRun != nil && *body.DryRun
	m, err := h.svc.MergeProject(r.Context(), domain.ProjectID(id), domain.ProjectID(body.Into), body.ActorId, keyName(r), dryRun)
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, toProjectMerge(m))
	case errors.Is(err, app.ErrUnknownProject):
		writeProblem(w, http.StatusNotFound, "project not found", err.Error())
	case errors.Is(err, app.ErrMergeVersionClash):
		writeProblem(w, http.StatusConflict, "same release version in both projects",
			err.Error()+"; nothing was changed")
	case errors.Is(err, app.ErrMergeOtherProduct):
		writeProblem(w, http.StatusConflict, "projects of different products", err.Error()+"; nothing was changed")
	case errors.Is(err, app.ErrMergeSameProject), errors.Is(err, app.ErrMergeNoActor):
		writeProblem(w, http.StatusBadRequest, "invalid merge", err.Error())
	case errors.Is(err, app.ErrProjectMergesUnavailable):
		writeProblem(w, http.StatusServiceUnavailable, "project merges unavailable", err.Error())
	default:
		writeProblem(w, http.StatusInternalServerError, "cannot merge projects", err.Error())
	}
}

func toProjectMerge(m app.ProjectMerge) gen.ProjectMergeView {
	ref := func(p app.MergeProjectRef) gen.MergeProjectRef {
		return gen.MergeProjectRef{Id: p.ID, ProductId: p.ProductID, Name: p.Name}
	}
	moved := make([]gen.MergeRelease, len(m.Moved))
	for i, r := range m.Moved {
		moved[i] = gen.MergeRelease{Id: r.ID, Version: r.Version}
		if r.NewVersion != "" {
			nv := r.NewVersion
			moved[i].NewVersion = &nv
		}
	}
	return gen.ProjectMergeView{
		Source: ref(m.Source), Target: ref(m.Target), Moved: moved,
		Clashes: m.Clashes, DroppedTags: m.DroppedTags,
		DroppedRequirements: m.DroppedRequirements, DroppedBuildProfile: m.DroppedBuildProfile,
		Actor: m.Actor, At: m.At, DryRun: m.DryRun,
	}
}
