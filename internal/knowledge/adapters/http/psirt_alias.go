package http

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/themis-project/themis/internal/knowledge/adapters/http/gen"
	"github.com/themis-project/themis/internal/knowledge/app"
	"github.com/themis-project/themis/internal/knowledge/domain"
	"github.com/themis-project/themis/internal/platform/auth"
)

// The alias list's HTTP edge (EDR-PSIRT-02 D6, step I3). Reads follow the node's read scope. A
// write needs the admin scope and nothing less: the inbound write gate also lets a
// product-scoped key write, and an alias changes matching for every product.

// The provenance prefixes of a recorded actor (the actorProvenance rule, EDR-SECURITY-01 D10).
const (
	aliasActorKeyPrefix   = "key:"
	aliasActorUnauthedDev = "dev:unauthenticated"
)

// WithAliases wires the alias list.
func (h *Handler) WithAliases(a *app.AliasService) *Handler {
	h.aliases = a
	return h
}

// aliasActor is who a statement is recorded against: the authenticated key, never a field of
// the request body. No principal means auth is off on this node (dev); the record then says so
// and is not dressed up as an identity.
func aliasActor(ctx context.Context) string {
	if p, ok := auth.PrincipalFrom(ctx); ok && p.KeyID != "" {
		return aliasActorKeyPrefix + p.KeyID
	}
	return aliasActorUnauthedDev
}

// withOperator adds the person the dashboard names beside its key (auth.OperatorHeader,
// PSIRT-BULLETIN-ACTOR-1) to a key actor, as that key's statement: "key:<id> operator:<name>".
// An actor that is not a key is returned as it is: without a key the name is never read.
func withOperator(actor string, r *http.Request) string {
	if !strings.HasPrefix(actor, aliasActorKeyPrefix) {
		return actor
	}
	if name := auth.OperatorName(r); name != "" {
		return actor + " operator:" + name
	}
	return actor
}

func toGenAlias(a domain.Alias) gen.PSIRTAlias {
	out := gen.PSIRTAlias{
		Id: a.ID, SourceVendor: a.Pair.SourceVendor, SourceName: a.Pair.SourceName, ComponentIdentity: a.Pair.ComponentIdentity,
		State: gen.PSIRTAliasState(a.State), ActorId: a.ActorID, SetAt: a.SetAt, Reason: a.Reason,
		EndedAt: timeptr(a.EndedAt),
	}
	if !a.InForce() {
		out.EndedBy, out.EndCause = strptr(a.EndedBy), strptr(a.EndCause)
	}
	return out
}

func (h *Handler) aliasesWired(w http.ResponseWriter) bool {
	if h.aliases == nil {
		writeProblem(w, http.StatusServiceUnavailable, "no alias list wired", "this node does not serve the PSIRT alias list")
		return false
	}
	return true
}

// ListPSIRTAliases handles GET /psirt/aliases.
func (h *Handler) ListPSIRTAliases(w http.ResponseWriter, r *http.Request, params gen.ListPSIRTAliasesParams) {
	if !h.aliasesWired(w) {
		return
	}
	list, err := h.aliases.List(r.Context(), params.History != nil && *params.History)
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "cannot read the alias list", err.Error())
		return
	}
	out := make([]gen.PSIRTAlias, 0, len(list))
	for _, a := range list {
		out = append(out, toGenAlias(a))
	}
	writeJSON(w, http.StatusOK, out)
}

// SetPSIRTAlias handles POST /psirt/aliases. With auth on, the route sits behind
// RequireScope(ScopeAdmin): admin passes, a product-scoped key does not. With auth off there
// is no principal and the node is open by design (EDR-SECURITY-01 F1).
func (h *Handler) SetPSIRTAlias(w http.ResponseWriter, r *http.Request) {
	if !h.aliasesWired(w) {
		return
	}
	set := http.HandlerFunc(h.setAlias)
	if _, authed := auth.PrincipalFrom(r.Context()); !authed {
		set.ServeHTTP(w, r)
		return
	}
	auth.RequireScope(auth.ScopeAdmin)(set).ServeHTTP(w, r)
}

func (h *Handler) setAlias(w http.ResponseWriter, r *http.Request) {
	var in gen.PSIRTAliasInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid request body", err.Error())
		return
	}
	vendor := ""
	if in.SourceVendor != nil {
		vendor = *in.SourceVendor
	}
	res, err := h.aliases.Set(r.Context(), app.AliasInput{
		SourceVendor: vendor, SourceName: in.SourceName, ComponentIdentity: in.ComponentIdentity,
		State: string(in.State), Reason: in.Reason,
	}, withOperator(aliasActor(r.Context()), r))
	switch {
	case errors.Is(err, domain.ErrAliasInvalid):
		writeProblem(w, http.StatusBadRequest, "invalid alias", err.Error())
		return
	case err != nil:
		writeProblem(w, http.StatusInternalServerError, "cannot record the alias", err.Error())
		return
	}
	// The kept alert answers show the ties as they were before the statement.
	h.psirtCache.clear()
	writeJSON(w, http.StatusCreated, gen.PSIRTAliasResult{Alias: toGenAlias(res.Alias), MatchesUpdated: res.Applied})
}
