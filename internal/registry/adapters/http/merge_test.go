package http_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/themis-project/themis/internal/platform/auth"
	reghttp "github.com/themis-project/themis/internal/registry/adapters/http"
	"github.com/themis-project/themis/internal/registry/adapters/http/gen"
	"github.com/themis-project/themis/internal/registry/app"
	"github.com/themis-project/themis/internal/registry/domain"
)

// memMerges answers every merge of src into dst from a fixed state.
type memMerges struct {
	state   app.ProjectMergeState
	err     error
	written bool
}

func (m *memMerges) MergeProject(_ context.Context, source, target domain.ProjectID, decide func(app.ProjectMergeState) (app.ProjectMerge, error)) (app.ProjectMerge, error) {
	if m.err != nil {
		return app.ProjectMerge{}, m.err
	}
	if string(source) != m.state.Source.ID || string(target) != m.state.Target.ID {
		return app.ProjectMerge{}, app.ErrUnknownProject
	}
	out, err := decide(m.state)
	m.written = err == nil && !out.DryRun
	return out, err
}

func mergeState() app.ProjectMergeState {
	return app.ProjectMergeState{
		Source:                app.MergeProjectRef{ID: "src", ProductID: "prod-1", Name: "project-a-typo"},
		Target:                app.MergeProjectRef{ID: "dst", ProductID: "prod-1", Name: "project-a"},
		SourceReleases:        []app.MergeRelease{{ID: "r1", Version: "1.0"}},
		TargetReleases:        []app.MergeRelease{{ID: "r0", Version: "0.9"}},
		SourceTags:            []string{"team-x"},
		SourceHasBuildProfile: true,
	}
}

func mergeServer(t *testing.T, store app.ProjectMergeStore, p *auth.Principal) *httptest.Server {
	t.Helper()
	svc := app.NewRegistryService(newFakeRepo(), &seqIDs{})
	if store != nil {
		svc.WithProjectMerges(store, func() time.Time { return time.Unix(1_700_000_000, 0) })
	}
	inner := reghttp.NewHandler(svc).Router()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p != nil {
			r = r.WithContext(auth.WithPrincipal(r.Context(), *p))
		}
		inner.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// D6: an admin merges; the answer names both projects, the moved release, the dropped settings,
// the person and the key it came through.
func TestMergeProjectHTTP(t *testing.T) {
	admin := auth.Principal{KeyID: "k-a", Name: "ops", Scopes: []string{auth.ScopeAdmin}}
	for _, dry := range []bool{true, false} {
		store := &memMerges{state: mergeState()}
		body := `{"into":"dst","actor_id":"alice"}`
		if dry {
			body = `{"into":"dst","actor_id":"alice","dry_run":true}`
		}
		status, raw := post(t, mergeServer(t, store, &admin).URL+"/projects/src/merge", body)
		if status != http.StatusOK {
			t.Fatalf("merge (dry %v) = %d: %s", dry, status, raw)
		}
		var got gen.ProjectMergeView
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatal(err)
		}
		if got.Source.Name != "project-a-typo" || got.Target.Id != "dst" || len(got.Moved) != 1 || got.Moved[0].Version != "1.0" ||
			len(got.DroppedTags) != 1 || !got.DroppedBuildProfile || got.DroppedRequirements || got.Actor != "alice" ||
			got.DryRun != dry || got.Clashes == nil {
			t.Errorf("merge (dry %v) = %s", dry, raw)
		}
		if store.written == dry {
			t.Errorf("dry %v: written = %v", dry, store.written)
		}
	}
}

// D6 C1b: a version the target already has moves under its new name, and the answer says so.
func TestMergeProjectHTTPNamesTheNewVersion(t *testing.T) {
	admin := auth.Principal{KeyID: "k-a", Name: "ops", Scopes: []string{auth.ScopeAdmin}}
	clash := mergeState()
	clash.TargetReleases = []app.MergeRelease{{ID: "r9", Version: "1.0"}}
	status, raw := post(t, mergeServer(t, &memMerges{state: clash}, &admin).URL+"/projects/src/merge", `{"into":"dst","actor_id":"alice"}`)
	if status != http.StatusOK {
		t.Fatalf("merge = %d: %s", status, raw)
	}
	var got gen.ProjectMergeView
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Moved) != 1 || got.Moved[0].NewVersion == nil || *got.Moved[0].NewVersion != "1.0-merged" || len(got.Clashes) != 1 {
		t.Errorf("merge = %s", raw)
	}
}

func TestMergeProjectHTTPRefusals(t *testing.T) {
	other := mergeState()
	other.Target.ProductID = "prod-2"
	for name, tc := range map[string]struct {
		store *memMerges
		path  string
		body  string
		want  int
	}{
		"bad json":       {store: &memMerges{state: mergeState()}, body: `{`, want: http.StatusBadRequest},
		"no actor":       {store: &memMerges{state: mergeState()}, body: `{"into":"dst","actor_id":" "}`, want: http.StatusBadRequest},
		"into itself":    {store: &memMerges{state: mergeState()}, body: `{"into":"src","actor_id":"alice"}`, want: http.StatusBadRequest},
		"unknown target": {store: &memMerges{state: mergeState()}, body: `{"into":"nope","actor_id":"alice"}`, want: http.StatusNotFound},
		"version clash":  {store: &memMerges{state: mergeState(), err: app.ErrMergeVersionClash}, body: `{"into":"dst","actor_id":"alice"}`, want: http.StatusConflict},
		"other product":  {store: &memMerges{state: other}, body: `{"into":"dst","actor_id":"alice"}`, want: http.StatusConflict},
		"store error":    {store: &memMerges{state: mergeState(), err: errors.New("db down")}, body: `{"into":"dst","actor_id":"alice"}`, want: http.StatusInternalServerError},
		"not wired":      {body: `{"into":"dst","actor_id":"alice"}`, want: http.StatusServiceUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			var store app.ProjectMergeStore
			if tc.store != nil {
				store = tc.store
			}
			status, raw := post(t, mergeServer(t, store, nil).URL+"/projects/src/merge", tc.body)
			if status != tc.want {
				t.Fatalf("status = %d, want %d: %s", status, tc.want, raw)
			}
			if tc.store != nil && tc.store.written {
				t.Error("a refused merge was written")
			}
		})
	}
}

// A product-scoped key may not merge, not even two projects of its own product.
func TestMergeProjectNeedsAdminKey(t *testing.T) {
	store := &memMerges{state: mergeState()}
	key := productKey("prod-1")
	status, raw := post(t, mergeServer(t, store, &key).URL+"/projects/src/merge", `{"into":"dst","actor_id":"alice"}`)
	wantForbidden(t, "merge with a product key", status, raw)
	if store.written {
		t.Error("a refused merge was written")
	}
}
