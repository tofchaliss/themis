package app_test

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/themis-project/themis/internal/registry/app"
	"github.com/themis-project/themis/internal/registry/domain"
)

// fakeMerges hands decide a fixed state and remembers what it would have written.
type fakeMerges struct {
	state   app.ProjectMergeState
	err     error
	written *app.ProjectMerge
	calls   int
}

func (f *fakeMerges) MergeProject(_ context.Context, source, target domain.ProjectID, decide func(app.ProjectMergeState) (app.ProjectMerge, error)) (app.ProjectMerge, error) {
	f.calls++
	if f.err != nil {
		return app.ProjectMerge{}, f.err
	}
	if string(source) != f.state.Source.ID || string(target) != f.state.Target.ID {
		return app.ProjectMerge{}, app.ErrUnknownProject
	}
	m, err := decide(f.state)
	if err == nil && !m.DryRun {
		f.written = &m
	}
	return m, err
}

var mergeAt = time.Date(2026, 12, 7, 9, 0, 0, 0, time.FixedZone("x", 3600))

func mergeService(f *fakeMerges) *app.RegistryService {
	return newService(newFakeRepo()).WithProjectMerges(f, func() time.Time { return mergeAt })
}

func mergeState() app.ProjectMergeState {
	return app.ProjectMergeState{
		Source:                app.MergeProjectRef{ID: "src", ProductID: "prod-1", Name: "project-a-typo"},
		Target:                app.MergeProjectRef{ID: "dst", ProductID: "prod-1", Name: "project-a"},
		SourceReleases:        []app.MergeRelease{{ID: "r2", Version: "2.0"}, {ID: "r1", Version: "1.0"}},
		TargetReleases:        []app.MergeRelease{{ID: "r0", Version: "0.9"}},
		SourceTags:            []string{"zeta", "alpha"},
		SourceHasRequirements: true,
	}
}

// D6: every release of the source moves, the source's own settings are named as dropped, and
// the merge is stamped with the person, the key and the time.
func TestMergeProject(t *testing.T) {
	f := &fakeMerges{state: mergeState()}
	m, err := mergeService(f).MergeProject(context.Background(), "src", "dst", "  alice ", "ops-key", false)
	if err != nil {
		t.Fatalf("merge: %v", err)
	}
	want := app.ProjectMerge{
		Source: f.state.Source, Target: f.state.Target,
		Moved:   []app.MergeRelease{{ID: "r1", Version: "1.0"}, {ID: "r2", Version: "2.0"}},
		Clashes: []string{}, DroppedTags: []string{"alpha", "zeta"}, DroppedRequirements: true,
		Actor: "alice", Via: "ops-key", At: mergeAt.UTC(),
	}
	if !reflect.DeepEqual(m, want) {
		t.Errorf("merge = %+v\nwant   %+v", m, want)
	}
	if f.written == nil || !reflect.DeepEqual(*f.written, want) {
		t.Errorf("written = %+v", f.written)
	}
}

// A dry run writes nothing and reports a clash instead of refusing.
func TestMergeProjectDryRunReportsClashes(t *testing.T) {
	st := mergeState()
	st.TargetReleases = append(st.TargetReleases, app.MergeRelease{ID: "r9", Version: "2.0"})
	f := &fakeMerges{state: st}
	m, err := mergeService(f).MergeProject(context.Background(), "src", "dst", "alice", "", true)
	if err != nil {
		t.Fatalf("dry run: %v", err)
	}
	if !m.DryRun || !reflect.DeepEqual(m.Clashes, []string{"2.0"}) || len(m.Moved) != 2 || f.written != nil {
		t.Errorf("dry run = %+v written = %v", m, f.written)
	}
}

func TestMergeProjectRefusals(t *testing.T) {
	boom := errors.New("boom")
	clash := mergeState()
	clash.TargetReleases = []app.MergeRelease{{ID: "r9", Version: "1.0"}}
	other := mergeState()
	other.Target.ProductID = "prod-2"
	for name, tc := range map[string]struct {
		f              *fakeMerges
		source, target domain.ProjectID
		actor          string
		wantIs         error
		wantText       string
		wantNoCall     bool
	}{
		"no store":      {wantIs: app.ErrProjectMergesUnavailable, wantNoCall: true},
		"no actor":      {f: &fakeMerges{state: mergeState()}, actor: "  ", wantIs: app.ErrMergeNoActor, wantNoCall: true},
		"same project":  {f: &fakeMerges{state: mergeState()}, target: "src", wantIs: app.ErrMergeSameProject, wantNoCall: true},
		"unknown":       {f: &fakeMerges{state: mergeState()}, target: "nope", wantIs: app.ErrUnknownProject},
		"other product": {f: &fakeMerges{state: other}, wantIs: app.ErrMergeOtherProduct},
		"version clash": {f: &fakeMerges{state: clash}, wantIs: app.ErrMergeVersionClash, wantText: "1.0"},
		"store error":   {f: &fakeMerges{state: mergeState(), err: boom}, wantIs: boom},
	} {
		t.Run(name, func(t *testing.T) {
			svc := newService(newFakeRepo())
			if tc.f != nil {
				svc = mergeService(tc.f)
			}
			source, target, actor := tc.source, tc.target, tc.actor
			if source == "" {
				source = "src"
			}
			if target == "" {
				target = "dst"
			}
			if actor == "" {
				actor = "alice"
			}
			_, err := svc.MergeProject(context.Background(), source, target, actor, "", false)
			if !errors.Is(err, tc.wantIs) || !strings.Contains(err.Error(), tc.wantText) {
				t.Fatalf("err = %v, want %v", err, tc.wantIs)
			}
			if tc.f != nil {
				if tc.wantNoCall && tc.f.calls != 0 {
					t.Error("the store was asked before the request was checked")
				}
				if tc.f.written != nil {
					t.Error("a refused merge was written")
				}
			}
		})
	}
}
