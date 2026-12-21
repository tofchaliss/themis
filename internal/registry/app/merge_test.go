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

// D6 C1b (owner, 2026-12-21): a version both projects have no longer refuses the merge. The
// source's release moves as `<version>-merged`, or the next free `-merged-N`, and is written.
func TestMergeProjectRenamesAClashingRelease(t *testing.T) {
	st := mergeState()
	st.SourceReleases = append(st.SourceReleases, app.MergeRelease{ID: "r3", Version: "1.0-merged-2"})
	st.TargetReleases = append(st.TargetReleases,
		app.MergeRelease{ID: "r8", Version: "1.0"}, app.MergeRelease{ID: "r9", Version: "1.0-merged"})
	f := &fakeMerges{state: st}
	m, err := mergeService(f).MergeProject(context.Background(), "src", "dst", "alice", "", false)
	if err != nil {
		t.Fatalf("merge: %v", err)
	}
	if f.written == nil {
		t.Fatal("the merge was not written")
	}
	want := []app.MergeRelease{
		{ID: "r1", Version: "1.0", NewVersion: "1.0-merged-3"},
		{ID: "r3", Version: "1.0-merged-2"},
		{ID: "r2", Version: "2.0"},
	}
	if !reflect.DeepEqual(m.Moved, want) || !reflect.DeepEqual(m.Clashes, []string{"1.0"}) {
		t.Errorf("moved = %+v clashes = %v, want %+v [1.0]", m.Moved, m.Clashes, want)
	}
}

func TestMergeProjectRefusals(t *testing.T) {
	boom := errors.New("boom")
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
