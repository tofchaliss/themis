//go:build integration

package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/themis-project/themis/internal/registry/adapters/store"
	"github.com/themis-project/themis/internal/registry/app"
	"github.com/themis-project/themis/internal/registry/domain"
)

var mergeAt = time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)

// mergeFixture: product prod-1 with project "api" (proj-1, release 1.2.3 from seed) and a second
// project "api-typo" (proj-2) holding releases 2.0 and 3.0, the tag "team-x", a CR/IR/AR and a
// build profile of its own.
func mergeFixture(t *testing.T) (*store.Store, func(string, ...any) int) {
	t.Helper()
	ctx := context.Background()
	pool := newPool(t)
	s := store.New(pool)
	seed(t, s)
	p2, _ := domain.NewProject("proj-2", "prod-1", "api-typo")
	if err := s.SaveProject(ctx, p2); err != nil {
		t.Fatal(err)
	}
	for id, v := range map[string]string{"rel-2": "2.0", "rel-3": "3.0"} {
		r, _ := domain.NewRelease(domain.ReleaseID(id), "proj-2", v)
		if err := s.SaveRelease(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.SetTags(ctx, domain.TagProject, "proj-2", []string{"team-x"}); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO registry_security_requirements (entity_kind, entity_id, cr, ir, ar, reason, actor, recorded_at)
		 VALUES ('project', 'proj-2', 'H', 'X', 'X', 'r', 'alice', now())`,
		`INSERT INTO registry_build_profiles (entity_kind, entity_id, revision, profile, actor, recorded_at)
		 VALUES ('project', 'proj-2', 1, '{}', 'alice', now())`,
	} {
		if _, err := pool.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	count := func(q string, args ...any) int {
		t.Helper()
		var n int
		if err := pool.QueryRow(ctx, q, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	return s, count
}

func decideWith(actor string, dryRun bool) func(app.ProjectMergeState) (app.ProjectMerge, error) {
	return func(st app.ProjectMergeState) (app.ProjectMerge, error) {
		m := app.ProjectMerge{
			Source: st.Source, Target: st.Target, Moved: st.SourceReleases, Clashes: []string{},
			DroppedTags: st.SourceTags, DroppedRequirements: st.SourceHasRequirements,
			DroppedBuildProfile: st.SourceHasBuildProfile, Actor: actor, At: mergeAt, DryRun: dryRun,
		}
		return m, nil
	}
}

// D6 end to end through the real service: the releases move under the target, the source row
// and its tags go, and one audit row names what happened.
func TestMergeProject(t *testing.T) {
	ctx := context.Background()
	s, count := mergeFixture(t)
	svc := app.NewRegistryService(s, nil).WithProjectMerges(s, func() time.Time { return mergeAt })

	dry, err := svc.MergeProject(ctx, "proj-2", "proj-1", "alice", "ops-key", true)
	if err != nil || len(dry.Moved) != 2 || !dry.DroppedRequirements || !dry.DroppedBuildProfile || len(dry.DroppedTags) != 1 {
		t.Fatalf("dry run = %+v, %v", dry, err)
	}
	if n := count(`SELECT count(*) FROM releases WHERE project_id = 'proj-2'`); n != 2 {
		t.Fatalf("a dry run moved releases: %d left", n)
	}

	m, err := svc.MergeProject(ctx, "proj-2", "proj-1", "alice", "ops-key", false)
	if err != nil {
		t.Fatalf("merge: %v", err)
	}
	if m.Source.Name != "api-typo" || m.Target.Name != "api" || len(m.Moved) != 2 {
		t.Errorf("merge = %+v", m)
	}
	rels, err := s.ListReleases(ctx, "proj-1")
	if err != nil || len(rels) != 3 {
		t.Fatalf("target releases = %d, %v", len(rels), err)
	}
	if ok, _ := s.ProjectExists(ctx, "proj-2"); ok {
		t.Error("the emptied source project is still there")
	}
	if n := count(`SELECT count(*) FROM registry_tags WHERE entity_kind = 'project' AND entity_id = 'proj-2'`); n != 0 {
		t.Errorf("source tags left: %d", n)
	}
	if n := count(`SELECT count(*) FROM registry_project_merges WHERE source_project_id = 'proj-2' AND source_name = 'api-typo'
		AND target_project_id = 'proj-1' AND moved_versions = ARRAY['2.0','3.0'] AND dropped_tags = ARRAY['team-x']
		AND had_requirements AND had_build_profile AND actor = 'alice' AND via = 'ops-key'`); n != 1 {
		t.Errorf("audit rows = %d, want 1", n)
	}
	// The old name is free: a CI job still sending it registers a new project (D5 rule 3).
	if _, created, err := s.UpsertProject(ctx, "prod-1", "api-typo"); err != nil || !created {
		t.Errorf("old name: created=%v err=%v", created, err)
	}
}

// D6 C1b (owner, 2026-12-21): a version both projects have moves under `<version>-merged`; both
// builds stay, each with its own release id, and the audit row keeps the old and new names.
func TestMergeProjectVersionClash(t *testing.T) {
	ctx := context.Background()
	s, count := mergeFixture(t)
	r, _ := domain.NewRelease("rel-4", "proj-2", "1.2.3")
	if err := s.SaveRelease(ctx, r); err != nil {
		t.Fatal(err)
	}
	svc := app.NewRegistryService(s, nil).WithProjectMerges(s, func() time.Time { return mergeAt })
	m, err := svc.MergeProject(ctx, "proj-2", "proj-1", "alice", "", false)
	if err != nil {
		t.Fatalf("merge: %v", err)
	}
	if len(m.Clashes) != 1 || m.Clashes[0] != "1.2.3" {
		t.Errorf("clashes = %v", m.Clashes)
	}
	if n := count(`SELECT count(*) FROM releases WHERE project_id = 'proj-1' AND version IN ('1.2.3', '1.2.3-merged', '2.0', '3.0')`); n != 4 {
		t.Errorf("target releases = %d, want 4 (both builds of 1.2.3 kept)", n)
	}
	if n := count(`SELECT count(*) FROM releases WHERE id = 'rel-4' AND version = '1.2.3-merged' AND project_id = 'proj-1'`); n != 1 {
		t.Error("the moved clashing release did not keep its id under the new version")
	}
	if n := count(`SELECT count(*) FROM registry_project_merges WHERE moved_versions = ARRAY['1.2.3','2.0','3.0']
		AND moved_new_versions = ARRAY['1.2.3-merged','','']`); n != 1 {
		t.Errorf("audit rows with the new names = %d, want 1", n)
	}
}

// The unique index is the last word even if a decide lets a clash through unrenamed.
func TestMergeProjectIndexRefusesAnUnrenamedClash(t *testing.T) {
	ctx := context.Background()
	s, count := mergeFixture(t)
	r, _ := domain.NewRelease("rel-4", "proj-2", "1.2.3")
	if err := s.SaveRelease(ctx, r); err != nil {
		t.Fatal(err)
	}
	if n := count(`SELECT count(*) FROM registry_project_merges`); n != 0 {
		t.Fatalf("audit rows before = %d", n)
	}
	if _, err := s.MergeProject(ctx, "proj-2", "proj-1", decideWith("alice", false)); !errors.Is(err, app.ErrMergeVersionClash) {
		t.Fatalf("index clash = %v", err)
	}
}

func TestMergeProjectUnknownAndDecideError(t *testing.T) {
	ctx := context.Background()
	s, _ := mergeFixture(t)
	for _, pair := range [][2]domain.ProjectID{{"nope", "proj-1"}, {"proj-2", "nope"}} {
		if _, err := s.MergeProject(ctx, pair[0], pair[1], decideWith("alice", false)); !errors.Is(err, app.ErrUnknownProject) {
			t.Errorf("%v = %v, want ErrUnknownProject", pair, err)
		}
	}
	boom := errors.New("boom")
	if _, err := s.MergeProject(ctx, "proj-2", "proj-1", func(app.ProjectMergeState) (app.ProjectMerge, error) {
		return app.ProjectMerge{}, boom
	}); !errors.Is(err, boom) {
		t.Errorf("decide error = %v", err)
	}
	if ok, _ := s.ProjectExists(ctx, "proj-2"); !ok {
		t.Error("a refused merge removed the source")
	}
}

// A removed build profile and an all-X CR/IR/AR are not settings that get dropped.
func TestMergeProjectClearedSettingsAreNotDropped(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	s := store.New(pool)
	seed(t, s)
	p2, _ := domain.NewProject("proj-2", "prod-1", "api-typo")
	if err := s.SaveProject(ctx, p2); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO registry_security_requirements (entity_kind, entity_id, cr, ir, ar, reason, actor, recorded_at)
		 VALUES ('project', 'proj-2', 'X', 'X', 'X', 'r', 'alice', now())`,
		`INSERT INTO registry_build_profiles (entity_kind, entity_id, revision, profile, removed, actor, recorded_at)
		 VALUES ('project', 'proj-2', 1, NULL, true, 'alice', now())`,
	} {
		if _, err := pool.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	m, err := s.MergeProject(ctx, "proj-2", "proj-1", decideWith("alice", true))
	if err != nil || m.DroppedRequirements || m.DroppedBuildProfile || len(m.Moved) != 0 {
		t.Fatalf("merge = %+v, %v", m, err)
	}
}
