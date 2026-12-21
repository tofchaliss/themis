package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/themis-project/themis/internal/registry/app"
	"github.com/themis-project/themis/internal/registry/domain"
)

var _ app.ProjectMergeStore = (*Store)(nil)

// MergeProject runs one project merge (EDR-KERNEL-01 D6) in one transaction. Both project rows
// are locked FOR UPDATE, in id order so two merges over the same pair cannot deadlock. The lock
// also holds back a release registered into either project meanwhile: its insert needs a key
// share on the project row, so it waits, and lands after the merge (on the target) or fails
// on the removed source row. decide sees the state read under that lock; only a merge that is
// not a dry run is written.
func (s *Store) MergeProject(ctx context.Context, source, target domain.ProjectID, decide func(app.ProjectMergeState) (app.ProjectMerge, error)) (app.ProjectMerge, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return app.ProjectMerge{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	st, err := readMergeState(ctx, tx, string(source), string(target))
	if err != nil {
		return app.ProjectMerge{}, err
	}
	m, err := decide(st)
	if err != nil || m.DryRun {
		return m, err
	}
	if err := writeMerge(ctx, tx, m); err != nil {
		return app.ProjectMerge{}, err
	}
	return m, tx.Commit(ctx)
}

func readMergeState(ctx context.Context, tx pgx.Tx, source, target string) (app.ProjectMergeState, error) {
	rows, err := tx.Query(ctx,
		`SELECT id, product_id, name FROM projects WHERE id = ANY($1) ORDER BY id FOR UPDATE`,
		[]string{source, target})
	if err != nil {
		return app.ProjectMergeState{}, err
	}
	found := map[string]app.MergeProjectRef{}
	for rows.Next() {
		var p app.MergeProjectRef
		if err := rows.Scan(&p.ID, &p.ProductID, &p.Name); err != nil {
			rows.Close()
			return app.ProjectMergeState{}, err
		}
		found[p.ID] = p
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return app.ProjectMergeState{}, err
	}
	for _, id := range []string{source, target} {
		if _, ok := found[id]; !ok {
			return app.ProjectMergeState{}, fmt.Errorf("%w: %q", app.ErrUnknownProject, id)
		}
	}
	st := app.ProjectMergeState{Source: found[source], Target: found[target]}
	if st.SourceReleases, err = mergeReleases(ctx, tx, source); err != nil {
		return app.ProjectMergeState{}, err
	}
	if st.TargetReleases, err = mergeReleases(ctx, tx, target); err != nil {
		return app.ProjectMergeState{}, err
	}
	tagRows, err := tx.Query(ctx,
		`SELECT tag FROM registry_tags WHERE entity_kind = 'project' AND entity_id = $1 ORDER BY tag`, source)
	if err != nil {
		return app.ProjectMergeState{}, err
	}
	if st.SourceTags, err = pgx.CollectRows(tagRows, pgx.RowTo[string]); err != nil {
		return app.ProjectMergeState{}, err
	}
	// The current CR/IR/AR of a level is its latest row; all X states nothing. The current build
	// profile is its latest row, unless that row is a removal.
	err = tx.QueryRow(ctx, `
		SELECT
		  COALESCE((SELECT NOT (cr = 'X' AND ir = 'X' AND ar = 'X') FROM registry_security_requirements
		            WHERE entity_kind = 'project' AND entity_id = $1 ORDER BY seq DESC LIMIT 1), false),
		  COALESCE((SELECT NOT removed FROM registry_build_profiles
		            WHERE entity_kind = 'project' AND entity_id = $1 ORDER BY revision DESC LIMIT 1), false)`,
		source).Scan(&st.SourceHasRequirements, &st.SourceHasBuildProfile)
	if err != nil {
		return app.ProjectMergeState{}, err
	}
	return st, nil
}

func mergeReleases(ctx context.Context, tx pgx.Tx, project string) ([]app.MergeRelease, error) {
	rows, err := tx.Query(ctx, `SELECT id, version FROM releases WHERE project_id = $1 ORDER BY version, id`, project)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (app.MergeRelease, error) {
		var r app.MergeRelease
		err := row.Scan(&r.ID, &r.Version)
		return r, err
	})
}

func writeMerge(ctx context.Context, tx pgx.Tx, m app.ProjectMerge) error {
	ids := make([]string, len(m.Moved))
	versions := make([]string, len(m.Moved))
	newVersions := make([]string, len(m.Moved))
	for i, r := range m.Moved {
		ids[i], versions[i], newVersions[i] = r.ID, r.Version, r.NewVersion
	}
	// D6 C1b: a release whose version the target already has takes its new name first, while
	// it is still under the source, so the move below never meets the unique index.
	for _, r := range m.Moved {
		if r.NewVersion == "" {
			continue
		}
		if _, err := tx.Exec(ctx, `UPDATE releases SET version = $2 WHERE id = $1`, r.ID, r.NewVersion); err != nil {
			return err
		}
	}
	_, err := tx.Exec(ctx, `UPDATE releases SET project_id = $2 WHERE project_id = $1`, m.Source.ID, m.Target.ID)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		// The unique index on (project_id, version) is the last word if the check above was
		// somehow passed (it cannot be under the lock, but the index does not rely on that).
		return app.ErrMergeVersionClash
	}
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM registry_tags WHERE entity_kind = 'project' AND entity_id = $1`, m.Source.ID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM projects WHERE id = $1`, m.Source.ID); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `
		INSERT INTO registry_project_merges (product_id, source_project_id, source_name, target_project_id, target_name,
		  moved_release_ids, moved_versions, moved_new_versions, dropped_tags, had_requirements, had_build_profile, actor, via, merged_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)`,
		m.Target.ProductID, m.Source.ID, m.Source.Name, m.Target.ID, m.Target.Name,
		ids, versions, newVersions, m.DroppedTags, m.DroppedRequirements, m.DroppedBuildProfile, m.Actor, m.Via, m.At)
	return err
}
