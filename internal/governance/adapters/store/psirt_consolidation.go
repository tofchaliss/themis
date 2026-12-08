package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/themis-project/themis/internal/governance/app"
	"github.com/themis-project/themis/internal/governance/domain"
)

// Case consolidation (EDR-PSIRT-02 D14; step I9 part 3a): both cases and the row in one
// transaction, so a consolidation is never half written.

// SaveConsolidation writes the survivor, the duplicate and the consolidation row. A duplicate
// already consolidated, or a case another writer moved first, answers app.ErrConcurrent.
func (s *Store) SaveConsolidation(ctx context.Context, survivor, dup domain.Case, k app.Consolidation) (domain.Case, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return domain.Case{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	saved, err := saveCaseTx(ctx, tx, survivor)
	if err != nil {
		return domain.Case{}, err
	}
	if _, err := saveCaseTx(ctx, tx, dup); err != nil {
		return domain.Case{}, err
	}
	_, err = tx.Exec(ctx, `
		INSERT INTO psirt_case_consolidations (survivor_case, duplicate_case, reason, by_actor, at) VALUES ($1,$2,$3,$4,$5)`,
		string(k.Survivor), string(k.Duplicate), k.Reason, k.By, k.At.UTC())
	if isUniqueViolation(err) {
		return domain.Case{}, app.ErrConcurrent
	}
	if err != nil {
		return domain.Case{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return domain.Case{}, err
	}
	return saved, nil
}

// UndoConsolidation writes both cases and ends the row; app.ErrConcurrent when another writer
// ended it first.
func (s *Store) UndoConsolidation(ctx context.Context, survivor, dup domain.Case, k app.Consolidation) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	tag, err := tx.Exec(ctx, `
		UPDATE psirt_case_consolidations SET undone_by = $2, undone_at = $3, undone_reason = $4
		 WHERE id = $1 AND undone_at IS NULL`, k.ID, k.UndoneBy, k.UndoneAt.UTC(), k.UndoneReason)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return app.ErrConcurrent
	}
	if _, err := saveCaseTx(ctx, tx, survivor); err != nil {
		return err
	}
	if _, err := saveCaseTx(ctx, tx, dup); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// Consolidations lists the consolidations in force that name one of the cases, either side,
// oldest first, with the issues of both cases.
func (s *Store) Consolidations(ctx context.Context, cases []domain.CaseID) ([]app.Consolidation, error) {
	ids := make([]string, len(cases))
	for i, c := range cases {
		ids[i] = string(c)
	}
	rows, err := s.pool.Query(ctx, `
		SELECT k.id, k.survivor_case, k.duplicate_case, sc.issue_id, dc.issue_id, k.reason, k.by_actor, k.at
		  FROM psirt_case_consolidations k
		  JOIN psirt_cases sc ON sc.id = k.survivor_case
		  JOIN psirt_cases dc ON dc.id = k.duplicate_case
		 WHERE k.undone_at IS NULL AND (k.survivor_case = ANY($1) OR k.duplicate_case = ANY($1))
		 ORDER BY k.id`, ids)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (app.Consolidation, error) {
		var (
			k                                      app.Consolidation
			survivor, dup, survivorIssue, dupIssue string
			at                                     time.Time
		)
		err := row.Scan(&k.ID, &survivor, &dup, &survivorIssue, &dupIssue, &k.Reason, &k.By, &at)
		k.Survivor, k.Duplicate = domain.CaseID(survivor), domain.CaseID(dup)
		k.SurvivorIssue, k.DuplicateIssue, k.At = domain.IssueID(survivorIssue), domain.IssueID(dupIssue), at.UTC()
		return k, err
	})
}
