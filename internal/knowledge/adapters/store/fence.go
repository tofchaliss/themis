package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/themis-project/themis/internal/knowledge/app"
	"github.com/themis-project/themis/internal/knowledge/domain"
)

// The judging-generation fence of EDR-PSIRT-02 D9: one row, so that the generation that is
// authoritative for the estate can be locked like the other two inputs of an assessment.
// Implements app.FenceStore.
//
// Every act here is an input writer's: its own transaction, the fence row taken EXCLUSIVELY,
// and the decision made from the value read under that lock — never from an earlier read,
// which is at most a hint for a log line. The decisions themselves are the domain's
// (Fence.StartupAction, Fence.Lower, Fence.Unpin); this file only makes them hold.

const selectFence = `
	SELECT generation, pinned, advanced_at, pinned_by, pinned_at, pinned_reason
	FROM active_verdict_generation WHERE id = 1`

func scanFence(row pgx.Row) (app.FenceRecord, error) {
	var rec app.FenceRecord
	var pinnedAt *time.Time
	if err := row.Scan(&rec.Generation, &rec.Pinned, &rec.AdvancedAt, &rec.PinnedBy, &pinnedAt, &rec.PinnedReason); err != nil {
		return app.FenceRecord{}, err
	}
	rec.AdvancedAt = rec.AdvancedAt.UTC()
	if pinnedAt != nil {
		rec.PinnedAt = pinnedAt.UTC()
	}
	return rec, nil
}

// EnsureFence is the startup act: seed an empty fence, then compare-and-advance under the row
// lock.
//
// The seed has no logic of its own. Whether this process inserted the row or lost the key to
// another, it goes on to read the row FOR UPDATE and takes the same decision from what it
// finds — so two seeds can never both look like winners, and a loser never overwrites.
//
// There is no statement here that can lower the fence, and none that can advance a pinned one:
// the only UPDATE raises, and its predicate repeats both conditions so that the branch and the
// predicate would both have to be wrong for the fence to go backwards.
func (s *Store) EnsureFence(ctx context.Context, implemented int, at time.Time) (app.FenceRecord, domain.FenceAction, error) {
	var (
		rec    app.FenceRecord
		action domain.FenceAction
	)
	err := s.writeInput(ctx,
		func() string { return "the verdict-generation fence at startup" },
		func(tx pgx.Tx) error {
			s.at(ctx, pointFenceBegin, tx)
			if _, err := tx.Exec(ctx, `
				INSERT INTO active_verdict_generation (id, generation, advanced_at)
				VALUES (1, $1, $2) ON CONFLICT (id) DO NOTHING`, implemented, at.UTC()); err != nil {
				return err
			}
			var err error
			if rec, err = scanFence(tx.QueryRow(ctx, selectFence+` FOR UPDATE`)); err != nil {
				return err
			}
			s.at(ctx, pointFenceLocked, tx)
			action = rec.StartupAction(implemented)
			if action != domain.FenceAdvance {
				return nil // assess or refuse: nothing is written, advanced_at included
			}
			rec, err = scanFence(tx.QueryRow(ctx, `
				UPDATE active_verdict_generation SET generation = $1, advanced_at = $2
				WHERE id = 1 AND generation < $1 AND NOT pinned
				RETURNING generation, pinned, advanced_at, pinned_by, pinned_at, pinned_reason`,
				implemented, at.UTC()))
			return err
		})
	if err != nil {
		return app.FenceRecord{}, "", err
	}
	return rec, action, nil
}

// FenceState reads the fence row; found=false while no process has seeded it.
func (s *Store) FenceState(ctx context.Context) (app.FenceRecord, bool, error) {
	rec, err := scanFence(s.pool.QueryRow(ctx, selectFence))
	if errors.Is(err, pgx.ErrNoRows) {
		return app.FenceRecord{}, false, nil
	}
	if err != nil {
		return app.FenceRecord{}, false, err
	}
	return rec, true, nil
}

// FenceAudit lists the deliberate changes of the fence, newest first.
func (s *Store) FenceAudit(ctx context.Context, limit int) ([]app.FenceAuditEntry, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT audit_id, action, from_generation, to_generation, pinned, actor_id, reason, at
		FROM verdict_fence_audit ORDER BY audit_id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []app.FenceAuditEntry
	for rows.Next() {
		var e app.FenceAuditEntry
		if err := rows.Scan(&e.ID, &e.Action, &e.FromGeneration, &e.ToGeneration, &e.Pinned,
			&e.ActorID, &e.Reason, &e.At); err != nil {
			return nil, err
		}
		e.At = e.At.UTC()
		out = append(out, e)
	}
	return out, rows.Err()
}

// LowerFence is the rollback: it sets the fence to a lower (or the same) generation and pins
// it, and writes who did it and why in the same transaction. A refused change writes nothing.
//
// Against an assessment in flight the outcome follows the lock order and nothing else. One
// that already holds the fence shared commits, and this change lands after it; one that asks
// after this commit reads the lowered, pinned row and discards.
func (s *Store) LowerFence(ctx context.Context, change domain.FenceChange, at time.Time) (app.FenceRecord, error) {
	return s.changeFence(ctx, change, at, app.FenceLowered, domain.Fence.Lower)
}

// UnpinFence clears the pin and leaves the generation where it is, with its audit row.
func (s *Store) UnpinFence(ctx context.Context, change domain.FenceChange, at time.Time) (app.FenceRecord, error) {
	return s.changeFence(ctx, change, at, app.FenceUnpinned, domain.Fence.Unpin)
}

// changeFence applies one deliberate change: lock, decide from the locked value, update with
// the expected generation in the predicate (compare-and-set, belt and braces), and audit.
func (s *Store) changeFence(ctx context.Context, change domain.FenceChange, at time.Time, action string,
	decide func(domain.Fence, domain.FenceChange) (domain.Fence, domain.FenceChange, error)) (app.FenceRecord, error) {
	var rec app.FenceRecord
	err := s.writeInput(ctx,
		func() string { return "the verdict-generation fence (" + action + ")" },
		func(tx pgx.Tx) error {
			s.at(ctx, pointFenceBegin, tx)
			cur, err := scanFence(tx.QueryRow(ctx, selectFence+` FOR UPDATE`))
			if errors.Is(err, pgx.ErrNoRows) {
				// No process has started on this database: there is no generation to expect.
				return domain.ErrFenceExpectation
			}
			if err != nil {
				return err
			}
			s.at(ctx, pointFenceLocked, tx)
			next, c, err := decide(cur.Fence, change)
			if err != nil {
				return err // refused: the deferred rollback leaves no trace, the audit included
			}
			var pinnedBy, pinnedReason string
			var pinnedAt *time.Time
			if next.Pinned {
				when := at.UTC()
				pinnedBy, pinnedReason, pinnedAt = c.ActorID, c.Reason, &when
			}
			if rec, err = scanFence(tx.QueryRow(ctx, `
				UPDATE active_verdict_generation
				SET generation = $1, pinned = $2, pinned_by = $3, pinned_at = $4, pinned_reason = $5,
				    advanced_at = CASE WHEN generation = $1 THEN advanced_at ELSE $6 END
				WHERE id = 1 AND generation = $7
				RETURNING generation, pinned, advanced_at, pinned_by, pinned_at, pinned_reason`,
				next.Generation, next.Pinned, pinnedBy, pinnedAt, pinnedReason, at.UTC(), c.Expected)); err != nil {
				return err
			}
			_, err = tx.Exec(ctx, `
				INSERT INTO verdict_fence_audit (action, from_generation, to_generation, pinned, actor_id, reason, at)
				VALUES ($1, $2, $3, $4, $5, $6, $7)`,
				action, cur.Generation, next.Generation, next.Pinned, c.ActorID, c.Reason, at.UTC())
			return err
		})
	if err != nil {
		return app.FenceRecord{}, err
	}
	return rec, nil
}
