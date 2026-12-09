package store

import (
	"context"
	"time"

	"github.com/themis-project/themis/internal/knowledge/app"
	"github.com/themis-project/themis/internal/knowledge/domain"
)

// A document's withdrawal (EDR-EVIDENCE-01 D10): the write side Knowledge owns.

// ActiveOccurrences lists every active occurrence of a release with the engine that first named
// it. Implements app.WithdrawalStore.
func (s *Store) ActiveOccurrences(ctx context.Context, releaseID string) ([]app.ActiveOccurrence, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT faultline_id, component_purl, detection_origin
		FROM faultline_matches
		WHERE release_id = $1 AND retired_at IS NULL
		ORDER BY faultline_id, component_purl`, releaseID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []app.ActiveOccurrence
	for rows.Next() {
		var o app.ActiveOccurrence
		var fid string
		if err := rows.Scan(&fid, &o.PURL, &o.DetectionOrigin); err != nil {
			return nil, err
		}
		o.FaultlineID = domain.FaultlineID(fid)
		out = append(out, o)
	}
	return out, rows.Err()
}

// RepointRelease moves a release's judging inventory off a withdrawn SBOM. The inventory stamp
// advances (EDR-PSIRT-02 D9: a different SBOM is a new inventory, and an assessment that held
// the old stamp must fail its currency check) and the re-discovery ledger stops naming the
// withdrawn document, so no sweep correlates it again. A stamp or ledger row naming another
// SBOM is left alone. replacementID "" = no SBOM in force.
func (s *Store) RepointRelease(ctx context.Context, releaseID, withdrawnID, replacementID string, at time.Time) error {
	tx, own, err := s.beginOrJoin(ctx)
	if err != nil {
		return err
	}
	if own {
		defer func() { _ = tx.Rollback(ctx) }()
	}
	if _, err := tx.Exec(ctx, `
		UPDATE release_inventory_versions
		SET inventory_version = inventory_version + 1, evidence_id = $3, advanced_at = $4
		WHERE release_id = $1 AND evidence_id = $2`,
		releaseID, withdrawnID, replacementID, at.UTC()); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		UPDATE correlated_releases SET evidence_id = $3
		WHERE release_id = $1 AND evidence_id = $2`,
		releaseID, withdrawnID, replacementID); err != nil {
		return err
	}
	if own {
		return tx.Commit(ctx)
	}
	return nil
}

// RetireWithdrawn marks one occurrence retired because its only document was withdrawn, and
// queues the ComponentRetired note in the same transaction. Guarded on `retired_at IS NULL`, so
// a re-delivery retires nothing and queues nothing. Implements app.WithdrawalStore.
func (s *Store) RetireWithdrawn(ctx context.Context, releaseID string, o app.ActiveOccurrence, at time.Time, event any) (bool, error) {
	tx, own, err := s.beginOrJoin(ctx)
	if err != nil {
		return false, err
	}
	if own {
		defer func() { _ = tx.Rollback(ctx) }()
	}
	ct, err := tx.Exec(ctx, `
		UPDATE faultline_matches SET retired_at = $4, retired_reason = $5
		WHERE release_id = $1 AND faultline_id = $2 AND component_purl = $3 AND retired_at IS NULL`,
		releaseID, string(o.FaultlineID), o.PURL, at.UTC(), domain.RetiredEvidenceWithdrawn)
	if err != nil {
		return false, err
	}
	if ct.RowsAffected() == 0 {
		if own {
			return false, tx.Commit(ctx)
		}
		return false, nil
	}
	if err := s.queueOutbox(ctx, tx, app.EventComponentRetired, string(o.FaultlineID), event, at); err != nil {
		return false, err
	}
	if own {
		return true, tx.Commit(ctx)
	}
	return true, nil
}

var _ app.WithdrawalStore = (*Store)(nil)
