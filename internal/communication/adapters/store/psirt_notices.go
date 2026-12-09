package store

import (
	"context"
	"time"

	"github.com/themis-project/themis/internal/communication/app"
)

// The PSIRT notices waiting for their release's summary (EDR-PSIRT-02 D9, step I8 part 2),
// migration 000013.

var _ app.PSIRTNoticeStore = (*Store)(nil)

// RecordPSIRTNotice keeps one notice, once per event id. It joins the inbox transaction when the
// reader calls it.
func (s *Store) RecordPSIRTNotice(ctx context.Context, n app.PSIRTNotice) error {
	_, err := s.q(ctx).Exec(ctx, `
		INSERT INTO psirt_notices (event_id, release_id, faultline_id, cve, association_id, association_state,
			rung, previous_rung, state_key, evidence, version_status, previous_version_status,
			reannounced, reannounce_reason, occurred_at, recorded_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
		ON CONFLICT (event_id) DO NOTHING`,
		n.EventID, n.ReleaseID, n.FaultlineID, n.CVE, n.AssociationID, n.AssociationState,
		n.Rung, n.PreviousRung, n.StateKey, n.Evidence, n.VersionStatus, n.PreviousVersionStatus,
		n.Reannounced, n.ReannounceReason, n.OccurredAt.UTC(), n.RecordedAt.UTC())
	return err
}

// WaitingPSIRTNotices returns the notices neither sent nor closed, oldest first.
func (s *Store) WaitingPSIRTNotices(ctx context.Context) ([]app.PSIRTNotice, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT event_id, release_id, faultline_id, cve, association_id, association_state, rung, previous_rung,
			state_key, evidence, version_status, previous_version_status, reannounced, reannounce_reason,
			occurred_at, recorded_at, resolve_attempts, first_failed_at, last_error, next_attempt_at
		  FROM psirt_notices
		 WHERE digest_id IS NULL AND undeliverable_at IS NULL
		 ORDER BY recorded_at, event_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []app.PSIRTNotice
	for rows.Next() {
		var (
			n           app.PSIRTNotice
			failed, nxt *time.Time
		)
		if err := rows.Scan(&n.EventID, &n.ReleaseID, &n.FaultlineID, &n.CVE, &n.AssociationID, &n.AssociationState,
			&n.Rung, &n.PreviousRung, &n.StateKey, &n.Evidence, &n.VersionStatus, &n.PreviousVersionStatus,
			&n.Reannounced, &n.ReannounceReason, &n.OccurredAt, &n.RecordedAt, &n.ResolveAttempts, &failed,
			&n.LastError, &nxt); err != nil {
			return nil, err
		}
		n.OccurredAt, n.RecordedAt = n.OccurredAt.UTC(), n.RecordedAt.UTC()
		if failed != nil {
			n.FirstFailedAt = failed.UTC()
		}
		if nxt != nil {
			n.NextAttemptAt = nxt.UTC()
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// MarkPSIRTNoticesSent stamps the notices of one summary. A notice already sent or closed keeps
// what it has.
func (s *Store) MarkPSIRTNoticesSent(ctx context.Context, eventIDs []string, digestID, label string, at time.Time) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE psirt_notices SET digest_id = $2, sent_at = $3, release_label = $4
		 WHERE event_id = ANY($1) AND digest_id IS NULL AND undeliverable_at IS NULL`, eventIDs, digestID, at.UTC(), label)
	return err
}

// SentPSIRTNotices returns the notices sent in a summary in (from, to], by release name, then by
// when they were sent (migration 000014).
func (s *Store) SentPSIRTNotices(ctx context.Context, from, to time.Time) ([]app.PSIRTNotice, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT event_id, release_id, faultline_id, cve, association_id, association_state, rung, previous_rung,
			state_key, evidence, version_status, previous_version_status, reannounced, reannounce_reason,
			occurred_at, recorded_at, release_label, sent_at
		  FROM psirt_notices
		 WHERE sent_at > $1 AND sent_at <= $2
		 ORDER BY release_label, release_id, sent_at, recorded_at, event_id`, from.UTC(), to.UTC())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []app.PSIRTNotice
	for rows.Next() {
		var n app.PSIRTNotice
		if err := rows.Scan(&n.EventID, &n.ReleaseID, &n.FaultlineID, &n.CVE, &n.AssociationID, &n.AssociationState,
			&n.Rung, &n.PreviousRung, &n.StateKey, &n.Evidence, &n.VersionStatus, &n.PreviousVersionStatus,
			&n.Reannounced, &n.ReannounceReason, &n.OccurredAt, &n.RecordedAt, &n.ReleaseLabel, &n.SentAt); err != nil {
			return nil, err
		}
		n.OccurredAt, n.RecordedAt, n.SentAt = n.OccurredAt.UTC(), n.RecordedAt.UTC(), n.SentAt.UTC()
		out = append(out, n)
	}
	return out, rows.Err()
}

// RecordPSIRTResolveFailure writes one failed try to name a release on all its waiting notices.
func (s *Store) RecordPSIRTResolveFailure(ctx context.Context, f app.PSIRTResolveFailure) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE psirt_notices
		   SET resolve_attempts = $2, first_failed_at = $3, last_error = $4, next_attempt_at = $5
		 WHERE release_id = $1 AND digest_id IS NULL AND undeliverable_at IS NULL`,
		f.ReleaseID, f.Attempts, f.FirstFailedAt.UTC(), f.Reason, f.NextAttemptAt.UTC())
	return err
}

// ClosePSIRTNoticesUndeliverable closes a release's waiting notices as undeliverable, with who
// and why, and returns how many it closed.
func (s *Store) ClosePSIRTNoticesUndeliverable(ctx context.Context, releaseID, actor, reason string, at time.Time) (int, error) {
	ct, err := s.pool.Exec(ctx, `
		UPDATE psirt_notices SET undeliverable_at = $4, resolved_by = $2, resolved_reason = $3
		 WHERE release_id = $1 AND digest_id IS NULL AND undeliverable_at IS NULL`, releaseID, actor, reason, at.UTC())
	if err != nil {
		return 0, err
	}
	return int(ct.RowsAffected()), nil
}
