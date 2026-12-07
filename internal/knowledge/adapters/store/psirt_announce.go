package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/themis-project/themis/internal/knowledge/app"
	"github.com/themis-project/themis/internal/knowledge/domain"
)

// The states a tie entered, and the event that tells one (EDR-PSIRT-02 D9; step I8 part 1),
// migration 000020. Every entry is written in the transaction that changes the state, with
// ON CONFLICT DO NOTHING on (association, state key, 0): the insert that wins the key decides
// whether it is told, and a retried or repeated write stores and tells nothing.

var _ app.ReannounceStore = (*Store)(nil)

// tieMatch is what the engine's own match of a rung-1 tie says, read in the writing
// transaction.
type tieMatch struct {
	faultlineID string
	code        domain.VerdictReasonCode
	assessment  int64
	found       bool
}

// readTieMatch reads the card of the tie's CVE and, on rung 1, the engine's live match of the
// tie's component. A tie whose CVE has no card yet has neither.
func readTieMatch(ctx context.Context, q pgx.Tx, a domain.Association) (tieMatch, error) {
	var (
		t          tieMatch
		code       *string
		assessment *int64
	)
	err := q.QueryRow(ctx, `
		SELECT f.id, m.verdict_reason_code, m.assessment_generation
		  FROM faultlines f
		  LEFT JOIN faultline_matches m ON m.faultline_id = f.id AND m.release_id = $2
		       AND m.component_purl = $3 AND m.retired_at IS NULL
		 WHERE f.cve = $1
		 ORDER BY m.assessment_generation DESC NULLS LAST
		 LIMIT 1`, a.Key.CVE, a.Key.ReleaseID, a.ComponentPURL).Scan(&t.faultlineID, &code, &assessment)
	if errors.Is(err, pgx.ErrNoRows) {
		return tieMatch{}, nil
	}
	if err != nil {
		return tieMatch{}, err
	}
	if code != nil && assessment != nil {
		t.code, t.assessment, t.found = domain.VerdictReasonCode(*code), *assessment, true
	}
	return t, nil
}

// insertStateEntry records one entry and reports whether this call wrote it.
func insertStateEntry(ctx context.Context, tx pgx.Tx, associationID int64, key string, announced bool, at time.Time) (bool, error) {
	ct, err := tx.Exec(ctx, `
		INSERT INTO psirt_association_states (association_id, state_key, announce_seq, entered_at, announced)
		VALUES ($1, $2, 0, $3, $4)
		ON CONFLICT DO NOTHING`, associationID, key, at.UTC(), announced)
	if err != nil {
		return false, err
	}
	return ct.RowsAffected() == 1, nil
}

// enterAssociationState records the state an active tie is in. When the entry is new and the
// state is one that is told (O7), the event rides the same transaction. A match also records
// the verdict it holds as it enters, told by the match event itself and never twice.
func (s *Store) enterAssociationState(ctx context.Context, tx pgx.Tx, a domain.Association) error {
	key := domain.AssociationStateKey(a.Evidence.Rung)
	if key == "" || !a.Active() || a.ID == 0 {
		return nil
	}
	at := a.RungSince
	if at.IsZero() {
		at = time.Now()
	}
	tells := domain.AnnouncesAssociationState(key)
	wrote, err := insertStateEntry(ctx, tx, a.ID, key, tells, at)
	if err != nil || !wrote || (!tells && a.Evidence.Rung != domain.RungMatch) {
		return err
	}
	match, err := readTieMatch(ctx, tx, a)
	if err != nil {
		return err
	}
	status := domain.VersionUnknown
	if match.found {
		status = match.code.Status()
		if _, err := insertStateEntry(ctx, tx, a.ID, domain.VerdictStateKey(status, match.assessment), false, at); err != nil {
			return err
		}
	}
	if !tells {
		return nil
	}
	event := domain.NewAssociationAnnounced(a, match.faultlineID, key, status, "", at)
	return s.queueOutbox(ctx, tx, app.EventPSIRTAssociated, announceSubject(match.faultlineID, a.ID), event, at)
}

// enterVerdictState records the verdict a rung-1 tie's occurrence now holds, after an
// assessment minted a new generation for it, in the assessment's own transaction (D9's write
// set, items 5 and 6). It is told only on an escalation (O7). An occurrence no tie holds yet
// records nothing here: the tie records its verdict when it enters the match state.
func (s *Store) enterVerdictState(ctx context.Context, tx pgx.Tx, m app.Match, previous, next domain.VersionStatus, assessment int64) error {
	a, ok, err := s.matchTie(ctx, tx, m)
	if err != nil || !ok {
		return err
	}
	key := domain.VerdictStateKey(next, assessment)
	tells := domain.VerdictEscalates(previous, next)
	wrote, err := insertStateEntry(ctx, tx, a.ID, key, tells, m.OccurredAt)
	if err != nil || !wrote || !tells {
		return err
	}
	event := domain.NewAssociationAnnounced(a, string(m.FaultlineID), key, next, previous, m.OccurredAt)
	return s.queueOutbox(ctx, tx, app.EventPSIRTAssociated, announceSubject(string(m.FaultlineID), a.ID), event, m.OccurredAt)
}

// matchTie returns the active rung-1 tie of an occurrence, when there is one.
func (s *Store) matchTie(ctx context.Context, tx pgx.Tx, m app.Match) (domain.Association, bool, error) {
	rows, err := tx.Query(ctx, `SELECT `+associationColumns+`, ''
		  FROM psirt_associations a
		 WHERE a.cve_id = $1 AND a.release_id = $2 AND a.component_purl = $3 AND a.rung = $4 AND a.retired_at IS NULL
		 ORDER BY a.association_id LIMIT 1`, m.CVE, m.ReleaseID, m.Component.PURL, domain.RungMatch)
	if err != nil {
		return domain.Association{}, false, err
	}
	ties, err := scanAssociations(rows)
	if err != nil || len(ties) == 0 {
		return domain.Association{}, false, err
	}
	return ties[0], true, nil
}

// announceSubject orders the event with the card's other events when there is a card (the
// subject Knowledge stamps on component_matched), else on the tie's own id.
func announceSubject(faultlineID string, associationID int64) string {
	if faultlineID != "" {
		return faultlineID
	}
	return fmt.Sprintf("psirt-association:%d", associationID)
}

// Reannounce tells one tie's current state again, on a person's request (D9 operation 1): a
// new entry under the next announcement number, with who asked and why, and the event, in one
// transaction. A retired tie, or one with no state recorded, is refused.
func (s *Store) Reannounce(ctx context.Context, r domain.ReannounceRequest) (domain.AssociationAnnounced, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return domain.AssociationAnnounced{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	rows, err := tx.Query(ctx, `SELECT `+associationColumns+`, ''
		  FROM psirt_associations a WHERE a.association_id = $1 FOR UPDATE`, r.AssociationID)
	if err != nil {
		return domain.AssociationAnnounced{}, err
	}
	ties, err := scanAssociations(rows)
	if err != nil {
		return domain.AssociationAnnounced{}, err
	}
	if len(ties) == 0 {
		return domain.AssociationAnnounced{}, fmt.Errorf("%w: %d", app.ErrAssociationNotFound, r.AssociationID)
	}
	a := ties[0]
	if !a.Active() {
		return domain.AssociationAnnounced{}, fmt.Errorf("%w: %d", app.ErrAssociationRetired, r.AssociationID)
	}
	key := domain.AssociationStateKey(a.Evidence.Rung)
	var seq int
	if err := tx.QueryRow(ctx, `
		SELECT COALESCE(max(announce_seq), -1) + 1 FROM psirt_association_states
		 WHERE association_id = $1 AND state_key = $2`, a.ID, key).Scan(&seq); err != nil {
		return domain.AssociationAnnounced{}, err
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO psirt_association_states (association_id, state_key, announce_seq, entered_at, announced, actor_id, reason)
		VALUES ($1, $2, $3, $4, TRUE, $5, $6)`, a.ID, key, seq, r.At, r.ActorID, r.Reason); err != nil {
		return domain.AssociationAnnounced{}, err
	}
	match, err := readTieMatch(ctx, tx, a)
	if err != nil {
		return domain.AssociationAnnounced{}, err
	}
	status := domain.VersionUnknown
	if match.found {
		status = match.code.Status()
	}
	event := domain.NewAssociationAnnounced(a, match.faultlineID, key, status, "", r.At)
	event.Reannounced, event.ReannounceReason = true, r.Reason
	if err := s.queueOutbox(ctx, tx, app.EventPSIRTAssociated, announceSubject(match.faultlineID, a.ID), event, r.At); err != nil {
		return domain.AssociationAnnounced{}, err
	}
	return event, tx.Commit(ctx)
}
