package store

import (
	"context"
	"time"

	"github.com/themis-project/themis/internal/knowledge/app"
	"github.com/themis-project/themis/internal/knowledge/domain"
)

// What follows a tie (EDR-PSIRT-02 D5; step I4 part 2), migration 000019: the record of
// fetching a CVE's card because a tie named it, the engine's answer about a tie, and a
// person's request to check a name match. The occurrence an answer may open is not written
// here: it goes through RecordMatch, under the assessment contract, like every other.

var _ app.CandidateJudgeStore = (*Store)(nil)

// AssociationsToJudge returns the ties in force the engine is asked about (rung 2 or 3, or a
// rung-4 tie a person asked to check) whose answer is missing or was computed from other
// inputs than today's. The rungs are literals because the partial index
// idx_psirt_associations_judgeable is declared on them (domain.RungGathers, domain.RungName).
func (s *Store) AssociationsToJudge(ctx context.Context, generation int, cve string, limit int) ([]domain.Association, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+associationColumns+`, ''
		  FROM psirt_associations a
		  LEFT JOIN faultlines f ON f.cve = a.cve_id
		  LEFT JOIN release_inventory_versions v ON v.release_id = a.release_id
		 WHERE a.retired_at IS NULL
		   AND (a.rung IN (2, 3) OR (a.rung = 4 AND a.check_requested_at IS NOT NULL))
		   AND ($2 = '' OR a.cve_id = $2)
		   AND (a.judged_at IS NULL
		        OR a.judged_generation <> $1
		        OR a.judged_card_version <> COALESCE(f.version, 0)
		        OR a.judged_inventory_version <> COALESCE(v.inventory_version, 0))
		 ORDER BY a.judge_tried_at NULLS FIRST, a.association_id
		 LIMIT $3`, generation, cve, limit)
	if err != nil {
		return nil, err
	}
	return scanAssociations(rows)
}

// CardGathers returns what is on record about fetching the given CVEs' cards, by CVE. A CVE
// never asked has no entry.
func (s *Store) CardGathers(ctx context.Context, cves []string) (map[string]domain.CardGather, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT cve_id, state, attempts, first_attempt_at, last_attempt_at, next_attempt_at, last_error, last_requester
		  FROM psirt_card_gathers WHERE cve_id = ANY($1)`, cves)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]domain.CardGather{}
	for rows.Next() {
		var (
			g    domain.CardGather
			next *time.Time
		)
		if err := rows.Scan(&g.CVE, &g.State, &g.Attempts, &g.FirstAttempt, &g.LastAttempt, &next, &g.LastError, &g.LastRequester); err != nil {
			return nil, err
		}
		g.FirstAttempt, g.LastAttempt, g.NextAttempt = g.FirstAttempt.UTC(), g.LastAttempt.UTC(), timeOrZero(next)
		out[g.CVE] = g
	}
	return out, rows.Err()
}

// SaveCardGather records the state of fetching one CVE's card: one row per CVE, rewritten by
// each attempt. The first attempt's time is the record's own and is kept.
func (s *Store) SaveCardGather(ctx context.Context, g domain.CardGather) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO psirt_card_gathers (cve_id, state, attempts, first_attempt_at, last_attempt_at, next_attempt_at, last_error, last_requester)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
		ON CONFLICT (cve_id) DO UPDATE
		   SET state = EXCLUDED.state, attempts = EXCLUDED.attempts, last_attempt_at = EXCLUDED.last_attempt_at,
		       next_attempt_at = EXCLUDED.next_attempt_at, last_error = EXCLUDED.last_error, last_requester = EXCLUDED.last_requester`,
		g.CVE, g.State, g.Attempts, g.FirstAttempt, g.LastAttempt, zeroAsNull(g.NextAttempt), g.LastError, g.LastRequester)
	return err
}

// SaveJudgement records the engine's answer about one tie, or the reason there is none, and
// when the pass looked at it. It writes only the columns of the answer: the tie's rung, its
// dates and a person's request are another writer's.
func (s *Store) SaveJudgement(ctx context.Context, associationID int64, j domain.AssociationJudgement, triedAt time.Time) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE psirt_associations
		   SET judged_at = $2, judged_code = $3, judged_reason = $4, judged_card_version = $5,
		       judged_inventory_version = $6, judged_generation = $7, judge_pending = $8, judge_tried_at = $9
		 WHERE association_id = $1`,
		associationID, zeroAsNull(j.JudgedAt), string(j.Code), j.Reason, j.CardVersion, j.InventoryVersion, j.Generation, j.Pending, triedAt)
	return err
}

// RequestCheck records a person's request on the rung-4 ties in force of one CVE and one
// component identity, and returns how many such ties there are. A tie already asked for keeps
// who asked first and when: the request is a fact, not a counter.
func (s *Store) RequestCheck(ctx context.Context, cve, componentIdentity, actor string, at time.Time) (int, error) {
	var n int
	err := s.pool.QueryRow(ctx, `
		WITH hit AS (
			UPDATE psirt_associations
			   SET check_requested_by = CASE WHEN check_requested_at IS NULL THEN $3 ELSE check_requested_by END,
			       check_requested_at = COALESCE(check_requested_at, $4)
			 WHERE cve_id = $1 AND component_identity = $2 AND retired_at IS NULL AND rung = $5
			RETURNING 1)
		SELECT count(*) FROM hit`, cve, componentIdentity, actor, at, domain.RungName).Scan(&n)
	return n, err
}
