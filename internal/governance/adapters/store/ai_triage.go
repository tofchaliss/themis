package store

import (
	"context"
	"time"

	"github.com/themis-project/themis/internal/governance/app"
	"github.com/themis-project/themis/internal/governance/domain"
)

// The AI triage store (EDR-AITRIAGE-01): who waits for a first look, and the one outcome per
// (Finding, SLA period). It reads the breach log the SLA sweep wrote and never writes it.

var _ app.AITriageStore = (*Store)(nil)

const aiTriageBucket = `CASE WHEN f.owner_base_score IS NOT NULL THEN f.owner_sla_bucket ELSE f.sla_bucket END`

// aiTriageWaiting selects the (breach, Finding) pairs that still wait for a first look: the
// Finding's CURRENT breached period, Critical or High (D2), never decided, still in the queue,
// and with no outcome on record (D6).
var aiTriageWaiting = `
	FROM sla_breaches b
	JOIN findings f ON f.id = b.finding_id
	WHERE b.period_start = (SELECT max(x.period_start) FROM sla_breaches x WHERE x.finding_id = b.finding_id)
	  AND f.current_stance IS NULL
	  AND f.stage NOT IN ('resolved', 'archived')
	  AND ` + aiTriageBucket + ` IN ('critical', 'high')
	  AND ` + notWithdrawn("f") + `
	  AND ` + notMachineCleared("f") + `
	  AND NOT EXISTS (SELECT 1 FROM ai_triage_outcomes o WHERE o.finding_id = b.finding_id AND o.period_start = b.period_start)`

// The two D5 skip tests over the waiting set.
const (
	aiTriageHasSystemProposal = `EXISTS (SELECT 1 FROM finding_proposals p
		WHERE p.finding_id = f.id AND p.status = 'proposed' AND p.proposer_kind = 'system')`
	aiTriageHasAIProposal = `EXISTS (SELECT 1 FROM finding_proposals p
		WHERE p.finding_id = f.id AND p.proposer_kind = 'ai' AND p.raised_at >= b.period_start)`
)

// RecordAITriageSkips records `skipped` for every waiting Finding that already holds an open
// system proposal or an AI proposal of this period, in one statement.
func (s *Store) RecordAITriageSkips(ctx context.Context, now time.Time) (int, error) {
	ct, err := s.pool.Exec(ctx, `
		INSERT INTO ai_triage_outcomes (finding_id, period_start, outcome, reason, recorded_at)
		SELECT b.finding_id, b.period_start, $1,
		       CASE WHEN `+aiTriageHasSystemProposal+` THEN $2 ELSE $3 END, $4
		`+aiTriageWaiting+`
		  AND (`+aiTriageHasSystemProposal+` OR `+aiTriageHasAIProposal+`)
		ON CONFLICT (finding_id, period_start) DO NOTHING`,
		app.AITriageSkipped, app.AITriageSkipSystemProposal, app.AITriageSkipAIProposal, now)
	if err != nil {
		return 0, err
	}
	return int(ct.RowsAffected()), nil
}

// AITriageCandidates returns waiting Findings to ask about, Critical first, then the oldest
// due date, then the Finding id so the order is total.
func (s *Store) AITriageCandidates(ctx context.Context, exclude []string, limit int) ([]app.AITriageCandidate, error) {
	if exclude == nil {
		exclude = []string{}
	}
	rows, err := s.pool.Query(ctx, `
		SELECT b.finding_id, b.period_start
		`+aiTriageWaiting+`
		  AND NOT (`+aiTriageHasSystemProposal+` OR `+aiTriageHasAIProposal+`)
		  AND NOT (b.finding_id = ANY($1))
		ORDER BY (`+aiTriageBucket+` = 'critical') DESC, b.due, b.finding_id
		LIMIT $2`, exclude, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []app.AITriageCandidate
	for rows.Next() {
		var (
			id     string
			period time.Time
		)
		if err := rows.Scan(&id, &period); err != nil {
			return nil, err
		}
		out = append(out, app.AITriageCandidate{FindingID: domain.FindingID(id), PeriodStart: period.UTC()})
	}
	return out, rows.Err()
}

// AITriageWaiting counts the Findings AITriageCandidates would return with no limit.
func (s *Store) AITriageWaiting(ctx context.Context) (int, error) {
	var n int
	err := s.pool.QueryRow(ctx, `
		SELECT count(*)
		`+aiTriageWaiting+`
		  AND NOT (`+aiTriageHasSystemProposal+` OR `+aiTriageHasAIProposal+`)`).Scan(&n)
	return n, err
}

// RecordAITriageOutcome stores one outcome; the first for a (Finding, period) stands.
func (s *Store) RecordAITriageOutcome(ctx context.Context, o app.AITriageOutcome) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO ai_triage_outcomes (finding_id, period_start, outcome, reason, detail, proposal_id, recorded_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7)
		ON CONFLICT (finding_id, period_start) DO NOTHING`,
		string(o.FindingID), o.PeriodStart, o.Outcome, o.Reason, o.Detail, string(o.ProposalID), o.RecordedAt)
	return err
}

// AITriageOutcomeCounts counts outcomes recorded at or after `since`, by outcome.
func (s *Store) AITriageOutcomeCounts(ctx context.Context, since time.Time) (map[string]int, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT outcome, count(*) FROM ai_triage_outcomes WHERE recorded_at >= $1 GROUP BY outcome`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var (
			outcome string
			n       int
		)
		if err := rows.Scan(&outcome, &n); err != nil {
			return nil, err
		}
		out[outcome] = n
	}
	return out, rows.Err()
}

// AITriageOutcomes lists outcomes recorded at or after `since`, newest first, with the
// Finding's release, CVE and severity bucket beside each.
func (s *Store) AITriageOutcomes(ctx context.Context, since time.Time, limit int) ([]app.AITriageOutcome, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT o.finding_id, f.release_id, f.cve, `+aiTriageBucket+`,
		       o.period_start, o.outcome, o.reason, o.detail, o.proposal_id, o.recorded_at
		FROM ai_triage_outcomes o JOIN findings f ON f.id = o.finding_id
		WHERE o.recorded_at >= $1
		ORDER BY o.recorded_at DESC, o.finding_id
		LIMIT $2`, since, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []app.AITriageOutcome
	for rows.Next() {
		var (
			o        app.AITriageOutcome
			id, pid  string
			period   time.Time
			recorded time.Time
		)
		if err := rows.Scan(&id, &o.ReleaseID, &o.CVE, &o.Bucket, &period, &o.Outcome, &o.Reason, &o.Detail, &pid, &recorded); err != nil {
			return nil, err
		}
		o.FindingID, o.ProposalID = domain.FindingID(id), domain.ProposalID(pid)
		o.PeriodStart, o.RecordedAt = period.UTC(), recorded.UTC()
		out = append(out, o)
	}
	return out, rows.Err()
}

// AITriageForRelease returns the newest outcome of each Finding of one Release.
func (s *Store) AITriageForRelease(ctx context.Context, releaseID string) (map[domain.FindingID]app.AITriageOutcome, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT DISTINCT ON (o.finding_id)
		       o.finding_id, o.period_start, o.outcome, o.reason, o.detail, o.proposal_id, o.recorded_at
		FROM ai_triage_outcomes o JOIN findings f ON f.id = o.finding_id
		WHERE f.release_id = $1
		ORDER BY o.finding_id, o.period_start DESC`, releaseID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[domain.FindingID]app.AITriageOutcome{}
	for rows.Next() {
		var (
			o        app.AITriageOutcome
			id, pid  string
			period   time.Time
			recorded time.Time
		)
		if err := rows.Scan(&id, &period, &o.Outcome, &o.Reason, &o.Detail, &pid, &recorded); err != nil {
			return nil, err
		}
		o.FindingID, o.ProposalID, o.ReleaseID = domain.FindingID(id), domain.ProposalID(pid), releaseID
		o.PeriodStart, o.RecordedAt = period.UTC(), recorded.UTC()
		out[o.FindingID] = o
	}
	return out, rows.Err()
}

// AITriageProposals returns the proposals of one Finding that the breach worker asked for.
func (s *Store) AITriageProposals(ctx context.Context, findingID domain.FindingID) ([]domain.ProposalID, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT proposal_id FROM ai_triage_outcomes
		WHERE finding_id = $1 AND outcome = $2 AND proposal_id <> ''
		ORDER BY period_start`, string(findingID), app.AITriageProposed)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.ProposalID
	for rows.Next() {
		var pid string
		if err := rows.Scan(&pid); err != nil {
			return nil, err
		}
		out = append(out, domain.ProposalID(pid))
	}
	return out, rows.Err()
}
