package store

// The reads behind the AI health page (AI-MON-1). scripts/ai-monitor.sh prints the same numbers
// from the same table; keep the two definitions of "failed" and "timed" alike.

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/themis-project/themis/internal/intelligence/app"
)

var _ app.MonitoringLog = (*Store)(nil)

const (
	callFailed = `reason IN ('provider_error', 'schema_invalid')`
	// A guard or a missing subject answers in no time without asking a model, so it is left out
	// of the speed. A call the model never answered stays in: it is the slowest of all.
	callTimed = `(model <> '' OR ` + callFailed + `)`
)

// CallGroups returns the calls since a moment, per capability, prompt version and model.
func (s *Store) CallGroups(ctx context.Context, since time.Time) ([]app.AICallGroup, error) {
	rows, err := s.exec(ctx).Query(ctx, `
		SELECT capability, prompt_version, model, count(*),
		       count(*) FILTER (WHERE reason = 'ok'),
		       count(*) FILTER (WHERE reason IN ('insufficient', 'no_subject')),
		       count(*) FILTER (WHERE `+callFailed+`),
		       count(*) FILTER (WHERE prompt_cut),
		       percentile_cont(0.5) WITHIN GROUP (ORDER BY duration_ms) FILTER (WHERE `+callTimed+`) / 1000,
		       percentile_cont(0.95) WITHIN GROUP (ORDER BY duration_ms) FILTER (WHERE `+callTimed+`) / 1000,
		       avg(tokens) FILTER (WHERE tokens > 0)::float8,
		       max(occurred_at)
		FROM invocation_log WHERE occurred_at > $1
		GROUP BY 1, 2, 3 ORDER BY 1, max(occurred_at) DESC`, since)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (app.AICallGroup, error) {
		var g app.AICallGroup
		err := r.Scan(&g.Capability, &g.PromptVersion, &g.Model, &g.Calls, &g.Answered, &g.Declined,
			&g.Failed, &g.Cut, &g.TypicalSeconds, &g.P95Seconds, &g.AverageToks, &g.LastUsed)
		return g, err
	})
}

// CallTotals returns every call since a moment together.
func (s *Store) CallTotals(ctx context.Context, since time.Time) (app.AICallTotals, error) {
	var t app.AICallTotals
	err := s.exec(ctx).QueryRow(ctx, `
		SELECT count(*), count(*) FILTER (WHERE `+callFailed+`), count(*) FILTER (WHERE prompt_cut),
		       count(*) FILTER (WHERE reason = 'budget_exhausted'),
		       percentile_cont(0.95) WITHIN GROUP (ORDER BY duration_ms)
		         FILTER (WHERE capability = 'recommend_position' AND `+callTimed+`) / 1000
		FROM invocation_log WHERE occurred_at > $1`, since).
		Scan(&t.Calls, &t.Failed, &t.Cut, &t.BudgetRefused, &t.RecommendP95Seconds)
	return t, err
}

// Answers returns the stances the AI gave since a moment, newest first.
func (s *Store) Answers(ctx context.Context, since time.Time) ([]app.AIAnswer, error) {
	rows, err := s.exec(ctx).Query(ctx, `
		SELECT subject_id, stance, prompt_version, COALESCE(confidence, 0), occurred_at
		FROM invocation_log
		WHERE occurred_at > $1 AND reason = 'ok' AND subject_id <> '' AND stance <> ''
		ORDER BY occurred_at DESC`, since)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (app.AIAnswer, error) {
		var a app.AIAnswer
		err := r.Scan(&a.FindingID, &a.Stance, &a.PromptVersion, &a.Confidence, &a.At)
		return a, err
	})
}
