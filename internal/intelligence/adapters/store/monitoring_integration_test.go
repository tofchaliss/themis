//go:build integration

package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/themis-project/themis/internal/intelligence/adapters/store"
)

func TestMonitoringReads(t *testing.T) {
	st, pool := newStore(t)
	ctx := context.Background()
	since := time.Now().Add(-time.Hour)

	empty, err := st.CallTotals(ctx, since)
	if err != nil || empty.Calls != 0 || empty.RecommendP95Seconds != nil {
		t.Fatalf("empty log: totals = %+v, err = %v", empty, err)
	}

	for _, in := range []store.LoggedInvocation{
		{CorrelationID: "1", Capability: "recommend_position", PromptVersion: "p1", Model: "m", Reason: "ok", Tokens: 100, Duration: 10 * time.Second, SubjectID: "f1", Stance: "affected", Confidence: 0.8},
		{CorrelationID: "2", Capability: "recommend_position", PromptVersion: "p1", Model: "m", Reason: "insufficient", Tokens: 300, Duration: 20 * time.Second, SubjectID: "f2"},
		{CorrelationID: "3", Capability: "recommend_position", PromptVersion: "p1", Reason: "provider_error", Duration: 60 * time.Second, SubjectID: "f3", PromptCut: true},
		{CorrelationID: "4", Capability: "recommend_position", Reason: "budget_exhausted", SubjectID: "f4"},
		{CorrelationID: "5", Capability: "explain_vulnerability", PromptVersion: "e1", Model: "m", Reason: "ok", Tokens: 50, Duration: 90 * time.Second, SubjectID: "f1"},
		{CorrelationID: "old", Capability: "recommend_position", PromptVersion: "p0", Model: "m", Reason: "ok", SubjectID: "f9", Stance: "affected"},
	} {
		in.ContextJSON = []byte("{}")
		if err := st.AppendInvocation(ctx, in); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pool.Exec(ctx, `UPDATE invocation_log SET occurred_at = now() - interval '2 hours' WHERE correlation_id = 'old'`); err != nil {
		t.Fatal(err)
	}

	totals, err := st.CallTotals(ctx, since)
	if err != nil || totals.Calls != 5 || totals.Failed != 1 || totals.Cut != 1 || totals.BudgetRefused != 1 {
		t.Fatalf("totals = %+v, err = %v", totals, err)
	}
	// Only the three timed recommendations count: not the refusal, not the 90 s explanation.
	if p := totals.RecommendP95Seconds; p == nil || *p < 55 || *p > 57 {
		t.Errorf("recommend p95 = %v, want 56", p)
	}

	groups, err := st.CallGroups(ctx, since)
	if err != nil || len(groups) != 4 {
		t.Fatalf("groups = %+v, err = %v", groups, err)
	}
	if g := groups[0]; g.Capability != "explain_vulnerability" || g.Answered != 1 || g.LastUsed.IsZero() {
		t.Errorf("first group = %+v", g)
	}
	for _, g := range groups[1:] {
		switch {
		case g.Model == "m":
			if g.Calls != 2 || g.Answered != 1 || g.Declined != 1 || *g.TypicalSeconds != 15 || *g.AverageToks != 200 {
				t.Errorf("answered group = %+v", g)
			}
		case g.PromptVersion == "p1":
			if g.Failed != 1 || g.Cut != 1 || *g.P95Seconds != 60 || g.AverageToks != nil {
				t.Errorf("failed group = %+v", g)
			}
		default:
			if g.TypicalSeconds != nil {
				t.Errorf("a refusal without a model has no speed: %+v", g)
			}
		}
	}

	answers, err := st.Answers(ctx, since)
	if err != nil || len(answers) != 1 || answers[0].FindingID != "f1" || answers[0].Confidence != 0.8 || answers[0].PromptVersion != "p1" {
		t.Errorf("answers = %+v, err = %v; want only the recommendation in the period", answers, err)
	}

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := st.CallGroups(cancelled, since); err == nil {
		t.Error("groups: want an error")
	}
	if _, err := st.Answers(cancelled, since); err == nil {
		t.Error("answers: want an error")
	}
}
