//go:build integration

package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/golang-migrate/migrate/v4"

	"github.com/themis-project/themis/internal/governance/adapters/store"
	"github.com/themis-project/themis/internal/governance/app"
	"github.com/themis-project/themis/internal/governance/domain"
	"github.com/themis-project/themis/internal/kernel/value"
)

// triageFinding saves one Finding with a score and, when due is set, a breach of its period.
func triageFinding(t *testing.T, st *store.Store, id string, score int, due time.Time) {
	t.Helper()
	ctx := context.Background()
	if err := st.Save(ctx, newFinding(t, id, "rel-1", "fl-"+id, "CVE-2026-"+id), true, 0, nil); err != nil {
		t.Fatal(err)
	}
	if err := st.SetBaseScore(ctx, "fl-"+id, score); err != nil {
		t.Fatal(err)
	}
	if due.IsZero() {
		return
	}
	ev := domain.SLABreachedEvent{FindingID: domain.FindingID(id), ReleaseID: "rel-1", PeriodStart: epoch, Due: due, OccurredAt: due.Add(time.Hour)}
	if ok, err := st.RecordSLABreach(ctx, domain.FindingID(id), epoch, app.OutboxNote{EventType: app.EventSLABreached, Event: ev, OccurredAt: ev.OccurredAt}); err != nil || !ok {
		t.Fatalf("breach %s = %v %v", id, ok, err)
	}
}

// triagePropose raises a proposal on a Finding and, with accept, has a person accept it.
func triagePropose(t *testing.T, st *store.Store, id string, by domain.Actor, trust value.TrustClass, accept bool) {
	t.Helper()
	f, _, _ := load(t, st, domain.FindingID(id))
	prev := f.Version()
	p, err := domain.NewGovernanceProposal(domain.ProposalID("p-"+id), by, domain.StanceNotAffected, "r", epoch.Add(time.Minute), trust)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.RaiseProposal(p); err != nil {
		t.Fatal(err)
	}
	if accept {
		if _, err := f.AcceptProposal(p.ID(), human, epoch.Add(2*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.Save(context.Background(), f, false, prev, nil); err != nil {
		t.Fatal(err)
	}
}

func triageIDs(cs []app.AITriageCandidate) string {
	out := ""
	for _, c := range cs {
		out += string(c.FindingID) + " "
	}
	return out
}

func TestAITriageStore(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()
	day := 24 * time.Hour

	triageFinding(t, st, "c1", 95, epoch.Add(3*day))  // critical, the latest due date
	triageFinding(t, st, "h1", 75, epoch.Add(1*day))  // high, the oldest due date
	triageFinding(t, st, "h2", 75, epoch.Add(2*day))  // high
	triageFinding(t, st, "m1", 50, epoch.Add(1*day))  // medium: never asked (D2)
	triageFinding(t, st, "n1", 95, time.Time{})       // critical, not breached (D3)
	triageFinding(t, st, "sys", 75, epoch.Add(1*day)) // holds an open system proposal (D5)
	triageFinding(t, st, "ai", 75, epoch.Add(1*day))  // holds an AI proposal of this period (D5)
	triageFinding(t, st, "dec", 75, epoch.Add(1*day)) // decided by a person
	triageFinding(t, st, "res", 75, epoch.Add(1*day)) // left the queue
	triagePropose(t, st, "sys", domain.Actor{Kind: domain.ActorSystem, ID: "vex-applicability"}, value.TrustAsserted, false)
	triagePropose(t, st, "ai", domain.Actor{Kind: domain.ActorAI, ID: "recommend_position@v1"}, value.TrustInferred, false)
	triagePropose(t, st, "dec", human, value.TrustAsserted, true)
	res, _, _ := load(t, st, "res")
	prev := res.Version()
	if err := res.Resolve(); err != nil {
		t.Fatal(err)
	}
	if err := st.Save(ctx, res, false, prev, nil); err != nil {
		t.Fatal(err)
	}

	// A1 at the store: recording the breaches wrote no triage outcome.
	if n := count(t, pool, `SELECT count(*) FROM ai_triage_outcomes`); n != 0 {
		t.Fatalf("A1: the breach path wrote %d triage outcomes", n)
	}

	// Before the skips are recorded, the two skip cases are neither candidates nor waiting.
	cands, err := st.AITriageCandidates(ctx, nil, 10)
	if err != nil || triageIDs(cands) != "c1 h1 h2 " {
		t.Fatalf("candidates = %q %v", triageIDs(cands), err)
	}
	if !cands[0].PeriodStart.Equal(epoch) {
		t.Fatalf("period = %v", cands[0].PeriodStart)
	}
	if n, err := st.AITriageWaiting(ctx); err != nil || n != 3 {
		t.Fatalf("waiting = %d %v", n, err)
	}
	if cands, _ = st.AITriageCandidates(ctx, []string{"h1"}, 10); triageIDs(cands) != "c1 h2 " {
		t.Fatalf("exclude = %q", triageIDs(cands))
	}
	if cands, _ = st.AITriageCandidates(ctx, []string{}, 1); triageIDs(cands) != "c1 " {
		t.Fatalf("limit = %q", triageIDs(cands))
	}

	// The skips: one row each, with the reason, once.
	now := epoch.Add(10 * day)
	if n, err := st.RecordAITriageSkips(ctx, now); err != nil || n != 2 {
		t.Fatalf("skips = %d %v", n, err)
	}
	if n, err := st.RecordAITriageSkips(ctx, now.Add(time.Hour)); err != nil || n != 0 {
		t.Fatalf("skips recorded twice = %d %v", n, err)
	}
	for id, reason := range map[string]string{"sys": app.AITriageSkipSystemProposal, "ai": app.AITriageSkipAIProposal} {
		if n := count(t, pool, `SELECT count(*) FROM ai_triage_outcomes WHERE finding_id = $1 AND outcome = 'skipped' AND reason = $2`, id, reason); n != 1 {
			t.Fatalf("skip row for %s (%s) = %d", id, reason, n)
		}
	}

	// Outcomes: the first for a (Finding, period) stands; an outcome takes the Finding out of the queue.
	proposed := app.AITriageOutcome{FindingID: "c1", PeriodStart: epoch, Outcome: app.AITriageProposed, ProposalID: "p-77", RecordedAt: now.Add(2 * time.Hour)}
	if err := st.RecordAITriageOutcome(ctx, proposed); err != nil {
		t.Fatal(err)
	}
	again := proposed
	again.Outcome, again.ProposalID = app.AITriageNoAnswer, ""
	if err := st.RecordAITriageOutcome(ctx, again); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordAITriageOutcome(ctx, app.AITriageOutcome{FindingID: "h1", PeriodStart: epoch, Outcome: app.AITriageNoAnswer,
		Reason: "insufficient", Detail: "no fix data", RecordedAt: now.Add(3 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if cands, _ = st.AITriageCandidates(ctx, nil, 10); triageIDs(cands) != "h2 " {
		t.Fatalf("after outcomes = %q", triageIDs(cands))
	}
	if n, _ := st.AITriageWaiting(ctx); n != 1 {
		t.Fatalf("waiting after outcomes = %d", n)
	}
	// An outcome that names no real outcome, or an unknown Finding, is refused.
	if err := st.RecordAITriageOutcome(ctx, app.AITriageOutcome{FindingID: "h2", PeriodStart: epoch, Outcome: "decided", RecordedAt: now}); err == nil {
		t.Fatal("an unknown outcome was stored")
	}
	if err := st.RecordAITriageOutcome(ctx, app.AITriageOutcome{FindingID: "ghost", PeriodStart: epoch, Outcome: app.AITriageSkipped, RecordedAt: now}); err == nil {
		t.Fatal("an outcome for an unknown Finding was stored")
	}

	counts, err := st.AITriageOutcomeCounts(ctx, now)
	if err != nil || counts[app.AITriageSkipped] != 2 || counts[app.AITriageProposed] != 1 || counts[app.AITriageNoAnswer] != 1 {
		t.Fatalf("counts = %v %v", counts, err)
	}
	if counts, _ = st.AITriageOutcomeCounts(ctx, now.Add(150*time.Minute)); len(counts) != 1 || counts[app.AITriageNoAnswer] != 1 {
		t.Fatalf("counts since = %v", counts)
	}

	list, err := st.AITriageOutcomes(ctx, now.Add(time.Minute), 10)
	if err != nil || len(list) != 2 {
		t.Fatalf("outcomes = %+v %v", list, err)
	}
	if o := list[0]; o.FindingID != "h1" || o.Outcome != app.AITriageNoAnswer || o.Reason != "insufficient" || o.Detail != "no fix data" ||
		o.ReleaseID != "rel-1" || o.CVE != "CVE-2026-h1" || o.Bucket != "high" || !o.RecordedAt.Equal(now.Add(3*time.Hour)) {
		t.Fatalf("newest = %+v", o)
	}
	if o := list[1]; o.FindingID != "c1" || o.Outcome != app.AITriageProposed || o.ProposalID != "p-77" || o.Bucket != "critical" || !o.PeriodStart.Equal(epoch) {
		t.Fatalf("the first outcome did not stand: %+v", o)
	}
	if list, _ = st.AITriageOutcomes(ctx, epoch, 1); len(list) != 1 {
		t.Fatalf("limit = %d", len(list))
	}

	// The marks (D10): the newest outcome per Finding of the release, and the proposals asked for.
	marks, err := st.AITriageForRelease(ctx, "rel-1")
	if err != nil || len(marks) != 4 {
		t.Fatalf("marks = %+v %v", marks, err)
	}
	if m := marks["c1"]; m.Outcome != app.AITriageProposed || m.ProposalID != "p-77" || m.ReleaseID != "rel-1" || !m.RecordedAt.Equal(now.Add(2*time.Hour)) {
		t.Fatalf("mark c1 = %+v", m)
	}
	if m := marks["sys"]; m.Outcome != app.AITriageSkipped || m.Reason != app.AITriageSkipSystemProposal {
		t.Fatalf("mark sys = %+v", m)
	}
	if other, _ := st.AITriageForRelease(ctx, "rel-other"); len(other) != 0 {
		t.Fatalf("marks of another release = %+v", other)
	}
	if pids, err := st.AITriageProposals(ctx, "c1"); err != nil || len(pids) != 1 || pids[0] != "p-77" {
		t.Fatalf("proposals asked for = %v %v", pids, err)
	}
	if pids, _ := st.AITriageProposals(ctx, "h1"); len(pids) != 0 {
		t.Fatalf("a no-answer names a proposal: %v", pids)
	}

	// A new SLA period is a new try: the older period's outcome does not cover it.
	ev := domain.SLABreachedEvent{FindingID: "c1", ReleaseID: "rel-1", PeriodStart: epoch.Add(40 * day), Due: epoch.Add(47 * day), OccurredAt: epoch.Add(48 * day)}
	if _, err := st.RecordSLABreach(ctx, "c1", ev.PeriodStart, app.OutboxNote{EventType: app.EventSLABreached, Event: ev, OccurredAt: ev.OccurredAt}); err != nil {
		t.Fatal(err)
	}
	if cands, _ = st.AITriageCandidates(ctx, nil, 10); triageIDs(cands) != "c1 h2 " || !cands[0].PeriodStart.Equal(epoch.Add(40*day)) {
		t.Fatalf("new period = %q", triageIDs(cands))
	}

}

func TestMigration_AITriage(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	triageFinding(t, st, "c1", 95, epoch.Add(time.Hour))
	if err := st.RecordAITriageOutcome(context.Background(), app.AITriageOutcome{FindingID: "c1", PeriodStart: epoch, Outcome: app.AITriageProposed, ProposalID: "p-1", RecordedAt: epoch}); err != nil {
		t.Fatal(err)
	}
	m, err := migrate.New(migrationsDir(), testDSN)
	if err != nil {
		t.Fatalf("migrate.New: %v", err)
	}
	defer m.Close()
	if err := m.Migrate(37); err != nil {
		t.Fatalf("down to 37: %v", err)
	}
	if n := count(t, pool, `SELECT count(*) FROM information_schema.tables WHERE table_name = 'ai_triage_outcomes'`); n != 0 {
		t.Fatal("the outcome table is still there")
	}
	if n := count(t, pool, `SELECT count(*) FROM sla_breaches`); n != 1 {
		t.Fatalf("the breach log was touched: %d", n)
	}
	if err := m.Up(); err != nil {
		t.Fatalf("up again: %v", err)
	}
	if n := count(t, pool, `SELECT count(*) FROM ai_triage_outcomes`); n != 0 {
		t.Fatalf("outcomes after up = %d", n)
	}
}
