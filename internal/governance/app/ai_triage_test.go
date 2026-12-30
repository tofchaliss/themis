package app_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/themis-project/themis/internal/governance/app"
	"github.com/themis-project/themis/internal/governance/domain"
	"github.com/themis-project/themis/internal/kernel/value"
)

type triageClock struct{ t time.Time }

func (c *triageClock) Now() time.Time { return c.t }

// fakeTriageStore is an in-memory AITriageStore: `queue` is the waiting Findings in order, an
// outcome removes a Finding from it, exactly as the SQL does.
type fakeTriageStore struct {
	queue      []app.AITriageCandidate
	outcomes   []app.AITriageOutcome
	skips      int
	skipErr    error
	countErr   error
	countErrAt int // fail the Nth AITriageOutcomeCounts call (1-based); 0 = every call when countErr is set
	countCalls int
	candErr    error
	recordErr  error
	waitErr    error
	listErr    error
	reads      int
	writes     int
	excluded   [][]string
	limits     []int
}

func (f *fakeTriageStore) RecordAITriageSkips(context.Context, time.Time) (int, error) {
	f.writes++
	return f.skips, f.skipErr
}

func (f *fakeTriageStore) done(id domain.FindingID) bool {
	for _, o := range f.outcomes {
		if o.FindingID == id {
			return true
		}
	}
	return false
}

func (f *fakeTriageStore) AITriageCandidates(_ context.Context, exclude []string, limit int) ([]app.AITriageCandidate, error) {
	f.reads++
	f.excluded = append(f.excluded, exclude)
	f.limits = append(f.limits, limit)
	if f.candErr != nil {
		return nil, f.candErr
	}
	skip := map[string]bool{}
	for _, id := range exclude {
		skip[id] = true
	}
	var out []app.AITriageCandidate
	for _, c := range f.queue {
		if skip[string(c.FindingID)] || f.done(c.FindingID) {
			continue
		}
		if out = append(out, c); len(out) == limit {
			break
		}
	}
	return out, nil
}

func (f *fakeTriageStore) RecordAITriageOutcome(_ context.Context, o app.AITriageOutcome) error {
	f.writes++
	if f.recordErr != nil {
		return f.recordErr
	}
	if !f.done(o.FindingID) {
		f.outcomes = append(f.outcomes, o)
	}
	return nil
}

func (f *fakeTriageStore) AITriageOutcomeCounts(_ context.Context, since time.Time) (map[string]int, error) {
	f.reads++
	f.countCalls++
	if f.countErr != nil && (f.countErrAt == 0 || f.countErrAt == f.countCalls) {
		return nil, f.countErr
	}
	out := map[string]int{}
	for _, o := range f.outcomes {
		if !o.RecordedAt.Before(since) {
			out[o.Outcome]++
		}
	}
	return out, nil
}

func (f *fakeTriageStore) AITriageWaiting(context.Context) (int, error) {
	f.reads++
	n := 0
	for _, c := range f.queue {
		if !f.done(c.FindingID) {
			n++
		}
	}
	return n, f.waitErr
}

func (f *fakeTriageStore) AITriageOutcomes(_ context.Context, _ time.Time, limit int) ([]app.AITriageOutcome, error) {
	f.reads++
	f.limits = append(f.limits, limit)
	return f.outcomes, f.listErr
}

func (f *fakeTriageStore) AITriageForRelease(context.Context, string) (map[domain.FindingID]app.AITriageOutcome, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	out := map[domain.FindingID]app.AITriageOutcome{}
	for _, o := range f.outcomes {
		out[o.FindingID] = o
	}
	return out, nil
}

func (f *fakeTriageStore) AITriageProposals(context.Context, domain.FindingID) ([]domain.ProposalID, error) {
	var out []domain.ProposalID
	for _, o := range f.outcomes {
		if o.ProposalID != "" {
			out = append(out, o.ProposalID)
		}
	}
	return out, f.listErr
}

type triageAnswer struct {
	pid      domain.ProposalID
	produced bool
	no       app.NoProposal
	err      error
}

// fakeAsker answers per Finding; a Finding with no scripted answer gets a proposal.
type fakeAsker struct {
	answers map[domain.FindingID]triageAnswer
	asked   []domain.FindingID
	refused [][]domain.Stance
	cancel  context.CancelFunc
}

func (a *fakeAsker) RecommendPositionExcept(_ context.Context, id domain.FindingID, refused ...domain.Stance) (domain.ProposalID, bool, app.NoProposal, error) {
	a.asked = append(a.asked, id)
	a.refused = append(a.refused, refused)
	if a.cancel != nil {
		a.cancel()
	}
	if ans, ok := a.answers[id]; ok {
		return ans.pid, ans.produced, ans.no, ans.err
	}
	return domain.ProposalID("p-" + string(id)), true, app.NoProposal{}, nil
}

func triageQueue(ids ...string) []app.AITriageCandidate {
	period := time.Unix(1_690_000_000, 0).UTC()
	out := make([]app.AITriageCandidate, len(ids))
	for i, id := range ids {
		out[i] = app.AITriageCandidate{FindingID: domain.FindingID(id), PeriodStart: period}
	}
	return out
}

func newTriage(st *fakeTriageStore, ask *fakeAsker, limit int) (*app.AITriageService, *triageClock) {
	clk := &triageClock{t: time.Unix(1_700_000_000, 0).UTC()}
	return app.NewAITriageService(st, ask, clk, app.AITriageConfig{Enabled: true, DailyLimit: limit}), clk
}

func TestAITriageAsksEachWaitingFindingOnceAndRecordsTheOutcome(t *testing.T) {
	st := &fakeTriageStore{queue: triageQueue("F1", "F2", "F3"), skips: 4}
	ask := &fakeAsker{answers: map[domain.FindingID]triageAnswer{
		"F2": {no: app.NoProposal{Reason: "insufficient", Detail: "no fix data"}},
	}}
	svc, clk := newTriage(st, ask, 0)
	if !svc.Enabled() {
		t.Fatal("switch not read")
	}
	run, err := svc.RunOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if run != (app.AITriageRun{Proposed: 2, NoAnswer: 1, Skipped: 4}) {
		t.Fatalf("run = %+v", run)
	}
	if len(st.outcomes) != 3 {
		t.Fatalf("outcomes = %+v", st.outcomes)
	}
	f1, f2 := st.outcomes[0], st.outcomes[1]
	if f1.Outcome != app.AITriageProposed || f1.ProposalID != "p-F1" || !f1.RecordedAt.Equal(clk.t) || f1.PeriodStart.IsZero() {
		t.Fatalf("proposed outcome = %+v", f1)
	}
	if f2.Outcome != app.AITriageNoAnswer || f2.Reason != "insufficient" || f2.Detail != "no fix data" || f2.ProposalID != "" {
		t.Fatalf("no-answer outcome = %+v", f2)
	}
	// A second pass finds nothing left to ask (A3).
	run, err = svc.RunOnce(context.Background())
	if err != nil || run.Proposed+run.NoAnswer != 0 || len(ask.asked) != 3 {
		t.Fatalf("second pass asked again: %+v %v asked=%v", run, err, ask.asked)
	}
}

// A3 — one try per Finding per SLA period, also across a restart: a new service over the same
// store asks nothing again, and the window's count is read from the store, never from memory.
func TestAITriageOneTryPerPeriodAcrossRestartsA3(t *testing.T) {
	st := &fakeTriageStore{queue: triageQueue("F1", "F2", "F3")}
	ask := &fakeAsker{}
	first, _ := newTriage(st, ask, 2)
	run, err := first.RunOnce(context.Background())
	if err != nil || run.Proposed != 2 || run.Stopped != app.AITriageStoppedDailyLimit {
		t.Fatalf("first: %+v %v", run, err)
	}
	restarted, clk := newTriage(st, ask, 2)
	run, err = restarted.RunOnce(context.Background())
	if err != nil || run.Proposed != 0 || run.Stopped != app.AITriageStoppedDailyLimit || len(ask.asked) != 2 {
		t.Fatalf("restart ignored the window: %+v %v asked=%v", run, err, ask.asked)
	}
	// A day later the window is free again and only the Finding never asked is asked.
	clk.t = clk.t.Add(app.AITriageWindow + time.Minute)
	run, err = restarted.RunOnce(context.Background())
	if err != nil || run.Proposed != 1 || len(ask.asked) != 3 || ask.asked[2] != "F3" {
		t.Fatalf("next day: %+v %v asked=%v", run, err, ask.asked)
	}
}

func TestAITriageDailyLimitBoundsTheBatch(t *testing.T) {
	st := &fakeTriageStore{queue: triageQueue("F1", "F2", "F3", "F4")}
	svc, _ := newTriage(st, &fakeAsker{}, 3)
	run, err := svc.RunOnce(context.Background())
	if err != nil || run.Proposed != 3 || run.Stopped != app.AITriageStoppedDailyLimit {
		t.Fatalf("run = %+v %v", run, err)
	}
	if st.limits[0] != 3 {
		t.Fatalf("batch not bounded by what is left of the limit: %v", st.limits)
	}
}

// A4 — an outage records no outcome, does not use up the Finding's try, and does not hold
// back the next Finding.
func TestAITriageOutageRecordsNothingAndDoesNotBlockA4(t *testing.T) {
	st := &fakeTriageStore{queue: triageQueue("F1", "F2", "F3")}
	ask := &fakeAsker{answers: map[domain.FindingID]triageAnswer{
		"F1": {no: app.NoProposal{Reason: app.ReasonAIUnreachable}},
		"F2": {err: errors.New("finding store down")},
	}}
	svc, clk := newTriage(st, ask, 0)
	run, err := svc.RunOnce(context.Background())
	if err != nil || run.Outages != 2 || run.Proposed != 1 || run.Stopped != "" {
		t.Fatalf("run = %+v %v", run, err)
	}
	if len(st.outcomes) != 1 || st.outcomes[0].FindingID != "F3" {
		t.Fatalf("an outage was recorded as an outcome: %+v", st.outcomes)
	}
	// Inside the pause the two are left alone; the pass asks nobody.
	ask.answers = nil
	if run, _ = svc.RunOnce(context.Background()); run.Proposed != 0 || len(ask.asked) != 3 {
		t.Fatalf("a resting Finding was asked again: %+v asked=%v", run, ask.asked)
	}
	// After the pause they are asked, and they still have their one try.
	clk.t = clk.t.Add(7 * time.Hour)
	if run, err = svc.RunOnce(context.Background()); err != nil || run.Proposed != 2 || len(st.outcomes) != 3 {
		t.Fatalf("after the pause: %+v %v", run, err)
	}
	if last := st.excluded[len(st.excluded)-1]; len(last) != 0 {
		t.Fatalf("the pause was not forgotten: %v", last)
	}
}

func TestAITriageStopsWhenTheAIIsDown(t *testing.T) {
	down := map[domain.FindingID]triageAnswer{}
	for _, id := range []domain.FindingID{"F1", "F2", "F3", "F4"} {
		down[id] = triageAnswer{no: app.NoProposal{Reason: "provider_error"}}
	}
	st := &fakeTriageStore{queue: triageQueue("F1", "F2", "F3", "F4")}
	ask := &fakeAsker{answers: down}
	svc, _ := newTriage(st, ask, 0)
	run, err := svc.RunOnce(context.Background())
	if err != nil || run.Outages != 3 || run.Stopped != app.ReasonAIUnreachable || len(ask.asked) != 3 || len(st.outcomes) != 0 {
		t.Fatalf("run = %+v %v asked=%v", run, err, ask.asked)
	}

	for _, reason := range []string{app.ReasonAIDisabled, "budget_exhausted", "unauthorized", "unknown_capability"} {
		st := &fakeTriageStore{queue: triageQueue("F1", "F2")}
		ask := &fakeAsker{answers: map[domain.FindingID]triageAnswer{"F1": {no: app.NoProposal{Reason: reason}}}}
		svc, _ := newTriage(st, ask, 0)
		run, err := svc.RunOnce(context.Background())
		if err != nil || run.Stopped != reason || run.Outages != 1 || len(ask.asked) != 1 || len(st.outcomes) != 0 {
			t.Fatalf("%s: run = %+v %v", reason, run, err)
		}
		// Nothing rests after a stop of this kind: the next pass starts at the same Finding.
		ask.answers = nil
		if run, _ = svc.RunOnce(context.Background()); run.Proposed != 2 {
			t.Fatalf("%s: next pass = %+v", reason, run)
		}
	}
}

// A5 — the breach worker refuses accepted_risk: it asks with that stance barred, and a refused
// answer is a recorded no-answer, never a proposal.
func TestAITriageRefusesAcceptedRiskA5(t *testing.T) {
	st := &fakeTriageStore{queue: triageQueue("F1")}
	ask := &fakeAsker{answers: map[domain.FindingID]triageAnswer{
		"F1": {no: app.NoProposal{Reason: app.ReasonStanceNotAllowed, Detail: "accepted_risk"}},
	}}
	svc, _ := newTriage(st, ask, 0)
	run, err := svc.RunOnce(context.Background())
	if err != nil || run.NoAnswer != 1 || run.Proposed != 0 {
		t.Fatalf("run = %+v %v", run, err)
	}
	if len(ask.refused[0]) != 1 || ask.refused[0][0] != domain.StanceAcceptedRisk {
		t.Fatalf("asked without barring accepted_risk: %v", ask.refused)
	}
	if o := st.outcomes[0]; o.Outcome != app.AITriageNoAnswer || o.Reason != app.ReasonStanceNotAllowed || o.Detail != "accepted_risk" {
		t.Fatalf("outcome = %+v", o)
	}

	// The use case itself: an accepted_risk recommendation raises nothing when it is barred.
	repo := newRepo()
	id := seedFinding(t, repo)
	adv := &fakeAdvisor{produced: true, rec: app.Recommendation{Stance: "accepted_risk", Confidence: 0.9, Reasoning: "r", Capability: "recommend_position@v1"}}
	fs := app.NewFindingService(repo, &seqIDs{}, fixedClock{}).WithAdvisor(adv)
	pid, produced, no, err := fs.RecommendPositionExcept(context.Background(), id, domain.StanceAcceptedRisk)
	if err != nil || produced || pid != "" || no.Reason != app.ReasonStanceNotAllowed || no.Detail != "accepted_risk" {
		t.Fatalf("barred stance: %q %v %+v %v", pid, produced, no, err)
	}
	f, _ := repo.GetByID(context.Background(), id)
	if len(f.Proposals()) != 0 {
		t.Fatalf("a barred stance was still proposed: %+v", f.Proposals())
	}
}

// A2 — what the worker raises is an ordinary AI proposal: actor AI, Inferred evidence, left
// open, constitutionally barred from automatic acceptance, and no Position follows from it.
func TestAITriageProposalIsNeverAutoAcceptedA2(t *testing.T) {
	repo := newRepo()
	id := seedFinding(t, repo)
	adv := &fakeAdvisor{produced: true, rec: app.Recommendation{Stance: "not_affected", Confidence: 0.99, Reasoning: "r", Capability: "recommend_position@v1"}}
	// A policy that accepts every stance is wired, and still may not accept this proposal.
	every := domain.NewPolicyRule("accept-everything", domain.StanceNotAffected, domain.StanceAffected, domain.StanceMitigated)
	fs := app.NewFindingService(repo, &seqIDs{}, fixedClock{}, every).WithAdvisor(adv)
	st := &fakeTriageStore{queue: []app.AITriageCandidate{{FindingID: id, PeriodStart: time.Unix(1_690_000_000, 0).UTC()}}}
	svc := app.NewAITriageService(st, fs, fixedClock{}, app.AITriageConfig{Enabled: true})
	run, err := svc.RunOnce(context.Background())
	if err != nil || run.Proposed != 1 {
		t.Fatalf("run = %+v %v", run, err)
	}
	f, _ := repo.GetByID(context.Background(), id)
	if len(f.Proposals()) != 1 {
		t.Fatalf("proposals = %+v", f.Proposals())
	}
	p := f.Proposals()[0]
	if p.ID() != st.outcomes[0].ProposalID {
		t.Fatalf("the outcome does not name the proposal it asked for: %s vs %s", st.outcomes[0].ProposalID, p.ID())
	}
	if p.Proposer().Kind != domain.ActorAI || p.Status() != domain.StatusProposed {
		t.Fatalf("proposal = %s by %s", p.Status(), p.Proposer().Kind)
	}
	if value.MaxTrust(p.EvidenceTrust()) != value.TrustInferred || domain.ConstitutionallyAutoAcceptable(p) {
		t.Fatal("the worker's proposal is eligible for automatic acceptance")
	}
	if _, decided := f.CurrentPosition(); decided {
		t.Fatal("the first look established a Position")
	}
}

// A6 — with the switch off the worker reads nothing, asks nothing and writes nothing.
func TestAITriageOffDoesNothingA6(t *testing.T) {
	st := &fakeTriageStore{queue: triageQueue("F1"), skips: 9}
	ask := &fakeAsker{}
	svc := app.NewAITriageService(st, ask, fixedClock{}, app.AITriageConfig{})
	if svc.Enabled() {
		t.Fatal("on by default")
	}
	// Switched on and off again by the node's settings, it is off.
	svc.Configure(app.AITriageConfig{Enabled: true})
	svc.Configure(app.AITriageConfig{Enabled: false, DailyLimit: 5})
	run, err := svc.RunOnce(context.Background())
	if err != nil || run != (app.AITriageRun{}) {
		t.Fatalf("run = %+v %v", run, err)
	}
	svc.RunEvery(context.Background(), time.Millisecond, func(app.AITriageRun, error) { t.Error("an off worker ran a pass") })
	if st.reads != 0 || st.writes != 0 || len(ask.asked) != 0 {
		t.Fatalf("an off worker touched something: reads=%d writes=%d asked=%v", st.reads, st.writes, ask.asked)
	}
}

func TestAITriageRunErrors(t *testing.T) {
	boom := errors.New("db down")
	for name, st := range map[string]*fakeTriageStore{
		"skips":      {skipErr: boom},
		"counts":     {countErr: boom},
		"candidates": {candErr: boom},
		"record":     {queue: triageQueue("F1"), recordErr: boom},
	} {
		svc, _ := newTriage(st, &fakeAsker{}, 0)
		if _, err := svc.RunOnce(context.Background()); !errors.Is(err, boom) {
			t.Errorf("%s: error swallowed: %v", name, err)
		}
	}

	// A cancelled context ends the pass between two asks.
	ctx, cancel := context.WithCancel(context.Background())
	st := &fakeTriageStore{queue: triageQueue("F1", "F2")}
	ask := &fakeAsker{cancel: cancel}
	svc, _ := newTriage(st, ask, 0)
	run, err := svc.RunOnce(ctx)
	if !errors.Is(err, context.Canceled) || run.Proposed != 1 || len(ask.asked) != 1 {
		t.Fatalf("cancel: %+v %v", run, err)
	}
}

func TestAITriageRunEvery(t *testing.T) {
	st := &fakeTriageStore{queue: triageQueue("F1")}
	svc, _ := newTriage(st, &fakeAsker{}, 0)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		svc.RunEvery(ctx, time.Millisecond, func(run app.AITriageRun, err error) {
			if err == nil && run.Proposed == 1 {
				cancel()
			}
		})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("the worker never ran a pass")
	}
	// Without a reporter a pass still runs.
	st2 := &fakeTriageStore{}
	svc2, _ := newTriage(st2, &fakeAsker{}, 0)
	ctx2, cancel2 := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel2()
	svc2.RunEvery(ctx2, time.Millisecond, nil)
	if st2.writes == 0 {
		t.Fatal("no pass without a reporter")
	}
}

func TestAITriageStatus(t *testing.T) {
	clkNow := time.Unix(1_700_000_000, 0).UTC()
	st := &fakeTriageStore{queue: triageQueue("F1", "F2", "F9"), outcomes: []app.AITriageOutcome{
		{FindingID: "F1", Outcome: app.AITriageProposed, RecordedAt: clkNow.Add(-time.Hour)},
		{FindingID: "F2", Outcome: app.AITriageNoAnswer, RecordedAt: clkNow.Add(-2 * time.Hour)},
		{FindingID: "F3", Outcome: app.AITriageSkipped, RecordedAt: clkNow.Add(-3 * time.Hour)},
		{FindingID: "F4", Outcome: app.AITriageProposed, RecordedAt: clkNow.Add(-72 * time.Hour)},
	}}
	// Off: what was recorded stays readable.
	svc := app.NewAITriageService(st, &fakeAsker{}, &triageClock{t: clkNow}, app.AITriageConfig{DailyLimit: 7})
	got, err := svc.Status(context.Background(), time.Time{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got.Enabled || got.DailyLimit != 7 || got.AskedInWindow != 2 || got.Waiting != 1 || len(got.Outcomes) != 4 {
		t.Fatalf("status = %+v", got)
	}
	if !got.Since.Equal(clkNow.Add(-app.AITriageWindow)) || got.Counts[app.AITriageSkipped] != 1 || got.Counts[app.AITriageProposed] != 1 {
		t.Fatalf("default window = %+v", got)
	}
	if st.limits[len(st.limits)-1] != app.DefaultAITriageOutcomeLimit {
		t.Fatalf("default limit = %v", st.limits)
	}
	since := clkNow.Add(-100 * time.Hour)
	got, err = svc.Status(context.Background(), since, 5000)
	if err != nil || got.Counts[app.AITriageProposed] != 2 || got.AskedInWindow != 2 || !got.Since.Equal(since) {
		t.Fatalf("since = %+v %v", got, err)
	}
	if st.limits[len(st.limits)-1] != app.MaxAITriageOutcomeLimit {
		t.Fatalf("limit not capped: %v", st.limits)
	}

	boom := errors.New("db down")
	for name, bad := range map[string]*fakeTriageStore{
		"window": {countErr: boom, countErrAt: 1},
		"counts": {countErr: boom, countErrAt: 2},
		"wait":   {waitErr: boom},
		"list":   {listErr: boom},
	} {
		svc := app.NewAITriageService(bad, &fakeAsker{}, &triageClock{t: clkNow}, app.AITriageConfig{})
		if _, err := svc.Status(context.Background(), time.Time{}, 0); !errors.Is(err, boom) {
			t.Errorf("%s: error swallowed: %v", name, err)
		}
	}
}

// D10 — the mark: a posture row carries the newest first-look outcome, and a Finding read can
// tell which proposals the breach worker asked for. Both are best-effort for their reader.
func TestAITriageMarks(t *testing.T) {
	at := time.Unix(1_700_000_000, 0).UTC()
	st := &fakeTriageStore{outcomes: []app.AITriageOutcome{
		{FindingID: "a", Outcome: app.AITriageProposed, ProposalID: "p-9", RecordedAt: at},
		{FindingID: "c", Outcome: app.AITriageSkipped, Reason: app.AITriageSkipSystemProposal, RecordedAt: at},
	}}
	proj := fakeProjection{posture: []app.PostureEntry{{FindingID: "a", BaseScore: 95}, {FindingID: "b", BaseScore: 95}}}
	rs := app.NewReadService(newRepo(), proj, nil, 0).WithAITriageMarks(st)
	got, err := rs.ReleasePosture(context.Background(), "rel-1")
	if err != nil || got[0].AITriage == nil || got[0].AITriage.Outcome != app.AITriageProposed || got[0].AITriage.ProposalID != "p-9" || got[1].AITriage != nil {
		t.Fatalf("posture mark: %+v %v", got, err)
	}

	svc := app.NewAITriageService(st, &fakeAsker{}, fixedClock{}, app.AITriageConfig{})
	origins, err := svc.ProposalOrigins(context.Background(), "a")
	if err != nil || len(origins) != 1 || origins["p-9"] != app.AITriageOriginSLABreach {
		t.Fatalf("origins = %v %v", origins, err)
	}

	// An unreadable mark leaves the rows unmarked and the posture still answers.
	st.listErr = errors.New("db down")
	proj.posture = []app.PostureEntry{{FindingID: "a", BaseScore: 95}}
	rs = app.NewReadService(newRepo(), proj, nil, 0).WithAITriageMarks(st)
	if got, err = rs.ReleasePosture(context.Background(), "rel-1"); err != nil || got[0].AITriage != nil {
		t.Fatalf("best effort: %+v %v", got, err)
	}
	if _, err := svc.ProposalOrigins(context.Background(), "a"); err == nil {
		t.Fatal("origin read error swallowed")
	}
}
