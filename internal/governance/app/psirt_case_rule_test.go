package app_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/themis-project/themis/internal/governance/app"
	"github.com/themis-project/themis/internal/governance/domain"
)

// --- fakes -----------------------------------------------------------------------------

type memRules struct {
	versions []domain.CaseRuleVersion
	err      error
	saveErr  error
	limit    int
}

func (m *memRules) CaseRuleInForce(context.Context) (domain.CaseRuleVersion, bool, error) {
	if m.err != nil {
		return domain.CaseRuleVersion{}, false, m.err
	}
	if len(m.versions) == 0 {
		return domain.CaseRuleVersion{}, false, nil
	}
	return m.versions[len(m.versions)-1], true, nil
}

func (m *memRules) SaveCaseRule(_ context.Context, v domain.CaseRuleVersion) (domain.CaseRuleVersion, error) {
	if m.saveErr != nil {
		return domain.CaseRuleVersion{}, m.saveErr
	}
	v.Version = len(m.versions) + 1
	m.versions = append(m.versions, v)
	return v, nil
}

func (m *memRules) CaseRuleHistory(_ context.Context, limit int) ([]domain.CaseRuleVersion, error) {
	m.limit = limit
	return m.versions, m.err
}

func ruleOn(severity, exploited bool) *memRules {
	return &memRules{versions: []domain.CaseRuleVersion{{Version: 1, Rule: domain.CaseRule{Enabled: true, OnSeverity: severity, OnKnownExploited: exploited}}}}
}

type signalEnd struct {
	outcome, reason string
	caseID          domain.CaseID
}

type memSignals struct {
	pending    []domain.CaseSignal
	settled    map[int64]signalEnd
	findings   []domain.CaseRuleFinding
	pendingErr error
	settleErr  error
	factsErr   error
	listed     [2]any
	records    []app.CaseSignalRecord
}

func (m *memSignals) PendingCaseSignals(_ context.Context, limit int) ([]domain.CaseSignal, error) {
	if m.pendingErr != nil {
		return nil, m.pendingErr
	}
	var out []domain.CaseSignal
	for _, s := range m.pending {
		if _, done := m.settled[s.ID]; !done && len(out) < limit {
			out = append(out, s)
		}
	}
	return out, nil
}

func (m *memSignals) SettleCaseSignal(_ context.Context, id int64, outcome, reason string, caseID domain.CaseID, _ time.Time) error {
	if m.settleErr != nil {
		return m.settleErr
	}
	if m.settled == nil {
		m.settled = map[int64]signalEnd{}
	}
	m.settled[id] = signalEnd{outcome, reason, caseID}
	return nil
}

func (m *memSignals) CaseRuleFindings(context.Context, string) ([]domain.CaseRuleFinding, error) {
	return m.findings, m.factsErr
}

func (m *memSignals) CaseSignals(_ context.Context, cve string, limit int) ([]app.CaseSignalRecord, error) {
	m.listed = [2]any{cve, limit}
	return m.records, m.factsErr
}

type signalLog struct{ lines []string }

func (l *signalLog) Error(msg, cve string, err error) {
	l.lines = append(l.lines, msg+"|"+cve+"|"+err.Error())
}

// ruleWorld is the case world with the rule, the signals and the worker on top.
type ruleWorld struct {
	*caseWorld
	rules   *memRules
	signals *memSignals
	log     *signalLog
	worker  *app.CaseSignalWorker
}

// highFinding is what the rule reads about f1 of the case world: a confirmed match that reads
// High.
func highFinding(exploited bool) domain.CaseRuleFinding {
	return domain.CaseRuleFinding{FindingID: "f1", ReleaseID: "rel-a", BaseScore: domain.SeverityHighFloor, KnownExploited: exploited,
		Components: []domain.MatchedComponent{{PURL: "pkg:generic/lib@1.0", VerdictState: "open", VerdictReasonCode: "in_range"}}}
}

func newRuleWorld(t *testing.T, rules *memRules, sigs ...domain.CaseSignal) *ruleWorld {
	t.Helper()
	w := &ruleWorld{caseWorld: newCaseWorld(t), rules: rules, log: &signalLog{}}
	now := fixedClock{}.Now()
	for i := range sigs {
		sigs[i].ID, sigs[i].CVE = int64(i+1), caseCVE
		if sigs[i].NotedAt.IsZero() {
			sigs[i].NotedAt = now.Add(-time.Minute)
		}
	}
	w.signals = &memSignals{pending: sigs, findings: []domain.CaseRuleFinding{highFinding(false)}}
	w.worker = app.NewCaseSignalWorker(w.signals, w.rules, w.svc, fixedClock{}, w.log)
	return w
}

func matchSignal() domain.CaseSignal {
	return domain.CaseSignal{Kind: domain.CaseSignalMatch, FindingID: "f1"}
}

func severityRise() domain.CaseSignal {
	return domain.CaseSignal{Kind: domain.CaseSignalSeverity, From: domain.SLABucketMedium, To: domain.SLABucketHigh}
}

// closeCase closes the case of the world as a person would.
func (w *ruleWorld) closeCase(t *testing.T, id domain.CaseID, reason domain.CaseClosureReason, duplicateOf domain.CaseID) {
	t.Helper()
	w.decide(t, domain.StanceNotAffected)
	in := app.CloseCaseInput{Reason: reason, Evidence: "checked", DuplicateOf: duplicateOf, Dispositions: accounts("p1", "p2"), Actor: "key:k1"}
	if _, _, err := w.svc.Close(context.Background(), id, in); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

// --- the rule's settings ------------------------------------------------------------------

func TestCaseRuleService(t *testing.T) {
	ctx := context.Background()
	rules, sigs := &memRules{}, &memSignals{records: []app.CaseSignalRecord{{Outcome: domain.CaseSignalNone}}}
	svc := app.NewCaseRuleService(rules, sigs, fixedClock{})

	// Never set: version 0, off.
	v, err := svc.InForce(ctx)
	if err != nil || v.Version != 0 || v.Rule.Acts() {
		t.Fatalf("never set: %+v, %v", v, err)
	}
	set, err := svc.Set(ctx, domain.CaseRule{Enabled: true, OnKnownExploited: true}, "start small", "key:k1")
	if err != nil || set.Version != 1 || set.SetBy != "key:k1" || !set.SetAt.Equal(fixedClock{}.Now()) {
		t.Fatalf("Set: %+v, %v", set, err)
	}
	if v, _ := svc.InForce(ctx); v.Version != 1 || !v.Rule.OnKnownExploited {
		t.Fatalf("in force: %+v", v)
	}
	if _, err := svc.Set(ctx, domain.CaseRule{Enabled: true}, "", "key:k1"); !errors.Is(err, domain.ErrCaseInvalid) {
		t.Fatalf("on with no trigger: %v", err)
	}
	rules.saveErr = errCaseDB
	if _, err := svc.Set(ctx, domain.CaseRule{}, "", "key:k1"); !errors.Is(err, errCaseDB) {
		t.Fatalf("save fails: %v", err)
	}
	if h, err := svc.History(ctx); err != nil || len(h) != 1 || rules.limit != app.CaseRuleHistoryLimit {
		t.Fatalf("History: %d, %v, limit %d", len(h), err, rules.limit)
	}

	// The signal read: the CVE is normalised, the limit clamped.
	for in, want := range map[int]int{0: app.CaseSignalsDefaultLimit, -1: app.CaseSignalsDefaultLimit, 7: 7, 99999: app.CaseSignalsMaxLimit} {
		got, err := svc.Signals(ctx, " cve-2026-0001 ", in)
		if err != nil || len(got) != 1 || sigs.listed != [2]any{caseCVE, want} {
			t.Fatalf("Signals(limit %d): %v, listed %v", in, err, sigs.listed)
		}
	}
	if _, err := svc.Signals(ctx, "", 5); err != nil || sigs.listed != [2]any{"", 5} {
		t.Fatalf("Signals of every CVE: %v, listed %v", err, sigs.listed)
	}
	if _, err := svc.Signals(ctx, "nope", 5); !errors.Is(err, domain.ErrCaseIssue) {
		t.Fatalf("Signals of a bad CVE: %v", err)
	}
}

// --- no case: the rule ---------------------------------------------------------------------

func TestCaseSignal_TheRuleOpensACase(t *testing.T) {
	ctx := context.Background()
	w := newRuleWorld(t, ruleOn(true, true), severityRise())
	if n := w.worker.Tick(ctx); n != 1 {
		t.Fatalf("settled %d, log %v", n, w.log.lines)
	}
	got := w.signals.settled[1]
	if got.outcome != domain.CaseSignalOpened || got.caseID == "" || !strings.HasPrefix(got.reason, "severity: high") {
		t.Fatalf("settled = %+v", got)
	}
	c := w.store.byID[got.caseID]
	if c.Opening.How != domain.OpenedByRule || c.Opening.By != app.CaseSystemActor || c.Opening.Rule != "case-rule v1" ||
		c.Opening.Trigger != domain.TriggerSeverity || c.Opening.Value == "" || !strings.Contains(c.Opening.ReadFrom, "finding f1") ||
		c.Opening.On != domain.OpenedOnMatch || c.Owner != "" || c.State != domain.CaseIntake {
		t.Fatalf("opening = %+v, owner %q, state %s", c.Opening, c.Owner, c.State)
	}
	// It holds the exposures the CVE has at that moment, candidates included.
	if len(c.Workstreams) != 2 {
		t.Fatalf("workstreams = %+v", c.Workstreams)
	}
	// Nothing is left to settle.
	if n := w.worker.Tick(ctx); n != 0 {
		t.Fatalf("second pass settled %d", n)
	}
}

func TestCaseSignal_TheRuleSaysNo(t *testing.T) {
	ctx := context.Background()
	// The rule was never set.
	w := newRuleWorld(t, &memRules{}, matchSignal())
	if n := w.worker.Tick(ctx); n != 1 || w.signals.settled[1].outcome != domain.CaseSignalNone ||
		w.signals.settled[1].reason != "the case rule is off" || len(w.store.byID) != 0 {
		t.Fatalf("rule never set: %+v, cases %d", w.signals.settled[1], len(w.store.byID))
	}
	// The rule is on for known exploited only, and the CVE is not.
	w = newRuleWorld(t, ruleOn(false, true), matchSignal())
	if w.worker.Tick(ctx); w.signals.settled[1].outcome != domain.CaseSignalNone || len(w.store.byID) != 0 {
		t.Fatalf("no trigger holds: %+v", w.signals.settled[1])
	}
	// A signal whose CVE is not one is closed, not retried.
	w = newRuleWorld(t, ruleOn(true, true), matchSignal())
	w.signals.pending[0].CVE = "nope"
	if w.worker.Tick(ctx); w.signals.settled[1].reason != "not a CVE id" {
		t.Fatalf("bad CVE: %+v", w.signals.settled[1])
	}
}

// --- an open case --------------------------------------------------------------------------

func TestCaseSignal_AnOpenCaseIsBroughtInLine(t *testing.T) {
	ctx := context.Background()
	w := newRuleWorld(t, &memRules{}, matchSignal(), severityRise(), matchSignal())
	w.signals.pending[2].FindingID = "f2"
	c := w.open(t)
	// A new release carries the CVE.
	w.findings.put(caseFinding("f2", "rel-a2", domain.MatchedComponent{PURL: "pkg:generic/lib@1.1", VerdictState: "open"}))
	w.estate.m["rel-a2"] = app.ProductRef{ID: "p1", Name: "first"}

	if n := w.worker.Tick(ctx); n != 3 {
		t.Fatalf("settled %d, log %v", n, w.log.lines)
	}
	for id := int64(1); id <= 3; id++ {
		if got := w.signals.settled[id]; got.outcome != domain.CaseSignalRefreshed || got.caseID != c.ID {
			t.Fatalf("signal %d = %+v", id, got)
		}
	}
	stored := w.store.byID[c.ID]
	if _, ok := exposureOf(stored, "p1", "rel-a2", "pkg:generic/lib@1.1"); !ok {
		t.Fatal("the new exposure is on the case")
	}
	// The change is shown on it once; the two matches add no line of their own.
	shown := 0
	for _, e := range stored.History {
		if e.Kind == domain.CaseEventSignal {
			shown++
			if e.Actor != app.CaseSystemActor || e.From != domain.SLABucketMedium || e.To != domain.SLABucketHigh {
				t.Fatalf("signal line = %+v", e)
			}
		}
	}
	// Opened (1) + the first match (new exposure, saved) + the severity line (saved); the third
	// signal found nothing new and stored nothing.
	if shown != 1 || stored.Version != 3 {
		t.Fatalf("shown %d, version %d", shown, stored.Version)
	}
}

func TestCaseService_Sync(t *testing.T) {
	ctx := context.Background()
	w := newCaseWorld(t)
	c := w.open(t)
	if moved, err := w.svc.Sync(ctx, c.ID, nil); err != nil || moved || w.store.saves != 1 {
		t.Fatalf("nothing new: moved %v, err %v, saves %d", moved, err, w.store.saves)
	}
	if _, err := w.svc.Sync(ctx, "nope", nil); !errors.Is(err, app.ErrCaseNotFound) {
		t.Fatalf("unknown case: %v", err)
	}
	// A signal with no actor behind it cannot happen here; a failing read and a failing save can.
	w.findings.byCVEErr = errCaseDB
	if _, err := w.svc.Sync(ctx, c.ID, nil); !errors.Is(err, errCaseDB) {
		t.Fatalf("read fails: %v", err)
	}
	w.findings.byCVEErr = nil
	w.store.saveErr = errCaseDB
	sig := severityRise()
	if moved, err := w.svc.Sync(ctx, c.ID, &sig); !errors.Is(err, errCaseDB) || moved {
		t.Fatalf("save fails: moved %v, err %v", moved, err)
	}
}

// --- a closed case -------------------------------------------------------------------------

func TestCaseSignal_AClosedCase(t *testing.T) {
	ctx := context.Background()
	w := newRuleWorld(t, ruleOn(true, true), severityRise(), matchSignal(), matchSignal())
	w.signals.pending[2].NotedAt = fixedClock{}.Now() // settled in a later pass, below
	c := w.open(t)
	w.closeCase(t, c.ID, domain.ClosureAllNotAffected, "")
	w.signals.pending = w.signals.pending[:2]

	if n := w.worker.Tick(ctx); n != 2 {
		t.Fatalf("settled %d, log %v", n, w.log.lines)
	}
	// A change is shown on the closed case, which stays closed.
	if got := w.signals.settled[1]; got.outcome != domain.CaseSignalNoted || got.caseID != c.ID {
		t.Fatalf("the change = %+v", got)
	}
	// A match the case holds already reopens nothing.
	if got := w.signals.settled[2]; got.outcome != domain.CaseSignalNone || !strings.Contains(got.reason, "holds this match already") {
		t.Fatalf("the held match = %+v", got)
	}
	stored := w.store.byID[c.ID]
	if stored.State != domain.CaseClosed || stored.History[len(stored.History)-1].Kind != domain.CaseEventSignal {
		t.Fatalf("closed case: state %s, last %+v", stored.State, stored.History[len(stored.History)-1])
	}

	// A new release carries the CVE: the case is reopened on that exposure.
	w.findings.put(caseFinding("f2", "rel-a2", domain.MatchedComponent{PURL: "pkg:generic/lib@1.1", VerdictState: "open"}))
	w.estate.m["rel-a2"] = app.ProductRef{ID: "p1", Name: "first"}
	w.signals.pending = append(w.signals.pending, domain.CaseSignal{ID: 3, CVE: caseCVE, Kind: domain.CaseSignalMatch, FindingID: "f2", NotedAt: fixedClock{}.Now()})
	if n := w.worker.Tick(ctx); n != 1 || w.signals.settled[3].outcome != domain.CaseSignalReopened {
		t.Fatalf("reopen: settled %d, %+v, log %v", n, w.signals.settled[3], w.log.lines)
	}
	stored = w.store.byID[c.ID]
	if stored.State != domain.CaseInvestigation {
		t.Fatalf("state = %s", stored.State)
	}
	var reopened domain.CaseEvent
	for _, e := range stored.History {
		if e.Kind == domain.CaseEventReopened {
			reopened = e
		}
	}
	if reopened.Actor != app.CaseSystemActor || !strings.Contains(reopened.Note, "rel-a2") {
		t.Fatalf("reopened = %+v", reopened)
	}
	if _, ok := exposureOf(stored, "p1", "rel-a2", "pkg:generic/lib@1.1"); !ok {
		t.Fatal("the new exposure is on the reopened case")
	}
}

func TestCaseSignal_ACaseClosedAsADuplicateStaysClosed(t *testing.T) {
	ctx := context.Background()
	w := newRuleWorld(t, ruleOn(true, true), matchSignal())
	c := w.open(t)
	// The case that stays: any other case will do for the model.
	other, err := domain.OpenCase("other", domain.CaseIssue{Kind: domain.IssueKindCVE, Key: "CVE-2026-0002"},
		domain.CaseOpening{How: domain.OpenedByPerson, By: "key:k1", At: fixedClock{}.Now(), Note: "the one that stays"}, "", domain.Observation{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.store.SaveCase(ctx, other); err != nil {
		t.Fatal(err)
	}
	w.closeCase(t, c.ID, domain.ClosureDuplicate, "other")
	w.findings.put(caseFinding("f2", "rel-a2", domain.MatchedComponent{PURL: "pkg:generic/lib@1.1", VerdictState: "open"}))
	w.estate.m["rel-a2"] = app.ProductRef{ID: "p1", Name: "first"}
	if n := w.worker.Tick(ctx); n != 1 || w.signals.settled[1].outcome != domain.CaseSignalNone ||
		!strings.Contains(w.signals.settled[1].reason, "duplicate") || w.store.byID[c.ID].State != domain.CaseClosed {
		t.Fatalf("duplicate: %+v, state %s", w.signals.settled[1], w.store.byID[c.ID].State)
	}
}

func TestCaseService_ReopenOnExposureAndShowOnClosed(t *testing.T) {
	ctx := context.Background()
	w := newRuleWorld(t, &memRules{})
	c := w.open(t)
	if _, err := w.svc.ReopenOnExposure(ctx, c.ID); !errors.Is(err, domain.ErrCaseOpen) {
		t.Fatalf("an open case is not reopened: %v", err)
	}
	if err := w.svc.ShowOnClosed(ctx, c.ID, severityRise()); !errors.Is(err, domain.ErrCaseOpen) {
		t.Fatalf("ShowOnClosed on an open case: %v", err)
	}
	if _, err := w.svc.ReopenOnExposure(ctx, "nope"); !errors.Is(err, app.ErrCaseNotFound) {
		t.Fatalf("unknown case: %v", err)
	}
	w.closeCase(t, c.ID, domain.ClosureAllNotAffected, "")
	w.findings.byCVEErr = errCaseDB
	if _, err := w.svc.ReopenOnExposure(ctx, c.ID); !errors.Is(err, errCaseDB) {
		t.Fatalf("read fails: %v", err)
	}
	w.findings.byCVEErr = nil
	w.findings.put(caseFinding("f2", "rel-a2", domain.MatchedComponent{PURL: "pkg:generic/lib@1.1", VerdictState: "open"}))
	w.estate.m["rel-a2"] = app.ProductRef{ID: "p1", Name: "first"}
	w.store.saveErr = errCaseDB
	if reopened, err := w.svc.ReopenOnExposure(ctx, c.ID); !errors.Is(err, errCaseDB) || reopened {
		t.Fatalf("save fails: %v, %v", reopened, err)
	}
}

// A service whose clock gives no time cannot record a change: nothing is stored.
func TestCaseService_SystemActsNeedATime(t *testing.T) {
	ctx := context.Background()
	w := newRuleWorld(t, &memRules{})
	c := w.open(t)
	timeless := app.NewCaseService(w.store, w.findings, &seqIDs{}, zeroClock{}).WithCandidates(w.ties).WithEstate(w.estate)
	sig := severityRise()
	if _, err := timeless.Sync(ctx, c.ID, &sig); !errors.Is(err, domain.ErrCaseInvalid) {
		t.Fatalf("Sync with a signal: %v", err)
	}
	if _, err := timeless.Sync(ctx, c.ID, nil); !errors.Is(err, domain.ErrCaseInvalid) {
		t.Fatalf("Sync: %v", err)
	}
	if _, err := timeless.OpenByRule(ctx, "CVE-2026-0005", domain.CaseRuleVersion{Version: 1}, domain.CaseRuleVerdict{Trigger: domain.TriggerSeverity}); !errors.Is(err, domain.ErrCaseInvalid) {
		t.Fatalf("OpenByRule: %v", err)
	}
	if _, err := w.svc.OpenByRule(ctx, "nope", domain.CaseRuleVersion{}, domain.CaseRuleVerdict{}); !errors.Is(err, domain.ErrCaseIssue) {
		t.Fatalf("OpenByRule on a bad CVE: %v", err)
	}
	w.closeCase(t, c.ID, domain.ClosureAllNotAffected, "")
	if _, err := w.svc.Sync(ctx, c.ID, nil); !errors.Is(err, domain.ErrCaseClosed) {
		t.Fatalf("Sync on a closed case: %v", err)
	}
	w.findings.put(caseFinding("f2", "rel-a2", domain.MatchedComponent{PURL: "pkg:generic/lib@1.1", VerdictState: "open"}))
	w.estate.m["rel-a2"] = app.ProductRef{ID: "p1", Name: "first"}
	saves := w.store.saves
	if reopened, err := timeless.ReopenOnExposure(ctx, c.ID); !errors.Is(err, domain.ErrCaseInvalid) || reopened || w.store.saves != saves {
		t.Fatalf("ReopenOnExposure: %v, %v", reopened, err)
	}
}

// --- failures ------------------------------------------------------------------------------

func TestCaseSignal_Failures(t *testing.T) {
	ctx := context.Background()

	// The queue cannot be read.
	w := newRuleWorld(t, ruleOn(true, true), matchSignal())
	w.signals.pendingErr = errCaseDB
	if n := w.worker.Tick(ctx); n != 0 || len(w.log.lines) != 1 || !strings.Contains(w.log.lines[0], "could not be listed") {
		t.Fatalf("pending fails: %d, %v", n, w.log.lines)
	}

	// Each read the judgement needs: the signal stays open and is said once.
	breakers := map[string]func(w *ruleWorld){
		"the case lookup":  func(w *ruleWorld) { w.store.byIssueErr = errCaseDB },
		"the rule":         func(w *ruleWorld) { w.rules.err = errCaseDB },
		"the facts":        func(w *ruleWorld) { w.signals.factsErr = errCaseDB },
		"the sources":      func(w *ruleWorld) { w.findings.byCVEErr = errCaseDB },
		"the save":         func(w *ruleWorld) { w.store.saveErr = errCaseDB },
		"an unplaced open": func(w *ruleWorld) { w.estate.m = map[string]app.ProductRef{}; w.ties.ties = nil },
	}
	for name, breakIt := range breakers {
		w := newRuleWorld(t, ruleOn(true, true), matchSignal())
		breakIt(w)
		if n := w.worker.Tick(ctx); n != 0 || len(w.signals.settled) != 0 || len(w.log.lines) != 1 {
			t.Fatalf("%s: settled %d, log %v", name, n, w.log.lines)
		}
		if w.worker.Tick(ctx); len(w.log.lines) != 1 {
			t.Fatalf("%s: said twice: %v", name, w.log.lines)
		}
	}

	// With a case: the sync, the note on a closed case and the reopen each fail the same way.
	w = newRuleWorld(t, ruleOn(true, true), severityRise())
	c := w.open(t)
	w.findings.byCVEErr = errCaseDB
	if n := w.worker.Tick(ctx); n != 0 || len(w.log.lines) != 1 {
		t.Fatalf("sync fails: %d, %v", n, w.log.lines)
	}
	w.findings.byCVEErr = nil
	w.closeCase(t, c.ID, domain.ClosureAllNotAffected, "")
	w.store.saveErr = errCaseDB
	if n := w.worker.Tick(ctx); n != 0 {
		t.Fatalf("note on a closed case fails: %d", n)
	}
	w.store.saveErr = nil
	w.signals.pending = []domain.CaseSignal{{ID: 9, CVE: caseCVE, Kind: domain.CaseSignalMatch, FindingID: "f1", NotedAt: fixedClock{}.Now()}}
	w.findings.byCVEErr = errCaseDB
	if n := w.worker.Tick(ctx); n != 0 {
		t.Fatalf("reopen read fails: %d", n)
	}

	// Too old to keep trying: closed with the reason, and said.
	w = newRuleWorld(t, ruleOn(true, true), matchSignal())
	w.signals.pending[0].NotedAt = fixedClock{}.Now().Add(-25 * time.Hour)
	w.signals.factsErr = errCaseDB
	if n := w.worker.Tick(ctx); n != 1 || w.signals.settled[1].outcome != domain.CaseSignalNone ||
		!strings.HasPrefix(w.signals.settled[1].reason, "gave up: ") || !strings.Contains(w.log.lines[0], "wait limit") {
		t.Fatalf("gave up: %d, %+v, %v", n, w.signals.settled[1], w.log.lines)
	}

	// The close of a signal fails: it stays open.
	w = newRuleWorld(t, &memRules{}, matchSignal())
	w.signals.settleErr = errCaseDB
	if n := w.worker.Tick(ctx); n != 0 || !strings.Contains(w.log.lines[0], "could not be closed") {
		t.Fatalf("settle fails: %d, %v", n, w.log.lines)
	}

	// A cancelled pass stops before the next signal, and a worker with no log says nothing.
	w = newRuleWorld(t, &memRules{}, matchSignal(), matchSignal())
	quiet := app.NewCaseSignalWorker(w.signals, w.rules, w.svc, fixedClock{}, nil)
	w.signals.pendingErr = errCaseDB
	if n := quiet.Tick(ctx); n != 0 {
		t.Fatalf("quiet worker: %d", n)
	}
	w.signals.pendingErr = nil
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if n := quiet.Tick(cancelled); n != 0 || len(w.signals.settled) != 0 {
		t.Fatalf("cancelled pass settled %d", n)
	}
}

// --- the periodic refresh --------------------------------------------------------------------

func TestCaseSignal_RefreshOpen(t *testing.T) {
	ctx := context.Background()
	w := newRuleWorld(t, &memRules{})
	c := w.open(t)
	// One closed case beside it: it is left alone.
	closed, err := domain.OpenCase("closed-1", domain.CaseIssue{Kind: domain.IssueKindCVE, Key: "CVE-2026-0002"},
		domain.CaseOpening{How: domain.OpenedByPerson, By: "key:k1", At: fixedClock{}.Now(), Note: "x"}, "", domain.Observation{})
	if err != nil {
		t.Fatal(err)
	}
	closed.State = domain.CaseClosed
	if _, err := w.store.SaveCase(ctx, closed); err != nil {
		t.Fatal(err)
	}
	saves := w.store.saves

	if n := w.worker.RefreshOpen(ctx); n != 0 || w.store.saves != saves {
		t.Fatalf("nothing new: changed %d, saves %d", n, w.store.saves-saves)
	}
	// Knowledge now ties another component by name: only a refresh can see it.
	w.ties.ties = append(w.ties.ties, app.PSIRTTie{ReleaseID: "rel-b", ProductID: "p2", ProductName: "second",
		ComponentKey: "name:libextra", ComponentName: "libextra", Kind: "name", VersionStatus: "unknown"})
	if n := w.worker.RefreshOpen(ctx); n != 1 {
		t.Fatalf("changed %d, log %v", n, w.log.lines)
	}
	if _, ok := exposureOf(w.store.byID[c.ID], "p2", "rel-b", "name:libextra"); !ok {
		t.Fatal("the new candidate is on the case")
	}

	// A case that cannot be refreshed is said and does not stop the pass; a list that cannot be
	// read is said too.
	w.findings.byCVEErr = errCaseDB
	if n := w.worker.RefreshOpen(ctx); n != 0 || len(w.log.lines) != 1 || !strings.Contains(w.log.lines[0], caseCVE) {
		t.Fatalf("refresh fails: %d, %v", n, w.log.lines)
	}
	w.store.listErr = errCaseDB
	if n := w.worker.RefreshOpen(ctx); n != 0 || len(w.log.lines) != 2 {
		t.Fatalf("list fails: %d, %v", n, w.log.lines)
	}
	w.store.listErr = nil
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if n := w.worker.RefreshOpen(cancelled); n != 0 || len(w.log.lines) != 2 {
		t.Fatalf("cancelled refresh: %d, %v", n, w.log.lines)
	}
}

func TestCaseSignal_RunEveryStopsWithTheContext(t *testing.T) {
	for _, refreshEvery := range []time.Duration{0, time.Millisecond} {
		w := newRuleWorld(t, &memRules{}, matchSignal())
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { w.worker.RunEvery(ctx, time.Millisecond, refreshEvery); close(done) }()
		time.Sleep(20 * time.Millisecond) // long enough for a pass or two
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("RunEvery did not stop")
		}
	}
}

// --- the event path --------------------------------------------------------------------------

type signalRecorder struct {
	state    app.CaseSignalState
	stateErr error
	noteErr  error
	notes    []domain.CaseSignal
	asked    []string
}

func (r *signalRecorder) CaseSignalState(_ context.Context, faultlineID string) (app.CaseSignalState, error) {
	r.asked = append(r.asked, faultlineID)
	return r.state, r.stateErr
}

func (r *signalRecorder) NoteCaseSignal(_ context.Context, sig domain.CaseSignal) error {
	if r.noteErr != nil {
		return r.noteErr
	}
	r.notes = append(r.notes, sig)
	return nil
}

func TestCoordinator_NotesANewMatch(t *testing.T) {
	ctx := context.Background()
	repo, rec := newRepo(), &signalRecorder{}
	coord := app.NewCoordinator(writeSvc(repo)).WithCaseSignals(rec)
	in := app.InboundComponentMatched{FaultlineID: "fl-1", CVE: "CVE-2026-0001", ReleaseID: "rel-1", Components: []domain.MatchedComponent{comp("pkg:a")}}
	if err := coord.OnComponentMatched(ctx, in); err != nil {
		t.Fatalf("on match: %v", err)
	}
	if len(rec.notes) != 1 || rec.notes[0].Kind != domain.CaseSignalMatch || rec.notes[0].CVE != "CVE-2026-0001" || rec.notes[0].FindingID != repo.order[0] {
		t.Fatalf("notes = %+v", rec.notes)
	}
	// A match with no CVE names nothing a case could be about.
	in.CVE, in.FaultlineID = "", "fl-2"
	if err := coord.OnComponentMatched(ctx, in); err != nil || len(rec.notes) != 1 {
		t.Fatalf("no CVE: %v, notes %d", err, len(rec.notes))
	}
	// A match that could not be stored notes nothing; a note that could not be written fails
	// the event, so the bus delivers it again.
	bad := newRepo()
	bad.getByKeyErr = errors.New("db down")
	if err := app.NewCoordinator(writeSvc(bad)).WithCaseSignals(rec).OnComponentMatched(ctx, in); err == nil || len(rec.notes) != 1 {
		t.Fatalf("failed match: %v, notes %d", err, len(rec.notes))
	}
	rec.noteErr = errCaseDB
	in.CVE, in.FaultlineID = "CVE-2026-0003", "fl-3"
	if err := coord.OnComponentMatched(ctx, in); !errors.Is(err, errCaseDB) {
		t.Fatalf("failed note: %v", err)
	}
}

func TestCoordinator_NotesWhatAnEnrichmentChanges(t *testing.T) {
	ctx := context.Background()
	high, medium := domain.SeverityHighFloor, domain.SeverityHighFloor-20
	cases := []struct {
		name  string
		state app.CaseSignalState
		event app.InboundFaultlineEnriched
		want  []domain.CaseSignal
	}{
		{"no finding of the card", app.CaseSignalState{}, app.InboundFaultlineEnriched{KEV: true, Score: high}, nil},
		{"nothing changed", app.CaseSignalState{CVE: "CVE-1", Findings: 2, KnownExploited: true, BaseScore: high},
			app.InboundFaultlineEnriched{KEV: true, Score: high + 3}, nil},
		{"it became known exploited", app.CaseSignalState{CVE: "CVE-1", Findings: 1, BaseScore: high},
			app.InboundFaultlineEnriched{KEV: true, Score: high},
			[]domain.CaseSignal{{CVE: "CVE-1", Kind: domain.CaseSignalKnownExploited, From: "false", To: "true"}}},
		{"both changed, the CVE read from the event", app.CaseSignalState{Findings: 1, KnownExploited: true, BaseScore: medium},
			app.InboundFaultlineEnriched{CVE: "CVE-9", Score: high},
			[]domain.CaseSignal{
				{CVE: "CVE-9", Kind: domain.CaseSignalKnownExploited, From: "true", To: "false"},
				{CVE: "CVE-9", Kind: domain.CaseSignalSeverity, From: domain.SLABucketMedium, To: domain.SLABucketHigh}}},
		{"the severity fell", app.CaseSignalState{CVE: "CVE-1", Findings: 1, BaseScore: high},
			app.InboundFaultlineEnriched{Score: medium},
			[]domain.CaseSignal{{CVE: "CVE-1", Kind: domain.CaseSignalSeverity, From: domain.SLABucketHigh, To: domain.SLABucketMedium}}},
		{"a payload with no score says nothing about the severity", app.CaseSignalState{CVE: "CVE-1", Findings: 1, BaseScore: high},
			app.InboundFaultlineEnriched{}, nil},
	}
	for _, c := range cases {
		repo, rec := newRepo(), &signalRecorder{state: c.state}
		c.event.FaultlineID = "fl-1"
		if err := app.NewCoordinator(writeSvc(repo)).WithCaseSignals(rec).OnFaultlineEnriched(ctx, c.event); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if len(rec.asked) != 1 || rec.asked[0] != "fl-1" || len(rec.notes) != len(c.want) {
			t.Fatalf("%s: asked %v, notes %+v", c.name, rec.asked, rec.notes)
		}
		for i := range c.want {
			if rec.notes[i] != c.want[i] {
				t.Errorf("%s: note %d = %+v, want %+v", c.name, i, rec.notes[i], c.want[i])
			}
		}
	}

	// The state cannot be read, or a note cannot be written: the event fails before the
	// enrichment is applied, and is delivered again.
	state := app.CaseSignalState{CVE: "CVE-1", Findings: 1}
	for name, rec := range map[string]*signalRecorder{
		"state":         {stateErr: errCaseDB},
		"exploit note":  {state: state, noteErr: errCaseDB},
		"severity note": {state: app.CaseSignalState{CVE: "CVE-1", Findings: 1, KnownExploited: true}, noteErr: errCaseDB},
	} {
		repo := newRepo()
		err := app.NewCoordinator(writeSvc(repo)).WithCaseSignals(rec).OnFaultlineEnriched(ctx,
			app.InboundFaultlineEnriched{FaultlineID: "fl-1", KEV: true, Score: high})
		if !errors.Is(err, errCaseDB) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
