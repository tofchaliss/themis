package app

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/themis-project/themis/internal/governance/domain"
)

// The rule that opens a PSIRT case without a person, and the keeping of a case in line with
// what happens to its CVE (EDR-PSIRT-02 D13, D14; step I5 part 2).
//
// A signal is written by the store IN THE SAME TRANSACTION as the Knowledge event that causes
// it: a new match, the known-exploited flag changing, the severity bucket changing. It is
// written only when somebody will read it: the CVE has a case, or the rule is on. So nothing
// that happened before the rule was switched on is ever looked at. This worker settles each
// signal off that transaction: an open case is brought in line, a closed case is reopened on a
// new exposure or shown the change, and a CVE with no case is put to the rule.

// CaseSystemActor is who a case's history names for what Themis did by itself.
const CaseSystemActor = "system:psirt-case"

// DefaultCaseSignalInterval is how often the worker looks for open signals, and
// DefaultCaseRefreshInterval how often it brings every open case in line with the sources.
const (
	DefaultCaseSignalInterval  = 30 * time.Second
	DefaultCaseRefreshInterval = time.Hour
)

// caseSignalBatch bounds one pass. caseSignalMaxAge is how long a signal that cannot be settled
// is tried before it is closed with the reason.
const (
	caseSignalBatch  = 500
	caseSignalMaxAge = 24 * time.Hour
)

// CaseSignalsDefaultLimit and CaseSignalsMaxLimit bound the signal read; CaseRuleHistoryLimit
// the settings read.
const (
	CaseSignalsDefaultLimit = 50
	CaseSignalsMaxLimit     = 500
	CaseRuleHistoryLimit    = 20
)

// CaseRuleStore keeps the settings of the rule. They are appended; the newest is in force.
type CaseRuleStore interface {
	// CaseRuleInForce is false when nobody has ever set the rule: it is then off.
	CaseRuleInForce(ctx context.Context) (domain.CaseRuleVersion, bool, error)
	// SaveCaseRule appends a setting and returns it with its version.
	SaveCaseRule(ctx context.Context, v domain.CaseRuleVersion) (domain.CaseRuleVersion, error)
	CaseRuleHistory(ctx context.Context, limit int) ([]domain.CaseRuleVersion, error)
}

// CaseSignalState is what the Findings of one Faultline say before an enrichment is applied.
type CaseSignalState struct {
	CVE            string
	Findings       int
	KnownExploited bool
	// BaseScore is the highest ORIGINAL score among them (never an owner-set one): the
	// enrichment changes the original, so the change is read against it.
	BaseScore int
}

// CaseSignalRecorder is what the event path writes. Both calls join the inbox transaction when
// one rides the context.
type CaseSignalRecorder interface {
	CaseSignalState(ctx context.Context, faultlineID string) (CaseSignalState, error)
	// NoteCaseSignal records the signal when the CVE has a case or the rule is on, and nothing
	// otherwise. The same signal still waiting is not recorded twice.
	NoteCaseSignal(ctx context.Context, sig domain.CaseSignal) error
}

// CaseSignalRecord is one signal with how it was settled.
type CaseSignalRecord struct {
	domain.CaseSignal
	Settled   bool
	SettledAt time.Time
	Outcome   string
	Reason    string
	CaseID    domain.CaseID
}

// CaseSignalStore is what the worker reads and writes.
type CaseSignalStore interface {
	PendingCaseSignals(ctx context.Context, limit int) ([]domain.CaseSignal, error)
	SettleCaseSignal(ctx context.Context, id int64, outcome, reason string, caseID domain.CaseID, at time.Time) error
	// CaseRuleFindings are the facts the rule reads about every Finding of one CVE.
	CaseRuleFindings(ctx context.Context, cve string) ([]domain.CaseRuleFinding, error)
	// CaseSignals lists the newest signals first; cve "" is every CVE.
	CaseSignals(ctx context.Context, cve string, limit int) ([]CaseSignalRecord, error)
}

// CaseRuleService reads and sets the rule.
type CaseRuleService struct {
	store   CaseRuleStore
	signals CaseSignalStore
	clock   Clock
}

// NewCaseRuleService wires the service.
func NewCaseRuleService(store CaseRuleStore, signals CaseSignalStore, clock Clock) *CaseRuleService {
	return &CaseRuleService{store: store, signals: signals, clock: clock}
}

// InForce returns the setting in force. Nobody having set it reads as version 0, off.
func (s *CaseRuleService) InForce(ctx context.Context) (domain.CaseRuleVersion, error) {
	v, _, err := s.store.CaseRuleInForce(ctx)
	return v, err
}

// History lists the settings, newest first.
func (s *CaseRuleService) History(ctx context.Context) ([]domain.CaseRuleVersion, error) {
	return s.store.CaseRuleHistory(ctx, CaseRuleHistoryLimit)
}

// Set appends a setting, which is in force from that moment.
func (s *CaseRuleService) Set(ctx context.Context, rule domain.CaseRule, note, actor string) (domain.CaseRuleVersion, error) {
	v, err := domain.NewCaseRuleVersion(rule, actor, note, s.clock.Now())
	if err != nil {
		return domain.CaseRuleVersion{}, err
	}
	return s.store.SaveCaseRule(ctx, v)
}

// Signals lists what happened to the CVEs the rule or a case looked at, and what came of it.
func (s *CaseRuleService) Signals(ctx context.Context, cve string, limit int) ([]CaseSignalRecord, error) {
	key := ""
	if strings.TrimSpace(cve) != "" {
		issue, err := domain.CVEIssue(cve)
		if err != nil {
			return nil, err
		}
		key = issue.Key
	}
	switch {
	case limit <= 0:
		limit = CaseSignalsDefaultLimit
	case limit > CaseSignalsMaxLimit:
		limit = CaseSignalsMaxLimit
	}
	return s.signals.CaseSignals(ctx, key, limit)
}

// OpenByRule opens the case of a CVE on the rule's verdict, with no owner: a person takes it.
// The case records the rule's version, the trigger, the value and where it was read from.
func (s *CaseService) OpenByRule(ctx context.Context, cve string, rule domain.CaseRuleVersion, v domain.CaseRuleVerdict) (domain.Case, error) {
	issue, err := domain.CVEIssue(cve)
	if err != nil {
		return domain.Case{}, err
	}
	issueID, _, err := s.issueOf(ctx, issue.Key)
	if err != nil {
		return domain.Case{}, err
	}
	seen, _, err := s.readCase(ctx, issue.Key, issueID)
	if err != nil {
		return domain.Case{}, err
	}
	opening := domain.CaseOpening{
		How: domain.OpenedByRule, By: CaseSystemActor, At: s.clock.Now(),
		Rule: rule.Name(), Trigger: v.Trigger, Value: v.Value, ReadFrom: v.ReadFrom,
	}
	c, err := domain.OpenCase(domain.CaseID(s.ids.NewID()), issue, opening, "", seen)
	if err != nil {
		return domain.Case{}, err
	}
	c.IssueID = issueID
	if err := s.found(ctx, &c); err != nil {
		return domain.Case{}, err
	}
	return s.save(ctx, c, CaseSystemActor)
}

// Sync brings an open case in line with the sources, and with show != nil shows that signal on
// it first. It stores the case only when something changed, so a pass that finds nothing new
// leaves the case's version alone.
func (s *CaseService) Sync(ctx context.Context, id domain.CaseID, show *domain.CaseSignal) (bool, error) {
	c, err := s.Get(ctx, id)
	if err != nil {
		return false, err
	}
	if c.State == domain.CaseClosed {
		return false, domain.ErrCaseClosed
	}
	now := s.clock.Now()
	changed := false
	if show != nil {
		if err := c.NoteSignal(*show, CaseSystemActor, now); err != nil {
			return false, err
		}
		changed = true
	}
	seen, _, err := s.readCase(ctx, c.FoundingCVE(), c.IssueID)
	if err != nil {
		return false, err
	}
	moved, err := c.Observe(seen, CaseSystemActor, now)
	if err != nil {
		return false, err
	}
	if !changed && !moved {
		return false, nil
	}
	_, err = s.store.SaveCase(ctx, c)
	return err == nil, err
}

// ReopenOnExposure reopens a closed case when the sources hold an engine match the case does
// not: the new exposure of D14. It reports false, and changes nothing, when there is none.
func (s *CaseService) ReopenOnExposure(ctx context.Context, id domain.CaseID) (bool, error) {
	c, err := s.Get(ctx, id)
	if err != nil {
		return false, err
	}
	if c.State != domain.CaseClosed {
		return false, domain.ErrCaseOpen
	}
	seen, _, err := s.readCase(ctx, c.FoundingCVE(), c.IssueID)
	if err != nil {
		return false, err
	}
	match, isNew := c.NewMatch(seen)
	if !isNew {
		return false, nil
	}
	now := s.clock.Now()
	reason := "new exposure: release " + match.ReleaseID + ", component " + match.ComponentKey
	err = c.ReopenFor(domain.ReopenNewExposure, reason, CaseSystemActor, now)
	if err == nil {
		_, err = c.Observe(seen, CaseSystemActor, now)
	}
	if err != nil {
		return false, err
	}
	_, err = s.store.SaveCase(ctx, c)
	return err == nil, err
}

// ShowOnClosed shows a signal on a closed case, which stays closed (D13: a later change never
// closes or downgrades a case, it is shown on it).
func (s *CaseService) ShowOnClosed(ctx context.Context, id domain.CaseID, sig domain.CaseSignal) error {
	_, err := s.change(ctx, id, func(c *domain.Case) error {
		if c.State != domain.CaseClosed {
			return domain.ErrCaseOpen
		}
		return c.NoteSignal(sig, CaseSystemActor, s.clock.Now())
	})
	return err
}

// CaseSignalLog is how the worker says what it could not do. The app ring does not log.
type CaseSignalLog interface {
	Error(msg, cve string, err error)
}

// CaseSignalWorker settles the recorded signals and keeps the open cases in line.
type CaseSignalWorker struct {
	store CaseSignalStore
	rules CaseRuleStore
	cases *CaseService
	clock Clock
	log   CaseSignalLog
	// waiting holds the open signals whose failure was already reported, so one that cannot
	// be settled is said once and not on every pass. Process-local.
	waiting map[int64]struct{}
}

// NewCaseSignalWorker wires the worker. log may be nil.
func NewCaseSignalWorker(store CaseSignalStore, rules CaseRuleStore, cases *CaseService, clock Clock, log CaseSignalLog) *CaseSignalWorker {
	return &CaseSignalWorker{store: store, rules: rules, cases: cases, clock: clock, log: log, waiting: map[int64]struct{}{}}
}

// RunEvery settles signals on one cadence and refreshes the open cases on another, until ctx
// is cancelled. refreshEvery 0 or less leaves the periodic refresh out: a case then moves on a
// signal, or when a person asks.
func (w *CaseSignalWorker) RunEvery(ctx context.Context, every, refreshEvery time.Duration) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	var refresh <-chan time.Time
	if refreshEvery > 0 {
		rt := time.NewTicker(refreshEvery)
		defer rt.Stop()
		refresh = rt.C
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			w.Tick(ctx)
		case <-refresh:
			w.RefreshOpen(ctx)
		}
	}
}

// Tick performs one pass and reports how many signals it settled. A signal that cannot be
// settled now stays open for the next pass, and does not hold back the others.
func (w *CaseSignalWorker) Tick(ctx context.Context) (settled int) {
	pending, err := w.store.PendingCaseSignals(ctx, caseSignalBatch)
	if err != nil {
		w.report("case signals could not be listed", "", err)
		return 0
	}
	for _, sig := range pending {
		if ctx.Err() != nil {
			return settled
		}
		now := w.clock.Now().UTC()
		outcome, reason, caseID, err := w.settle(ctx, sig)
		if err != nil {
			if now.Sub(sig.NotedAt) < caseSignalMaxAge {
				if _, said := w.waiting[sig.ID]; !said {
					w.waiting[sig.ID] = struct{}{}
					w.report("case signal not settled yet; it stays open and is tried again", sig.CVE, err)
				}
				continue
			}
			w.report("case signal closed unsettled after the wait limit", sig.CVE, err)
			outcome, reason, caseID = domain.CaseSignalNone, "gave up: "+err.Error(), ""
		}
		if err := w.store.SettleCaseSignal(ctx, sig.ID, outcome, reason, caseID, now); err != nil {
			w.report("case signal could not be closed", sig.CVE, err)
			continue
		}
		delete(w.waiting, sig.ID)
		settled++
	}
	return settled
}

// settle decides what one signal means: for an open case, a closed case, or no case.
func (w *CaseSignalWorker) settle(ctx context.Context, sig domain.CaseSignal) (outcome, reason string, caseID domain.CaseID, err error) {
	issue, err := domain.CVEIssue(sig.CVE)
	if err != nil {
		return domain.CaseSignalNone, "not a CVE id", "", nil
	}
	c, found, err := w.cases.store.CaseByIssue(ctx, issue)
	if err != nil {
		return "", "", "", err
	}
	// A change is shown on the case; a new match is seen in its exposures.
	var show *domain.CaseSignal
	if sig.Kind != domain.CaseSignalMatch {
		show = &sig
	}
	switch {
	case found && c.State != domain.CaseClosed:
		if _, err := w.cases.Sync(ctx, c.ID, show); err != nil {
			return "", "", "", err
		}
		return domain.CaseSignalRefreshed, "", c.ID, nil
	case found && show != nil:
		if err := w.cases.ShowOnClosed(ctx, c.ID, sig); err != nil {
			return "", "", "", err
		}
		return domain.CaseSignalNoted, "the case is closed: the change is shown on it", c.ID, nil
	case found && c.Closure.Reason == domain.ClosureDuplicate:
		return domain.CaseSignalNone, "the case is closed as a duplicate", c.ID, nil
	case found:
		reopened, err := w.cases.ReopenOnExposure(ctx, c.ID)
		if err != nil {
			return "", "", "", err
		}
		if !reopened {
			return domain.CaseSignalNone, "the closed case holds this match already", c.ID, nil
		}
		return domain.CaseSignalReopened, "a new exposure", c.ID, nil
	}
	rule, _, err := w.rules.CaseRuleInForce(ctx)
	if err != nil {
		return "", "", "", err
	}
	findings, err := w.store.CaseRuleFindings(ctx, issue.Key)
	if err != nil {
		return "", "", "", err
	}
	verdict := domain.JudgeCaseRule(rule.Rule, sig, findings)
	if !verdict.Open {
		return domain.CaseSignalNone, verdict.Reason, "", nil
	}
	opened, err := w.cases.OpenByRule(ctx, issue.Key, rule, verdict)
	if err != nil {
		return "", "", "", err
	}
	return domain.CaseSignalOpened, verdict.Trigger + ": " + verdict.Value, opened.ID, nil
}

// RefreshOpen brings every open case in line with the sources and reports how many changed.
// It is what moves a candidate exposure, which no Governance event announces.
func (w *CaseSignalWorker) RefreshOpen(ctx context.Context) (changed int) {
	cases, err := w.cases.store.ListCases(ctx, "", "")
	if err != nil {
		w.report("the open cases could not be listed", "", err)
		return 0
	}
	for _, c := range cases {
		if ctx.Err() != nil {
			return changed
		}
		if c.State == domain.CaseClosed {
			continue
		}
		moved, err := w.cases.Sync(ctx, c.ID, nil)
		if err != nil {
			w.report("an open case could not be refreshed", c.Issue.Key, err)
			continue
		}
		if moved {
			changed++
		}
	}
	return changed
}

func (w *CaseSignalWorker) report(msg, cve string, err error) {
	if w.log != nil {
		w.log.Error(msg, cve, err)
	}
}

// noteEnrichment records what an enrichment changes for the CVE's cases and for the rule: the
// known-exploited flag, and the severity bucket of the original score. It reads the Findings
// BEFORE the enrichment is applied, so a redelivered event after a failure still sees the old
// state or has already recorded the change.
func noteEnrichment(ctx context.Context, rec CaseSignalRecorder, e InboundFaultlineEnriched) error {
	state, err := rec.CaseSignalState(ctx, e.FaultlineID)
	if err != nil {
		return err
	}
	if state.Findings == 0 {
		return nil // nothing matched this card here: no case and no rule can care
	}
	cve := state.CVE
	if cve == "" {
		cve = e.CVE
	}
	if e.KEV != state.KnownExploited {
		if err := rec.NoteCaseSignal(ctx, domain.CaseSignal{
			CVE: cve, Kind: domain.CaseSignalKnownExploited,
			From: strconv.FormatBool(state.KnownExploited), To: strconv.FormatBool(e.KEV),
		}); err != nil {
			return err
		}
	}
	// A payload with no score says nothing about the severity; it never reads as a fall.
	before, after := domain.SLABucketOf(state.BaseScore), domain.SLABucketOf(e.Score)
	if e.Score > 0 && before != after {
		return rec.NoteCaseSignal(ctx, domain.CaseSignal{CVE: cve, Kind: domain.CaseSignalSeverity, From: before, To: after})
	}
	return nil
}
