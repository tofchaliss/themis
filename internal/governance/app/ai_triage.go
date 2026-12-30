package app

import (
	"context"
	"fmt"
	"time"

	"github.com/themis-project/themis/internal/governance/domain"
)

// The AI first look at a breached Finding (EDR-AITRIAGE-01). A worker reads the breach log the
// SLA sweep wrote, and for a Critical or High Finding nobody decided it asks the AI ONCE per SLA
// period, through the same use case a person's "Ask the AI" click runs. The answer is an
// ordinary AI proposal on Inferred evidence: no policy may accept it (EDR-TRUST-01 T4), it
// establishes no Position, and the SLA clock and the breach are untouched (D9). The sweep
// itself is unchanged, so EDR-REMEDIATION-01 S1 holds as written (D4).

// AI triage outcomes. Every (Finding, period) gets at most one (D6).
const (
	// AITriageProposed: the AI answered and its proposal is on the Finding.
	AITriageProposed = "proposed"
	// AITriageSkipped: the Finding was not asked, for the reason recorded (D5).
	AITriageSkipped = "skipped"
	// AITriageNoAnswer: the AI was asked and produced nothing usable, for the reason recorded.
	AITriageNoAnswer = "no_answer"
)

// Skip reasons (D5).
const (
	// AITriageSkipSystemProposal: a vendor statement or a rule already raised a proposal that
	// waits for a person. It rests on stronger evidence than an AI opinion.
	AITriageSkipSystemProposal = "system_proposal_open"
	// AITriageSkipAIProposal: an AI proposal was already raised in this SLA period.
	AITriageSkipAIProposal = "ai_proposal_exists"
)

// AI triage defaults.
const (
	// DefaultAITriageDailyLimit is the owner's starting limit (D7): asks per rolling 24 hours.
	DefaultAITriageDailyLimit = 50
	// DefaultAITriageInterval is how often the worker looks for a breached Finding to ask about.
	DefaultAITriageInterval = 15 * time.Minute
	// AITriageWindow is the period the daily limit counts over. Rolling, so a restart at any
	// hour neither loses nor doubles the day's count.
	AITriageWindow = 24 * time.Hour
	// aiTriageBatch bounds one read of the queue.
	aiTriageBatch = 20
	// aiTriageOutageStop ends a run after this many asks in a row met an AI outage: the AI is
	// down, and the rest of the queue would only wait on timeouts.
	aiTriageOutageStop = 3
	// aiTriageRetryAfter is how long a Finding whose ask met an outage is left alone, so one
	// Finding that always times out cannot hold the head of the queue.
	aiTriageRetryAfter = 6 * time.Hour
	// DefaultAITriageOutcomeLimit / MaxAITriageOutcomeLimit bound the outcome read.
	DefaultAITriageOutcomeLimit = 100
	MaxAITriageOutcomeLimit     = 1000
)

// AITriageCandidate is one breached Finding the worker may ask about.
type AITriageCandidate struct {
	FindingID   domain.FindingID
	PeriodStart time.Time
}

// AITriageOutcome is the one recorded result of the first look for a (Finding, period). When
// Outcome is `proposed`, ProposalID names the proposal the breach worker asked for: that row is
// the stored origin of the proposal (D10), and the proposal itself is unchanged.
type AITriageOutcome struct {
	FindingID   domain.FindingID
	ReleaseID   string
	CVE         string
	Bucket      string
	PeriodStart time.Time
	Outcome     string
	Reason      string
	Detail      string
	ProposalID  domain.ProposalID
	RecordedAt  time.Time
}

// AITriageStore is the persistence seam of the first look.
type AITriageStore interface {
	// RecordAITriageSkips records a `skipped` outcome for every waiting Finding that already
	// holds an open system proposal or an AI proposal of this period (D5), and reports how many.
	RecordAITriageSkips(ctx context.Context, now time.Time) (int, error)
	// AITriageCandidates returns waiting Findings to ask about: breached in their current
	// period, Critical or High, undecided, still in the queue, with no outcome on record;
	// Critical first, then the oldest due date (D7). `exclude` are Finding ids to leave out.
	AITriageCandidates(ctx context.Context, exclude []string, limit int) ([]AITriageCandidate, error)
	// RecordAITriageOutcome stores one outcome. A second one for the same (Finding, period) is
	// ignored: the first stands (D6).
	RecordAITriageOutcome(ctx context.Context, o AITriageOutcome) error
	// AITriageOutcomeCounts counts outcomes recorded at or after `since`, by outcome.
	AITriageOutcomeCounts(ctx context.Context, since time.Time) (map[string]int, error)
	// AITriageWaiting counts the Findings AITriageCandidates would return with no limit.
	AITriageWaiting(ctx context.Context) (int, error)
	// AITriageOutcomes lists outcomes recorded at or after `since`, newest first.
	AITriageOutcomes(ctx context.Context, since time.Time, limit int) ([]AITriageOutcome, error)
	AITriageMarks
}

// AITriageMarks reads the outcomes that mark a Finding as looked at by the AI (D10).
type AITriageMarks interface {
	// AITriageForRelease returns the newest outcome of each Finding of one Release.
	AITriageForRelease(ctx context.Context, releaseID string) (map[domain.FindingID]AITriageOutcome, error)
	// AITriageProposals returns the proposals of one Finding that the breach worker asked for.
	AITriageProposals(ctx context.Context, findingID domain.FindingID) ([]domain.ProposalID, error)
}

// AITriageOriginSLABreach is the origin of a proposal the breach worker asked for (D10).
const AITriageOriginSLABreach = "sla_breach"

// AITriageAsker is the one use case the worker runs per Finding. FindingService satisfies it.
type AITriageAsker interface {
	RecommendPositionExcept(ctx context.Context, findingID domain.FindingID, refused ...domain.Stance) (domain.ProposalID, bool, NoProposal, error)
}

// AITriageConfig is the worker's switch and limit (D7, D11).
type AITriageConfig struct {
	// Enabled is the one switch. Off, the worker reads nothing and writes nothing.
	Enabled bool
	// DailyLimit is the most asks per AITriageWindow. Zero or less reads the default.
	DailyLimit int
}

// AITriageRun is what one pass did.
type AITriageRun struct {
	Proposed int
	NoAnswer int
	Skipped  int
	// Outages counts asks that met an AI outage or failed; they recorded nothing (D6).
	Outages int
	// Stopped says why the pass ended early: the outage reason, or `daily_limit`. Empty when
	// the queue was emptied.
	Stopped string
}

// AITriageStatus is the read model behind GET /ai-triage.
type AITriageStatus struct {
	Enabled    bool
	DailyLimit int
	// AskedInWindow is how many asks the last AITriageWindow holds (proposed + no_answer).
	AskedInWindow int
	// Waiting is how many breached Findings still wait for their first look.
	Waiting int
	Since   time.Time
	// Counts is outcomes recorded since Since, by outcome.
	Counts   map[string]int
	Outcomes []AITriageOutcome
}

// AITriageStoppedDailyLimit is AITriageRun.Stopped when the window's limit is used up.
const AITriageStoppedDailyLimit = "daily_limit"

// AITriageService is the breach worker and its read.
type AITriageService struct {
	store AITriageStore
	asker AITriageAsker
	clock Clock
	cfg   AITriageConfig
	// retryAfter holds Findings whose ask met an outage, until when. In memory on purpose: a
	// restart forgets it and the Finding is simply tried again. Only RunOnce touches it, and
	// the worker runs one pass at a time.
	retryAfter map[domain.FindingID]time.Time
}

// NewAITriageService wires the worker. A non-positive limit reads the default.
func NewAITriageService(store AITriageStore, asker AITriageAsker, clock Clock, cfg AITriageConfig) *AITriageService {
	s := &AITriageService{store: store, asker: asker, clock: clock, retryAfter: map[domain.FindingID]time.Time{}}
	s.Configure(cfg)
	return s
}

// Configure sets the switch and the limit. It is for the composition root, which reads the
// node's settings after the service is wired and before the worker starts; it is not safe to
// call while a pass runs.
func (s *AITriageService) Configure(cfg AITriageConfig) {
	if cfg.DailyLimit <= 0 {
		cfg.DailyLimit = DefaultAITriageDailyLimit
	}
	s.cfg = cfg
}

// Enabled reports the switch.
func (s *AITriageService) Enabled() bool { return s.cfg.Enabled }

// aiTriageOutage classifies a no-proposal reason. An outage is not an outcome (D6): nothing is
// recorded and the Finding keeps its one try. `stop` marks the reasons that say the AI is not
// available to anyone right now, so the pass ends at once.
func aiTriageOutage(reason string) (outage, stop bool) {
	switch reason {
	case ReasonAIDisabled, "budget_exhausted", "unauthorized", "unknown_capability":
		return true, true
	case ReasonAIUnreachable, "provider_error":
		return true, false
	default:
		return false, false
	}
}

// RunOnce performs one pass: record the skips, then ask about waiting Findings one at a time
// until the queue is empty, the window's limit is used up, or the AI is down.
func (s *AITriageService) RunOnce(ctx context.Context) (AITriageRun, error) {
	var run AITriageRun
	if !s.cfg.Enabled {
		return run, nil
	}
	now := s.clock.Now()
	skipped, err := s.store.RecordAITriageSkips(ctx, now)
	if err != nil {
		return run, fmt.Errorf("record AI triage skips: %w", err)
	}
	run.Skipped = skipped
	counts, err := s.store.AITriageOutcomeCounts(ctx, now.Add(-AITriageWindow))
	if err != nil {
		return run, fmt.Errorf("count AI triage asks: %w", err)
	}
	remaining := s.cfg.DailyLimit - counts[AITriageProposed] - counts[AITriageNoAnswer]
	outagesInARow := 0
	for remaining > 0 {
		cands, err := s.store.AITriageCandidates(ctx, s.resting(now), min(remaining, aiTriageBatch))
		if err != nil {
			return run, fmt.Errorf("list AI triage candidates: %w", err)
		}
		if len(cands) == 0 {
			return run, nil
		}
		for _, c := range cands {
			if err := ctx.Err(); err != nil {
				return run, err
			}
			pid, produced, no, askErr := s.asker.RecommendPositionExcept(ctx, c.FindingID, domain.StanceAcceptedRisk)
			outage, stop := aiTriageOutage(no.Reason)
			switch {
			case askErr != nil || (!produced && outage):
				run.Outages++
				if stop {
					run.Stopped = no.Reason
					return run, nil
				}
				s.retryAfter[c.FindingID] = now.Add(aiTriageRetryAfter)
				if outagesInARow++; outagesInARow >= aiTriageOutageStop {
					run.Stopped = ReasonAIUnreachable
					return run, nil
				}
				continue
			case produced:
				run.Proposed++
				err = s.store.RecordAITriageOutcome(ctx, AITriageOutcome{
					FindingID: c.FindingID, PeriodStart: c.PeriodStart, Outcome: AITriageProposed,
					ProposalID: pid, RecordedAt: s.clock.Now(),
				})
			default:
				run.NoAnswer++
				err = s.store.RecordAITriageOutcome(ctx, AITriageOutcome{
					FindingID: c.FindingID, PeriodStart: c.PeriodStart, Outcome: AITriageNoAnswer,
					Reason: no.Reason, Detail: no.Detail, RecordedAt: s.clock.Now(),
				})
			}
			if err != nil {
				return run, fmt.Errorf("record AI triage outcome %s: %w", c.FindingID, err)
			}
			outagesInARow = 0
			remaining--
		}
	}
	run.Stopped = AITriageStoppedDailyLimit
	return run, nil
}

// resting returns the Findings still inside their retry pause, and forgets the ones past it.
func (s *AITriageService) resting(now time.Time) []string {
	out := make([]string, 0, len(s.retryAfter))
	for id, until := range s.retryAfter {
		if now.Before(until) {
			out = append(out, string(id))
			continue
		}
		delete(s.retryAfter, id)
	}
	return out
}

// RunEvery runs a pass on a cadence until ctx is cancelled. Off, it returns at once.
func (s *AITriageService) RunEvery(ctx context.Context, every time.Duration, report func(AITriageRun, error)) {
	if !s.cfg.Enabled {
		return
	}
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			run, err := s.RunOnce(ctx)
			if report != nil {
				report(run, err)
			}
		}
	}
}

// Status reads the switch, the window's use, the waiting count and the outcomes since `since`
// (zero reads the last AITriageWindow). It works with the switch off: what was recorded stays
// readable.
func (s *AITriageService) Status(ctx context.Context, since time.Time, limit int) (AITriageStatus, error) {
	now := s.clock.Now()
	windowStart := now.Add(-AITriageWindow)
	if since.IsZero() {
		since = windowStart
	}
	if limit <= 0 {
		limit = DefaultAITriageOutcomeLimit
	}
	limit = min(limit, MaxAITriageOutcomeLimit)
	st := AITriageStatus{Enabled: s.cfg.Enabled, DailyLimit: s.cfg.DailyLimit, Since: since}
	window, err := s.store.AITriageOutcomeCounts(ctx, windowStart)
	if err != nil {
		return st, fmt.Errorf("count AI triage asks: %w", err)
	}
	st.AskedInWindow = window[AITriageProposed] + window[AITriageNoAnswer]
	if st.Counts, err = s.store.AITriageOutcomeCounts(ctx, since); err != nil {
		return st, fmt.Errorf("count AI triage outcomes: %w", err)
	}
	if st.Waiting, err = s.store.AITriageWaiting(ctx); err != nil {
		return st, fmt.Errorf("count waiting AI triage: %w", err)
	}
	if st.Outcomes, err = s.store.AITriageOutcomes(ctx, since, limit); err != nil {
		return st, fmt.Errorf("list AI triage outcomes: %w", err)
	}
	return st, nil
}

// ProposalOrigins says which proposals of a Finding the breach worker asked for (D10). It is
// best-effort for the caller: a Finding read never fails because this mark could not be read.
func (s *AITriageService) ProposalOrigins(ctx context.Context, findingID domain.FindingID) (map[domain.ProposalID]string, error) {
	ids, err := s.store.AITriageProposals(ctx, findingID)
	if err != nil {
		return nil, fmt.Errorf("read AI triage proposals: %w", err)
	}
	out := make(map[domain.ProposalID]string, len(ids))
	for _, id := range ids {
		out[id] = AITriageOriginSLABreach
	}
	return out, nil
}
