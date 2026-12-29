package app

import (
	"context"
	"fmt"
	"math"
	"sort"
	"sync"
	"time"
)

// The AI health report (AI-MON-1): speed, failures, declines and tokens per prompt version from
// the invocation log, and what people decided on the answers. The decisions are Governance's
// truth, so they are read from it per Finding, never copied here.

const (
	maxDecisionFindings  = 200              // Findings one report asks Governance about, newest first
	decisionReaders      = 8                // reads in flight at once
	decisionReadDeadline = 10 * time.Second // for all of them: a dead Governance must not hang the page
	// Governance records a proposal within seconds of the answer; the clocks may differ slightly.
	answerBeforeProposal = time.Minute
	answerAfterProposal  = 10 * time.Second
)

// Defaults of the two limits, from the monitoring plan.
const (
	DefaultMaxP95Seconds   = 30
	DefaultMaxErrorPercent = 2
)

// AICallGroup is the calls of one capability, prompt version and model. A nil measurement means
// no call in the group carried it.
type AICallGroup struct {
	Capability, PromptVersion, Model        string
	Calls, Answered, Declined, Failed, Cut  int
	TypicalSeconds, P95Seconds, AverageToks *float64
	LastUsed                                time.Time
}

// AICallTotals is every call of the period together.
type AICallTotals struct {
	Calls, Failed, Cut, BudgetRefused int
	RecommendP95Seconds               *float64
}

// AIAnswer is one stance the AI gave about one Finding.
type AIAnswer struct {
	FindingID, Stance, PromptVersion string
	Confidence                       float64
	At                               time.Time
}

// AIProposal is one AI proposal as Governance holds it.
type AIProposal struct {
	Stance, Status string
	RaisedAt       time.Time
}

// MonitoringLog reads the invocation log.
type MonitoringLog interface {
	CallGroups(ctx context.Context, since time.Time) ([]AICallGroup, error)
	CallTotals(ctx context.Context, since time.Time) (AICallTotals, error)
	Answers(ctx context.Context, since time.Time) ([]AIAnswer, error) // newest first
}

// AIProposalReader reads the AI proposals of one Finding. A Finding that is gone has none.
type AIProposalReader interface {
	AIProposals(ctx context.Context, findingID string) ([]AIProposal, error)
}

// AIDecisionGroup is what people decided on one prompt version's proposals.
type AIDecisionGroup struct {
	PromptVersion                          string
	Proposed, Accepted, Rejected, Waiting  int
	ConfidenceAccepted, ConfidenceRejected *float64
}

// AIWarning is one limit that was passed: a closed code, and the sentence for a person.
type AIWarning struct{ Code, Message string }

// Warning codes.
const (
	WarnCut      = "cut"
	WarnFailures = "failures"
	WarnSlow     = "slow"
	WarnBudget   = "budget"
)

// MonitoringReport is the AI health page's whole content.
type MonitoringReport struct {
	Days            int
	MaxP95Seconds   int
	MaxErrorPercent int
	Totals          AICallTotals
	Groups          []AICallGroup
	Decisions       []AIDecisionGroup
	// FindingsUnread is how many Findings' decisions are missing from Decisions, because
	// Governance did not answer or the report's ceiling was reached. Never silent.
	FindingsUnread int
	Warnings       []AIWarning
}

// MonitoringService builds the report.
type MonitoringService struct {
	log             MonitoringLog
	proposals       AIProposalReader
	maxP95Seconds   int
	maxErrorPercent int
	now             func() time.Time
}

// NewMonitoringService builds the service; a limit of 0 takes its default.
func NewMonitoringService(log MonitoringLog, proposals AIProposalReader, maxP95Seconds, maxErrorPercent int) *MonitoringService {
	if maxP95Seconds <= 0 {
		maxP95Seconds = DefaultMaxP95Seconds
	}
	if maxErrorPercent <= 0 {
		maxErrorPercent = DefaultMaxErrorPercent
	}
	return &MonitoringService{log: log, proposals: proposals, maxP95Seconds: maxP95Seconds, maxErrorPercent: maxErrorPercent, now: time.Now}
}

// Report covers the last days days.
func (s *MonitoringService) Report(ctx context.Context, days int) (MonitoringReport, error) {
	since := s.now().AddDate(0, 0, -days)
	totals, err := s.log.CallTotals(ctx, since)
	if err != nil {
		return MonitoringReport{}, err
	}
	groups, err := s.log.CallGroups(ctx, since)
	if err != nil {
		return MonitoringReport{}, err
	}
	answers, err := s.log.Answers(ctx, since)
	if err != nil {
		return MonitoringReport{}, err
	}
	decisions, unread := s.decisions(ctx, answers, since)
	return MonitoringReport{
		Days: days, MaxP95Seconds: s.maxP95Seconds, MaxErrorPercent: s.maxErrorPercent,
		Totals: totals, Groups: groups, Decisions: decisions, FindingsUnread: unread,
		Warnings: s.warnings(totals),
	}, nil
}

func (s *MonitoringService) warnings(t AICallTotals) []AIWarning {
	var out []AIWarning
	if t.Cut > 0 {
		out = append(out, AIWarning{WarnCut, fmt.Sprintf(
			"%d question(s) were cut by the model server, and those answers were refused. Give the model a larger context (num_ctx).", t.Cut)})
	}
	if t.Failed*100 > t.Calls*s.maxErrorPercent {
		out = append(out, AIWarning{WarnFailures, fmt.Sprintf(
			"%d of %d calls failed (limit %d%%).", t.Failed, t.Calls, s.maxErrorPercent)})
	}
	if p := t.RecommendP95Seconds; p != nil && *p > float64(s.maxP95Seconds) {
		out = append(out, AIWarning{WarnSlow, fmt.Sprintf(
			"Recommendations are slow: 95 of 100 finish within %.0f s (limit %d s).", math.Ceil(*p), s.maxP95Seconds)})
	}
	if t.BudgetRefused > 0 {
		out = append(out, AIWarning{WarnBudget, fmt.Sprintf(
			"%d call(s) were refused because the token budget was used up.", t.BudgetRefused)})
	}
	return out
}

// decisions joins the answers to Governance's proposals by Finding, stance and time.
func (s *MonitoringService) decisions(ctx context.Context, answers []AIAnswer, since time.Time) ([]AIDecisionGroup, int) {
	byFinding := map[string][]AIAnswer{}
	var findings []string
	for _, a := range answers {
		if _, seen := byFinding[a.FindingID]; !seen {
			findings = append(findings, a.FindingID)
		}
		byFinding[a.FindingID] = append(byFinding[a.FindingID], a)
	}
	unread := 0
	if len(findings) > maxDecisionFindings {
		unread = len(findings) - maxDecisionFindings
		findings = findings[:maxDecisionFindings]
	}

	ctx, cancel := context.WithTimeout(ctx, decisionReadDeadline)
	defer cancel()
	proposals := make([][]AIProposal, len(findings))
	errs := make([]error, len(findings))
	slots := make(chan struct{}, decisionReaders)
	var wg sync.WaitGroup
	for i, id := range findings {
		wg.Add(1)
		slots <- struct{}{}
		go func() {
			defer func() { <-slots; wg.Done() }()
			proposals[i], errs[i] = s.proposals.AIProposals(ctx, id)
		}()
	}
	wg.Wait()

	tallies := map[string]*decisionTally{}
	for i, id := range findings {
		if errs[i] != nil {
			unread++
			continue
		}
		for _, p := range proposals[i] {
			a, ok := answerBehind(p, byFinding[id])
			if !ok || p.RaisedAt.Before(since) {
				continue
			}
			t := tallies[a.PromptVersion]
			if t == nil {
				t = &decisionTally{}
				tallies[a.PromptVersion] = t
			}
			t.add(p.Status, a.Confidence)
		}
	}
	out := make([]AIDecisionGroup, 0, len(tallies))
	for version, t := range tallies {
		g := t.group
		g.PromptVersion = version
		g.ConfidenceAccepted = mean(t.sumAccepted, g.Accepted)
		g.ConfidenceRejected = mean(t.sumRejected, g.Rejected)
		out = append(out, g)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Proposed != out[j].Proposed {
			return out[i].Proposed > out[j].Proposed
		}
		return out[i].PromptVersion < out[j].PromptVersion
	})
	return out, unread
}

type decisionTally struct {
	group                    AIDecisionGroup
	sumAccepted, sumRejected float64
}

func (t *decisionTally) add(status string, confidence float64) {
	t.group.Proposed++
	switch status {
	case "accepted":
		t.group.Accepted++
		t.sumAccepted += confidence
	case "rejected":
		t.group.Rejected++
		t.sumRejected += confidence
	default:
		t.group.Waiting++
	}
}

// answerBehind finds the answer a proposal came from. Answers are newest first, so the first
// match is the closest one before it.
func answerBehind(p AIProposal, answers []AIAnswer) (AIAnswer, bool) {
	for _, a := range answers {
		if a.Stance == p.Stance && !a.At.Before(p.RaisedAt.Add(-answerBeforeProposal)) && !a.At.After(p.RaisedAt.Add(answerAfterProposal)) {
			return a, true
		}
	}
	return AIAnswer{}, false
}

func mean(sum float64, n int) *float64 {
	if n == 0 {
		return nil
	}
	m := sum / float64(n)
	return &m
}
