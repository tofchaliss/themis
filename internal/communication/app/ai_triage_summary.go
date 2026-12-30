package app

import (
	"context"
	"fmt"
	"strconv"
	"time"
)

// The daily summary of the AI first look (EDR-AITRIAGE-01 D9, step T3). Governance's worker asks
// the AI about Critical and High Findings that breached their SLA undecided; this tells the
// operations audience, once a day, how many it asked and what came back. It is one mail for the
// day and never a mail per Finding, and a day on which the worker did nothing sends none.

// notificationAITriageDaily marks the daily AI first look mail.
const notificationAITriageDaily = "ai_triage_daily"

// Snapshot keys of the daily AI first look mail.
const (
	SnapshotAITriageDay       = "ai_triage_day"        // the slot's date in the mail's zone, 2006-01-02
	SnapshotAITriageFrom      = "ai_triage_from"       // RFC 3339, the window's start
	SnapshotAITriageTo        = "ai_triage_to"         // RFC 3339, the window's end
	SnapshotAITriageProposed  = "ai_triage_proposed"   // AI proposals stored, waiting for a person
	SnapshotAITriageNoAnswer  = "ai_triage_no_answer"  // asked, the AI gave no usable answer
	SnapshotAITriageSkipped   = "ai_triage_skipped"    // not asked: a proposal already waits
	SnapshotAITriageWaiting   = "ai_triage_waiting"    // breached Findings still waiting for a look
	SnapshotAITriageLimit     = "ai_triage_limit"      // most asks per 24 hours
	SnapshotAITriageSwitchOff = "ai_triage_switch_off" // "true" when the worker is off now
)

// aiTriageRetryPause is the shortest time between two tries of one day's read after a failure,
// so a Governance outage is one log line an hour and not one every tick.
const aiTriageRetryPause = time.Hour

// IsAITriageDailyNotification reports whether this mail is the daily AI first look mail.
func (i Intent) IsAITriageDailyNotification() bool {
	return i.Snapshot[snapshotKeyNotification] == notificationAITriageDaily
}

// AITriageDay is what Governance recorded about the AI first look since a point in time.
type AITriageDay struct {
	Enabled    bool
	DailyLimit int
	Waiting    int
	Proposed   int
	NoAnswer   int
	Skipped    int
}

// AITriageDayReader reads Governance's record of the AI first look (GET /ai-triage).
type AITriageDayReader interface {
	AITriageSince(ctx context.Context, since time.Time) (AITriageDay, error)
}

// AITriageSummary sends the daily AI first look mail.
type AITriageSummary struct {
	reader  AITriageDayReader
	intents *DeliveryIntentService
	clock   Clock
	at      int // minutes after midnight
	loc     *time.Location
	done    time.Time // the slot already handled
	tried   time.Time // the last failed try
}

// NewAITriageSummary wires the mail for hour:minute in loc. A nil loc means UTC.
func NewAITriageSummary(reader AITriageDayReader, intents *DeliveryIntentService, clock Clock, hour, minute int, loc *time.Location) *AITriageSummary {
	if loc == nil {
		loc = time.UTC
	}
	return &AITriageSummary{reader: reader, intents: intents, clock: clock, at: hour*60 + minute, loc: loc}
}

// slot is the latest mail time at or before now.
func (s *AITriageSummary) slot(now time.Time) time.Time {
	local := now.In(s.loc)
	slot := time.Date(local.Year(), local.Month(), local.Day(), s.at/60, s.at%60, 0, 0, s.loc)
	if slot.After(local) {
		slot = slot.AddDate(0, 0, -1)
	}
	return slot
}

// Run sends the mail of the latest slot once and reports whether it recorded one. The mail is
// keyed on the day, so a restart, or a second node, cannot send it twice. A day with no ask and
// no skip sends nothing. A failed read is tried again after a pause.
func (s *AITriageSummary) Run(ctx context.Context) (bool, error) {
	now := s.clock.Now()
	slot := s.slot(now)
	if slot.Equal(s.done) || (!s.tried.IsZero() && now.Sub(s.tried) < aiTriageRetryPause) {
		return false, nil
	}
	from := slot.AddDate(0, 0, -1)
	day, err := s.reader.AITriageSince(ctx, from)
	if err != nil {
		s.tried = now
		return false, fmt.Errorf("read AI first look record: %w", err)
	}
	sent := false
	if day.Proposed+day.NoAnswer+day.Skipped > 0 {
		label := slot.Format("2006-01-02")
		origin := "ai-triage-daily:" + label
		snap := map[string]string{
			SnapshotAITriageDay:      label,
			SnapshotAITriageFrom:     from.UTC().Format(time.RFC3339),
			SnapshotAITriageTo:       slot.UTC().Format(time.RFC3339),
			SnapshotAITriageProposed: strconv.Itoa(day.Proposed),
			SnapshotAITriageNoAnswer: strconv.Itoa(day.NoAnswer),
			SnapshotAITriageSkipped:  strconv.Itoa(day.Skipped),
			SnapshotAITriageWaiting:  strconv.Itoa(day.Waiting),
			SnapshotAITriageLimit:    strconv.Itoa(day.DailyLimit),
		}
		if !day.Enabled {
			snap[SnapshotAITriageSwitchOff] = "true"
		}
		lineage := IntentLineage{SourceContext: "governance", EventType: "governance.ai_triage_daily", EventID: origin, EventTime: slot}
		if _, err := s.intents.EnqueueAITriageDailyMail(ctx, lineage, origin, snap); err != nil {
			s.tried = now
			return false, fmt.Errorf("enqueue AI first look mail %s: %w", label, err)
		}
		sent = true
	}
	s.done, s.tried = slot, time.Time{}
	return sent, nil
}

// RunEvery runs the summary on a ticker until ctx is done; report sees every pass.
func (s *AITriageSummary) RunEvery(ctx context.Context, every time.Duration, report func(bool, error)) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			sent, err := s.Run(ctx)
			if report != nil {
				report(sent, err)
			}
		}
	}
}
