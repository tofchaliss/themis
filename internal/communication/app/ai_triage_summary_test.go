package app_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/themis-project/themis/internal/communication/app"
)

type fakeTriageDay struct {
	day   app.AITriageDay
	err   error
	since []time.Time
}

func (f *fakeTriageDay) AITriageSince(_ context.Context, since time.Time) (app.AITriageDay, error) {
	f.since = append(f.since, since)
	return f.day, f.err
}

// One mail a day to the operations audience, keyed on the day; a quiet day sends none.
func TestAITriageSummary_DailyMail(t *testing.T) {
	ctx := context.Background()
	ist := time.FixedZone("IST", 5*3600+1800)
	clock := &psirtClock{now: time.Date(2026, 10, 3, 8, 5, 0, 0, ist)}
	intents := newIntentStore()
	svc := intentSvc(intents, app.DeliveryIntentConfig{EvaluationAudience: "security", PSIRTAudience: "psirt"})
	reader := &fakeTriageDay{}
	s := app.NewAITriageSummary(reader, svc, clock, 8, 0, ist)

	// A quiet day: read once, nothing sent, the slot is done.
	if sent, err := s.Run(ctx); err != nil || sent || len(intents.created) != 0 || len(reader.since) != 1 {
		t.Fatalf("quiet day = %v %v, %d intents, %d reads", sent, err, len(intents.created), len(reader.since))
	}
	if !reader.since[0].Equal(time.Date(2026, 10, 2, 8, 0, 0, 0, ist)) {
		t.Fatalf("window start = %v", reader.since[0])
	}
	if _, err := s.Run(ctx); err != nil || len(reader.since) != 1 {
		t.Fatalf("same slot read again: %d reads, %v", len(reader.since), err)
	}

	// Next morning the worker did something, and its switch is off by now.
	clock.now = time.Date(2026, 10, 4, 8, 1, 0, 0, ist)
	reader.day = app.AITriageDay{DailyLimit: 50, Waiting: 7, Proposed: 12, NoAnswer: 2, Skipped: 30}
	sent, err := s.Run(ctx)
	if err != nil || !sent || len(intents.created) != 1 {
		t.Fatalf("daily run = %v %v, %d intents", sent, err, len(intents.created))
	}
	mail := intents.created[0]
	snap := mail.Snapshot
	if mail.Type != app.IntentEmail || mail.Destination != "operations" || !mail.IsAITriageDailyNotification() ||
		mail.ReleaseID != "" || mail.FindingID != "" || mail.OriginEventID != "ai-triage-daily:2026-10-04" ||
		snap[app.SnapshotAITriageDay] != "2026-10-04" || snap[app.SnapshotAITriageProposed] != "12" ||
		snap[app.SnapshotAITriageNoAnswer] != "2" || snap[app.SnapshotAITriageSkipped] != "30" ||
		snap[app.SnapshotAITriageWaiting] != "7" || snap[app.SnapshotAITriageLimit] != "50" ||
		snap[app.SnapshotAITriageSwitchOff] != "true" ||
		snap[app.SnapshotAITriageFrom] != "2026-10-03T02:30:00Z" || snap[app.SnapshotAITriageTo] != "2026-10-04T02:30:00Z" {
		t.Fatalf("daily mail = %+v", mail)
	}

	// Before the day's mail time the slot is yesterday's; a worker that is on is not marked off.
	early := &psirtClock{now: time.Date(2026, 10, 5, 7, 0, 0, 0, time.UTC)}
	reader2 := &fakeTriageDay{day: app.AITriageDay{Enabled: true, Skipped: 1}}
	store2 := newIntentStore()
	s2 := app.NewAITriageSummary(reader2, intentSvc(store2, app.DeliveryIntentConfig{DeadLetterAudience: "ops-team"}), early, 8, 0, nil)
	if sent, err := s2.Run(ctx); err != nil || !sent || store2.created[0].OriginEventID != "ai-triage-daily:2026-10-04" ||
		store2.created[0].Destination != "ops-team" || store2.created[0].Snapshot[app.SnapshotAITriageSwitchOff] != "" {
		t.Fatalf("early run = %v %v %+v", sent, err, store2.created)
	}
}

// A failed read or enqueue is tried again, but not before an hour has passed.
func TestAITriageSummary_Errors(t *testing.T) {
	ctx := context.Background()
	clock := &psirtClock{now: time.Date(2026, 10, 3, 8, 5, 0, 0, time.UTC)}
	intents := newIntentStore()
	reader := &fakeTriageDay{day: app.AITriageDay{Proposed: 1}, err: errors.New("governance down")}
	s := app.NewAITriageSummary(reader, intentSvc(intents, app.DeliveryIntentConfig{}), clock, 8, 0, nil)
	if _, err := s.Run(ctx); err == nil || !strings.Contains(err.Error(), "read AI first look record") {
		t.Fatalf("read error = %v", err)
	}
	reader.err = nil
	clock.now = clock.now.Add(10 * time.Minute)
	if sent, err := s.Run(ctx); err != nil || sent || len(reader.since) != 1 {
		t.Fatalf("retried inside the pause: %v %v %d", sent, err, len(reader.since))
	}
	clock.now = clock.now.Add(time.Hour)
	intents.err = errors.New("insert failed")
	if _, err := s.Run(ctx); err == nil || !strings.Contains(err.Error(), "enqueue AI first look mail 2026-10-03") {
		t.Fatalf("enqueue error = %v", err)
	}
	intents.err = nil
	clock.now = clock.now.Add(2 * time.Hour)
	if sent, err := s.Run(ctx); err != nil || !sent || len(intents.created) != 1 {
		t.Fatalf("retry = %v %v %d", sent, err, len(intents.created))
	}
	if _, err := intentSvc(newIntentStore(), app.DeliveryIntentConfig{}).EnqueueAITriageDailyMail(ctx, app.IntentLineage{}, " ", nil); !errors.Is(err, app.ErrNoSubject) {
		t.Fatalf("no key = %v", err)
	}
}

func TestAITriageSummary_RunEvery(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	clock := &psirtClock{now: time.Date(2026, 10, 3, 8, 5, 0, 0, time.UTC)}
	s := app.NewAITriageSummary(&fakeTriageDay{}, intentSvc(newIntentStore(), app.DeliveryIntentConfig{}), clock, 8, 0, nil)
	seen := make(chan struct{}, 1)
	done := make(chan struct{})
	go func() {
		s.RunEvery(ctx, time.Millisecond, func(bool, error) {
			select {
			case seen <- struct{}{}:
			default:
			}
		})
		close(done)
	}()
	<-seen
	cancel()
	<-done
	// A nil report is allowed.
	ctx2, cancel2 := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel2()
	s.RunEvery(ctx2, time.Millisecond, nil)
}
