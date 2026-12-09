package app_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/themis-project/themis/internal/knowledge/app"
	"github.com/themis-project/themis/internal/knowledge/domain"
)

// historyStore adds the history run's two writes to the worker's store in memory.
type historyStore struct {
	*ingestStore
	requeued []string
}

func (s *historyStore) ExtendIngestCheckpointBack(_ context.Context, _ string, walk app.IngestWalk, from time.Time) error {
	if err := s.fail("back"); err != nil {
		return err
	}
	cp := s.checkpoints[walk]
	if from.Before(cp.CoveredFrom) {
		cp.CoveredFrom = from
	}
	s.checkpoints[walk] = cp
	return nil
}

func (s *historyStore) RequeueForEnrichment(_ context.Context, source string) (int, error) {
	if err := s.fail("requeue"); err != nil {
		return 0, err
	}
	s.requeued = append(s.requeued, source)
	return 42, nil
}

// PSIRT-BACKFILL-1 + PSIRT-IDENTITY-BACKFILL-1: the run puts the CVE.org records back into the
// queue ONCE, then walks the publish walk back newest first, a bounded number of slices per run,
// moving the covered start back after every stored slice, and stops at the named day.
func TestPSIRTHistory_WalksBackToTheDayAndRequeuesOnce(t *testing.T) {
	now := day(10)
	st := &historyStore{ingestStore: newIngestStore()}
	st.checkpoints[app.WalkPublished] = app.IngestCheckpoint{Source: "nvd", Walk: app.WalkPublished, CoveredFrom: day(7), CoveredUpTo: now}
	src := &ingestSource{page: func(c pageCall, _ int) (app.WorldPage, error) {
		return app.WorldPage{Statements: []domain.SourceStatement{stmt(t, "CVE-2026-1", "2026-12-03T00:00:00Z")}, Total: 1, Next: 1}, nil
	}}
	ingest := app.NewPSIRTIngestService("nvd", src, st, &movingClock{now: now}, 30, 3).WithPause(noPause)
	// The named day is read as its midnight; two slices per run.
	h := app.NewPSIRTHistoryService(ingest, st, "cveorg", day(3).Add(15*time.Hour), 2)

	rep, err := h.RunOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if rep.IdentityRequeued != 42 || !rep.IdentityRequeuedAt.Equal(now) || fmt.Sprint(st.requeued) != "[cveorg]" {
		t.Fatalf("identity step = %+v, requeued %v", rep, st.requeued)
	}
	if rep.Slices != 2 || rep.Read != 2 || rep.Created != 2 || !rep.CoveredFrom.Equal(day(5)) || rep.Done || rep.DaysLeft != 2 || !rep.Target.Equal(day(3)) {
		t.Fatalf("first run = %+v", rep)
	}
	want := []pageCall{{app.WalkPublished, day(6), day(7), 0}, {app.WalkPublished, day(5), day(6), 0}}
	if fmt.Sprint(src.calls) != fmt.Sprint(want) {
		t.Fatalf("calls = %v\n want %v", src.calls, want)
	}
	for _, w := range st.writes {
		if w.KnownOnly {
			t.Error("the history walk takes every record in")
		}
	}

	// The second run does not requeue again and reaches the day.
	rep, err = h.RunOnce(context.Background())
	if err != nil || rep.IdentityRequeued != 0 || !rep.IdentityRequeuedAt.Equal(now) || len(st.requeued) != 1 ||
		!rep.Done || rep.DaysLeft != 0 || !rep.CoveredFrom.Equal(day(3)) || rep.Slices != 2 {
		t.Fatalf("second run = %+v, %v", rep, err)
	}
	// Done: a third run reads nothing.
	calls := len(src.calls)
	if rep, err := h.RunOnce(context.Background()); err != nil || !rep.Done || rep.Slices != 0 || len(src.calls) != calls {
		t.Fatalf("third run = %+v, %v", rep, err)
	}
	// The forward checkpoint was never moved back.
	if cp := st.checkpoints[app.WalkPublished]; !cp.CoveredUpTo.Equal(now) {
		t.Errorf("covered up to = %v", cp.CoveredUpTo)
	}
}

// A part day is one shorter slice; no identity source skips step 1; before the worker's first
// stored slice the run waits.
func TestPSIRTHistory_PartDayAndWaiting(t *testing.T) {
	now := day(10)
	st := &historyStore{ingestStore: newIngestStore()}
	src := &ingestSource{}
	ingest := app.NewPSIRTIngestService("nvd", src, st, &movingClock{now: now}, 30, 3).WithPause(noPause)
	h := app.NewPSIRTHistoryService(ingest, st, "", day(6), 0)
	if rep, err := h.RunOnce(context.Background()); err != nil || !rep.Waiting || len(src.calls) != 0 || len(st.requeued) != 0 {
		t.Fatalf("waiting = %+v, %v", rep, err)
	}
	st.checkpoints[app.WalkPublished] = app.IngestCheckpoint{Walk: app.WalkPublished, CoveredFrom: day(7).Add(6 * time.Hour), CoveredUpTo: now}
	rep, err := h.RunOnce(context.Background())
	want := []pageCall{{app.WalkPublished, day(6).Add(6 * time.Hour), day(7).Add(6 * time.Hour), 0}, {app.WalkPublished, day(6), day(6).Add(6 * time.Hour), 0}}
	if err != nil || !rep.Done || rep.Slices != 2 || fmt.Sprint(src.calls) != fmt.Sprint(want) {
		t.Fatalf("part day = %+v, %v, calls %v", rep, err, src.calls)
	}
}

// Every failure stops the run with the covered start where the last stored slice left it.
func TestPSIRTHistory_Failures(t *testing.T) {
	now := day(10)
	for _, op := range []string{"checkpoint:" + string(app.WalkIdentityRecheck), "requeue", "save:" + string(app.WalkIdentityRecheck),
		"checkpoint:" + string(app.WalkPublished), "apply", "back"} {
		st := &historyStore{ingestStore: newIngestStore()}
		st.checkpoints[app.WalkPublished] = app.IngestCheckpoint{Walk: app.WalkPublished, CoveredFrom: day(7), CoveredUpTo: now}
		st.failOn = op
		src := &ingestSource{page: func(pageCall, int) (app.WorldPage, error) { return app.WorldPage{}, nil }}
		ingest := app.NewPSIRTIngestService("nvd", src, st, &movingClock{now: now}, 30, 3).WithPause(noPause)
		if op == "apply" {
			src.page = func(pageCall, int) (app.WorldPage, error) {
				return app.WorldPage{Statements: []domain.SourceStatement{stmt(t, "CVE-2026-1", "2026-12-06T00:00:00Z")}, Total: 1, Next: 1}, nil
			}
		}
		rep, err := app.NewPSIRTHistoryService(ingest, st, "cveorg", day(5), 5).RunOnce(context.Background())
		if !errors.Is(err, errStore) {
			t.Errorf("%s: err = %v", op, err)
		}
		if cp := st.checkpoints[app.WalkPublished]; !cp.CoveredFrom.Equal(day(7)) || (op == "apply" || op == "back") && !rep.CoveredFrom.Equal(day(7)) {
			t.Errorf("%s: covered from = %v, report %v", op, cp.CoveredFrom, rep.CoveredFrom)
		}
	}
}
