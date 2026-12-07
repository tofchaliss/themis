package app_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/themis-project/themis/internal/knowledge/app"
	"github.com/themis-project/themis/internal/knowledge/domain"
)

// ingestStore is the worker's store in memory. It keeps what the worker saved and can be told
// to fail one call.
type ingestStore struct {
	checkpoints map[app.IngestWalk]app.IngestCheckpoint
	health      *app.IngestHealth
	writes      []app.StatementWrite
	saves       []app.IngestCheckpoint
	failOn      string
}

func newIngestStore() *ingestStore {
	return &ingestStore{checkpoints: map[app.IngestWalk]app.IngestCheckpoint{}}
}

var errStore = errors.New("db down")

func (s *ingestStore) fail(op string) error {
	if s.failOn == op {
		return errStore
	}
	return nil
}

func (s *ingestStore) ApplyStatements(_ context.Context, writes []app.StatementWrite, _ time.Time) (app.ApplyCounts, error) {
	if err := s.fail("apply"); err != nil {
		return app.ApplyCounts{}, err
	}
	s.writes = append(s.writes, writes...)
	c := app.ApplyCounts{Revised: 1, Unchanged: 1, History: 1, Repeated: 1}
	for _, w := range writes {
		if w.KnownOnly {
			c.Skipped++
		} else {
			c.Created++
		}
	}
	return c, nil
}

func (s *ingestStore) IngestCheckpoint(_ context.Context, _ string, walk app.IngestWalk) (app.IngestCheckpoint, bool, error) {
	if err := s.fail("checkpoint:" + string(walk)); err != nil {
		return app.IngestCheckpoint{}, false, err
	}
	cp, ok := s.checkpoints[walk]
	return cp, ok, nil
}

func (s *ingestStore) SaveIngestCheckpoint(_ context.Context, cp app.IngestCheckpoint) error {
	if err := s.fail("save:" + string(cp.Walk)); err != nil {
		return err
	}
	s.checkpoints[cp.Walk] = cp
	s.saves = append(s.saves, cp)
	return nil
}

func (s *ingestStore) IngestHealth(context.Context, string) (app.IngestHealth, bool, error) {
	if err := s.fail("health"); err != nil {
		return app.IngestHealth{}, false, err
	}
	if s.health == nil {
		return app.IngestHealth{}, false, nil
	}
	return *s.health, true, nil
}

func (s *ingestStore) SaveIngestHealth(_ context.Context, h app.IngestHealth) error {
	if err := s.fail("save-health"); err != nil {
		return err
	}
	s.health = &h
	return nil
}

type pageCall struct {
	walk     app.IngestWalk
	from, to time.Time
	index    int
}

// ingestSource answers each page from a function and records what it was asked.
type ingestSource struct {
	calls []pageCall
	page  func(c pageCall, n int) (app.WorldPage, error)
}

func (s *ingestSource) Page(_ context.Context, walk app.IngestWalk, from, to time.Time, index int) (app.WorldPage, error) {
	c := pageCall{walk: walk, from: from, to: to, index: index}
	s.calls = append(s.calls, c)
	if s.page == nil {
		return app.WorldPage{}, nil
	}
	return s.page(c, len(s.calls))
}

func stmt(t *testing.T, id, published string) domain.SourceStatement {
	t.Helper()
	s, err := domain.NewSourceStatement(domain.SourceStatement{Source: "nvd", SourceID: id, CVEs: []string{id}, Published: domain.CanonicalTime(published)})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func noPause(context.Context, int) error { return nil }

func day(n int) time.Time { return time.Date(2026, 12, n, 0, 0, 0, 0, time.UTC) }

// The first run backfills by publish date in one-day slices, saves the modified walk's start
// BEFORE it reads anything, moves the publish checkpoint after every stored slice, and counts
// as a reconcile.
func TestPSIRTIngest_FirstRunBackfills(t *testing.T) {
	now := day(10)
	st, src := newIngestStore(), &ingestSource{}
	src.page = func(c pageCall, _ int) (app.WorldPage, error) {
		if len(st.saves) == 0 || st.saves[0].Walk != app.WalkModified {
			t.Errorf("the modified walk's start was not saved before the first read: %+v", st.saves)
		}
		return app.WorldPage{Statements: []domain.SourceStatement{stmt(t, "CVE-2026-1", "2026-12-08T00:00:00Z")}, Total: 1, Next: 1}, nil
	}
	svc := app.NewPSIRTIngestService("nvd", src, st, &movingClock{now: now}, 3, 2).WithPause(noPause)
	rep, err := svc.RunOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !rep.FirstBackfill || !rep.BackfilledFrom.Equal(day(7)) || !rep.Reconciled || rep.Slices != 3 || rep.Read != 3 || rep.Created != 3 {
		t.Fatalf("report = %+v", rep)
	}
	if rep.Revised != 3 || rep.Unchanged != 3 || rep.History != 3 || rep.Repeated != 3 || rep.Skipped != 0 {
		t.Errorf("counts were not added up: %+v", rep.ApplyCounts)
	}
	want := []pageCall{
		{app.WalkPublished, day(7), day(8), 0}, {app.WalkPublished, day(8), day(9), 0}, {app.WalkPublished, day(9), day(10), 0},
	}
	if fmt.Sprint(src.calls) != fmt.Sprint(want) {
		t.Fatalf("calls = %v\n want %v", src.calls, want)
	}
	pub, mod := st.checkpoints[app.WalkPublished], st.checkpoints[app.WalkModified]
	if !pub.CoveredFrom.Equal(day(7)) || !pub.CoveredUpTo.Equal(now) || !rep.PublishedUpTo.Equal(now) {
		t.Errorf("publish checkpoint = %+v", pub)
	}
	if !mod.CoveredFrom.Equal(now) || !mod.CoveredUpTo.Equal(now) || !rep.ChangesUpTo.Equal(now) {
		t.Errorf("modified checkpoint = %+v", mod)
	}
	if len(st.saves) != 4 { // the modified start, then one per stored publish slice
		t.Errorf("saves = %d, want 4", len(st.saves))
	}
	h := st.health
	if h == nil || h.Source != "nvd" || !h.LastSuccessAt.Equal(now) || !h.LastReconciledAt.Equal(now) || h.ConsecutiveFailures != 0 || h.LastError != "" {
		t.Fatalf("health = %+v", h)
	}
	for _, w := range st.writes {
		if w.KnownOnly {
			t.Error("the publish walk takes every record in")
		}
	}
}

// A later run starts each walk an hour before its checkpoint. The modified walk takes in a
// record published inside the covered range and only UPDATES one that is older or states no
// usable publish date: it is not a side door for a historical backfill (owner choice O6).
func TestPSIRTIngest_LaterRunWalksBothAndBoundsTheModifiedWalk(t *testing.T) {
	first := day(10)
	now := first.Add(12 * time.Hour)
	st := newIngestStore()
	st.checkpoints[app.WalkPublished] = app.IngestCheckpoint{Source: "nvd", Walk: app.WalkPublished, CoveredFrom: day(7), CoveredUpTo: first}
	st.checkpoints[app.WalkModified] = app.IngestCheckpoint{Source: "nvd", Walk: app.WalkModified, CoveredFrom: first, CoveredUpTo: first}
	st.health = &app.IngestHealth{Source: "nvd", LastReconciledAt: first, LastSuccessAt: first}
	src := &ingestSource{page: func(c pageCall, _ int) (app.WorldPage, error) {
		if c.walk == app.WalkPublished {
			return app.WorldPage{}, nil
		}
		return app.WorldPage{Total: 3, Next: 3, Statements: []domain.SourceStatement{
			stmt(t, "CVE-2026-1", "2026-12-08T00:00:00Z"), stmt(t, "CVE-2020-1", "2020-01-01T00:00:00Z"), stmt(t, "CVE-2026-2", "not a date"),
		}}, nil
	}}
	rep, err := app.NewPSIRTIngestService("nvd", src, st, &movingClock{now: now}, 0, 0).WithPause(noPause).RunOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []pageCall{{app.WalkPublished, first.Add(-time.Hour), now, 0}, {app.WalkModified, first, now, 0}}
	if fmt.Sprint(src.calls) != fmt.Sprint(want) {
		t.Fatalf("calls = %v\n want %v", src.calls, want)
	}
	if rep.FirstBackfill || rep.Reconciled || rep.Slices != 2 || rep.Created != 1 || rep.Skipped != 2 {
		t.Fatalf("report = %+v", rep)
	}
	known := map[string]bool{}
	for _, w := range st.writes {
		known[w.Statement.SourceID] = w.KnownOnly
	}
	if known["CVE-2026-1"] || !known["CVE-2020-1"] || !known["CVE-2026-2"] {
		t.Errorf("known-only flags = %v", known)
	}
	if !st.health.LastReconciledAt.Equal(first) || !st.health.LastSuccessAt.Equal(now) {
		t.Errorf("health = %+v", st.health)
	}
	if up := st.checkpoints[app.WalkModified].CoveredUpTo; !up.Equal(now) {
		t.Errorf("modified checkpoint = %v", up)
	}
}

// Once a day both walks go over the last few days again, never before their own start, and
// the checkpoint never moves backwards.
func TestPSIRTIngest_ReconcileWalksTheLookbackAgain(t *testing.T) {
	first := day(10)
	now := day(13)
	st := newIngestStore()
	st.checkpoints[app.WalkPublished] = app.IngestCheckpoint{Source: "nvd", Walk: app.WalkPublished, CoveredFrom: day(1), CoveredUpTo: now.Add(-time.Hour)}
	st.checkpoints[app.WalkModified] = app.IngestCheckpoint{Source: "nvd", Walk: app.WalkModified, CoveredFrom: day(12), CoveredUpTo: now.Add(-time.Hour)}
	st.health = &app.IngestHealth{Source: "nvd", LastReconciledAt: first}
	src := &ingestSource{}
	rep, err := app.NewPSIRTIngestService("nvd", src, st, &movingClock{now: now}, 30, 2).WithPause(noPause).RunOnce(context.Background())
	if err != nil || !rep.Reconciled {
		t.Fatalf("rep = %+v, %v", rep, err)
	}
	want := []pageCall{
		{app.WalkPublished, day(11), day(12), 0}, {app.WalkPublished, day(12), day(13), 0},
		{app.WalkModified, day(12), day(13), 0}, // the lookback is cut at the walk's own start
	}
	if fmt.Sprint(src.calls) != fmt.Sprint(want) {
		t.Fatalf("calls = %v\n want %v", src.calls, want)
	}
	if len(st.saves) != 2 || !st.saves[0].CoveredUpTo.Equal(now) || !st.saves[1].CoveredUpTo.Equal(now) {
		t.Errorf("a slice behind the checkpoint must not move it: %+v", st.saves)
	}
	if !st.health.LastReconciledAt.Equal(now) {
		t.Errorf("health = %+v", st.health)
	}
}

// A slice is paged until the source's own total is reached. A total that changes between two
// pages means a row may have been stepped over: the slice is read again from its first page.
func TestPSIRTIngest_PagesToTheEndAndRereadsAMovedSlice(t *testing.T) {
	now := day(10)
	st := newIngestStore()
	var pauses []int
	src := &ingestSource{page: func(c pageCall, n int) (app.WorldPage, error) {
		switch n {
		case 1:
			return app.WorldPage{Total: 3, Next: 2, Statements: []domain.SourceStatement{stmt(t, "CVE-2026-1", ""), stmt(t, "CVE-2026-2", "")}}, nil
		case 2: // the slice lost a record while it was paged
			return app.WorldPage{Total: 2, Next: 2}, nil
		case 3:
			return app.WorldPage{Total: 3, Next: 2, Statements: []domain.SourceStatement{stmt(t, "CVE-2026-1", ""), stmt(t, "CVE-2026-2", "")}}, nil
		default:
			return app.WorldPage{Total: 3, Next: 3, Statements: []domain.SourceStatement{stmt(t, "CVE-2026-3", "")}}, nil
		}
	}}
	svc := app.NewPSIRTIngestService("nvd", src, st, &movingClock{now: now}, 1, 1).
		WithPause(func(_ context.Context, attempt int) error { pauses = append(pauses, attempt); return nil })
	rep, err := svc.RunOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(pauses) != "[1]" || rep.Slices != 1 || rep.Read != 5 {
		t.Fatalf("pauses = %v, report = %+v", pauses, rep)
	}
	idx := []int{}
	for _, c := range src.calls {
		idx = append(idx, c.index)
	}
	if fmt.Sprint(idx) != "[0 2 0 2]" {
		t.Errorf("start indexes = %v", idx)
	}
}

// A slice that keeps failing ends the run. Its checkpoint does not move, so the slice is never
// skipped; health counts the failures and a later good run clears them.
func TestPSIRTIngest_AFailedSliceIsNeverSkipped(t *testing.T) {
	now := day(10)
	st := newIngestStore()
	short := true
	src := &ingestSource{page: func(c pageCall, _ int) (app.WorldPage, error) {
		if short && c.to.Equal(now) {
			return app.WorldPage{Total: 5, Next: 0}, nil // an empty page before the end
		}
		return app.WorldPage{}, nil
	}}
	clock := &movingClock{now: now}
	svc := app.NewPSIRTIngestService("nvd", src, st, clock, 2, 1).WithPause(noPause)
	rep, err := svc.RunOnce(context.Background())
	if !errors.Is(err, app.ErrSliceShort) || !strings.Contains(err.Error(), "nvd published walk, slice 2026-12-09T00:00:00Z to 2026-12-10T00:00:00Z") {
		t.Fatalf("err = %v", err)
	}
	if rep.Slices != 1 || len(src.calls) != 4 { // one good slice, then three tries of the bad one
		t.Fatalf("slices = %d, calls = %d", rep.Slices, len(src.calls))
	}
	if up := st.checkpoints[app.WalkPublished].CoveredUpTo; !up.Equal(day(9)) {
		t.Fatalf("the checkpoint moved past a slice that was not stored: %v", up)
	}
	if h := st.health; h.ConsecutiveFailures != 1 || h.LastError == "" || !h.LastSuccessAt.IsZero() || !h.LastAttemptAt.Equal(now) {
		t.Fatalf("health = %+v", h)
	}
	_, _ = svc.RunOnce(context.Background())
	if st.health.ConsecutiveFailures != 2 {
		t.Fatalf("failures = %d", st.health.ConsecutiveFailures)
	}
	short = false
	clock.now = now.Add(time.Hour)
	if _, err := svc.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if h := st.health; h.ConsecutiveFailures != 0 || h.LastError != "" || !h.LastSuccessAt.Equal(clock.now) {
		t.Fatalf("health after recovery = %+v", h)
	}
	if up := st.checkpoints[app.WalkPublished].CoveredUpTo; !up.Equal(clock.now) {
		t.Fatalf("checkpoint after recovery = %v", up)
	}
}

func TestPSIRTIngest_ErrorsStopTheRun(t *testing.T) {
	now := day(10)
	srcErr := errors.New("stream reset")
	cancelled := errors.New("shutting down")
	cases := []struct {
		name   string
		failOn string
		page   func(pageCall, int) (app.WorldPage, error)
		pause  func(context.Context, int) error
		want   error
	}{
		{name: "health read", failOn: "health", want: errStore},
		{name: "publish checkpoint read", failOn: "checkpoint:published", want: errStore},
		{name: "modified checkpoint read", failOn: "checkpoint:modified", want: errStore},
		{name: "modified start save", failOn: "save:modified", want: errStore},
		{name: "publish checkpoint save", failOn: "save:published", want: errStore},
		{name: "store write", failOn: "apply", want: errStore},
		{name: "health save", failOn: "save-health", want: errStore},
		{name: "source", page: func(pageCall, int) (app.WorldPage, error) { return app.WorldPage{}, srcErr }, want: srcErr},
		{name: "shutdown during the pause", page: func(pageCall, int) (app.WorldPage, error) { return app.WorldPage{}, srcErr },
			pause: func(context.Context, int) error { return cancelled }, want: cancelled},
	}
	for _, c := range cases {
		st := newIngestStore()
		st.failOn = c.failOn
		pause := c.pause
		if pause == nil {
			pause = noPause
		}
		svc := app.NewPSIRTIngestService("nvd", &ingestSource{page: c.page}, st, &movingClock{now: now}, 1, 1).WithPause(pause)
		if _, err := svc.RunOnce(context.Background()); !errors.Is(err, c.want) {
			t.Errorf("%s: err = %v, want %v", c.name, err, c.want)
		}
	}
	// A failing modified walk is reported too, after a good publish walk.
	st := newIngestStore()
	st.checkpoints[app.WalkPublished] = app.IngestCheckpoint{Source: "nvd", Walk: app.WalkPublished, CoveredFrom: day(1), CoveredUpTo: now}
	st.checkpoints[app.WalkModified] = app.IngestCheckpoint{Source: "nvd", Walk: app.WalkModified, CoveredFrom: day(9), CoveredUpTo: day(9)}
	st.health = &app.IngestHealth{LastReconciledAt: now}
	src := &ingestSource{page: func(c pageCall, _ int) (app.WorldPage, error) {
		if c.walk == app.WalkModified {
			return app.WorldPage{}, srcErr
		}
		return app.WorldPage{}, nil
	}}
	if _, err := app.NewPSIRTIngestService("nvd", src, st, &movingClock{now: now}, 1, 1).WithPause(noPause).RunOnce(context.Background()); !errors.Is(err, srcErr) {
		t.Errorf("modified walk: err = %v", err)
	}
}

// A source with no walk by change date (a vendor's advisory list) is walked by publish date
// only: the source is never asked for the other walk and no changes checkpoint is kept, so the
// coverage never claims that changes were read. The daily reconcile then reaches back two
// weeks at least, because the re-read is the only way a later change of a record is seen.
func TestPSIRTIngest_WithoutChangesWalk(t *testing.T) {
	now := day(20)
	st := newIngestStore()
	st.checkpoints[app.WalkPublished] = app.IngestCheckpoint{Source: "vendor-a", Walk: app.WalkPublished, CoveredFrom: day(1), CoveredUpTo: now.Add(-time.Hour)}
	st.health = &app.IngestHealth{Source: "vendor-a", LastReconciledAt: day(18)}
	src := &ingestSource{}
	rep, err := app.NewPSIRTIngestService("vendor-a", src, st, &movingClock{now: now}, 30, 2).WithoutChangesWalk().WithPause(noPause).RunOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Reconciled || rep.Slices != app.AdvisoryReconcileLookbackDays || !rep.PublishedUpTo.Equal(now) || !rep.ChangesUpTo.IsZero() {
		t.Fatalf("report = %+v", rep)
	}
	for i, c := range src.calls {
		if c.walk != app.WalkPublished || !c.from.Equal(day(6+i)) {
			t.Fatalf("call %d = %+v, want the publish walk from day %d", i, c, 6+i)
		}
	}
	if _, kept := st.checkpoints[app.WalkModified]; kept || len(st.saves) != 1 || st.saves[0].Walk != app.WalkPublished {
		t.Errorf("only the publish checkpoint is kept: %+v", st.saves)
	}

	// The first run backfills by publish date and keeps no changes checkpoint either.
	st, src = newIngestStore(), &ingestSource{}
	rep, err = app.NewPSIRTIngestService("vendor-a", src, st, &movingClock{now: now}, 3, 0).WithoutChangesWalk().WithPause(noPause).RunOnce(context.Background())
	if err != nil || !rep.FirstBackfill || rep.Slices != 3 || len(st.checkpoints) != 1 {
		t.Fatalf("first run: %+v, %v, checkpoints %v", rep, err, st.checkpoints)
	}

	// A lookback that is already longer is kept.
	st, src = newIngestStore(), &ingestSource{}
	st.checkpoints[app.WalkPublished] = app.IngestCheckpoint{Source: "vendor-a", Walk: app.WalkPublished, CoveredFrom: day(1), CoveredUpTo: now}
	rep, err = app.NewPSIRTIngestService("vendor-a", src, st, &movingClock{now: now}, 30, 16).WithoutChangesWalk().WithPause(noPause).RunOnce(context.Background())
	if err != nil || rep.Slices != 16 {
		t.Fatalf("longer lookback: %+v, %v", rep, err)
	}

	// A failing slice ends the run with the checkpoint where it was.
	srcErr := errors.New("status 503")
	st = newIngestStore()
	st.checkpoints[app.WalkPublished] = app.IngestCheckpoint{Source: "vendor-a", Walk: app.WalkPublished, CoveredFrom: day(1), CoveredUpTo: day(19)}
	st.health = &app.IngestHealth{Source: "vendor-a", LastReconciledAt: now}
	failing := &ingestSource{page: func(pageCall, int) (app.WorldPage, error) { return app.WorldPage{}, srcErr }}
	rep, err = app.NewPSIRTIngestService("vendor-a", failing, st, &movingClock{now: now}, 30, 2).WithoutChangesWalk().WithPause(noPause).RunOnce(context.Background())
	if !errors.Is(err, srcErr) || !rep.PublishedUpTo.Equal(day(19)) || st.health.ConsecutiveFailures != 1 {
		t.Fatalf("failing slice: %+v, %v, health %+v", rep, err, st.health)
	}
}

func TestPSIRTIngest_DefaultsAndPause(t *testing.T) {
	now := day(10)
	st := newIngestStore()
	rep, err := app.NewPSIRTIngestService("nvd", &ingestSource{}, st, &movingClock{now: now}, 0, -1).RunOnce(context.Background())
	if err != nil || !rep.BackfilledFrom.Equal(now.Add(-30*24*time.Hour)) || rep.Slices != 30 {
		t.Fatalf("default backfill: %+v, %v", rep, err)
	}
	pause := app.BackoffPause(time.Millisecond)
	if err := pause(context.Background(), 1); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := app.BackoffPause(time.Hour)(ctx, 2); !errors.Is(err, context.Canceled) {
		t.Fatalf("a cancelled pause: %v", err)
	}
}

func TestNextIngestDelay(t *testing.T) {
	interval := time.Hour
	cases := map[int]time.Duration{0: time.Hour, -1: time.Hour, 1: time.Minute, 2: 2 * time.Minute, 4: 8 * time.Minute, 7: time.Hour, 50: time.Hour}
	for failures, want := range cases {
		if got := app.NextIngestDelay(interval, failures); got != want {
			t.Errorf("NextIngestDelay(1h, %d) = %v, want %v", failures, got, want)
		}
	}
	if got := app.NextIngestDelay(30*time.Second, 3); got != 30*time.Second {
		t.Errorf("a short interval caps the wait: %v", got)
	}
}
