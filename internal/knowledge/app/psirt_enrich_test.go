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

// enrichStore is the queue in memory: the due items it hands out, what the worker wrote back,
// and one call it can be told to fail.
type enrichStore struct {
	*ingestStore
	due      []app.EnrichItem
	gotNow   time.Time
	gotLimit int
	results  []app.EnrichResult
	counts   app.EnrichCounts
}

func newEnrichStore(due ...app.EnrichItem) *enrichStore {
	return &enrichStore{ingestStore: newIngestStore(), due: due}
}

func (s *enrichStore) EnrichDue(_ context.Context, now time.Time, limit int) ([]app.EnrichItem, error) {
	s.gotNow, s.gotLimit = now, limit
	return s.due, s.fail("due")
}

func (s *enrichStore) SaveEnrichResult(_ context.Context, r app.EnrichResult) error {
	if err := s.fail("save-result"); err != nil {
		return err
	}
	s.results = append(s.results, r)
	return nil
}

func (s *enrichStore) EnrichCounts(context.Context) (app.EnrichCounts, error) {
	return s.counts, s.fail("counts")
}

// enrichSource answers per CVE and records the order it was asked in.
type enrichSource struct {
	asked  []string
	answer func(cve string) (domain.SourceStatement, bool, error)
}

func (s *enrichSource) Record(_ context.Context, cve string) (domain.SourceStatement, bool, error) {
	s.asked = append(s.asked, cve)
	return s.answer(cve)
}

func noWait(context.Context, time.Duration) error { return nil }

// waiting is a queue item: an NVD record published on the given day of the test month.
func waiting(t *testing.T, id int64, cve string, publishedDay int, score float64, names ...string) app.EnrichItem {
	t.Helper()
	st, err := domain.NewSourceStatement(domain.SourceStatement{Source: "nvd", SourceID: cve, CVEs: []string{cve},
		Published: domain.CanonicalTime(day(publishedDay).Format(time.RFC3339)), Score: score, Affected: names})
	if err != nil {
		t.Fatal(err)
	}
	return app.EnrichItem{StatementID: id, CVE: cve, Target: st, State: domain.EnrichPending}
}

func cnaRecord(t *testing.T, cve string, score float64, names ...string) domain.SourceStatement {
	t.Helper()
	st, err := domain.NewSourceStatement(domain.SourceStatement{Source: "cveorg", SourceID: cve, CVEs: []string{cve}, Score: score, Affected: names})
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// One pass asks about every due record in the queue's order, stores each answer as the
// answering source's own record, and writes on the waiting record what the answer left open:
// done, or asked again in a day. A source with no record is not an error. The pass is recorded
// as the source's health.
func TestPSIRTEnrich_PassAnswersTheQueue(t *testing.T) {
	now := day(10)
	st := newEnrichStore(
		waiting(t, 1, "CVE-2026-1", 9, 9.8),              // scored, no names
		waiting(t, 2, "CVE-2026-2", 9, 0),                // nothing: the CNA has both
		waiting(t, 3, "CVE-2026-3", 9, 0, "acme:widget"), // no score, and the CNA has none either
		waiting(t, 4, "CVE-2026-4", 9, 0),                // the source holds no record
	)
	st.counts = app.EnrichCounts{Pending: 7}
	src := &enrichSource{answer: func(cve string) (domain.SourceStatement, bool, error) {
		switch cve {
		case "CVE-2026-1":
			return cnaRecord(t, cve, 0, "acme:widget"), true, nil
		case "CVE-2026-2":
			return cnaRecord(t, cve, 8.1, "acme:gadget"), true, nil
		case "CVE-2026-3":
			return cnaRecord(t, cve, 0, "acme:widget"), true, nil
		}
		return domain.SourceStatement{}, false, nil
	}}
	var waits []time.Duration
	svc := app.NewPSIRTEnrichService("cveorg", src, st, &movingClock{now: now}, 0).
		WithWait(func(_ context.Context, d time.Duration) error { waits = append(waits, d); return nil })

	rep, err := svc.RunOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(src.asked) != "[CVE-2026-1 CVE-2026-2 CVE-2026-3 CVE-2026-4]" {
		t.Errorf("asked %v, want the store's order kept", src.asked)
	}
	if !st.gotNow.Equal(now) || st.gotLimit != app.DefaultPSIRTEnrichLimit {
		t.Errorf("due asked at %v with limit %d", st.gotNow, st.gotLimit)
	}
	// One wait between two lookups, none before the first.
	if len(waits) != 3 || waits[0] != 200*time.Millisecond {
		t.Errorf("waits = %v", waits)
	}
	if rep.Picked != 4 || rep.Answered != 3 || rep.NotFound != 1 || rep.Failed != 0 || rep.Done != 2 || rep.Recheck != 2 || rep.Waiting != 7 {
		t.Errorf("report = %+v", rep)
	}
	// Each answer is stored as the answering source's own record, never as a write to NVD's,
	// and an answer never enters the queue itself.
	if len(st.writes) != 3 || rep.Created != 3 {
		t.Fatalf("stored %d answers (created %d)", len(st.writes), rep.Created)
	}
	for _, w := range st.writes {
		if w.Statement.Source != "cveorg" || w.Enrich || w.KnownOnly {
			t.Errorf("stored answer = %+v", w)
		}
	}
	want := []app.EnrichResult{
		{StatementID: 1, State: domain.EnrichDone, At: now},
		{StatementID: 2, State: domain.EnrichDone, At: now},
		{StatementID: 3, State: domain.EnrichRecheck, At: now, NextAt: now.Add(domain.EnrichRecheckEvery)},
		{StatementID: 4, State: domain.EnrichRecheck, At: now, NextAt: now.Add(domain.EnrichRecheckEvery)},
	}
	if fmt.Sprint(st.results) != fmt.Sprint(want) {
		t.Errorf("results:\n got %+v\nwant %+v", st.results, want)
	}
	if h := st.health; h == nil || h.Source != "cveorg" || !h.LastSuccessAt.Equal(now) || h.LastError != "" || h.ConsecutiveFailures != 0 {
		t.Errorf("health = %+v", h)
	}
}

// A failed lookup keeps its record waiting: the error and a later due time are written on it,
// the failures in a row are counted, and a good lookup after it starts the count again. The
// pass goes on.
func TestPSIRTEnrich_FailedLookupWaitsAndIsRetried(t *testing.T) {
	now := day(10)
	second := waiting(t, 2, "CVE-2026-2", 9, 0)
	second.State, second.Failures = domain.EnrichRecheck, 2
	st := newEnrichStore(waiting(t, 1, "CVE-2026-1", 9, 0), second, waiting(t, 3, "CVE-2026-3", 9, 0))
	long := strings.Repeat("é", 400)
	src := &enrichSource{answer: func(cve string) (domain.SourceStatement, bool, error) {
		switch cve {
		case "CVE-2026-1":
			return domain.SourceStatement{}, false, errors.New("status 429")
		case "CVE-2026-2":
			return domain.SourceStatement{}, false, errors.New(long)
		}
		return cnaRecord(t, cve, 7.5, "acme:widget"), true, nil
	}}
	rep, err := app.NewPSIRTEnrichService("cveorg", src, st, &movingClock{now: now}, 50).WithWait(noWait).RunOnce(context.Background())
	if err != nil {
		t.Fatalf("a few failed lookups do not fail the pass: %v", err)
	}
	if rep.Picked != 3 || rep.Failed != 2 || rep.Answered != 1 || rep.Done != 1 || st.gotLimit != 50 {
		t.Errorf("report = %+v, limit %d", rep, st.gotLimit)
	}
	one, two := st.results[0], st.results[1]
	if one.State != domain.EnrichPending || one.Failures != 1 || one.Error != "status 429" || !one.NextAt.Equal(now.Add(5*time.Minute)) {
		t.Errorf("first failure = %+v", one)
	}
	// The state is kept, the count goes on from where it was, and the error text is bounded.
	if two.State != domain.EnrichRecheck || two.Failures != 3 || len([]rune(two.Error)) != 300 || !two.NextAt.Equal(now.Add(20*time.Minute)) {
		t.Errorf("third failure in a row = %+v (error %d runes)", two, len([]rune(two.Error)))
	}
	if three := st.results[2]; three.State != domain.EnrichDone || three.Failures != 0 || three.Error != "" {
		t.Errorf("a good lookup clears the failure: %+v", three)
	}
}

// A source that is down is not asked once per waiting record: after five failures in a row the
// pass stops with an error that names the last one, and the health says so. The records asked
// about keep their backoff; the rest stay due.
func TestPSIRTEnrich_PassStopsWhenTheSourceIsDown(t *testing.T) {
	now := day(10)
	var items []app.EnrichItem
	for i := 1; i <= 8; i++ {
		items = append(items, waiting(t, int64(i), fmt.Sprintf("CVE-2026-%d", i), 9, 0))
	}
	st := newEnrichStore(items...)
	st.health = &app.IngestHealth{Source: "cveorg", LastSuccessAt: day(9), ConsecutiveFailures: 1}
	st.counts = app.EnrichCounts{Pending: 8, Failing: 5}
	src := &enrichSource{answer: func(string) (domain.SourceStatement, bool, error) {
		return domain.SourceStatement{}, false, errors.New("connection refused")
	}}
	rep, err := app.NewPSIRTEnrichService("cveorg", src, st, &movingClock{now: now}, 0).WithWait(noWait).RunOnce(context.Background())
	if err == nil || !strings.Contains(err.Error(), "5 lookups failed in a row") || !strings.Contains(err.Error(), "connection refused") {
		t.Fatalf("err = %v", err)
	}
	if len(src.asked) != 5 || rep.Picked != 5 || rep.Failed != 5 || len(st.results) != 5 || rep.Waiting != 8 {
		t.Errorf("asked %d, report %+v, results %d", len(src.asked), rep, len(st.results))
	}
	if h := st.health; h.ConsecutiveFailures != 2 || !h.LastSuccessAt.Equal(day(9)) || !strings.Contains(h.LastError, "connection refused") || !h.LastAttemptAt.Equal(now) {
		t.Errorf("health = %+v", h)
	}
}

// A pass that is cut off (the node stops) is not the source failing: nothing is written on the
// record being asked about, in the wait or in the lookup.
func TestPSIRTEnrich_CancelledPassWritesNoFailure(t *testing.T) {
	now := day(10)
	// Cut off inside a lookup.
	ctx, cancel := context.WithCancel(context.Background())
	st := newEnrichStore(waiting(t, 1, "CVE-2026-1", 9, 0))
	src := &enrichSource{answer: func(string) (domain.SourceStatement, bool, error) {
		cancel()
		return domain.SourceStatement{}, false, context.Canceled
	}}
	_, err := app.NewPSIRTEnrichService("cveorg", src, st, &movingClock{now: now}, 0).WithWait(noWait).RunOnce(ctx)
	if !errors.Is(err, context.Canceled) || len(st.results) != 0 {
		t.Errorf("cancelled lookup: err %v, results %+v", err, st.results)
	}
	// Cut off in the wait between two lookups, with the real wait.
	ctx, cancel = context.WithCancel(context.Background())
	st = newEnrichStore(waiting(t, 1, "CVE-2026-1", 9, 0), waiting(t, 2, "CVE-2026-2", 9, 0))
	src = &enrichSource{answer: func(cve string) (domain.SourceStatement, bool, error) {
		cancel()
		return cnaRecord(t, cve, 9.0, "acme:widget"), true, nil
	}}
	rep, err := app.NewPSIRTEnrichService("cveorg", src, st, &movingClock{now: now}, 0).RunOnce(ctx)
	if !errors.Is(err, context.Canceled) || rep.Picked != 1 || len(src.asked) != 1 {
		t.Errorf("cancelled wait: err %v, report %+v", err, rep)
	}
}

// The real wait ends on its own when nothing cancels it.
func TestPSIRTEnrich_RealWaitBetweenLookups(t *testing.T) {
	st := newEnrichStore(waiting(t, 1, "CVE-2026-1", 9, 9.0, "acme:widget"), waiting(t, 2, "CVE-2026-2", 9, 9.0, "acme:widget"))
	src := &enrichSource{answer: func(string) (domain.SourceStatement, bool, error) { return domain.SourceStatement{}, false, nil }}
	start := time.Now()
	rep, err := app.NewPSIRTEnrichService("cveorg", src, st, &movingClock{now: day(10)}, 0).RunOnce(context.Background())
	if err != nil || rep.Picked != 2 || time.Since(start) < 200*time.Millisecond {
		t.Errorf("report %+v, err %v, took %v", rep, err, time.Since(start))
	}
	// Scored and named already: done whatever the source says.
	if rep.Done != 2 || rep.NotFound != 2 {
		t.Errorf("report = %+v", rep)
	}
}

func TestPSIRTEnrich_StoreErrors(t *testing.T) {
	now := day(10)
	failing := func(string) (domain.SourceStatement, bool, error) {
		return domain.SourceStatement{}, false, errors.New("status 500")
	}
	cases := []struct {
		name   string
		failOn string
		answer func(string) (domain.SourceStatement, bool, error)
	}{
		{name: "health read", failOn: "health"},
		{name: "due read", failOn: "due"},
		{name: "answer write", failOn: "apply"},
		{name: "result write", failOn: "save-result"},
		{name: "failure write", failOn: "save-result", answer: failing},
		{name: "counts read", failOn: "counts"},
		{name: "health save", failOn: "save-health"},
	}
	for _, c := range cases {
		st := newEnrichStore(waiting(t, 1, "CVE-2026-1", 9, 0))
		st.failOn = c.failOn
		answer := c.answer
		if answer == nil {
			answer = func(cve string) (domain.SourceStatement, bool, error) {
				return cnaRecord(t, cve, 9.0, "acme:widget"), true, nil
			}
		}
		_, err := app.NewPSIRTEnrichService("cveorg", &enrichSource{answer: answer}, st, &movingClock{now: now}, 0).WithWait(noWait).RunOnce(context.Background())
		if !errors.Is(err, errStore) {
			t.Errorf("%s: err = %v", c.name, err)
		}
	}
}

// The walking worker puts a statement that lacks a score or names into the queue as it stores
// it, and no other.
func TestPSIRTIngest_MarksWhatNeedsEnrichment(t *testing.T) {
	now := day(10)
	st, src := newIngestStore(), &ingestSource{}
	full, err := domain.NewSourceStatement(domain.SourceStatement{Source: "nvd", SourceID: "CVE-2026-1", CVEs: []string{"CVE-2026-1"},
		Published: domain.CanonicalTime("2026-12-09T12:00:00Z"), Score: 9.8, Affected: []string{"acme:widget"}})
	if err != nil {
		t.Fatal(err)
	}
	src.page = func(c pageCall, _ int) (app.WorldPage, error) {
		if c.walk == app.WalkPublished && c.to.Equal(now) {
			return app.WorldPage{Statements: []domain.SourceStatement{full, stmt(t, "CVE-2026-2", "2026-12-09T13:00:00Z")}, Total: 2, Next: 2}, nil
		}
		return app.WorldPage{}, nil
	}
	if _, err := app.NewPSIRTIngestService("nvd", src, st, &movingClock{now: now}, 1, 1).RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	marked := map[string]bool{}
	for _, w := range st.writes {
		marked[w.Statement.SourceID] = w.Enrich
	}
	if len(marked) != 2 || marked["CVE-2026-1"] || !marked["CVE-2026-2"] {
		t.Errorf("enrich marks = %v", marked)
	}
}
