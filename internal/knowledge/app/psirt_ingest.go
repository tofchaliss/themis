package app

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/themis-project/themis/internal/knowledge/domain"
)

// The PSIRT ingest worker (EDR-PSIRT-02 D3, step I1). It stores the slim source records the
// world index is built from. It is a background job with a checkpoint, never a page view:
// it walks a source in one-day slices, pages each slice until the source says it is done, and
// moves the checkpoint only after a slice is stored. There is no page budget that drops rows.

// IngestWalk names one way of walking a source's window.
type IngestWalk string

const (
	// WalkPublished walks by publish date: the new records.
	WalkPublished IngestWalk = "published"
	// WalkModified walks by the source's last-modified date: a score or names that arrived
	// later, a rejection.
	WalkModified IngestWalk = "modified"
)

// Bounds of one ingest run.
const (
	// IngestSlice is the width of one slice. One day at the full page size is the shape NVD
	// is known to serve without a reset (the watch walked it for months).
	IngestSlice = 24 * time.Hour
	// IngestOverlap is how far before its checkpoint a walk starts again. A source can show a
	// record a little after the time it stamps on it; writes are idempotent, so reading an
	// hour twice costs a few unchanged re-reads and loses nothing.
	IngestOverlap = time.Hour
	// IngestReconcileEvery is how often the last few days are walked again (D3.5).
	IngestReconcileEvery = 24 * time.Hour
	// ingestSliceAttempts is how often one slice is tried within one run before the run stops
	// and leaves the checkpoint where it is. The slice is never skipped.
	ingestSliceAttempts = 3

	DefaultPSIRTBackfillDays          = 30
	DefaultPSIRTReconcileLookbackDays = 3
)

// ErrSliceMoved reports that a slice's total changed between two of its pages: a record entered
// or left the slice while it was paged, so the offsets no longer line up and a row may have
// been stepped over. The slice is read again from its first page.
var ErrSliceMoved = errors.New("psirt ingest: the slice changed while it was paged")

// ErrSliceShort reports a page that came back empty before the source's own total was reached.
// It is an error and not the end of the slice: a short read must never count as coverage.
var ErrSliceShort = errors.New("psirt ingest: the source returned an empty page before the end of the slice")

// WorldPage is one page of one slice.
type WorldPage struct {
	Statements []domain.SourceStatement
	// Total is how many records the source says the whole slice holds.
	Total int
	// Next is the start index of the next page: the start index asked plus the records the
	// source returned (whether or not each could be read into a statement).
	Next int
}

// WorldSource reads one page of one slice of one walk from a source of world records.
type WorldSource interface {
	Page(ctx context.Context, walk IngestWalk, from, to time.Time, startIndex int) (WorldPage, error)
}

// StatementWrite is one statement to store. KnownOnly limits it to a record Themis already
// holds: the modified walk sees every record the source changed, however old, and a record
// published before the covered range is not taken in through that side door (a historical
// backfill is a separate, operator-started run — owner choice O6).
type StatementWrite struct {
	Statement domain.SourceStatement
	KnownOnly bool
	// Enrich puts a NEW statement row into the enrichment queue (D3.7, step I2): the worker
	// that walks a source sets it for a statement that lacks a score or names. It is class 2
	// of D2 and changes nothing about an unchanged re-read.
	Enrich bool
}

// ApplyCounts says what a batch of statements did.
type ApplyCounts struct {
	Created   int // first statement of a new record
	Revised   int // a newer statement: the old one superseded
	Unchanged int // the same digest as the current statement: only last_seen_at moved
	History   int // an older statement, kept as history
	Repeated  int // an older statement already written last: nothing written
	Skipped   int // KnownOnly and not known
}

func (c *ApplyCounts) add(o ApplyCounts) {
	c.Created += o.Created
	c.Revised += o.Revised
	c.Unchanged += o.Unchanged
	c.History += o.History
	c.Repeated += o.Repeated
	c.Skipped += o.Skipped
}

// IngestCheckpoint is how far one walk of one source has been stored: every slice in
// [CoveredFrom, CoveredUpTo] was read to its end and written.
type IngestCheckpoint struct {
	Source      string
	Walk        IngestWalk
	CoveredFrom time.Time
	CoveredUpTo time.Time
}

// IngestHealth is one source's run state (D3.6).
type IngestHealth struct {
	Source              string
	LastAttemptAt       time.Time
	LastSuccessAt       time.Time
	LastReconciledAt    time.Time
	LastError           string
	ConsecutiveFailures int
}

// SourceRecordStore is the worker's write side.
type SourceRecordStore interface {
	// ApplyStatements stores a batch in one unit of work. It is idempotent: the same batch
	// again writes no history row.
	ApplyStatements(ctx context.Context, writes []StatementWrite, seenAt time.Time) (ApplyCounts, error)
	IngestCheckpoint(ctx context.Context, source string, walk IngestWalk) (IngestCheckpoint, bool, error)
	SaveIngestCheckpoint(ctx context.Context, cp IngestCheckpoint) error
	IngestHealth(ctx context.Context, source string) (IngestHealth, bool, error)
	SaveIngestHealth(ctx context.Context, h IngestHealth) error
}

// IngestReport is what one run did, for the log line.
type IngestReport struct {
	ApplyCounts
	Slices         int
	Read           int
	Reconciled     bool
	PublishedUpTo  time.Time
	ChangesUpTo    time.Time
	FirstBackfill  bool
	BackfilledFrom time.Time
}

// PSIRTIngestService runs the worker for one source.
type PSIRTIngestService struct {
	source   string
	src      WorldSource
	store    SourceRecordStore
	clock    Clock
	backfill time.Duration
	lookback time.Duration
	pause    func(ctx context.Context, attempt int) error
	// noChanges: the source cannot be walked by its last-modified date (WithoutChangesWalk).
	noChanges bool
}

// NewPSIRTIngestService wires the worker. backfillDays is how far back the first run reaches
// (owner choice O2; <=0 selects 30); lookbackDays is how many days the daily reconcile walks
// again (<=0 selects 3).
func NewPSIRTIngestService(source string, src WorldSource, store SourceRecordStore, clock Clock, backfillDays, lookbackDays int) *PSIRTIngestService {
	if backfillDays <= 0 {
		backfillDays = DefaultPSIRTBackfillDays
	}
	if lookbackDays <= 0 {
		lookbackDays = DefaultPSIRTReconcileLookbackDays
	}
	return &PSIRTIngestService{
		source: source, src: src, store: store, clock: clock,
		backfill: time.Duration(backfillDays) * 24 * time.Hour,
		lookback: time.Duration(lookbackDays) * 24 * time.Hour,
		pause:    BackoffPause(5 * time.Second),
	}
}

// WithPause replaces the wait between two tries of one slice (tests).
func (s *PSIRTIngestService) WithPause(p func(ctx context.Context, attempt int) error) *PSIRTIngestService {
	s.pause = p
	return s
}

// AdvisoryReconcileLookbackDays is how many days the daily reconcile walks again for a source
// with no changes walk. A vendor adds a CVE to an advisory it has already released now and
// then; the re-read of the last two weeks is what sees it.
const AdvisoryReconcileLookbackDays = 14

// WithoutChangesWalk says the source offers no walk by last-modified date: only the publish
// walk runs, no changes checkpoint is kept (so the coverage never claims that changes were
// read), and the daily reconcile reaches back at least AdvisoryReconcileLookbackDays, because
// the re-read of recent slices is then the only way a later change of a record is seen.
func (s *PSIRTIngestService) WithoutChangesWalk() *PSIRTIngestService {
	s.noChanges = true
	if least := AdvisoryReconcileLookbackDays * 24 * time.Hour; s.lookback < least {
		s.lookback = least
	}
	return s
}

// BackoffPause returns the wait between two tries of one slice: base after the first failed
// try, four times base after the second. It ends early when the context does.
func BackoffPause(base time.Duration) func(ctx context.Context, attempt int) error {
	return func(ctx context.Context, attempt int) error {
		t := time.NewTimer(time.Duration(attempt*attempt) * base)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
			return nil
		}
	}
}

// RunOnce does one pass: the publish walk from its checkpoint to now (from the backfill start
// on the first run), then the modified walk, each also walking the last few days again when
// the daily reconcile is due. The run's outcome is recorded as the source's health. A failed
// slice ends the run with its checkpoint unmoved, so the next run starts at the same slice.
func (s *PSIRTIngestService) RunOnce(ctx context.Context) (IngestReport, error) {
	now := s.clock.Now().UTC()
	health, _, err := s.store.IngestHealth(ctx, s.source)
	if err != nil {
		return IngestReport{}, err
	}
	rep, err := s.run(ctx, now, health.LastReconciledAt)
	health.Source, health.LastAttemptAt = s.source, now
	if err != nil {
		health.LastError = err.Error()
		health.ConsecutiveFailures++
	} else {
		health.LastSuccessAt, health.LastError, health.ConsecutiveFailures = now, "", 0
		if rep.Reconciled {
			health.LastReconciledAt = now
		}
	}
	return rep, errors.Join(err, s.store.SaveIngestHealth(ctx, health))
}

func (s *PSIRTIngestService) run(ctx context.Context, now, lastReconciled time.Time) (IngestReport, error) {
	var rep IngestReport
	pub, found, err := s.store.IngestCheckpoint(ctx, s.source, WalkPublished)
	if err != nil {
		return rep, err
	}
	if !found {
		start := now.Add(-s.backfill)
		pub = IngestCheckpoint{Source: s.source, Walk: WalkPublished, CoveredFrom: start, CoveredUpTo: start}
		rep.FirstBackfill, rep.BackfilledFrom = true, start
	}
	// The first run reads everything, so it counts as a reconcile; after that, once a day.
	rep.Reconciled = rep.FirstBackfill || now.Sub(lastReconciled) >= IngestReconcileEvery
	if s.noChanges {
		err := s.walk(ctx, &pub, now, time.Time{}, &rep)
		rep.PublishedUpTo = pub.CoveredUpTo
		return rep, err
	}
	mod, found, err := s.store.IngestCheckpoint(ctx, s.source, WalkModified)
	if err != nil {
		return rep, err
	}
	if !found {
		// The modified walk starts at the moment the backfill starts, and that moment is
		// saved BEFORE the backfill reads anything: a record the backfill has already read
		// and the source changes afterwards is then inside the modified walk's range, even
		// if the first run is cut off half way.
		mod = IngestCheckpoint{Source: s.source, Walk: WalkModified, CoveredFrom: now, CoveredUpTo: now}
		if err := s.store.SaveIngestCheckpoint(ctx, mod); err != nil {
			return rep, err
		}
	}
	if err := s.walk(ctx, &pub, now, time.Time{}, &rep); err != nil {
		return rep, err
	}
	rep.PublishedUpTo = pub.CoveredUpTo
	if err := s.walk(ctx, &mod, now, pub.CoveredFrom, &rep); err != nil {
		return rep, err
	}
	rep.ChangesUpTo = mod.CoveredUpTo
	return rep, nil
}

// walk reads one walk from its checkpoint (less the overlap, and less the reconcile lookback
// when a reconcile is due, never before the walk's own start) up to now, slice by slice. The
// checkpoint is saved after every stored slice and only ever moves forward.
func (s *PSIRTIngestService) walk(ctx context.Context, cp *IngestCheckpoint, now, knownBefore time.Time, rep *IngestReport) error {
	start := cp.CoveredUpTo.Add(-IngestOverlap)
	if back := now.Add(-s.lookback); rep.Reconciled && back.Before(start) {
		start = back
	}
	if start.Before(cp.CoveredFrom) {
		start = cp.CoveredFrom
	}
	for cursor := start; cursor.Before(now); {
		end := cursor.Add(IngestSlice)
		if end.After(now) {
			end = now
		}
		if err := s.slice(ctx, cp.Walk, cursor, end, knownBefore, rep); err != nil {
			return fmt.Errorf("%s %s walk, slice %s to %s: %w", s.source, cp.Walk,
				cursor.Format(time.RFC3339), end.Format(time.RFC3339), err)
		}
		rep.Slices++
		if end.After(cp.CoveredUpTo) {
			cp.CoveredUpTo = end
			if err := s.store.SaveIngestCheckpoint(ctx, *cp); err != nil {
				return err
			}
		}
		cursor = end
	}
	return nil
}

// slice reads and stores one slice, trying again after a pause when it fails.
func (s *PSIRTIngestService) slice(ctx context.Context, walk IngestWalk, from, to, knownBefore time.Time, rep *IngestReport) error {
	for attempt := 1; ; attempt++ {
		err := s.readSlice(ctx, walk, from, to, knownBefore, rep)
		if err == nil {
			return nil
		}
		if attempt >= ingestSliceAttempts {
			return err
		}
		if perr := s.pause(ctx, attempt); perr != nil {
			return errors.Join(err, perr)
		}
	}
}

// readSlice pages one slice until the source's own total is reached, storing each page as it
// arrives. A page stored before a later page fails is not lost and not harmful: the slice is
// read again and its statements come back unchanged.
func (s *PSIRTIngestService) readSlice(ctx context.Context, walk IngestWalk, from, to, knownBefore time.Time, rep *IngestReport) error {
	total := -1
	for index := 0; ; {
		page, err := s.src.Page(ctx, walk, from, to, index)
		if err != nil {
			return err
		}
		if total >= 0 && page.Total != total {
			return ErrSliceMoved
		}
		total = page.Total
		writes := make([]StatementWrite, 0, len(page.Statements))
		for _, st := range page.Statements {
			old := !st.Published.Ordered || st.Published.Instant.Before(knownBefore)
			writes = append(writes, StatementWrite{Statement: st, KnownOnly: !knownBefore.IsZero() && old, Enrich: st.NeedsEnrichment()})
		}
		counts, err := s.store.ApplyStatements(ctx, writes, s.clock.Now().UTC())
		if err != nil {
			return err
		}
		rep.add(counts)
		rep.Read += len(page.Statements)
		if page.Next >= page.Total {
			return nil
		}
		if page.Next <= index {
			return ErrSliceShort
		}
		index = page.Next
	}
}

// NextIngestDelay is how long the loop waits before the next run: the poll interval after a
// good run, and after a failed one a wait that doubles from one minute up to the interval. A
// failing source is asked again soon, and never hammered.
func NextIngestDelay(interval time.Duration, consecutiveFailures int) time.Duration {
	if consecutiveFailures <= 0 {
		return interval
	}
	d := time.Minute
	for i := 1; i < consecutiveFailures && d < interval; i++ {
		d *= 2
	}
	if d > interval {
		d = interval
	}
	return d
}
