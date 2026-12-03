package app

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/themis-project/themis/internal/knowledge/domain"
)

// The PSIRT enrichment worker (EDR-PSIRT-02 D3.7, step I2). A stored record that states no
// score, or no affected names, waits in a queue; this worker asks a second source about its
// CVE and stores the answer as THAT source's own record, beside the first and never merged
// into it (D2). It is a background job: no page view asks a source anything.

const (
	// DefaultPSIRTEnrichLimit is how many waiting records one pass asks about.
	DefaultPSIRTEnrichLimit = 2000
	// enrichSpacing is the least time between two lookups: at most five a second, whatever
	// the source's own speed. The source publishes no limit; this is a polite one.
	enrichSpacing = 200 * time.Millisecond
	// enrichAbortAfter is how many lookups in a row may fail before the pass stops. A source
	// that is down is then asked again by the next pass, not once per waiting record.
	enrichAbortAfter = 5
	// enrichErrorMaxRunes bounds the stored text of one lookup's error.
	enrichErrorMaxRunes = 300
)

// EnrichSource answers for one CVE with its own slim record. found is false when the source
// holds no record for the CVE; a refusal or a transport failure is an error.
type EnrichSource interface {
	Record(ctx context.Context, cve string) (domain.SourceStatement, bool, error)
}

// EnrichItem is one waiting record: the current statement that lacks a score or names, and the
// CVE to ask about.
type EnrichItem struct {
	StatementID int64
	CVE         string
	Target      domain.SourceStatement
	// State is domain.EnrichPending or domain.EnrichRecheck.
	State string
	// Failures counts the failed lookups in a row so far.
	Failures int
}

// EnrichResult is what one lookup leaves on the waiting record.
type EnrichResult struct {
	StatementID int64
	State       string
	Failures    int
	Error       string
	At          time.Time
	// NextAt is when the record is due again; zero when it is done.
	NextAt time.Time
}

// EnrichCounts is the size of the queue.
type EnrichCounts struct {
	Pending int // waiting for a first answer
	Recheck int // answered, still lacking, to be asked again
	Failing int // waiting, and the last lookup failed
}

// EnrichQueueStore is the worker's side of the queue.
type EnrichQueueStore interface {
	// EnrichDue returns up to limit waiting records that are due at now, in the total order of
	// D3.7: scored before unscored; the record's own score, descending; published, descending;
	// modified, descending; the CVE id, ascending.
	EnrichDue(ctx context.Context, now time.Time, limit int) ([]EnrichItem, error)
	SaveEnrichResult(ctx context.Context, r EnrichResult) error
	EnrichCounts(ctx context.Context) (EnrichCounts, error)
	ApplyStatements(ctx context.Context, writes []StatementWrite, seenAt time.Time) (ApplyCounts, error)
	IngestHealth(ctx context.Context, source string) (IngestHealth, bool, error)
	SaveIngestHealth(ctx context.Context, h IngestHealth) error
}

// EnrichReport is what one pass did, for the log line.
type EnrichReport struct {
	ApplyCounts
	Picked   int // waiting records asked about
	Answered int // the source held a record
	NotFound int // the source held none
	Failed   int // the lookup failed; the record waits and is tried again later
	Done     int // records that left the queue
	Recheck  int // records answered and still lacking: asked again later
	// Waiting is how many records still wait for a first answer after the pass.
	Waiting int
}

// PSIRTEnrichService runs the queue against one source.
type PSIRTEnrichService struct {
	source string
	src    EnrichSource
	store  EnrichQueueStore
	clock  Clock
	limit  int
	wait   func(ctx context.Context, d time.Duration) error
}

// NewPSIRTEnrichService wires the worker. source is the answering source's key in the index
// (its health is recorded under it); limit bounds one pass (<=0 selects 2000).
func NewPSIRTEnrichService(source string, src EnrichSource, store EnrichQueueStore, clock Clock, limit int) *PSIRTEnrichService {
	if limit <= 0 {
		limit = DefaultPSIRTEnrichLimit
	}
	return &PSIRTEnrichService{source: source, src: src, store: store, clock: clock, limit: limit, wait: waitFor}
}

// WithWait replaces the wait between two lookups (tests).
func (s *PSIRTEnrichService) WithWait(w func(ctx context.Context, d time.Duration) error) *PSIRTEnrichService {
	s.wait = w
	return s
}

// waitFor waits d, or less when the context ends first.
func waitFor(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// RunOnce does one pass over the waiting records that are due, at most the limit, in the
// queue's order. The pass's outcome is recorded as the answering source's health. A failed
// lookup keeps its record waiting, with the error and a later due time; the pass stops when
// several fail in a row.
func (s *PSIRTEnrichService) RunOnce(ctx context.Context) (EnrichReport, error) {
	now := s.clock.Now().UTC()
	health, _, err := s.store.IngestHealth(ctx, s.source)
	if err != nil {
		return EnrichReport{}, err
	}
	rep, err := s.run(ctx, now)
	health.Source, health.LastAttemptAt = s.source, now
	if err != nil {
		health.LastError = err.Error()
		health.ConsecutiveFailures++
	} else {
		health.LastSuccessAt, health.LastError, health.ConsecutiveFailures = now, "", 0
	}
	return rep, errors.Join(err, s.store.SaveIngestHealth(ctx, health))
}

func (s *PSIRTEnrichService) run(ctx context.Context, now time.Time) (EnrichReport, error) {
	var rep EnrichReport
	items, err := s.store.EnrichDue(ctx, now, s.limit)
	if err != nil {
		return rep, err
	}
	inRow := 0
	for i, it := range items {
		if i > 0 {
			if err := s.wait(ctx, enrichSpacing); err != nil {
				return rep, err
			}
		}
		rep.Picked++
		failure, err := s.one(ctx, it, &rep)
		if err != nil {
			return rep, err
		}
		if failure == "" {
			inRow = 0
			continue
		}
		if inRow++; inRow >= enrichAbortAfter {
			// The log line of a stopped pass still says how long the queue is.
			if counts, cerr := s.store.EnrichCounts(ctx); cerr == nil {
				rep.Waiting = counts.Pending
			}
			return rep, fmt.Errorf("%s: %d lookups failed in a row, the pass stops: %s", s.source, inRow, failure)
		}
	}
	counts, err := s.store.EnrichCounts(ctx)
	rep.Waiting = counts.Pending
	return rep, err
}

// one asks about one waiting record. failure is the lookup's error text when the source could
// not be asked; err is a fault of the pass itself (the store, or the context ending), which
// stops it and is never written on the record as the source's failure.
func (s *PSIRTEnrichService) one(ctx context.Context, it EnrichItem, rep *EnrichReport) (failure string, err error) {
	st, found, ferr := s.src.Record(ctx, it.CVE)
	at := s.clock.Now().UTC()
	if ferr != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		rep.Failed++
		failures := it.Failures + 1
		text := boundedText(ferr.Error(), enrichErrorMaxRunes)
		return text, s.store.SaveEnrichResult(ctx, EnrichResult{
			StatementID: it.StatementID, State: it.State, Failures: failures, Error: text,
			At: at, NextAt: at.Add(domain.EnrichmentBackoff(failures)),
		})
	}
	var answer *domain.SourceStatement
	if found {
		counts, err := s.store.ApplyStatements(ctx, []StatementWrite{{Statement: st}}, at)
		if err != nil {
			return "", err
		}
		rep.add(counts)
		rep.Answered++
		answer = &st
	} else {
		rep.NotFound++
	}
	state, next := domain.EnrichmentAfterAnswer(it.Target, answer, at)
	if state == domain.EnrichDone {
		rep.Done++
	} else {
		rep.Recheck++
	}
	return "", s.store.SaveEnrichResult(ctx, EnrichResult{StatementID: it.StatementID, State: state, At: at, NextAt: next})
}

// boundedText cuts s to at most max runes.
func boundedText(s string, max int) string {
	if r := []rune(s); len(r) > max {
		return string(r[:max])
	}
	return s
}
