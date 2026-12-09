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
	// Siblings is how many CVEs the waiting record names. A vendor advisory is one item per
	// CVE it names and has ONE state: it is written once every one of them was looked at.
	// Zero reads as one.
	Siblings int
	// HasOwnRecord reports that some source already holds the CVE's own record
	// (domain.SourceStatement.OwnRecordOf). A record that only names the CVE asks for nothing
	// more then.
	HasOwnRecord bool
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
	Known    int // a CVE a record only names, whose own record is already stored: not asked
	Failed   int // the lookup failed; the record waits and is tried again later
	Done     int // records that left the queue
	Recheck  int // records answered and still lacking: asked again later
	// Waiting is how many records still wait for a first answer after the pass.
	Waiting int
	// Queue is the whole queue after the pass, for the queue gauge (PSIRT-ENRICH-METRIC-1).
	// It stays zero when the pass could not count it.
	Queue EnrichCounts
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
	p := &enrichPass{svc: s, rep: &rep, found: map[string]bool{}, named: map[int64]*namedWait{}}
	inRow := 0
	for _, it := range items {
		failure, err := p.item(ctx, it)
		if err != nil {
			// A pass that is cut off writes nothing more: a record that only names its CVEs
			// keeps its state and is looked at again by the next pass.
			return rep, err
		}
		if failure == "" {
			inRow = 0
			continue
		}
		if inRow++; inRow >= enrichAbortAfter {
			err := fmt.Errorf("%s: %d lookups failed in a row, the pass stops: %s", s.source, inRow, failure)
			if serr := p.saveNamed(ctx); serr != nil {
				return rep, errors.Join(err, serr)
			}
			// The log line of a stopped pass still says how long the queue is.
			if counts, cerr := s.store.EnrichCounts(ctx); cerr == nil {
				rep.Waiting, rep.Queue = counts.Pending, counts
			}
			return rep, err
		}
	}
	if err := p.saveNamed(ctx); err != nil {
		return rep, err
	}
	counts, err := s.store.EnrichCounts(ctx)
	rep.Waiting, rep.Queue = counts.Pending, counts
	return rep, err
}

// enrichPass is the working state of one pass.
type enrichPass struct {
	svc     *PSIRTEnrichService
	rep     *EnrichReport
	lookups int
	// found remembers, per CVE a record only names, whether this pass got the CVE's own
	// record: two advisories that name one CVE cost one lookup.
	found map[string]bool
	// named collects what the pass learned about each record that only names its CVEs, in the
	// order the records were first met. Such a record has one state for all its CVEs, so it is
	// written once, after the last of them (EDR-PSIRT-02 section 8.3, reading 20).
	named map[int64]*namedWait
	order []int64
}

// namedWait is one record that only names its CVEs, while the pass looks at them.
type namedWait struct {
	item    EnrichItem
	seen    int
	recheck bool
	next    time.Time
	failure string
	at      time.Time
}

// item looks at one queue item. failure is the lookup's error text when the source could not
// be asked; err is a fault of the pass itself (the store, or the context ending), which stops
// it and is never written on the record as the source's failure.
func (p *enrichPass) item(ctx context.Context, it EnrichItem) (failure string, err error) {
	if it.Target.OwnRecordOf(it.CVE) {
		return p.own(ctx, it)
	}
	w := p.named[it.StatementID]
	if w == nil {
		w = &namedWait{item: it}
		p.named[it.StatementID] = w
		p.order = append(p.order, it.StatementID)
	}
	found, known := it.HasOwnRecord, it.HasOwnRecord
	if !known {
		found, known = p.found[it.CVE]
	}
	if !known {
		st, ok, ferr, fault := p.ask(ctx, it.CVE)
		if fault != nil {
			return "", fault
		}
		p.rep.Picked++
		w.seen++
		w.at = p.svc.clock.Now().UTC()
		if ferr != nil {
			p.rep.Failed++
			w.failure = boundedText(ferr.Error(), enrichErrorMaxRunes)
			return w.failure, nil
		}
		if ok {
			counts, err := p.svc.store.ApplyStatements(ctx, []StatementWrite{{Statement: st}}, w.at)
			if err != nil {
				return "", err
			}
			p.rep.add(counts)
			p.rep.Answered++
		} else {
			p.rep.NotFound++
		}
		found = ok
		p.found[it.CVE] = ok
	} else {
		p.rep.Picked++
		w.seen++
		w.at = p.svc.clock.Now().UTC()
		if found {
			p.rep.Known++
		}
	}
	if state, next := domain.EnrichmentAfterNamed(it.Target, found, w.at); state == domain.EnrichRecheck {
		w.recheck, w.next = true, next
	}
	return "", nil
}

// ask is one lookup, at least enrichSpacing after the one before it. ferr is the source's
// failure; fault ends the pass (the wait was cut short, or the context ended).
func (p *enrichPass) ask(ctx context.Context, cve string) (st domain.SourceStatement, found bool, ferr, fault error) {
	if p.lookups > 0 {
		if err := p.svc.wait(ctx, enrichSpacing); err != nil {
			return domain.SourceStatement{}, false, nil, err
		}
	}
	p.lookups++
	st, found, ferr = p.svc.src.Record(ctx, cve)
	if ferr != nil && ctx.Err() != nil {
		return domain.SourceStatement{}, false, nil, ctx.Err()
	}
	return st, found, ferr, nil
}

// own asks about a record that is its CVE's own (an NVD record) and writes what the answer
// left open on it.
func (p *enrichPass) own(ctx context.Context, it EnrichItem) (failure string, err error) {
	s, rep := p.svc, p.rep
	st, found, ferr, fault := p.ask(ctx, it.CVE)
	if fault != nil {
		return "", fault
	}
	rep.Picked++
	at := s.clock.Now().UTC()
	if ferr != nil {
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

// saveNamed writes the one state of every record that only names its CVEs. A failed lookup
// makes the whole record wait and be tried again; a CVE with no record yet makes it asked
// again in a day; otherwise it is done. A record the pass's limit cut, so that not all of its
// CVEs were looked at, is left as it is: the next pass meets it again, and the CVEs already
// answered then cost no lookup.
func (p *enrichPass) saveNamed(ctx context.Context) error {
	for _, id := range p.order {
		w := p.named[id]
		res := EnrichResult{StatementID: id, At: w.at}
		switch {
		case w.failure != "":
			res.State, res.Failures, res.Error = w.item.State, w.item.Failures+1, w.failure
			res.NextAt = w.at.Add(domain.EnrichmentBackoff(res.Failures))
		case w.seen < max(w.item.Siblings, 1):
			continue
		case w.recheck:
			res.State, res.NextAt = domain.EnrichRecheck, w.next
			p.rep.Recheck++
		default:
			res.State = domain.EnrichDone
			p.rep.Done++
		}
		if err := p.svc.store.SaveEnrichResult(ctx, res); err != nil {
			return err
		}
	}
	p.order, p.named = nil, map[int64]*namedWait{}
	return nil
}

// boundedText cuts s to at most max runes.
func boundedText(s string, max int) string {
	if r := []rune(s); len(r) > max {
		return string(r[:max])
	}
	return s
}
