package app

import (
	"context"
	"fmt"
	"time"
)

// The operator-started history run of the PSIRT index (EDR-PSIRT-02 O6; PSIRT-BACKFILL-1 and
// PSIRT-IDENTITY-BACKFILL-1, one run, not two). The worker's first run reaches 30 days back and
// its walks only ever move forward, so an older history is never read by them. Once an operator
// names a day, this run:
//
//  1. puts every stored record of the identity source (CVE.org) back into the enrichment queue,
//     once, so each is asked again at the queue's pace and the package identity a record read
//     before step I3 lacks is stored for the history too (rung 2 of the ladder needs it);
//  2. walks the publish walk BACK from its covered start to that day, one day slice at a time,
//     newest first, moving the covered start back after each stored slice. A record it stores
//     joins the enrichment queue like any other, and the changes walk takes in changes of the
//     older records from then on (its "known" bound is the covered start).
//
// It stops at the day and does nothing more after that; naming an earlier day continues it.

// WalkIdentityRecheck is the marker of step 1 in the checkpoint table: present once the
// identity source's records were put back into the queue.
const WalkIdentityRecheck IngestWalk = "identity_recheck"

// DefaultPSIRTHistorySlicesPerRun bounds one run of the history walk, so the forward walk keeps
// its pace between two runs; the loop runs the next one soon while days remain.
const DefaultPSIRTHistorySlicesPerRun = 60

// PSIRTHistoryStore is what the history run writes beside the worker's own writes.
type PSIRTHistoryStore interface {
	IngestCheckpoint(ctx context.Context, source string, walk IngestWalk) (IngestCheckpoint, bool, error)
	SaveIngestCheckpoint(ctx context.Context, cp IngestCheckpoint) error
	// ExtendIngestCheckpointBack moves a walk's covered start back to from; it never moves it
	// forward.
	ExtendIngestCheckpointBack(ctx context.Context, source string, walk IngestWalk, from time.Time) error
	// RequeueForEnrichment puts every current record of source that is not waiting back into
	// the enrichment queue, due now, and says how many.
	RequeueForEnrichment(ctx context.Context, source string) (int, error)
}

// HistoryReport is what one history run did, for its progress line.
type HistoryReport struct {
	ApplyCounts
	// IdentityRequeued is how many identity-source records step 1 put back into the queue in
	// this run; IdentityRequeuedAt is when step 1 ran (zero until it has).
	IdentityRequeued   int
	IdentityRequeuedAt time.Time
	Slices             int
	Read               int
	Target             time.Time // the day named by the operator
	CoveredFrom        time.Time // the publish walk's covered start after the run
	DaysLeft           int       // whole days still to walk back; 0 when Done
	Done               bool
	// Waiting is true when the worker has not stored its first slice yet: the history run
	// waits for it, so the two walks never start from different ends.
	Waiting bool
}

// PSIRTHistoryService runs the history run for one ingest worker.
type PSIRTHistoryService struct {
	ingest   *PSIRTIngestService
	store    PSIRTHistoryStore
	identity string // the identity source's key; "" skips step 1
	target   time.Time
	perRun   int
}

// NewPSIRTHistoryService wires the history run of ingest back to the day of from (its UTC
// midnight). identitySource is the source whose records step 1 asks again ("" none); perRun
// bounds one run (<=0 selects DefaultPSIRTHistorySlicesPerRun).
func NewPSIRTHistoryService(ingest *PSIRTIngestService, store PSIRTHistoryStore, identitySource string, from time.Time, perRun int) *PSIRTHistoryService {
	if perRun <= 0 {
		perRun = DefaultPSIRTHistorySlicesPerRun
	}
	f := from.UTC()
	return &PSIRTHistoryService{ingest: ingest, store: store, identity: identitySource,
		target: time.Date(f.Year(), f.Month(), f.Day(), 0, 0, 0, 0, time.UTC), perRun: perRun}
}

// RunOnce does step 1 if it was never done, then walks back at most perRun slices. A failed
// slice leaves the covered start where it is, so the next run reads the same slice again.
func (h *PSIRTHistoryService) RunOnce(ctx context.Context) (rep HistoryReport, err error) {
	rep.Target = h.target
	if h.identity != "" {
		marker, found, err := h.store.IngestCheckpoint(ctx, h.identity, WalkIdentityRecheck)
		if err != nil {
			return rep, err
		}
		if found {
			rep.IdentityRequeuedAt = marker.CoveredFrom
		} else {
			n, err := h.store.RequeueForEnrichment(ctx, h.identity)
			if err != nil {
				return rep, err
			}
			now := h.ingest.clock.Now().UTC()
			if err := h.store.SaveIngestCheckpoint(ctx, IngestCheckpoint{Source: h.identity, Walk: WalkIdentityRecheck, CoveredFrom: now, CoveredUpTo: now}); err != nil {
				return rep, err
			}
			rep.IdentityRequeued, rep.IdentityRequeuedAt = n, now
		}
	}
	pub, found, err := h.store.IngestCheckpoint(ctx, h.ingest.source, WalkPublished)
	if err != nil {
		return rep, err
	}
	if !found {
		rep.Waiting = true
		return rep, nil
	}
	var irep IngestReport
	defer func() {
		rep.ApplyCounts, rep.Slices, rep.Read = irep.ApplyCounts, irep.Slices, irep.Read
		rep.CoveredFrom = pub.CoveredFrom
		rep.Done = !pub.CoveredFrom.After(h.target)
		if !rep.Done {
			rep.DaysLeft = int((pub.CoveredFrom.Sub(h.target) + IngestSlice - 1) / IngestSlice)
		}
	}()
	for i := 0; i < h.perRun && pub.CoveredFrom.After(h.target); i++ {
		start := pub.CoveredFrom.Add(-IngestSlice)
		if start.Before(h.target) {
			start = h.target
		}
		if err := h.ingest.slice(ctx, WalkPublished, start, pub.CoveredFrom, time.Time{}, &irep); err != nil {
			return rep, fmt.Errorf("%s history walk, slice %s to %s: %w", h.ingest.source,
				start.Format(time.RFC3339), pub.CoveredFrom.Format(time.RFC3339), err)
		}
		irep.Slices++
		if err := h.store.ExtendIngestCheckpointBack(ctx, h.ingest.source, WalkPublished, start); err != nil {
			return rep, err
		}
		pub.CoveredFrom = start
	}
	return rep, nil
}
