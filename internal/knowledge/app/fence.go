package app

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/themis-project/themis/internal/knowledge/domain"
)

// The judging-generation fence of EDR-PSIRT-02 D9. The generation a binary implements is a
// claim; the generation that is authoritative for the estate is one row, so that it can be
// locked like any other input of an assessment. This service is the three acts on that row
// that are not an assessment: a process starting, a person lowering it, a person releasing it.

// FenceRecord is the fence row as stored.
type FenceRecord struct {
	domain.Fence
	// AdvancedAt is when the generation last moved, by a startup or by a lowering.
	AdvancedAt time.Time
	// Who pinned it, when and why; zero while not pinned.
	PinnedBy     string
	PinnedAt     time.Time
	PinnedReason string
}

// FenceAuditEntry is one deliberate change of the fence by a person.
type FenceAuditEntry struct {
	ID             int64
	Action         string // FenceLowered | FenceUnpinned
	FromGeneration int
	ToGeneration   int
	Pinned         bool
	ActorID        string
	Reason         string
	At             time.Time
}

// The audited actions.
const (
	FenceLowered  = "lowered"
	FenceUnpinned = "unpinned"
)

// FenceStore is the fence row and its audit. Every method that changes the row reads it under
// the row lock and decides from THAT value, never from an earlier read.
type FenceStore interface {
	// EnsureFence is the startup act: seed an empty fence, then compare-and-advance under the
	// lock. It returns the fence as it stands after the decision and what the process may do.
	EnsureFence(ctx context.Context, implemented int, at time.Time) (FenceRecord, domain.FenceAction, error)
	// FenceState reads the row; found=false while no process has seeded it.
	FenceState(ctx context.Context) (FenceRecord, bool, error)
	// FenceAudit lists the newest deliberate changes first.
	FenceAudit(ctx context.Context, limit int) ([]FenceAuditEntry, error)
	// LowerFence and UnpinFence apply a person's change and write its audit row in one
	// transaction; a refused change (a domain.ErrFence* error) writes nothing.
	LowerFence(ctx context.Context, change domain.FenceChange, at time.Time) (FenceRecord, error)
	UnpinFence(ctx context.Context, change domain.FenceChange, at time.Time) (FenceRecord, error)
}

// FenceStatus is what the fence says and what this process made of it.
type FenceStatus struct {
	Fence FenceRecord
	// Seeded is false while no process has seeded the fence (a node that never started its
	// assessment side); then Fence is the zero record.
	Seeded bool
	// Implemented is the generation this binary implements.
	Implemented int
	// Startup is what this process decided when it started: assess, advance (it advanced the
	// fence, and assesses) or refuse. Empty when Startup has not run.
	Startup domain.FenceAction
	// Assesses is whether this process runs its assessment workers.
	Assesses bool
	Audit    []FenceAuditEntry
}

// fenceAuditPage is how many audit rows a status carries.
const fenceAuditPage = 20

// FenceService owns the three non-assessment acts on the fence.
type FenceService struct {
	store       FenceStore
	clock       Clock
	implemented int
	startup     atomic.Value // domain.FenceAction
}

// NewFenceService wires the fence for a binary implementing the given generation — in
// production domain.VerdictGeneration; a parameter so that a test can be another binary.
func NewFenceService(store FenceStore, clock Clock, implemented int) *FenceService {
	return &FenceService{store: store, clock: clock, implemented: implemented}
}

// Startup runs the startup act once and remembers the decision. A process that is refused
// starts, serves reads, and runs no assessment worker; the decision is not revisited while the
// process lives — a person who clears a pin restarts the node they want to assess.
func (s *FenceService) Startup(ctx context.Context) (FenceStatus, error) {
	rec, action, err := s.store.EnsureFence(ctx, s.implemented, s.clock.Now())
	if err != nil {
		return FenceStatus{}, err
	}
	s.startup.Store(action)
	return s.status(rec, true, nil), nil
}

// Assesses reports whether this process may run its assessment workers: Startup ran and did
// not refuse. Before Startup it is false — nothing assesses on an undecided fence.
func (s *FenceService) Assesses() bool {
	action, _ := s.startup.Load().(domain.FenceAction)
	return action == domain.FenceAssess || action == domain.FenceAdvance
}

// Status reads the fence and its newest audit rows.
func (s *FenceService) Status(ctx context.Context) (FenceStatus, error) {
	rec, found, err := s.store.FenceState(ctx)
	if err != nil {
		return FenceStatus{}, err
	}
	audit, err := s.store.FenceAudit(ctx, fenceAuditPage)
	if err != nil {
		return FenceStatus{}, err
	}
	return s.status(rec, found, audit), nil
}

// Lower sets the fence to a lower (or the same) generation and pins it: the rollback. The
// actor is the one the edge resolved, never one the request states.
func (s *FenceService) Lower(ctx context.Context, expected, to int, reason, actorID string) (FenceStatus, error) {
	rec, err := s.store.LowerFence(ctx, domain.FenceChange{Expected: expected, To: to, ActorID: actorID, Reason: reason}, s.clock.Now())
	if err != nil {
		return FenceStatus{}, err
	}
	return s.afterChange(ctx, rec)
}

// Unpin clears the pin: roll-forward may resume, at the next start of a newer binary.
func (s *FenceService) Unpin(ctx context.Context, expected int, reason, actorID string) (FenceStatus, error) {
	rec, err := s.store.UnpinFence(ctx, domain.FenceChange{Expected: expected, ActorID: actorID, Reason: reason}, s.clock.Now())
	if err != nil {
		return FenceStatus{}, err
	}
	return s.afterChange(ctx, rec)
}

// afterChange answers a change with the row it left and the audit that now includes it. The
// change is committed either way: an audit read that fails must not turn it into an error.
func (s *FenceService) afterChange(ctx context.Context, rec FenceRecord) (FenceStatus, error) {
	audit, err := s.store.FenceAudit(ctx, fenceAuditPage)
	if err != nil {
		audit = nil
	}
	return s.status(rec, true, audit), nil
}

func (s *FenceService) status(rec FenceRecord, seeded bool, audit []FenceAuditEntry) FenceStatus {
	action, _ := s.startup.Load().(domain.FenceAction)
	return FenceStatus{Fence: rec, Seeded: seeded, Implemented: s.implemented, Startup: action,
		Assesses: s.Assesses(), Audit: audit}
}
