package app

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// DefaultPSIRTRetainMonths is how long a PSIRT index row nothing points at is kept (EDR-PSIRT-02
// O1, answered 2026-12-03: 13 months).
const DefaultPSIRTRetainMonths = 13

// PSIRTReferences is what Governance's Security Issues and cases point at: every CVE an issue
// holds in force or a case was ever about, and every advisory an issue holds in force. A source
// record that names one of them, or is one of them, is never pruned (O1, O5).
type PSIRTReferences struct {
	CVEs       []string
	Advisories []AdvisoryRef
}

// AdvisoryRef is one advisory by its source key (the index's source, such as "redhat") and its
// id there (the index's source_id).
type AdvisoryRef struct {
	Source string
	ID     string
}

// PSIRTReferenceSource reads Governance's references over its read API.
type PSIRTReferenceSource interface {
	PSIRTReferences(ctx context.Context) (PSIRTReferences, error)
}

// PruneReport is what one retention pass removed.
type PruneReport struct {
	Records    int // source records removed, each with all its versions
	Statements int // statement rows (versions) removed
	Lines      int // index lines removed
	Cutoff     time.Time
}

// PSIRTRetainStore removes, in one transaction, the source records whose last activity is before
// cutoff and every index line only they name, and nothing that anything points at: a line with a
// tie (in force or retired), a card, a card fetch, a reference in keep; a record that names such a
// line, or is an advisory in keep, or first named a line that stays. A record is removed with
// every version and every link, or not at all.
type PSIRTRetainStore interface {
	PruneIndex(ctx context.Context, cutoff time.Time, keep PSIRTReferences) (PruneReport, error)
}

// ErrNoReferenceSource is returned when the pass has no way to ask Governance: without the
// references nothing may be pruned.
var ErrNoReferenceSource = errors.New("psirt retention: no reference source")

// PSIRTRetainService prunes the PSIRT index (PSIRT-RETAIN-1).
type PSIRTRetainService struct {
	refs   PSIRTReferenceSource
	store  PSIRTRetainStore
	clock  Clock
	months int
}

// NewPSIRTRetainService wires the pass; months <= 0 selects DefaultPSIRTRetainMonths.
func NewPSIRTRetainService(refs PSIRTReferenceSource, store PSIRTRetainStore, clock Clock, months int) *PSIRTRetainService {
	if months <= 0 {
		months = DefaultPSIRTRetainMonths
	}
	return &PSIRTRetainService{refs: refs, store: store, clock: clock, months: months}
}

// RunOnce asks Governance what it points at, then prunes. When Governance cannot be asked the
// pass prunes nothing: an unread reference is never "no reference".
func (s *PSIRTRetainService) RunOnce(ctx context.Context) (PruneReport, error) {
	if s.refs == nil {
		return PruneReport{}, ErrNoReferenceSource
	}
	keep, err := s.refs.PSIRTReferences(ctx)
	if err != nil {
		return PruneReport{}, fmt.Errorf("psirt retention: governance references unread, nothing pruned: %w", err)
	}
	cutoff := s.clock.Now().UTC().AddDate(0, -s.months, 0)
	rep, err := s.store.PruneIndex(ctx, cutoff, keep)
	rep.Cutoff = cutoff
	return rep, err
}
