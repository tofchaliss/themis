package app

import (
	"context"
	"errors"
	"time"

	"github.com/themis-project/themis/internal/knowledge/domain"
)

// ErrConcurrent is returned when an optimistic-concurrency save loses the race; the
// caller (or the service's retry loop) reloads and retries.
var ErrConcurrent = errors.New("knowledge: concurrent modification")

// Knowledge integration-event types (D8). Thin payloads; consumers read detail via the
// read API.
const (
	EventFaultlineCreated    = "knowledge.faultline_created"
	EventFaultlineEnriched   = "knowledge.faultline_enriched"
	EventFaultlineMatured    = "knowledge.faultline_matured"
	EventFaultlineSuperseded = "knowledge.faultline_superseded"
	EventComponentMatched    = "knowledge.component_matched"
	// EventComponentVerdictChanged — an EXISTING occurrence's verdict state changed on a
	// re-judgement (EDR-VERDICT-01 D5/D6). Emitted only on a real state change.
	EventComponentVerdictChanged = "knowledge.component_verdict_changed"
	// EventComponentRetired announces that a recorded occurrence does not denote an additional
	// component and leaves the active projection (KN-SCAN-4(b)). Follows the existing
	// `knowledge.component_*` vocabulary rather than inventing a lifecycle taxonomy; `retired`
	// is the word this codebase already uses in prose for a terminal, relationship-free exit
	// (see Finding.Archive), as distinct from `superseded`, which names a replacement.
	EventComponentRetired = "knowledge.component_retired"
	// EventComponentRestored — an occurrence retired by a document's withdrawal is named again
	// by a document in force and re-enters the active projection (EDR-EVIDENCE-01 D10).
	EventComponentRestored = "knowledge.component_restored"
	// EventFixPublished — a vendor fix is newly on record for a package an open occurrence
	// carries (EDR-INCIDENT-01 D1). Per occurrence and per new bound; Governance digests it.
	EventFixPublished = "knowledge.fix_published"
	// EventReleaseCorrelationCompleted — Knowledge finished correlating one SBOM
	// (EDR-DELIVERY-01 M2-1). Unlike every other event here it is about a RELEASE, not a card,
	// so its subject is the release id; it is the only Knowledge event a consumer may read as
	// "there is nothing more coming for this SBOM".
	EventReleaseCorrelationCompleted = "knowledge.release_correlation_completed"
	// EventPSIRTAssociated — a PSIRT tie entered a state worth telling (EDR-PSIRT-02 D9):
	// a match, a name a person confirmed, or a verdict that got worse. Once per state, ever;
	// its subject is the card when there is one, else the tie's own id.
	EventPSIRTAssociated = "knowledge.psirt_associated"
)

// OutboxNote is one integration event queued for delivery in the aggregate's own
// transaction (D8 · BCK-0041); the relay delivers it exactly-once-eventually. The
// store serializes Event to the persisted JSON payload.
type OutboxNote struct {
	EventType  string
	Event      any
	OccurredAt time.Time
}

// Repository is the Faultline aggregate-root store (BCK-0042), guarded by optimistic
// concurrency (BCK-0043).
type Repository interface {
	// GetByCVE loads the card for a canonical CVE; found=false if none exists.
	GetByCVE(ctx context.Context, cve string) (domain.Faultline, bool, error)
	// GetByID loads the card by its own identity.
	GetByID(ctx context.Context, id domain.FaultlineID) (domain.Faultline, error)
	// Save persists the aggregate + outbox notes atomically. created=true inserts a new
	// card; otherwise it updates guarded by prevVersion and returns ErrConcurrent on a
	// version mismatch. Newly-appended proposals are persisted idempotently by sequence.
	Save(ctx context.Context, f domain.Faultline, created bool, prevVersion int, notes []OutboxNote) error
}

// IDGenerator assigns new opaque Faultline identities.
type IDGenerator interface {
	NewID() string
}

// Clock supplies the current time (injectable for tests).
type Clock interface {
	Now() time.Time
}
