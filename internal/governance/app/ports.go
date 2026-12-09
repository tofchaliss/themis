package app

import (
	"context"
	"errors"
	"time"

	"github.com/themis-project/themis/internal/governance/domain"
	"github.com/themis-project/themis/internal/kernel/value"
)

// ErrConcurrent is returned when an optimistic-concurrency save loses the race; the
// service's retry loop reloads and retries (BCK-0043). Additive changes + idempotent
// find-or-create make retries converge (D9).
var ErrConcurrent = errors.New("governance: concurrent modification")

// ErrUnauthorized is returned when an actor without decision authority attempts to accept
// or reject a proposal. The authority line is ADR-fixed (D11 / CON-0009): only an
// authorized human or a Governance-owned policy may decide; AI and system may propose only.
var ErrUnauthorized = errors.New("governance: actor may not decide")

// ErrInvalidMatch is returned when an inbound ComponentMatched lacks a Release or Faultline.
var ErrInvalidMatch = errors.New("governance: match missing release or faultline")

// ErrUnknownDiscoveryCause is returned when an inbound release-correlation-completed fact
// carries a cause outside the closed two-value vocabulary (EDR-DELIVERY-01 M2-3). Nothing is
// recorded: the cause rides `governance.release_evaluated.v1` verbatim, so admitting a third
// value here would open an enum every consumer switches on.
//
// The inbound adapter maps it to a logged refusal rather than a handler error, because a handler
// error halts the whole Knowledge stream after five attempts (EDR-EVENTBUS-01 D8) and one
// malformed cause must not stop the pipeline.
var ErrUnknownDiscoveryCause = errors.New("governance: unknown discovery cause")

// ErrInvalidEvaluationSubject is returned when the same fact names no release or no SBOM. Same
// reasoning as the cause: a pending row keyed on a blank id could never resolve to anything.
var ErrInvalidEvaluationSubject = errors.New("governance: release evaluation missing release or sbom id")

// Governance integration/audit event types (D8). Position events are the only ones
// Communication consumes; the rest are Governance-internal (audit / metrics / workflow).
const (
	EventFindingOpened       = "governance.finding_opened"
	EventFindingResolved     = "governance.finding_resolved"
	EventFindingReopened     = "governance.finding_reopened"
	EventFindingArchived     = "governance.finding_archived"
	EventProposalRaised      = "governance.proposal_raised"
	EventProposalAccepted    = "governance.proposal_accepted"
	EventProposalRejected    = "governance.proposal_rejected"
	EventPositionEstablished = "governance.position_established"
	EventPositionRevised     = "governance.position_revised"
	// EventDispositionStale announces that a SUPPRESSING decision's premise has drifted and the
	// Finding should be looked at again (GOV-14b / D14). It is a completed fact, pushed — not a
	// state change: the Position is untouched and remains in force until a human or a governed
	// policy revises it. An acceptance does not vanish; it EXPIRES when its premise changes.
	EventDispositionStale = "governance.disposition_stale"
	// EventReleaseEvaluated announces that a RELEASE has been evaluated against one SBOM
	// (EDR-DELIVERY-01 M2-2 / N-M2b) — the per-Release trigger Communication turns into one
	// ticket. It is the only Governance event whose subject is a release rather than a Finding,
	// and the only one that names the product and the project.
	EventReleaseEvaluated = "governance.release_evaluated"
)

// OutboxNote is one integration event queued for delivery in the aggregate's own
// transaction (D8 · BCK-0041); the relay delivers it exactly-once-eventually. The store
// serializes Event to the persisted JSON payload.
type OutboxNote struct {
	EventType  string
	Event      any
	OccurredAt time.Time
}

// Repository is the Finding aggregate-root store (BCK-0042), guarded by optimistic
// concurrency (BCK-0043). The Finding is loaded and saved whole (D9).
type Repository interface {
	// GetByKey loads the Finding for a (Release, Faultline) business key; found=false if
	// none exists (the find-or-create birth check — D5).
	GetByKey(ctx context.Context, releaseID, faultlineID string) (domain.Finding, bool, error)
	// GetByID loads the Finding by its own identity (with proposals + position history).
	GetByID(ctx context.Context, id domain.FindingID) (domain.Finding, error)
	// FindingsByFaultline lists the ids of every Finding referencing a Faultline — the
	// FaultlineEnriched fan-out (D6/D9: many small per-aggregate transactions, never one).
	FindingsByFaultline(ctx context.Context, faultlineID string) ([]domain.FindingID, error)
	// SetBaseScore materializes Knowledge's CVE-intrinsic base score onto every Finding for a
	// Faultline (C6 — denormalized read-data, not aggregate state; Governance scales it by the
	// blast multiplier for C2).
	SetBaseScore(ctx context.Context, faultlineID string, score int) error
	// SetSignals materializes the current exploitability picture onto the Faultline's Findings, so
	// a decision taken later records the premise it rested on (GOV-14b).
	SetSignals(ctx context.Context, faultlineID string, sig domain.ExploitSignals) error
	// SetComponentVerdict mirrors a re-judged occurrence verdict onto the matching component
	// row of the (Release, Faultline) Finding (EDR-VERDICT-01 D5) — denormalized read-data
	// Knowledge owns, like SetBaseScore. A missing Finding or component row is a no-op: the
	// ComponentMatched that creates the row carries the same verdict.
	SetComponentVerdict(ctx context.Context, releaseID, faultlineID string, comp domain.MatchedComponent) error
	// RetireComponent withdraws a mirrored component from the ACTIVE projection (KN-SCAN-4(b)):
	// the occurrence does not denote an additional component. Marked, never deleted -- the row
	// stays for the audit trail. Idempotent; a miss is a no-op, not an error.
	RetireComponent(ctx context.Context, releaseID, faultlineID, purl, reason string, at time.Time) error
	// RestoreComponent returns a component retired by a document's withdrawal to the ACTIVE
	// projection, once a document in force names it again (EDR-EVIDENCE-01 D10). Only the
	// `evidence_withdrawn` retirement is restorable. Idempotent; a miss is a no-op.
	RestoreComponent(ctx context.Context, releaseID, faultlineID, purl string) error
	// SetBandAndFixes materializes the exploitability band and the SELECTED fix versions onto one
	// Finding, so a release rollup carries both without a read per row (DASH-2 / PLAN-3).
	SetBandAndFixes(ctx context.Context, findingID, band string, fixes []FixedVersion) error
	// ReleaseScope resolves the PRODUCT SCOPE of a release from its components across every
	// Finding on it (EDR-VEX-02 D12, DEF_GOV_RELEASE_SCOPE_FROM_FINDING).
	//
	// It exists because the release's OS identity is a property of the RELEASE, and deriving it
	// from one Finding's matched components reports a placeable release as unplaceable whenever
	// that Finding happens to carry only Maven/PyPI/npm packages. Measured 2026-09-21: a release
	// with 688 of 721 components carrying `el8` reported `not_comparable` against Red Hat's
	// `enterprise-linux 9` statements, where the truth available to Themis was `not_applicable`.
	//
	// Returns the ZERO scope when the release resolves to anything other than exactly one
	// distribution major — none, or several. "Several" is not a tie to break: a release built
	// from one base with packages from another genuinely has no single major, and asserting one
	// would be a guess dressed as a fact. The caller then keeps today's behaviour.
	ReleaseScope(ctx context.Context, releaseID string) (value.ProductScope, error)
	// Save persists the aggregate + outbox notes atomically. created=true inserts a new
	// Finding; otherwise it updates guarded by prevVersion and returns ErrConcurrent on a
	// version mismatch. Appended proposals/positions are persisted idempotently by key.
	Save(ctx context.Context, f domain.Finding, created bool, prevVersion int, notes []OutboxNote) error
}

// PositionAdvisor is the caller-side seam to the Intelligence Gateway (D8/D13,
// Revision 2): given a Finding id it returns an advisory position recommendation, or
// produced=false for "no proposal" (AI disabled, unavailable, or declined — a safe
// outcome that never blocks). The disable gate is a wiring choice: a real client vs a
// no-op advisor. Intelligence owns no truth — Governance records the advice as its own
// (advisory) Proposal.
type PositionAdvisor interface {
	// The NoProposal return is WHY nothing was produced (AI-204-1) — "disabled",
	// "provider_error", "insufficient", … — zero when a recommendation WAS produced. It is
	// diagnostic only and never changes what Governance does: a declined recommendation and an
	// outage both leave the Finding untouched. What differs is what an operator should do about
	// it, and a bare "no proposal" cannot tell them.
	RecommendPosition(ctx context.Context, findingID string) (Recommendation, bool, NoProposal, error)
}

// NoProposal states why the advisor produced nothing: a CLOSED-vocabulary Reason and an
// optional free-form Detail.
//
// Two fields, not one string. The Gateway already sends them as two headers; this adapter
// seam used to flatten them into "business_invalid: <detail>", and every consumer that looked
// the reason up in a table then missed — a safety refusal rendered to the operator as "the
// Gateway stated no reason", the exact ambiguity AI-204-1 exists to remove
// (DEF_GOV_AI_REASON_COMPOSITE_BREAKS_TAXONOMY, 2026-09-21). Detail is worth keeping — the
// bare word `provider_error` does not say the provider timed out at 60s — so it is carried
// beside the reason rather than inside it (EDR-VEX-02 D1's "three concepts, three fields").
type NoProposal struct {
	Reason string // the closed taxonomy a consumer may switch on
	Detail string // free-form elaboration; never parsed, only displayed
}

// Recommendation is the advisory content Intelligence returns, mapped into Governance's
// own vocabulary at the adapter boundary (no cross-context import).
type Recommendation struct {
	Stance     string
	Confidence float64
	Reasoning  string
	Capability string // originating capability ref, e.g. "recommend_position@v1"
	DecidedBy  string // which Intelligence plan step decided — "llm:<stance>"
	// Evidence is what the recommendation claims to rest on. Governance Business-Verifies
	// every reference against its own Finding before recording (T8) — the runtime's own
	// grounding check measured the model against context it was handed, so only the context
	// owner can confirm the claim is consistent with the system of record.
	Evidence []string
	// RationaleWarnings lists identifiers the free-text Reasoning names that the Gateway's
	// grounding did not contain (T8 / TRUST-8). Advisory: the recommendation is well-formed and
	// its structured Evidence is separately Business-Verified below — this only marks that the
	// NARRATIVE cites ids nobody supplied. It is carried into the recorded rationale so the
	// caveat sits beside the prose it qualifies, where the deciding human reads it.
	RationaleWarnings []string
}

// IDGenerator assigns new opaque Finding / Governance-Proposal identities.
type IDGenerator interface {
	NewID() string
}

// Clock supplies the current time (injectable for tests).
type Clock interface {
	Now() time.Time
}
