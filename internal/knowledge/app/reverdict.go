package app

import (
	"context"
	"time"

	"github.com/themis-project/themis/internal/knowledge/domain"
)

// The re-verdict (EDR-VERDICT-01 D6). A verdict fires when an occurrence is recorded — but
// vendor bounds arrive on later feed sweeps, and the rows that already exist ARE the estate
// (the motivating KN-VERDICT-1 finding predated its bounds by months). This service re-judges
// exactly the rows whose "judged against card version N" stamp lags their card:
//
//   - the CATCH-UP path: a bounded interval sweep drains history (every pre-feature row starts
//     at stamp 0) and anything the trigger missed while the process was down — the stamps make
//     it self-targeting, idempotent, and free once everything is current;
//   - the IMMEDIATE path: fix-folding feed loops call Nudge() after a tick that folded
//     something, so the sweep runs within seconds of real card news and finds precisely the
//     rows those folds made stale. The fold moment itself never re-judges inline — folding can
//     happen inside an inbox transaction, and the bridge needs an Evidence inventory read the
//     D7 read/write split forbids there.
//
// Re-judging goes through the SAME RecordMatch seam as intake: a semantic change updates the
// row and emits ComponentVerdictChanged; a confirming re-judgement advances the stamp
// silently; rows are never deleted.

// DefaultReverdictInterval is the catch-up cadence (THEMIS_REVERDICT_INTERVAL); the nudge
// path makes real news land much faster, so this is a backstop, not the latency.
const DefaultReverdictInterval = 12 * time.Hour

// DefaultReverdictBatch bounds one sweep (THEMIS_REVERDICT_BATCH); a large estate drains
// across nudges/ticks.
const DefaultReverdictBatch = 200

// StaleOccurrence is one match row whose verdict stamp lags its card, with everything a
// re-judgement needs: the component as recorded, and the currently recorded state (so the
// sweep can count real changes apart from silent stamp refreshes).
type StaleOccurrence struct {
	ReleaseID   string
	FaultlineID domain.FaultlineID
	CVE         string
	Component   InventoryComponent
	Current     domain.VerdictState
	// Origin is the occurrence's recorded detection origin; "" on a row recorded before it was
	// stored. The reason code depends on it (EDR-PSIRT-02 O8).
	Origin string
}

// StaleOccurrenceSource lists match rows needing re-judgement — behind their card's version,
// behind the given judgement-logic generation, OR behind the inventory their release is judged
// from (EDR-PSIRT-02 D9, the third stamp) — oldest release first, bounded.
type StaleOccurrenceSource interface {
	StaleVerdictOccurrences(ctx context.Context, generation, limit int) ([]StaleOccurrence, error)
}

// ReleaseEvidenceSource resolves a release to its latest correlated evidence id (the
// KN-RECOR-1 ledger) — how the sweep rebuilds the bridge context the intake path had in hand.
// found=false means the release never went through correlation (a scanner-only release).
type ReleaseEvidenceSource interface {
	EvidenceForRelease(ctx context.Context, releaseID string) (string, bool, error)
}

// ReleaseOccurrenceSource lists every component recorded on a release's matches — the
// fallback sibling set for a release with no correlated inventory: the scanner path recorded
// every examined component (D2), so its match rows ARE the same-inventory candidate set.
type ReleaseOccurrenceSource interface {
	MatchComponentsForRelease(ctx context.Context, releaseID string) ([]InventoryComponent, error)
}

// ReverdictService re-judges stale occurrences (D6).
type ReverdictService struct {
	stale     StaleOccurrenceSource
	ledger    ReleaseEvidenceSource
	relComps  ReleaseOccurrenceSource
	inventory InventoryReader
	repo      Repository
	matches   MatchRecorder
	clock     Clock

	batch          int
	inferredBridge bool
	nudge          chan struct{}
	// The assessment contract (EDR-PSIRT-02 D9). stamps is the inventory ledger: with it the
	// sweep judges from the inventory Knowledge holds for the release and stamps the verdict
	// with it; nil keeps the re-discovery ledger's evidence and the zero stamp.
	stamps      InventoryLedger
	maxDiscards int
}

// NewReverdictService wires the re-verdict ports. batch <= 0 falls back to the default —
// a misconfigured knob must not turn the sweep into an unbounded pass (or a zero one).
func NewReverdictService(stale StaleOccurrenceSource, ledger ReleaseEvidenceSource, relComps ReleaseOccurrenceSource,
	inventory InventoryReader, repo Repository, matches MatchRecorder, clock Clock, batch int) *ReverdictService {
	if batch <= 0 {
		batch = DefaultReverdictBatch
	}
	return &ReverdictService{
		stale: stale, ledger: ledger, relComps: relComps, inventory: inventory,
		repo: repo, matches: matches, clock: clock,
		batch: batch, inferredBridge: true, nudge: make(chan struct{}, 1),
		maxDiscards: DefaultMaxDiscards,
	}
}

// WithAssessment attaches the inventory ledger and the bound on consecutive discards of one
// occurrence (EDR-PSIRT-02 D9; below 1 = the default).
func (s *ReverdictService) WithAssessment(stamps InventoryLedger, maxDiscards int) *ReverdictService {
	s.stamps, s.maxDiscards = stamps, clampDiscards(maxDiscards)
	return s
}

// MaxDiscards reports the bound in force, so the composition root can log what it applies.
func (s *ReverdictService) MaxDiscards() int { return s.maxDiscards }

// WithInferredBridge sets the D4 switch, mirroring the intake services — one switch, one
// meaning, every door.
func (s *ReverdictService) WithInferredBridge(enabled bool) *ReverdictService {
	s.inferredBridge = enabled
	return s
}

// Nudge asks the sweep loop to run now (the immediate path). Non-blocking and coalescing: a
// burst of folds while a sweep is already pending collapses to one wake-up, which is correct —
// the stamps, not the nudge count, decide what gets re-judged.
func (s *ReverdictService) Nudge() {
	select {
	case s.nudge <- struct{}{}:
	default:
	}
}

// NudgeC is the wake-up channel the composition root's loop selects on beside its ticker.
func (s *ReverdictService) NudgeC() <-chan struct{} { return s.nudge }

// Generation reports the judgement-logic generation this service applies — the value a
// re-judged row is stamped with. Exposed so the composition root can log it without importing
// the domain ring, which it otherwise never does.
func (s *ReverdictService) Generation() int { return domain.VerdictGeneration }

// SweepReport is the outcome of one bounded batch.
type SweepReport struct {
	// Rejudged rows were assessed and are stamp-current now.
	Rejudged int
	// Changed is how many of those moved between open and cleared.
	Changed int
	// Discarded rows were NOT committed: their inputs kept moving, or a lock was not granted,
	// MaxDiscards times in a row. They stay stale and the next sweep judges them against
	// whatever is current then.
	Discarded int
	// Full is true when the batch filled, so more stale rows remain.
	Full bool
}

// Sweep re-judges one bounded batch of stale occurrences. Returns how many rows were
// re-judged (stamped current), how many actually changed state, and whether the batch FILLED —
// meaning more stale rows remain and the caller should sweep again rather than wait out the
// interval (KN-REVERDICT-1).
//
// `full` alone is NOT a safe signal to loop on, and the reason is the fail-safety below: rows
// whose release is skipped stay stale AND unstamped, so a release that sorts early and has a
// batch's worth of rows would refill the same batch forever. The caller must also require
// PROGRESS (`rejudged > 0`) — see reverdictLoop.
//
// Per-release fail-safety: the bridge context is rebuilt per release — the correlated
// inventory where the ledger has one, the release's own recorded occurrences where it does not
// (a scanner-only release). When the inventory READ fails, the whole release is skipped and
// its rows stay stale for the next sweep: judging with a poorer context than the evidence
// actually offers, then stamping the result current, would silently downgrade the verdict —
// the one direction this arc exists to close.
func (s *ReverdictService) Sweep(ctx context.Context) (rejudged, changed int, full bool, err error) {
	r, err := s.SweepBatch(ctx)
	return r.Rejudged, r.Changed, r.Full, err
}

// SweepBatch is Sweep with the discards counted (EDR-PSIRT-02 D9). An assessment the store
// discards — the card or the inventory moved under it, or a lock was not granted — is
// recomputed from the latest inputs, at most MaxDiscards times in a row; then the row is left
// stale for the next sweep rather than spun on. A fenced-out binary stops the sweep with
// ErrAssessmentFenced: it does not recompute, it is superseded.
func (s *ReverdictService) SweepBatch(ctx context.Context) (SweepReport, error) {
	var report SweepReport
	rows, err := s.stale.StaleVerdictOccurrences(ctx, domain.VerdictGeneration, s.batch)
	if err != nil || len(rows) == 0 {
		return report, err
	}

	// One judging context and one card read per distinct release/card in the batch, not per
	// row — dropped again whenever the store says what they were read from has moved.
	contexts := map[string]*judgingContext{}
	cards := map[domain.FaultlineID]domain.Faultline{}
	now := s.clock.Now()

	for _, row := range rows {
		for attempt := 1; ; attempt++ {
			jc, ok := contexts[row.ReleaseID]
			if !ok {
				jc = s.contextFor(ctx, row.ReleaseID)
				contexts[row.ReleaseID] = jc
			}
			if jc == nil {
				break // inventory read failed — the release's rows stay stale, retried next sweep
			}
			card, ok := cards[row.FaultlineID]
			if !ok {
				if card, err = s.repo.GetByID(ctx, row.FaultlineID); err != nil {
					return report, err // a store fault, not a feed gap — surface it
				}
				cards[row.FaultlineID] = card
			}
			verdict := assessOccurrence(card.View(), row.Component, jc.bridge, row.Origin)
			_, err = s.matches.RecordMatch(ctx, Match{
				ReleaseID: row.ReleaseID, FaultlineID: row.FaultlineID, CVE: row.CVE,
				Component: row.Component, Verdict: verdict, CardVersion: card.Version(),
				Inventory: jc.stamp,
				// The class is computed here too, from the card already in hand (KN-CLAIM-1,
				// 2026-09-17). Classification is not this sweep's subject, but the emitted payload
				// was ASSERTING something false: every ComponentVerdictChanged carried
				// claim_class="" — i.e. "unknown" — for components whose card names carriers.
				//
				// Nothing was corrupted by that, because Governance mirrors a verdict through
				// SetComponentVerdict, which writes the three verdict columns and never
				// claim_class. So this is a truthfulness fix, not a bug fix: it establishes the
				// invariant that every recorded match carries a COMPUTED class, so a future reader
				// of this event cannot be misled, and empty means unknown everywhere.
				ClaimClass: domain.ClassifyClaim(
					card.View().CarrierProducts, componentPackage(row.Component), row.Component.Name),
				DetectionOrigin: row.Origin,
				OccurredAt:      now,
			})
			if err == nil {
				report.Rejudged++
				if verdict.State.IsOpen() != row.Current.IsOpen() {
					report.Changed++
				}
				break
			}
			if !discarded(err) {
				return report, err
			}
			// What this verdict was computed from has moved, or could not be held: read both
			// inputs again before the next attempt, and give up on the row after the bound.
			delete(contexts, row.ReleaseID)
			delete(cards, row.FaultlineID)
			if attempt >= s.maxDiscards {
				report.Discarded++
				break
			}
		}
	}
	report.Full = len(rows) == s.batch
	return report, nil
}

// judgingContext is what one release contributes to a re-judgement: the bridge context, and
// the inventory stamp it was read under.
type judgingContext struct {
	bridge BridgeContext
	stamp  domain.InventoryStamp
}

// contextFor rebuilds the judging context for one release, or nil when the evidence it needs is
// unreachable this sweep.
func (s *ReverdictService) contextFor(ctx context.Context, releaseID string) *judgingContext {
	jc := &judgingContext{bridge: BridgeContext{InferredBridge: s.inferredBridge}}
	evidenceID, found, err := s.evidenceOf(ctx, releaseID, jc)
	if err != nil {
		return nil
	}
	if found {
		inv, ierr := s.inventory.GetInventory(ctx, evidenceID)
		if ierr != nil {
			return nil
		}
		jc.bridge.Siblings, jc.bridge.Owners = inv.Components, inv.Owners
		return jc
	}
	comps, cerr := s.relComps.MatchComponentsForRelease(ctx, releaseID)
	if cerr != nil {
		return nil
	}
	jc.bridge.Siblings = comps
	return jc
}

// evidenceOf names the SBOM a release is judged from. With the inventory ledger it is the
// stamp's own SBOM, and the stamp is kept for the verdicts; without one it is the re-discovery
// ledger's, as before the assessment contract.
func (s *ReverdictService) evidenceOf(ctx context.Context, releaseID string, jc *judgingContext) (string, bool, error) {
	if s.stamps == nil {
		return s.ledger.EvidenceForRelease(ctx, releaseID)
	}
	stamp, err := s.stamps.InventoryOf(ctx, releaseID)
	if err != nil {
		return "", false, err
	}
	jc.stamp = stamp
	return stamp.EvidenceID, stamp.EvidenceID != "", nil
}
