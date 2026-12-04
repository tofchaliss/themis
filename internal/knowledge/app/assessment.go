package app

import (
	"context"
	"errors"
	"time"

	"github.com/themis-project/themis/internal/kernel/value"
	"github.com/themis-project/themis/internal/knowledge/domain"
)

// The assessment contract of EDR-PSIRT-02 D9 (gate F4), as the app ring sees it. Judging
// happens here, outside any transaction; recording a verdict happens in the store, which holds
// the three input stamps from its currency check to its commit and refuses an assessment whose
// inputs moved. This file names the outcomes of that refusal and what a caller does about them.

// Why an assessment was not committed. In every case NOTHING was written: no verdict, no
// generation, no event.
var (
	// ErrAssessmentStale — an input the verdict was computed from moved before the assessment
	// took its locks: the card, or the inventory the release is judged from. The verdict
	// describes a world that no longer exists; the caller recomputes from the latest inputs.
	ErrAssessmentStale = errors.New("knowledge: the assessment's inputs moved before it could commit")
	// ErrAssessmentBusy — a lock was not granted within the bounded wait
	// (THEMIS_KNOWLEDGE_ASSESSMENT_LOCK_TIMEOUT). The fail-safe is to discard, not to queue.
	ErrAssessmentBusy = errors.New("knowledge: an assessment lock was not granted in time")
	// ErrAssessmentFenced — the estate's authoritative judging generation is not this binary's.
	// The caller does not recompute: this binary is superseded, or held out by a pinned fence.
	ErrAssessmentFenced = errors.New("knowledge: this binary's judging generation is not the estate's")
	// ErrInputBusy — an input writer could not take its own row within its bounded wait
	// (THEMIS_KNOWLEDGE_INPUT_LOCK_TIMEOUT), every retry included. Nothing was written: content
	// is never committed without its stamp.
	ErrInputBusy = errors.New("knowledge: an input row was not granted in time")
)

// discarded reports whether err is a discard the caller may answer by recomputing.
func discarded(err error) bool {
	return errors.Is(err, ErrAssessmentStale) || errors.Is(err, ErrAssessmentBusy)
}

// DefaultMaxDiscards is how many consecutive discards one occurrence may take before it is left
// to the re-judge sweep (THEMIS_KNOWLEDGE_ASSESSMENT_MAX_DISCARDS). An occurrence whose inputs
// churn faster than it can be judged is a sweep's problem, not a spin loop's.
const DefaultMaxDiscards = 3

// clampDiscards keeps the bound usable: below 1 a single contended attempt would never retry.
func clampDiscards(n int) int {
	if n < 1 {
		return DefaultMaxDiscards
	}
	return n
}

// InventoryLedger is Knowledge's own record of which SBOM each release is judged from, and the
// stamp that orders those SBOMs (D9's `inventory_version`).
type InventoryLedger interface {
	// AdvanceInventory records evidenceID as the release's assessment inventory. A different
	// SBOM than the one on record advances the stamp by one; the same SBOM changes nothing. It
	// is an input writer: it runs in a transaction of its own that takes only the release's
	// row, exclusively, whatever transaction rides the context.
	AdvanceInventory(ctx context.Context, releaseID, evidenceID string, at time.Time) (domain.InventoryStamp, error)
	// InventoryOf returns the release's current stamp; the zero stamp when it has none.
	InventoryOf(ctx context.Context, releaseID string) (domain.InventoryStamp, error)
}

// AssessmentScope lets a unit of work that will assess many occurrences of one release take
// them all first. The inbox transaction folds cards and then records matches, so without this
// it would hold a card while asking for an occurrence — the opposite order to an assessment,
// which is a deadlock waiting for the sweep to meet it. Outside a unit of work it does nothing.
type AssessmentScope interface {
	LockReleaseOccurrences(ctx context.Context, releaseID string) error
}

// OriginPSIRT is the DetectionOrigin of an occurrence that began as a PSIRT candidate
// (EDR-PSIRT-02 D5): no feed and no scanner matched its version, a name or a package identity
// tied it. That is why it alone can be "cannot tell".
const OriginPSIRT = "psirt"

// assessOccurrence is judgeOccurrence plus the closed reason code (EDR-PSIRT-02 O8). It is the
// one entry point of every path that records a verdict, so the code cannot drift from the state
// it explains. origin is the occurrence's detection origin: every origin but OriginPSIRT is a
// source that matched the version itself.
func assessOccurrence(view domain.EnterpriseView, comp InventoryComponent, bridge BridgeContext, origin string) domain.OccurrenceVerdict {
	verdict := judgeOccurrence(view, comp, bridge)
	verdict.Code = domain.ReasonCodeFor(verdict, versionEvidence(view, comp, origin))
	return verdict
}

// versionEvidence reads what the card's ranges say about one component, through the ranges that
// speak about its world (KN-RANGE-ECO-1) and with the installed version the range gate uses.
func versionEvidence(view domain.EnterpriseView, comp InventoryComponent, origin string) domain.VersionEvidence {
	installed := value.RPMInstalledVersion(comp.Ecosystem, comp.Version, comp.PURL)
	affected := value.AffectedRange{Ecosystem: comp.Ecosystem,
		Groups: view.RangesFor(comp.Ecosystem, comp.Name, comp.Source)}
	return domain.VersionEvidence{
		Range:           affected.Applicability(installed),
		AnyRange:        len(view.AffectedRanges) > 0 || len(view.RangeStatements) > 0,
		VersionReadable: value.VersionParsable(comp.Ecosystem, comp.Version),
		SourceMatched:   origin != OriginPSIRT,
	}
}

// cardSource loads a card as it stands now — what a discarded assessment recomputes from.
type cardSource interface {
	GetByID(ctx context.Context, id domain.FaultlineID) (domain.Faultline, error)
}

// recordAssessed records one judged occurrence, recomputing when the store discards it. build
// judges against the card it is given and returns the match to record; it is called again with
// the reloaded card after each discard, up to maxDiscards consecutive ones. It returns the card
// the recorded verdict was judged against, so a caller that keeps cards across items keeps the
// current one. After the last discard the error is returned: the occurrence is the sweep's.
func recordAssessed(ctx context.Context, rec MatchRecorder, cards cardSource, maxDiscards int,
	card domain.Faultline, build func(domain.Faultline) Match) (bool, domain.Faultline, error) {
	for attempt := 1; ; attempt++ {
		created, err := rec.RecordMatch(ctx, build(card))
		if err == nil {
			return created, card, nil
		}
		if !discarded(err) || attempt >= maxDiscards {
			return false, card, err
		}
		fresh, lerr := cards.GetByID(ctx, card.ID())
		if lerr != nil {
			return false, card, lerr
		}
		card = fresh
	}
}
