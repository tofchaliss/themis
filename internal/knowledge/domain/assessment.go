package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
)

// The assessment contract of EDR-PSIRT-02 D9 (gate F4): an assessment may commit only if the
// input snapshot it evaluated is still the current authoritative snapshot at commit time. The
// domain owns the three small pure parts of it — what an assessment's inputs are, when a new
// assessment generation is minted, and what a fence row lets a process do. The locks that make
// them hold are the store's.

// InventoryStamp names the inventory a release is judged from: the ordinal of the SBOM and the
// SBOM itself. The zero value is a release with no SBOM inventory. It means "the inventory
// Knowledge judges from", not "the newest bytes Evidence holds".
type InventoryStamp struct {
	Version    int64
	EvidenceID string
}

// AssessmentInput is the complete input set of one assessment: everything that can change its
// verdict. Any later input that can materially change a verdict must be added here, and adding
// one changes every digest once — which is the same reasoning VerdictGeneration embodies.
type AssessmentInput struct {
	// CardVersion is the card's optimistic stamp: the ranges, fixes and vendor statements applied.
	CardVersion int
	// LogicGeneration is the judging logic that produced the verdict.
	LogicGeneration int
	// EvidenceID is the inventory statement the component was read from; "" when there is none.
	EvidenceID string
	// The component as the assessed inventory states it.
	PURL, Name, Version, Ecosystem, Source string
}

// Digest identifies the CONTENT of an input set. It is for comparison only: equal digests mean
// the same inputs, and nothing more. It is never a currency — a return to earlier inputs
// repeats a digest and is still a new assessment — which is why the assessment generation is a
// minted counter and not this value.
func (i AssessmentInput) Digest() string {
	h := sha256.New()
	for _, part := range []string{
		strconv.Itoa(i.CardVersion), strconv.Itoa(i.LogicGeneration), i.EvidenceID,
		i.PURL, i.Name, i.Version, i.Ecosystem, i.Source,
	} {
		// Length-prefixed, so no two different input sets can spell the same byte stream.
		h.Write([]byte(strconv.Itoa(len(part))))
		h.Write([]byte{':'})
		h.Write([]byte(part))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// MintsGeneration reports whether an assessment is a NEW one: its inputs differ from the ones
// the occurrence was last assessed with, or its verdict moved between open and cleared. An
// unchanged recalculation mints nothing — and then nothing is written and nothing announced.
func MintsGeneration(recordedDigest, digest string, recorded, judged VerdictState) bool {
	return recordedDigest != digest || recorded.IsOpen() != judged.IsOpen()
}

// Fence is the authoritative judging-logic generation of an estate, as its one row states it.
type Fence struct {
	Generation int
	// Pinned is true when a person set the generation deliberately (a rollback). The estate is
	// then HELD at it, not merely at it.
	Pinned bool
}

// FenceAction is what a starting process does about the fence.
type FenceAction string

const (
	// FenceAssess — the estate is on this binary's generation: assess, change nothing.
	FenceAssess FenceAction = "assess"
	// FenceAdvance — the estate is behind this binary and nobody pinned it: advance the fence to
	// this binary's generation, then assess. This is the deployment transition.
	FenceAdvance FenceAction = "advance"
	// FenceRefuse — this binary must not assess: the estate has moved past it, or a person holds
	// the estate at another generation. It starts, serves reads, and runs no assessment worker.
	FenceRefuse FenceAction = "refuse"
)

// StartupAction decides what a process implementing `implemented` does at startup. It has ONE
// order of evaluation and the pin is read first, because the ordinary rule is the wrong rule
// after a deliberate rollback: "greater advances" would undo it. The caller must pass the fence
// as read UNDER the row lock — a value read before the lock decides nothing.
func (f Fence) StartupAction(implemented int) FenceAction {
	if f.Pinned {
		if implemented == f.Generation {
			return FenceAssess // the rollback target must not be locked out by its own fence
		}
		return FenceRefuse // above it: held below this binary; below it: below the fence, as always
	}
	switch {
	case f.Generation < implemented:
		return FenceAdvance
	case f.Generation == implemented:
		return FenceAssess
	default:
		return FenceRefuse
	}
}

// AdmitsCommit reports whether an assessment by a binary implementing `implemented` may commit
// under this fence: only at exactly the fence's generation, pinned or not. It never advances
// anything — advancing is startup's act.
func (f Fence) AdmitsCommit(implemented int) bool { return f.Generation == implemented }

// The reasons a deliberate fence change is refused. A refused change writes nothing.
var (
	// ErrFenceInvalid — the request names no actor, no reason or no usable generation.
	ErrFenceInvalid = errors.New("knowledge: a fence change needs an actor, a reason and a generation of 1 or more")
	// ErrFenceExpectation — the fence is not at the generation the operator expected: it moved
	// since they looked, so their command is about a starting point that no longer exists.
	ErrFenceExpectation = errors.New("knowledge: the fence is not at the expected generation")
	// ErrFenceRaise — a lowering may not raise. Raising is a deployment's act, never a person's.
	ErrFenceRaise = errors.New("knowledge: a lowering cannot raise the fence")
	// ErrFenceNotPinned — there is no pin to clear.
	ErrFenceNotPinned = errors.New("knowledge: the fence is not pinned")
)

// FenceChange is a person's request to change the fence: lower it to a generation and pin it,
// or clear the pin.
type FenceChange struct {
	// Expected is the generation the operator saw. The change applies only if the fence is
	// still there when the row is locked.
	Expected int
	// To is the generation to hold the estate at. Unused when clearing the pin.
	To      int
	ActorID string
	Reason  string
}

// normalize trims the words a person typed and reports whether the change names who and why.
func (c FenceChange) normalize() (FenceChange, bool) {
	c.ActorID, c.Reason = strings.TrimSpace(c.ActorID), strings.TrimSpace(c.Reason)
	return c, c.ActorID != "" && c.Reason != "" && c.Expected >= 1
}

// Lower applies a lowering to the fence as read under the row lock: it returns the pinned fence,
// or why the change is refused. Lowering to the generation the fence is already at is allowed:
// that pins the estate where it is.
func (f Fence) Lower(c FenceChange) (Fence, FenceChange, error) {
	c, ok := c.normalize()
	if !ok || c.To < 1 {
		return f, c, ErrFenceInvalid
	}
	if f.Generation != c.Expected {
		return f, c, ErrFenceExpectation
	}
	if c.To > f.Generation {
		return f, c, ErrFenceRaise
	}
	return Fence{Generation: c.To, Pinned: true}, c, nil
}

// Unpin clears the pin and leaves the generation where it is. Resuming roll-forward is then a
// starting process's act: the next one above the fence advances it.
func (f Fence) Unpin(c FenceChange) (Fence, FenceChange, error) {
	c, ok := c.normalize()
	if !ok {
		return f, c, ErrFenceInvalid
	}
	if f.Generation != c.Expected {
		return f, c, ErrFenceExpectation
	}
	if !f.Pinned {
		return f, c, ErrFenceNotPinned
	}
	return Fence{Generation: f.Generation}, c, nil
}
