package domain

import "time"

// A candidate becomes a card, and the engine judges it (EDR-PSIRT-02 D5; step I4 part 2).
//
// A tie of the ladder says "may be present". What it applies to is never a rung's business:
// the rung only decides whether the CVE's card is FETCHED, and the engine then gives the
// version verdict. This file holds the two small records that step keeps: what was asked of
// the sources for one CVE, and what the engine answered for one tie.

// RungGathers reports whether a tie of this rung fetches the card by itself (D5 item 2, open
// choice O3 as answered). Rung 1 already has a card. Rung 2 is the same package identity and
// rung 3 a name a person confirmed. Rung 4 is a name that only looks alike: it waits for a
// person's action, or a generic name could fill the estate with cards.
func RungGathers(rung int) bool { return rung == RungIdentity || rung == RungAlias }

// Why a tie the engine may judge has no answer yet. A waiting tie is never "not affected".
const (
	// PendingCard — there is no card for the CVE and none was fetched yet (the pass's fetch
	// limit was used up, or automatic fetching is off on this node).
	PendingCard = "card"
	// PendingCardNotFound — the sources were asked and none has a usable record yet. They are
	// asked again later.
	PendingCardNotFound = "card_not_found"
	// PendingCardFailed — a source could not be asked. It is asked again later.
	PendingCardFailed = "card_failed"
	// PendingInventory — Knowledge does not hold, as the release's assessment inventory, an
	// SBOM that has this component: the release was never correlated, its inventory could not
	// be read, or the tie comes from an SBOM whose correlation has not completed yet.
	PendingInventory = "inventory"
	// PendingIdentity — the SBOM gives the component no package identity (no purl). The engine
	// files an occurrence under the component's purl and never under one it made up, so the tie
	// stays a tie.
	PendingIdentity = "identity"
	// PendingPerson — a rung-4 tie nobody asked to check. It is stated on a read and never
	// stored: it is what the row is, not what a pass found.
	PendingPerson = "person"
)

// AssociationJudgement is the engine's answer about one tie, or why there is none yet. Code is
// the closed reason code of the verdict (O8); the version status is read from it and never
// stored apart from it. The three stamps say what the answer was computed from, so a pass
// knows when to ask again: the card's version, the release's inventory version and the judging
// generation. An answer is never a Position and decides nothing.
type AssociationJudgement struct {
	Code             VerdictReasonCode
	Reason           string
	JudgedAt         time.Time
	CardVersion      int
	InventoryVersion int64
	Generation       int
	// Pending is set instead of Code when the pass could not judge.
	Pending string
}

// Status is the version status the answer stands for; VersionUnknown while there is none.
func (j AssociationJudgement) Status() VersionStatus { return j.Code.Status() }

// Waiting builds the record of a tie a pass could not judge. It carries no code and no
// stamps: an earlier answer computed from other inputs is not kept beside a reason to wait.
func Waiting(pending string) AssociationJudgement { return AssociationJudgement{Pending: pending} }

// OpensOccurrence reports whether the answer is recorded as an occurrence the engine holds —
// and so, over the path every match takes, as a Finding in Governance (D5 item 3). Affected
// and cannot tell do. Not affected does not: with no Finding yet, a not-affected answer
// creates none, and the answer stays on the tie. No answer opens nothing.
func (j AssociationJudgement) OpensOccurrence() bool {
	s := j.Status()
	return s == VersionAffected || s == VersionCannotTell
}

// Judgeable reports whether the engine is asked about this tie: it is in force, it is not the
// engine's own match (rung 1 is judged where every match is), and either its rung fetches by
// itself or a person asked for the check.
func (a Association) Judgeable() bool {
	if !a.Active() {
		return false
	}
	return RungGathers(a.Evidence.Rung) || (a.Evidence.Rung == RungName && !a.CheckRequestedAt.IsZero())
}

// States of what was asked of the sources for one CVE.
const (
	GatherFound    = "found"     // a card exists after the fetch
	GatherNotFound = "not_found" // every source answered, none has a usable record
	GatherFailed   = "failed"    // no card, and at least one source could not be asked
)

// GatherActorPass is who asked when no person did: the background pass.
const GatherActorPass = "pass"

// CardGather is the record of fetching one CVE's card because a tie named it: when it was
// asked, how often, what came of it, and when it is asked again. It is kept so that a CVE no
// source has yet is not asked on every pass, and so that "we asked and there was nothing" is
// on record apart from "we never asked".
type CardGather struct {
	CVE           string
	State         string
	Attempts      int
	FirstAttempt  time.Time
	LastAttempt   time.Time
	NextAttempt   time.Time // zero when found: nothing is asked again
	LastError     string
	LastRequester string
}

// The waits between two fetches of the same CVE. A record no source has yet is usually a new
// CVE still being analysed, so it is asked again after half a day, then at doubling waits up to
// a week. A source that failed is asked again sooner.
const (
	gatherNotFoundWait = 12 * time.Hour
	gatherNotFoundMax  = 7 * 24 * time.Hour
	gatherFailedWait   = 15 * time.Minute
	gatherFailedMax    = 12 * time.Hour
)

// Pending is what a tie of this CVE waits for after the fetch; "" when a card was found.
func (g CardGather) Pending() string {
	switch g.State {
	case GatherNotFound:
		return PendingCardNotFound
	case GatherFailed:
		return PendingCardFailed
	default:
		return ""
	}
}

// Due reports whether the CVE may be asked again at now. A CVE never asked is due.
func (g CardGather) Due(now time.Time) bool {
	return g.Attempts == 0 || (g.State != GatherFound && !now.Before(g.NextAttempt))
}

// Attempted returns the record after one more fetch at now with the given outcome. The first
// attempt's time is kept, the count goes up by one, and the next attempt is set by the outcome:
// none after a card was found, a doubling wait otherwise.
func (g CardGather) Attempted(state, lastError, requester string, now time.Time) CardGather {
	now = now.UTC()
	next := g
	next.State, next.LastError, next.LastRequester, next.LastAttempt = state, lastError, requester, now
	next.Attempts++
	if next.FirstAttempt.IsZero() {
		next.FirstAttempt = now
	}
	switch state {
	case GatherNotFound:
		next.NextAttempt = now.Add(backoff(gatherNotFoundWait, gatherNotFoundMax, next.Attempts))
	case GatherFailed:
		next.NextAttempt = now.Add(backoff(gatherFailedWait, gatherFailedMax, next.Attempts))
	default:
		next.NextAttempt = time.Time{}
	}
	return next
}

// backoff is first, doubled for every attempt after the first, and never more than limit.
func backoff(first, limit time.Duration, attempts int) time.Duration {
	wait := first
	for i := 1; i < attempts && wait < limit; i++ {
		wait *= 2
	}
	return min(wait, limit)
}
