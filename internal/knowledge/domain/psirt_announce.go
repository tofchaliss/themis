package domain

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// What a tie entering a state tells anyone (EDR-PSIRT-02 D9; step I8 part 1). Every entry of a
// tie into a state is recorded once, under the key (association, state key), whether or not it
// is told; WHETHER it is told is decided when the entry is written, by the owner's answer to O7
// (2026-12-04), and the entry records it. So widening what is told later changes only what
// happens after, and never replays what is already recorded.

// The association-state keys. Every rung has one, told or not (D9, "the vocabulary is closed
// and complete").
const (
	StateKeyMatch     = "match"
	stateKeyCandidate = "candidate:"
	stateKeyVerdict   = "verdict:"
)

// The association states of the event: a closed set.
const (
	AssociationStateMatch     = "match"
	AssociationStateCandidate = "candidate"
)

// AssociationStateKey is the state key of a tie on a rung: "match" for rung 1, "candidate:N"
// for the candidate rungs. An unknown rung has no key.
func AssociationStateKey(rung int) string {
	switch rung {
	case RungMatch:
		return StateKeyMatch
	case RungIdentity, RungAlias, RungName:
		return fmt.Sprintf("%s%d", stateKeyCandidate, rung)
	default:
		return ""
	}
}

// VerdictStateKey is the state key of a verdict: its version status at the assessment
// generation it was minted for (D9). The generation is minted, never derived from content, so
// a return to an earlier status on changed inputs is a new key.
func VerdictStateKey(status VersionStatus, assessmentGeneration int64) string {
	return fmt.Sprintf("%s%s@%d", stateKeyVerdict, status, assessmentGeneration)
}

// AnnouncesAssociationState reports whether entering this association state is told (O7,
// answered 2026-12-04): a match, and a name a person confirmed (rung 3). Rungs 2 and 4 are
// shown on the Overview and told to nobody.
func AnnouncesAssociationState(key string) bool {
	return key == StateKeyMatch || key == AssociationStateKey(RungAlias)
}

// VerdictEscalates reports whether a verdict moving from prev to next is told (O7: escalations
// only). Into affected from anything else, and a cleared verdict opening again (not affected to
// cannot tell). A de-escalation is recorded and shown, and told to nobody.
func VerdictEscalates(prev, next VersionStatus) bool {
	if next == VersionAffected {
		return prev != VersionAffected
	}
	return prev == VersionNotAffected && next == VersionCannotTell
}

// AssociationAnnounced is the payload of knowledge.psirt_associated.v1: a tie entered a state
// worth telling (D9). snake_case, additive, ids verbatim. It names no product and no project:
// the consumer resolves those from the release over its own Registry seam.
type AssociationAnnounced struct {
	ReleaseID   string `json:"release_id"`
	FaultlineID string `json:"faultline_id,omitempty"`
	CVE         string `json:"cve"`
	// AssociationID is the tie's own id, stable for its whole life (D9).
	AssociationID int64 `json:"association_id"`
	// AssociationState is "match" or "candidate", the first word of the message.
	AssociationState string `json:"association_state"`
	// Rung is the rung the tie is on now; PreviousRung the one before, on an escalation of rung.
	Rung         int `json:"rung"`
	PreviousRung int `json:"previous_rung,omitempty"`
	// StateKey is the state the tie entered: an association state or a verdict.
	StateKey string `json:"state_key"`
	// Evidence is the one-line summary of what tied what.
	Evidence string `json:"evidence"`
	// VersionStatus is the engine's word on the version: affected, not_affected or cannot_tell
	// for a match; unknown for a candidate.
	VersionStatus string `json:"version_status"`
	// PreviousVersionStatus is set only when this is a verdict transition.
	PreviousVersionStatus string `json:"previous_version_status,omitempty"`
	// Reannounced is set when a person asked for the state to be told again, with why.
	Reannounced      bool      `json:"reannounced,omitempty"`
	ReannounceReason string    `json:"reannounce_reason,omitempty"`
	FirstAssociated  time.Time `json:"first_associated_at"`
	OccurredAt       time.Time `json:"occurred_at"`
}

// NewAssociationAnnounced builds the event for a tie that entered stateKey. status is the
// engine's word on the version; it is "unknown" for any tie that is not a match.
func NewAssociationAnnounced(a Association, faultlineID, stateKey string, status, previous VersionStatus, at time.Time) AssociationAnnounced {
	state, version := AssociationStateCandidate, VersionUnknown
	if a.Evidence.Rung == RungMatch {
		state, version = AssociationStateMatch, status
		if version == "" {
			version = VersionUnknown
		}
	}
	return AssociationAnnounced{
		ReleaseID: a.Key.ReleaseID, FaultlineID: faultlineID, CVE: a.Key.CVE, AssociationID: a.ID,
		AssociationState: state, Rung: a.Evidence.Rung, PreviousRung: a.PreviousRung, StateKey: stateKey,
		Evidence: associationEvidenceLine(a), VersionStatus: string(version), PreviousVersionStatus: string(previous),
		FirstAssociated: a.FirstAssociatedAt.UTC(), OccurredAt: at.UTC(),
	}
}

// associationEvidenceLine says what tied what: the component, and for a candidate the source
// name it was tied by.
func associationEvidenceLine(a Association) string {
	component := strings.TrimSpace(a.ComponentPURL)
	if component == "" {
		component = strings.TrimSpace(a.ComponentName)
	}
	if a.Evidence.Rung == RungMatch {
		return fmt.Sprintf("%s matched by the engine", component)
	}
	source := strings.TrimSpace(a.Evidence.SourceName)
	if v := strings.TrimSpace(a.Evidence.SourceVendor); v != "" && source != "" {
		source = v + ":" + source
	}
	if source == "" {
		return fmt.Sprintf("%s tied on rung %d", component, a.Evidence.Rung)
	}
	return fmt.Sprintf("%s tied on rung %d by %s", component, a.Evidence.Rung, source)
}

// ErrReannounceInvalid refuses a request to tell a state again that names no tie, no actor or
// no reason.
var ErrReannounceInvalid = errors.New("invalid request to announce a state again")

// ReannounceRequest is a person's ask to tell one tie's current state again (D9 operation 1):
// admin only, never a rule and never a sweep, always with a reason.
type ReannounceRequest struct {
	AssociationID int64
	ActorID       string
	Reason        string
	At            time.Time
}

// NewReannounceRequest validates a request to tell one tie's state again.
func NewReannounceRequest(associationID int64, actor, reason string, at time.Time) (ReannounceRequest, error) {
	reason = strings.TrimSpace(reason)
	if associationID <= 0 {
		return ReannounceRequest{}, fmt.Errorf("%w: an association id is required", ErrReannounceInvalid)
	}
	if strings.TrimSpace(actor) == "" {
		return ReannounceRequest{}, fmt.Errorf("%w: an actor is required", ErrReannounceInvalid)
	}
	if reason == "" {
		return ReannounceRequest{}, fmt.Errorf("%w: a reason is required", ErrReannounceInvalid)
	}
	return ReannounceRequest{AssociationID: associationID, ActorID: strings.TrimSpace(actor), Reason: reason, At: at.UTC()}, nil
}
