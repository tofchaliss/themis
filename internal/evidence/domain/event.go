package domain

import (
	"errors"
	"strings"
	"time"
)

// EvidenceRegistered is the thin completed-fact event published after an Evidence
// record is atomically persisted (EDR-EVIDENCE-01 D6/D7; DOM-0033). It carries only
// key headers — never the full inventory. Downstream contexts fetch the canonical
// inventory through Evidence's read API, keyed by the Evidence ID.
type EvidenceRegistered struct {
	EvidenceID       EvidenceID
	Kind             Kind
	SubjectReleaseID string
	Fingerprint      string
	OccurredAt       time.Time
}

// NewEvidenceRegistered builds the event from a persisted Evidence aggregate.
func NewEvidenceRegistered(e Evidence, occurredAt time.Time) EvidenceRegistered {
	return EvidenceRegistered{
		EvidenceID:       e.ID(),
		Kind:             e.Kind(),
		SubjectReleaseID: e.Subject().ReleaseID,
		Fingerprint:      e.Fingerprint().String(),
		OccurredAt:       occurredAt,
	}
}

// EvidenceWithdrawn is the completed fact that a named person withdrew a document uploaded in
// error (EDR-EVIDENCE-01 D10). The document itself is kept, bytes and inventory, forever: a
// withdrawal says "this does not describe the release", never "this never happened". Downstream,
// Knowledge closes the occurrences only this document named, and Governance's queue follows.
type EvidenceWithdrawn struct {
	EvidenceID       EvidenceID
	Kind             Kind
	SubjectReleaseID string
	ActorID          string
	Reason           string
	OccurredAt       time.Time
}

// Withdrawal refusals (D10). Each is the caller's to fix, so each says what is wrong.
var (
	// ErrWithdrawKind: only an SBOM can be withdrawn. A VEX document raised proposals that
	// people may already have decided, and a scanner report's matches are recorded beside an
	// SBOM's; neither has a rule for what its withdrawal undoes yet.
	ErrWithdrawKind = errors.New("only an SBOM can be withdrawn")
	// ErrWithdrawActor: a withdrawal is recorded against a person.
	ErrWithdrawActor = errors.New("a withdrawal needs the actor_id of the person withdrawing")
	// ErrWithdrawReason: a withdrawal states why, so the audit trail can be read later.
	ErrWithdrawReason = errors.New("a withdrawal needs a reason")
)

// NewEvidenceWithdrawn builds the withdrawal of a persisted Evidence aggregate, refusing a kind
// that cannot be withdrawn and a withdrawal that names no person or no reason.
func NewEvidenceWithdrawn(e Evidence, actorID, reason string, occurredAt time.Time) (EvidenceWithdrawn, error) {
	actorID, reason = strings.TrimSpace(actorID), strings.TrimSpace(reason)
	switch {
	case e.Kind() != KindSBOM:
		return EvidenceWithdrawn{}, ErrWithdrawKind
	case actorID == "":
		return EvidenceWithdrawn{}, ErrWithdrawActor
	case reason == "":
		return EvidenceWithdrawn{}, ErrWithdrawReason
	}
	return EvidenceWithdrawn{
		EvidenceID:       e.ID(),
		Kind:             e.Kind(),
		SubjectReleaseID: e.Subject().ReleaseID,
		ActorID:          actorID,
		Reason:           reason,
		OccurredAt:       occurredAt,
	}, nil
}
