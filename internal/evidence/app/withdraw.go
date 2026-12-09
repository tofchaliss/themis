package app

import (
	"context"
	"errors"

	"github.com/themis-project/themis/internal/evidence/domain"
)

// Withdrawer records a withdrawal and its EvidenceWithdrawn note in one transaction
// (EDR-EVIDENCE-01 D10). created=false means the document was already withdrawn: nothing was
// written and no second note was queued.
type Withdrawer interface {
	Withdraw(ctx context.Context, ev domain.EvidenceWithdrawn) (created bool, err error)
}

var (
	// ErrAlreadyWithdrawn: the document was withdrawn before. A withdrawal is final.
	ErrAlreadyWithdrawn = errors.New("this document is already withdrawn")
	// ErrWithdrawUnavailable: the node was wired without a withdrawal store.
	ErrWithdrawUnavailable = errors.New("withdrawal is not available on this node")
)

// WithWithdrawer wires the withdrawal store and returns the service for chaining.
func (s *EvidenceService) WithWithdrawer(w Withdrawer) *EvidenceService {
	s.withdrawer = w
	return s
}

// Withdraw marks a document uploaded in error as withdrawn (D10). The document is kept; the
// withdrawal is a fact about it, recorded against a person with a reason.
func (s *EvidenceService) Withdraw(ctx context.Context, id domain.EvidenceID, actorID, reason string) (domain.EvidenceWithdrawn, error) {
	if s.withdrawer == nil {
		return domain.EvidenceWithdrawn{}, ErrWithdrawUnavailable
	}
	e, err := s.repo.GetByID(ctx, id)
	if err != nil {
		return domain.EvidenceWithdrawn{}, err
	}
	ev, err := domain.NewEvidenceWithdrawn(e, actorID, reason, s.clock.Now())
	if err != nil {
		return domain.EvidenceWithdrawn{}, err
	}
	created, err := s.withdrawer.Withdraw(ctx, ev)
	if err != nil {
		return domain.EvidenceWithdrawn{}, err
	}
	if !created {
		return domain.EvidenceWithdrawn{}, ErrAlreadyWithdrawn
	}
	return ev, nil
}
