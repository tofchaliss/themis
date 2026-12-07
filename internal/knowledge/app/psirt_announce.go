package app

import (
	"context"
	"errors"

	"github.com/themis-project/themis/internal/knowledge/domain"
)

// Telling a tie's state again (EDR-PSIRT-02 D9 operation 1; step I8 part 1): the one way out
// of "a state is told once, ever". Admin only, never a rule and never a sweep, always with a
// reason, and recorded with who asked.

var (
	// ErrAssociationNotFound — no tie has that id.
	ErrAssociationNotFound = errors.New("no such association")
	// ErrAssociationRetired — the tie is retired, so it has no state in force to tell.
	ErrAssociationRetired = errors.New("the association is retired")
)

// ReannounceStore writes the new entry and its event in one transaction.
type ReannounceStore interface {
	Reannounce(ctx context.Context, r domain.ReannounceRequest) (domain.AssociationAnnounced, error)
}

// AnnounceService serves a person's request to tell one tie's state again.
type AnnounceService struct {
	store ReannounceStore
	clock Clock
}

// NewAnnounceService builds the service.
func NewAnnounceService(store ReannounceStore, clock Clock) *AnnounceService {
	return &AnnounceService{store: store, clock: clock}
}

// Reannounce tells the current state of one tie again, for the actor, with the reason.
func (s *AnnounceService) Reannounce(ctx context.Context, associationID int64, actor, reason string) (domain.AssociationAnnounced, error) {
	r, err := domain.NewReannounceRequest(associationID, actor, reason, s.clock.Now())
	if err != nil {
		return domain.AssociationAnnounced{}, err
	}
	return s.store.Reannounce(ctx, r)
}
