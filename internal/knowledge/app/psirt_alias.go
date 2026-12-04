package app

import (
	"context"

	"github.com/themis-project/themis/internal/knowledge/domain"
)

// The alias list of the PSIRT ladder (EDR-PSIRT-02 D6, step I3): a person states that a
// source's name means one of our components, or that it does not. The statement is about
// names and about no CVE. It joins no source records (that is issue correlation, D12) and it
// opens nothing: confirming raises the pair's ties to rung 3, rejecting removes the pair from
// the name rung, and both are undone by a later statement, which ends this one.

// AliasStore keeps the statements and their history.
type AliasStore interface {
	// SetAlias records a statement and ends the one in force for the same pair, in one
	// transaction. It returns the statement with its id.
	SetAlias(ctx context.Context, a domain.Alias) (domain.Alias, error)
	// Aliases lists the statements in force, newest first; with includeEnded also the ended
	// ones, which are the history.
	Aliases(ctx context.Context, includeEnded bool) ([]domain.Alias, error)
}

// AliasInput is a statement as a person makes it.
type AliasInput struct {
	SourceVendor      string
	SourceName        string
	ComponentIdentity string
	State             string
	Reason            string
}

// AliasResult is a recorded statement and whether the stored ties already follow it.
type AliasResult struct {
	Alias domain.Alias
	// Applied is false when the ties could not be tied again right away (no estate walk has
	// completed since this node started, or the store refused): the next pass does it.
	Applied bool
}

// retier ties the index to the estate again without walking it (CandidateService.Retie), and
// asks for a pass (CandidateService.Nudge): a confirmed name raises ties to a rung whose card
// is fetched, and fetching is the background's work, not a request's.
type retier interface {
	Retie(ctx context.Context) (bool, error)
	Nudge()
}

// AliasService records alias statements.
type AliasService struct {
	store AliasStore
	clock Clock
	ties  retier // may be nil: the statement is recorded and the next pass applies it
}

// NewAliasService wires the alias list.
func NewAliasService(store AliasStore, clock Clock) *AliasService {
	return &AliasService{store: store, clock: clock}
}

// WithTies makes a statement take effect on the stored ties at once.
func (s *AliasService) WithTies(c *CandidateService) *AliasService {
	if c != nil {
		s.ties = c
	}
	return s
}

// Set records a statement by actor, who is resolved by the caller's edge and never taken from
// the request body. An invalid statement is domain.ErrAliasInvalid and records nothing. A
// statement that was recorded is returned even when the ties could not be tied again: it is
// on record, and the next pass applies it.
func (s *AliasService) Set(ctx context.Context, in AliasInput, actor string) (AliasResult, error) {
	a, err := domain.NewAliasStatement(in.SourceVendor, in.SourceName, in.ComponentIdentity, in.State, in.Reason, actor, s.clock.Now())
	if err != nil {
		return AliasResult{}, err
	}
	saved, err := s.store.SetAlias(ctx, a)
	if err != nil {
		return AliasResult{}, err
	}
	res := AliasResult{Alias: saved}
	if s.ties != nil {
		if applied, err := s.ties.Retie(ctx); err == nil {
			res.Applied = applied
		}
		s.ties.Nudge()
	}
	return res, nil
}

// List returns the statements in force, newest first; with includeEnded also the history.
func (s *AliasService) List(ctx context.Context, includeEnded bool) ([]domain.Alias, error) {
	return s.store.Aliases(ctx, includeEnded)
}
