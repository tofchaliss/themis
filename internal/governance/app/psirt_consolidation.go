package app

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/themis-project/themis/internal/governance/domain"
)

// Duplicate consolidation (EDR-PSIRT-02 D14; step I9 part 3a). After a merge of two issues that
// had each opened a case, a person names the case that stays: it links what the duplicate holds,
// and the duplicate closes into it. A split of the merge undoes it.

// ErrNotDuplicates: the two cases are not about one issue, so there is nothing to consolidate.
var ErrNotDuplicates = errors.New("governance: the two cases are not about one issue")

// ErrConsolidated: the duplicate of a consolidation in force cannot be reopened by hand; a split
// of the merge behind it reopens it.
var ErrConsolidated = errors.New("governance: the case was consolidated into another")

// Consolidation is one consolidation as stored: the case that stays, the duplicate, the issues
// they are about, who and why, and its undoing when a split ended it.
type Consolidation struct {
	ID                            int64
	Survivor, Duplicate           domain.CaseID
	SurvivorIssue, DuplicateIssue domain.IssueID
	Reason, By                    string
	At                            time.Time
	UndoneBy, UndoneReason        string
	UndoneAt                      time.Time
}

// ConsolidationStore is the persistence seam of consolidations. Each write saves both cases and
// the consolidation row in one transaction.
type ConsolidationStore interface {
	// SaveConsolidation writes both cases and the row; ErrConcurrent when either case moved or
	// the duplicate is already consolidated.
	SaveConsolidation(ctx context.Context, survivor, duplicate domain.Case, k Consolidation) (domain.Case, error)
	// UndoConsolidation writes both cases and ends the row.
	UndoConsolidation(ctx context.Context, survivor, duplicate domain.Case, k Consolidation) error
	// Consolidations lists the consolidations in force that name one of the cases, either side.
	Consolidations(ctx context.Context, cases []domain.CaseID) ([]Consolidation, error)
}

// WithConsolidations attaches the consolidation store.
func (s *CaseService) WithConsolidations(k ConsolidationStore) *CaseService {
	s.consolidations = k
	return s
}

// ErrConsolidationsUnavailable: consolidation is not wired on this node.
var ErrConsolidationsUnavailable = errors.New("governance: case consolidation is not wired on this node")

// DuplicateCases lists the other open cases about the same issue as the case: the pair a merge
// left, which a person consolidates. Until then both stay open and both say so.
func (s *CaseService) DuplicateCases(ctx context.Context, c domain.Case) ([]CaseSummary, error) {
	if s.issues == nil || c.IssueID == "" || c.State == domain.CaseClosed {
		return nil, nil
	}
	root, err := issueRoot(ctx, s.issues, c.IssueID)
	if err != nil {
		return nil, err
	}
	family, err := s.issues.IssueFamily(ctx, root)
	if err != nil {
		return nil, err
	}
	cases, err := s.issues.IssueCases(ctx, family)
	if err != nil {
		return nil, err
	}
	var out []CaseSummary
	for _, o := range cases {
		if o.ID != c.ID && o.State.Open() {
			out = append(out, o)
		}
	}
	return out, nil
}

// issueRoot follows the merges up from id to the issue nobody absorbed.
func issueRoot(ctx context.Context, st IssueStore, id domain.IssueID) (domain.IssueID, error) {
	for range mergeWalkLimit {
		up, absorbed, err := st.IssueSurvivor(ctx, id)
		if err != nil || !absorbed {
			return id, err
		}
		id = up
	}
	return "", fmt.Errorf("governance: the merges above issue %s go deeper than %d", id, mergeWalkLimit)
}

// mergeWalkLimit bounds every walk of the merges, whatever the rows say.
const mergeWalkLimit = 64

// Consolidate is a person consolidating the duplicate into the survivor (D14). The survivor must
// be the case of the issue that absorbed the duplicate's (the survivor's case reads the
// duplicate's CVEs once it closes); both must be open.
func (s *CaseService) Consolidate(ctx context.Context, survivorID, duplicateID domain.CaseID, reason, actor string) (domain.Case, error) {
	if s.consolidations == nil || s.issues == nil {
		return domain.Case{}, ErrConsolidationsUnavailable
	}
	survivor, err := s.Get(ctx, survivorID)
	if err != nil {
		return domain.Case{}, err
	}
	dup, err := s.Get(ctx, duplicateID)
	if err != nil {
		return domain.Case{}, err
	}
	if survivor.IssueID == "" || dup.IssueID == "" || survivor.IssueID == dup.IssueID {
		return domain.Case{}, ErrNotDuplicates
	}
	below, err := s.issues.IssueFamily(ctx, survivor.IssueID)
	if err != nil {
		return domain.Case{}, err
	}
	if !containsIssue(below, dup.IssueID) {
		return domain.Case{}, fmt.Errorf("%w: issue %s is not merged into issue %s; the case that stays is the case of the issue that absorbed the other",
			ErrNotDuplicates, dup.IssueID, survivor.IssueID)
	}
	now := s.clock.Now()
	if err := survivor.LinkFrom(dup, reason, actor, now); err != nil {
		return domain.Case{}, err
	}
	// LinkFrom has checked all CloseConsolidated checks: the reason, the actor, the time, two
	// different cases, and the duplicate open.
	_ = dup.CloseConsolidated(survivor.ID, reason, actor, now)
	k := Consolidation{Survivor: survivor.ID, Duplicate: dup.ID, SurvivorIssue: survivor.IssueID, DuplicateIssue: dup.IssueID,
		Reason: strings.TrimSpace(reason), By: strings.TrimSpace(actor), At: now}
	return s.consolidations.SaveConsolidation(ctx, survivor, dup, k)
}

func containsIssue(list []domain.IssueID, id domain.IssueID) bool {
	for _, x := range list {
		if x == id {
			return true
		}
	}
	return false
}

// UndoConsolidations undoes every consolidation in force that the split of a merge separates:
// one case about an issue of the absorbed issue's family, the other not. The survivor's links
// end and the duplicate reopens. It runs before the split is written, so a failure leaves the
// merge in force and nothing half done.
func (s *CaseService) UndoConsolidations(ctx context.Context, absorbedFamily []domain.IssueID, reason, actor string) error {
	if s.consolidations == nil {
		return nil
	}
	cases, err := s.issues.IssueCases(ctx, absorbedFamily)
	if err != nil {
		return err
	}
	ids := make([]domain.CaseID, 0, len(cases))
	for _, c := range cases {
		ids = append(ids, c.ID)
	}
	if len(ids) == 0 {
		return nil
	}
	list, err := s.consolidations.Consolidations(ctx, ids)
	if err != nil {
		return err
	}
	now := s.clock.Now()
	for _, k := range list {
		if containsIssue(absorbedFamily, k.SurvivorIssue) == containsIssue(absorbedFamily, k.DuplicateIssue) {
			continue // both on one side of the split: it still stands
		}
		survivor, err := s.Get(ctx, k.Survivor)
		if err != nil {
			return err
		}
		dup, err := s.Get(ctx, k.Duplicate)
		if err != nil {
			return err
		}
		// The split was checked before this runs: it carries an actor and a reason, which is all
		// Unlink and Reopen need; the duplicate is reopened only when it is closed.
		_ = survivor.Unlink(dup.ID, reason, actor, now)
		if dup.State == domain.CaseClosed {
			_ = dup.ReopenFor(domain.ReopenConsolidationUndone, "the merge behind its consolidation was split: "+strings.TrimSpace(reason), actor, now)
		}
		k.UndoneBy, k.UndoneAt, k.UndoneReason = strings.TrimSpace(actor), now, strings.TrimSpace(reason)
		if err := s.consolidations.UndoConsolidation(ctx, survivor, dup, k); err != nil {
			return err
		}
	}
	return nil
}

// consolidatedInto names the case a consolidation in force closed this one into; "" for none.
func (s *CaseService) consolidatedInto(ctx context.Context, id domain.CaseID) (domain.CaseID, error) {
	if s.consolidations == nil {
		return "", nil
	}
	list, err := s.consolidations.Consolidations(ctx, []domain.CaseID{id})
	if err != nil {
		return "", err
	}
	for _, k := range list {
		if k.Duplicate == id {
			return k.Survivor, nil
		}
	}
	return "", nil
}
