package app

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/themis-project/themis/internal/knowledge/domain"
)

// EvidenceWithdrawn is the inbound fact that a document was withdrawn (EDR-EVIDENCE-01 D11),
// carried from Evidence's EvidenceWithdrawn event by the event-consumer adapter.
type EvidenceWithdrawn struct {
	EvidenceID string
	ReleaseID  string
	Kind       string
}

// LiveDocument is one document still in force for a release: filed, and not withdrawn.
type LiveDocument struct {
	ID      string
	Kind    string
	FiledAt time.Time
}

// ReleaseDocuments lists the documents of a release that are still in force (D10). Evidence
// owns the answer; a withdrawn document is never listed here.
type ReleaseDocuments interface {
	LiveDocuments(ctx context.Context, releaseID string) ([]LiveDocument, error)
}

// ActiveOccurrence is one active (not retired) occurrence of a release, as the withdrawal
// needs to see it.
type ActiveOccurrence struct {
	FaultlineID     domain.FaultlineID
	PURL            string
	DetectionOrigin string
}

// WithdrawalStore is the write side of a withdrawal (D10). RetireWithdrawn marks one
// occurrence retired with reason RetiredEvidenceWithdrawn and queues its ComponentRetired note
// in the same transaction; done=false when it was already retired (no second note).
// RepointRelease moves the release's judging inventory off the withdrawn SBOM: the inventory
// stamp and the re-discovery ledger that named it now name replacement ("" = no SBOM in force).
type WithdrawalStore interface {
	ActiveOccurrences(ctx context.Context, releaseID string) ([]ActiveOccurrence, error)
	RepointRelease(ctx context.Context, releaseID, withdrawnID, replacementID string, at time.Time) error
	RetireWithdrawn(ctx context.Context, releaseID string, o ActiveOccurrence, at time.Time, event any) (bool, error)
}

// WithdrawalPlan is what the read phase decided: which SBOM now describes the release, and
// which occurrences only the withdrawn document named.
type WithdrawalPlan struct {
	ReleaseID   string
	EvidenceID  string
	Replacement string
	Retire      []ActiveOccurrence
	// cards carries each retired occurrence's card, read outside the transaction, so the
	// retirement event names its CVE.
	cards map[domain.FaultlineID]domain.Faultline
}

// WithdrawalService closes what a withdrawn document alone named (EDR-EVIDENCE-01 D11).
//
// The rule, and why each half of it is there:
//
//   - Only an occurrence whose component the withdrawn SBOM listed is touched. A component the
//     release carries for any other reason is not this withdrawal's business.
//   - An occurrence whose component a document still in force lists stays: that document says
//     the component is there. Absence from the withdrawn document proves nothing; presence in a
//     live one proves something.
//   - An occurrence a scanner first named stays. Scanner reports carry no inventory to compare
//     with, and a scanner that saw the flaw on a host is evidence of its own — the fail-safe
//     direction is to keep it.
//
// Nothing is deleted: retired rows keep their verdicts and history, and a document in force
// that names the component again restores the occurrence (ComponentRestored).
type WithdrawalService struct {
	inventory InventoryReader
	docs      ReleaseDocuments
	store     WithdrawalStore
	repo      Repository
	clock     Clock
}

// NewWithdrawalService wires the withdrawal over the Evidence reads and the store.
func NewWithdrawalService(inv InventoryReader, docs ReleaseDocuments, store WithdrawalStore, repo Repository, clock Clock) *WithdrawalService {
	return &WithdrawalService{inventory: inv, docs: docs, store: store, repo: repo, clock: clock}
}

// PlanWithdrawal is the READ phase, outside any transaction. Only an SBOM is acted on (Evidence
// refuses to withdraw any other kind); any other kind plans nothing.
func (s *WithdrawalService) PlanWithdrawal(ctx context.Context, e EvidenceWithdrawn) (WithdrawalPlan, error) {
	plan := WithdrawalPlan{ReleaseID: e.ReleaseID, EvidenceID: e.EvidenceID}
	if e.Kind != "sbom" {
		return plan, nil
	}
	withdrawn, err := s.inventory.GetInventory(ctx, e.EvidenceID)
	if err != nil {
		return plan, err
	}
	listed := purlSet(withdrawn)

	live, err := s.docs.LiveDocuments(ctx, e.ReleaseID)
	if err != nil {
		return plan, err
	}
	// Newest first, so the replacement is the newest SBOM still in force.
	sort.SliceStable(live, func(i, j int) bool { return live[i].FiledAt.After(live[j].FiledAt) })
	present := map[string]bool{}
	for _, d := range live {
		if d.ID == e.EvidenceID || d.Kind != "sbom" {
			continue
		}
		if plan.Replacement == "" {
			plan.Replacement = d.ID
		}
		inv, err := s.inventory.GetInventory(ctx, d.ID)
		if err != nil {
			return plan, err
		}
		for p := range purlSet(inv) {
			present[p] = true
		}
	}

	active, err := s.store.ActiveOccurrences(ctx, e.ReleaseID)
	if err != nil {
		return plan, err
	}
	plan.cards = map[domain.FaultlineID]domain.Faultline{}
	for _, o := range active {
		if !listed[o.PURL] || present[o.PURL] || strings.HasPrefix(o.DetectionOrigin, "scanner/") {
			continue
		}
		if _, ok := plan.cards[o.FaultlineID]; !ok {
			card, err := s.repo.GetByID(ctx, o.FaultlineID)
			if err != nil {
				return plan, err
			}
			plan.cards[o.FaultlineID] = card
		}
		plan.Retire = append(plan.Retire, o)
	}
	return plan, nil
}

// ApplyWithdrawal is the WRITE phase, inside the inbox transaction: the release stops being
// judged from the withdrawn SBOM, then every planned occurrence is retired with its note.
// Returns how many were retired now (a re-delivery retires none).
func (s *WithdrawalService) ApplyWithdrawal(ctx context.Context, plan WithdrawalPlan) (int, error) {
	if plan.EvidenceID == "" || plan.cards == nil {
		return 0, nil
	}
	now := s.clock.Now()
	if err := s.store.RepointRelease(ctx, plan.ReleaseID, plan.EvidenceID, plan.Replacement, now); err != nil {
		return 0, err
	}
	retired := 0
	for _, o := range plan.Retire {
		event := domain.NewComponentRetired(plan.cards[o.FaultlineID], plan.ReleaseID, o.PURL, domain.RetiredEvidenceWithdrawn, now)
		done, err := s.store.RetireWithdrawn(ctx, plan.ReleaseID, o, now, event)
		if err != nil {
			return retired, err
		}
		if done {
			retired++
		}
	}
	return retired, nil
}

// purlSet is the set of component purls an inventory lists.
func purlSet(inv Inventory) map[string]bool {
	out := make(map[string]bool, len(inv.Components))
	for _, c := range inv.Components {
		if c.PURL != "" {
			out[c.PURL] = true
		}
	}
	return out
}
