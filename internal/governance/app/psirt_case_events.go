package app

import "github.com/themis-project/themis/internal/governance/domain"

// The Case-lifecycle events of EDR-PSIRT-02 D9 (gate F1, step I9 part 3b). Governance publishes
// them; who is told is Communication's (O10): an opening and a required case, on their routes.
const (
	EventPSIRTCaseOpened   = "governance.psirt_case_opened"
	EventPSIRTCaseReopened = "governance.psirt_case_reopened"
	EventPSIRTCaseClosed   = "governance.psirt_case_closed"
	EventPSIRTCaseRequired = "governance.psirt_case_required"
)

// CaseLifecycleNote is the outbox note a history entry of a case writes, if the entry is an
// opening, a reopening or a closing. The store writes it with the entry, in the same
// transaction, and only when the entry is new: one event per history row (F1's idempotency
// boundary, with the case's version check refusing a repeated command before any row exists).
func CaseLifecycleNote(c domain.Case, e domain.CaseEvent) (OutboxNote, bool) {
	fact, ok := c.LifecycleFact(e)
	if !ok {
		return OutboxNote{}, false
	}
	var typ string
	switch fact.(type) {
	case domain.CaseOpenedFact:
		typ = EventPSIRTCaseOpened
	case domain.CaseReopenedFact:
		typ = EventPSIRTCaseReopened
	default:
		typ = EventPSIRTCaseClosed
	}
	return OutboxNote{EventType: typ, Event: fact, OccurredAt: e.At.UTC()}, true
}

// caseRequiredNote is the note of the obligation a report raises on an issue with no case.
func caseRequiredNote(issue domain.IssueID, r domain.Report) *OutboxNote {
	f := domain.NewCaseRequired(issue, r)
	return &OutboxNote{EventType: EventPSIRTCaseRequired, Event: f, OccurredAt: f.OccurredAt}
}
