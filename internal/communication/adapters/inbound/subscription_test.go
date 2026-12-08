package inbound_test

import (
	"testing"

	"github.com/themis-project/themis/internal/communication/adapters/inbound"
)

func TestSubscription(t *testing.T) {
	s := inbound.Subscription
	if s.Consumer != "communication" || s.Stream != "governance" {
		t.Errorf("subscription = %+v, want consumer=communication stream=governance", s)
	}
	// The two Position facts drive the publishable worklist (Positions only — DOM-0025); the
	// two delivery triggers drive outward-delivery intents (N-M1a); the last three are the
	// webhook-only facts (EDR-REMEDIATION-01 D4).
	for _, want := range []string{
		"governance.position_established", "governance.position_revised",
		"governance.release_evaluated", "governance.proposal_accepted",
		"governance.review_due_soon", "governance.disposition_stale", "governance.sla_breached",
		"governance.fix_available",                                       // EDR-INCIDENT-01 D1
		"governance.rebuild_requested", "governance.rebuild_recommended", // EDR-REBUILD-01 R3
		"governance.psirt_case_opened", "governance.psirt_case_required", // EDR-PSIRT-02 O10
	} {
		if !s.InInterest(want) {
			t.Errorf("interest set missing %s", want)
		}
	}
	if len(s.Interest) != 13 {
		t.Errorf("interest set = %v, want 13 types", s.Interest)
	}
	// A reopening and a closing are published and told to nobody (O10).
	if s.InInterest("governance.psirt_case_reopened") || s.InInterest("governance.psirt_case_closed") {
		t.Error("psirt_case_reopened and _closed must be out of interest")
	}
	// A Governance lifecycle event Communication does not consume is out of interest.
	if s.InInterest("governance.finding_resolved") {
		t.Error("finding_resolved must be out of interest")
	}
}
