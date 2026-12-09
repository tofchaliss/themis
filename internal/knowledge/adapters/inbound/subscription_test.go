package inbound_test

import (
	"testing"

	"github.com/themis-project/themis/internal/knowledge/adapters/inbound"
)

func TestSubscription(t *testing.T) {
	s := inbound.Subscription
	if s.Consumer != "knowledge" || s.Stream != "evidence" {
		t.Errorf("subscription = %+v, want consumer=knowledge stream=evidence", s)
	}
	if !s.InInterest("EvidenceRegistered") {
		t.Error("interest set must include EvidenceRegistered")
	}
	if !s.InInterest("EvidenceWithdrawn") {
		t.Error("interest set must include EvidenceWithdrawn (EDR-EVIDENCE-01 D11)")
	}
	if len(s.Interest) != 2 {
		t.Errorf("interest set = %v, want 2 types", s.Interest)
	}
	if s.InInterest("evidence.something_else") {
		t.Error("only EvidenceRegistered and EvidenceWithdrawn are in interest")
	}
}
