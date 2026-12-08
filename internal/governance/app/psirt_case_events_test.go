package app_test

import (
	"testing"
	"time"

	"github.com/themis-project/themis/internal/governance/app"
	"github.com/themis-project/themis/internal/governance/domain"
)

// EDR-PSIRT-02 D9, gate F1: each lifecycle entry maps to its event type; other entries to none.
func TestCaseLifecycleNote(t *testing.T) {
	at := time.Date(2026, 12, 8, 6, 0, 0, 0, time.UTC)
	issue, err := domain.CVEIssue("CVE-2026-0001")
	if err != nil {
		t.Fatal(err)
	}
	c, err := domain.OpenCase("case-1", issue, domain.CaseOpening{How: domain.OpenedByPerson, By: "key:k1", At: at, Note: "asked"},
		"alice", domain.Observation{})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Close(domain.CaseCloseInput{Reason: domain.ClosureNoExposureConfirmed, Evidence: "none", Actor: "key:k1", At: at.Add(time.Minute)}, nil); err != nil {
		t.Fatal(err)
	}
	if err := c.Reopen("again", "key:k1", at.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := c.SetOwner("bob", "key:k1", at.Add(3*time.Minute)); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{domain.CaseEventOpened: app.EventPSIRTCaseOpened, domain.CaseEventClosed: app.EventPSIRTCaseClosed,
		domain.CaseEventReopened: app.EventPSIRTCaseReopened}
	told := 0
	for _, e := range c.History {
		n, ok := app.CaseLifecycleNote(c, e)
		if typ, lifecycle := want[e.Kind]; lifecycle != ok || (ok && (n.EventType != typ || !n.OccurredAt.Equal(e.At) || n.Event == nil)) {
			t.Errorf("entry %s: note = %+v, %v", e.Kind, n, ok)
		}
		if ok {
			told++
		}
	}
	if told != 3 {
		t.Fatalf("told %d, want 3", told)
	}
}
