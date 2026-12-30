package serializer_test

import (
	"context"
	"strings"
	"testing"

	"github.com/themis-project/themis/internal/communication/adapters/serializer"
	"github.com/themis-project/themis/internal/communication/app"
)

// EDR-AITRIAGE-01 D9: the daily mail gives the counts, says the AI only proposes, and names no
// Finding.
func TestRenderAITriageDailyEmail(t *testing.T) {
	in := app.Intent{Type: app.IntentEmail, Snapshot: map[string]string{
		"notification": "ai_triage_daily", app.SnapshotAITriageDay: "2026-10-04",
		app.SnapshotAITriageProposed: "12", app.SnapshotAITriageNoAnswer: "2", app.SnapshotAITriageSkipped: "30",
		app.SnapshotAITriageWaiting: "7", app.SnapshotAITriageLimit: "50", app.SnapshotAITriageSwitchOff: "true",
	}}
	payload, err := serializer.NewOutwardRenderer(nil).RenderIntentPayload(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	subject, body := app.SplitPayload(payload)
	if subject != "Themis AI first look - 2026-10-04: 12 AI proposal(s) wait for a person" {
		t.Fatalf("subject = %q", subject)
	}
	text := string(body)
	for _, want := range []string{"The AI only proposes", "AI proposals stored:", " 12\n", "Asked, no usable answer:", "Not asked, a proposal already waits:",
		"Still waiting for a first look:", "Limit of asks per 24 hours:", "off now (THEMIS_GOVERNANCE_AI_TRIAGE_ENABLED)", "AI triaged"} {
		if !strings.Contains(text, want) {
			t.Errorf("body lacks %q:\n%s", want, text)
		}
	}
	// A worker that is on has no Worker line, and missing counts read 0.
	_, body = serializer.RenderAITriageDailyEmail(app.Intent{Snapshot: map[string]string{}})
	if strings.Contains(string(body), "Worker:") || !strings.Contains(string(body), "AI proposals stored:") {
		t.Fatalf("plain body:\n%s", body)
	}
}
