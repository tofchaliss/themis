package serializer

import (
	"strings"

	"github.com/themis-project/themis/internal/communication/app"
)

// RenderAITriageDailyEmail renders the daily mail of the AI first look (EDR-AITRIAGE-01 D9) for
// the operations audience: the day's counts and what a person does next. It names no Finding;
// the list is in the GUI and on Governance's GET /ai-triage.
func RenderAITriageDailyEmail(in app.Intent) (string, []byte) {
	s := in.Snapshot
	proposed := firstNonEmpty(s[app.SnapshotAITriageProposed], "0")
	subject := "Themis AI first look - " + s[app.SnapshotAITriageDay] + ": " + proposed + " AI proposal(s) wait for a person"

	var b strings.Builder
	b.WriteString("Themis asked the AI for a first look at Critical and High Findings that breached their\n")
	b.WriteString("SLA with no decision. The AI only proposes. No Finding was decided, and no SLA clock or\n")
	b.WriteString("breach record changed. A person accepts or rejects each proposal.\n\n")
	state := ""
	if s[app.SnapshotAITriageSwitchOff] == "true" {
		state = "off now (THEMIS_GOVERNANCE_AI_TRIAGE_ENABLED)"
	}
	writeFacts(&b, []fact{
		{"Day", s[app.SnapshotAITriageDay]},
		{"From", s[app.SnapshotAITriageFrom]},
		{"To", s[app.SnapshotAITriageTo]},
		{"AI proposals stored", proposed},
		{"Asked, no usable answer", firstNonEmpty(s[app.SnapshotAITriageNoAnswer], "0")},
		{"Not asked, a proposal already waits", firstNonEmpty(s[app.SnapshotAITriageSkipped], "0")},
		{"Still waiting for a first look", firstNonEmpty(s[app.SnapshotAITriageWaiting], "0")},
		{"Limit of asks per 24 hours", s[app.SnapshotAITriageLimit]},
		{"Worker", state},
	})
	b.WriteString("\nWhere to look: open a release in the GUI and pick the filter \"AI triaged\". The rows are\n")
	b.WriteString("also on Governance's GET /api/v1/ai-triage.\n")
	return subject, []byte(b.String())
}
