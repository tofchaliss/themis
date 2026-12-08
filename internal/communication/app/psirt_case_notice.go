package app

import (
	"context"
	"strings"
)

// The PSIRT case notices of EDR-PSIRT-02 D9 (O10, answered 2026-12-04; step I9 part 3b): a case
// was opened, and a case is required where none exists. They go to the people who take cases,
// which is a route of its own and not the release audience of the PSIRT summary (O7). Each is
// opt-in: with no route set nothing is recorded. A reopening and a closing are published by
// Governance and told to nobody by default.
const (
	WebhookPSIRTCaseOpened   = "psirt_case_opened"
	WebhookPSIRTCaseRequired = "psirt_case_required"
)

// The snapshot keys of a PSIRT case notice.
const (
	SnapshotPSIRTCaseID     = "psirt_case_id"
	SnapshotPSIRTIssueID    = "psirt_issue_id"
	SnapshotPSIRTIssueKey   = "psirt_issue_key"   // the CVE or the report the case was opened on
	SnapshotPSIRTOpenedBy   = "psirt_opened_by"   // "person" or "rule"
	SnapshotPSIRTActor      = "psirt_actor"       // the person, or the rule's name
	SnapshotPSIRTReason     = "psirt_reason"      // what prompted it, or what the rule read
	SnapshotPSIRTProducts   = "psirt_products"    // the workstreams' product names, comma list
	SnapshotPSIRTReportID   = "psirt_report_id"   // the report that raised a required case
	SnapshotPSIRTReportName = "psirt_report_name" // its title
)

// EnqueuePSIRTCaseNotice records one case notice when its kind has a route. Its subject is the
// case for an opening and the issue for a required case: with neither it fails closed. The
// envelope id deduplicates it like every other intent.
func (s *DeliveryIntentService) EnqueuePSIRTCaseNotice(ctx context.Context, lineage IntentLineage, originEventID, kind string, snapshot map[string]string) (Intent, bool, error) {
	audience, ok := s.WebhookAudience(kind)
	if !ok {
		return Intent{}, false, nil
	}
	if strings.TrimSpace(snapshot[SnapshotPSIRTCaseID]) == "" && strings.TrimSpace(snapshot[SnapshotPSIRTIssueID]) == "" {
		return Intent{}, false, ErrNoSubject
	}
	in := s.newIntent(IntentWebhook, audience, lineage, originEventID, snapshot)
	in.Snapshot[SnapshotWebhookEvent] = kind
	in2, err := s.create(ctx, in)
	return in2, err == nil, err
}
