package app_test

import (
	"context"
	"errors"
	"testing"

	"github.com/themis-project/themis/internal/communication/app"
)

// EDR-PSIRT-02 O10: a case notice is opt-in per kind and fails closed with no subject.
func TestEnqueuePSIRTCaseNotice(t *testing.T) {
	ctx := context.Background()
	store := newIntentStore()
	svc := intentSvc(store, app.DeliveryIntentConfig{WebhookRoutes: map[string]string{app.WebhookPSIRTCaseOpened: "psirt-team"}})
	if _, ok, err := svc.EnqueuePSIRTCaseNotice(ctx, lineage(), "env-1", app.WebhookPSIRTCaseRequired,
		map[string]string{app.SnapshotPSIRTIssueID: "iss-1"}); ok || err != nil || len(store.created) != 0 {
		t.Fatalf("unrouted = %v %v", ok, err)
	}
	if _, _, err := svc.EnqueuePSIRTCaseNotice(ctx, lineage(), "env-1", app.WebhookPSIRTCaseOpened, map[string]string{" ": "x"}); !errors.Is(err, app.ErrNoSubject) {
		t.Fatalf("no subject = %v", err)
	}
	in, ok, err := svc.EnqueuePSIRTCaseNotice(ctx, lineage(), "env-1", app.WebhookPSIRTCaseOpened,
		map[string]string{app.SnapshotPSIRTCaseID: "case-1", app.SnapshotPSIRTIssueKey: "CVE-2026-1"})
	if err != nil || !ok || in.Type != app.IntentWebhook || in.Destination != "psirt-team" || in.OriginEventID != "env-1" ||
		in.Snapshot[app.SnapshotWebhookEvent] != app.WebhookPSIRTCaseOpened || in.Snapshot[app.SnapshotPSIRTCaseID] != "case-1" {
		t.Fatalf("routed = %+v %v %v", in, ok, err)
	}
}
