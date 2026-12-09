package inbound_test

import (
	"context"
	"testing"
	"time"

	"github.com/themis-project/themis/internal/communication/adapters/inbound"
	"github.com/themis-project/themis/internal/communication/app"
	"github.com/themis-project/themis/internal/kernel/event"
)

type psirtRows struct{ rows []app.PSIRTNotice }

func (p *psirtRows) RecordPSIRTNotice(_ context.Context, n app.PSIRTNotice) error {
	p.rows = append(p.rows, n)
	return nil
}
func (p *psirtRows) WaitingPSIRTNotices(context.Context) ([]app.PSIRTNotice, error) { return nil, nil }
func (p *psirtRows) MarkPSIRTNoticesSent(context.Context, []string, string, string, time.Time) error {
	return nil
}
func (p *psirtRows) SentPSIRTNotices(context.Context, time.Time, time.Time) ([]app.PSIRTNotice, error) {
	return nil, nil
}
func (p *psirtRows) RecordPSIRTResolveFailure(context.Context, app.PSIRTResolveFailure) error {
	return nil
}
func (p *psirtRows) ClosePSIRTNoticesUndeliverable(context.Context, string, string, string, time.Time) (int, error) {
	return 0, nil
}

func psirtEnv(id string, payload string) event.Envelope {
	return event.Envelope{ID: id, Type: "knowledge.psirt_associated", SourceContext: "knowledge", Subject: "fl-1",
		OccurredAt: time.Unix(1_700_000_000, 0).UTC(), Payload: []byte(payload)}
}

// EDR-PSIRT-02 D9 (task 8.6): the second binding reads the knowledge stream for one type, with
// its own cursor (a different stream), under the same consumer name and so the same inbox.
func TestKnowledgeSubscription(t *testing.T) {
	s := inbound.KnowledgeSubscription
	if s.Consumer != "communication" || s.Stream != "knowledge" || len(s.Interest) != 1 || !s.InInterest("knowledge.psirt_associated") {
		t.Fatalf("subscription = %+v", s)
	}
	if s.InInterest("knowledge.component_matched") {
		t.Error("component_matched must be out of interest")
	}
	// Task 8.6a: the governance binding is the one it was.
	if g := inbound.Subscription; g.Stream != "governance" || g.InInterest("knowledge.psirt_associated") {
		t.Errorf("governance binding changed: %+v", g)
	}
}

// The reader keeps the fact and reads no other system; with delivery off it keeps nothing.
func TestConsumer_PSIRTAssociated(t *testing.T) {
	ctx := context.Background()
	const full = `{"release_id":"rel-1","faultline_id":"fl-1","cve":"CVE-2026-1","association_id":7,"association_state":"match",` +
		`"rung":1,"previous_rung":3,"state_key":"verdict:affected@4","evidence":"pkg:rpm/x@1 matched by the engine",` +
		`"version_status":"affected","previous_version_status":"not_affected","reannounced":true,"reannounce_reason":"check",` +
		`"first_associated_at":"2026-12-01T00:00:00Z","occurred_at":"2026-12-07T10:00:00Z"}`

	// Delivery off: nothing kept, no error.
	if err := consumer(&memRepo{}).Handle(ctx, psirtEnv("e1", full)); err != nil {
		t.Fatalf("delivery off = %v", err)
	}

	rows := &psirtRows{}
	svc := app.NewDeliveryIntentService(newIntentStore(), &intentIDs{}, clk{}, app.DeliveryIntentConfig{})
	c := consumer(&memRepo{}).WithIntents(svc).WithPSIRTDigest(app.NewPSIRTDigest(rows, svc, nil, &intentIDs{}, clk{}, time.Hour))
	if err := c.Handle(ctx, psirtEnv("e1", full)); err != nil {
		t.Fatal(err)
	}
	n := rows.rows[0]
	if n.EventID != "e1" || n.ReleaseID != "rel-1" || n.FaultlineID != "fl-1" || n.CVE != "CVE-2026-1" || n.AssociationID != 7 ||
		n.AssociationState != "match" || n.Rung != 1 || n.PreviousRung != 3 || n.StateKey != "verdict:affected@4" ||
		n.VersionStatus != "affected" || n.PreviousVersionStatus != "not_affected" || !n.Reannounced || n.ReannounceReason != "check" ||
		!n.OccurredAt.Equal(time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)) || n.RecordedAt.IsZero() {
		t.Fatalf("notice = %+v", n)
	}
	// No occurred_at on the wire: the envelope's time.
	if err := c.Handle(ctx, psirtEnv("e2", `{"release_id":"rel-1","cve":"CVE-1","state_key":"match"}`)); err != nil {
		t.Fatal(err)
	}
	if !rows.rows[1].OccurredAt.Equal(time.Unix(1_700_000_000, 0).UTC()) {
		t.Fatalf("occurred = %v", rows.rows[1].OccurredAt)
	}
	// Malformed: an error, so the bus retries.
	if err := c.Handle(ctx, psirtEnv("e3", `{`)); err == nil {
		t.Fatal("malformed payload accepted")
	}
}
