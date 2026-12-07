package inbound

import (
	"context"
	"encoding/json"
	"time"

	"github.com/themis-project/themis/internal/communication/app"
	"github.com/themis-project/themis/internal/kernel/event"
	"github.com/themis-project/themis/internal/platform/eventbus"
)

// Communication's second binding (EDR-PSIRT-02 D9, step I8 part 2, task 8.6): the `knowledge`
// stream, for one type. It has its own cursor (the cursor is per consumer AND stream) and shares
// the inbox, so the `governance` binding above is untouched: same interest, same cursor, same
// retries, same idempotency (task 8.6a).

// eventPSIRTAssociated — a PSIRT tie entered a state worth telling (knowledge.psirt_associated.v1).
const eventPSIRTAssociated = "knowledge.psirt_associated"

// KnowledgeSubscription declares the knowledge-stream binding. Composition binds it to a second
// platform Reader over the same inbox-wrapped Consumer.
var KnowledgeSubscription = eventbus.Subscription{
	Consumer: "communication",
	Stream:   "knowledge",
	Interest: []string{eventPSIRTAssociated},
}

// WithPSIRTDigest attaches the PSIRT summary: told ties are then kept for their release's summary.
func (c *Consumer) WithPSIRTDigest(d *app.PSIRTDigest) *Consumer {
	c.psirt = d
	return c
}

// psirtAssociatedDTO mirrors knowledge.psirt_associated.v1 (snake_case on the producer side).
type psirtAssociatedDTO struct {
	ReleaseID             string    `json:"release_id"`
	FaultlineID           string    `json:"faultline_id"`
	CVE                   string    `json:"cve"`
	AssociationID         int64     `json:"association_id"`
	AssociationState      string    `json:"association_state"`
	Rung                  int       `json:"rung"`
	PreviousRung          int       `json:"previous_rung"`
	StateKey              string    `json:"state_key"`
	Evidence              string    `json:"evidence"`
	VersionStatus         string    `json:"version_status"`
	PreviousVersionStatus string    `json:"previous_version_status"`
	Reannounced           bool      `json:"reannounced"`
	ReannounceReason      string    `json:"reannounce_reason"`
	OccurredAt            time.Time `json:"occurred_at"`
}

// recordPSIRTAssociated keeps the fact for its release's summary. It reads no other system: the
// release is named later by the summary worker, so a Registry outage never stops this stream.
func (c *Consumer) recordPSIRTAssociated(ctx context.Context, env event.Envelope) error {
	if c.psirt == nil {
		return nil // delivery off: a node that will not send keeps nothing
	}
	var dto psirtAssociatedDTO
	if err := json.Unmarshal(env.Payload, &dto); err != nil {
		return err
	}
	occurred := dto.OccurredAt
	if occurred.IsZero() {
		occurred = env.OccurredAt
	}
	return c.psirt.Record(ctx, app.PSIRTNotice{
		EventID: env.ID, ReleaseID: dto.ReleaseID, FaultlineID: dto.FaultlineID, CVE: dto.CVE,
		AssociationID: dto.AssociationID, AssociationState: dto.AssociationState, Rung: dto.Rung,
		PreviousRung: dto.PreviousRung, StateKey: dto.StateKey, Evidence: dto.Evidence,
		VersionStatus: dto.VersionStatus, PreviousVersionStatus: dto.PreviousVersionStatus,
		Reannounced: dto.Reannounced, ReannounceReason: dto.ReannounceReason, OccurredAt: occurred,
	})
}
