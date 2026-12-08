package inbound

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/themis-project/themis/internal/communication/app"
	"github.com/themis-project/themis/internal/kernel/event"
)

// psirtCaseDTO mirrors the fields Communication reads of governance.psirt_case_opened.v1 and
// governance.psirt_case_required.v1 (EDR-PSIRT-02 D9, gate F1; snake_case keys).
type psirtCaseDTO struct {
	SecurityIssueID string `json:"security_issue_id"`
	CaseID          string `json:"case_id"`
	IssueKey        string `json:"issue_key"`
	OpenedByKind    string `json:"opened_by_kind"`
	Actor           string `json:"actor"`
	Reason          string `json:"reason"`
	Rule            string `json:"rule"`
	TriggerValue    string `json:"trigger_value"`
	Workstreams     []struct {
		ProductID   string `json:"product_id"`
		ProductName string `json:"product_name"`
	} `json:"workstreams"`
	ReportSourceRecordID string `json:"report_source_record_id"`
	ReportTitle          string `json:"report_title"`
}

// recordPSIRTCase tells the people who take cases that one was opened, or that one is
// required (O10), when that kind has a route. The snapshot holds what the event said; nothing is
// read again later.
func (c *Consumer) recordPSIRTCase(ctx context.Context, env event.Envelope) error {
	if c.intents == nil {
		return nil
	}
	var dto psirtCaseDTO
	if err := json.Unmarshal(env.Payload, &dto); err != nil {
		return err
	}
	kind := app.WebhookPSIRTCaseRequired
	snap := map[string]string{app.SnapshotPSIRTIssueID: dto.SecurityIssueID, app.SnapshotPSIRTActor: dto.Actor}
	if env.Type == eventPSIRTCaseOpened {
		kind = app.WebhookPSIRTCaseOpened
		snap[app.SnapshotPSIRTCaseID] = dto.CaseID
		snap[app.SnapshotPSIRTIssueKey] = dto.IssueKey
		snap[app.SnapshotPSIRTOpenedBy] = dto.OpenedByKind
		snap[app.SnapshotPSIRTReason] = dto.Reason
		if dto.OpenedByKind == "rule" {
			snap[app.SnapshotPSIRTActor], snap[app.SnapshotPSIRTReason] = dto.Rule, dto.TriggerValue
		}
		names := make([]string, 0, len(dto.Workstreams))
		for _, w := range dto.Workstreams {
			if n := strings.TrimSpace(w.ProductName); n != "" {
				names = append(names, n)
			} else if w.ProductID != "" {
				names = append(names, w.ProductID)
			}
		}
		snap[app.SnapshotPSIRTProducts] = strings.Join(names, ",")
	} else {
		snap[app.SnapshotPSIRTReportID] = dto.ReportSourceRecordID
		snap[app.SnapshotPSIRTReportName] = dto.ReportTitle
	}
	for k, v := range snap {
		if strings.TrimSpace(v) == "" {
			delete(snap, k)
		}
	}
	_, _, err := c.intents.EnqueuePSIRTCaseNotice(ctx, lineageOf(env), env.ID, kind, snap)
	if errors.Is(err, app.ErrNoSubject) {
		return nil // nothing to tell anyone about, and nothing to retry
	}
	return err
}
