package domain

import "time"

// The Case-lifecycle facts of EDR-PSIRT-02 D9 (gate F1, step I9 part 3b): a case was opened,
// reopened or closed, and a case is required where none exists. Each of the first three is
// one entry of the case's append-only history, and its case_version is that entry's sequence
// number, so the event names a row that never changes. The fourth is an obligation, not a
// transition: it has no case and no version. Keys are snake_case, additive; ids verbatim.

// CaseFactWorkstream is one workstream as an opened or a closed case tells it.
type CaseFactWorkstream struct {
	ProductID       string          `json:"product_id"`
	ProductName     string          `json:"product_name,omitempty"`
	State           WorkstreamState `json:"state,omitempty"`
	DispositionCode DispositionCode `json:"disposition_code,omitempty"`
}

// CaseOpenedFact is governance.psirt_case_opened.v1.
type CaseOpenedFact struct {
	SecurityIssueID string               `json:"security_issue_id"`
	CaseID          string               `json:"case_id"`
	CaseVersion     int                  `json:"case_version"`
	IssueKind       string               `json:"issue_kind"`
	IssueKey        string               `json:"issue_key"`
	OpenedByKind    string               `json:"opened_by_kind"`
	OpenedOn        string               `json:"opened_on"`
	Actor           string               `json:"actor,omitempty"`
	Reason          string               `json:"reason,omitempty"`
	Rule            string               `json:"rule,omitempty"`
	Trigger         string               `json:"trigger,omitempty"`
	TriggerValue    string               `json:"trigger_value,omitempty"`
	ReadFrom        string               `json:"read_from,omitempty"`
	Owner           string               `json:"owner,omitempty"`
	Workstreams     []CaseFactWorkstream `json:"workstreams"`
	OccurredAt      time.Time            `json:"occurred_at"`
}

// CaseReopenedFact is governance.psirt_case_reopened.v1.
type CaseReopenedFact struct {
	SecurityIssueID string      `json:"security_issue_id"`
	CaseID          string      `json:"case_id"`
	CaseVersion     int         `json:"case_version"`
	Cause           ReopenCause `json:"cause"`
	Actor           string      `json:"actor"`
	Reason          string      `json:"reason"`
	Owner           string      `json:"owner,omitempty"`
	OccurredAt      time.Time   `json:"occurred_at"`
}

// CaseClosedFact is governance.psirt_case_closed.v1.
type CaseClosedFact struct {
	SecurityIssueID string               `json:"security_issue_id"`
	CaseID          string               `json:"case_id"`
	CaseVersion     int                  `json:"case_version"`
	Actor           string               `json:"actor"`
	ClosureReason   CaseClosureReason    `json:"closure_reason"`
	Evidence        string               `json:"evidence"`
	DuplicateOf     string               `json:"duplicate_of,omitempty"`
	Workstreams     []CaseFactWorkstream `json:"workstreams"`
	OccurredAt      time.Time            `json:"occurred_at"`
}

// CaseRequiredFact is governance.psirt_case_required.v1: a report was filed on an issue that has
// no case, so a case is required and nobody has taken it on yet.
type CaseRequiredFact struct {
	SecurityIssueID      string    `json:"security_issue_id"`
	ReportSourceRecordID string    `json:"report_source_record_id"`
	ReasonCode           string    `json:"reason_code"`
	Actor                string    `json:"actor"`
	ReportTitle          string    `json:"report_title,omitempty"`
	OccurredAt           time.Time `json:"occurred_at"`
}

// CaseRequiredReportOnIssueWithoutCase is the one reason a case is required today (D15's third
// branch): a report was filed on an existing issue that has no case.
const CaseRequiredReportOnIssueWithoutCase = "report_on_issue_without_case"

// NewCaseRequired is the obligation a report raises on an issue with no case.
func NewCaseRequired(issue IssueID, r Report) CaseRequiredFact {
	return CaseRequiredFact{SecurityIssueID: string(issue), ReportSourceRecordID: string(r.ID),
		ReasonCode: CaseRequiredReportOnIssueWithoutCase, Actor: r.FiledBy, ReportTitle: r.Title, OccurredAt: r.FiledAt.UTC()}
}

// securityIssue is the issue a case is about; a case stored before issues existed is its own.
func (c Case) securityIssue() string {
	if c.IssueID != "" {
		return string(c.IssueID)
	}
	return string(c.ID)
}

// LifecycleFact is the fact a history entry of the case tells, if it tells one: an opening, a
// reopening or a closing. Every other entry is work inside the case and tells nobody.
func (c Case) LifecycleFact(e CaseEvent) (any, bool) {
	switch e.Kind {
	case CaseEventOpened:
		f := CaseOpenedFact{SecurityIssueID: c.securityIssue(), CaseID: string(c.ID), CaseVersion: e.Seq,
			IssueKind: c.Issue.Kind, IssueKey: c.Issue.Key, OpenedByKind: c.Opening.How, OpenedOn: c.Opening.On,
			Owner: c.Owner, Workstreams: []CaseFactWorkstream{}, OccurredAt: e.At.UTC()}
		if c.Opening.How == OpenedByRule {
			f.Rule, f.Trigger, f.TriggerValue, f.ReadFrom = c.Opening.Rule, c.Opening.Trigger, c.Opening.Value, c.Opening.ReadFrom
		} else {
			f.Actor, f.Reason = c.Opening.By, c.Opening.Note
		}
		for _, w := range c.Workstreams {
			f.Workstreams = append(f.Workstreams, CaseFactWorkstream{ProductID: w.ProductID, ProductName: w.ProductName})
		}
		return f, true
	case CaseEventReopened:
		cause := e.Cause
		if cause == "" {
			cause = ReopenByPerson
		}
		return CaseReopenedFact{SecurityIssueID: c.securityIssue(), CaseID: string(c.ID), CaseVersion: e.Seq,
			Cause: cause, Actor: e.Actor, Reason: e.Note, Owner: c.Owner, OccurredAt: e.At.UTC()}, true
	case CaseEventClosed:
		f := CaseClosedFact{SecurityIssueID: c.securityIssue(), CaseID: string(c.ID), CaseVersion: e.Seq, Actor: e.Actor,
			ClosureReason: c.Closure.Reason, Evidence: c.Closure.Evidence, DuplicateOf: string(c.Closure.DuplicateOf),
			Workstreams: []CaseFactWorkstream{}, OccurredAt: e.At.UTC()}
		for _, w := range c.Workstreams {
			fw := CaseFactWorkstream{ProductID: w.ProductID, ProductName: w.ProductName, State: w.State}
			for _, d := range c.Dispositions {
				if d.ProductID == w.ProductID && d.Current() {
					fw.DispositionCode = d.Code
				}
			}
			f.Workstreams = append(f.Workstreams, fw)
		}
		return f, true
	}
	return nil, false
}
