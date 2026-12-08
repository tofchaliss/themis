package domain

import (
	"testing"
	"time"
)

// EDR-PSIRT-02 D9, gate F1: an opening, a reopening and a closing each tell one fact, named by
// the history row; other entries tell nothing.
func TestCase_LifecycleFact(t *testing.T) {
	c := twoProducts(t)
	c.IssueID = "iss-1"
	opened, ok := c.LifecycleFact(c.History[0])
	o, isOpened := opened.(CaseOpenedFact)
	if !ok || !isOpened || o.SecurityIssueID != "iss-1" || o.CaseID != "case-1" || o.CaseVersion != 1 ||
		o.IssueKind != IssueKindCVE || o.IssueKey != "CVE-2026-0001" || o.OpenedByKind != OpenedByPerson ||
		o.OpenedOn != OpenedOnMatch || o.Actor != "key:k1" || o.Rule != "" || o.Owner != "alice" ||
		len(o.Workstreams) != 2 || o.Workstreams[0].ProductID != "p1" || o.Workstreams[0].ProductName != "name of p1" ||
		o.Workstreams[0].State != "" || !o.OccurredAt.Equal(caseT0) {
		t.Fatalf("opened = %+v", opened)
	}
	// Work inside the case tells nothing.
	if err := c.SetOwner("bob", "key:k1", caseAt(1)); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.LifecycleFact(c.History[len(c.History)-1]); ok {
		t.Fatal("an owner change tells no lifecycle fact")
	}

	// A close carries each workstream's state and the code of its account in force.
	if err := c.Close(closeInput(ClosureRemediationInTickets, caseAt(2),
		DispositionInput{ProductID: "p1", Code: DispositionWorkInTickets, Reason: "in the ticket", EvidenceRefs: []string{"T-1"}},
		DispositionInput{ProductID: "p2", Code: DispositionExposureNotConfirmed, Reason: "not confirmed"}),
		map[FindingID]FindingDecision{"f1": {Decided: true, Stance: StanceNotAffected}}); err != nil {
		t.Fatal(err)
	}
	closedEntry := c.History[len(c.History)-1]
	closed, ok := c.LifecycleFact(closedEntry)
	cl, isClosed := closed.(CaseClosedFact)
	if !ok || !isClosed || cl.CaseVersion != closedEntry.Seq || cl.Actor != "key:k1" || cl.ClosureReason != ClosureRemediationInTickets ||
		cl.Evidence != "the tickets carry the rest" || cl.DuplicateOf != "" || len(cl.Workstreams) != 2 ||
		cl.Workstreams[0].DispositionCode != DispositionWorkInTickets || cl.Workstreams[0].State != WorkstreamOpen ||
		cl.Workstreams[1].DispositionCode != DispositionExposureNotConfirmed {
		t.Fatalf("closed = %+v", closed)
	}

	// A reopening says why; Reopen is a person's.
	if err := c.ReopenFor(ReopenReportAttached, "new report r-1", "key:k2", caseAt(3)); err != nil {
		t.Fatal(err)
	}
	re, _ := c.LifecycleFact(c.History[len(c.History)-1])
	if r := re.(CaseReopenedFact); r.Cause != ReopenReportAttached || r.Actor != "key:k2" || r.Reason != "new report r-1" ||
		r.Owner != "bob" || r.CaseVersion != closedEntry.Seq+1 {
		t.Fatalf("reopened = %+v", re)
	}
	// The closed fact of the earlier entry no longer has a code in force: the account was
	// superseded by the reopening (the event was written when the entry was).
	if cl2, _ := c.LifecycleFact(closedEntry); cl2.(CaseClosedFact).Workstreams[0].DispositionCode != "" {
		t.Fatalf("closed after reopen = %+v", cl2)
	}
	if err := c.Close(closeInput(ClosureRemediationInTickets, caseAt(4),
		DispositionInput{ProductID: "p1", Code: DispositionWorkInTickets, Reason: "in the ticket", EvidenceRefs: []string{"T-1"}},
		DispositionInput{ProductID: "p2", Code: DispositionNoActionRequired, Reason: "nothing"}),
		map[FindingID]FindingDecision{"f1": {Decided: true, Stance: StanceNotAffected}}); err != nil {
		t.Fatal(err)
	}
	if err := c.Reopen("asked again", "key:k3", caseAt(5)); err != nil {
		t.Fatal(err)
	}
	re, _ = c.LifecycleFact(c.History[len(c.History)-1])
	if re.(CaseReopenedFact).Cause != ReopenByPerson {
		t.Fatalf("reopen by a person = %+v", re)
	}
	// An entry loaded from the store has no cause: it reads as a person's.
	loaded := c.History[len(c.History)-1]
	loaded.Cause = ""
	if re, _ = c.LifecycleFact(loaded); re.(CaseReopenedFact).Cause != ReopenByPerson {
		t.Fatalf("loaded reopen = %+v", re)
	}
}

// A rule's opening names the rule and what it read, not a person; a case stored before issues
// existed is its own issue.
func TestCase_LifecycleFactOfARule(t *testing.T) {
	rule := CaseOpening{How: OpenedByRule, By: "rule:r", At: caseT0, Rule: "r", Trigger: TriggerSeverity, Value: "critical 9.8", ReadFrom: "nvd"}
	c, err := OpenCase("case-9", cveIssue(t), rule, "", Observation{CandidatesRead: true, Seen: []SeenExposure{
		seenMatch("p1", "rel-a", "pkg:generic/lib@1.0", "f1"),
	}})
	if err != nil {
		t.Fatal(err)
	}
	f, _ := c.LifecycleFact(c.History[0])
	o := f.(CaseOpenedFact)
	if o.SecurityIssueID != "case-9" || o.OpenedByKind != OpenedByRule || o.Actor != "" || o.Reason != "" || o.Rule != "r" ||
		o.Trigger != TriggerSeverity || o.TriggerValue != "critical 9.8" || o.ReadFrom != "nvd" || o.Owner != "" {
		t.Fatalf("opened by a rule = %+v", o)
	}
}

// The obligation names the report that raised it and why; it has no case.
func TestNewCaseRequired(t *testing.T) {
	at := time.Date(2026, 12, 8, 6, 0, 0, 0, time.FixedZone("x", 3600))
	f := NewCaseRequired("iss-1", Report{ID: "rpt-1", Title: "crash on input", FiledBy: "key:k1", FiledAt: at})
	if f.SecurityIssueID != "iss-1" || f.ReportSourceRecordID != "rpt-1" || f.ReasonCode != CaseRequiredReportOnIssueWithoutCase ||
		f.Actor != "key:k1" || f.ReportTitle != "crash on input" || !f.OccurredAt.Equal(at) || f.OccurredAt.Location() != time.UTC {
		t.Fatalf("required = %+v", f)
	}
}
