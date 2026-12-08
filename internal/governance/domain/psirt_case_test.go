package domain

import (
	"errors"
	"strings"
	"testing"
	"time"
)

var caseT0 = time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC)

func caseAt(minutes int) time.Time { return caseT0.Add(time.Duration(minutes) * time.Minute) }

func cveIssue(t *testing.T) CaseIssue {
	t.Helper()
	issue, err := CVEIssue(" cve-2026-0001 ")
	if err != nil {
		t.Fatalf("CVEIssue: %v", err)
	}
	return issue
}

func byPerson(at time.Time) CaseOpening {
	return CaseOpening{How: OpenedByPerson, By: "key:k1", At: at}
}

func seenMatch(product, release, purl string, finding FindingID) SeenExposure {
	return SeenExposure{ProductID: product, ProductName: "name of " + product, ReleaseID: release, ComponentKey: purl,
		ComponentName: "lib", ComponentPURL: purl, Evidence: EvidenceMatch, VersionStatus: VersionAffected, FindingID: finding}
}

func seenCandidate(product, release, key string, ev ExposureEvidence) SeenExposure {
	return SeenExposure{ProductID: product, ProductName: "name of " + product, ReleaseID: release, ComponentKey: key,
		ComponentName: "lib", Evidence: ev, VersionStatus: VersionUnknown}
}

// twoProducts opens a case over two products: P1 has an engine match with a Finding, P2 a
// candidate.
func twoProducts(t *testing.T) Case {
	t.Helper()
	c, err := OpenCase("case-1", cveIssue(t), byPerson(caseT0), "alice", Observation{CandidatesRead: true, Seen: []SeenExposure{
		seenMatch("p1", "rel-a", "pkg:generic/lib@1.0", "f1"),
		seenCandidate("p2", "rel-b", "name:lib", EvidenceName),
	}})
	if err != nil {
		t.Fatalf("OpenCase: %v", err)
	}
	return c
}

func kinds(c Case) []string {
	out := make([]string, 0, len(c.History))
	for _, e := range c.History {
		out = append(out, e.Kind)
	}
	return out
}

func countKind(c Case, kind string) int {
	n := 0
	for _, e := range c.History {
		if e.Kind == kind {
			n++
		}
	}
	return n
}

func TestCVEIssue(t *testing.T) {
	issue := cveIssue(t)
	if issue.Kind != IssueKindCVE || issue.Key != "CVE-2026-0001" {
		t.Fatalf("issue = %+v", issue)
	}
	if _, err := CVEIssue("not a cve"); !errors.Is(err, ErrCaseIssue) {
		t.Fatalf("err = %v, want ErrCaseIssue", err)
	}
}

func TestCaseVocabulary(t *testing.T) {
	for _, s := range []CaseState{CaseIntake, CaseInvestigation, CaseAssessment, CaseRemediationCoordination} {
		if !s.Open() {
			t.Errorf("%s must be open", s)
		}
	}
	if CaseClosed.Open() || CaseState("x").Open() {
		t.Error("closed and unknown states are not open")
	}
	for _, s := range []WorkstreamState{WorkstreamOpen, WorkstreamAssessed, WorkstreamRemediationLinked, WorkstreamDone} {
		if !s.Valid() {
			t.Errorf("%s must be valid", s)
		}
	}
	if WorkstreamState("closed").Valid() {
		t.Error("closed is not a workstream state")
	}
	for _, e := range []ExposureEvidence{EvidenceMatch, EvidenceIdentity, EvidenceAlias, EvidenceName} {
		if !e.Valid() {
			t.Errorf("%s must be valid", e)
		}
	}
	if ExposureEvidence("report").Valid() {
		t.Error("report is not an evidence kind before step I9")
	}
	for _, r := range []CaseClosureReason{ClosureNoExposureConfirmed, ClosureAllNotAffected, ClosureRemediationInTickets, ClosureDuplicate} {
		if !r.Valid() {
			t.Errorf("%s must be valid", r)
		}
	}
	if CaseClosureReason("done").Valid() {
		t.Error("done is not a closure reason")
	}
	for _, s := range []TriageState{TriageAwaiting, TriageUnderInvestigation, TriageTriaged} {
		if !s.Valid() {
			t.Errorf("%s must be valid", s)
		}
	}
	if TriageState("closed").Valid() {
		t.Error("closed is not a triage state")
	}
}

func TestVersionStatus(t *testing.T) {
	for in, want := range map[string]VersionStatus{
		"affected": VersionAffected, " not_affected ": VersionNotAffected, "cannot_tell": VersionCannotTell,
		"unknown": VersionUnknown, "": VersionUnknown, "open": VersionUnknown,
	} {
		if got := ParseVersionStatus(in); got != want {
			t.Errorf("ParseVersionStatus(%q) = %s, want %s", in, got, want)
		}
	}
	cases := []struct {
		state, code string
		want        VersionStatus
	}{
		{"open", "in_range", VersionAffected},
		{"open", "below_vendor_fix", VersionAffected},
		{"open", "source_matched", VersionAffected},
		{"open", "out_of_range", VersionNotAffected},
		{"cleared_vendor_fix", "vendor_fix_present", VersionNotAffected},
		{"open", "version_unreadable", VersionCannotTell},
		{"open", "no_range", VersionCannotTell},
		{"open", " no_range_for_world ", VersionCannotTell},
		// No code: the clearance is itself the statement; anything else is never guessed.
		{"cleared_vendor_fix", "", VersionNotAffected},
		{"open", "", VersionUnknown},
		{"", "", VersionUnknown},
		{"open", "a_code_of_tomorrow", VersionUnknown},
	}
	for _, c := range cases {
		if got := VersionStatusOf(c.state, c.code); got != c.want {
			t.Errorf("VersionStatusOf(%q, %q) = %s, want %s", c.state, c.code, got, c.want)
		}
	}
}

func TestOpenCase(t *testing.T) {
	c := twoProducts(t)
	if c.State != CaseIntake || c.Owner != "alice" || c.Opening.On != OpenedOnMatch || c.Version != 0 {
		t.Fatalf("case = %+v", c)
	}
	if len(c.Workstreams) != 2 || c.Workstreams[0].ProductID != "p1" || c.Workstreams[1].ProductID != "p2" {
		t.Fatalf("workstreams = %+v", c.Workstreams)
	}
	for _, w := range c.Workstreams {
		if w.State != WorkstreamOpen || w.Owner != "" || len(w.Exposures) != 1 || !w.Exposures[0].InForce() {
			t.Fatalf("workstream = %+v", w)
		}
	}
	if got := c.LinkedFindings(); len(got) != 1 || got[0] != "f1" {
		t.Fatalf("linked = %v", got)
	}
	want := []string{CaseEventOpened, CaseEventOwnerSet, CaseEventWorkstreamAdded, CaseEventExposureAdded, CaseEventFindingLinked,
		CaseEventWorkstreamAdded, CaseEventExposureAdded}
	if got := kinds(c); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("history = %v", got)
	}
	for i, e := range c.History {
		if e.Seq != i+1 || e.Actor != "key:k1" || !e.At.Equal(caseT0) {
			t.Fatalf("event %d = %+v", i, e)
		}
	}
}

func TestOpenCase_WhatItWasOpenedOn(t *testing.T) {
	issue := cveIssue(t)
	onCandidate, err := OpenCase("c", issue, byPerson(caseT0), "", Observation{Seen: []SeenExposure{seenCandidate("p1", "r", "name:lib", EvidenceAlias)}})
	if err != nil || onCandidate.Opening.On != OpenedOnCandidate || onCandidate.Owner != "" {
		t.Fatalf("on a candidate: %+v, %v", onCandidate.Opening, err)
	}
	if countKind(onCandidate, CaseEventOwnerSet) != 0 {
		t.Fatal("a case opened without an owner records no owner")
	}
	// A candidate listed before a match does not hide the match.
	mixed, err := OpenCase("c", issue, byPerson(caseT0), "", Observation{Seen: []SeenExposure{
		seenCandidate("p1", "r", "name:lib", EvidenceName), seenMatch("p1", "r", "pkg:generic/lib@1", "f1")}})
	if err != nil || mixed.Opening.On != OpenedOnMatch {
		t.Fatalf("mixed: %+v, %v", mixed.Opening, err)
	}
	o := byPerson(caseT0)
	o.Note = " a customer asked "
	onNothing, err := OpenCase("c", issue, o, "", Observation{})
	if err != nil || onNothing.Opening.On != OpenedOnNothing || onNothing.Opening.Note != "a customer asked" || len(onNothing.Workstreams) != 0 {
		t.Fatalf("on nothing: %+v, %v", onNothing, err)
	}
	rule := CaseOpening{How: OpenedByRule, By: "rule:psirt-open", At: caseT0, Rule: "psirt-open", Trigger: TriggerKnownExploited, Value: "listed", ReadFrom: "kev"}
	byRule, err := OpenCase("c", issue, rule, "", Observation{Seen: []SeenExposure{seenMatch("p1", "r", "pkg:generic/lib@1", "f1")}})
	if err != nil || byRule.Opening.Rule != "psirt-open" || byRule.Opening.Trigger != TriggerKnownExploited || byRule.Owner != "" {
		t.Fatalf("by rule: %+v, %v", byRule.Opening, err)
	}
}

func TestOpenCase_Refusals(t *testing.T) {
	issue := cveIssue(t)
	match := Observation{Seen: []SeenExposure{seenMatch("p1", "r", "pkg:generic/lib@1", "f1")}}
	candidate := Observation{Seen: []SeenExposure{seenCandidate("p1", "r", "name:lib", EvidenceName)}}
	rule := CaseOpening{How: OpenedByRule, By: "rule:r", At: caseT0, Rule: "r", Trigger: TriggerSeverity}
	noRule, badTrigger := rule, rule
	noRule.Rule, badTrigger.Trigger = "", "epss"
	cases := []struct {
		name  string
		id    CaseID
		issue CaseIssue
		o     CaseOpening
		seen  Observation
		want  error
	}{
		{"no id", " ", issue, byPerson(caseT0), match, ErrCaseInvalid},
		{"no issue", "c", CaseIssue{Kind: IssueKindCVE}, byPerson(caseT0), match, ErrCaseIssue},
		{"another kind of issue", "c", CaseIssue{Kind: "ticket", Key: "R-1"}, byPerson(caseT0), match, ErrCaseIssue},
		{"no actor", "c", issue, CaseOpening{How: OpenedByPerson, At: caseT0}, match, ErrCaseInvalid},
		{"no time", "c", issue, CaseOpening{How: OpenedByPerson, By: "key:k1"}, match, ErrCaseInvalid},
		{"neither person nor rule", "c", issue, CaseOpening{How: "feed", By: "x", At: caseT0}, match, ErrCaseInvalid},
		{"a rule with no name", "c", issue, noRule, match, ErrCaseInvalid},
		{"a rule with an unknown trigger", "c", issue, badTrigger, match, ErrCaseInvalid},
		{"a rule on a candidate", "c", issue, rule, candidate, ErrCaseInvalid},
		{"a rule on nothing", "c", issue, rule, Observation{}, ErrCaseInvalid},
		{"a person on nothing with no note", "c", issue, byPerson(caseT0), Observation{}, ErrCaseInvalid},
	}
	for _, tc := range cases {
		if _, err := OpenCase(tc.id, tc.issue, tc.o, "", tc.seen); !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", tc.name, err, tc.want)
		}
	}
}

func TestCase_OwnerAndState(t *testing.T) {
	c := twoProducts(t)
	before := len(c.History)
	if err := c.SetOwner("alice", "key:k1", caseAt(1)); err != nil || len(c.History) != before {
		t.Fatalf("the same owner changes nothing: %v", err)
	}
	if err := c.SetOwner(" bob ", "key:k1", caseAt(1)); err != nil || c.Owner != "bob" {
		t.Fatalf("SetOwner: %v, owner %q", err, c.Owner)
	}
	last := c.History[len(c.History)-1]
	if last.Kind != CaseEventOwnerSet || last.From != "alice" || last.To != "bob" {
		t.Fatalf("event = %+v", last)
	}
	if err := c.SetOwner(" ", "key:k1", caseAt(1)); !errors.Is(err, ErrCaseInvalid) {
		t.Fatalf("an empty owner: %v", err)
	}
	if err := c.SetOwner("carol", "", caseAt(1)); !errors.Is(err, ErrCaseInvalid) {
		t.Fatalf("no actor: %v", err)
	}
	if err := c.SetOwner("carol", "key:k1", time.Time{}); !errors.Is(err, ErrCaseInvalid) {
		t.Fatalf("no time: %v", err)
	}

	before = len(c.History)
	if err := c.Move(CaseIntake, "", "key:k1", caseAt(2)); err != nil || len(c.History) != before {
		t.Fatalf("the same state changes nothing: %v", err)
	}
	if err := c.Move(CaseAssessment, " the facts are in ", "key:k1", caseAt(2)); err != nil || c.State != CaseAssessment {
		t.Fatalf("Move: %v, state %s", err, c.State)
	}
	last = c.History[len(c.History)-1]
	if last.Kind != CaseEventStateMoved || last.From != string(CaseIntake) || last.To != string(CaseAssessment) || last.Note != "the facts are in" {
		t.Fatalf("event = %+v", last)
	}
	// A case may go back: the lifecycle is where the investigation stands, not a ratchet.
	if err := c.Move(CaseInvestigation, "", "key:k1", caseAt(3)); err != nil || c.State != CaseInvestigation {
		t.Fatalf("Move back: %v", err)
	}
	if err := c.Move(CaseClosed, "", "key:k1", caseAt(3)); !errors.Is(err, ErrCaseInvalid) {
		t.Fatalf("closing is not a move: %v", err)
	}
	if err := c.Move(CaseAssessment, "", " ", caseAt(3)); !errors.Is(err, ErrCaseInvalid) {
		t.Fatalf("no actor: %v", err)
	}
}

func TestCase_Observe(t *testing.T) {
	c := twoProducts(t)

	// The same read again changes nothing.
	same := Observation{CandidatesRead: true, Seen: []SeenExposure{
		seenMatch("p1", "rel-a", "pkg:generic/lib@1.0", "f1"),
		seenCandidate("p2", "rel-b", "name:lib", EvidenceName),
	}}
	before := len(c.History)
	if changed, err := c.Observe(same, "key:k1", caseAt(1)); err != nil || changed || len(c.History) != before {
		t.Fatalf("the same read: changed %v, err %v", changed, err)
	}

	// A new release of a known product joins its workstream; a new product gets its own; the
	// candidate becomes a match with a Finding; a row that cannot be placed is left out.
	next := Observation{CandidatesRead: true, Seen: []SeenExposure{
		seenMatch("p1", "rel-a", "pkg:generic/lib@1.0", "f1"),
		seenMatch("p1", "rel-a2", "pkg:generic/lib@1.1", "f2"),
		{ProductID: "p2", ProductName: "renamed", ReleaseID: "rel-b", ComponentKey: "name:lib", ComponentName: "lib",
			Evidence: EvidenceMatch, VersionStatus: VersionAffected, FindingID: "f3"},
		seenCandidate("p0", "rel-z", "name:lib", EvidenceIdentity),
		{ReleaseID: "rel-q", ComponentKey: "k", Evidence: EvidenceMatch},                         // no product
		{ProductID: "p9", ComponentKey: "k", Evidence: EvidenceMatch},                            // no release
		{ProductID: "p9", ReleaseID: "rel-q", Evidence: EvidenceMatch},                           // no component
		{ProductID: "p9", ReleaseID: "rel-q", ComponentKey: "k", Evidence: "report"},             // not an evidence kind
		{ProductID: "p9", ReleaseID: "rel-q", ComponentKey: "k", Evidence: ExposureEvidence("")}, // none at all
	}}
	changed, err := c.Observe(next, "key:k2", caseAt(2))
	if err != nil || !changed {
		t.Fatalf("Observe: changed %v, err %v", changed, err)
	}
	if len(c.Workstreams) != 3 {
		t.Fatalf("workstreams = %+v", c.Workstreams)
	}
	// Sorted by product name: "name of p0", "name of p1", "renamed".
	if c.Workstreams[0].ProductID != "p0" || c.Workstreams[1].ProductID != "p1" || c.Workstreams[2].ProductID != "p2" {
		t.Fatalf("order = %s %s %s", c.Workstreams[0].ProductID, c.Workstreams[1].ProductID, c.Workstreams[2].ProductID)
	}
	p1, p2 := c.Workstreams[1], c.Workstreams[2]
	if len(p1.Exposures) != 2 || p1.Exposures[0].ReleaseID != "rel-a" || p1.Exposures[1].ReleaseID != "rel-a2" {
		t.Fatalf("p1 exposures = %+v", p1.Exposures)
	}
	if p2.ProductName != "renamed" || p2.Exposures[0].Evidence != EvidenceMatch || p2.Exposures[0].FindingID != "f3" ||
		p2.Exposures[0].VersionStatus != VersionAffected {
		t.Fatalf("p2 = %+v", p2)
	}
	if got := c.LinkedFindings(); len(got) != 3 {
		t.Fatalf("linked = %v", got)
	}

	// A read in which Knowledge could not be asked: the exposure known from Knowledge only is
	// left as it is, the one with a Finding that Governance no longer sees is ended.
	blind := Observation{CandidatesRead: false, Seen: []SeenExposure{
		seenMatch("p1", "rel-a", "pkg:generic/lib@1.0", "f1"),
		{ProductID: "p2", ProductName: "renamed", ReleaseID: "rel-b", ComponentKey: "name:lib", ComponentName: "lib",
			Evidence: EvidenceMatch, VersionStatus: VersionAffected, FindingID: "f3"},
	}}
	if changed, err := c.Observe(blind, "key:k2", caseAt(3)); err != nil || !changed {
		t.Fatalf("blind Observe: changed %v, err %v", changed, err)
	}
	if !c.Workstreams[0].Exposures[0].InForce() {
		t.Fatal("a candidate is not ended by a read that could not ask Knowledge")
	}
	ended := c.Workstreams[1].Exposures[1]
	if ended.InForce() || !ended.EndedAt.Equal(caseAt(3)) || ended.FindingID != "f2" {
		t.Fatalf("ended = %+v", ended)
	}
	if got := c.LinkedFindings(); len(got) != 2 {
		t.Fatalf("an ended exposure links nothing: %v", got)
	}

	// A full read without the candidate ends it; the ended match comes back, and stays ended
	// exposures are not ended twice.
	full := Observation{CandidatesRead: true, Seen: []SeenExposure{
		seenMatch("p1", "rel-a", "pkg:generic/lib@1.0", "f1"),
		seenMatch("p1", "rel-a2", "pkg:generic/lib@1.1", "f2"),
	}}
	if changed, err := c.Observe(full, "key:k2", caseAt(4)); err != nil || !changed {
		t.Fatalf("full Observe: changed %v, err %v", changed, err)
	}
	if c.Workstreams[0].Exposures[0].InForce() || c.Workstreams[2].Exposures[0].InForce() {
		t.Fatal("exposures no longer tied are ended")
	}
	if !c.Workstreams[1].Exposures[1].InForce() {
		t.Fatal("an exposure tied again is in force again")
	}
	if countKind(c, CaseEventExposureBack) != 1 || countKind(c, CaseEventExposureEnded) != 3 {
		t.Fatalf("history = %v", kinds(c))
	}
	before = len(c.History)
	if changed, _ := c.Observe(full, "key:k2", caseAt(5)); changed || len(c.History) != before {
		t.Fatal("an ended exposure is not ended twice")
	}
	// Nothing was deleted: three workstreams, four exposures.
	n := 0
	for _, w := range c.Workstreams {
		n += len(w.Exposures)
	}
	if len(c.Workstreams) != 3 || n != 4 {
		t.Fatalf("%d workstreams, %d exposures", len(c.Workstreams), n)
	}

	if _, err := c.Observe(full, "", caseAt(6)); !errors.Is(err, ErrCaseInvalid) {
		t.Fatalf("no actor: %v", err)
	}
}

func TestCase_ObserveKeepsTheFinding(t *testing.T) {
	c := twoProducts(t)
	// The same exposure read without its Finding: the link stays. Optional means "not yet",
	// never "no longer".
	read := Observation{CandidatesRead: true, Seen: []SeenExposure{
		{ProductID: "p1", ProductName: "name of p1", ReleaseID: "rel-a", ComponentKey: "pkg:generic/lib@1.0", ComponentName: "lib",
			ComponentPURL: "pkg:generic/lib@1.0", Evidence: EvidenceIdentity, VersionStatus: VersionNotAffected},
		seenCandidate("p2", "rel-b", "name:lib", EvidenceName),
	}}
	changed, err := c.Observe(read, "key:k1", caseAt(1))
	if err != nil || !changed {
		t.Fatalf("Observe: %v %v", changed, err)
	}
	e := c.Workstreams[0].Exposures[0]
	if e.FindingID != "f1" || e.Evidence != EvidenceIdentity || e.VersionStatus != VersionNotAffected {
		t.Fatalf("exposure = %+v", e)
	}
}

func TestCase_ChangeWorkstream(t *testing.T) {
	c := twoProducts(t)
	str := func(s string) *string { return &s }
	st := func(s WorkstreamState) *WorkstreamState { return &s }

	if err := c.ChangeWorkstream("p1", WorkstreamChange{Owner: str(" dana "), State: st(WorkstreamAssessed), Note: " looked "}, "key:k1", caseAt(1)); err != nil {
		t.Fatalf("ChangeWorkstream: %v", err)
	}
	w := c.Workstreams[0]
	if w.Owner != "dana" || w.State != WorkstreamAssessed || w.Ticket != "" {
		t.Fatalf("workstream = %+v", w)
	}
	if countKind(c, CaseEventWorkstreamOwnerSet) != 1 || countKind(c, CaseEventWorkstreamMoved) != 1 {
		t.Fatalf("history = %v", kinds(c))
	}
	if last := c.History[len(c.History)-1]; last.ProductID != "p1" || last.From != "open" || last.To != "assessed" || last.Note != "looked" {
		t.Fatalf("event = %+v", last)
	}

	// remediation_linked needs a ticket, in the same act or before it.
	if err := c.ChangeWorkstream("p1", WorkstreamChange{State: st(WorkstreamRemediationLinked)}, "key:k1", caseAt(2)); !errors.Is(err, ErrWorkstreamNeedsTicket) {
		t.Fatalf("no ticket: %v", err)
	}
	if c.Workstreams[0].State != WorkstreamAssessed {
		t.Fatal("a refused change changes nothing")
	}
	if err := c.ChangeWorkstream("p1", WorkstreamChange{State: st(WorkstreamRemediationLinked), Ticket: str(" T-1 ")}, "key:k1", caseAt(2)); err != nil {
		t.Fatalf("with a ticket: %v", err)
	}
	if w := c.Workstreams[0]; w.Ticket != "T-1" || w.State != WorkstreamRemediationLinked {
		t.Fatalf("workstream = %+v", w)
	}
	// Taking the ticket away while remediation_linked is refused for the same reason.
	if err := c.ChangeWorkstream("p1", WorkstreamChange{Ticket: str("")}, "key:k1", caseAt(3)); !errors.Is(err, ErrWorkstreamNeedsTicket) {
		t.Fatalf("ticket removed: %v", err)
	}
	// Progress may go back, and a change that changes nothing records nothing.
	if err := c.ChangeWorkstream("p1", WorkstreamChange{State: st(WorkstreamOpen)}, "key:k1", caseAt(3)); err != nil {
		t.Fatalf("back to open: %v", err)
	}
	before := len(c.History)
	if err := c.ChangeWorkstream("p1", WorkstreamChange{State: st(WorkstreamOpen), Owner: str("dana"), Ticket: str("T-1")}, "key:k1", caseAt(4)); err != nil || len(c.History) != before {
		t.Fatalf("no change: %v", err)
	}
	if err := c.ChangeWorkstream("p1", WorkstreamChange{}, "key:k1", caseAt(4)); err != nil || len(c.History) != before {
		t.Fatalf("empty change: %v", err)
	}

	if err := c.ChangeWorkstream("p1", WorkstreamChange{State: st("closed")}, "key:k1", caseAt(4)); !errors.Is(err, ErrCaseInvalid) {
		t.Fatalf("unknown state: %v", err)
	}
	if err := c.ChangeWorkstream("p9", WorkstreamChange{}, "key:k1", caseAt(4)); !errors.Is(err, ErrCaseNoWorkstream) {
		t.Fatalf("unknown product: %v", err)
	}
	if err := c.ChangeWorkstream("p1", WorkstreamChange{}, "", caseAt(4)); !errors.Is(err, ErrCaseInvalid) {
		t.Fatalf("no actor: %v", err)
	}
}

func closeInput(reason CaseClosureReason, at time.Time, dispositions ...DispositionInput) CaseCloseInput {
	return CaseCloseInput{Reason: reason, Evidence: " the tickets carry the rest ", Dispositions: dispositions, Actor: "key:k1", At: at}
}

func TestCase_CloseIsRefused(t *testing.T) {
	c := twoProducts(t)
	if err := c.SetOwner("alice", "key:k1", caseAt(1)); err != nil {
		t.Fatal(err)
	}
	c.Owner = "" // a case a rule opened has no owner until a person takes it

	err := c.Close(closeInput(ClosureRemediationInTickets, caseAt(2)), map[FindingID]FindingDecision{})
	var refusal *CaseCloseRefusal
	if !errors.As(err, &refusal) {
		t.Fatalf("err = %v, want a refusal", err)
	}
	if !refusal.NoOwner || len(refusal.Undecided) != 1 || refusal.Undecided[0] != "f1" || len(refusal.NoTicket) != 0 ||
		len(refusal.Unaccounted) != 2 {
		t.Fatalf("refusal = %+v", refusal)
	}
	for _, want := range []string{"no owner", "1 linked finding(s) have no decision", "2 workstream(s) are not done"} {
		if !strings.Contains(refusal.Error(), want) {
			t.Errorf("message %q lacks %q", refusal.Error(), want)
		}
	}
	if c.State == CaseClosed || c.Closure.Reason != "" || len(c.Dispositions) != 0 {
		t.Fatal("a refused close changes nothing")
	}

	// Decided affected with no ticket: the product is named; the other guards are quiet.
	c.Owner = "alice"
	err = c.Close(closeInput(ClosureRemediationInTickets, caseAt(3),
		DispositionInput{ProductID: "p1", Code: DispositionNoActionRequired, Reason: "in the ticket"}, DispositionInput{ProductID: "p2", Code: DispositionNoActionRequired, Reason: "not confirmed"}),
		map[FindingID]FindingDecision{"f1": {Decided: true, Stance: StanceAffected}})
	if !errors.As(err, &refusal) || refusal.NoOwner || len(refusal.Undecided) != 0 || len(refusal.Unaccounted) != 0 ||
		len(refusal.NoTicket) != 1 || refusal.NoTicket[0] != "p1" {
		t.Fatalf("refusal = %+v (%v)", refusal, err)
	}
	if !strings.Contains(refusal.Error(), "1 product(s) have an affected finding and no linked ticket") {
		t.Fatalf("message = %q", refusal.Error())
	}
}

func TestCase_CloseRequestIsInvalid(t *testing.T) {
	c := twoProducts(t)
	str := func(s string) *string { return &s }
	done := WorkstreamDone
	if err := c.ChangeWorkstream("p2", WorkstreamChange{State: &done, Owner: str("erin")}, "key:k1", caseAt(1)); err != nil {
		t.Fatal(err)
	}
	ok := closeInput(ClosureAllNotAffected, caseAt(2))
	noReason, noEvidence, dupNoCase, dupSelf, notDup := ok, ok, ok, ok, ok
	noReason.Reason = "finished"
	noEvidence.Evidence = "  "
	dupNoCase.Reason = ClosureDuplicate
	dupSelf.Reason, dupSelf.DuplicateOf = ClosureDuplicate, c.ID
	notDup.DuplicateOf = "case-2"
	noActor, noTime := ok, ok
	noActor.Actor, noTime.At = "", time.Time{}
	unknownProduct := closeInput(ClosureAllNotAffected, caseAt(2), DispositionInput{ProductID: "p9", Code: DispositionNoActionRequired, Reason: "x"})
	doneProduct := closeInput(ClosureAllNotAffected, caseAt(2), DispositionInput{ProductID: "p2", Code: DispositionNoActionRequired, Reason: "x"})
	emptyReason := closeInput(ClosureAllNotAffected, caseAt(2), DispositionInput{ProductID: "p1", Code: DispositionNoActionRequired, Reason: " "})
	noCode := closeInput(ClosureAllNotAffected, caseAt(2), DispositionInput{ProductID: "p1", Reason: "x"})
	badCode := closeInput(ClosureAllNotAffected, caseAt(2), DispositionInput{ProductID: "p1", Code: "moved", Reason: "x"})
	citesNothing := closeInput(ClosureAllNotAffected, caseAt(2), DispositionInput{ProductID: "p1", Code: DispositionWorkInTickets, Reason: "x", EvidenceRefs: []string{" "}})
	cases := []struct {
		name string
		in   CaseCloseInput
		want error
	}{
		{"an unknown reason", noReason, ErrCaseInvalid},
		{"no evidence", noEvidence, ErrCaseInvalid},
		{"a duplicate of nothing", dupNoCase, ErrCaseInvalid},
		{"a duplicate of itself", dupSelf, ErrCaseInvalid},
		{"another case named without duplicate", notDup, ErrCaseInvalid},
		{"no actor", noActor, ErrCaseInvalid},
		{"no time", noTime, ErrCaseInvalid},
		{"an account for an unknown product", unknownProduct, ErrCaseNoWorkstream},
		{"an account for a workstream that is done", doneProduct, ErrCaseInvalid},
		{"an account with no reason", emptyReason, ErrCaseInvalid},
		{"an account with no code", noCode, ErrCaseInvalid},
		{"an account with a code not in the set", badCode, ErrCaseInvalid},
		{"an account whose code needs evidence and cites nothing", citesNothing, ErrCaseInvalid},
	}
	for _, tc := range cases {
		if err := c.Close(tc.in, nil); !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", tc.name, err, tc.want)
		}
		if c.State == CaseClosed {
			t.Fatalf("%s: the case closed", tc.name)
		}
	}
}

func TestCase_CloseReopenCloseAgain(t *testing.T) {
	c := twoProducts(t)
	str := func(s string) *string { return &s }
	linked := WorkstreamRemediationLinked
	if err := c.ChangeWorkstream("p1", WorkstreamChange{State: &linked, Ticket: str("T-1")}, "key:k1", caseAt(1)); err != nil {
		t.Fatal(err)
	}
	decisions := map[FindingID]FindingDecision{"f1": {Decided: true, Stance: StanceAffected}}
	in := closeInput(ClosureRemediationInTickets, caseAt(2),
		DispositionInput{ProductID: " p1 ", Code: " work_in_tickets ", Reason: " the fix is tracked in the ticket ", EvidenceRefs: []string{" T-1 ", " ", "finding:f1"}, Source: " dana "},
		DispositionInput{ProductID: "p2", Code: DispositionNoActionRequired, Reason: "the name match was not confirmed"})
	if err := c.Close(in, decisions); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if c.State != CaseClosed || c.Closure.Reason != ClosureRemediationInTickets || c.Closure.Evidence != "the tickets carry the rest" ||
		c.Closure.By != "key:k1" || !c.Closure.At.Equal(caseAt(2)) {
		t.Fatalf("closure = %+v", c.Closure)
	}
	if len(c.Dispositions) != 2 {
		t.Fatalf("dispositions = %+v", c.Dispositions)
	}
	d := c.Dispositions[0]
	if d.ProductID != "p1" || d.Version != 1 || d.Code != DispositionWorkInTickets || d.StateAtClose != WorkstreamRemediationLinked || d.Reason != "the fix is tracked in the ticket" ||
		d.Source != "dana" || strings.Join(d.EvidenceRefs, ",") != "T-1,finding:f1" || !d.Current() || d.RecordedBy != "key:k1" {
		t.Fatalf("disposition = %+v", d)
	}
	// The workstream keeps its own state: the disposition is not that state.
	if c.Workstreams[0].State != WorkstreamRemediationLinked || c.Workstreams[1].State != WorkstreamOpen {
		t.Fatal("closing does not move a workstream")
	}

	// A closed case takes no change but a correction and a reopening.
	if err := c.SetOwner("bob", "key:k1", caseAt(3)); !errors.Is(err, ErrCaseClosed) {
		t.Fatalf("SetOwner on a closed case: %v", err)
	}
	if err := c.Close(in, decisions); !errors.Is(err, ErrCaseClosed) {
		t.Fatalf("Close twice: %v", err)
	}
	if _, err := c.Observe(Observation{}, "key:k1", caseAt(3)); !errors.Is(err, ErrCaseClosed) {
		t.Fatalf("Observe on a closed case: %v", err)
	}

	// A correction is a new version; the one before it stays readable.
	if err := c.CorrectDisposition(DispositionInput{ProductID: "p2", Code: DispositionNoActionRequired, Reason: " the product is out of support "}, "key:k1", caseAt(4)); err != nil {
		t.Fatalf("CorrectDisposition: %v", err)
	}
	if len(c.Dispositions) != 3 || c.Dispositions[1].Current() || !c.Dispositions[1].SupersededAt.Equal(caseAt(4)) ||
		c.Dispositions[2].Version != 2 || c.Dispositions[2].Reason != "the product is out of support" || !c.Dispositions[2].Current() {
		t.Fatalf("dispositions = %+v", c.Dispositions)
	}
	for name, tc := range map[string]struct {
		in    DispositionInput
		actor string
		at    time.Time
		want  error
	}{
		"no actor":        {DispositionInput{ProductID: "p2", Code: DispositionNoActionRequired, Reason: "x"}, " ", caseAt(5), ErrCaseInvalid},
		"no time":         {DispositionInput{ProductID: "p2", Code: DispositionNoActionRequired, Reason: "x"}, "key:k1", time.Time{}, ErrCaseInvalid},
		"unknown product": {DispositionInput{ProductID: "p9", Code: DispositionNoActionRequired, Reason: "x"}, "key:k1", caseAt(5), ErrCaseNoWorkstream},
		"no reason":       {DispositionInput{ProductID: "p2", Code: DispositionNoActionRequired, Reason: " "}, "key:k1", caseAt(5), ErrCaseInvalid},
		"no code":         {DispositionInput{ProductID: "p2", Reason: "x"}, "key:k1", caseAt(5), ErrCaseInvalid},
		"cites nothing":   {DispositionInput{ProductID: "p2", Code: DispositionCoveredByPosition, Reason: "x"}, "key:k1", caseAt(5), ErrCaseInvalid},
	} {
		if err := c.CorrectDisposition(tc.in, tc.actor, tc.at); !errors.Is(err, tc.want) {
			t.Errorf("CorrectDisposition %s: err = %v, want %v", name, err, tc.want)
		}
	}

	// Reopening reopens the question, not the record.
	if err := c.Reopen(" ", "key:k1", caseAt(6)); !errors.Is(err, ErrCaseInvalid) {
		t.Fatalf("Reopen with no reason: %v", err)
	}
	if err := c.Reopen("x", "", caseAt(6)); !errors.Is(err, ErrCaseInvalid) {
		t.Fatalf("Reopen with no actor: %v", err)
	}
	if err := c.Reopen(" a new release carries it ", "key:k2", caseAt(6)); err != nil {
		t.Fatalf("Reopen: %v", err)
	}
	if c.State != CaseInvestigation || c.Closure != (CaseClosure{}) {
		t.Fatalf("after reopening: state %s, closure %+v", c.State, c.Closure)
	}
	for _, d := range c.Dispositions {
		if d.Current() {
			t.Fatalf("a disposition is still in force after reopening: %+v", d)
		}
	}
	if !c.Dispositions[1].SupersededAt.Equal(caseAt(4)) {
		t.Fatal("a disposition superseded before the reopening keeps its own time")
	}
	if c.Workstreams[0].State != WorkstreamRemediationLinked || c.Workstreams[1].State != WorkstreamOpen {
		t.Fatal("reopening leaves every workstream where it was")
	}
	if last := c.History[len(c.History)-1]; last.Kind != CaseEventReopened || last.Note != "a new release carries it" || last.Actor != "key:k2" {
		t.Fatalf("event = %+v", last)
	}
	if err := c.Reopen("again", "key:k2", caseAt(7)); !errors.Is(err, ErrCaseOpen) {
		t.Fatalf("Reopen an open case: %v", err)
	}
	if err := c.CorrectDisposition(DispositionInput{ProductID: "p2", Code: DispositionNoActionRequired, Reason: "x"}, "key:k1", caseAt(7)); !errors.Is(err, ErrCaseOpen) {
		t.Fatalf("CorrectDisposition on an open case: %v", err)
	}

	// The work resumes on the same workstream and finishes; the second close writes a new
	// disposition for the one that is still not done and never rewrites the first.
	done := WorkstreamDone
	if err := c.ChangeWorkstream("p1", WorkstreamChange{State: &done}, "key:k1", caseAt(8)); err != nil {
		t.Fatal(err)
	}
	again := closeInput(ClosureRemediationInTickets, caseAt(9), DispositionInput{ProductID: "p2", Code: DispositionNoActionRequired, Reason: "still not confirmed"})
	if err := c.Close(again, decisions); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if len(c.Dispositions) != 4 {
		t.Fatalf("dispositions = %+v", c.Dispositions)
	}
	last := c.Dispositions[3]
	if last.ProductID != "p2" || last.Version != 3 || !last.Current() || last.StateAtClose != WorkstreamOpen {
		t.Fatalf("disposition = %+v", last)
	}
	if c.Dispositions[0].Current() || c.Dispositions[0].Reason != "the fix is tracked in the ticket" {
		t.Fatal("the first disposition stays as history")
	}
	if err := c.CorrectDisposition(DispositionInput{ProductID: "p1", Code: DispositionNoActionRequired, Reason: "x"}, "key:k1", caseAt(10)); !errors.Is(err, ErrCaseInvalid) {
		t.Fatalf("an account for a workstream that is done: %v", err)
	}
}

func TestCase_CloseWithNoFinding(t *testing.T) {
	// A case opened on a candidate has no Finding: the reason and the evidence are the record.
	c, err := OpenCase("c", cveIssue(t), byPerson(caseT0), "alice", Observation{CandidatesRead: true,
		Seen: []SeenExposure{seenCandidate("p1", "r", "name:lib", EvidenceName)}})
	if err != nil {
		t.Fatal(err)
	}
	dup := closeInput(ClosureDuplicate, caseAt(1), DispositionInput{ProductID: "p1", Code: DispositionNoActionRequired, Reason: "handled in the other case"})
	dup.DuplicateOf = "case-9"
	if err := c.Close(dup, nil); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if c.Closure.DuplicateOf != "case-9" {
		t.Fatalf("closure = %+v", c.Closure)
	}
}

func TestCase_CloseIgnoresWhatIsNotLinked(t *testing.T) {
	// An ended exposure and a decided not-affected Finding stand in nobody's way, and the same
	// Finding on two components is asked about once.
	c, err := OpenCase("c", cveIssue(t), byPerson(caseT0), "alice", Observation{CandidatesRead: true, Seen: []SeenExposure{
		seenMatch("p1", "r1", "pkg:generic/a@1", "f1"),
		seenMatch("p1", "r1", "pkg:generic/b@1", "f1"),
		seenMatch("p1", "r2", "pkg:generic/a@1", "f2"),
	}})
	if err != nil {
		t.Fatal(err)
	}
	if got := c.LinkedFindings(); len(got) != 2 {
		t.Fatalf("linked = %v", got)
	}
	err = c.Close(closeInput(ClosureAllNotAffected, caseAt(1), DispositionInput{ProductID: "p1", Code: DispositionNoActionRequired, Reason: "x"}), nil)
	var refusal *CaseCloseRefusal
	if !errors.As(err, &refusal) || len(refusal.Undecided) != 2 {
		t.Fatalf("refusal = %+v (%v)", refusal, err)
	}
	if _, err := c.Observe(Observation{CandidatesRead: true, Seen: []SeenExposure{
		seenMatch("p1", "r1", "pkg:generic/a@1", "f1"), seenMatch("p1", "r1", "pkg:generic/b@1", "f1")}}, "key:k1", caseAt(2)); err != nil {
		t.Fatal(err)
	}
	if err := c.Close(closeInput(ClosureAllNotAffected, caseAt(3), DispositionInput{ProductID: "p1", Code: DispositionNoActionRequired, Reason: "x"}),
		map[FindingID]FindingDecision{"f1": {Decided: true, Stance: StanceNotAffected}}); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestNewTriage(t *testing.T) {
	issue := cveIssue(t)
	tr, err := NewTriage(issue, TriageUnderInvestigation, " looking ", " key:k1 ", caseT0.In(time.FixedZone("x", 3600)))
	if err != nil {
		t.Fatalf("NewTriage: %v", err)
	}
	if tr.State != TriageUnderInvestigation || tr.By != "key:k1" || tr.Note != "looking" || tr.At.Location() != time.UTC || tr.Issue != issue {
		t.Fatalf("triage = %+v", tr)
	}
	if _, err := NewTriage(CaseIssue{}, TriageTriaged, "", "key:k1", caseT0); !errors.Is(err, ErrCaseIssue) {
		t.Fatalf("no issue: %v", err)
	}
	if _, err := NewTriage(issue, "done", "", "key:k1", caseT0); !errors.Is(err, ErrCaseInvalid) {
		t.Fatalf("unknown state: %v", err)
	}
	if _, err := NewTriage(issue, TriageTriaged, "", " ", caseT0); !errors.Is(err, ErrCaseInvalid) {
		t.Fatalf("no actor: %v", err)
	}
	if _, err := NewTriage(issue, TriageTriaged, "", "key:k1", time.Time{}); !errors.Is(err, ErrCaseInvalid) {
		t.Fatalf("no time: %v", err)
	}
}

func TestCase_ProductsWithTheSameNameKeepAnOrder(t *testing.T) {
	a, b := seenCandidate("p2", "r", "name:lib", EvidenceName), seenCandidate("p1", "r", "name:lib", EvidenceName)
	a.ProductName, b.ProductName = "same", "same"
	c, err := OpenCase("c", cveIssue(t), byPerson(caseT0), "", Observation{CandidatesRead: true, Seen: []SeenExposure{a, b}})
	if err != nil {
		t.Fatal(err)
	}
	if c.Workstreams[0].ProductID != "p1" || c.Workstreams[1].ProductID != "p2" {
		t.Fatalf("order = %s %s", c.Workstreams[0].ProductID, c.Workstreams[1].ProductID)
	}
}

// EDR-PSIRT-02 step I9: an issue can hold several CVEs, and one component exposed to two of
// them is two exposures, each with its own Finding. An exposure read with no CVE is the case's
// own; the history names the CVE only when it is not the one the case was opened on, so a
// history written before I9 reads as it always did.
func TestCase_ObserveSeveralCVEs(t *testing.T) {
	own := seenMatch("p1", "rel-a", "pkg:generic/lib@1.0", "f1")
	other := seenMatch("p1", "rel-a", "pkg:generic/lib@1.0", "f2")
	other.CVE = "CVE-2026-0002"
	c, err := OpenCase("case-1", cveIssue(t), byPerson(caseT0), "", Observation{CandidatesRead: true, Seen: []SeenExposure{other, own}})
	if err != nil {
		t.Fatal(err)
	}
	ex := c.Workstreams[0].Exposures
	if len(ex) != 2 || ex[0].CVE != "CVE-2026-0001" || ex[0].FindingID != "f1" || ex[1].CVE != "CVE-2026-0002" || ex[1].FindingID != "f2" {
		t.Fatalf("exposures = %+v", ex)
	}
	var notes []string
	for _, e := range c.History {
		if e.Kind == CaseEventExposureAdded {
			notes = append(notes, e.Note)
		}
	}
	if strings.Join(notes, "|") != "rel-a pkg:generic/lib@1.0 (CVE-2026-0002)|rel-a pkg:generic/lib@1.0" {
		t.Fatalf("notes = %v", notes)
	}
	if got := c.LinkedFindings(); len(got) != 2 {
		t.Fatalf("linked = %v", got)
	}

	// The second CVE is split off the issue: its exposure ends, the other stands.
	if _, err := c.Observe(Observation{CandidatesRead: true, Seen: []SeenExposure{own}}, "system", caseAt(5)); err != nil {
		t.Fatal(err)
	}
	ex = c.Workstreams[0].Exposures
	if ex[0].InForce() != true || ex[1].InForce() {
		t.Fatalf("after the split: %+v", ex)
	}
	last := c.History[len(c.History)-1]
	if last.Kind != CaseEventExposureEnded || last.Note != "rel-a pkg:generic/lib@1.0 (CVE-2026-0002)" {
		t.Fatalf("last = %+v", last)
	}

	// A new engine match of the second CVE is new to a case that no longer holds it.
	if m, isNew := c.NewMatch(Observation{Seen: []SeenExposure{own, other}}); !isNew || m.CVE != "CVE-2026-0002" {
		t.Fatalf("new match = %+v %v", m, isNew)
	}
	if _, isNew := c.NewMatch(Observation{Seen: []SeenExposure{own}}); isNew {
		t.Fatal("the case holds its own CVE's match")
	}
}
