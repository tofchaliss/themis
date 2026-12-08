package domain

import (
	"errors"
	"strings"
	"testing"
)

// dupCase is a second open case for the same flaw under another CVE: P1 on another release, P3
// new, and an exposure P1 also holds on the survivor.
func dupCase(t *testing.T) Case {
	t.Helper()
	issue, err := CVEIssue("CVE-2026-0002")
	if err != nil {
		t.Fatal(err)
	}
	c, err := OpenCase("case-2", issue, byPerson(caseT0), "bob", Observation{CandidatesRead: true, Seen: []SeenExposure{
		seenMatch("p1", "rel-c", "pkg:generic/lib@1.1", "f2"),
		seenCandidate("p3", "rel-d", "name:lib", EvidenceName),
		seenCandidate("p3", "rel-e", "name:lib", EvidenceName),
	}})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// EDR-PSIRT-02 D14 rules 1 to 4.
func TestCase_LinkFrom(t *testing.T) {
	s := twoProducts(t)
	d := dupCase(t)
	// One exposure of the duplicate ends before the consolidation: it is not linked.
	if _, err := d.Observe(Observation{CandidatesRead: true, Seen: []SeenExposure{
		seenMatch("p1", "rel-c", "pkg:generic/lib@1.1", "f2"), seenCandidate("p3", "rel-d", "name:lib", EvidenceName),
	}}, "system", caseAt(1)); err != nil {
		t.Fatal(err)
	}
	if err := s.LinkFrom(d, " same flaw ", "key:k1", caseAt(2)); err != nil {
		t.Fatal(err)
	}
	// Rule 1: P1 keeps its one workstream; P3 arrives with one, unowned.
	if len(s.Workstreams) != 3 {
		t.Fatalf("workstreams = %+v", s.Workstreams)
	}
	p1, p3 := s.workstream("p1"), s.workstream("p3")
	if p3 == nil || p3.Owner != "" || p3.State != WorkstreamOpen || len(p3.Exposures) != 1 {
		t.Fatalf("p3 = %+v", p3)
	}
	// Rule 2 and 4: the release of P1 the survivor lacked is linked under its own workstream,
	// naming the case it came from; the survivor's own is not.
	if len(p1.Exposures) != 2 || p1.Exposures[0].LinkedFrom != "" || p1.Exposures[1].LinkedFrom != "case-2" ||
		p1.Exposures[1].ReleaseID != "rel-c" || p1.Exposures[1].FindingID != "f2" || !p1.Exposures[1].AddedAt.Equal(caseAt(2)) {
		t.Fatalf("p1 = %+v", p1.Exposures)
	}
	if n := countKind(s, CaseEventExposureLinked); n != 2 || s.History[len(s.History)-1].Kind != CaseEventConsolidated ||
		s.History[len(s.History)-1].To != "case-2" || s.History[len(s.History)-1].Note != "same flaw" {
		t.Fatalf("history = %+v", s.History)
	}
	// Rule 3: the duplicate is left as it is.
	if len(d.Workstreams) != 2 || d.State != CaseIntake {
		t.Fatalf("duplicate = %+v", d)
	}
	// Linking again covers everything: nothing new, one more consolidated entry.
	before := countKind(s, CaseEventExposureLinked)
	if err := s.LinkFrom(d, "again", "key:k1", caseAt(3)); err != nil || countKind(s, CaseEventExposureLinked) != before {
		t.Fatalf("again: %v, %d", err, countKind(s, CaseEventExposureLinked))
	}
}

func TestCase_LinkFromRevivesAnEndedExposure(t *testing.T) {
	s := twoProducts(t)
	// The survivor's candidate on P2 ends; the duplicate holds the same one.
	if _, err := s.Observe(Observation{CandidatesRead: true, Seen: []SeenExposure{seenMatch("p1", "rel-a", "pkg:generic/lib@1.0", "f1")}}, "system", caseAt(1)); err != nil {
		t.Fatal(err)
	}
	d, err := OpenCase("case-2", s.Issue, byPerson(caseT0), "", Observation{CandidatesRead: true, Seen: []SeenExposure{
		seenCandidate("p2", "rel-b", "name:lib", EvidenceName)}})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.LinkFrom(d, "same flaw", "key:k1", caseAt(2)); err != nil {
		t.Fatal(err)
	}
	p2 := s.workstream("p2")
	if len(p2.Exposures) != 1 || !p2.Exposures[0].InForce() || p2.Exposures[0].LinkedFrom != "case-2" || !p2.Exposures[0].AddedAt.Equal(caseT0) {
		t.Fatalf("p2 = %+v", p2.Exposures)
	}
}

func TestCase_LinkFromRefusals(t *testing.T) {
	s := twoProducts(t)
	d := dupCase(t)
	closed := dupCase(t)
	closed.State = CaseClosed
	for name, tc := range map[string]struct {
		dup    Case
		reason string
		actor  string
	}{
		"itself":    {s, "r", "key:k1"},
		"no id":     {Case{}, "r", "key:k1"},
		"closed":    {closed, "r", "key:k1"},
		"no reason": {d, " ", "key:k1"},
		"no actor":  {d, "r", " "},
	} {
		if err := s.LinkFrom(tc.dup, tc.reason, tc.actor, caseAt(1)); !errors.Is(err, ErrCaseInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	s.State = CaseClosed
	if err := s.LinkFrom(d, "r", "key:k1", caseAt(1)); !errors.Is(err, ErrCaseClosed) {
		t.Errorf("closed survivor: %v", err)
	}
}

func TestCase_CloseConsolidated(t *testing.T) {
	d := dupCase(t)
	for name, tc := range map[string]struct {
		survivor CaseID
		reason   string
	}{
		"no survivor": {"", "r"},
		"itself":      {"case-2", "r"},
		"no reason":   {"case-1", " "},
	} {
		if err := d.CloseConsolidated(tc.survivor, tc.reason, "key:k1", caseAt(1)); !errors.Is(err, ErrCaseInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := d.CloseConsolidated("case-1", "x", "", caseAt(1)); !errors.Is(err, ErrCaseInvalid) {
		t.Errorf("no actor: %v", err)
	}
	// No owner, no decision on f2, workstreams not done: the guard does not apply.
	d.Owner = ""
	if err := d.CloseConsolidated("case-1", " same flaw ", "key:k1", caseAt(2)); err != nil {
		t.Fatal(err)
	}
	if d.State != CaseClosed || d.Closure.Reason != ClosureDuplicate || d.Closure.DuplicateOf != "case-1" || d.Closure.Evidence != "same flaw" ||
		len(d.Dispositions) != 0 || !strings.Contains(d.History[len(d.History)-1].Note, "consolidated into case case-1") {
		t.Fatalf("closed = %+v", d)
	}
	if err := d.CloseConsolidated("case-1", "x", "key:k1", caseAt(3)); !errors.Is(err, ErrCaseClosed) {
		t.Errorf("twice: %v", err)
	}
}

func TestCase_Unlink(t *testing.T) {
	s := twoProducts(t)
	d := dupCase(t)
	if err := s.LinkFrom(d, "same flaw", "key:k1", caseAt(1)); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		dup           CaseID
		reason, actor string
	}{
		"no duplicate": {"", "r", "key:k1"},
		"no reason":    {"case-2", " ", "key:k1"},
		"no actor":     {"case-2", "r", " "},
	} {
		if err := s.Unlink(tc.dup, tc.reason, tc.actor, caseAt(2)); !errors.Is(err, ErrCaseInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// It is recorded on a closed survivor too.
	s.State = CaseClosed
	if err := s.Unlink("case-2", "the merge was split", "key:k1", caseAt(2)); err != nil {
		t.Fatal(err)
	}
	for _, w := range s.Workstreams {
		for _, e := range w.Exposures {
			if e.LinkedFrom == "case-2" && e.InForce() {
				t.Errorf("still linked: %+v", e)
			}
			if e.LinkedFrom == "" && !e.InForce() {
				t.Errorf("own exposure ended: %+v", e)
			}
		}
	}
	if s.workstream("p3") == nil || s.History[len(s.History)-1].Kind != CaseEventConsolidationUndone || countKind(s, CaseEventExposureEnded) != 3 {
		t.Fatalf("history = %v", kinds(s))
	}
}

func TestLinkNote(t *testing.T) {
	if got := linkNote(Exposure{ReleaseID: "r", ComponentKey: "k"}); got != "r k" {
		t.Errorf("no cve = %q", got)
	}
	if got := linkNote(Exposure{Ref: "x.1", Report: "x", ReleaseID: "r"}); !strings.HasPrefix(got, "x.1 r") {
		t.Errorf("report = %q", got)
	}
}
