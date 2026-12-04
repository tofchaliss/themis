package domain

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestCaseRule_Acts(t *testing.T) {
	cases := []struct {
		rule CaseRule
		want bool
	}{
		{CaseRule{}, false},
		{CaseRule{OnSeverity: true, OnKnownExploited: true}, false}, // triggers named, switch off
		{CaseRule{Enabled: true}, false},
		{CaseRule{Enabled: true, OnSeverity: true}, true},
		{CaseRule{Enabled: true, OnKnownExploited: true}, true},
	}
	for _, c := range cases {
		if got := c.rule.Acts(); got != c.want {
			t.Errorf("%+v Acts = %v, want %v", c.rule, got, c.want)
		}
	}
}

func TestNewCaseRuleVersion(t *testing.T) {
	v, err := NewCaseRuleVersion(CaseRule{Enabled: true, OnKnownExploited: true}, " key:k1 ", " start with known exploited ", caseT0.In(time.FixedZone("x", 3600)))
	if err != nil {
		t.Fatalf("NewCaseRuleVersion: %v", err)
	}
	if v.SetBy != "key:k1" || v.Note != "start with known exploited" || v.SetAt.Location() != time.UTC || !v.SetAt.Equal(caseT0) {
		t.Fatalf("version = %+v", v)
	}
	v.Version = 3
	if v.Name() != "case-rule v3" {
		t.Fatalf("Name = %q", v.Name())
	}
	// Switching it off needs no trigger.
	if _, err := NewCaseRuleVersion(CaseRule{}, "key:k1", "", caseT0); err != nil {
		t.Fatalf("off: %v", err)
	}
	for name, mk := range map[string]func() (CaseRuleVersion, error){
		"no actor":              func() (CaseRuleVersion, error) { return NewCaseRuleVersion(CaseRule{}, " ", "", caseT0) },
		"no time":               func() (CaseRuleVersion, error) { return NewCaseRuleVersion(CaseRule{}, "key:k1", "", time.Time{}) },
		"on with nothing named": func() (CaseRuleVersion, error) { return NewCaseRuleVersion(CaseRule{Enabled: true}, "key:k1", "", caseT0) },
	} {
		if _, err := mk(); !errors.Is(err, ErrCaseInvalid) {
			t.Errorf("%s: %v, want ErrCaseInvalid", name, err)
		}
	}
}

func TestCaseSignal_Describe(t *testing.T) {
	for kind, want := range map[string]string{
		CaseSignalMatch: "new match", CaseSignalKnownExploited: "known exploited", CaseSignalSeverity: "severity",
	} {
		if got := (CaseSignal{Kind: kind}).Describe(); got != want {
			t.Errorf("Describe(%s) = %q, want %q", kind, got, want)
		}
	}
}

func openComponent(code string) MatchedComponent {
	return MatchedComponent{PURL: "pkg:generic/lib@1.0", Name: "lib", VerdictState: "open", VerdictReasonCode: code}
}

func TestCaseRuleFinding_Confirmed(t *testing.T) {
	cases := []struct {
		name string
		f    CaseRuleFinding
		want bool
	}{
		{"the engine said affected", CaseRuleFinding{Components: []MatchedComponent{openComponent("in_range")}}, true},
		{"no recorded answer counts", CaseRuleFinding{Components: []MatchedComponent{openComponent("")}}, true},
		{"cannot tell is not confirmed", CaseRuleFinding{Components: []MatchedComponent{openComponent("no_range")}}, false},
		{"a cleared component", CaseRuleFinding{Components: []MatchedComponent{{PURL: "p", VerdictState: "cleared_vendor_fix"}}}, false},
		{"a scope-only component", CaseRuleFinding{Components: []MatchedComponent{{PURL: "p", VerdictState: "open", ClaimClass: ClaimScope}}}, false},
		{"one confirmed among others", CaseRuleFinding{Components: []MatchedComponent{openComponent("no_range"), openComponent("in_range")}}, true},
		{"no component", CaseRuleFinding{}, false},
		{"a resolved finding", CaseRuleFinding{Stage: StageResolved, Components: []MatchedComponent{openComponent("in_range")}}, false},
		{"an archived finding", CaseRuleFinding{Stage: StageArchived, Components: []MatchedComponent{openComponent("in_range")}}, false},
	}
	for _, c := range cases {
		if got := c.f.Confirmed(); got != c.want {
			t.Errorf("%s: Confirmed = %v, want %v", c.name, got, c.want)
		}
	}
	if got := (CaseRuleFinding{BaseScore: SeverityHighFloor}).Severity(); got != SLABucketHigh {
		t.Errorf("Severity = %q", got)
	}
}

func ruleFinding(id FindingID, score int, exploited bool) CaseRuleFinding {
	return CaseRuleFinding{FindingID: id, ReleaseID: "rel-" + string(id), BaseScore: score, KnownExploited: exploited,
		Components: []MatchedComponent{openComponent("in_range")}}
}

func TestJudgeCaseRule(t *testing.T) {
	both := CaseRule{Enabled: true, OnSeverity: true, OnKnownExploited: true}
	high, low := SeverityHighFloor+5, SeverityHighFloor-30
	unconfirmed := CaseRuleFinding{FindingID: "f9", BaseScore: 99, KnownExploited: true, Components: []MatchedComponent{openComponent("no_range")}}
	ownerSet := ruleFinding("f3", high, false)
	ownerSet.OwnerSet = true

	cases := []struct {
		name     string
		rule     CaseRule
		sig      CaseSignal
		findings []CaseRuleFinding
		trigger  string // "" = no case
		finding  FindingID
		say      string // part of the reason, or of where it was read from
	}{
		{"the rule is off", CaseRule{OnSeverity: true}, CaseSignal{Kind: CaseSignalMatch, FindingID: "f1"},
			[]CaseRuleFinding{ruleFinding("f1", high, true)}, "", "", "the case rule is off"},
		{"nothing the engine confirmed", both, CaseSignal{Kind: CaseSignalKnownExploited, From: "false", To: "true"},
			[]CaseRuleFinding{unconfirmed}, "", "", "no match the engine confirmed"},
		{"no finding at all", both, CaseSignal{Kind: CaseSignalSeverity, From: "medium", To: "high"}, nil, "", "", "no match the engine confirmed"},

		{"it became known exploited", both, CaseSignal{Kind: CaseSignalKnownExploited, From: "false", To: "true"},
			[]CaseRuleFinding{ruleFinding("f2", low, true), ruleFinding("f1", low, true)}, TriggerKnownExploited, "f1", "exploit signals"},
		{"known exploited, trigger off", CaseRule{Enabled: true, OnSeverity: true}, CaseSignal{Kind: CaseSignalKnownExploited, From: "false", To: "true"},
			[]CaseRuleFinding{ruleFinding("f1", low, true)}, "", "", "known-exploited trigger is off"},
		{"it left the known-exploited list", both, CaseSignal{Kind: CaseSignalKnownExploited, From: "true", To: "false"},
			[]CaseRuleFinding{ruleFinding("f1", low, true)}, "", "", "did not become known exploited"},
		{"said again, no change", both, CaseSignal{Kind: CaseSignalKnownExploited, From: "true", To: "true"},
			[]CaseRuleFinding{ruleFinding("f1", low, true)}, "", "", "did not become known exploited"},
		{"the flag is gone by the time it is read", both, CaseSignal{Kind: CaseSignalKnownExploited, From: "false", To: "true"},
			[]CaseRuleFinding{ruleFinding("f1", low, false)}, "", "", "not known exploited now"},

		{"the severity rose to High", both, CaseSignal{Kind: CaseSignalSeverity, From: SLABucketMedium, To: SLABucketHigh},
			[]CaseRuleFinding{ruleFinding("f1", low, false), ruleFinding("f2", high, false)}, TriggerSeverity, "f2", "the original score of finding f2"},
		{"the severity a person set is the one read", both, CaseSignal{Kind: CaseSignalSeverity, From: "", To: SLABucketCritical},
			[]CaseRuleFinding{ownerSet}, TriggerSeverity, "f3", "the owner-set severity of finding f3"},
		{"severity, trigger off", CaseRule{Enabled: true, OnKnownExploited: true}, CaseSignal{Kind: CaseSignalSeverity, From: SLABucketMedium, To: SLABucketHigh},
			[]CaseRuleFinding{ruleFinding("f1", high, false)}, "", "", "severity trigger is off"},
		{"from High to Critical is not a rise into the band", both, CaseSignal{Kind: CaseSignalSeverity, From: SLABucketHigh, To: SLABucketCritical},
			[]CaseRuleFinding{ruleFinding("f1", high, false)}, "", "", "did not rise"},
		{"the severity fell", both, CaseSignal{Kind: CaseSignalSeverity, From: SLABucketHigh, To: SLABucketMedium},
			[]CaseRuleFinding{ruleFinding("f1", high, false)}, "", "", "did not rise"},
		{"the source rose, a person holds it lower", both, CaseSignal{Kind: CaseSignalSeverity, From: SLABucketMedium, To: SLABucketHigh},
			[]CaseRuleFinding{ruleFinding("f1", low, false)}, "", "", "no confirmed match reads High or Critical now"},

		{"a new match of a known exploited CVE", both, CaseSignal{Kind: CaseSignalMatch, FindingID: "f2"},
			[]CaseRuleFinding{ruleFinding("f1", low, true), ruleFinding("f2", low, false)}, TriggerKnownExploited, "f2", "exploit signals"},
		{"a new match that reads High", both, CaseSignal{Kind: CaseSignalMatch, FindingID: "f2"},
			[]CaseRuleFinding{ruleFinding("f1", low, false), ruleFinding("f2", high, false)}, TriggerSeverity, "f2", "the original score of finding f2"},
		{"a new match, only the severity trigger, known exploited", CaseRule{Enabled: true, OnSeverity: true}, CaseSignal{Kind: CaseSignalMatch, FindingID: "f1"},
			[]CaseRuleFinding{ruleFinding("f1", low, true)}, "", "", "no trigger holds"},
		{"a new match, another finding reads High", both, CaseSignal{Kind: CaseSignalMatch, FindingID: "f1"},
			[]CaseRuleFinding{ruleFinding("f1", low, false), ruleFinding("f2", high, false)}, "", "", "no trigger holds"},
		{"a new match the engine cannot tell about", both, CaseSignal{Kind: CaseSignalMatch, FindingID: "f9"},
			[]CaseRuleFinding{unconfirmed, ruleFinding("f1", high, true)}, "", "", "no match the engine confirmed"},

		{"a kind the rule does not read", both, CaseSignal{Kind: "other"},
			[]CaseRuleFinding{ruleFinding("f1", high, true)}, "", "", "not a signal the rule reads"},
	}
	for _, c := range cases {
		got := JudgeCaseRule(c.rule, c.sig, c.findings)
		if c.trigger == "" {
			if got.Open || !strings.Contains(got.Reason, c.say) {
				t.Errorf("%s: %+v, want no case because %q", c.name, got, c.say)
			}
			continue
		}
		if !got.Open || got.Trigger != c.trigger || got.FindingID != c.finding || got.Value == "" || !strings.Contains(got.ReadFrom, c.say) {
			t.Errorf("%s: %+v, want trigger %s on %s read from %q", c.name, got, c.trigger, c.finding, c.say)
		}
	}
}

func TestCase_NoteSignal(t *testing.T) {
	c := twoProducts(t)
	before := len(c.History)
	sig := CaseSignal{Kind: CaseSignalSeverity, From: SLABucketHigh, To: SLABucketMedium}
	if err := c.NoteSignal(sig, " system:psirt-case ", caseAt(5)); err != nil {
		t.Fatalf("NoteSignal: %v", err)
	}
	last := c.History[len(c.History)-1]
	if len(c.History) != before+1 || last.Kind != CaseEventSignal || last.From != SLABucketHigh || last.To != SLABucketMedium ||
		last.Note != "severity" || last.Actor != "system:psirt-case" || c.State != CaseIntake {
		t.Fatalf("history = %+v, state %s", last, c.State)
	}
	// A closed case is shown the change too, and stays closed.
	c.State = CaseClosed
	if err := c.NoteSignal(CaseSignal{Kind: CaseSignalKnownExploited, From: "false", To: "true"}, "system:psirt-case", caseAt(6)); err != nil {
		t.Fatalf("NoteSignal on a closed case: %v", err)
	}
	if c.State != CaseClosed || c.History[len(c.History)-1].Note != "known exploited" {
		t.Fatalf("closed case after a signal: state %s, last %+v", c.State, c.History[len(c.History)-1])
	}
	if err := c.NoteSignal(sig, "", caseAt(7)); !errors.Is(err, ErrCaseInvalid) {
		t.Fatalf("no actor: %v", err)
	}
	if err := c.NoteSignal(sig, "x", time.Time{}); !errors.Is(err, ErrCaseInvalid) {
		t.Fatalf("no time: %v", err)
	}
}

func TestCase_NewMatch(t *testing.T) {
	c := twoProducts(t) // p1 holds a match on rel-a, p2 a candidate on rel-b
	held := seenMatch("p1", "rel-a", "pkg:generic/lib@1.0", "f1")
	if _, isNew := c.NewMatch(Observation{Seen: []SeenExposure{held, seenCandidate("p3", "rel-z", "name:lib", EvidenceName)}}); isNew {
		t.Fatal("a held match and a new candidate are not a new match")
	}
	// Another release of a product the case knows.
	other := seenMatch("p1", "rel-c", "pkg:generic/lib@1.0", "f2")
	if got, isNew := c.NewMatch(Observation{Seen: []SeenExposure{held, other}}); !isNew || got.ReleaseID != "rel-c" {
		t.Fatalf("a new release: %+v %v", got, isNew)
	}
	// A product the case does not know.
	if got, isNew := c.NewMatch(Observation{Seen: []SeenExposure{seenMatch("p9", "rel-n", "pkg:generic/lib@1.0", "f3")}}); !isNew || got.ProductID != "p9" {
		t.Fatalf("a new product: %+v %v", got, isNew)
	}
	// A candidate the engine has since confirmed is a new match: the case held it as a candidate
	// only under another key.
	if _, isNew := c.NewMatch(Observation{Seen: []SeenExposure{seenMatch("p2", "rel-b", "pkg:generic/lib@2.0", "f4")}}); !isNew {
		t.Fatal("a match on a component the case holds no exposure for is new")
	}
	// A match that cannot be placed is not an exposure.
	unplaced := seenMatch("", "rel-q", "pkg:generic/lib@1.0", "f5")
	if _, isNew := c.NewMatch(Observation{Seen: []SeenExposure{unplaced}}); isNew {
		t.Fatal("an unplaced match is not a new exposure")
	}
	// An exposure that ended is not held: the same match is new again.
	if _, err := c.Observe(Observation{CandidatesRead: true}, "key:k1", caseAt(3)); err != nil {
		t.Fatalf("Observe: %v", err)
	}
	if _, isNew := c.NewMatch(Observation{Seen: []SeenExposure{held}}); !isNew {
		t.Fatal("a match whose exposure ended is new again")
	}
}
