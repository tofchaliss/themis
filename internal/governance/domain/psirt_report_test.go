package domain

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func filed(named func(r *Report)) Report {
	r := Report{ID: "r1", Title: "lib crashes on bad input", Body: "the customer says lib crashes", Reporter: "customer A",
		FiledBy: "key:k1", FiledAt: caseT0}
	if named != nil {
		named(&r)
	}
	return r
}

func TestNewReport(t *testing.T) {
	ok, err := NewReport(Report{ID: " r1 ", Title: " t ", Body: " b ", NamedComponent: " lib ", FiledBy: " key:k1 ",
		FiledAt: caseT0.In(time.FixedZone("x", 3600)), ReceivedAt: caseT0.In(time.FixedZone("x", 3600))})
	if err != nil || ok.ID != "r1" || ok.Title != "t" || ok.NamedComponent != "lib" || ok.FiledBy != "key:k1" ||
		ok.FiledAt.Location() != time.UTC || ok.ReceivedAt.Location() != time.UTC {
		t.Fatalf("NewReport = %+v, %v", ok, err)
	}
	if r, err := NewReport(filed(nil)); err != nil || !r.ReceivedAt.IsZero() {
		t.Errorf("no received time: %+v %v", r, err)
	}
	for name, r := range map[string]Report{
		"no id":    filed(func(r *Report) { r.ID = " " }),
		"no title": filed(func(r *Report) { r.Title = "" }),
		"no body":  filed(func(r *Report) { r.Body = "" }),
		"no filer": filed(func(r *Report) { r.FiledBy = "" }),
		"no time":  filed(func(r *Report) { r.FiledAt = time.Time{} }),
	} {
		if _, err := NewReport(r); !errors.Is(err, ErrReportInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// D15's combination matrix: every combination is placed, and none is rejected.
func TestPlaceReport(t *testing.T) {
	known := ReleaseOwner{Found: true, ProductID: "p1", ProductName: "first"}
	cases := []struct {
		name  string
		r     Report
		owner ReleaseOwner
		want  ReportPlacement
	}{
		{"product only", filed(func(r *Report) { r.NamedProduct = "p1" }), ReleaseOwner{},
			ReportPlacement{ProductID: "p1", ProductName: "named"}},
		{"product, release, component", filed(func(r *Report) { r.NamedProduct, r.NamedRelease, r.NamedComponent = "p1", "rel-a", "lib" }), known,
			ReportPlacement{ProductID: "p1", ProductName: "first", ReleaseID: "rel-a", Component: "lib"}},
		{"release only, resolved", filed(func(r *Report) { r.NamedRelease = "rel-a" }), known,
			ReportPlacement{ProductID: "p1", ProductName: "first", ReleaseID: "rel-a"}},
		{"release only, not resolved", filed(func(r *Report) { r.NamedRelease = "rel-x" }), ReleaseOwner{},
			ReportPlacement{Unplaced: []string{"release rel-x (not known to the Registry)"}}},
		{"product and release, no component", filed(func(r *Report) { r.NamedProduct, r.NamedRelease = "p1", "rel-a" }), known,
			ReportPlacement{ProductID: "p1", ProductName: "first", ReleaseID: "rel-a"}},
		{"component only", filed(func(r *Report) { r.NamedComponent = "lib" }), ReleaseOwner{},
			ReportPlacement{Unplaced: []string{"component lib (no release named)"}}},
		{"none", filed(nil), ReleaseOwner{}, ReportPlacement{}},
		{"product and component", filed(func(r *Report) { r.NamedProduct, r.NamedComponent = "p1", "lib" }), ReleaseOwner{},
			ReportPlacement{ProductID: "p1", ProductName: "named", Unplaced: []string{"component lib (no release named)"}}},
		{"product and an unknown release", filed(func(r *Report) { r.NamedProduct, r.NamedRelease = "p1", "rel-x" }), ReleaseOwner{},
			ReportPlacement{ProductID: "p1", ProductName: "named", Unplaced: []string{"release rel-x (not known to the Registry)"}}},
		{"a release of another product", filed(func(r *Report) { r.NamedProduct, r.NamedRelease = "p9", "rel-a" }), known,
			ReportPlacement{ProductID: "p1", ProductName: "first", ReleaseID: "rel-a", Unplaced: []string{"product p9 (the release belongs to p1)"}}},
	}
	for _, tc := range cases {
		got := PlaceReport(tc.r, tc.owner, "named")
		if got.ProductID != tc.want.ProductID || got.ProductName != tc.want.ProductName || got.ReleaseID != tc.want.ReleaseID ||
			got.Component != tc.want.Component || strings.Join(got.Unplaced, "|") != strings.Join(tc.want.Unplaced, "|") {
			t.Errorf("%s: %+v, want %+v", tc.name, got, tc.want)
		}
	}
}

func reportCase(t *testing.T) Case {
	t.Helper()
	issue, err := ReportIssue(" r1 ")
	if err != nil {
		t.Fatal(err)
	}
	o := byPerson(caseT0)
	o.Note = "lib crashes on bad input"
	c, err := OpenCase("case-r", issue, o, "", Observation{})
	if err != nil {
		t.Fatalf("OpenCase on a report: %v", err)
	}
	return c
}

func TestOpenCase_OnReport(t *testing.T) {
	c := reportCase(t)
	if c.Opening.On != OpenedOnReport || c.Issue.Kind != IssueKindReport || c.FoundingCVE() != "" {
		t.Fatalf("case = %+v", c)
	}
	if twoProducts(t).FoundingCVE() != "CVE-2026-0001" {
		t.Error("a CVE case reads its CVE")
	}
	issue, _ := ReportIssue("r1")
	if _, err := OpenCase("c", issue, byPerson(caseT0), "", Observation{}); !errors.Is(err, ErrCaseInvalid) {
		t.Errorf("no note: %v", err)
	}
	rule := CaseOpening{How: OpenedByRule, By: "rule", At: caseT0, Rule: "r", Trigger: TriggerSeverity, Note: "n"}
	if _, err := OpenCase("c", issue, rule, "", Observation{Seen: []SeenExposure{seenMatch("p1", "rel-a", "pkg:x", "f1")}}); !errors.Is(err, ErrCaseInvalid) {
		t.Errorf("a rule on a report: %v", err)
	}
	if _, err := ReportIssue(" "); !errors.Is(err, ErrCaseInvalid) {
		t.Errorf("no report id: %v", err)
	}
}

func exposureOf(t *testing.T, c Case, ref string) Exposure {
	t.Helper()
	w, i := c.exposureByRef(ref)
	if w == nil {
		t.Fatalf("no exposure %s in %+v", ref, c.Workstreams)
	}
	return w.Exposures[i]
}

func TestAttachReport(t *testing.T) {
	c := reportCase(t)
	r := filed(nil)
	full := ReportPlacement{ProductID: "p1", ProductName: "first", ReleaseID: "rel-a", Component: "lib"}
	if err := c.AttachReport(r, full, "key:k1", caseAt(1)); err != nil {
		t.Fatal(err)
	}
	e := exposureOf(t, c, "r1.1")
	if e.Evidence != EvidenceReport || e.VersionStatus != VersionUnknown || e.FindingID != "" || e.ComponentKey != "name:lib" ||
		e.Report != "r1" || !e.InForce() || len(c.Workstreams) != 1 || c.Workstreams[0].State != WorkstreamOpen {
		t.Fatalf("exposure = %+v", e)
	}
	// The same release and component again adds nothing; the report is still named.
	if err := c.AttachReport(filed(func(r *Report) { r.ID = "r2" }), full, "key:k1", caseAt(2)); err != nil {
		t.Fatal(err)
	}
	if n := len(c.Workstreams[0].Exposures); n != 1 || !strings.HasSuffix(c.History[len(c.History)-1].Note, "(already covered)") {
		t.Fatalf("a covered release: %d exposures, %+v", n, c.History[len(c.History)-1])
	}
	// A purl, an incomplete exposure, a product only, and nothing.
	if err := c.AttachReport(r, ReportPlacement{ProductID: "p1", ReleaseID: "rel-b", Component: "pkg:generic/x@1"}, "key:k1", caseAt(3)); err != nil {
		t.Fatal(err)
	}
	if e := exposureOf(t, c, "r1.2"); e.ComponentPURL != "pkg:generic/x@1" || e.ComponentKey != "pkg:generic/x@1" {
		t.Errorf("purl = %+v", e)
	}
	if err := c.AttachReport(r, ReportPlacement{ProductID: "p1", ReleaseID: "rel-c"}, "key:k1", caseAt(4)); err != nil {
		t.Fatal(err)
	}
	if e := exposureOf(t, c, "r1.3"); e.ComponentKey != "" || reportNote(e) != "r1.3 rel-c (component awaiting investigation)" {
		t.Errorf("incomplete = %+v", e)
	}
	if err := c.AttachReport(r, ReportPlacement{ProductID: "p2", ProductName: "second"}, "key:k1", caseAt(5)); err != nil {
		t.Fatal(err)
	}
	if len(c.Workstreams) != 2 || len(c.Workstreams[1].Exposures) != 0 {
		t.Fatalf("product only = %+v", c.Workstreams)
	}
	if err := c.AttachReport(r, ReportPlacement{}, "key:k1", caseAt(6)); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(c.History[len(c.History)-1].Note, "(names no product; held on the case only)") {
		t.Errorf("nothing placed = %+v", c.History[len(c.History)-1])
	}
	if n := countKind(c, CaseEventReportAttached); n != 6 {
		t.Errorf("attached entries = %d", n)
	}
	// A read of the sources never ends a report exposure.
	if _, err := c.Observe(Observation{CandidatesRead: true}, "system", caseAt(7)); err != nil {
		t.Fatal(err)
	}
	if !exposureOf(t, c, "r1.1").InForce() {
		t.Error("a read ended a report exposure")
	}
	// A closed case takes no report until reopened.
	closed := c
	closed.State = CaseClosed
	if err := closed.AttachReport(r, full, "key:k1", caseAt(8)); !errors.Is(err, ErrCaseClosed) {
		t.Errorf("closed: %v", err)
	}
}

// The engine confirms a report: same release, same component by key or by name. The report
// stays as how it was found; the engine's own exposure is kept beside it.
func TestReport_ConfirmedByTheEngine(t *testing.T) {
	c := reportCase(t)
	r := filed(nil)
	_ = c.AttachReport(r, ReportPlacement{ProductID: "p1", ReleaseID: "rel-a", Component: "lib"}, "key:k1", caseAt(1))
	_ = c.AttachReport(r, ReportPlacement{ProductID: "p1", ReleaseID: "rel-b"}, "key:k1", caseAt(1))
	if _, err := c.Observe(Observation{CandidatesRead: true, Seen: []SeenExposure{
		seenCandidate("p1", "rel-a", "name:lib", EvidenceName), // a candidate confirms nothing
		seenMatch("p1", "rel-b", "pkg:generic/lib@1.0", "f2"),  // an incomplete exposure is not confirmed
	}}, "system", caseAt(2)); err != nil {
		t.Fatal(err)
	}
	if e := exposureOf(t, c, "r1.1"); e.Outcome != OutcomeOpen {
		t.Fatalf("a candidate confirmed a report: %+v", e)
	}
	if _, err := c.Observe(Observation{CandidatesRead: true, Seen: []SeenExposure{
		seenMatch("p1", "rel-a", "pkg:generic/lib@1.0", "f1"),
	}}, "system", caseAt(3)); err != nil {
		t.Fatal(err)
	}
	e := exposureOf(t, c, "r1.1")
	if e.Outcome != OutcomeConfirmed || e.Evidence != EvidenceReport || e.FindingID != "f1" || e.VersionStatus != VersionAffected ||
		e.OutcomeBy != "system" || !e.InForce() {
		t.Fatalf("confirmed = %+v", e)
	}
	if n := len(c.Workstreams[0].Exposures); n != 5 {
		t.Errorf("exposures = %d, want the two reports, the ended candidate and the two engine matches", n)
	}
	if exposureOf(t, c, "r1.2").Outcome != OutcomeOpen {
		t.Error("an incomplete exposure stays open")
	}
}

func outcome(ref string, o ReportOutcome, mod func(in *ReportOutcomeInput)) ReportOutcomeInput {
	in := ReportOutcomeInput{Ref: ref, Outcome: o, Reason: "investigated", Actor: "key:k2", At: caseAt(10)}
	if mod != nil {
		mod(&in)
	}
	return in
}

func TestRecordReportOutcome(t *testing.T) {
	c := reportCase(t)
	r := filed(nil)
	_ = c.AttachReport(r, ReportPlacement{ProductID: "p1", ProductName: "first", ReleaseID: "rel-a"}, "key:k1", caseAt(1))
	_ = c.AttachReport(r, ReportPlacement{ProductID: "p1", ReleaseID: "rel-b", Component: "lib"}, "key:k1", caseAt(1))
	_ = c.AttachReport(r, ReportPlacement{ProductID: "p1", ReleaseID: "rel-c", Component: "lib"}, "key:k1", caseAt(1))
	_ = c.AttachReport(r, ReportPlacement{ProductID: "p1", ReleaseID: "rel-d", Component: "lib"}, "key:k1", caseAt(1))

	for name, in := range map[string]ReportOutcomeInput{
		"no reason":                   outcome("r1.1", OutcomeDisproved, func(in *ReportOutcomeInput) { in.Reason = " " }),
		"unknown ref":                 outcome("r9.9", OutcomeDisproved, nil),
		"no ref":                      outcome("", OutcomeDisproved, nil),
		"bad outcome":                 outcome("r1.1", OutcomeConfirmed, nil),
		"disproved with a release":    outcome("r1.1", OutcomeDisproved, func(in *ReportOutcomeInput) { in.ReleaseID = "rel-a" }),
		"complete a full exposure":    outcome("r1.2", OutcomeCompleted, func(in *ReportOutcomeInput) { in.Component, in.IdentitySource = "x", "sbom" }),
		"complete with no source":     outcome("r1.1", OutcomeCompleted, func(in *ReportOutcomeInput) { in.Component = "lib" }),
		"complete onto other release": outcome("r1.1", OutcomeCompleted, func(in *ReportOutcomeInput) { in.Component, in.IdentitySource, in.ReleaseID = "lib", "sbom", "rel-z" }),
		"correct to a bare component": outcome("r1.2", OutcomeCorrected, func(in *ReportOutcomeInput) { in.Component = "x" }),
		"correct with no source":      outcome("r1.2", OutcomeCorrected, func(in *ReportOutcomeInput) { in.ReleaseID = "rel-z" }),
	} {
		if err := c.RecordReportOutcome(in); !errors.Is(err, ErrCaseInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}

	// Completion (F3): the original stays as filed, marked and linked; the replacement says
	// where it came from and who says the component is this one.
	if err := c.RecordReportOutcome(outcome("r1.1", OutcomeCompleted, func(in *ReportOutcomeInput) {
		in.Component, in.IdentitySource = "lib", "sbom of rel-a"
	})); err != nil {
		t.Fatal(err)
	}
	orig, done := exposureOf(t, c, "r1.1"), exposureOf(t, c, "r1.5")
	if orig.ComponentKey != "" || orig.InForce() || orig.Outcome != OutcomeCompleted || orig.ReplacedBy != "r1.5" || orig.OutcomeBy != "key:k2" {
		t.Errorf("original = %+v", orig)
	}
	if done.ComponentKey != "name:lib" || done.Replaces != "r1.1" || done.IdentitySource != "sbom of rel-a" || done.Evidence != EvidenceReport ||
		done.FindingID != "" || done.VersionStatus != VersionUnknown || !done.InForce() {
		t.Errorf("replacement = %+v", done)
	}
	if err := c.RecordReportOutcome(outcome("r1.1", OutcomeDisproved, nil)); !errors.Is(err, ErrCaseInvalid) {
		t.Errorf("a second outcome: %v", err)
	}

	// Disproved: retired, nothing else.
	if err := c.RecordReportOutcome(outcome("r1.2", OutcomeDisproved, nil)); err != nil {
		t.Fatal(err)
	}
	if e := exposureOf(t, c, "r1.2"); e.InForce() || e.Outcome != OutcomeDisproved || e.ReplacedBy != "" {
		t.Errorf("disproved = %+v", e)
	}
	// A later report on the same release and component is a new exposure; the retired one stays.
	_ = c.AttachReport(r, ReportPlacement{ProductID: "p1", ReleaseID: "rel-b", Component: "lib"}, "key:k1", caseAt(10))
	if e := exposureOf(t, c, "r1.6"); !e.InForce() || e.ReleaseID != "rel-b" {
		t.Errorf("reported again = %+v", e)
	}
	// Corrected, with nothing found; and corrected into another product.
	if err := c.RecordReportOutcome(outcome("r1.3", OutcomeCorrected, nil)); err != nil {
		t.Fatal(err)
	}
	if err := c.RecordReportOutcome(outcome("r1.4", OutcomeCorrected, func(in *ReportOutcomeInput) {
		in.ProductID, in.ProductName, in.ReleaseID, in.Component, in.IdentitySource = "p2", "second", "rel-z", "lib2", "scanner report"
	})); err != nil {
		t.Fatal(err)
	}
	moved := exposureOf(t, c, "r1.7")
	if moved.ReleaseID != "rel-z" || moved.Replaces != "r1.4" || exposureOf(t, c, "r1.4").ReplacedBy != "r1.7" || len(c.Workstreams) != 2 {
		t.Errorf("corrected into p2 = %+v, %+v", moved, c.Workstreams)
	}
	// Into a product the case already has, with no product named: the same workstream.
	_ = c.AttachReport(r, ReportPlacement{ProductID: "p1", ReleaseID: "rel-e", Component: "lib"}, "key:k1", caseAt(11))
	if err := c.RecordReportOutcome(outcome("r1.8", OutcomeCorrected, func(in *ReportOutcomeInput) {
		in.ReleaseID, in.IdentitySource = "rel-f", "person"
	})); err != nil {
		t.Fatal(err)
	}
	if w, _ := c.exposureByRef("r1.9"); w == nil || w.ProductID != "p1" {
		t.Errorf("corrected in place: %+v", w)
	}
	if n := countKind(c, CaseEventReportOutcome); n != 5 {
		t.Errorf("outcome entries = %d", n)
	}
	closed := c
	closed.State = CaseClosed
	if err := closed.RecordReportOutcome(outcome("r1.5", OutcomeDisproved, nil)); !errors.Is(err, ErrCaseClosed) {
		t.Errorf("closed: %v", err)
	}
}

func TestIssue_Reports(t *testing.T) {
	r := filed(nil)
	i, err := NewIssueFromReport("i1", r)
	if err != nil || i.Founding().Kind != IdentifierReport || i.Founding().Key != "r1" || i.Founding().Statement != r.Title || len(i.CVEs()) != 0 {
		t.Fatalf("issue = %+v, %v", i, err)
	}
	if _, err := NewIssueFromReport("", r); !errors.Is(err, ErrIssueInvalid) {
		t.Errorf("no id: %v", err)
	}
	if (Issue{}).Founding() != (IssueIdentifier{}) {
		t.Error("no founding identifier")
	}
	if _, err := i.Join(JoinInput{Kind: IdentifierReport, Key: "r2", Source: "person", Reason: "r"}, "key:k1", caseT0); !errors.Is(err, ErrIssueInvalid) {
		t.Errorf("a report by a join request: %v", err)
	}
	x, err := i.JoinReport("r2", "second report", "same crash", "key:k1", caseT0)
	if err != nil || x.Kind != IdentifierReport || x.Source != IdentifierSourceReport || x.Statement != "second report" || x.Reason != "same crash" {
		t.Fatalf("JoinReport = %+v, %v", x, err)
	}
	if _, err := i.JoinReport("r2", "again", "r", "key:k1", caseT0); !errors.Is(err, ErrIdentifierHeld) {
		t.Errorf("twice: %v", err)
	}
	if _, err := i.JoinReport("r3", "t", " ", "key:k1", caseT0); !errors.Is(err, ErrIssueInvalid) {
		t.Errorf("no reason: %v", err)
	}
	if _, err := i.JoinReport("r3", "t", "r", "", caseT0); !errors.Is(err, ErrIssueInvalid) {
		t.Errorf("no actor: %v", err)
	}
	if _, err := i.JoinReport(" ", "t", "r", "key:k1", caseT0); !errors.Is(err, ErrIssueInvalid) {
		t.Errorf("no report: %v", err)
	}
	if (CaseRequired{}).Open() != true || (CaseRequired{MetAt: caseT0}).Open() {
		t.Error("CaseRequired.Open")
	}
}
