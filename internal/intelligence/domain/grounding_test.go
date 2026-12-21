package domain

import (
	"strings"
	"testing"
)

func TestFaultlineFixAvailable(t *testing.T) {
	if (FaultlineView{}).FixAvailable() {
		t.Error("no fixed versions → FixAvailable should be false")
	}
	if !(FaultlineView{FixedVersions: []string{"1.2.3"}}).FixAvailable() {
		t.Error("fixed version present → FixAvailable should be true")
	}
}

func TestAssembledContextGrounds(t *testing.T) {
	ac := AssembledContext{Projection: FindingAssessment{Finding: FindingView{
		ID:          "F1",
		FaultlineID: "FL1",
		CVE:         "CVE-2024-0001",
		Components:  []string{"pkg:golang/example.com/x@1.0.0"},
	}, Knowledge: FaultlineView{ID: "FL1", CVE: "CVE-2024-0001"}}}
	grounded := []string{"F1", "FL1", "CVE-2024-0001", "pkg:golang/example.com/x@1.0.0"}
	for _, ref := range grounded {
		if !ac.Grounds(ref) {
			t.Errorf("ref %q should be grounded", ref)
		}
	}
	for _, ref := range []string{"", "CVE-9999-9999", "pkg:golang/other@2.0.0"} {
		if ac.Grounds(ref) {
			t.Errorf("ref %q must not be grounded", ref)
		}
	}
}

// Rule 4 made structural (EDR-TRUST-01 T10): Grounds anchors to the authoritative projection,
// so a shaped Capability Context cannot widen what counts as grounded.
//
// The runtime is allowed to reduce and reshape what it received. If Grounds consulted the
// shaped view instead, a transformation that invented or renamed an identifier would have its
// invention CONFIRMED — the check would be measuring the model against the runtime's own
// output. Delegating makes that impossible rather than merely discouraged.
func TestGroundsAnchorsToTheProjectionNotTheShapedView(t *testing.T) {
	ac := AssembledContext{
		Projection: FindingAssessment{
			Finding:   FindingView{ID: "F1", FaultlineID: "FL1", CVE: "CVE-1", Components: []string{"pkg:golang/x@1.0.0"}},
			Knowledge: FaultlineView{ID: "FL1", CVE: "CVE-1"},
		},
		// Precedents are retrieved by the runtime from its own semantic index — supplementary
		// reasoning context, never citable evidence. A model citing one is hallucinating a
		// source for the subject at hand.
		Precedents: []PrecedentPosition{{ReleaseID: "R-OTHER", SourceCVE: "CVE-9999", Component: "pkg:golang/invented@9.9"}},
	}

	for _, ref := range []string{"F1", "FL1", "CVE-1", "pkg:golang/x@1.0.0"} {
		if !ac.Grounds(ref) {
			t.Errorf("%q is in the projection and must be grounded", ref)
		}
	}
	for _, ref := range []string{"R-OTHER", "CVE-9999", "pkg:golang/invented@9.9", "F2", ""} {
		if ac.Grounds(ref) {
			t.Errorf("%q is NOT in the authoritative projection and must not be grounded", ref)
		}
	}
}

// The accessors read straight through to the authoritative projection — a shaped context has
// no private copy that could drift from what the owning context vouched for.
// A context carrying a Comparison grounds through IT — the comparison's identifiers, not the
// (zero-valued) finding projection beside it.
func TestAssembledContextGroundsThroughComparison(t *testing.T) {
	ac := AssembledContext{Comparison: ReleaseComparison{
		BaselineID: "rel-a", CandidateID: "rel-b",
		Persisting: []PostureEntry{{FindingID: "f3", CVE: "CVE-3"}},
	}}
	for _, ref := range []string{"rel-a", "rel-b", "f3", "CVE-3"} {
		if !ac.Grounds(ref) {
			t.Errorf("Grounds(%q) = false, want true", ref)
		}
	}
	if ac.Grounds("CVE-404") {
		t.Error("an identifier in no bucket must not ground")
	}
}

func TestAssembledContextAccessorsReadTheProjection(t *testing.T) {
	ac := AssembledContext{Projection: FindingAssessment{
		Finding:   FindingView{ID: "F1", ReleaseID: "R1"},
		Knowledge: FaultlineView{ID: "FL1", Severity: "high"},
	}}
	if ac.Finding().ID != "F1" || ac.Finding().ReleaseID != "R1" {
		t.Errorf("Finding() = %+v", ac.Finding())
	}
	if ac.Faultline().ID != "FL1" || ac.Faultline().Severity != "high" {
		t.Errorf("Faultline() = %+v", ac.Faultline())
	}
}

// An empty projection grounds nothing — a missing projection must never read as "everything
// is grounded", which would turn a failed read into a licence to hallucinate freely.
func TestEmptyProjectionGroundsNothing(t *testing.T) {
	var p FindingAssessment
	for _, ref := range []string{"F1", "FL1", "CVE-1", ""} {
		if p.Grounds(ref) {
			t.Errorf("empty projection must not ground %q", ref)
		}
	}
}

// PLAN-6, second attempt — the LIVE ref, verbatim from the VM.
//
// The first attempt tightened the prompt. It failed identically, because a model citing the
// heading of the item it is discussing is stable behaviour, not noise — groundsRef's own comment
// had already recorded that across two earlier rounds. Fixing it in the prompt a third time was
// repeating a step that had twice been shown not to work.
//
// The gate now strips "+N more" first, because the renderer wrote that suffix, not the model.
// The second and third cases are the ones that matter: normalising our own artifact must not
// weaken what the citation actually asserts.
func TestGroundsRef_TruncatedPackageHeading(t *testing.T) {
	posture := ReleasePosture{ReleaseID: "rel-1", Entries: []PostureEntry{
		{FindingID: "f1", CVE: "CVE-2026-1", ResidualPriority: 70, Components: []PostureComponent{
			{Name: "perl-Carp", Source: "perl-Carp", Ecosystem: "rpm"},
			{Name: "perl-constant", Source: "perl-constant", Ecosystem: "rpm"},
			{Name: "perl-Data-Dumper", Source: "perl-Data-Dumper", Ecosystem: "rpm"},
		}},
	}}
	ac := AssembledContext{Release: posture}

	for _, tc := range []struct {
		name, ref string
		want      bool
	}{
		{"the live ref, verbatim", "perl-Carp, perl-constant, perl-Data-Dumper +29 more", true},
		{"an invented name still fails", "perl-Carp, not-a-package +29 more", false},
		{"a bare invented name still fails", "not-a-package", false},
		{"the suffix alone grounds nothing", "+29 more", false},
		{"no suffix, all real", "perl-Carp, perl-constant", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := groundsRef(ac, tc.ref); got != tc.want {
				t.Errorf("groundsRef(%q) = %v, want %v", tc.ref, got, tc.want)
			}
		})
	}
}

// The named `python38:3.8-...` form is preferred when present, because it NAMES the stream where
// the build marker only identifies it.
func TestStreamKeyPrefersTheNamedStream(t *testing.T) {
	fixes := []PostureFix{{Package: "PyYAML", Version: "python38:3.8-8030020200818121840.4190259b"}}
	if got := streamKeyFor(fixes, "PyYAML"); got != "python38:3.8" {
		t.Errorf("streamKeyFor = %q, want %q", got, "python38:3.8")
	}
	// An ordinary version is not a stream, and must not become a grouping key.
	if got := streamKeyFor([]PostureFix{{Package: "PyYAML", Version: "5.1"}}, "PyYAML"); got != "" {
		t.Errorf("streamKeyFor(ordinary version) = %q, want empty", got)
	}
	// An RPM NEVRA must NOT read as a named stream. `0:1-1.module+el8.4.0+570+c2eaf144` is
	// epoch:version-release, and a looser pattern parsed it as the stream "0:1" — merging every
	// module build sharing an epoch:version, across different EL minors. Caught by
	// TestPlanActions_DifferentModuleBuildsDoNotMerge; asserted here at the recogniser.
	nevra := []PostureFix{{Package: "PyYAML", Version: "0:1-1.module+el8.4.0+570+c2eaf144"}}
	if got := streamKeyFor(nevra, "PyYAML"); got != ".module+el8.4.0+570+c2eaf144" {
		t.Errorf("streamKeyFor(NEVRA) = %q, want the BUILD marker, not an epoch parsed as a stream", got)
	}
	// A fix for a DIFFERENT package must not be borrowed (AI-GROUND-1's rule, applied here).
	if got := streamKeyFor([]PostureFix{{Package: "other", Version: "0:1-1.module+el8.4.0+570+c2eaf144"}}, "PyYAML"); got != "" {
		t.Errorf("streamKeyFor(other package's fix) = %q, want empty", got)
	}
}

// G-AI-3: the delta weight halves a fully-disjoint release's rank, keeps an identical one
// whole, and leaves the unknown case unweighted; exact-CVE precedents rank by weight alone.
func TestPrecedentDeltaWeightAndRankScore(t *testing.T) {
	full := PrecedentPosition{Score: 0.8, ReleaseOverlap: 1.0, OverlapKnown: true}
	none := PrecedentPosition{Score: 0.8, ReleaseOverlap: 0.0, OverlapKnown: true}
	unknown := PrecedentPosition{Score: 0.8}
	if full.DeltaWeight() != 1.0 || none.DeltaWeight() != 0.5 || unknown.DeltaWeight() != 1.0 {
		t.Fatalf("weights = %v %v %v", full.DeltaWeight(), none.DeltaWeight(), unknown.DeltaWeight())
	}
	if full.RankScore() != 0.8 || none.RankScore() != 0.4 {
		t.Errorf("semantic ranks = %v %v", full.RankScore(), none.RankScore())
	}
	exact := PrecedentPosition{ExactCVE: true, Score: 0, ReleaseOverlap: 0.6, OverlapKnown: true}
	if exact.RankScore() != 0.8 { // weight alone: 0.5 + 0.5*0.6
		t.Errorf("exact-CVE rank = %v, want the delta weight", exact.RankScore())
	}
	// A3: score 0 no longer doubles as the exact-CVE flag — an unflagged zero or negative cosine
	// is no similarity and ranks at the bottom, where a negative hit used to outrank real matches.
	for _, p := range []PrecedentPosition{{Score: 0, ReleaseOverlap: 0.6, OverlapKnown: true}, {Score: -0.3, ReleaseOverlap: 1, OverlapKnown: true}} {
		if p.RankScore() != 0 {
			t.Errorf("unflagged score %v ranks %v, want 0", p.Score, p.RankScore())
		}
	}
}

// A3: ties at equal rank are broken by the domain's order, never by load order.
func TestPrecedentBeforeIsTotalAndDeterministic(t *testing.T) {
	exact := PrecedentPosition{ExactCVE: true, ReleaseID: "zz"}
	hi := PrecedentPosition{Score: 0.9, ReleaseID: "b"}
	lo := PrecedentPosition{Score: 0.7, ReleaseID: "a", SourceCVE: "CVE-2"}
	loSib := PrecedentPosition{Score: 0.7, ReleaseID: "a", SourceCVE: "CVE-1"}
	cases := []struct {
		a, b PrecedentPosition
		want bool
	}{
		{exact, hi, true}, {hi, exact, false},
		{hi, lo, true}, {lo, hi, false},
		{loSib, lo, true}, {lo, loSib, false},
		{lo, lo, false},
		{PrecedentPosition{ExactCVE: true, ReleaseID: "a"}, PrecedentPosition{ExactCVE: true, ReleaseID: "b"}, true}, // both exact: on to release id
	}
	for _, c := range cases {
		if got := c.a.Before(c.b); got != c.want {
			t.Errorf("Before(%+v, %+v) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}

// AI-204-2: thinness is named only when the backend KNOWS the grounding cannot support a
// stance — all-scope components, or zero version evidence. Unknown claim classes count as
// carriers (EDR-CORRELATION-01), so they are never thin.
func TestGroundingThinness(t *testing.T) {
	base := func() FindingAssessment {
		return FindingAssessment{
			Finding:   FindingView{ID: "F1", Components: []string{"a", "b"}, ClaimClasses: []string{"scope", "scope"}},
			Knowledge: FaultlineView{AffectedRanges: []string{"<1.2"}},
		}
	}

	if got := GroundingThinness(base()); !strings.Contains(got, "all scope-class") || !strings.Contains(got, "2 component(s)") {
		t.Errorf("all-scope = %q", got)
	}

	mixed := base()
	mixed.Finding.ClaimClasses = []string{"scope", "carrier"}
	if got := GroundingThinness(mixed); got != "" {
		t.Errorf("a single carrier must not be thin: %q", got)
	}

	unknown := base()
	unknown.Finding.ClaimClasses = []string{"scope", ""}
	if got := GroundingThinness(unknown); got != "" {
		t.Errorf("unknown counts as carrier, must not be thin: %q", got)
	}

	misaligned := base()
	misaligned.Finding.ClaimClasses = []string{"scope"} // an older node sent no classes
	if got := GroundingThinness(misaligned); got != "" {
		t.Errorf("misaligned classes must not claim thinness: %q", got)
	}

	noEvidence := FindingAssessment{Finding: FindingView{ID: "F1", Components: []string{"a"}, ClaimClasses: []string{"carrier"}}}
	if got := GroundingThinness(noEvidence); !strings.Contains(got, "no affected ranges and no fix versions") {
		t.Errorf("no version evidence = %q", got)
	}

	healthy := base()
	healthy.Finding.ClaimClasses = []string{"carrier", "carrier"}
	if got := GroundingThinness(healthy); got != "" {
		t.Errorf("healthy grounding = %q, want empty", got)
	}

	// EDR-VERDICT-01 D7 / AI-REC-1: every carrier cleared by a vendor-fix verdict ⇒ nothing
	// live to decide about — diagnosably thin, not a model failure.
	allCleared := base()
	allCleared.Finding.ClaimClasses = []string{"carrier", "scope"}
	allCleared.Finding.VerdictStates = []string{"cleared_vendor_fix", ""}
	if got := GroundingThinness(allCleared); !strings.Contains(got, "every carrier cleared") {
		t.Errorf("all-carriers-cleared = %q, want the cleared-thinness class", got)
	}
	// One OPEN carrier beside a cleared one is a live grounding — never thin.
	oneLive := base()
	oneLive.Finding.ClaimClasses = []string{"carrier", "carrier"}
	oneLive.Finding.VerdictStates = []string{"cleared_vendor_fix", ""}
	if got := GroundingThinness(oneLive); got != "" {
		t.Errorf("one live carrier must not be thin: %q", got)
	}
}

// AI-REC-1, measured 2026-09-02: a recommendation grounded `affected` at 0.90 on a CLEARED
// copy, because the prompt showed bare purls. ComponentLines states each occurrence's verdict
// so the model can cite the clearance instead of tripping over it; missing/short verdict
// arrays (an older projection) read as open — the fail-safe direction.
func TestFindingViewComponentLines(t *testing.T) {
	f := FindingView{
		Components:     []string{"pkg:pypi/setuptools@39.2.0", "pkg:pypi/setuptools@70.3.0", "pkg:rpm/rocky/python3-ply@3.9-9.el8"},
		ClaimClasses:   []string{"carrier", "carrier", "scope"},
		VerdictStates:  []string{"cleared_vendor_fix", "", ""},
		VerdictGrades:  []string{"inferred", "", ""},
		VerdictReasons: []string{"matched to platform-python-setuptools 39.2.0-9.el8_10 at the distro version", "", ""},
	}
	lines := f.ComponentLines()
	if len(lines) != 3 {
		t.Fatalf("lines = %d, want 3", len(lines))
	}
	if !strings.Contains(lines[0], "CLEARED by vendor fix (inferred)") ||
		!strings.Contains(lines[0], "platform-python-setuptools") ||
		!strings.Contains(lines[0], "NOT live evidence") {
		t.Errorf("cleared line = %q, want the labeled clearance with grade and premise", lines[0])
	}
	if !strings.Contains(lines[1], "OPEN") || strings.Contains(lines[1], "CLEARED") {
		t.Errorf("open line = %q", lines[1])
	}
	if !strings.Contains(lines[2], "scope-class") {
		t.Errorf("scope line = %q", lines[2])
	}

	// An older projection with no verdict arrays: every non-scope row reads OPEN.
	old := FindingView{Components: []string{"a", "b"}, ClaimClasses: []string{"carrier", "scope"}}
	oldLines := old.ComponentLines()
	if !strings.Contains(oldLines[0], "OPEN") || !strings.Contains(oldLines[1], "scope-class") {
		t.Errorf("older projection lines = %v", oldLines)
	}
	if old.OpenCarrierCount() != 1 {
		t.Errorf("OpenCarrierCount (older projection) = %d, want 1", old.OpenCarrierCount())
	}
	if f.OpenCarrierCount() != 1 {
		t.Errorf("OpenCarrierCount = %d, want 1 — cleared and scope rows are not live", f.OpenCarrierCount())
	}
	// A clearance without grade/reason still labels itself.
	bare := FindingView{Components: []string{"x"}, ClaimClasses: []string{"carrier"}, VerdictStates: []string{"cleared_vendor_fix"}}
	if l := bare.ComponentLines()[0]; !strings.Contains(l, "CLEARED by vendor fix —") && !strings.Contains(l, "CLEARED by vendor fix — NOT") {
		t.Errorf("bare clearance line = %q", l)
	}
}

// EDR-ATTRIBUTION-01 D12: the zero-carriers case is separated out because it is the ONLY
// thinness reason that gates a Decision capability rather than labelling its decline. The other
// two describe a subject — one whose disposition is known, or one poorly evidenced — and a model
// may still have something to say about those.
func TestGroundingHasNoSubject(t *testing.T) {
	base := func() FindingAssessment {
		return FindingAssessment{
			Finding:   FindingView{ID: "F1", Components: []string{"a", "b"}, ClaimClasses: []string{"scope", "scope"}},
			Knowledge: FaultlineView{AffectedRanges: []string{"<1.2"}},
		}
	}
	if !GroundingHasNoSubject(base()) {
		t.Error("all components scope-class ⇒ no subject")
	}

	mixed := base()
	mixed.Finding.ClaimClasses = []string{"scope", "carrier"}
	if GroundingHasNoSubject(mixed) {
		t.Error("one carrier IS a subject — the gate must not fire")
	}

	// Unknown acts as carrier (EDR-CORRELATION-01): absence of attribution evidence must never
	// hide a live vulnerability, and it must not silence a recommendation either.
	unknown := base()
	unknown.Finding.ClaimClasses = []string{"scope", ""}
	if GroundingHasNoSubject(unknown) {
		t.Error("an unknown class acts as carrier — the gate must not fire")
	}

	// A partially-classified Finding is evidence of MISSING CLASSIFICATION, not of zero
	// carriers. Gating on it would silence a recommendation for want of a label.
	misaligned := base()
	misaligned.Finding.ClaimClasses = []string{"scope"}
	if GroundingHasNoSubject(misaligned) {
		t.Error("misaligned class list must never gate")
	}

	none := base()
	none.Finding.Components, none.Finding.ClaimClasses = nil, nil
	if GroundingHasNoSubject(none) {
		t.Error("no components at all is not the zero-carriers case")
	}

	// The two must not drift: the gate's predicate and the label's first branch are one rule.
	if got := GroundingThinness(base()); !strings.Contains(got, "all scope-class") {
		t.Errorf("thinness = %q, want the same case to be named by the label too", got)
	}
	// The OTHER thinness reasons are thin without being subjectless — that is exactly why they
	// label and do not gate.
	noEvidence := FindingAssessment{Finding: FindingView{ID: "F1", Components: []string{"a"}, ClaimClasses: []string{"carrier"}}}
	if GroundingHasNoSubject(noEvidence) || GroundingThinness(noEvidence) == "" {
		t.Error("no version evidence must be thin but NOT subjectless")
	}
}

// AI-FIX-DATA-1 (2026-12-21): the prompt printed bare fix versions, so a model could not tell
// one package's build from another's. Each line now names its package.
func TestFixLinesNameThePackage(t *testing.T) {
	f := FaultlineView{
		FixedVersions: []string{"0:2.4.37-65.el8_10.14", "0:1.15.7-10.el8_10.8", "9.9"},
		Fixes: []AttributedFix{
			{Package: "httpd", Version: "0:2.4.37-65.el8_10.14", Vendor: "redhat"},
			{Package: "mod_http2", Version: "0:1.15.7-10.el8_10.8", Advisory: "RLSA-2026:0002"},
			{Version: "9.9"},
		},
	}
	got := f.FixLines()
	want := []string{"httpd → 0:2.4.37-65.el8_10.14 (built by redhat)", "mod_http2 → 0:1.15.7-10.el8_10.8 · advisory RLSA-2026:0002", "9.9"}
	if len(got) != len(want) {
		t.Fatalf("FixLines = %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("line %d = %q, want %q", i, got[i], want[i])
		}
	}
	// An older projection with only the bare versions keeps them rather than losing the fix.
	bare := FaultlineView{FixedVersions: []string{"1.2.3"}}.FixLines()
	if len(bare) != 1 || bare[0] != "1.2.3" {
		t.Errorf("bare fallback = %v", bare)
	}
	if len((FaultlineView{}).FixLines()) != 0 {
		t.Error("no fixes must render no lines")
	}
}

// The vendor's statement about THIS release's component is shown with its advisory and build;
// statements about another product version or package are counted, never silently dropped.
func TestVendorStatementLines(t *testing.T) {
	if got := (FindingAssessment{}).VendorStatementLines(); len(got) != 0 {
		t.Fatalf("no statements must render nothing, got %v", got)
	}
	p := FindingAssessment{VendorStatements: []VendorStatementView{
		{Package: "httpd", Status: "fixed", Advisory: "RHSA-2026:0001", FixedVersion: "0:2.4.37-65.el8_10.14", Applicability: "applicable", CoversComponent: true},
		{Package: "httpd", Status: "not_affected", Justification: "code not present", Applicability: "applicable", CoversComponent: true},
		{Package: "httpd", Status: "fixed", Advisory: "RHSA-2026:0002", Applicability: "not_applicable", CoversComponent: true},
		{Package: "nginx", Status: "affected", Applicability: "applicable"},
	}}
	got := p.VendorStatementLines()
	want := []string{
		"httpd — vendor status: fixed · advisory RHSA-2026:0001 · fixed build 0:2.4.37-65.el8_10.14",
		"httpd — vendor status: not_affected · vendor reason: code not present",
		"(2 further vendor statement(s) exist for OTHER product versions or OTHER packages — they say nothing about this release's components)",
	}
	if len(got) != len(want) {
		t.Fatalf("lines = %q", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("line %d = %q, want %q", i, got[i], want[i])
		}
	}

	// A module advisory can state hundreds of packages: the prompt is bounded, and says so.
	var many FindingAssessment
	for i := 0; i < maxVendorStatementLines+3; i++ {
		many.VendorStatements = append(many.VendorStatements, VendorStatementView{Package: "p", Status: "affected", Applicability: "applicable", CoversComponent: true})
	}
	lines := many.VendorStatementLines()
	if len(lines) != maxVendorStatementLines+1 || lines[maxVendorStatementLines] != "(3 more statement(s) for this release's components not shown)" {
		t.Errorf("bounded lines = %d, last %q", len(lines), lines[len(lines)-1])
	}
}
