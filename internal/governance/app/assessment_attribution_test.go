package app_test

import (
	"context"
	"strings"
	"testing"

	"github.com/themis-project/themis/internal/governance/app"
	"github.com/themis-project/themis/internal/governance/domain"
)

// The Attribution projection states BOTH SIDES of the carrier question (EDR-ATTRIBUTION-01 D10).
//
// The measured case it is built from: CVE-2026-33006 names carrier `http_server`, the release has
// `httpd` installed, every component is scope-class, and the drawer could say only "attribution
// gap" — because `carrier_products` did not cross the Knowledge→Governance seam at all. Naming
// the carrier it could not place is the difference between a label and a fact a human can act on.
func TestGetFindingAssessment_AttributionNamesBothSidesOfAnUnresolvedGap(t *testing.T) {
	repo := newRepo()
	f := identified(t, "fnd-1", "rel-1", "fl-1", "CVE-2026-33006")
	if _, err := f.AbsorbComponent(domain.MatchedComponent{
		PURL: "pkg:rpm/rocky/httpd@2.4.37", Name: "httpd", Version: "2.4.37",
		ClaimClass: domain.ClaimScope,
	}); err != nil {
		t.Fatalf("absorb: %v", err)
	}
	repo.seed(f)

	kn := stubKnowledge{k: app.FaultlineKnowledge{
		FaultlineID: "fl-1", CVE: "CVE-2026-33006",
		CarrierProducts: []string{"http_server"},
	}}
	read := app.NewReadService(repo, fakeProjection{}, nil, 0).WithKnowledge(kn)

	a, err := read.GetFindingAssessment(context.Background(), "fnd-1")
	if err != nil {
		t.Fatalf("assessment: %v", err)
	}
	if a.Attribution.Status != app.AttributionUnresolved {
		t.Fatalf("status = %q, want %q — every component is scope-class", a.Attribution.Status, app.AttributionUnresolved)
	}
	if got := strings.Join(a.Attribution.Carriers, ","); got != "http_server" {
		t.Errorf("carriers = %q, want the card's carrier named", got)
	}
	if got := strings.Join(a.Attribution.Components, ","); got != "httpd" {
		t.Errorf("components = %q, want the installed side named", got)
	}
	joined := strings.Join(a.Attribution.UnresolvedBecause, " | ")
	for _, want := range []string{"http_server", "httpd", "identity"} {
		if !strings.Contains(joined, want) {
			t.Errorf("unresolved_because = %q, want it to mention %q", joined, want)
		}
	}
	// D11: what evidence would RESOLVE this is identical on all 227 instances, so it is
	// documentation, not data. A field whose value never varies carries no information.
	if strings.Contains(strings.ToLower(joined), "cpe mapping") {
		t.Error("unresolved_because must carry only what VARIES per Finding (D11)")
	}
	// The knowledge half carries the same list unchanged, so a consumer that does not want the
	// derivation can still see what the card said.
	if got := strings.Join(a.Knowledge.CarrierProducts, ","); got != "http_server" {
		t.Errorf("knowledge.carrier_products = %q, want the card's list carried through", got)
	}
}

// "No source named a carrier" is a DIFFERENT gap from "carrier named, none matched", and the
// two are counted apart on purpose — `vm-verify` reports the whole population as the latter,
// which cannot be true of a card that named none (EDR-ATTRIBUTION-01 D13's measurement).
func TestGetFindingAssessment_AttributionSeparatesAMissingCarrierFromAnUnmatchedOne(t *testing.T) {
	repo := newRepo()
	f := identified(t, "fnd-1", "rel-1", "fl-1", "CVE-2024-1")
	if _, err := f.AbsorbComponent(domain.MatchedComponent{
		PURL: "pkg:rpm/rocky/python3-ply@3.11", Name: "python3-ply", ClaimClass: domain.ClaimScope,
	}); err != nil {
		t.Fatalf("absorb: %v", err)
	}
	repo.seed(f)
	read := app.NewReadService(repo, fakeProjection{}, nil, 0).
		WithKnowledge(stubKnowledge{k: app.FaultlineKnowledge{FaultlineID: "fl-1", CVE: "CVE-2024-1"}})

	a, err := read.GetFindingAssessment(context.Background(), "fnd-1")
	if err != nil {
		t.Fatalf("assessment: %v", err)
	}
	if a.Attribution.Status != app.AttributionUnresolved {
		t.Fatalf("status = %q, want unresolved", a.Attribution.Status)
	}
	if len(a.Attribution.Carriers) != 0 {
		t.Errorf("carriers = %v, want empty — no source named one", a.Attribution.Carriers)
	}
	if n := len(a.Attribution.UnresolvedBecause); n != 1 {
		t.Fatalf("unresolved_because has %d lines, want the single no-carrier statement", n)
	}
	if !strings.Contains(a.Attribution.UnresolvedBecause[0], "nothing to match against") {
		t.Errorf("unresolved_because = %q, want it to say no carrier was named at all",
			a.Attribution.UnresolvedBecause[0])
	}
}

// An unknown claim class ACTS AS CARRIER (EDR-CORRELATION-01): a gap in attribution evidence must
// never hide a live vulnerability, so it resolves the attribution rather than reporting a gap.
func TestGetFindingAssessment_AttributionTreatsUnknownAsAttributed(t *testing.T) {
	repo := newRepo()
	f := identified(t, "fnd-1", "rel-1", "fl-1", "CVE-2024-1")
	for _, c := range []domain.MatchedComponent{
		{PURL: "pkg:rpm/rocky/python3-ply@3.11", Name: "python3-ply", ClaimClass: domain.ClaimScope},
		{PURL: "pkg:pypi/requests@2.28.0", Name: "requests"}, // "" = unknown
	} {
		if _, err := f.AbsorbComponent(c); err != nil {
			t.Fatalf("absorb: %v", err)
		}
	}
	repo.seed(f)
	read := app.NewReadService(repo, fakeProjection{}, nil, 0).
		WithKnowledge(stubKnowledge{k: app.FaultlineKnowledge{
			FaultlineID: "fl-1", CVE: "CVE-2024-1", CarrierProducts: []string{"requests"},
		}})

	a, err := read.GetFindingAssessment(context.Background(), "fnd-1")
	if err != nil {
		t.Fatalf("assessment: %v", err)
	}
	if a.Attribution.Status != app.AttributionAttributed {
		t.Errorf("status = %q, want attributed — unknown counts as carrier", a.Attribution.Status)
	}
	if len(a.Attribution.UnresolvedBecause) != 0 {
		t.Errorf("unresolved_because = %v, want empty on an attributed Finding", a.Attribution.UnresolvedBecause)
	}
}

// A Finding with no components is not a gap: a gap requires something INSTALLED to have gone
// unattributed. And an unreachable Knowledge leaves the whole projection absent rather than
// asserting an answer — an outage must not read as "the carrier question was settled".
func TestGetFindingAssessment_AttributionNoComponentsAndNoKnowledge(t *testing.T) {
	repo := newRepo()
	repo.seed(identified(t, "fnd-1", "rel-1", "fl-1", "CVE-2024-1"))

	read := app.NewReadService(repo, fakeProjection{}, nil, 0).
		WithKnowledge(stubKnowledge{k: app.FaultlineKnowledge{FaultlineID: "fl-1", CVE: "CVE-2024-1"}})
	a, err := read.GetFindingAssessment(context.Background(), "fnd-1")
	if err != nil {
		t.Fatalf("assessment: %v", err)
	}
	if a.Attribution.Status != app.AttributionNoComponents {
		t.Errorf("status = %q, want no_components", a.Attribution.Status)
	}

	bare := app.NewReadService(repo, fakeProjection{}, nil, 0)
	a, err = bare.GetFindingAssessment(context.Background(), "fnd-1")
	if err != nil {
		t.Fatalf("assessment: %v", err)
	}
	if a.Attribution.Status != "" {
		t.Errorf("status = %q, want absent when no Knowledge seam answered", a.Attribution.Status)
	}
}

// A withdrawn match is not installed, so it must not reach the Attribution projection — neither
// as an extra name nor, the dangerous half, as a CARRIER that turns a gap into "attributed".
// Measured on the estate 2026-09-22: one live `pkg:rpm/rocky/httpd@…` beside a retired
// `app:httpd@…` twin reported `components: [httpd, httpd]` (KN-SCAN-4(b)).
func TestGetFindingAssessment_AttributionIgnoresRetiredComponents(t *testing.T) {
	repo := newRepo()
	f := identified(t, "fnd-1", "rel-1", "fl-1", "CVE-2026-33006")
	for _, c := range []domain.MatchedComponent{
		{PURL: "app:httpd@2.4.37", Name: "httpd", ClaimClass: domain.ClaimScope, Retired: true},
		{PURL: "pkg:rpm/rocky/httpd@2.4.37", Name: "httpd", ClaimClass: domain.ClaimScope},
	} {
		if _, err := f.AbsorbComponent(c); err != nil {
			t.Fatalf("absorb: %v", err)
		}
	}
	repo.seed(f)
	read := app.NewReadService(repo, fakeProjection{}, nil, 0).
		WithKnowledge(stubKnowledge{k: app.FaultlineKnowledge{
			FaultlineID: "fl-1", CVE: "CVE-2026-33006", CarrierProducts: []string{"http_server"},
		}})

	a, err := read.GetFindingAssessment(context.Background(), "fnd-1")
	if err != nil {
		t.Fatalf("assessment: %v", err)
	}
	if len(a.Attribution.Components) != 1 {
		t.Errorf("components = %v, want the ONE live component", a.Attribution.Components)
	}
	if !strings.Contains(strings.Join(a.Attribution.UnresolvedBecause, " "), "are httpd") {
		t.Errorf("unresolved_because = %v, want the live component named once", a.Attribution.UnresolvedBecause)
	}

	// The dangerous half: a RETIRED carrier must not answer the carrier question. The estate had
	// zero of these when this was written, and nothing but this rule stops the first one.
	f2 := identified(t, "fnd-2", "rel-1", "fl-1", "CVE-2026-33006")
	for _, c := range []domain.MatchedComponent{
		{PURL: "pkg:rpm/rocky/http_server@1", Name: "http_server", ClaimClass: "carrier", Retired: true},
		{PURL: "pkg:rpm/rocky/httpd@2.4.37", Name: "httpd", ClaimClass: domain.ClaimScope},
	} {
		if _, err := f2.AbsorbComponent(c); err != nil {
			t.Fatalf("absorb: %v", err)
		}
	}
	repo.seed(f2)
	a2, err := read.GetFindingAssessment(context.Background(), "fnd-2")
	if err != nil {
		t.Fatalf("assessment: %v", err)
	}
	if a2.Attribution.Status != app.AttributionUnresolved {
		t.Errorf("status = %q, want unresolved — a withdrawn carrier cannot attribute anything", a2.Attribution.Status)
	}
}

// An EL-stream mismatch excludes a fix even when the source never said "rpm".
//
// Measured live 2026-09-22: an el8 httpd occurrence showed `0:2.4.62-13.el9_8.5` and
// `0:2.4.63-13.el10_2.4` as its fix advice, while the same page's attributed-fixes panel said
// "none for these components". The guard existed but sat behind a declared ecosystem, and the
// enrichment signal's Ecosystem field is additive — absent on any payload predating KN-FIX-3.
func TestGetFindingAssessment_ELStreamMismatchExcludesAFixWithNoStatedEcosystem(t *testing.T) {
	repo := newRepo()
	f := identified(t, "fnd-1", "rel-1", "fl-1", "CVE-2026-33006")
	if _, err := f.AbsorbComponent(domain.MatchedComponent{
		PURL:    "pkg:rpm/rocky/httpd@2.4.37-65.module+el8.10.0+40257+286895ef.9",
		Name:    "httpd",
		Version: "2.4.37-65.module+el8.10.0+40257+286895ef.9",
	}); err != nil {
		t.Fatalf("absorb: %v", err)
	}
	repo.seed(f)
	read := app.NewReadService(repo, fakeProjection{}, nil, 0).
		WithKnowledge(stubKnowledge{k: app.FaultlineKnowledge{
			FaultlineID: "fl-1", CVE: "CVE-2026-33006",
			Fixes: []app.FixedVersion{
				{Package: "httpd", Version: "0:2.4.62-13.el9_8.5"},  // no ecosystem stated
				{Package: "httpd", Version: "0:2.4.63-13.el10_2.4"}, // no ecosystem stated
			},
		}})

	a, err := read.GetFindingAssessment(context.Background(), "fnd-1")
	if err != nil {
		t.Fatalf("assessment: %v", err)
	}
	if len(a.Knowledge.Fixes) != 0 {
		t.Errorf("fixes = %+v, want none — an el9/el10 build is not what an el8 host upgrades to", a.Knowledge.Fixes)
	}
	if a.Knowledge.UnattributedFixes != 2 {
		t.Errorf("unattributed = %d, want 2 — fixes exist, none of them is this component's",
			a.Knowledge.UnattributedFixes)
	}

	// The matching stream still applies: the rule excludes on mismatch, never on absence.
	read2 := app.NewReadService(repo, fakeProjection{}, nil, 0).
		WithKnowledge(stubKnowledge{k: app.FaultlineKnowledge{
			FaultlineID: "fl-1", CVE: "CVE-2026-33006",
			Fixes: []app.FixedVersion{{Package: "httpd", Version: "0:2.4.37-66.el8_10"}},
		}})
	a2, err := read2.GetFindingAssessment(context.Background(), "fnd-1")
	if err != nil {
		t.Fatalf("assessment: %v", err)
	}
	if len(a2.Knowledge.Fixes) != 1 {
		t.Errorf("fixes = %+v, want the el8 fix kept", a2.Knowledge.Fixes)
	}
}

// `no fixes to choose from` and `fixes existed, none applied` are DIFFERENT ANSWERS, and the
// difference survives as nil vs empty. It is load-bearing: persisted to `findings.selected_fixes`
// it is the difference between JSON `null` ("not computed") and `[]` ("computed, nothing
// applicable"), and a reader that collapses them can no longer tell "no fix has been published"
// from "fixes exist and none is yours" — the distinction `unattributed_fixes` exists to report.
//
// Pinned by test because it was accidental: the behaviour fell out of selectFixesFor's early
// return, nothing asserted it, and on 2026-09-22 it was normalized away to make one SQL query
// simpler before the semantics were noticed.
func TestGetFindingAssessment_NoFixesToChooseFromIsNotAnEmptySelection(t *testing.T) {
	repo := newRepo()
	f := identified(t, "fnd-1", "rel-1", "fl-1", "CVE-2026-33006")
	if _, err := f.AbsorbComponent(domain.MatchedComponent{
		PURL: "pkg:rpm/rocky/httpd@2.4.37", Name: "httpd", Version: "2.4.37-65.el8_10",
	}); err != nil {
		t.Fatalf("absorb: %v", err)
	}
	repo.seed(f)

	// The card holds NO fixes: nothing to compute from.
	bare := app.NewReadService(repo, fakeProjection{}, nil, 0).
		WithKnowledge(stubKnowledge{k: app.FaultlineKnowledge{FaultlineID: "fl-1", CVE: "CVE-2026-33006"}})
	a, err := bare.GetFindingAssessment(context.Background(), "fnd-1")
	if err != nil {
		t.Fatalf("assessment: %v", err)
	}
	if a.Knowledge.Fixes != nil {
		t.Errorf("Fixes = %#v, want nil — the card had nothing to select from", a.Knowledge.Fixes)
	}

	// The card holds fixes and none applies: computed, empty result.
	other := app.NewReadService(repo, fakeProjection{}, nil, 0).
		WithKnowledge(stubKnowledge{k: app.FaultlineKnowledge{
			FaultlineID: "fl-1", CVE: "CVE-2026-33006",
			Fixes: []app.FixedVersion{{Package: "python3-ply", Version: "3.11-1.el8"}},
		}})
	a2, err := other.GetFindingAssessment(context.Background(), "fnd-1")
	if err != nil {
		t.Fatalf("assessment: %v", err)
	}
	if a2.Knowledge.Fixes == nil {
		t.Fatal("Fixes = nil, want an EMPTY selection — a fix existed and did not apply")
	}
	if len(a2.Knowledge.Fixes) != 0 {
		t.Errorf("Fixes = %#v, want empty", a2.Knowledge.Fixes)
	}
	if a2.Knowledge.UnattributedFixes != 1 {
		t.Errorf("unattributed = %d, want 1 — the count is the other half of the same fact",
			a2.Knowledge.UnattributedFixes)
	}
}

// AI-FIX-DATA-2, measured 2026-12-21: an el9 Finding's projection carried the el8 module
// NEVRA as a fix and four el8 module ranges, and the AI was grounded on both. The module
// NEVRA has no ".elN" marker, and the ranges were the card's flat union.
func TestGetFindingAssessment_AnotherELMajorsModuleAndRangesAreLeftOut(t *testing.T) {
	const (
		el8Module = "httpd:2.4-8100020261209200150.489197e6"
		el8Range  = ">=0,<0:2.4.37-65.module+el8.10.0+25535+bfebd4b2.14"
		el9Fix    = "0:2.4.62-13.el9_9.10"
		el9Range  = ">=0,<0:2.4.62-13.el9_9.10"
		anyRange  = ">=2.4.17,<2.4.72"
	)
	knowledge := app.FaultlineKnowledge{
		FaultlineID: "fl-1", CVE: "CVE-2026-33006",
		AffectedRanges: []string{el8Range, el9Range, anyRange},
		Fixes: []app.FixedVersion{
			{Package: "httpd", Version: el8Module, Ecosystem: "rpm"},
			{Package: "httpd", Version: el9Fix, Ecosystem: "rpm"},
		},
	}
	assess := func(t *testing.T, comp domain.MatchedComponent) app.FindingAssessment {
		t.Helper()
		repo := newRepo()
		f := identified(t, "fnd-1", "rel-1", "fl-1", "CVE-2026-33006")
		if _, err := f.AbsorbComponent(comp); err != nil {
			t.Fatalf("absorb: %v", err)
		}
		repo.seed(f)
		read := app.NewReadService(repo, fakeProjection{}, nil, 0).WithKnowledge(stubKnowledge{k: knowledge})
		a, err := read.GetFindingAssessment(context.Background(), "fnd-1")
		if err != nil {
			t.Fatalf("assessment: %v", err)
		}
		return a
	}

	el9 := assess(t, domain.MatchedComponent{PURL: "pkg:rpm/redhat/httpd@2.4.62-13.el9_8.9", Name: "httpd", Version: "2.4.62-13.el9_8.9", Ecosystem: "rpm"})
	if len(el9.Knowledge.Fixes) != 1 || el9.Knowledge.Fixes[0].Version != el9Fix {
		t.Errorf("el9 fixes = %+v, want only %s", el9.Knowledge.Fixes, el9Fix)
	}
	if got := el9.Knowledge.AffectedRanges; len(got) != 2 || got[0] != el9Range || got[1] != anyRange {
		t.Errorf("el9 ranges = %v, want the el9 range and the unplaced one", got)
	}

	el8 := assess(t, domain.MatchedComponent{PURL: "pkg:rpm/redhat/httpd@2.4.37-65.module+el8.10.0+24755+06195b95.10", Name: "httpd", Version: "2.4.37-65.module+el8.10.0+24755+06195b95.10", Ecosystem: "rpm"})
	if len(el8.Knowledge.Fixes) != 1 || el8.Knowledge.Fixes[0].Version != el8Module {
		t.Errorf("el8 fixes = %+v, want only the el8 module", el8.Knowledge.Fixes)
	}
	if got := el8.Knowledge.AffectedRanges; len(got) != 2 || got[0] != el8Range || got[1] != anyRange {
		t.Errorf("el8 ranges = %v", got)
	}

	// A component whose major cannot be read excludes nothing.
	plain := assess(t, domain.MatchedComponent{PURL: "pkg:generic/httpd@2.4.50", Name: "httpd", Version: "2.4.50"})
	if len(plain.Knowledge.AffectedRanges) != 3 {
		t.Errorf("unplaced component ranges = %v, want all three", plain.Knowledge.AffectedRanges)
	}
}

// EDR-VEX-02 D25, owner rule 2026-12-21: a Rocky image is shown the Rocky advisory first and
// Red Hat's only when Rocky's is not known; a Red Hat image is shown Red Hat's.
func TestGetFindingAssessment_ChoosesTheInstalledVendorsAdvisoryFirst(t *testing.T) {
	const build = "2.4.62-13.el9_9.10"
	assess := func(t *testing.T, purlVendor string, fixes []app.FixedVersion, apps []app.Applicability) map[string]string {
		t.Helper()
		repo := newRepo()
		f := identified(t, "fnd-1", "rel-1", "fl-1", "CVE-2026-33006")
		for _, name := range []string{"httpd", "httpd-core", "mod_ssl", "mod_http2", "mod_md"} {
			purl := "pkg:" + purlVendor + "/" + name + "@2.4.62-13.el9_8.9"
			if _, err := f.AbsorbComponent(domain.MatchedComponent{PURL: purl, Name: name, Version: "2.4.62-13.el9_8.9"}); err != nil {
				t.Fatalf("absorb: %v", err)
			}
		}
		repo.seed(f)
		read := app.NewReadService(repo, fakeProjection{}, nil, 0).WithKnowledge(stubKnowledge{k: app.FaultlineKnowledge{
			FaultlineID: "fl-1", CVE: "CVE-2026-33006", Fixes: fixes, Applicabilities: apps,
		}})
		a, err := read.GetFindingAssessment(context.Background(), "fnd-1")
		if err != nil {
			t.Fatalf("assessment: %v", err)
		}
		out := map[string]string{}
		for _, fx := range a.Knowledge.Fixes {
			out[fx.Package] = fx.Advisory
		}
		return out
	}
	fixes := []app.FixedVersion{
		{Package: "httpd", Version: "0:" + build, Advisory: "RHSA-2026:0001,RLSA-2026:0002"},
		{Package: "httpd-core", Version: "0:" + build}, // no id of its own: same source build
		{Package: "mod_ssl", Version: "1:" + build},    // same build under another epoch
		{Package: "mod_http2", Version: "0:2.0.26-5.el9", Advisory: "RHSA-2026:0003"},
		{Package: "mod_md", Version: "2.4.26-1.el9", Advisory: "XSA-1"}, // an id of no known series
	}
	stated := []app.Applicability{
		{Package: "httpd", Status: "fixed", Advisory: "RHSA-2026:0009"}, // no scope: not applicable here
	}

	rocky := assess(t, "rpm/rocky", fixes, stated)
	for pkg, want := range map[string]string{
		"httpd": "RLSA-2026:0002", "httpd-core": "RLSA-2026:0002", "mod_ssl": "RLSA-2026:0002",
		"mod_http2": "RHSA-2026:0003", // Rocky's is not known: Red Hat's is the fallback
		"mod_md":    "XSA-1",          // nothing better: what the source gave is still shown
	} {
		if rocky[pkg] != want {
			t.Errorf("rocky image: %s advisory = %q, want %q", pkg, rocky[pkg], want)
		}
	}

	redhat := assess(t, "rpm/redhat", fixes, stated)
	if redhat["httpd"] != "RHSA-2026:0001" || redhat["httpd-core"] != "RHSA-2026:0001" || redhat["mod_ssl"] != "RHSA-2026:0001" {
		t.Errorf("red hat image: %v, want the Red Hat advisory on the build", redhat)
	}

	// A component of no rpm vendor still gets Red Hat's, then whatever was given.
	generic := assess(t, "generic", fixes, nil)
	if generic["httpd"] != "RHSA-2026:0001" || generic["httpd-core"] != "" || generic["mod_md"] != "XSA-1" {
		t.Errorf("generic component: %v", generic)
	}

	// No fixes at all: nothing to label.
	if none := assess(t, "rpm/rocky", nil, stated); len(none) != 0 {
		t.Errorf("no fixes → %v", none)
	}
}
