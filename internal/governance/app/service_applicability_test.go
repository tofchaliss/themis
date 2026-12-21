package app_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/themis-project/themis/internal/governance/app"
	"github.com/themis-project/themis/internal/governance/domain"
	"github.com/themis-project/themis/internal/kernel/value"
)

// --- EDR-VEX-01 D4: vendor VEX suppression overlay -----------------------------------

// withComponent seeds an Identified Finding carrying one matched component (PURL + name), so a
// vendor VEX statement can be matched against it.
func withComponent(t *testing.T, id, rel, fl, cve, purl, name string) domain.Finding {
	t.Helper()
	f := identified(t, id, rel, fl, cve)
	// The version carries an `elN` marker so the release is PLACEABLE (EDR-VEX-02 D6): without
	// one, nothing on the Finding says which distro major it is, applicability is `unknown`, and
	// a vendor statement is correctly blocked. Every raise-path test below therefore needs it.
	if _, err := f.AbsorbComponent(domain.MatchedComponent{
		PURL: purl, Name: name, Version: "1.0.2k-16.el8_10",
	}); err != nil {
		t.Fatalf("absorb: %v", err)
	}
	return f
}

// notAffected builds a statement scoped to the release the helpers above create (el8), so a test
// written about the RAISE path still exercises it. Use notAffectedScoped for the blocked paths.
func notAffected(pkg, justification string) app.Applicability {
	return notAffectedScoped(pkg, justification, value.FamilyEnterpriseLinux, "8")
}

func notAffectedScoped(pkg, justification, family, major string) app.Applicability {
	return app.Applicability{
		Package: pkg, Status: "not_affected", Justification: justification,
		Scope: value.ProductScope{Family: family, Major: major},
	}
}

// A vendor not_affected statement covering a Finding's component raises a SYSTEM not_affected
// Proposal — flagged for review, never auto-decided (EDR-VEX-01 D4).
func TestReactToEnrichment_ApplicabilityRaisesSystemNotAffected(t *testing.T) {
	repo := newRepo()
	repo.seed(withComponent(t, "fnd-1", "rel-1", "fl-1", "CVE-2024-1", "pkg:rpm/openssl@1.0.2", "openssl"))
	s := writeSvc(repo) // no policies → never auto-accept

	sig := app.EnrichmentSignal{
		FaultlineID:     "fl-1",
		Applicabilities: []app.Applicability{notAffected("pkg:rpm/openssl", "vulnerable_code_not_present")}, // PURL-prefix match
	}
	if err := s.ReactToEnrichment(context.Background(), sig); err != nil {
		t.Fatalf("react: %v", err)
	}
	if got := noteTypes(repo.lastNotes); !eq(got, []string{app.EventProposalRaised}) {
		t.Errorf("notes = %v, want [proposal_raised]", got)
	}
	f := repo.byID["fnd-1"]
	if f.Stage() != domain.StageUnderInvestigation {
		t.Errorf("stage = %q, want under_investigation (flagged for review)", f.Stage())
	}
	if _, ok := f.CurrentPosition(); ok {
		t.Error("vendor VEX must never auto-establish a Position")
	}
	p := f.Proposals()[0]
	if p.Stance() != domain.StanceNotAffected || p.Proposer().Kind != domain.ActorSystem {
		t.Errorf("proposal = %+v, want system not_affected", p)
	}
}

// With a Governance policy that auto-accepts not_affected, the suppression completes: the
// Finding's Position flips to not_affected — the EDR-VEX-01 payoff.
func TestReactToEnrichment_ApplicabilitySuppressesUnderPolicy(t *testing.T) {
	repo := newRepo()
	repo.seed(withComponent(t, "fnd-1", "rel-1", "fl-1", "CVE-2024-1", "pkg:rpm/openssl@1.0.2", "openssl"))
	policy := domain.NewPolicyRule("auto-not-affected", domain.StanceNotAffected)
	s := writeSvc(repo, policy)

	sig := app.EnrichmentSignal{FaultlineID: "fl-1", Applicabilities: []app.Applicability{notAffected("openssl", "")}} // bare-name match, empty justification
	if err := s.ReactToEnrichment(context.Background(), sig); err != nil {
		t.Fatalf("react: %v", err)
	}
	want := []string{app.EventProposalRaised, app.EventProposalAccepted, app.EventPositionEstablished}
	if got := noteTypes(repo.lastNotes); !eq(got, want) {
		t.Errorf("notes = %v, want %v", got, want)
	}
	pos, ok := repo.byID["fnd-1"].CurrentPosition()
	if !ok || pos.Stance() != domain.StanceNotAffected {
		t.Errorf("position = %+v ok=%v, want not_affected", pos, ok)
	}
}

// A vendor statement that covers no component of the Finding raises nothing.
func TestReactToEnrichment_ApplicabilityNoMatchSkips(t *testing.T) {
	repo := newRepo()
	repo.seed(withComponent(t, "fnd-1", "rel-1", "fl-1", "CVE-2024-1", "pkg:rpm/openssl@1.0.2", "openssl"))
	s := writeSvc(repo)

	sig := app.EnrichmentSignal{FaultlineID: "fl-1", Applicabilities: []app.Applicability{notAffected("zlib", "")}}
	if err := s.ReactToEnrichment(context.Background(), sig); err != nil {
		t.Fatal(err)
	}
	if repo.saveCalls != 0 {
		t.Error("a non-covering vendor statement must not write")
	}
}

// Only not_affected statements suppress; affected and empty-package statements are ignored.
func TestReactToEnrichment_ApplicabilityIgnoresNonNotAffected(t *testing.T) {
	repo := newRepo()
	repo.seed(withComponent(t, "fnd-1", "rel-1", "fl-1", "CVE-2024-1", "pkg:rpm/openssl@1.0.2", "openssl"))
	s := writeSvc(repo)

	sig := app.EnrichmentSignal{FaultlineID: "fl-1", Applicabilities: []app.Applicability{
		{Package: "openssl", Status: "affected"}, // not a suppression
		{Package: "", Status: "not_affected"},    // empty package — filtered out
	}}
	if err := s.ReactToEnrichment(context.Background(), sig); err != nil {
		t.Fatal(err)
	}
	if repo.saveCalls != 0 {
		t.Error("affected / empty-package statements must not raise a proposal")
	}
}

// A re-delivery of the same vendor statement raises no duplicate and performs no write.
func TestReactToEnrichment_ApplicabilityIdempotent(t *testing.T) {
	repo := newRepo()
	repo.seed(withComponent(t, "fnd-1", "rel-1", "fl-1", "CVE-2024-1", "pkg:rpm/openssl@1.0.2", "openssl"))
	s := writeSvc(repo)
	ctx := context.Background()
	sig := app.EnrichmentSignal{FaultlineID: "fl-1", Applicabilities: []app.Applicability{notAffected("openssl", "just")}}

	if err := s.ReactToEnrichment(ctx, sig); err != nil {
		t.Fatal(err)
	}
	saves := repo.saveCalls
	if err := s.ReactToEnrichment(ctx, sig); err != nil {
		t.Fatal(err)
	}
	if repo.saveCalls != saves {
		t.Errorf("re-delivery wrote (%d → %d); want idempotent", saves, repo.saveCalls)
	}
	if n := len(repo.byID["fnd-1"].Proposals()); n != 1 {
		t.Errorf("proposals = %d, want 1", n)
	}
}

// The FindingsByFaultline error in the applicability path propagates — reached when a
// not_affected statement is present but no severity/withdrawn re-prioritization is.
func TestReactToEnrichment_ApplicabilityByFaultlineErrorPropagates(t *testing.T) {
	fe := newRepo()
	fe.byFaultlineErr = errors.New("db down")
	sig := app.EnrichmentSignal{FaultlineID: "fl-1", Applicabilities: []app.Applicability{notAffected("openssl", "")}}
	if err := writeSvc(fe).ReactToEnrichment(context.Background(), sig); err == nil {
		t.Error("byFaultline error in the applicability path must propagate")
	}
}

// A proposal-build failure in the applicability path (here a zero clock) propagates.
func TestReactToEnrichment_ApplicabilityProposalBuildErrorPropagates(t *testing.T) {
	repo := newRepo()
	repo.seed(withComponent(t, "fnd-1", "rel-1", "fl-1", "CVE-2024-1", "pkg:rpm/openssl@1.0.2", "openssl"))
	badClock := app.NewFindingService(repo, &seqIDs{}, zeroClock{})
	sig := app.EnrichmentSignal{FaultlineID: "fl-1", Applicabilities: []app.Applicability{notAffected("openssl", "")}}
	if err := badClock.ReactToEnrichment(context.Background(), sig); err == nil {
		t.Error("zero-clock proposal build in the applicability path must error")
	}
}

// THE DECIDED MATRIX (EDR-VEX-02 validation order), at the Governance seam where it decides
// whether a Finding can be cleared. The release is placeable at el8 in every case; only the
// vendor's stated scope varies.
func TestReactToEnrichment_ApplicabilityMatrix(t *testing.T) {
	for _, tc := range []struct {
		name       string
		family     string
		major      string
		wantRaised bool
		why        string
	}{
		{"RHEL 8 — same family and major", value.FamilyEnterpriseLinux, "8", true,
			"the ~90 statements that genuinely apply to a Rocky 8.10 estate"},
		{"RHEL 7 — different major", value.FamilyEnterpriseLinux, "7", false,
			"THE measured defect: visible on the card, but cannot clear the Finding"},
		{"OpenShift Pipelines — different product", "openshift_pipelines", "1", false,
			"a KNOWN different product; note the major of 1 is never compared as an OS major"},
		{"unreadable scope — epistemic uncertainty", "", "", false,
			"blocked for the same fail-safe reason an unknown claim class acts as carrier"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := newRepo()
			repo.seed(withComponent(t, "fnd-1", "rel-1", "fl-1", "CVE-2024-1", "pkg:rpm/openssl@1.0.2", "openssl"))
			s := writeSvc(repo)

			err := s.ReactToEnrichment(context.Background(), app.EnrichmentSignal{
				FaultlineID: "fl-1",
				Applicabilities: []app.Applicability{
					notAffectedScoped("openssl", "vulnerable_code_not_present", tc.family, tc.major),
				},
			})
			if err != nil {
				t.Fatalf("react: %v", err)
			}
			var raised bool
			for _, p := range repo.byID["fnd-1"].Proposals() {
				if p.Stance() == domain.StanceNotAffected {
					raised = true
				}
			}
			if raised != tc.wantRaised {
				t.Errorf("not_affected proposal raised = %v, want %v — %s", raised, tc.wantRaised, tc.why)
			}
		})
	}
}

// D1/D8: a blocked statement is not mutated and not discarded. The vendor's own words survive
// exactly as received — Themis records its determination elsewhere, never by editing the evidence.
func TestReactToEnrichment_BlockedStatementIsNeitherMutatedNorDiscarded(t *testing.T) {
	repo := newRepo()
	repo.seed(withComponent(t, "fnd-1", "rel-1", "fl-1", "CVE-2024-1", "pkg:rpm/httpd@2.4", "httpd"))
	stmt := notAffectedScoped("httpd", "Red Hat: not affected in Red Hat Enterprise Linux 7",
		value.FamilyEnterpriseLinux, "7")
	before := stmt

	if err := writeSvc(repo).ReactToEnrichment(context.Background(), app.EnrichmentSignal{
		FaultlineID: "fl-1", Applicabilities: []app.Applicability{stmt},
	}); err != nil {
		t.Fatalf("react: %v", err)
	}
	if stmt != before {
		t.Errorf("the vendor statement was mutated: %+v, was %+v", stmt, before)
	}
	if stmt.Status != "not_affected" {
		t.Errorf("Status = %q — the vendor's assertion must never carry Themis's determination", stmt.Status)
	}
}

// A release nothing can place (no `elN` marker anywhere on the Finding) yields `unknown`, so even
// a statement that would otherwise match is blocked. Fail-safe: an unplaceable release must not
// be suppressed by a statement Themis cannot confirm applies to it.
func TestReactToEnrichment_UnplaceableReleaseBlocks(t *testing.T) {
	repo := newRepo()
	f := identified(t, "fnd-1", "rel-1", "fl-1", "CVE-2024-1")
	if _, err := f.AbsorbComponent(domain.MatchedComponent{
		PURL: "pkg:pypi/requests@2.31.0", Name: "requests", Version: "2.31.0", // no EL marker
	}); err != nil {
		t.Fatalf("absorb: %v", err)
	}
	repo.seed(f)
	if err := writeSvc(repo).ReactToEnrichment(context.Background(), app.EnrichmentSignal{
		FaultlineID:     "fl-1",
		Applicabilities: []app.Applicability{notAffected("requests", "vulnerable_code_not_present")},
	}); err != nil {
		t.Fatalf("react: %v", err)
	}
	for _, p := range repo.byID["fnd-1"].Proposals() {
		if p.Stance() == domain.StanceNotAffected {
			t.Error("an unplaceable release must not be suppressed by a vendor statement")
		}
	}
}

// DEF_VEX_COVERING_FIRST_MATCH — the regression for D7's second half: selection among the
// statements covering one package must be by APPLICABILITY, not by array position.
//
// The concrete case, and it is the common one on this estate. Red Hat states httpd not_affected
// for RHEL 7 AND for RHEL 8. Before D7 the dedup key was the package name alone, so only one of
// them survived; now both are kept — and they sort by scope, so major 7 comes FIRST. A first-match
// reader on a Rocky 8.10 release therefore picks the RHEL 7 statement, determines `not_applicable`,
// and blocks — discarding the RHEL 8 statement sitting directly behind it, which applies exactly.
//
// Two correct halves (keep every product · block what does not apply) composing into a false
// negative. The order is deliberately 7-then-8 here because that is the order the view produces.
func TestReactToEnrichment_PicksApplicableStatementNotTheFirstOne(t *testing.T) {
	repo := newRepo()
	repo.seed(withComponent(t, "fnd-1", "rel-1", "fl-1", "CVE-2024-1", "pkg:rpm/httpd@2.4", "httpd"))
	s := writeSvc(repo) // no policies → raise only, never auto-accept

	if err := s.ReactToEnrichment(context.Background(), app.EnrichmentSignal{
		FaultlineID: "fl-1",
		Applicabilities: []app.Applicability{
			notAffectedScoped("httpd", "not affected in Red Hat Enterprise Linux 7", value.FamilyEnterpriseLinux, "7"),
			notAffectedScoped("httpd", "not affected in Red Hat Enterprise Linux 8", value.FamilyEnterpriseLinux, "8"),
		},
	}); err != nil {
		t.Fatalf("react: %v", err)
	}

	props := repo.byID["fnd-1"].Proposals()
	var raised []string
	for _, p := range props {
		if p.Stance() == domain.StanceNotAffected {
			raised = append(raised, p.Rationale())
		}
	}
	if len(raised) != 1 {
		t.Fatalf("not_affected proposals = %d (%v), want 1 raised from the APPLICABLE statement", len(raised), raised)
	}
	// The rationale carries the vendor justification, so it identifies WHICH statement was used.
	if !strings.Contains(raised[0], "Enterprise Linux 8") {
		t.Errorf("rationale = %q, want the RHEL 8 statement — the RHEL 7 one does not apply to this release", raised[0])
	}
}

// The mirror: when NO covering statement is applicable, nothing is raised. The fallback exists so
// the block is made against a statement that was really seen, not so it can be acted on.
func TestReactToEnrichment_NoApplicableStatementRaisesNothing(t *testing.T) {
	repo := newRepo()
	repo.seed(withComponent(t, "fnd-1", "rel-1", "fl-1", "CVE-2024-1", "pkg:rpm/httpd@2.4", "httpd"))

	if err := writeSvc(repo).ReactToEnrichment(context.Background(), app.EnrichmentSignal{
		FaultlineID: "fl-1",
		Applicabilities: []app.Applicability{
			notAffectedScoped("httpd", "RHEL 7", value.FamilyEnterpriseLinux, "7"),
			notAffectedScoped("httpd", "RHEL 9", value.FamilyEnterpriseLinux, "9"),
			notAffectedScoped("httpd", "OpenShift Pipelines", "redhat/openshift_pipelines", "1"),
		},
	}); err != nil {
		t.Fatalf("react: %v", err)
	}
	for _, p := range repo.byID["fnd-1"].Proposals() {
		if p.Stance() == domain.StanceNotAffected {
			t.Errorf("raised %q — no statement applies to this release", p.Rationale())
		}
	}
}

// DEF_VEX_UNKNOWN_CONFLATES_TWO_UNCERTAINTIES (EDR-VEX-02 D11): an unplaceable RELEASE reports
// `not_comparable`, not `unknown`, so a reviewer can tell "Red Hat said nothing readable" from
// "Red Hat was perfectly clear and we cannot place our own release".
//
// The measured case, reproduced exactly: a Finding carrying a Maven artifact — no `elN` build
// anywhere — against Red Hat statements naming a Quarkus product. Before the fix all of them
// reported `unknown`, which is why six identical rows appeared with nothing distinguishing a
// clear vendor statement from a missing one.
//
// Both properties are asserted together on purpose: the WORD must change AND the behaviour must
// not. not_comparable is non-clearing exactly like unknown, so nothing becomes suppressible.
func TestGetFindingAssessment_UnplaceableReleaseIsNotComparable(t *testing.T) {
	repo := newRepo()
	f := identified(t, "fnd-1", "rel-1", "fl-1", "CVE-2024-1")
	if _, err := f.AbsorbComponent(domain.MatchedComponent{
		PURL: "pkg:maven/org.springframework/spring-web@5.3.39", Name: "spring-web", Version: "5.3.39",
	}); err != nil {
		t.Fatalf("absorb: %v", err)
	}
	repo.seed(f)

	kn := stubKnowledge{k: app.FaultlineKnowledge{
		FaultlineID: "fl-1", CVE: "CVE-2024-1",
		Applicabilities: []app.Applicability{
			// The vendor was CLEAR — a readable product scope.
			notAffectedScoped("spring-web", "Red Hat: not affected in Red Hat build of Apache Camel 4 for Quarkus 3",
				"quarkus", "3"),
			// The vendor said nothing placeable — a genuinely different situation.
			{Package: "spring-web", Status: "not_affected", Justification: "Red Hat: not affected"},
		},
	}}
	read := app.NewReadService(repo, fakeProjection{}, nil, 0).WithKnowledge(kn)
	a, err := read.GetFindingAssessment(context.Background(), "fnd-1")
	if err != nil {
		t.Fatalf("assessment: %v", err)
	}
	want := []string{"not_comparable", "unknown"}
	for i, w := range want {
		if got := a.VendorStatements[i].Applicability; got != w {
			t.Errorf("statement %d (%q) = %q, want %q", i, a.VendorStatements[i].Justification, got, w)
		}
	}

	// The behaviour half: neither may suppress.
	if err := writeSvc(repo).ReactToEnrichment(context.Background(), app.EnrichmentSignal{
		FaultlineID: "fl-1", Applicabilities: kn.k.Applicabilities,
	}); err != nil {
		t.Fatalf("react: %v", err)
	}
	for _, p := range repo.byID["fnd-1"].Proposals() {
		if p.Stance() == domain.StanceNotAffected {
			t.Error("a not_comparable statement must not suppress — a new state is not a new escape hatch")
		}
	}
}

// DEF_GOV_RELEASE_SCOPE_FROM_FINDING (EDR-VEX-02 D12): when a Finding's OWN components cannot
// place the release, the release's own scope is used — so a statement about a DIFFERENT major
// reads `not_applicable` rather than `not_comparable`.
//
// The measured case: release 7bc21a1b carries 688 of 721 components at `el8`, and a Java Finding
// on it reported `not_comparable` against Red Hat's `enterprise-linux 9` statements. The truth
// available to Themis was `not_applicable` — 9 is not 8 — and a reviewer can act on that.
func TestGetFindingAssessment_FallsBackToTheReleaseScope(t *testing.T) {
	repo := newRepo()
	f := identified(t, "fnd-1", "rel-1", "fl-1", "CVE-2024-1")
	if _, err := f.AbsorbComponent(domain.MatchedComponent{
		PURL: "pkg:maven/org.apache.xbean/xbean@4.5", Name: "xbean", Version: "4.5", // no elN
	}); err != nil {
		t.Fatalf("absorb: %v", err)
	}
	repo.seed(f)
	// The WIDE evidence: the release itself is enterprise-linux 8.
	repo.releaseScope = value.ProductScope{Family: value.FamilyEnterpriseLinux, Major: "8"}

	kn := stubKnowledge{k: app.FaultlineKnowledge{
		FaultlineID: "fl-1", CVE: "CVE-2024-1",
		Applicabilities: []app.Applicability{
			notAffectedScoped("xbean", "Red Hat: not affected in Red Hat Enterprise Linux 9",
				value.FamilyEnterpriseLinux, "9"),
			notAffectedScoped("xbean", "Red Hat: not affected in Red Hat Enterprise Linux 8",
				value.FamilyEnterpriseLinux, "8"),
			notAffectedScoped("xbean", "Red Hat: not affected in Camel for Quarkus", "camel_quarkus", "3"),
		},
	}}
	read := app.NewReadService(repo, fakeProjection{}, nil, 0).WithKnowledge(kn)
	a, err := read.GetFindingAssessment(context.Background(), "fnd-1")
	if err != nil {
		t.Fatalf("assessment: %v", err)
	}
	// A KNOWN mismatch, the applicable one, and a genuinely other product — three answers where
	// before there was one word for all of them.
	want := []string{"not_applicable", "applicable", "not_applicable"}
	for i, w := range want {
		if got := a.VendorStatements[i].Applicability; got != w {
			t.Errorf("statement %d (%q) = %q, want %q", i, a.VendorStatements[i].Justification, got, w)
		}
	}
	if repo.releaseScopeFor != "rel-1" {
		t.Errorf("asked about release %q, want rel-1 — the scope must come from THIS Finding's release",
			repo.releaseScopeFor)
	}
}

// The narrow evidence WINS, and the repository is never asked. This is what makes the change
// additive: a Finding that already placed its release keeps exactly the scope it had, so no
// existing `applicable` or `not_applicable` verdict can move.
func TestReleaseScopeFallbackIsOnlyUsedWhenTheFindingCannotPlace(t *testing.T) {
	repo := newRepo()
	// An el8 component places the release from the Finding itself.
	repo.seed(withComponent(t, "fnd-1", "rel-1", "fl-1", "CVE-2024-1", "pkg:rpm/rocky/httpd@2.4", "httpd"))
	// A CONTRADICTORY wide answer, which must never be consulted.
	repo.releaseScope = value.ProductScope{Family: value.FamilyEnterpriseLinux, Major: "9"}

	kn := stubKnowledge{k: app.FaultlineKnowledge{
		FaultlineID: "fl-1", CVE: "CVE-2024-1",
		Applicabilities: []app.Applicability{
			notAffectedScoped("httpd", "in RHEL 8", value.FamilyEnterpriseLinux, "8"),
		},
	}}
	read := app.NewReadService(repo, fakeProjection{}, nil, 0).WithKnowledge(kn)
	a, err := read.GetFindingAssessment(context.Background(), "fnd-1")
	if err != nil {
		t.Fatalf("assessment: %v", err)
	}
	if got := a.VendorStatements[0].Applicability; got != "applicable" {
		t.Errorf("applicability = %q, want applicable — the Finding's own el8 component decides", got)
	}
	if repo.releaseScopeFor != "" {
		t.Errorf("the repository was consulted (%q) although the Finding placed its own release",
			repo.releaseScopeFor)
	}
}

// A repository error degrades to today's behaviour rather than failing the read. An applicability
// determination is not worth failing an assessment over, and the fail-safe direction is unchanged:
// an unplaced release yields `not_comparable`, which cannot clear anything.
func TestReleaseScopeErrorDegradesToNotComparable(t *testing.T) {
	repo := newRepo()
	f := identified(t, "fnd-1", "rel-1", "fl-1", "CVE-2024-1")
	if _, err := f.AbsorbComponent(domain.MatchedComponent{
		PURL: "pkg:maven/x/xbean@4.5", Name: "xbean", Version: "4.5",
	}); err != nil {
		t.Fatalf("absorb: %v", err)
	}
	repo.seed(f)
	repo.releaseScopeErr = errors.New("pool exhausted")

	kn := stubKnowledge{k: app.FaultlineKnowledge{
		FaultlineID: "fl-1", CVE: "CVE-2024-1",
		Applicabilities: []app.Applicability{
			notAffectedScoped("xbean", "in RHEL 9", value.FamilyEnterpriseLinux, "9"),
		},
	}}
	read := app.NewReadService(repo, fakeProjection{}, nil, 0).WithKnowledge(kn)
	a, err := read.GetFindingAssessment(context.Background(), "fnd-1")
	if err != nil {
		t.Fatalf("assessment must not fail on a scope-lookup error: %v", err)
	}
	if got := a.VendorStatements[0].Applicability; got != "not_comparable" {
		t.Errorf("applicability = %q, want not_comparable on a lookup failure", got)
	}
}

// The RAISE path uses the same resolution, so the drawer and the decision cannot disagree about
// one statement. With the release resolved from the wide evidence, an applicable statement on a
// Finding that places nothing itself now raises — where before it was blocked as uncomparable.
func TestReactToEnrichment_ReleaseScopeFallbackUnblocksTheRaise(t *testing.T) {
	repo := newRepo()
	f := identified(t, "fnd-1", "rel-1", "fl-1", "CVE-2024-1")
	if _, err := f.AbsorbComponent(domain.MatchedComponent{
		PURL: "pkg:maven/x/xbean@4.5", Name: "xbean", Version: "4.5", // places nothing
	}); err != nil {
		t.Fatalf("absorb: %v", err)
	}
	repo.seed(f)
	repo.releaseScope = value.ProductScope{Family: value.FamilyEnterpriseLinux, Major: "8"}

	if err := writeSvc(repo).ReactToEnrichment(context.Background(), app.EnrichmentSignal{
		FaultlineID: "fl-1",
		Applicabilities: []app.Applicability{
			notAffectedScoped("xbean", "in RHEL 9", value.FamilyEnterpriseLinux, "9"),
			notAffectedScoped("xbean", "in RHEL 8", value.FamilyEnterpriseLinux, "8"),
		},
	}); err != nil {
		t.Fatalf("react: %v", err)
	}
	var raised []string
	for _, p := range repo.byID["fnd-1"].Proposals() {
		if p.Stance() == domain.StanceNotAffected {
			raised = append(raised, p.Rationale())
		}
	}
	if len(raised) != 1 || !strings.Contains(raised[0], "RHEL 8") {
		t.Errorf("raised %v, want exactly the RHEL 8 statement — the release resolves to 8", raised)
	}
}

// EDR-VEX-02 D2, the VISIBLE half: a blocked statement must still reach the reviewer. It raises
// no Proposal — the block is structural — so without the assessment carrying it, "Red Hat said
// nothing" and "Red Hat spoke about another product" would look identical.
//
// The three facts stay in three fields: the vendor's words, the scope the VENDOR stated, and
// Themis's determination. None overwrites another.
func TestGetFindingAssessment_VendorStatementsCarryThemisDetermination(t *testing.T) {
	repo := newRepo()
	repo.seed(withComponent(t, "fnd-1", "rel-1", "fl-1", "CVE-2023-31122", "pkg:rpm/rocky/httpd@2.4", "httpd"))
	kn := stubKnowledge{k: app.FaultlineKnowledge{
		FaultlineID: "fl-1", CVE: "CVE-2023-31122",
		Applicabilities: []app.Applicability{
			notAffectedScoped("httpd", "Red Hat: not affected in Red Hat Enterprise Linux 7",
				value.FamilyEnterpriseLinux, "7"),
			notAffectedScoped("httpd", "Red Hat: not affected in Red Hat Enterprise Linux 8",
				value.FamilyEnterpriseLinux, "8"),
			notAffectedScoped("httpd", "Red Hat: not affected in OpenShift Pipelines",
				"openshift_pipelines", "1"),
			{Package: "httpd", Status: "not_affected", Justification: "no scope stated"},
		},
	}}
	read := app.NewReadService(repo, fakeProjection{}, nil, 0).WithKnowledge(kn)
	a, err := read.GetFindingAssessment(context.Background(), "fnd-1")
	if err != nil {
		t.Fatalf("assessment: %v", err)
	}
	if len(a.VendorStatements) != 4 {
		t.Fatalf("vendor statements = %d, want all 4 carried — none is discarded for being inapplicable",
			len(a.VendorStatements))
	}
	want := []string{"not_applicable", "applicable", "not_applicable", "unknown"}
	for i, w := range want {
		if got := a.VendorStatements[i].Applicability; got != w {
			t.Errorf("statement %d (%q) applicability = %q, want %q",
				i, a.VendorStatements[i].Justification, got, w)
		}
	}
	// The vendor's own words survive verbatim beside Themis's conclusion (D1/D8).
	for _, v := range a.VendorStatements {
		if v.Status != "not_affected" {
			t.Errorf("status = %q — the vendor's assertion must never carry Themis's determination", v.Status)
		}
	}
	// And the scope shown is the VENDOR's, not a rewritten one.
	if a.VendorStatements[0].ScopeMajor != "7" || a.VendorStatements[1].ScopeMajor != "8" {
		t.Errorf("scopes = %q/%q, want the vendor's 7 and 8",
			a.VendorStatements[0].ScopeMajor, a.VendorStatements[1].ScopeMajor)
	}
}

func scopedStatement(pkg, status, family, major string) app.Applicability {
	return app.Applicability{
		Package: pkg, Status: status, Justification: "Red Hat: " + status + " in Red Hat Enterprise Linux " + major,
		Scope: value.ProductScope{Family: family, Major: major},
	}
}

// EDR-VEX-02 D15 + D18: with the whole vendor record kept (D13), an APPLICABLE `not_affected`
// proposes not_affected and an applicable `will_not_fix` / `fix_deferred` / `out_of_support`
// proposes accepted_risk (the vendor ships no fix; the enterprise's stance is its own to take).
// A `fixed`, `affected` or `under_investigation` statement is information for the engineer and
// changes nothing in Governance — the CVE-2026-33006 fixture stays open under a `fixed` statement
// exactly as it did with none. None of them ever auto-accepts.
func TestReactToEnrichment_OnlyNotAffectedRaisesAmongTheStatuses(t *testing.T) {
	for _, tc := range []struct {
		status     string
		wantRaised bool
		wantStance domain.Stance
	}{
		{"not_affected", true, domain.StanceNotAffected}, {"fixed", false, ""}, {"will_not_fix", true, domain.StanceAcceptedRisk}, {"affected", false, ""},
		{"fix_deferred", true, domain.StanceAcceptedRisk}, {"out_of_support", true, domain.StanceAcceptedRisk}, {"under_investigation", false, ""},
	} {
		t.Run(tc.status, func(t *testing.T) {
			repo := newRepo()
			repo.seed(withComponent(t, "fnd-1", "rel-1", "fl-1", "CVE-2026-33006", "pkg:rpm/rocky/httpd@2.4.37-65.el8", "httpd"))
			s := writeSvc(repo, domain.AutoAcceptObservedNotAffectedPolicy())
			st := scopedStatement("httpd", tc.status, value.FamilyEnterpriseLinux, "8")
			if tc.status == "fixed" {
				st.Advisory, st.FixedVersion = "RHSA-2026:1", "httpd-2.4.37-66.el8"
			}
			if err := s.ReactToEnrichment(context.Background(), app.EnrichmentSignal{FaultlineID: "fl-1", Applicabilities: []app.Applicability{st}}); err != nil {
				t.Fatalf("react: %v", err)
			}
			got := repo.byID["fnd-1"]
			if raised := len(got.Proposals()) > 0; raised != tc.wantRaised {
				t.Fatalf("%s applicable: proposals = %+v, want raised=%v", tc.status, got.Proposals(), tc.wantRaised)
			}
			if tc.wantRaised {
				p := got.Proposals()[0]
				if p.Stance() != tc.wantStance || !strings.Contains(p.Rationale(), tc.status) || p.EvidenceTrust() != value.TrustAsserted {
					t.Fatalf("%s: proposal = stance %s rationale %q trust %s; want %s with the status in the rationale, Asserted", tc.status, p.Stance(), p.Rationale(), p.EvidenceTrust(), tc.wantStance)
				}
				if tc.wantStance == domain.StanceAcceptedRisk && !strings.HasPrefix(string(p.ID()), "vexwnf:") {
					t.Fatalf("%s: proposal id %q must carry the vexwnf: prefix the watcher recognizes", tc.status, p.ID())
				}
			}
			if _, decided := got.CurrentPosition(); decided {
				t.Fatalf("%s: a vendor statement is Asserted evidence and never auto-accepts", tc.status)
			}
		})
	}
}

// D14 on the projection: a `fixed` statement carries its advisory and build to the assessment.
func TestGetFindingAssessment_VendorStatementsCarryAdvisoryAndBuild(t *testing.T) {
	repo := newRepo()
	repo.seed(withComponent(t, "fnd-1", "rel-1", "fl-1", "CVE-2022-30632", "pkg:rpm/rocky/git-lfs@2.13.3-2.el8", "git-lfs"))
	fixed := scopedStatement("git-lfs", "fixed", value.FamilyEnterpriseLinux, "8")
	fixed.Advisory, fixed.FixedVersion = "RHSA-2022:7129", "git-lfs-0:2.13.3-3.el8_6"
	kn := stubKnowledge{k: app.FaultlineKnowledge{FaultlineID: "fl-1", CVE: "CVE-2022-30632", Applicabilities: []app.Applicability{fixed}}}
	a, err := app.NewReadService(repo, fakeProjection{}, nil, 0).WithKnowledge(kn).GetFindingAssessment(context.Background(), "fnd-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(a.VendorStatements) != 1 {
		t.Fatalf("statements = %+v", a.VendorStatements)
	}
	v := a.VendorStatements[0]
	if v.Status != "fixed" || v.Advisory != "RHSA-2022:7129" || v.FixedVersion != "git-lfs-0:2.13.3-3.el8_6" || v.Applicability != "applicable" {
		t.Errorf("statement = %+v, want fixed / RHSA-2022:7129 / the NEVRA / applicable", v)
	}
}

// VEX-SCOPE-2: an Alpine release is placeable from its apk purl's `distro=` qualifier, so a Red
// Hat statement on it reads `not_applicable` (a known different product), never
// `not_comparable`; and the assessment says what the release was placed as.
func TestGetFindingAssessment_AlpineReleaseIsPlacedAndRedHatRowsAreNotApplicable(t *testing.T) {
	repo := newRepo()
	f := identified(t, "fnd-1", "rel-alpine", "fl-1", "CVE-2026-85091")
	if _, err := f.AbsorbComponent(domain.MatchedComponent{
		PURL: "pkg:apk/alpine/zlib@1.3.2-r0?arch=x86_64&distro=alpine-3.24.2", Name: "zlib", Version: "1.3.2-r0", Ecosystem: "apk",
	}); err != nil {
		t.Fatal(err)
	}
	repo.seed(f)
	kn := stubKnowledge{k: app.FaultlineKnowledge{FaultlineID: "fl-1", CVE: "CVE-2026-85091", Applicabilities: []app.Applicability{
		scopedStatement("zlib", "fixed", value.FamilyEnterpriseLinux, "8"),
		scopedStatement("zlib", "not_affected", value.FamilyEnterpriseLinux, "9"),
	}}}
	a, err := app.NewReadService(repo, fakeProjection{}, nil, 0).WithKnowledge(kn).GetFindingAssessment(context.Background(), "fnd-1")
	if err != nil {
		t.Fatal(err)
	}
	if a.ReleaseScope != (value.ProductScope{Family: value.FamilyAlpine, Major: "3.24"}) {
		t.Fatalf("release scope = %+v, want alpine/3.24", a.ReleaseScope)
	}
	for _, v := range a.VendorStatements {
		if v.Applicability != "not_applicable" {
			t.Errorf("%s %s %s = %q, want not_applicable (a known different product)", v.Status, v.ScopeFamily, v.ScopeMajor, v.Applicability)
		}
	}
	// A not_affected statement for RHEL 9 must still raise nothing on the Alpine release.
	s := writeSvc(repo)
	if err := s.ReactToEnrichment(context.Background(), app.EnrichmentSignal{FaultlineID: "fl-1", Applicabilities: kn.k.Applicabilities}); err != nil {
		t.Fatal(err)
	}
	if n := len(repo.byID["fnd-1"].Proposals()); n != 0 {
		t.Fatalf("proposals = %d, want 0", n)
	}
}

// EDR-VEX-02 D18: both selections may land on one Finding (the vendor says not_affected for one
// of its packages and will_not_fix for another); a scope that does not apply blocks the
// accepted_risk raise exactly as it blocks the not_affected one.
func TestReactToEnrichment_NoFixAndNotAffectedMayBothPropose(t *testing.T) {
	repo := newRepo()
	f := withComponent(t, "fnd-1", "rel-1", "fl-1", "CVE-2026-1", "pkg:rpm/rocky/libtiff@4.0.9-38.el8_10", "libtiff")
	if _, err := f.AbsorbComponent(domain.MatchedComponent{PURL: "pkg:rpm/rocky/compat-libtiff3@3.9.4-16.el8_10", Name: "compat-libtiff3", Version: "3.9.4-16.el8_10"}); err != nil {
		t.Fatal(err)
	}
	repo.seed(f)
	s := writeSvc(repo, domain.AutoAcceptObservedNotAffectedPolicy())
	sig := app.EnrichmentSignal{FaultlineID: "fl-1", Applicabilities: []app.Applicability{
		scopedStatement("compat-libtiff3", "not_affected", value.FamilyEnterpriseLinux, "8"),
		scopedStatement("libtiff", "will_not_fix", value.FamilyEnterpriseLinux, "8"),
		scopedStatement("libtiff", "will_not_fix", value.FamilyEnterpriseLinux, "9"), // other product
	}}
	if err := s.ReactToEnrichment(context.Background(), sig); err != nil {
		t.Fatal(err)
	}
	ps := repo.byID["fnd-1"].Proposals()
	if len(ps) != 2 {
		t.Fatalf("proposals = %+v, want a not_affected and an accepted_risk", ps)
	}
	stances := map[domain.Stance]bool{ps[0].Stance(): true, ps[1].Stance(): true}
	if !stances[domain.StanceNotAffected] || !stances[domain.StanceAcceptedRisk] {
		t.Fatalf("stances = %v", stances)
	}
	// Re-delivery raises nothing new.
	if err := s.ReactToEnrichment(context.Background(), sig); err != nil {
		t.Fatal(err)
	}
	if n := len(repo.byID["fnd-1"].Proposals()); n != 2 {
		t.Fatalf("after re-delivery proposals = %d, want 2", n)
	}
	// Scope that does not apply: nothing.
	repo2 := newRepo()
	repo2.seed(withComponent(t, "fnd-2", "rel-1", "fl-2", "CVE-2026-2", "pkg:rpm/rocky/libtiff@4.0.9-38.el8_10", "libtiff"))
	if err := writeSvc(repo2).ReactToEnrichment(context.Background(), app.EnrichmentSignal{FaultlineID: "fl-2", Applicabilities: []app.Applicability{scopedStatement("libtiff", "will_not_fix", value.FamilyEnterpriseLinux, "9")}}); err != nil {
		t.Fatal(err)
	}
	if n := len(repo2.byID["fnd-2"].Proposals()); n != 0 {
		t.Fatalf("RHEL 9 statement on an el8 release raised %d proposals, want 0", n)
	}
}

// EDR-VEX-02 D20: a Position that accepted a vendor "no fix" statement is re-surfaced when an
// applicable `fixed` statement for the same package arrives — the premise is gone, the upgrade is
// the answer. Not by a fix for another package, not by a fix scoped to another product, not when
// the Position rests on something else; and a fix outranks an expired review date as the reason.
func TestReactToEnrichment_VendorFixResurfacesAnAcceptedNoFix(t *testing.T) {
	ctx := context.Background()
	accepted := func(t *testing.T, reviewBy ...time.Time) (*fakeRepo, *app.FindingService) {
		t.Helper()
		repo := newRepo()
		repo.seed(withComponent(t, "fnd-1", "rel-1", "fl-1", "CVE-2026-1", "pkg:rpm/rocky/libtiff@4.0.9-38.el8_10", "libtiff"))
		s := writeSvc(repo)
		if err := s.ReactToEnrichment(ctx, app.EnrichmentSignal{FaultlineID: "fl-1", Applicabilities: []app.Applicability{scopedStatement("libtiff", "will_not_fix", value.FamilyEnterpriseLinux, "8")}}); err != nil {
			t.Fatal(err)
		}
		pid := repo.byID["fnd-1"].Proposals()[0].ID()
		var rb time.Time
		if len(reviewBy) > 0 {
			rb = reviewBy[0]
		}
		if err := s.AcceptProposalWith(ctx, "fnd-1", pid, human, domain.AcceptanceTerms{ReviewBy: rb, Owner: "risk-owner@example.test"}); err != nil {
			t.Fatal(err)
		}
		return repo, s
	}
	fixed := func(pkg, major string) app.Applicability {
		st := scopedStatement(pkg, "fixed", value.FamilyEnterpriseLinux, major)
		st.Advisory, st.FixedVersion = "RHSA-2026:69095", "libtiff-0:4.0.9-39.el8_10"
		return st
	}

	repo, s := accepted(t)
	if err := s.ReactToEnrichment(ctx, app.EnrichmentSignal{FaultlineID: "fl-1", Applicabilities: []app.Applicability{fixed("libtiff", "8")}}); err != nil {
		t.Fatal(err)
	}
	_, reason, ok := repo.byID["fnd-1"].DispositionStale()
	if !ok || !strings.Contains(reason, "libtiff-0:4.0.9-39.el8_10") || !strings.Contains(reason, "RHSA-2026:69095") {
		t.Fatalf("re-surfaced = %v reason %q; want the fix's build and advisory", ok, reason)
	}
	if pos, ok := repo.byID["fnd-1"].CurrentPosition(); !ok || pos.Stance() != domain.StanceAcceptedRisk {
		t.Fatal("the Position must stand")
	}

	for name, st := range map[string]app.Applicability{
		"other package": fixed("curl", "8"),
		"other product": fixed("libtiff", "9"),
	} {
		repo, s := accepted(t)
		if err := s.ReactToEnrichment(ctx, app.EnrichmentSignal{FaultlineID: "fl-1", Applicabilities: []app.Applicability{st}}); err != nil {
			t.Fatal(err)
		}
		if _, _, ok := repo.byID["fnd-1"].DispositionStale(); ok {
			t.Fatalf("%s: must not re-surface", name)
		}
	}

	// A human's own not_affected (no vexwnf: premise) is not re-surfaced by a vendor fix.
	repo = newRepo()
	repo.seed(suppressed(t, domain.StanceNotAffected, domain.ExploitSignals{}))
	hf := repo.byID["fnd-1"]
	if _, err := hf.AbsorbComponent(domain.MatchedComponent{PURL: "pkg:rpm/rocky/libtiff@4.0.9-38.el8_10", Name: "libtiff", Version: "4.0.9-38.el8_10"}); err != nil {
		t.Fatal(err)
	}
	repo.seed(hf)
	if err := writeSvc(repo).ReactToEnrichment(ctx, app.EnrichmentSignal{FaultlineID: "fl-1", Applicabilities: []app.Applicability{fixed("libtiff", "8")}}); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := repo.byID["fnd-1"].DispositionStale(); ok {
		t.Fatal("a Position not resting on a vendor no-fix statement is not this drift's business")
	}

	// Fix and expired review date together: the fix is the reason.
	repo, s = accepted(t, fixedNow.Add(-time.Hour))
	if err := s.ReactToEnrichment(ctx, app.EnrichmentSignal{FaultlineID: "fl-1", Applicabilities: []app.Applicability{fixed("libtiff", "8")}}); err != nil {
		t.Fatal(err)
	}
	if _, reason, _ := repo.byID["fnd-1"].DispositionStale(); !strings.Contains(reason, "ships a fix") {
		t.Fatalf("reason = %q, want the fix to outrank the review date", reason)
	}
	// Expired review date alone, on a no-fix acceptance: the date is the reason.
	repo, s = accepted(t, fixedNow.Add(-time.Hour))
	if err := s.ReactToEnrichment(ctx, app.EnrichmentSignal{FaultlineID: "fl-1", Applicabilities: []app.Applicability{scopedStatement("libtiff", "will_not_fix", value.FamilyEnterpriseLinux, "8")}}); err != nil {
		t.Fatal(err)
	}
	if _, reason, ok := repo.byID["fnd-1"].DispositionStale(); !ok || !strings.Contains(reason, "review-by") {
		t.Fatalf("reason = %q ok=%v, want the review date", reason, ok)
	}
}

// A write failure on the accepted_risk raise surfaces like any other.
func TestReactToEnrichment_NoFixRaiseWriteFailureSurfaces(t *testing.T) {
	repo := newRepo()
	repo.seed(withComponent(t, "fnd-1", "rel-1", "fl-1", "CVE-2026-1", "pkg:rpm/rocky/libtiff@4.0.9-38.el8_10", "libtiff"))
	repo.saveErr = errors.New("db down")
	err := writeSvc(repo).ReactToEnrichment(context.Background(), app.EnrichmentSignal{FaultlineID: "fl-1", Applicabilities: []app.Applicability{scopedStatement("libtiff", "will_not_fix", value.FamilyEnterpriseLinux, "8")}})
	if err == nil {
		t.Fatal("the write failure must surface")
	}
}

// EDR-VEX-02 D23 (VEX-GUI-2): the projection carries the raise rule's SECOND facet — whether the
// statement's package is one of this Finding's components — beside applicability, computed with
// the same CoversPackage test. An applicable statement about another package is `applicable` and
// `covers_component: false`: it applies to the release and clears nothing here, which is what the
// measured lz4-java-on-lz4 misreading needed said.
func TestGetFindingAssessment_VendorStatementCoversComponent(t *testing.T) {
	repo := newRepo()
	f := identified(t, "fnd-1", "rel-1", "fl-1", "CVE-2024-1")
	if _, err := f.AbsorbComponent(domain.MatchedComponent{PURL: "pkg:rpm/rocky/lz4@1.8.3-3.el8_4", Name: "lz4", Version: "1.8.3-3.el8_4", Ecosystem: "rpm"}); err != nil {
		t.Fatalf("absorb: %v", err)
	}
	repo.seed(f)
	el := func(pkg, status string) app.Applicability {
		return app.Applicability{Package: pkg, Status: status, Justification: "Red Hat: " + status, Scope: value.ProductScope{Family: value.FamilyEnterpriseLinux, Major: "8"}}
	}
	kn := stubKnowledge{k: app.FaultlineKnowledge{FaultlineID: "fl-1", CVE: "CVE-2024-1", Applicabilities: []app.Applicability{
		el("lz4-java", "fix_deferred"), // same product, OTHER package
		el("lz4", "not_affected"),      // same product, THIS package
		{Package: "lz4", Status: "not_affected", Justification: "Red Hat: not affected", Scope: value.ProductScope{Family: value.FamilyEnterpriseLinux, Major: "9"}},
	}}}
	a, err := app.NewReadService(repo, fakeProjection{}, nil, 0).WithKnowledge(kn).GetFindingAssessment(context.Background(), "fnd-1")
	if err != nil {
		t.Fatalf("assessment: %v", err)
	}
	want := []struct {
		applicability string
		covers        bool
	}{{"applicable", false}, {"applicable", true}, {"not_applicable", true}}
	if len(a.VendorStatements) != len(want) {
		t.Fatalf("statements = %+v", a.VendorStatements)
	}
	for i, w := range want {
		if got := a.VendorStatements[i]; got.Applicability != w.applicability || got.CoversComponent != w.covers {
			t.Errorf("statement %d (%s) = %s / covers %v, want %s / %v", i, got.Package, got.Applicability, got.CoversComponent, w.applicability, w.covers)
		}
	}
}

// EDR-VEX-02 D25: when no source named an advisory for a build, the Red Hat advisory on an
// applicable `fixed` statement that covers the Finding is the fallback — the earliest id when
// there are several, and never one from a statement that does not apply here.
func TestGetFindingAssessment_FixFallsBackToTheApplicableStatementsAdvisory(t *testing.T) {
	repo := newRepo()
	repo.seed(withComponent(t, "fnd-1", "rel-1", "fl-1", "CVE-2022-30632", "pkg:rpm/rocky/git-lfs@2.13.3-2.el8", "git-lfs"))
	later := scopedStatement("git-lfs", "fixed", value.FamilyEnterpriseLinux, "8")
	later.Advisory = "RHSA-2022:7129"
	earlier := scopedStatement("git-lfs", "fixed", value.FamilyEnterpriseLinux, "8")
	earlier.Advisory = "RHSA-2022:0001"
	otherMajor := scopedStatement("git-lfs", "fixed", value.FamilyEnterpriseLinux, "9")
	otherMajor.Advisory = "RHSA-2021:0000"
	kn := stubKnowledge{k: app.FaultlineKnowledge{
		FaultlineID: "fl-1", CVE: "CVE-2022-30632",
		Fixes:           []app.FixedVersion{{Package: "git-lfs", Version: "0:2.13.3-3.el8_6", Ecosystem: "rpm"}},
		Applicabilities: []app.Applicability{later, otherMajor, earlier},
	}}
	a, err := app.NewReadService(repo, fakeProjection{}, nil, 0).WithKnowledge(kn).GetFindingAssessment(context.Background(), "fnd-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(a.Knowledge.Fixes) != 1 || a.Knowledge.Fixes[0].Advisory != "RHSA-2022:0001" {
		t.Errorf("fixes = %+v, want the applicable statement's earliest advisory", a.Knowledge.Fixes)
	}
}
