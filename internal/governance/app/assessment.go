package app

import (
	"context"
	"strings"

	"github.com/themis-project/themis/internal/governance/domain"
	"github.com/themis-project/themis/internal/kernel/value"
)

// FaultlineKnowledge is what Knowledge knows about a CVE, read over its read API and mapped
// into Governance's own view type — no cross-context import (Book III §3.5).
type FaultlineKnowledge struct {
	FaultlineID string
	CVE         string
	// Summary is the source's short account of WHAT the CVE is — carried so a human judging a
	// proposal (and the AI grounding on this same projection) can see the nature of the flaw,
	// not only its numbers. Descriptive; nothing decides on it.
	Summary        string
	Severity       string
	CVSSScore      float64
	EPSS           float64
	KEV            bool
	ExploitPublic  bool
	AffectedRanges []string
	// RangeStatements are the ranges with their ecosystem/package (KN-RANGE-ECO-1), read from
	// Knowledge unchanged; empty for a card that holds none.
	RangeStatements []value.RangeStatement
	// CarrierProducts are the products the card's sources say CARRY the flaw
	// (EDR-CORRELATION-01 D4), read from Knowledge unchanged. Governance classifies nothing —
	// Knowledge already matched this Finding's components against exactly this list, and the
	// result is each component's claim class. They are carried so an unresolved attribution can
	// NAME the carrier it could not place (EDR-ATTRIBUTION-01 D10); empty means no source named
	// one at all.
	CarrierProducts []string
	// Applicabilities are the vendor VEX statements the card holds, with the scope the VENDOR
	// stated. Themis's determination about whether each covers this release is computed per
	// Finding (see VendorStatement) and never written back onto these (EDR-VEX-02 D1).
	Applicabilities []Applicability
	// FixedVersions holds the fixes that apply to THIS Finding's components — selected, not
	// the card's flat union. See selectFixes.
	FixedVersions []string
	// Fixes is the same selection with its package attribution intact, so a consumer can say
	// "upgrade python3-ply (source python-ply) to X" rather than emit a bare version string.
	Fixes []FixedVersion
	// UnattributedFixes counts fixes the card holds that could NOT be tied to this Finding's
	// components. It is reported rather than silently dropped: "we hold 94 fix versions and
	// none is attributable to your component" is a materially different statement from "no fix
	// has been published", and a consumer must be able to tell them apart.
	UnattributedFixes int
	// RangeTrust is the trust class of the sources that contributed the ranges
	// (EDR-TRUST-01 T2/T3), carried so a consumer knows what the range evidence is worth.
	RangeTrust value.TrustClass
}

// FixedVersion is a published fix version together with the package — and, when the source said,
// the canonical ecosystem — it was published for. Ecosystem "" means "not stated" and never
// excludes (only positive evidence of mismatch does — EDR-VEX-01 D8). Vendor is the rpm vendor
// that built the bound, when Knowledge states one (EDR-VERDICT-01 D12); it is shown, and decides
// nothing here.
type FixedVersion struct {
	Package   string
	Version   string
	Ecosystem string
	Vendor    string
	// Advisory is, as read from Knowledge, every advisory id a source gave for this build,
	// joined by ","; on a Finding's projection it is the ONE id chosen for what is installed
	// (advisoryFor, EDR-VEX-02 D25). A label; nothing decides on it.
	Advisory string
}

// FaultlineKnowledgeReader reads a Faultline's enrichment from Knowledge's read API. It is a
// read-only seam (T10): Governance never touches Knowledge's tables.
type FaultlineKnowledgeReader interface {
	GetFaultline(ctx context.Context, faultlineID string) (FaultlineKnowledge, error)
}

// FindingAssessment is a **Domain Projection** (EDR-TRUST-01 T10): everything needed to
// assess one Finding — the release-scoped concern itself, plus what is known about the CVE
// it rests on.
//
// It is named for the **business view it represents**, not for any consumer. A dashboard
// rendering a finding-detail page wants exactly this, and so does a report, and so does the
// AI Runtime. Naming it after a capability (`recommend_position_context`) would have
// guaranteed it was never reused, and would have let AI become a driver of the domain model
// rather than one consumer of it.
//
// It is assembled **only** from Governance's own aggregate plus Knowledge's read API — never
// a cross-context import, never a foreign table. That is the same discipline `ReleasePosture`
// already follows: own findings + a Knowledge-derived score (by event) + a Registry-derived
// multiplier (one read-API call per release, fail-safe when unreachable).
type FindingAssessment struct {
	Finding   domain.Finding
	Knowledge FaultlineKnowledge
	// ReleaseScope is the release's own product placement (EDR-VEX-02 D12; VEX-SCOPE-2), the
	// side every vendor statement below was compared against. Zero = the release could not
	// be placed, which is what every `not_comparable` row already says.
	ReleaseScope value.ProductScope
	// VendorStatements are the card's vendor VEX statements with Themis's per-release
	// applicability determination beside each (EDR-VEX-02 D2). Present so a statement that was
	// BLOCKED still reaches the reviewer: a non-applicable statement raises no Proposal, and
	// without this it would disappear from the drawer instead of being visibly inapplicable.
	VendorStatements []VendorStatement
	// VendorNotAffected says whether the vendor's not_affected settles the WHOLE Finding
	// (EDR-VEX-02 D27); nil when no applicable not_affected names a component of it.
	VendorNotAffected *VendorNotAffected
	// Attribution states BOTH SIDES of the carrier question for this Finding — what the card
	// says carries the flaw, what is actually installed, and whether Themis could relate the
	// two (EDR-ATTRIBUTION-01 D10/D11/D14).
	Attribution Attribution
}

// Attribution statuses. A small closed set on purpose: D13 defers any richer taxonomy until the
// population is measured, and an enum invented ahead of that measurement is the mistake R4 names.
const (
	// AttributionAttributed — at least one installed component acts as a carrier. The ordinary
	// case, and the one where a remediation plan and the AI's grounding have a subject.
	AttributionAttributed = "attributed"
	// AttributionUnresolved — components are recorded and EVERY one is scope-class, so nothing
	// installed is evidenced to carry the flaw. This is the Attribution Gap (D1): an
	// OBSERVATION about the evidence, never a verdict that the release is unaffected.
	AttributionUnresolved = "unresolved"
	// AttributionNoComponents — the Finding lists no components at all. Distinct from a gap,
	// which requires something installed to have gone unattributed.
	AttributionNoComponents = "no_components"
)

// Attribution is the carrier question, answered at READ TIME from facts both sides already
// hold: the card's carrier products (Knowledge) and this Finding's matched components with
// their claim classes (Governance). It is a PROJECTION and stores nothing — D3 settled that,
// and copying a derived fact onto the aggregate is the generation-stamp trap this repo has hit
// twice. `VendorStatements` beside it is the same shape for the same reason.
//
// Its value is that it states BOTH SIDES. "Attribution gap" as a bare label leaves a reviewer to
// infer from claim classes what Themis could not relate; naming the carrier it could not place
// ("carrier: http_server · installed: httpd") turns the same fact into something a human can act
// on — and makes visible that the two names are a vocabulary problem, not an absence of risk.
type Attribution struct {
	// Status is one of the three constants above.
	Status string
	// Carriers are the products the card says carry the flaw, verbatim from Knowledge. Empty
	// means NO source named one — a materially different gap from "named, none matched", and
	// the split D13's measurement needs.
	Carriers []string
	// Components are the installed components this Finding matched, by name. The other side.
	Components []string
	// UnresolvedBecause states, in plain language, why the two sides could not be related —
	// per-Finding DATA, and empty unless Status is AttributionUnresolved.
	//
	// D11: only the facts that VARY belong here. What evidence would RESOLVE the gap is
	// identical on every one of the 227 measured instances, so it is documentation
	// (EDR-ATTRIBUTION-01), not a field — a value that never varies carries no information, and
	// persisting invariant prose into a projection turns it into a CMS.
	UnresolvedBecause []string
}

// attributionFor derives the projection. Governance re-derives NO classification here: it reads
// the claim classes Knowledge already decided (D3's equivalence — "every component is
// scope-class" is exactly the gap) and pairs them with the carriers the card named.
func attributionFor(comps []domain.MatchedComponent, carriers []string) Attribution {
	a := Attribution{Carriers: carriers}
	if len(comps) == 0 {
		a.Status = AttributionNoComponents
		return a
	}
	a.Components = make([]string, 0, len(comps))
	attributed := false
	for _, c := range comps {
		a.Components = append(a.Components, c.Name)
		if c.ActsAsCarrier() {
			attributed = true // unknown counts as carrier — absence of evidence never hides risk
		}
	}
	if attributed {
		a.Status = AttributionAttributed
		return a
	}
	a.Status = AttributionUnresolved
	if len(carriers) == 0 {
		// The uncounted half of the gap: `vm-verify` reports the population as "carrier named,
		// none matched", which cannot be true of a card that named none. Stating it separately
		// is what lets the two be counted apart (D13's measurement).
		a.UnresolvedBecause = []string{
			"no source named a product that carries this flaw, so there was nothing to match against",
		}
		return a
	}
	a.UnresolvedBecause = []string{
		"the card names carrier product(s) " + strings.Join(carriers, ", "),
		"the installed component(s) here are " + strings.Join(a.Components, ", "),
		"no deterministic identity relationship between the two is established",
	}
	return a
}

// GetFindingAssessment builds the projection for one Finding.
//
// The Knowledge read is **best-effort**: an unreachable Knowledge degrades to the Finding
// alone rather than failing the whole projection, mirroring `ReleasePosture`'s fail-safe
// blast-radius read. A consumer that needs the enrichment can see it is absent; one that
// does not is unaffected. Failing outright would make a Knowledge outage look like a missing
// Finding.
func (s *ReadService) GetFindingAssessment(ctx context.Context, id domain.FindingID) (FindingAssessment, error) {
	f, err := s.repo.GetByID(ctx, id)
	if err != nil {
		return FindingAssessment{}, err
	}
	out := FindingAssessment{Finding: f}
	if s.knowledge == nil {
		return out, nil // no Knowledge seam wired (single-context dev)
	}
	if k, kerr := s.knowledge.GetFaultline(ctx, f.FaultlineID()); kerr == nil {
		// ACTIVE components only — this is a read projection, and a withdrawn twin must not
		// appear in it, pull in a fix version, or count toward the carrier question
		// (KN-SCAN-4(b); measured 2026-09-22 as `httpd, httpd` for one installed component).
		active := f.ActiveComponents()
		out.Knowledge = selectFixes(k, active)
		release := releaseScopeFor(ctx, s.repo, &f)
		out.ReleaseScope = release
		out.VendorStatements = vendorStatements(&f, release, k.Applicabilities)
		out.VendorNotAffected = vendorNotAffectedFor(&f, release, k.Applicabilities, k.Fixes)
		out.Knowledge.Fixes = chooseAdvisories(out.Knowledge.Fixes, active, out.VendorStatements)
		out.Attribution = attributionFor(active, k.CarrierProducts)
	}
	return out, nil
}

// VendorStatement is one vendor VEX statement as EVIDENCE, beside Themis's separate
// determination about whether it covers this release (EDR-VEX-02 D1/D2).
//
// The three concepts stay in three fields and never collapse: `Status` and `Justification` are
// the vendor's, verbatim; `ScopeFamily`/`ScopeMajor` are the scope the VENDOR stated; and
// `Applicability` is Themis's conclusion. Nothing here rewrites the vendor's words.
type VendorStatement struct {
	Package       string
	Status        string
	Justification string
	ScopeFamily   string
	ScopeMajor    string
	// Advisory and FixedVersion of a `fixed` statement (EDR-VEX-02 D14); empty otherwise.
	Advisory     string
	FixedVersion string
	// Applicability is `applicable` / `not_applicable` / `unknown` (D3). Only `applicable` can
	// have become a Proposal; the other two are shown so a reviewer can see that Red Hat DID
	// speak about this package and why it did not clear the Finding — the audit trail this whole
	// arc exists for. `unknown` is epistemic uncertainty, never product mismatch (D4).
	Applicability string
	// CoversComponent is the SECOND facet the raise rule asks (EDR-VEX-02 D23): whether the
	// statement's package is one of this Finding's components (Finding.CoversPackage — the same
	// test raiseVendorProposal uses, so the drawer and the raise cannot disagree). An
	// `applicable` statement about another package applies to the release and still clears
	// nothing here; showing only Applicability made it read as a clearance (VEX-GUI-2).
	CoversComponent bool
}

// vendorStatements pairs each statement the card holds with Themis's determination for THIS
// Finding. It exists so a blocked statement stays visible: a statement whose scope does not cover
// the release raises no Proposal, so without this it would vanish from the drawer entirely —
// which would recreate the invisibility D2 forbids.
func vendorStatements(f *domain.Finding, release value.ProductScope, apps []Applicability) []VendorStatement {
	if len(apps) == 0 {
		return nil
	}
	out := make([]VendorStatement, 0, len(apps))
	for _, a := range apps {
		out = append(out, VendorStatement{
			Package: a.Package, Status: a.Status, Justification: a.Justification,
			ScopeFamily: a.Scope.Family, ScopeMajor: a.Scope.Major,
			Advisory: a.Advisory, FixedVersion: a.FixedVersion,
			Applicability:   string(applicabilityOf(release, a)),
			CoversComponent: f.CoversPackage(a.Package),
		})
	}
	return out
}

// selectFixes narrows a card's fix versions to the ones published for THIS Finding's components
// (EDR-TRUST-01 T9 — Selection), and is the correctness half of AI-GROUND-1.
//
// A Faultline card is enterprise-wide: one card per CVE, carrying every package that CVE touches.
// CVE-2007-4559's card holds 94 fix versions across Cython, PyYAML, numpy and dozens more. A
// Finding is component-scoped, so handing it the whole union does not merely add noise — it
// invites a false conclusion. Measured on a live model: given the union, a recommendation
// reasoned that `python3-ply 3.9-9.el8` was affected because it sorted below
// `0:0.1.7-16.module+el8.9.0`, a version belonging to an entirely different package, and returned
// that at confidence 0.99.
//
// Matching runs over MatchedComponent.FixKeys() — source package, then namespace:name, then bare
// name — because one component has several names across naming authorities.
//
// When nothing matches, the fix list is left EMPTY and the count is reported instead. That is a
// deliberate choice to say less: an empty list with "94 unattributable" is honest and leads a
// consumer (or a model) to `insufficient`, whereas the union leads it to a confident wrong answer.
// Fewer facts beat wrong ones when the output is a security decision.
// selectFixesFor narrows a fix list to the entries published for the given components, over
// MatchedComponent.FixKeys() — the source package, then namespace:name, then the bare name.
//
// Shared by the read-time projection and the enrichment-time materialization, because two
// implementations of "which fix is mine?" would eventually disagree, and the disagreement would
// show up as a dashboard and a plan recommending different versions for the same component.
//
// The name match alone is not enough (KN-FIX-3, measured: a Rocky rpm `perl` Finding was offered
// an Alpine apk version, an EL7 build, and its real fix side by side). A fix must also survive
// two positive-evidence checks against the component it name-matched (fixAppliesTo); anything
// excluded joins the UnattributedFixes count rather than silently vanishing.
func selectFixesFor(fixes []FixedVersion, comps []domain.MatchedComponent) []FixedVersion {
	return pickFixes(fixes, comps, true)
}

// candidateFixesFor is the selection a Finding STORES: every fix that applies to any component
// the Finding holds, whatever that component's state today (GOV-FIX-STALE-1, 2026-12-15).
//
// The stored list used to be the final one — open and live components only — and it was only
// written when a component was absorbed or the card enriched. A verdict that later flipped, a
// withdrawn upload or a restored component changed which fixes were the Finding's, and nothing
// wrote the list again: a Finding whose three httpd packages were withdrawn kept advertising
// their fix, and showed none for the one package still open, because that package was cleared
// on the day the list was written. State is not a property of the card, so it does not belong
// in what is stored from the card. The read applies it (selectFixesFor) every time.
func candidateFixesFor(fixes []FixedVersion, comps []domain.MatchedComponent) []FixedVersion {
	return pickFixes(fixes, comps, false)
}

func pickFixes(fixes []FixedVersion, comps []domain.MatchedComponent, liveAndOpenOnly bool) []FixedVersion {
	if len(fixes) == 0 {
		return nil
	}
	out := make([]FixedVersion, 0, len(fixes))
	for _, f := range fixes {
		for _, c := range comps {
			// A CLEARED occurrence needs nothing (EDR-VERDICT-01 D8): its files already carry
			// the fix, so letting it pull "its" fix into the Finding's list would tell an
			// operator to upgrade something that is done — and once every carrier is cleared,
			// an empty list is the honest answer. A WITHDRAWN one is not installed at all.
			if liveAndOpenOnly && (c.Retired || !c.VerdictIsOpen()) {
				continue
			}
			if fixAppliesTo(f, c) {
				out = append(out, f)
				break
			}
		}
	}
	return out
}

// fixAppliesTo reports whether one published fix is honestly attributable to one component.
// Every check excludes only on POSITIVE evidence of mismatch and fails open on absence
// (EDR-VEX-01 D8) — the same direction as ClaimUnknown → carrier:
//
//  1. the fix's package must be one of the component's names (FixKeys);
//  2. a KNOWN fix ecosystem must equal the component's canonical ecosystem — an apk bound is
//     not a fix for an rpm, however exactly the names match;
//  3. an rpm fix whose `.elN` major is known must share the installed build's — the EL7 backport
//     is not what an EL8 host upgrades to. Display/grounding honesty only: the fixed-VERDICT
//     (value.RPMFixedByStream) always enforced this and is untouched.
func fixAppliesTo(f FixedVersion, c domain.MatchedComponent) bool {
	nameOK := false
	for _, key := range c.FixKeys() {
		if strings.EqualFold(key, f.Package) {
			nameOK = true
			break
		}
	}
	if !nameOK {
		return false
	}
	fixEco := value.CanonicalEcosystem(f.Ecosystem)
	if fixEco != "" {
		if compEco := value.CanonicalEcosystem(c.Ecosystem); compEco != "" && compEco != fixEco {
			return false
		}
	}
	// The EL-stream check does NOT depend on the fix DECLARING an ecosystem, and that is the
	// point. It used to sit inside the branch above, so a fix whose source stated no ecosystem
	// skipped it entirely — and the enrichment signal's Ecosystem is additive (KN-FIX-3), absent
	// on any payload predating it. Measured live 2026-09-22: an el8 httpd occurrence advertised
	// `0:2.4.62-13.el9_8.5` and `0:2.4.63-13.el10_2.4` in the drawer while the panel directly
	// above it, fed by the same function from Knowledge's ecosystem-bearing fixes, correctly said
	// "none for these components". One page, two claims, one missing label.
	//
	// An `.el9` in the version string IS the positive evidence that this is an RPM release — the
	// rule stays "exclude only on positive evidence of mismatch", and requiring a second, weaker
	// label before believing the first discards evidence we already hold. A declared NON-rpm
	// ecosystem still opts out: an npm version is not an EL stream.
	if fixEco == "" || fixEco == "rpm" {
		// A module NEVRA ("httpd:2.4-8100020261209200150…") carries no ".elN" and used to
		// pass this check unplaced: an el9 Finding was offered the el8 module as its fix
		// (AI-FIX-DATA-2, measured 2026-12-21). Its platform digits state the major.
		fixMajor, instMajor := value.RPMReleaseMajor(f.Version), value.RPMReleaseMajor(c.Version)
		if fixMajor == "" {
			fixMajor = value.RPMModuleNEVRAMajor(f.Version)
		}
		if fixMajor != "" && instMajor != "" && fixMajor != instMajor {
			return false
		}
	}
	// A module build of ANOTHER vendor is not what this package upgrades to, and its build
	// number says nothing about this one's (EDR-VERDICT-01 D12 — the rule Knowledge's verdict
	// applies, repeated here so the list a reader and the AI are given agrees with it). Both
	// vendors must be KNOWN and differ; a plain build stays, as there.
	if f.Vendor != "" && value.RPMModuleBuild(f.Version) != "" {
		if inst := value.RPMVendor(c.PURL); inst != "" && inst != f.Vendor {
			return false
		}
	}
	return true
}

// rangesFor drops, from the ranges a projection SHOWS, every range that positively belongs to
// another EL major than anything installed here. The flat list is the card's union across
// worlds; an el9 Finding was shown — and its AI recommendation grounded on — four el8 module
// ranges (AI-FIX-DATA-2, measured 2026-12-21). Same direction as fixAppliesTo: a range or a
// component whose major cannot be read excludes nothing. Display and grounding only — every
// VERDICT reads RangeStatements through value.SelectRanges and is untouched.
func rangesFor(ranges []string, comps []domain.MatchedComponent) []string {
	installed := map[string]bool{}
	for _, c := range comps {
		if m := value.RPMReleaseMajor(c.Version); m != "" {
			installed[m] = true
		}
	}
	if len(installed) == 0 {
		return ranges
	}
	out := make([]string, 0, len(ranges))
	for _, r := range ranges {
		if m := value.RPMReleaseMajor(r); m != "" && !installed[m] {
			continue
		}
		out = append(out, r)
	}
	return out
}

// advisoryPrefixes names, per rpm vendor, the advisory series that vendor publishes.
var advisoryPrefixes = map[string][]string{
	value.RPMVendorRocky:  {"RLSA-", "RXSA-"},
	value.RPMVendorAlma:   {"ALSA-"},
	value.RPMVendorRedHat: {"RHSA-"},
}

// firstWithPrefix returns the first id that begins with one of the prefixes, or "".
func firstWithPrefix(ids, prefixes []string) string {
	for _, id := range ids {
		for _, p := range prefixes {
			if strings.HasPrefix(strings.ToUpper(id), p) {
				return id
			}
		}
	}
	return ""
}

// splitAdvisories reads the ids out of a fix's advisory label (one id, or several joined by ",").
func splitAdvisories(label string) []string {
	var out []string
	for _, id := range strings.Split(label, ",") {
		if id = strings.TrimSpace(id); id != "" {
			out = append(out, id)
		}
	}
	return out
}

// sameBuild is the part of an rpm fix version two packages of one source build share: the
// version and release, without the epoch ("1:2.4.62-13.el9_9.10" and "0:2.4.62-13.el9_9.10").
func sameBuild(version string) string {
	if i := strings.Index(version, ":"); i >= 0 {
		return version[i+1:]
	}
	return version
}

// chooseAdvisories names ONE advisory beside each selected fix, by what is installed
// (EDR-VEX-02 D25, owner rule 2026-12-21: "if rocky image first try for rocky RLSA, if it
// doesn't have that then try for RHSA"). In order:
//
//  1. an advisory of the INSTALLED vendor's own series that a source gave for this build;
//  2. the same, given for another package of the same source build — a rebuild's advisory
//     names the source package, and its binary packages ship in that one advisory;
//  3. a Red Hat advisory: one a source gave for this build, else the one on an applicable
//     `fixed` vendor statement that covers a component of this Finding;
//  4. whatever a source gave, so an id is never withheld for want of a rule.
//
// It labels and decides nothing: no verdict, proposal or priority reads the result.
func chooseAdvisories(fixes []FixedVersion, comps []domain.MatchedComponent, statements []VendorStatement) []FixedVersion {
	if len(fixes) == 0 {
		return fixes
	}
	var own []string
	seen := map[string]bool{}
	for _, c := range comps {
		if v := value.RPMVendor(c.PURL); v != "" && !seen[v] {
			seen[v] = true
			own = append(own, advisoryPrefixes[v]...)
		}
	}
	redhat := advisoryPrefixes[value.RPMVendorRedHat]
	stated := ""
	for _, s := range statements {
		if s.Status == "fixed" && s.Applicability == "applicable" && s.CoversComponent &&
			s.Advisory != "" && (stated == "" || s.Advisory < stated) {
			stated = s.Advisory
		}
	}
	byBuild := map[string]string{}
	for _, f := range fixes {
		if id := firstWithPrefix(splitAdvisories(f.Advisory), own); id != "" && byBuild[sameBuild(f.Version)] == "" {
			byBuild[sameBuild(f.Version)] = id
		}
	}
	out := append([]FixedVersion(nil), fixes...)
	for i := range out {
		ids := splitAdvisories(out[i].Advisory)
		chosen := firstWithPrefix(ids, own)
		if chosen == "" {
			chosen = byBuild[sameBuild(out[i].Version)]
		}
		if chosen == "" {
			chosen = firstWithPrefix(ids, redhat)
		}
		if chosen == "" {
			chosen = stated
		}
		if chosen == "" && len(ids) > 0 {
			chosen = ids[0]
		}
		out[i].Advisory = chosen
	}
	return out
}

func selectFixes(k FaultlineKnowledge, comps []domain.MatchedComponent) FaultlineKnowledge {
	k.AffectedRanges = rangesFor(k.AffectedRanges, comps)
	if len(k.Fixes) == 0 {
		// The card carries no attributed fixes at all (an older card, or sources that cannot
		// attribute — NVD keys on CPE, scanners report bare versions). Report the union's size
		// rather than passing the union on.
		k.UnattributedFixes = len(k.FixedVersions)
		k.FixedVersions = nil
		return k
	}
	mine := selectFixesFor(k.Fixes, comps)
	versions := make([]string, 0, len(mine))
	for _, f := range mine {
		versions = append(versions, f.Version)
	}
	k.UnattributedFixes = len(k.Fixes) - len(mine)
	k.Fixes, k.FixedVersions = mine, versions
	return k
}
