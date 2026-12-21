package domain

import (
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/themis-project/themis/internal/kernel/value"
)

// EnterpriseView is the Faultline's reconciled, authoritative understanding, derived
// from its source Proposals by the precedence rule (D2). It is materialized state and
// is what Knowledge events fire on (D8). Every field is derived deterministically, so
// the same Proposals in any order yield the same view.
type EnterpriseView struct {
	Severity       value.Severity
	CVSS           value.CVSS
	SeveritySource string // which source won the headline severity (explainability, CON-0003)
	// Summary is the winning source's short account of WHAT this vulnerability is, chosen by
	// the same precedence discipline as the headline but in an INDEPENDENT race: a source that
	// wins severity with no description must not blank the description another source supplied
	// (Red Hat routinely carries severity without prose while OSV carries the summary).
	//
	// Deliberately outside the trust field-groups: it is descriptive, no verdict consumes it,
	// and Grounding Verification anchors to the projection's facts, never to prose. Giving it
	// a trust class would imply something reads it to decide; nothing may.
	Summary        string
	SummarySource  string // which source won the summary (explainability, same rule as SeveritySource)
	AffectedRanges []string
	// RangeStatements is the union of the latest range statements per source, each with the
	// ecosystem and package it was published for (KN-RANGE-ECO-1). AffectedRanges is the flat
	// union of the same ranges, kept for display and older consumers. See RangesFor.
	RangeStatements []value.RangeStatement
	// Fixes are the remediations, each attributed to the package it applies to. This is the
	// authoritative form — use FixesFor to ask "what fixes MY component?".
	Fixes []FixedVersion
	// FixedVersions is the flat union of Fixes' versions, kept for wire compatibility and for
	// "is a fix published at all?" questions.
	//
	// It is DELIBERATELY not usable for a per-component decision: it is a union across every
	// package the CVE affects, so a version in it may belong to a different package entirely
	// (KN-FIX-1). Anything deciding about one component must go through Fixes/FixesFor.
	FixedVersions []string
	EPSS          float64
	KEV           bool
	ExploitPublic bool
	// KEV detail (EDR-REMEDIATION-01 D5). Added and due take the EARLIEST stated date across
	// sources (the most demanding reading); ransomware use is a logical OR like KEV itself.
	KEVAdded      time.Time
	KEVDue        time.Time
	KEVRansomware bool

	// Trust is tracked per field-group, not for the view as a whole (EDR-TRUST-01 T3).
	// A single view-level class would be actively wrong: one vendor VEX statement
	// (Asserted) on a card would drag the whole view down and incorrectly downgrade a
	// version-range verdict computed purely from Observed ranges. A conclusion inherits
	// the trust of the evidence *it* depended on, so each group carries its own.
	//
	// Each is **unset** when no proposal of that kind contributed. That is deliberate and
	// safe: value.MaxTrust treats an unset class as Inferred, so a consumer that folds one
	// in without checking degrades to the most conservative answer rather than silently
	// claiming Observed.
	HeadlineTrust value.TrustClass // class of the source that won the headline severity/CVSS
	RangeTrust    value.TrustClass // highest-risk class among sources contributing ranges / fixed versions
	SignalTrust   value.TrustClass // highest-risk class among sources contributing exploit signals

	Applicabilities []Applicability

	// CarrierProducts is the union of every flaw-describing source's opinion about WHICH product
	// carries this CVE (EDR-CORRELATION-01 D4). Empty means nobody has said — which classifies
	// every component as ClaimUnknown, i.e. treated as a carrier. Absence of evidence must never
	// hide a live vulnerability.
	CarrierProducts []string
}

// Precedence is the fixed, source-agnostic ranking policy that decides which source
// wins a contested headline field (D2). Earlier sources in the list have higher
// authority (distro-authoritative first, then NVD, then others). Sources not listed
// rank below all listed ones. The exact table is an app-layer policy
// (EDR-KNOWLEDGE-01 D2 open item); the domain provides only the mechanism.
type Precedence struct {
	order map[string]int
}

// NewPrecedence builds a Precedence from sources in descending authority order.
func NewPrecedence(rankedSources ...string) Precedence {
	order := make(map[string]int, len(rankedSources))
	for i, s := range rankedSources {
		order[strings.ToLower(s)] = i
	}
	return Precedence{order: order}
}

// rankOf returns the authority rank of a source (lower = higher authority). Unlisted
// sources share the lowest rank.
func (p Precedence) rankOf(source string) int {
	if r, ok := p.order[strings.ToLower(source)]; ok {
		return r
	}
	return len(p.order) + 1
}

// Reconcile folds the Proposals into an EnterpriseView using the precedence rule. It is
// pure and order-independent (the D2 determinism guarantee):
//   - headline severity/CVSS = chosen by a strict total order — highest authority
//     (precedence rank) first, then a source's more recent observation, then (only for
//     an otherwise-exact tie, e.g. one source reporting two severities at once) the
//     higher severity, then CVSS, then source name. Precedence is the primary rule;
//     the later keys only break ties deterministically (never a naive worst-case or
//     newest-wins over the whole card);
//   - affected ranges + fix versions = the sorted union across vuln-facts;
//   - KEV / public-exploit = logical-OR; EPSS = the latest observation (ties → higher);
//   - applicabilities = the sorted set of vendor VEX statements (held, not folded).
func Reconcile(proposals []Proposal, prec Precedence, trust TrustPolicy) EnterpriseView {
	view := EnterpriseView{Severity: value.SeverityUnknown}

	var best headlineCandidate
	var bestSummary summaryCandidate
	rangeSet := map[string]struct{}{}
	latestRanges := map[string]rangeStatement{} // source → its latest range-bearing statement
	fixSet := newFixFold()
	carrierSet := map[string]struct{}{}
	epssChosen := false
	var epssTime time.Time
	appSet := map[Applicability]struct{}{}

	for _, p := range proposals {
		switch p.kind {
		case KindVulnFacts:
			f := p.vulnFacts
			if f.Severity != value.SeverityUnknown {
				c := headlineCandidate{
					set: true, rank: prec.rankOf(p.source), observedAt: p.observedAt,
					severity: f.Severity, cvss: f.CVSS, source: p.source,
				}
				if c.beats(best) {
					best = c
				}
			}
			if f.Summary != "" {
				sc := summaryCandidate{
					set: true, rank: prec.rankOf(p.source), observedAt: p.observedAt,
					source: p.source, text: f.Summary,
				}
				if sc.beats(bestSummary) {
					bestSummary = sc
				}
			}
			// The range verdict is graded by the sources whose RANGES stand in the view (T3): the
			// weakest of them. A source that only contributed FIXES does not grade it — the
			// version-range rule never reads a fix, and the fix verdict carries its own grade.
			// Measured 2026-10-14: Red Hat (asserted) puts a go-toolset fix on every Go card
			// whose ranges are OSV's and NVD's (observed); graded by the fix, 239 provable
			// out-of-range verdicts were left for a human while 74 fix-free ones auto-accepted.
			// The fold happens below, once the latest range statement per source is known.
			// Ranges are a union ACROSS sources (a distro's backport bound beside upstream's), but
			// from each source only its LATEST statement that carries ranges counts: the proposal
			// log is append-only, so a union across time would keep every range a source ever
			// said — including the shape a since-fixed translator got wrong (measured 2026-10-14:
			// a lone `>=0` from the old OSV pairing stayed on every Go card forever, and no later
			// correct statement could displace it).
			if len(f.AffectedRanges) > 0 || len(f.RangeStatements) > 0 {
				prev, seen := latestRanges[p.source]
				switch {
				case !seen || p.observedAt.After(prev.at):
					latestRanges[p.source] = rangeStatement{at: p.observedAt,
						ranges:     append([]string(nil), f.AffectedRanges...),
						statements: append([]value.RangeStatement(nil), f.RangeStatements...)}
				case p.observedAt.Equal(prev.at):
					// Same instant: no order between them, so both count (order independence).
					prev.ranges = append(prev.ranges, f.AffectedRanges...)
					prev.statements = append(prev.statements, f.RangeStatements...)
					latestRanges[p.source] = prev
				}
			}
			for _, fx := range f.Fixes {
				fixSet.add(fx)
			}
			// A UNION, like ranges and fixes: several sources may each name a carrier, and a CVE
			// can genuinely affect more than one product. Union is also the fail-safe direction —
			// a carrier named by any source keeps its components classified as carriers.
			for _, cp := range f.CarrierProducts {
				if strings.TrimSpace(cp) != "" {
					carrierSet[cp] = struct{}{}
				}
			}
		case KindExploitSignal:
			s := p.exploitSignal
			view.KEV = view.KEV || s.KEV
			view.ExploitPublic = view.ExploitPublic || s.ExploitPublic
			view.KEVRansomware = view.KEVRansomware || s.KEVRansomware
			view.KEVAdded = earliestStated(view.KEVAdded, s.KEVAdded)
			view.KEVDue = earliestStated(view.KEVDue, s.KEVDue)
			view.SignalTrust = foldTrust(view.SignalTrust, trust.ClassOf(p.source))
			// EPSS: latest observation wins; equal timestamps → higher value (deterministic).
			if !epssChosen || p.observedAt.After(epssTime) ||
				(p.observedAt.Equal(epssTime) && s.EPSS > view.EPSS) {
				view.EPSS = s.EPSS
				epssTime = p.observedAt
				epssChosen = true
			}
		case KindApplicability:
			appSet[*p.applicability] = struct{}{}
		}
	}

	if best.set {
		view.Severity = best.severity
		view.CVSS = best.cvss
		view.SeveritySource = best.source
		// The headline is winner-take-all, so it inherits exactly the winner's class —
		// not a fold across losing candidates that contributed nothing to it.
		view.HeadlineTrust = trust.ClassOf(best.source)
	}
	if bestSummary.set {
		view.Summary = bestSummary.text
		view.SummarySource = bestSummary.source
	}
	stmtSet := map[value.RangeStatement]struct{}{}
	for src, st := range latestRanges {
		for _, rng := range st.ranges {
			rangeSet[rng] = struct{}{}
		}
		for _, rs := range st.statements {
			// A statement's range is also part of the flat union, so a consumer reading only
			// AffectedRanges sees every range the card holds.
			rangeSet[rs.Range] = struct{}{}
			stmtSet[rs] = struct{}{}
		}
		view.RangeTrust = foldTrust(view.RangeTrust, trust.ClassOf(src))
	}
	view.AffectedRanges = sortedKeys(rangeSet)
	view.RangeStatements = sortedStatements(stmtSet)
	view.CarrierProducts = sortedKeys(carrierSet)
	view.Fixes = fixSet.sorted()
	view.FixedVersions = flatVersions(view.Fixes)
	dropSupersededScopeless(appSet)
	view.Applicabilities = sortedApplicabilities(appSet)
	return view
}

// headlineCandidate is a contender for the reconciled headline severity/CVSS, compared
// by a strict total order so the winner is independent of proposal order.
type headlineCandidate struct {
	set        bool
	rank       int
	observedAt time.Time
	severity   value.Severity
	cvss       value.CVSS
	source     string
}

// beats reports whether c should win the headline over the current best. The key,
// most-significant first: lower rank, newer observation, higher severity, higher CVSS,
// lower source name.
func (c headlineCandidate) beats(o headlineCandidate) bool {
	if !o.set {
		return true
	}
	if c.rank != o.rank {
		return c.rank < o.rank
	}
	if !c.observedAt.Equal(o.observedAt) {
		return c.observedAt.After(o.observedAt)
	}
	if cs, os := severityRank(c.severity), severityRank(o.severity); cs != os {
		return cs > os
	}
	if c.cvss.Score() != o.cvss.Score() {
		return c.cvss.Score() > o.cvss.Score()
	}
	return c.source < o.source
}

// summaryCandidate is a contender for the reconciled summary — the headline discipline
// (precedence, then recency) applied in its own race, since presence of prose and presence
// of a severity are independent per source. The trailing text/source keys only make the
// order total; they never override authority.
type summaryCandidate struct {
	set        bool
	rank       int
	observedAt time.Time
	source     string
	text       string
}

func (c summaryCandidate) beats(o summaryCandidate) bool {
	if !o.set {
		return true
	}
	if c.rank != o.rank {
		return c.rank < o.rank
	}
	if !c.observedAt.Equal(o.observedAt) {
		return c.observedAt.After(o.observedAt)
	}
	if c.source != o.source {
		return c.source < o.source
	}
	return c.text < o.text
}

// severityRank orders severities from least to most severe for deterministic
// tiebreaking (not for headline selection — precedence decides that).
func severityRank(s value.Severity) int {
	switch s {
	case value.SeverityNone:
		return 1
	case value.SeverityLow:
		return 2
	case value.SeverityMedium:
		return 3
	case value.SeverityHigh:
		return 4
	case value.SeverityCritical:
		return 5
	default:
		return 0 // unknown
	}
}

func (v EnterpriseView) equal(o EnterpriseView) bool {
	if v.Severity != o.Severity || v.CVSS != o.CVSS || v.SeveritySource != o.SeveritySource ||
		v.Summary != o.Summary || v.SummarySource != o.SummarySource ||
		v.EPSS != o.EPSS || v.KEV != o.KEV || v.ExploitPublic != o.ExploitPublic ||
		!v.KEVAdded.Equal(o.KEVAdded) || !v.KEVDue.Equal(o.KEVDue) || v.KEVRansomware != o.KEVRansomware {
		return false
	}
	// A trust change is a view change: evidence getting weaker or stronger is exactly
	// what Governance re-evaluates on, so it must fire FaultlineEnriched (D8).
	if v.HeadlineTrust != o.HeadlineTrust || v.RangeTrust != o.RangeTrust || v.SignalTrust != o.SignalTrust {
		return false
	}
	return equalStrings(v.AffectedRanges, o.AffectedRanges) &&
		equalFixes(v.Fixes, o.Fixes) &&
		equalApplicabilities(v.Applicabilities, o.Applicabilities)
}

// foldTrust accumulates a field-group's trust across contributing sources. The first
// contributor seeds the group (an unset accumulator means "no evidence yet", which
// value.MaxTrust would otherwise read as Inferred); every later one folds in via the
// monotonic max.
func foldTrust(acc, c value.TrustClass) value.TrustClass {
	if acc == "" {
		return c
	}
	return value.MaxTrust(acc, c)
}

func sortedKeys(set map[string]struct{}) []string {
	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// dropSupersededScopeless removes a statement carrying NO scope when an otherwise identical
// statement WITH a scope is present (DEF_VEX_SCOPE_STALE_TWIN, EDR-VEX-02 D8/D10).
//
// The view is the union of every applicability Proposal ever appended, and a Proposal is
// immutable — so a statement observed before Themis could read the vendor's CPE stays in the
// union forever, sitting beside the same assertion re-observed with its scope. Measured on the
// deployment: 1594 of ~3100 statements had no scope, and each was the historical twin of a
// scoped one. Two harms, and the first is the one this is for:
//
//  1. A scope-less row renders as applicability `unknown`, which per D4 means "Themis cannot
//     determine whether this applies". That is FALSE here — Themis can determine it, from the
//     twin. The row states uncertainty that no longer exists.
//  2. It made the operator's own validation query unreadable: the `(none)` bucket is the metric
//     EDR-VEX-02 says to stop on, and history was masquerading as a broken resolver.
//
// This discards no RECORD — D8 is about the append-only Proposal, which is untouched. It is a
// rule about the derived VIEW, which is where reconciliation already decides what evidence
// wins, and it is the same shape as the legacy fixed-version fallback: strictly-less-informative
// legacy data degrades rather than competing.
//
// Narrow on purpose: the scope must be EXACTLY empty, and the package, status and justification
// must match to the character. A statement Red Hat genuinely publishes with no readable CPE has
// no scoped twin, so it survives and still reads as `unknown` — which is correct, and is the
// distinction D4 exists to protect.
func dropSupersededScopeless(set map[Applicability]struct{}) {
	var zero value.ProductScope
	scoped := map[Applicability]struct{}{}
	for a := range set {
		if a.Scope.Known() {
			bare := a
			bare.Scope = zero
			scoped[bare] = struct{}{}
		}
	}
	for a := range set {
		if a.Scope != zero {
			continue
		}
		if _, superseded := scoped[a]; superseded {
			delete(set, a)
		}
	}
}

// rangeStatement is one source's latest word on the affected ranges, with when it said it.
type rangeStatement struct {
	at         time.Time
	ranges     []string
	statements []value.RangeStatement
}

func sortedApplicabilities(set map[Applicability]struct{}) []Applicability {
	if len(set) == 0 {
		return nil
	}
	out := make([]Applicability, 0, len(set))
	for a := range set {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Package != out[j].Package {
			return out[i].Package < out[j].Package
		}
		if out[i].Status != out[j].Status {
			return out[i].Status < out[j].Status
		}
		if out[i].Justification != out[j].Justification {
			return out[i].Justification < out[j].Justification
		}
		// Scope joins the tiebreak because two statements for one package can now differ ONLY
		// by scope (EDR-VEX-02 D7). Without it the order would depend on map iteration, and the
		// view is compared for equality — a nondeterministic order would report ViewChanged on
		// every fold and re-announce work that did not happen.
		if out[i].Scope.Family != out[j].Scope.Family {
			return out[i].Scope.Family < out[j].Scope.Family
		}
		if out[i].Scope.Major != out[j].Scope.Major {
			return out[i].Scope.Major < out[j].Scope.Major
		}
		// D14: a package can be `fixed` by two advisories for one product (two builds); the
		// advisory and build complete the key so the order stays total.
		if out[i].Advisory != out[j].Advisory {
			return out[i].Advisory < out[j].Advisory
		}
		return out[i].FixedVersion < out[j].FixedVersion
	})
	return out
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func equalApplicabilities(a, b []Applicability) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// FixesFor returns the fix versions attributed to a specific package, in a specific ecosystem.
//
// Only exactly-attributed fixes are returned: an unattributed one (Package "") is excluded, not
// treated as a wildcard. That is the whole point — a decision about one component must rest on
// evidence about THAT component, and "the source did not say which package" is not evidence
// about any of them. Callers that want everything published take FixedVersions instead, and must
// not decide with it.
//
// A known ecosystem is a filter; an unknown one is not (EDR-VEX-01 D8). A fix whose ecosystem is
// known and DIFFERENT from the asking component's is excluded — an Alpine apk bound is not a fix
// for a Rocky rpm, however exactly the package names match (KN-FIX-3, measured). A fix whose
// ecosystem is unknown still answers everything, the same fail-open direction as
// ClaimUnknown → carrier: only positive evidence of mismatch excludes.
func (v EnterpriseView) FixesFor(pkg, ecosystem string) []string {
	return v.FixesForInstall(pkg, ecosystem, "")
}

// FixesForInstall is FixesFor for a component whose rpm vendor is known (EDR-VERDICT-01 D12):
// a MODULE-build bound published by a different, known vendor is left out, because its build
// number comes from another build service and cannot be ordered against the install's.
//
// Three things keep the exclusion narrow, and each is deliberate:
//
//   - only module builds. A plain build's version reads the same on a 1:1 rebuild
//     (`1.1.1k-19.el8_10`), and the rebuild's own feed skips the advisories it merely cloned —
//     so a rebuild's plain packages are judged by the upstream vendor's bounds, correctly;
//   - only a KNOWN mismatch. An unknown vendor on either side excludes nothing, the same
//     fail-open direction as the ecosystem filter below;
//   - a module NEVRA (`name:stream-context`) names no build and is never excluded.
//
// vendor "" is FixesFor exactly.
func (v EnterpriseView) FixesForInstall(pkg, ecosystem, vendor string) []string {
	pkg = strings.TrimSpace(pkg)
	if pkg == "" {
		return nil
	}
	compEco := value.CanonicalEcosystem(ecosystem)
	// Package-specific fixes come FIRST, module-stream rebuilds after (KN-MODULE-1). A modular
	// advisory lists every RPM rebuilt in the stream, so a card can hold both a direct fix and a
	// stream rebuild for the same package — and "upgrade to the direct fix" is the better
	// instruction when one exists. Nothing is dropped: the stream rebuild IS valid remediation on
	// a modular system, and the fixed-verdict engine needs the full set to reason about backports.
	// Only the ORDER changes, which is what a consumer showing the first N reads.
	var direct, module []string
	for _, f := range v.Fixes {
		// D12 (KN-FIX-4): exact-equality first inside MatchesFixPackage, then normalized-name
		// equality — the vendor files a fix under its source/project name while the component
		// carries the binary name, and the exact-only rule left them permanently unmatched.
		if !MatchesFixPackage(f.Package, pkg) {
			continue
		}
		// A fix whose ecosystem is KNOWN and different is not this component's fix. Guarded on
		// both being non-empty, deliberately: an unknown ecosystem is a valid state of
		// incomplete knowledge and must filter nothing (EDR-IDENTITY-01 D1), which is why the
		// drawer still shows every candidate bound with a confirm-install-method caveat.
		//
		// FIX BOUNDS STAY ECOSYSTEM-SCOPED. Do NOT normalize two packaging identities into one
		// merely because they carry the same upstream software: Alpine ships Apache httpd as
		// `apache2` and Red Hat/Rocky as `httpd` (measured 2026-09-17 — apk bounds
		// `apache2 2.4.68-r0` beside rpm bounds `httpd 0:2.4.37-65.module+el8.10.0+…`). They are
		// the same PROJECT and different PACKAGES, on different version lines.
		//
		// Two independent guards stop an apk bound clearing an rpm component: the name rule above
		// (`apache2` and `httpd` share no root) and this ecosystem check. Normalizing the names
		// would remove the first — and because THIS one abstains when either side's ecosystem is
		// unknown, a component with an empty ecosystem would then be clearable by an Alpine
		// bound. That is the concrete chain, and it is why the naming difference is load-bearing
		// rather than cosmetic.
		if f.Ecosystem != "" && compEco != "" && f.Ecosystem != compEco {
			continue
		}
		if vendor != "" && f.Vendor != "" && f.Vendor != vendor && value.RPMModuleBuild(f.Version) != "" {
			continue // another vendor's module build: not comparable (D12)
		}
		if value.IsRPMModuleStream(f.Version) {
			module = append(module, f.Version)
			continue
		}
		direct = append(direct, f.Version)
	}
	return append(direct, module...)
}

// StrictFixesFor returns only the fixes POSITIVELY attributed to the given canonical
// ecosystem for the package — the verdict-grade selection (EDR-VEX-01 D9). Where FixesFor
// is fail-open (an unknown ecosystem still answers everything, so a display never hides a
// possible fix), a fixed-VERDICT must be fail-closed: it decides only on evidence that
// affirmatively claims the component's ecosystem, and an unstamped bound neither proves
// nor blocks. On a shared card an unstamped foreign bound in the fail-open set would never
// prove anything under the max-bound rule but would silently block the verdict forever —
// this selection is why the verdict stays useful exactly where estates share CVEs.
func (v EnterpriseView) StrictFixesFor(pkg, ecosystem string) []string {
	pkg = strings.TrimSpace(pkg)
	compEco := value.CanonicalEcosystem(ecosystem)
	if pkg == "" || compEco == "" {
		return nil // no positive identity to match against → no verdict-grade evidence
	}
	var out []string
	for _, f := range v.Fixes {
		if !MatchesFixPackage(f.Package, pkg) { // D12: same name rule as FixesFor
			continue
		}
		if f.Ecosystem != compEco {
			continue // unknown ("") included: only a positive stamp qualifies
		}
		out = append(out, f.Version)
	}
	return out
}

// fixFold accumulates the reconciled fix set. It is where the D8 single-normalization and the
// ecosystem merge live, and BOTH must be order-independent (the D2 determinism guarantee):
//
//   - every rpm-class fix version is normalized through value.RPMEVR before keying, so the
//     Red Hat form ("perl-4:5.26.3-419.el8") and the OSV form ("4:5.26.3-419.el8") of the same
//     fix collapse to ONE entry instead of rendering twice;
//   - the ecosystems contributed for one (package, version) are collected as a SET and resolved
//     at the end: exactly one known ecosystem → that one; none or conflicting known ones → ""
//     (unknown, which filters nothing — fail open). A pairwise merge would be order-dependent
//     (merge(merge(rpm,apk),apk) ≠ merge(rpm,merge(apk,apk))); the set is not.
type fixFold struct {
	ecos map[FixedVersion]map[string]struct{} // keyed with Ecosystem zeroed; value = contributed ecosystems
	// vendors collects the rpm vendors contributed for one key, resolved like ecos: exactly one
	// known vendor → that one; none or several → "" (EDR-VERDICT-01 D12). Several is the plain
	// build a rebuild republished under the same version — comparable by both, so unknown is
	// the honest answer and it excludes nothing.
	vendors map[FixedVersion]map[string]struct{}
	// advisories collects the advisory ids contributed for one key (EDR-VEX-02 D25). Unlike a
	// vendor they do not conflict — each names a document that shipped the build — so all are
	// kept, sorted.
	advisories map[FixedVersion]map[string]struct{}
}

func newFixFold() *fixFold {
	return &fixFold{
		ecos: map[FixedVersion]map[string]struct{}{}, vendors: map[FixedVersion]map[string]struct{}{},
		advisories: map[FixedVersion]map[string]struct{}{},
	}
}

func (ff *fixFold) add(f FixedVersion) {
	eco := value.CanonicalEcosystem(f.Ecosystem)
	if value.ClassifyEcosystem(eco) == value.VersionClassRPM {
		// The ONE rpm normalization path (D8): name always stripped. Only an ecosystem-known rpm
		// fix normalizes — a generic version must never have hyphen-segments taken from it.
		f.Version = value.RPMEVR(f.Version)
	}
	key := FixedVersion{Package: f.Package, Version: f.Version}
	if ff.ecos[key] == nil {
		ff.ecos[key] = map[string]struct{}{}
	}
	if eco != "" {
		ff.ecos[key][eco] = struct{}{}
	}
	if f.Vendor != "" {
		if ff.vendors[key] == nil {
			ff.vendors[key] = map[string]struct{}{}
		}
		ff.vendors[key][f.Vendor] = struct{}{}
	}
	for _, id := range SplitAdvisories(f.Advisory) {
		if ff.advisories[key] == nil {
			ff.advisories[key] = map[string]struct{}{}
		}
		ff.advisories[key][id] = struct{}{}
	}
}

// SplitAdvisories reads the ids out of a fix's Advisory label: one id, or several joined by ",".
func SplitAdvisories(label string) []string {
	var out []string
	for _, id := range strings.Split(label, ",") {
		if id = strings.TrimSpace(id); id != "" {
			out = append(out, id)
		}
	}
	return out
}

// advisoryOf resolves the advisory label of one folded key: every id given, sorted, joined.
func (ff *fixFold) advisoryOf(key FixedVersion) string {
	ids := make([]string, 0, len(ff.advisories[key]))
	for id := range ff.advisories[key] {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return strings.Join(ids, ",")
}

// vendorOf resolves the vendor of one folded key: the single known one, else "".
func (ff *fixFold) vendorOf(key FixedVersion) string {
	vendor := ""
	for v := range ff.vendors[key] {
		if vendor != "" {
			return "" // several vendors published this build under one version
		}
		vendor = v
	}
	return vendor
}

// StampFixVendors fills the EMPTY vendor of each reconciled fix from the card's own Proposals
// (EDR-VERDICT-01 D12). A view is materialized at fold time, so one written before the vendor
// existed carries none — and a card whose sources only restate themselves is never folded again.
// The Proposals were always kept, so the answer is derivable at load: interpretation at the
// boundary, the stored bytes untouched. A vendor the view already states is never overwritten.
func StampFixVendors(fixes []FixedVersion, proposals []Proposal) []FixedVersion {
	if len(fixes) == 0 {
		return fixes
	}
	fold := newFixFold()
	for _, p := range proposals {
		if p.kind != KindVulnFacts {
			continue
		}
		for _, fx := range p.vulnFacts.Fixes {
			fold.add(fx)
		}
	}
	out := append([]FixedVersion(nil), fixes...)
	for i := range out {
		key := FixedVersion{Package: out[i].Package, Version: out[i].Version}
		if out[i].Vendor == "" {
			out[i].Vendor = fold.vendorOf(key)
		}
		// The advisory label heals the same way (EDR-VEX-02 D25): a view folded before a source
		// restated its fixes with the id carries none, and the Proposals already hold it.
		if out[i].Advisory == "" {
			out[i].Advisory = fold.advisoryOf(key)
		}
	}
	return out
}

// sorted resolves each entry's ecosystem set and orders the result deterministically (package,
// version, ecosystem), so the same Proposals in any order yield byte-identical output.
func (ff *fixFold) sorted() []FixedVersion {
	if len(ff.ecos) == 0 {
		return nil
	}
	out := make([]FixedVersion, 0, len(ff.ecos))
	for key, set := range ff.ecos {
		f := key
		if len(set) == 1 {
			for eco := range set {
				f.Ecosystem = eco
			}
		}
		f.Vendor = ff.vendorOf(key)
		f.Advisory = ff.advisoryOf(key)
		out = append(out, f)
	}
	// (package, version) is the fold key, so no two entries tie on both — an ecosystem tiebreak
	// would be an unreachable branch (the equalFixes reasoning).
	sort.Slice(out, func(i, j int) bool {
		if out[i].Package != out[j].Package {
			return out[i].Package < out[j].Package
		}
		return out[i].Version < out[j].Version
	})
	return out
}

// flatVersions derives the legacy flat list: every distinct version, sorted.
func flatVersions(fixes []FixedVersion) []string {
	if len(fixes) == 0 {
		return nil
	}
	seen := map[string]struct{}{}
	for _, f := range fixes {
		seen[f.Version] = struct{}{}
	}
	return sortedKeys(seen)
}

// equalFixes compares two reconciled fix sets. slices.Equal rather than a hand-rolled loop
// because the element-wise branch is unreachable here: Fixes is a sorted set derived from an
// append-only union, so it grows monotonically and differing content always differs in length.
// A hand-rolled loop would carry a branch no test could reach honestly.
func equalFixes(a, b []FixedVersion) bool { return slices.Equal(a, b) }

// sortedStatements orders a statement set deterministically (ecosystem, package, range).
func sortedStatements(set map[value.RangeStatement]struct{}) []value.RangeStatement {
	out := make([]value.RangeStatement, 0, len(set))
	for st := range set {
		out = append(out, st)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Ecosystem != b.Ecosystem {
			return a.Ecosystem < b.Ecosystem
		}
		if a.Package != b.Package {
			return a.Package < b.Package
		}
		return a.Range < b.Range
	})
	return out
}

// RangesFor returns the ranges that speak about a component of the given ecosystem and names
// (KN-RANGE-ECO-1): the statements selected by value.SelectRanges, or the flat list when the
// card holds no statements. Every verdict about one component — the match-time gate and
// Governance's version-range rule — must read ranges through this, never AffectedRanges.
func (v EnterpriseView) RangesFor(ecosystem string, names ...string) []string {
	return value.SelectRanges(ecosystem, names, v.RangeStatements, v.AffectedRanges)
}

// earliestStated returns the earlier of two dates, treating zero as "not stated" rather than as
// the earliest possible date.
func earliestStated(a, b time.Time) time.Time {
	switch {
	case a.IsZero():
		return b
	case b.IsZero():
		return a
	case b.Before(a):
		return b
	default:
		return a
	}
}
