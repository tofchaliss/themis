package domain

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/themis-project/themis/internal/kernel/value"
)

// ProposalKind selects how the reconciliation rule (D2) folds a Proposal into the
// enterprise view; each kind carries a distinct payload.
type ProposalKind string

const (
	KindVulnFacts     ProposalKind = "vuln-facts"     // severity/CVSS, affected ranges, fixes
	KindExploitSignal ProposalKind = "exploit-signal" // EPSS, KEV, public exploit
	KindApplicability ProposalKind = "applicability"  // vendor VEX affected/not-affected
)

// Valid reports whether k is a recognized proposal kind.
func (k ProposalKind) Valid() bool {
	switch k {
	case KindVulnFacts, KindExploitSignal, KindApplicability:
		return true
	default:
		return false
	}
}

// VulnFacts is a vuln-facts payload: a source's account of severity, score, affected
// package/version ranges, and fix versions.
type VulnFacts struct {
	// Summary is the source's own short description of WHAT the vulnerability is — NVD's
	// English description, OSV's summary. It is evidence like every other field here, and it
	// exists because for the pipeline's first two months it was delivered by every feed and
	// dropped at this door: no screen, no report and no AI prompt could say what a CVE was
	// about, so a human had nothing to anchor a decision on and the model recommended
	// positions on vulnerabilities whose nature was never captured.
	//
	// It is deliberately NOT AI-generated. A feed's sentence is asserted by an authority,
	// stable, and citable; a generated one is inferred, differs per invocation, and would
	// vanish on an AI-off deployment (D13). The AI may later EXPLAIN on top of this; it never
	// substitutes for it.
	//
	// Bounded at ingestion (TruncateSummary) — AI-CTX-1 is what an unbounded text field does
	// to a model's budget, and a description field is the classic unbounded text field.
	Summary        string
	Severity       value.Severity
	CVSS           value.CVSS
	AffectedRanges []string
	// RangeStatements are the same ranges WITH the world each was published for — the
	// ecosystem and, when the source said, the package (KN-RANGE-ECO-1). AffectedRanges stays
	// the flat union for display and for consumers written before this field; a verdict about
	// one component selects from the statements (value.SelectRanges) and falls back to the flat
	// list only when a source stated no world at all.
	RangeStatements []value.RangeStatement
	// Fixes are the versions that resolve the vulnerability, each PAIRED WITH THE PACKAGE it
	// applies to.
	//
	// The package matters because one CVE routinely affects many packages — a RHEL module stream
	// advisory can name hundreds — and a bare list of versions cannot say which belongs to which.
	// Flattening them caused KN-FIX-1: a fixed-verdict compared an installed build against
	// another package's fix and silently dropped 31 live vulnerabilities on one release, and a
	// dashboard offered "upgrade python3-ply 3.9 to 0.1.7".
	//
	// Package may be empty when a source does not say (NVD reports fixes without naming the
	// package). An unattributed fix is usable for display but must never satisfy a per-component
	// verdict — see EnterpriseView.FixesFor.
	Fixes []FixedVersion
	// CarrierProducts are the products this source says CARRY the flaw, as opposed to the
	// packages an advisory happens to rebuild alongside them (EDR-CORRELATION-01 D4).
	//
	// Only a source that describes the FLAW can fill this: NVD's CPE configurations, or an OSV
	// record from a non-distro ecosystem. A distro advisory cannot — its package list is
	// shipping scope, and it carries no CVE→package mapping within itself.
	CarrierProducts []string
}

// UnattributedFixes wraps versions a source did not attribute to a package. They remain visible
// as "a fix is published" and can never satisfy a per-component verdict (see
// EnterpriseView.FixesFor), which is the safe reading of "the source did not say".
func UnattributedFixes(versions []string) []FixedVersion {
	if len(versions) == 0 {
		return nil
	}
	out := make([]FixedVersion, 0, len(versions))
	for _, v := range versions {
		out = append(out, FixedVersion{Version: v})
	}
	return out
}

// FixVersions is the flat list of fix versions, for display and for "is a fix published?".
// It deliberately drops the package attribution, so nothing deciding about one component may
// use it — that is what FixesFor is for.
func (f VulnFacts) FixVersions() []string {
	if len(f.Fixes) == 0 {
		return nil
	}
	out := make([]string, 0, len(f.Fixes))
	for _, fx := range f.Fixes {
		out = append(out, fx.Version)
	}
	return out
}

// FixedVersion is one remediation: the version that fixes the vulnerability, and the package it
// fixes it in.
type FixedVersion struct {
	Package string // "" when the source did not attribute it
	Version string
	// Ecosystem is the canonical ecosystem key the fix was published FOR ("rpm", "apk", "npm",
	// …; value.CanonicalEcosystem vocabulary), or "" when the source did not say.
	//
	// It exists because a bare (package, version) pair cannot say WHOSE package it fixes
	// (KN-FIX-3): with Alpine and Red Hat bounds on one shared card, a Rocky rpm component was
	// offered an Alpine apk version as "the published fix" — and the same selection feeds the
	// AI grounding, so the mis-attribution rode into recommendations (the AI-GROUND-1 class).
	// A known ecosystem is a filter; an unknown one never excludes (see EnterpriseView.FixesFor).
	Ecosystem string
	// Vendor is the rpm vendor that PUBLISHED the bound (value.RPMVendorRedHat, …), or "" when
	// the source did not say or the bound is not an rpm one (EDR-VERDICT-01 D12).
	//
	// It exists because a module build number is issued by each vendor's own build service:
	// `…module+el8.10.0+1775+6b057638` (Rocky) and `…module+el8.10.0+21653+eaff63f0` (Red Hat)
	// are the same upstream release and cannot be ordered against each other, yet the rpm
	// comparator orders them. Measured 2026-12-15: 337 of 647 cleared modular rows on Red Hat
	// components rested on a bound only Rocky published. Unknown never excludes.
	//
	// On the events that carry fixes it is an additive, omitted-when-empty property, so a
	// payload from a source that states no vendor is byte-identical to one written before the
	// field existed. Governance reads it to keep another vendor's module build out of the fix
	// list it shows for a package.
	Vendor string `json:"Vendor,omitempty"`
	// Advisory is the id of the advisory that SHIPPED this build, when the source that stated
	// the bound is itself an advisory ("RLSA-2026:1234", "ALSA-…", "RHSA-…"), else ""
	// (EDR-VEX-02 D25, 2026-12-21). On a reconciled fix it is every such id the card's sources
	// gave for the build, sorted and joined by ",": a plain build a rebuild republished has one
	// id per vendor, and which one a reader is shown is the consumer's choice by what is
	// installed — never Knowledge's.
	//
	// It exists because the Rocky sweep read the RLSA to learn the build and then dropped the
	// RLSA's name, so a Rocky package could only ever be shown Red Hat's advisory. It is a
	// label: nothing decides on it, and it is not on the events (`json:"-"`) — the read API
	// carries it to the one consumer that shows it.
	Advisory string `json:"-"`
}

// ExploitSignal is an exploit-signal payload: exploitation likelihood / known status.
type ExploitSignal struct {
	EPSS          float64 // 0.0–1.0 probability
	KEV           bool    // CISA Known-Exploited
	ExploitPublic bool    // a public exploit exists
	// KEV detail (EDR-REMEDIATION-01 D5): when CISA listed the CVE, the remediation due date it
	// set for federal agencies, and whether it is known to be used in ransomware campaigns. Zero
	// times and false mean "not stated", never "not exploited".
	KEVAdded      time.Time
	KEVDue        time.Time
	KEVRansomware bool
}

// Applicability is an applicability payload: a vendor VEX statement about a package.
// Whether to honor it for a given release is Governance's decision, not Knowledge's.
type Applicability struct {
	Package       string
	Status        string // e.g. "affected" / "not_affected" — THE VENDOR'S ASSERTION
	Justification string
	// Scope is the product the VENDOR said this statement covers, classified from the source
	// document's structured CPE (EDR-VEX-02 D5). It is part of the statement, not a conclusion
	// about it: whether the scope covers a given release is Themis's separate determination and
	// never overwrites Status or Justification (D1/D8).
	//
	// A zero Scope means the vendor supplied no readable scope, which downstream reads as
	// applicability `unknown` — epistemic uncertainty, never a product mismatch (D4).
	Scope value.ProductScope
	// Advisory and FixedVersion are set on a `fixed` statement only (EDR-VEX-02 D14): the
	// advisory that shipped the fix (e.g. RHSA-2023:2758) and the build it shipped (a NEVRA, or
	// a module stream id for a module build). They are the vendor's words too — part of the
	// statement, immutable, never a Themis conclusion. Empty on every other status.
	Advisory     string
	FixedVersion string
}

// Vendor statement statuses — the CLOSED set a consumer may switch on (EDR-VEX-02 D13): the
// OpenVEX four plus the three Red Hat states that are none of them. A status outside this set
// is refused at the constructor, naming the value, so a new vendor vocabulary fails loudly at
// the door rather than becoming prose nobody matches on.
const (
	StatusNotAffected        = "not_affected"
	StatusAffected           = "affected"
	StatusFixed              = "fixed"
	StatusUnderInvestigation = "under_investigation"
	StatusWillNotFix         = "will_not_fix"
	StatusFixDeferred        = "fix_deferred"
	StatusOutOfSupport       = "out_of_support"
)

// ApplicabilityStatuses lists the closed status set in a stable order.
var ApplicabilityStatuses = []string{
	StatusNotAffected, StatusAffected, StatusFixed, StatusUnderInvestigation,
	StatusWillNotFix, StatusFixDeferred, StatusOutOfSupport,
}

// KnownApplicabilityStatus reports whether status is in the closed set.
func KnownApplicabilityStatus(status string) bool {
	for _, s := range ApplicabilityStatuses {
		if s == status {
			return true
		}
	}
	return false
}

// Proposal is one source's non-authoritative input about a CVE (CON-0002): tagged with
// source + observation time + kind, carrying exactly the payload for its kind. Every
// source (feed, AI, human) produces this same shape; reconciliation — not the proposal
// — decides truth. It is immutable once constructed.
type Proposal struct {
	source        string
	observedAt    time.Time
	kind          ProposalKind
	vulnFacts     *VulnFacts
	exploitSignal *ExploitSignal
	applicability *Applicability
	// observation is the source revision this Proposal was parsed from, when the feed reports
	// one (EDR-SCORING-01 S2). It is TRANSPORT ONLY: never persisted with the Proposal, never
	// part of its content or of restatement detection. FaultlineService records it as source
	// ratings beside the fold, which is how every feed path reaches the rating store through
	// the one door they already share.
	observation *ObservationInput
}

// WithObservation returns a copy of the Proposal carrying the source revision it came from.
func (p Proposal) WithObservation(o ObservationInput) Proposal {
	c := o
	c.Ratings = append([]PublishedRating(nil), o.Ratings...)
	c.Applicability = append([]string(nil), o.Applicability...)
	p.observation = &c
	return p
}

// Observation returns the attached source revision, if any.
func (p Proposal) Observation() (ObservationInput, bool) {
	if p.observation == nil {
		return ObservationInput{}, false
	}
	return *p.observation, true
}

// sameAs reports whether two VulnFacts carry identical content (KN-PROPOSAL-BLOAT-1). Slices
// compare element-wise and in order: sources emit them in a stable order, so a reordering is
// itself a change worth recording rather than one worth suppressing.
//
// CarrierProducts is part of the comparison, added 2026-09-17 (KN-CLAIM-1). Leaving it out made
// a corrected carrier set INVISIBLE: severity, CVSS, ranges and fixes are unchanged when NVD
// re-reports the same CVE, so a re-poll carrying a different product list was dropped as a
// verbatim restatement and the carriers on the card never moved. That silently defeated both
// the shipped CPE application-part filter (whose whole effect is a SMALLER product list) and
// the inline re-classification trigger, which fires on a carrier-set change it would never
// have seen. A source changing its mind about which product carries a flaw is a new
// observation by any reading.
func (f VulnFacts) sameAs(other VulnFacts) bool {
	return f.Severity == other.Severity &&
		f.CVSS == other.CVSS &&
		f.Summary == other.Summary &&
		slices.Equal(f.AffectedRanges, other.AffectedRanges) &&
		slices.Equal(f.RangeStatements, other.RangeStatements) &&
		slices.Equal(f.CarrierProducts, other.CarrierProducts) &&
		slices.Equal(f.Fixes, other.Fixes)
}

// maxSummaryRunes bounds a stored summary. ~3 sentences of NVD prose; larger only means the
// tail of a long advisory nobody reads in a table row — and every byte stored here later
// rides a prompt.
const maxSummaryRunes = 480

// TruncateSummary normalizes a source description for storage: whitespace collapsed to
// single spaces (feed descriptions arrive with markdown line wrapping) and length capped at
// maxSummaryRunes with a visible ellipsis. One rule, owned by the domain, so every ACL
// bounds identically — a cap that lives per-ACL drifts per-ACL.
func TruncateSummary(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	r := []rune(s)
	if len(r) <= maxSummaryRunes {
		return s
	}
	return string(r[:maxSummaryRunes-1]) + "…"
}

func validSourceAndTime(source string, observedAt time.Time) error {
	switch {
	case strings.TrimSpace(source) == "":
		return errors.New("proposal: empty source")
	case observedAt.IsZero():
		return errors.New("proposal: zero observed-at")
	}
	return nil
}

// NewVulnFactsProposal builds a vuln-facts Proposal (defensively copying the ranges).
func NewVulnFactsProposal(source string, observedAt time.Time, facts VulnFacts) (Proposal, error) {
	if err := validSourceAndTime(source, observedAt); err != nil {
		return Proposal{}, err
	}
	if !facts.Severity.Valid() {
		return Proposal{}, errors.New("proposal: invalid severity")
	}
	copyFacts := VulnFacts{
		Summary:         facts.Summary,
		Severity:        facts.Severity,
		CVSS:            facts.CVSS,
		AffectedRanges:  append([]string(nil), facts.AffectedRanges...),
		RangeStatements: append([]value.RangeStatement(nil), facts.RangeStatements...),
		Fixes:           append([]FixedVersion(nil), facts.Fixes...),
		// Defensive copy like the rest: a caller mutating its slice afterwards must not be able
		// to change a Proposal that has already been recorded. The append-only audit trail is
		// only trustworthy if a recorded Proposal is immutable.
		CarrierProducts: append([]string(nil), facts.CarrierProducts...),
	}
	return Proposal{source: source, observedAt: observedAt.UTC(), kind: KindVulnFacts, vulnFacts: &copyFacts}, nil
}

// NewExploitSignalProposal builds an exploit-signal Proposal.
func NewExploitSignalProposal(source string, observedAt time.Time, sig ExploitSignal) (Proposal, error) {
	if err := validSourceAndTime(source, observedAt); err != nil {
		return Proposal{}, err
	}
	if sig.EPSS < 0 || sig.EPSS > 1 {
		return Proposal{}, errors.New("proposal: EPSS out of range [0,1]")
	}
	s := sig
	return Proposal{source: source, observedAt: observedAt.UTC(), kind: KindExploitSignal, exploitSignal: &s}, nil
}

// NewApplicabilityProposal builds an applicability Proposal.
func NewApplicabilityProposal(source string, observedAt time.Time, app Applicability) (Proposal, error) {
	if err := validSourceAndTime(source, observedAt); err != nil {
		return Proposal{}, err
	}
	if strings.TrimSpace(app.Package) == "" || strings.TrimSpace(app.Status) == "" {
		return Proposal{}, errors.New("proposal: applicability requires package and status")
	}
	if !KnownApplicabilityStatus(app.Status) {
		return Proposal{}, fmt.Errorf("proposal: applicability status %q is not one of %v", app.Status, ApplicabilityStatuses)
	}
	a := app
	return Proposal{source: source, observedAt: observedAt.UTC(), kind: KindApplicability, applicability: &a}, nil
}

// Source returns the provenance (feed / AI capability / human) that raised the proposal.
func (p Proposal) Source() string { return p.source }

// ObservedAt returns when the source observed the fact.
func (p Proposal) ObservedAt() time.Time { return p.observedAt }

// Kind returns the proposal kind.
func (p Proposal) Kind() ProposalKind { return p.kind }

// VulnFacts returns the vuln-facts payload and whether this proposal carries one.
func (p Proposal) VulnFacts() (VulnFacts, bool) {
	if p.vulnFacts == nil {
		return VulnFacts{}, false
	}
	f := *p.vulnFacts
	f.AffectedRanges = append([]string(nil), p.vulnFacts.AffectedRanges...)
	f.RangeStatements = append([]value.RangeStatement(nil), p.vulnFacts.RangeStatements...)
	f.Fixes = append([]FixedVersion(nil), p.vulnFacts.Fixes...)
	return f, true
}

// ExploitSignal returns the exploit-signal payload and whether this proposal carries one.
func (p Proposal) ExploitSignal() (ExploitSignal, bool) {
	if p.exploitSignal == nil {
		return ExploitSignal{}, false
	}
	return *p.exploitSignal, true
}

// Applicability returns the applicability payload and whether this proposal carries one.
func (p Proposal) Applicability() (Applicability, bool) {
	if p.applicability == nil {
		return Applicability{}, false
	}
	return *p.applicability, true
}
