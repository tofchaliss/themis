package domain

import "fmt"

// FindingView is Intelligence's read-only view of a Governance Finding (D5) — the
// grounding subject of a position recommendation. It is a value mirror decoded from
// Governance's read API (FindingView JSON), never Governance's aggregate
// (Intelligence owns no truth, D1; no cross-context import).
type FindingView struct {
	ID          string
	ReleaseID   string
	FaultlineID string
	CVE         string
	Stage       string
	Components  []string // component purls
	// ClaimClasses aligns with Components: `carrier`, `scope`, or "" = unknown per component
	// (EDR-CORRELATION-01 D3). Carried for AI-204-2's thinness diagnosis — unknown is treated
	// as carrier everywhere, so only an explicit all-`scope` set reads as thin.
	ClaimClasses []string
	// The occurrence verdicts, aligned with Components (EDR-VERDICT-01 D5, AI-REC-1):
	// `cleared_vendor_fix` means those files provably carry the vendor's fix already; anything
	// else — including "" from an older projection — reads as open. Measured 2026-09-02: a
	// recommendation grounded 'affected' at 0.90 on a CLEARED copy because these fields were
	// decoded and discarded — the model was faithful to grounding the estate had outgrown.
	VerdictStates  []string
	VerdictGrades  []string
	VerdictReasons []string
}

// verdictAt reads the verdict for component i, tolerating an older projection whose arrays
// are absent or short — missing reads as open, the fail-safe direction.
func (f FindingView) verdictAt(i int) (state, grade, reason string) {
	if i < len(f.VerdictStates) {
		state = f.VerdictStates[i]
	}
	if i < len(f.VerdictGrades) {
		grade = f.VerdictGrades[i]
	}
	if i < len(f.VerdictReasons) {
		reason = f.VerdictReasons[i]
	}
	return state, grade, reason
}

// OpenCarrierCount reports how many occurrences are LIVE evidence: carrier-or-unknown class
// (EDR-CORRELATION-01) and not cleared by a vendor-fix verdict (EDR-VERDICT-01 D7).
func (f FindingView) OpenCarrierCount() int {
	n := 0
	for i := range f.Components {
		class := ""
		if i < len(f.ClaimClasses) {
			class = f.ClaimClasses[i]
		}
		state, _, _ := f.verdictAt(i)
		if class != "scope" && state != "cleared_vendor_fix" {
			n++
		}
	}
	return n
}

// ComponentLines renders each occurrence for a prompt, stating what the estate knows about it
// so the model can cite the verdict instead of tripping over it (AI-REC-1): a CLEARED copy is
// labeled with its grade and premise and is explicitly not live evidence; a scope-class row is
// labeled as a rebuild obligation, not a vulnerability claim; everything else is OPEN.
func (f FindingView) ComponentLines() []string {
	out := make([]string, 0, len(f.Components))
	for i, purl := range f.Components {
		class := ""
		if i < len(f.ClaimClasses) {
			class = f.ClaimClasses[i]
		}
		state, grade, reason := f.verdictAt(i)
		line := purl
		switch {
		case state == "cleared_vendor_fix":
			label := "CLEARED by vendor fix"
			if grade != "" {
				label += " (" + grade + ")"
			}
			if reason != "" {
				label += ": " + reason
			}
			line += " — " + label + " — NOT live evidence; this copy needs no action"
		case class == "scope":
			line += " — scope-class: in the advisory's rebuild set, no evidence it carries the flaw"
		default:
			line += " — OPEN"
		}
		out = append(out, line)
	}
	return out
}

// GroundingThinness names the deterministic reason a Decision capability's grounding cannot
// support a stance, when the backend already knows it BEFORE any model runs (AI-204-2).
// Returns "" when the grounding is not deterministically thin. Telemetry-only by decision:
// the 204 header stays opaque (AI-204-1's invariant); this string lands in Outcome.Detail so
// a decline's journal line carries its why — and so the eval loop (G-AI-2c) can tell "model
// can't reason" from "grounding had nothing to reason about".
func GroundingThinness(a FindingAssessment) string {
	f := a.Finding
	// All matched components explicitly scope-class ⇒ zero carriers: nothing in the grounding
	// says any component CARRIES the flaw (the CVE-2026-42496 case — 37 components, all from a
	// module-stream rebuild set). Unknown ("") counts as carrier, per EDR-CORRELATION-01.
	if GroundingHasNoSubject(a) {
		return fmt.Sprintf("grounding: %d component(s), all scope-class (zero carriers) — no evidence any component carries the flaw", len(f.Components))
	}
	// Every carrier occurrence cleared by a vendor-fix verdict (EDR-VERDICT-01 D7): the
	// grounding holds nothing LIVE to take a stance on — the queue would read this Finding at
	// residual 0, and a Decision asked anyway should be diagnosable as thin, not as a model
	// failure (AI-REC-1).
	if len(f.Components) > 0 && f.OpenCarrierCount() == 0 {
		return fmt.Sprintf("grounding: %d component(s), every carrier cleared by a vendor-fix verdict — nothing live to decide about", len(f.Components))
	}
	// No version evidence at all: nothing to run a range verdict on and no fix to reason from.
	if len(a.Knowledge.AffectedRanges) == 0 && len(a.Knowledge.FixedVersions) == 0 && a.Knowledge.UnattributedFixes == 0 {
		return "grounding: no affected ranges and no fix versions on record — nothing for a version verdict to stand on"
	}
	return ""
}

// GroundingHasNoSubject reports the ONE thinness reason that leaves a Decision capability with
// nothing to take a stance ABOUT: every matched component is explicitly scope-class, so zero
// components are evidenced to carry the flaw. Unknown ("") counts as a carrier
// (EDR-CORRELATION-01) — absence of attribution evidence must never hide a live vulnerability,
// and it must not silence a recommendation either.
//
// It is separated from the rest of GroundingThinness because it is the only reason that GATES
// (EDR-ATTRIBUTION-01 D12). The other two describe a subject whose disposition is already known
// or poorly evidenced — "every carrier cleared" still has a subject, and "no ranges and no fixes"
// still lets a model reason from the summary. This one has no subject at all, and a stance about
// nothing cannot be grounded however good the model is.
//
// Both callers read this single predicate so the gate and the telemetry label can never disagree
// about what "thin" meant.
func GroundingHasNoSubject(a FindingAssessment) bool {
	f := a.Finding
	// The class list must be complete: a partially-classified Finding is not evidence of zero
	// carriers, it is evidence of missing classification, and gating on it would silence a
	// recommendation for want of a label.
	if n := len(f.Components); n == 0 || n != len(f.ClaimClasses) {
		return false
	}
	for _, c := range f.ClaimClasses {
		if c != "scope" {
			return false
		}
	}
	return true
}

// FaultlineView is Intelligence's read-only view of a Knowledge Faultline's
// enrichment (D5, decoded from Knowledge's FaultlineView/EnterpriseView JSON) — the
// core risk signal grounding a recommendation.
type FaultlineView struct {
	ID  string
	CVE string
	// Summary is Knowledge's reconciled short account of WHAT the CVE is — already bounded at
	// ingestion, so it cannot blow the prompt budget (the AI-CTX-1 class). Grounding
	// Verification does not anchor to it; it informs the model the way it informs a human.
	Summary       string
	Severity      string
	CVSSScore     float64
	EPSS          float64
	KEV           bool
	ExploitPublic bool
	// FixedVersions are the fixes published for THIS finding's components, already SELECTED by
	// Governance (EDR-TRUST-01 T9). They are NOT the card's cross-package union: given the union
	// a model reasoned that python3-ply 3.9 was affected because it sorted below another
	// package's 0:0.1.7-16, at confidence 0.99 (AI-GROUND-1).
	FixedVersions []string
	// UnattributedFixes counts fixes the card holds that could not be tied to this component.
	// Surfaced to the model so an empty fix list is not read as "no fix exists" — the honest
	// reading is "a fix may exist but we cannot say which", which argues for `insufficient`.
	UnattributedFixes int
	AffectedRanges    []string
	// Fixes is the same selection as FixedVersions with the PACKAGE each build was published
	// for (AI-FIX-DATA-1, 2026-12-21). Governance always sent it; the Gateway decoded only the
	// bare version strings, so a model handed "2.4.37-65… 1.15.7-10…" could not tell the httpd
	// build from the mod_http2 one and had nothing to pair with an installed package.
	Fixes []AttributedFix
}

// AttributedFix is one published fix build with the package it is for. Vendor is the rpm
// vendor that built it, when the record says; it is shown, never decided on.
type AttributedFix struct {
	Package string
	Version string
	Vendor  string
	// Advisory is the one advisory Governance chose for what is installed (EDR-VEX-02 D25):
	// the installed vendor's own first, else Red Hat's. "" when no source named one.
	Advisory string
}

// FixLines renders the fix selection for a prompt, one line per build, each naming its
// package. An older projection that carries only the bare versions falls back to them, so a
// fix is never dropped for want of a label.
func (f FaultlineView) FixLines() []string {
	if len(f.Fixes) == 0 {
		return append([]string(nil), f.FixedVersions...)
	}
	out := make([]string, 0, len(f.Fixes))
	for _, x := range f.Fixes {
		line := x.Version
		if x.Package != "" {
			line = x.Package + " → " + x.Version
		}
		if x.Vendor != "" {
			line += " (built by " + x.Vendor + ")"
		}
		if x.Advisory != "" {
			line += " · advisory " + x.Advisory
		}
		out = append(out, line)
	}
	return out
}

// VendorStatementView is one vendor statement as Governance projects it for THIS Finding
// (EDR-VEX-02): the vendor's own status, the advisory and build on a `fixed` one, and beside
// them Themis's determination of whether it covers this release and one of its components.
type VendorStatementView struct {
	Package         string
	Status          string
	Justification   string
	Advisory        string
	FixedVersion    string
	ScopeMajor      string
	Applicability   string
	CoversComponent bool
}

// maxVendorStatementLines bounds what one prompt spends on vendor statements. A module
// advisory can state hundreds of packages; the ones about this Finding's components are few.
const maxVendorStatementLines = 20

// VendorStatementLines renders the vendor statements that are ABOUT this Finding — applicable
// to the release and covering one of its components — and then says, as a count, what was
// left out and why. The count is the point (AI-FIX-DATA-1): a statement for another product
// version is rightly not offered as this release's fix, but leaving it out in silence made
// "the vendor fixed this elsewhere" indistinguishable from "the vendor said nothing".
func (p FindingAssessment) VendorStatementLines() []string {
	var out []string
	other, more := 0, 0
	for _, v := range p.VendorStatements {
		if v.Applicability != "applicable" || !v.CoversComponent {
			other++
			continue
		}
		if len(out) >= maxVendorStatementLines {
			more++
			continue
		}
		line := v.Package + " — vendor status: " + v.Status
		if v.Advisory != "" {
			line += " · advisory " + v.Advisory
		}
		if v.FixedVersion != "" {
			line += " · fixed build " + v.FixedVersion
		}
		if v.Justification != "" {
			line += " · vendor reason: " + v.Justification
		}
		out = append(out, line)
	}
	if more > 0 {
		out = append(out, fmt.Sprintf("(%d more statement(s) for this release's components not shown)", more))
	}
	if other > 0 {
		out = append(out, fmt.Sprintf("(%d further vendor statement(s) exist for OTHER product versions or OTHER packages — they say nothing about this release's components)", other))
	}
	return out
}

// FixAvailable reports whether the Faultline has any known fixed version.
func (f FaultlineView) FixAvailable() bool { return len(f.FixedVersions) > 0 }

// PrecedentPosition is one of our own past Enterprise Positions pulled into grounding as
// labeled context. Δ2 pulls precedent on the SAME CVE from other releases (exact match,
// Score 0); Δ3a's Knowledge Engine additionally retrieves SEMANTICALLY similar past decisions
// — possibly a DIFFERENT CVE on the same component or bug-class — each with a cosine Score in
// [0,1] (Book IV Ch 8, RC-1). It is context, not instruction: the AI only reads it and the
// human still decides ("Gathering Is Not Knowing"). Ranking is delta-aware (G-AI-3): the
// PrecedentService weights each precedent by how much the release it was decided on overlaps
// the release under judgment, and both consumers see the same weight.
type PrecedentPosition struct {
	ReleaseID string
	Stance    string
	Rationale string
	SourceCVE string  // CVE of the precedent decision (may differ from the subject — Δ3a semantic precedent)
	Component string  // representative component of the precedent decision (label)
	Score     float64 // cosine similarity in [0,1] for a Δ3a retrieved precedent; 0 for a Δ2 exact-CVE precedent
	// ExactCVE marks a Δ2 exact-CVE precedent: a Position on the SAME Faultline in another
	// release. It used to be encoded as Score == 0, which a negative-cosine semantic hit could
	// impersonate and a genuine exact-CVE hit could lose (audit 2026-10-14, A3); the flag says it.
	ExactCVE bool
	// ReleaseOverlap is the posture overlap between the precedent's release and the subject's
	// (G-AI-3): |persisting| / (|fixed|+|new|+|persisting|) from the deterministic comparison
	// read (EDR-GOVERNANCE-01 D16). 1.0 = the releases share their whole open surface; 0 =
	// nothing in common. Meaningful only when OverlapKnown — an unreadable or empty comparison
	// leaves the precedent unweighted rather than penalized.
	ReleaseOverlap float64
	OverlapKnown   bool
}

// DeltaWeight is the G-AI-3 down-weight: how much of a precedent's retrieval score survives
// the release-to-release delta. An identical release keeps everything (1.0); a completely
// disjoint one keeps half (0.5) — down-weighted, NEVER dropped, because the precedent stays
// clearly labeled and the model/human weigh it themselves. Unknown overlap weighs 1.0.
func (p PrecedentPosition) DeltaWeight() float64 {
	if !p.OverlapKnown {
		return 1.0
	}
	return 0.5 + 0.5*p.ReleaseOverlap
}

// RankScore is the ordering key the PrecedentService sorts by (G-AI-3): the cosine similarity
// scaled by the delta weight for a semantic precedent; the delta weight alone for an exact-CVE
// precedent (whose Score is 0 by construction, not "no similarity").
func (p PrecedentPosition) RankScore() float64 {
	if p.ExactCVE {
		return p.DeltaWeight()
	}
	if p.Score <= 0 {
		return 0 // a non-positive cosine is no similarity, never "exact"
	}
	return p.Score * p.DeltaWeight()
}

// Before reports the deterministic order of two precedents at EQUAL rank score, so a tie never
// falls back to load or array order (audit 2026-10-14, A3): an exact-CVE precedent first, then
// the higher cosine, then release id, then source CVE.
func (p PrecedentPosition) Before(o PrecedentPosition) bool {
	if p.ExactCVE != o.ExactCVE {
		return p.ExactCVE
	}
	if p.Score != o.Score {
		return p.Score > o.Score
	}
	if p.ReleaseID != o.ReleaseID {
		return p.ReleaseID < o.ReleaseID
	}
	return p.SourceCVE < o.SourceCVE
}

// AssembledContext is the **Capability Context** (EDR-TRUST-01 T10): the shape a capability
// reasons over, derived in memory from the received Domain Projection and never persisted.
//
// It is a **view, not a source**. Shaping may reduce (filter, sort, group, summarise) but may
// introduce nothing the projection did not contain (rule 2), every element stays traceable to
// it (rule 3), and Grounding Verification anchors to the projection rather than to this
// (rule 4) — which is why Grounds delegates instead of re-implementing.
//
// Precedents are the one addition, and deliberately NOT citable evidence: they are
// supplementary reasoning context retrieved from the runtime's own semantic index, so they
// are excluded from Grounds by construction.
type AssembledContext struct {
	Projection FindingAssessment
	// Release is the authoritative projection when the subject is a Release (T9/T10). Exactly
	// one of Projection / Release / Comparison is populated, decided by the capability's
	// Selection Type and declared Needs.
	Release ReleasePosture
	// Comparison is the authoritative projection when the capability declared
	// NeedReleaseComparison (AI-CMP-1): Governance's cross-release diff, received verbatim.
	Comparison ReleaseComparison
	Precedents []PrecedentPosition
}

// Finding returns the subject Finding from the authoritative projection.
func (c AssembledContext) Finding() FindingView { return c.Projection.Finding }

// Faultline returns the CVE knowledge from the authoritative projection.
func (c AssembledContext) Faultline() FaultlineView { return c.Projection.Knowledge }

// Grounds delegates to the authoritative projection (T10 rule 4). A shaped view can never
// widen what counts as grounded — that is the whole point of anchoring to authority.
func (c AssembledContext) Grounds(ref string) bool {
	if c.Comparison.CandidateID != "" {
		return c.Comparison.Grounds(ref)
	}
	if c.Release.ReleaseID != "" {
		return c.Release.Grounds(ref)
	}
	return c.Projection.Grounds(ref)
}
