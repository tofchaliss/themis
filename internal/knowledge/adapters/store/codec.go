package store

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/themis-project/themis/internal/kernel/value"
	"github.com/themis-project/themis/internal/knowledge/domain"
)

// viewDTO is the persisted (jsonb) shape of the materialized enterprise view. CVSS is
// split into score + vector because value.CVSS is not directly JSON-encodable.
type viewDTO struct {
	Severity       string  `json:"severity"`
	CVSSScore      float64 `json:"cvss_score"`
	CVSSVector     string  `json:"cvss_vector"`
	SeveritySource string  `json:"severity_source"`
	// Summary/SummarySource — additive and omitempty: a card written before this decodes to
	// empty and gains its summary on the next fold (the NVD stale-sweep revisits every card),
	// which correctly reports one view change.
	Summary        string   `json:"summary,omitempty"`
	SummarySource  string   `json:"summary_source,omitempty"`
	AffectedRanges []string `json:"affected_ranges"`
	// RangeStatements — the ranges with their ecosystem/package (KN-RANGE-ECO-1). Additive and
	// omitempty: a card written before this decodes with none, and every verdict then reads the
	// flat list exactly as before.
	RangeStatements []rangeStatementDTO `json:"range_statements,omitempty"`
	// CarrierProducts — which product CARRIES the flaw (EDR-CORRELATION-01 D4). Additive and
	// omitempty: a card written before this decodes to empty, which classifies every component
	// as ClaimUnknown and therefore as a carrier — exactly the pre-change behaviour.
	CarrierProducts []string `json:"carrier_products,omitempty"`
	// Fixes is the authoritative, package-attributed form; FixedVersions is its flat union,
	// retained so a card written before KN-FIX-1 still decodes and so the wire shape is unchanged.
	Fixes         []fixedVersionDTO `json:"fixes,omitempty"`
	FixedVersions []string          `json:"fixed_versions"`
	EPSS          float64           `json:"epss"`
	KEV           bool              `json:"kev"`
	ExploitPublic bool              `json:"exploit_public"`
	// KEV detail (EDR-REMEDIATION-01 D5): omitempty, so a card stored before this decodes to
	// "not stated" and its bytes are unchanged until a KEV proposal restates it.
	KEVAdded        string             `json:"kev_added,omitempty"`
	KEVDue          string             `json:"kev_due,omitempty"`
	KEVRansomware   bool               `json:"kev_ransomware,omitempty"`
	Applicabilities []applicabilityDTO `json:"applicabilities"`

	// Per-field-group trust (EDR-TRUST-01 T3). These MUST round-trip: the view is
	// reloaded before every fold, so a dropped field decodes as empty, gets recomputed,
	// and the aggregate reports a spurious view change on every single fold — firing a
	// duplicate FaultlineEnriched each time. Omitting them here is exactly the defect
	// TestViewChangeEmitsOneEvent catches.
	//
	// Adding them is backward-compatible: the column is jsonb, so pre-existing rows
	// decode with empty trust and are repopulated on their next fold — which correctly
	// reports one view change, because the view genuinely gained information.
	HeadlineTrust string `json:"headline_trust,omitempty"`
	RangeTrust    string `json:"range_trust,omitempty"`
	SignalTrust   string `json:"signal_trust,omitempty"`
}

type applicabilityDTO struct {
	Package       string `json:"package"`
	Status        string `json:"status"`
	Justification string `json:"justification"`
	// The vendor-stated product scope (EDR-VEX-02 D5). Stored as two FLAT fields rather than a
	// nested object for the same reason the read API emits them flat: a half-populated object
	// must not read as an established scope. Both empty = the vendor supplied no readable scope,
	// which downstream reads as applicability `unknown`.
	//
	// These are part of the round-trip contract named above: dropping them made every reloaded
	// statement scope-less, so the fold recomputed the scope and reported a view change on every
	// single fold — the exact defect the comment on the trust fields warns about, observed live
	// as 1844 statements all with an empty scope.
	ScopeFamily string `json:"scope_family,omitempty"`
	ScopeMajor  string `json:"scope_major,omitempty"`
	// D14: the advisory and build of a `fixed` statement — same round-trip contract.
	Advisory     string `json:"advisory,omitempty"`
	FixedVersion string `json:"fixed_version,omitempty"`
}

func marshalView(v domain.EnterpriseView) ([]byte, error) {
	dto := viewDTO{
		Severity: string(v.Severity), CVSSScore: v.CVSS.Score(), CVSSVector: v.CVSS.Vector(),
		SeveritySource: v.SeveritySource, Summary: v.Summary, SummarySource: v.SummarySource,
		AffectedRanges:  v.AffectedRanges,
		RangeStatements: statementsToDTO(v.RangeStatements),
		CarrierProducts: v.CarrierProducts,
		Fixes:           fixesToDTO(v.Fixes), FixedVersions: v.FixedVersions,
		EPSS: v.EPSS, KEV: v.KEV, ExploitPublic: v.ExploitPublic,
		KEVAdded: dateOut(v.KEVAdded), KEVDue: dateOut(v.KEVDue), KEVRansomware: v.KEVRansomware,
		HeadlineTrust: string(v.HeadlineTrust), RangeTrust: string(v.RangeTrust), SignalTrust: string(v.SignalTrust),
	}
	for _, a := range v.Applicabilities {
		dto.Applicabilities = append(dto.Applicabilities, applicabilityDTO{
			Package: a.Package, Status: a.Status, Justification: a.Justification,
			ScopeFamily: a.Scope.Family, ScopeMajor: a.Scope.Major,
			Advisory: a.Advisory, FixedVersion: a.FixedVersion,
		})
	}
	return json.Marshal(dto)
}

func unmarshalView(raw []byte) (domain.EnterpriseView, error) {
	var dto viewDTO
	if err := json.Unmarshal(raw, &dto); err != nil {
		return domain.EnterpriseView{}, err
	}
	cvss, err := value.NewCVSS(dto.CVSSScore, dto.CVSSVector)
	if err != nil {
		return domain.EnterpriseView{}, err
	}
	v := domain.EnterpriseView{
		Severity: value.Severity(dto.Severity), CVSS: cvss, SeveritySource: dto.SeveritySource,
		Summary:         dto.Summary,
		SummarySource:   dto.SummarySource,
		AffectedRanges:  dto.AffectedRanges,
		RangeStatements: statementsFromDTO(dto.RangeStatements),
		CarrierProducts: dto.CarrierProducts,
		Fixes:           fixesFromDTO(dto.Fixes, dto.FixedVersions),
		FixedVersions:   dto.FixedVersions,
		EPSS:            dto.EPSS, KEV: dto.KEV, ExploitPublic: dto.ExploitPublic,
		KEVAdded: dateIn(dto.KEVAdded), KEVDue: dateIn(dto.KEVDue), KEVRansomware: dto.KEVRansomware,
		HeadlineTrust: value.TrustClass(dto.HeadlineTrust),
		RangeTrust:    value.TrustClass(dto.RangeTrust),
		SignalTrust:   value.TrustClass(dto.SignalTrust),
	}
	for _, a := range dto.Applicabilities {
		v.Applicabilities = append(v.Applicabilities, domain.Applicability{
			Package: a.Package, Status: a.Status, Justification: a.Justification,
			Scope:    value.ProductScope{Family: a.ScopeFamily, Major: a.ScopeMajor},
			Advisory: a.Advisory, FixedVersion: a.FixedVersion,
		})
	}
	return v, nil
}

// proposalPayloadDTO is the persisted (jsonb) shape of a Proposal's kind-specific
// payload (source/observed-at/kind live in their own columns).
type proposalPayloadDTO struct {
	Summary         string              `json:"summary,omitempty"`
	Severity        string              `json:"severity,omitempty"`
	CVSSScore       float64             `json:"cvss_score,omitempty"`
	CVSSVector      string              `json:"cvss_vector,omitempty"`
	AffectedRanges  []string            `json:"affected_ranges,omitempty"`
	RangeStatements []rangeStatementDTO `json:"range_statements,omitempty"`
	CarrierProducts []string            `json:"carrier_products,omitempty"`
	Fixes           []fixedVersionDTO   `json:"fixes,omitempty"`
	// FixedVersions is the pre-KN-FIX-1 shape, still DECODED so stored Proposals keep working;
	// nothing writes it any more.
	FixedVersions []string `json:"fixed_versions,omitempty"`
	EPSS          float64  `json:"epss,omitempty"`
	KEV           bool     `json:"kev,omitempty"`
	ExploitPublic bool     `json:"exploit_public,omitempty"`
	KEVAdded      string   `json:"kev_added,omitempty"`
	KEVDue        string   `json:"kev_due,omitempty"`
	KEVRansomware bool     `json:"kev_ransomware,omitempty"`
	Package       string   `json:"package,omitempty"`
	Status        string   `json:"status,omitempty"`
	Justification string   `json:"justification,omitempty"`
	// The vendor-stated product scope (EDR-VEX-02 D5), flat for the same reason as the view DTO.
	// A Proposal is immutable, so one stored before this field decodes with an empty scope and
	// stays that way — correctly, since the scope was never captured for it. New Proposals from
	// the same feed carry it, and the reconciled view takes the union, so a card heals as soon
	// as the feed re-observes it.
	ScopeFamily  string `json:"scope_family,omitempty"`
	ScopeMajor   string `json:"scope_major,omitempty"`
	Advisory     string `json:"advisory,omitempty"`
	FixedVersion string `json:"fixed_version,omitempty"`
}

func marshalProposalPayload(p domain.Proposal) ([]byte, error) {
	var dto proposalPayloadDTO
	switch p.Kind() {
	case domain.KindVulnFacts:
		f, _ := p.VulnFacts()
		dto.Summary = f.Summary
		dto.Severity = string(f.Severity)
		dto.CVSSScore = f.CVSS.Score()
		dto.CVSSVector = f.CVSS.Vector()
		dto.AffectedRanges = f.AffectedRanges
		dto.RangeStatements = statementsToDTO(f.RangeStatements)
		dto.CarrierProducts = f.CarrierProducts
		dto.Fixes = fixesToDTO(f.Fixes)
	case domain.KindExploitSignal:
		s, _ := p.ExploitSignal()
		dto.EPSS = s.EPSS
		dto.KEV = s.KEV
		dto.ExploitPublic = s.ExploitPublic
		dto.KEVAdded, dto.KEVDue, dto.KEVRansomware = dateOut(s.KEVAdded), dateOut(s.KEVDue), s.KEVRansomware
	case domain.KindApplicability:
		a, _ := p.Applicability()
		dto.Package = a.Package
		dto.Status = a.Status
		dto.Justification = a.Justification
		dto.ScopeFamily = a.Scope.Family
		dto.ScopeMajor = a.Scope.Major
		dto.Advisory = a.Advisory
		dto.FixedVersion = a.FixedVersion
	}
	return json.Marshal(dto)
}

func unmarshalProposal(source string, observedAt time.Time, kind string, payload []byte) (domain.Proposal, error) {
	var dto proposalPayloadDTO
	if err := json.Unmarshal(payload, &dto); err != nil {
		return domain.Proposal{}, err
	}
	switch domain.ProposalKind(kind) {
	case domain.KindVulnFacts:
		cvss, err := value.NewCVSS(dto.CVSSScore, dto.CVSSVector)
		if err != nil {
			return domain.Proposal{}, err
		}
		return domain.NewVulnFactsProposal(source, observedAt, domain.VulnFacts{
			Summary:  dto.Summary,
			Severity: value.Severity(dto.Severity), CVSS: cvss, AffectedRanges: dto.AffectedRanges,
			RangeStatements: statementsFromDTO(dto.RangeStatements),
			CarrierProducts: dto.CarrierProducts,
			// A Proposal stored before KN-FIX-1 has only the flat list; decode it as unattributed
			// rather than dropping it. Unattributed fixes never satisfy a per-component verdict,
			// so an old row degrades to "a fix exists" instead of to a wrong decision.
			// stampFixEcosystems then backfills a missing ecosystem from the source (D8).
			Fixes: stampFixVendors(source, stampFixEcosystems(source, fixesFromDTO(dto.Fixes, dto.FixedVersions))),
		})
	case domain.KindExploitSignal:
		return domain.NewExploitSignalProposal(source, observedAt, domain.ExploitSignal{EPSS: dto.EPSS, KEV: dto.KEV, ExploitPublic: dto.ExploitPublic,
			KEVAdded: dateIn(dto.KEVAdded), KEVDue: dateIn(dto.KEVDue), KEVRansomware: dto.KEVRansomware})
	case domain.KindApplicability:
		return domain.NewApplicabilityProposal(source, observedAt, domain.Applicability{
			Package: dto.Package, Status: dto.Status, Justification: dto.Justification,
			Scope:    value.ProductScope{Family: dto.ScopeFamily, Major: dto.ScopeMajor},
			Advisory: dto.Advisory, FixedVersion: dto.FixedVersion,
		})
	default:
		return domain.Proposal{}, fmt.Errorf("knowledge: unknown proposal kind %q", kind)
	}
}

// fixedVersionDTO persists a remediation with the package (and, since KN-FIX-3, the ecosystem)
// it applies to. Ecosystem is additive-optional: a row written before it decodes to "".
//
// Vendor (EDR-VERDICT-01 D12) is additive-optional the same way: a row written before it
// decodes to "", and is healed from the Proposal's source or, for a view, from the card's
// Proposals at load.
type fixedVersionDTO struct {
	Package   string `json:"package,omitempty"`
	Version   string `json:"version"`
	Ecosystem string `json:"ecosystem,omitempty"`
	Vendor    string `json:"vendor,omitempty"`
	// Advisory (EDR-VEX-02 D25) is additive-optional too: absent on every row written before it.
	Advisory string `json:"advisory,omitempty"`
}

func fixesToDTO(fixes []domain.FixedVersion) []fixedVersionDTO {
	if len(fixes) == 0 {
		return nil
	}
	out := make([]fixedVersionDTO, 0, len(fixes))
	for _, f := range fixes {
		out = append(out, fixedVersionDTO{Package: f.Package, Version: f.Version, Ecosystem: f.Ecosystem, Vendor: f.Vendor, Advisory: f.Advisory})
	}
	return out
}

// fixesFromDTO decodes the attributed form, falling back to the legacy flat list as UNATTRIBUTED
// fixes. The fallback is what makes this migration-free: a card or Proposal written before
// KN-FIX-1 still loads, and its fixes degrade to "published, package unknown" — visible, but
// unable to decide about any component.
func fixesFromDTO(fixes []fixedVersionDTO, legacy []string) []domain.FixedVersion {
	if len(fixes) > 0 {
		out := make([]domain.FixedVersion, 0, len(fixes))
		for _, f := range fixes {
			out = append(out, domain.FixedVersion{Package: f.Package, Version: f.Version, Ecosystem: f.Ecosystem, Vendor: f.Vendor, Advisory: f.Advisory})
		}
		return out
	}
	if len(legacy) == 0 {
		return nil
	}
	out := make([]domain.FixedVersion, 0, len(legacy))
	for _, v := range legacy {
		out = append(out, domain.FixedVersion{Version: v})
	}
	return out
}

// sourceEcosystem is the decode-time healing table for the append-only history (EDR-VEX-01 D8).
// Proposals are immutable, so a fix persisted before Ecosystem existed can never be edited to
// carry one — but the SOURCE column was always stored, and these feeds each publish for exactly
// one ecosystem, so the ecosystem is derivable from provenance alone. Interpretation at the
// boundary, not mutation of the record: the stored bytes are untouched, and because the view is
// recomputed from all Proposals on every fold, every live card heals on its next enrichment with
// no migration. Multi-ecosystem sources (osv, nvd, scanners) are deliberately absent — for them
// only the per-record field the ACL now writes is evidence.
var sourceEcosystem = map[string]string{
	"redhat": "rpm",
	"alpine": "apk",
}

// stampFixEcosystems fills an EMPTY fix ecosystem from the proposal's source. A non-empty one is
// never overwritten — what the record states beats what provenance implies.
func stampFixEcosystems(source string, fixes []domain.FixedVersion) []domain.FixedVersion {
	eco, ok := sourceEcosystem[source]
	if !ok {
		return fixes
	}
	for i := range fixes {
		if fixes[i].Ecosystem == "" {
			fixes[i].Ecosystem = eco
		}
	}
	return fixes
}

// sourceVendor is the same decode-time healing for the rpm vendor of a fix bound (EDR-VERDICT-01
// D12): these feeds each publish one vendor's builds, so a Proposal stored before the field
// existed still says whose build it names. `osv` is absent on purpose — it relays several
// vendors' advisories, and only the per-record field its ACL now writes is evidence.
var sourceVendor = map[string]string{
	"redhat": value.RPMVendorRedHat,
	"rocky":  value.RPMVendorRocky,
}

// stampFixVendors fills an EMPTY vendor on the rpm-class fixes of a Proposal from its source. A
// vendor the record states is never overwritten, and a fix of another ecosystem gets none.
func stampFixVendors(source string, fixes []domain.FixedVersion) []domain.FixedVersion {
	vendor, ok := sourceVendor[source]
	if !ok {
		return fixes
	}
	for i := range fixes {
		if fixes[i].Vendor == "" && value.ClassifyEcosystem(fixes[i].Ecosystem) == value.VersionClassRPM {
			fixes[i].Vendor = vendor
		}
	}
	return fixes
}

// rangeStatementDTO is a range with its world, as stored (KN-RANGE-ECO-1).
type rangeStatementDTO struct {
	Ecosystem string `json:"ecosystem,omitempty"`
	Package   string `json:"package,omitempty"`
	Range     string `json:"range"`
}

func statementsToDTO(in []value.RangeStatement) []rangeStatementDTO {
	if len(in) == 0 {
		return nil
	}
	out := make([]rangeStatementDTO, 0, len(in))
	for _, st := range in {
		out = append(out, rangeStatementDTO{Ecosystem: st.Ecosystem, Package: st.Package, Range: st.Range})
	}
	return out
}

func statementsFromDTO(in []rangeStatementDTO) []value.RangeStatement {
	if len(in) == 0 {
		return nil
	}
	out := make([]value.RangeStatement, 0, len(in))
	for _, st := range in {
		out = append(out, value.RangeStatement{Ecosystem: st.Ecosystem, Package: st.Package, Range: st.Range})
	}
	return out
}

// dateOut writes a KEV date as YYYY-MM-DD, or nothing for "not stated".
func dateOut(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02")
}

// dateIn reads a stored KEV date; an empty or unreadable value is "not stated".
func dateIn(s string) time.Time {
	t, err := time.Parse("2006-01-02", s)
	if err != nil {
		return time.Time{}
	}
	return t.UTC()
}
