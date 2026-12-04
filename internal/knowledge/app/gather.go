package app

import (
	"context"
	"fmt"

	"github.com/themis-project/themis/internal/kernel/value"
	"github.com/themis-project/themis/internal/knowledge/domain"
)

// GatherSource is one named per-CVE source the on-demand gather may consult — the same
// CVEVulnSource shape the backfill sweep uses, so a source serves both without knowing which
// asked.
type GatherSource struct {
	Name string
	Src  CVEVulnSource
}

// GatherVendorSource is a per-CVE VENDOR source the gather may consult — the RedHatCVESource
// shape the Red Hat sweep uses, which answers with several Proposals per CVE (vendor severity,
// applicability statements, fixed builds) rather than one (EDR-INCIDENT-01 D4). Wired beside the
// CVEVulnSources so an operator can pull today's advisory bounds NOW instead of waiting out the
// sweep interval.
type GatherVendorSource struct {
	Name string
	Src  RedHatCVESource
}

// SourceGather is one source's outcome for one gathered CVE.
type SourceGather struct {
	Source    string
	Found     bool
	Recorded  bool // a NEW Proposal folded (a restatement is dropped by the aggregate and reads false)
	Withdrawn bool
	Err       string // per-source failure, reported not fatal — one dead feed must not void the gather
}

// GatherResult is the on-demand gather's complete answer.
type GatherResult struct {
	CVE         string
	FaultlineID string // set when a card exists after the gather (found or pre-existing fold)
	Sources     []SourceGather
}

// ErrInvalidCVE reports a gather request whose id is not a CVE.
var ErrInvalidCVE = fmt.Errorf("knowledge: not a valid CVE id")

// GatherService is the ON-DEMAND half of G-AI-1: "the AI asks, the feeds gather" — realized
// first as an explicit, operator-triggered fetch of ONE brand-new CVE's facts through the same
// per-CVE sources and fold path the scheduled sweeps use.
//
// The boundary it keeps is Domain Invariant 3 ("Gathering Is Not Knowing"): what a source
// returns lands as ordinary source Proposals, reconciled by the same precedence as any feed —
// gathering on demand changes WHEN facts arrive, never WHO decides what they mean. And unlike
// the scheduled sweeps, which are opt-in because a silent outbound call is a policy decision,
// this fires only on an explicit authenticated POST: the operator IS the opt-in.
//
// The other half of G-AI-1 — the AI automatically emitting "need more data on CVE-X" and this
// endpoint consuming it — is the Δ4-class push seam and stays deferred; a human (or script)
// reading an `insufficient` with a thin-grounding detail is the loop until then.
type GatherService struct {
	sources   []GatherSource
	vendors   []GatherVendorSource
	rangeGaps []GatherSource
	fold      *FaultlineService
}

// WithRangeGapSources adds per-CVE sources that are asked LAST and only to fill a gap: when the
// CVE has a card after the other sources were asked and that card states no version range
// (EDR-PSIRT-02 section 16). A card with no range makes the engine answer "cannot tell" about
// every component, and a person then judges each by hand; for a new CVE the CNA's own record
// usually states the range before NVD has analysed it. A gap source is not asked about a card
// that states a range, so it adds nothing where another source already spoke. What it returns
// is an ordinary Proposal under its own source name, reconciled like any other.
func (s *GatherService) WithRangeGapSources(sources ...GatherSource) *GatherService {
	s.rangeGaps = append(s.rangeGaps, sources...)
	return s
}

// WithVendorSources adds per-CVE vendor sources (D4). They are consulted after the CVE sources,
// in the order given, and report independently like them.
func (s *GatherService) WithVendorSources(vendors ...GatherVendorSource) *GatherService {
	s.vendors = append(s.vendors, vendors...)
	return s
}

// NewGatherService wires the on-demand gather. No sources means the endpoint honestly refuses
// rather than pretending to have looked.
func NewGatherService(fold *FaultlineService, sources ...GatherSource) *GatherService {
	return &GatherService{sources: sources, fold: fold}
}

// Enabled reports whether any source is wired.
func (s *GatherService) Enabled() bool { return s != nil && (len(s.sources) > 0 || len(s.vendors) > 0) }

// GatherCVE consults every wired source for one CVE and folds what they return. Per-source
// failures are reported, not fatal; a store failure is fatal (the gather cannot claim to have
// recorded what it could not).
func (s *GatherService) GatherCVE(ctx context.Context, raw string) (GatherResult, error) {
	cve, err := value.NewCVEID(raw)
	if err != nil {
		return GatherResult{}, fmt.Errorf("%w: %q", ErrInvalidCVE, raw)
	}
	out := GatherResult{CVE: cve.String()}
	for _, src := range s.sources {
		sg := SourceGather{Source: src.Name}
		facts, ferr := src.Src.VulnsForCVE(ctx, cve)
		if ferr != nil {
			sg.Err = ferr.Error()
			out.Sources = append(out.Sources, sg)
			continue
		}
		// Withdrawal first, as everywhere: a rejected CVE is retired, not enriched.
		if facts.Withdrawn {
			sg.Withdrawn = true
			if _, serr := s.fold.SupersedeFaultline(ctx, cve, src.Name); serr != nil {
				return out, serr
			}
			out.Sources = append(out.Sources, sg)
			continue
		}
		if !facts.Found {
			out.Sources = append(out.Sources, sg)
			continue
		}
		sg.Found = true
		f, recorded, serr := s.fold.FoldProposal(ctx, facts.Proposal.CVE, facts.Proposal.Proposal)
		if serr != nil {
			return out, serr
		}
		sg.Recorded = recorded
		out.FaultlineID = string(f.ID())
		out.Sources = append(out.Sources, sg)
	}
	for _, v := range s.vendors {
		sg := SourceGather{Source: v.Name}
		props, ferr := v.Src.FetchCVE(ctx, cve.String())
		if ferr != nil {
			sg.Err = ferr.Error()
			out.Sources = append(out.Sources, sg)
			continue
		}
		if len(props) == 0 {
			out.Sources = append(out.Sources, sg) // the vendor does not track this CVE: honest, not a failure
			continue
		}
		sg.Found = true
		for _, p := range props {
			f, recorded, serr := s.fold.FoldProposal(ctx, p.CVE, p.Proposal)
			if serr != nil {
				return out, serr
			}
			sg.Recorded = sg.Recorded || recorded
			out.FaultlineID = string(f.ID())
		}
		out.Sources = append(out.Sources, sg)
	}
	if err := s.fillRangeGap(ctx, cve, &out); err != nil {
		return out, err
	}
	return out, nil
}

// fillRangeGap asks the gap sources about a CVE whose card states no version range. The card
// is read as it stands after the other sources were folded, so a range any of them just stated
// closes the gap before a gap source is asked. With no card there is nothing to fill: a gap
// source describes ranges only and never starts a card. A gap source that fails is reported
// like any other source and does not void the gather.
func (s *GatherService) fillRangeGap(ctx context.Context, cve value.CVEID, out *GatherResult) error {
	if len(s.rangeGaps) == 0 {
		return nil
	}
	card, found, err := s.fold.repo.GetByCVE(ctx, cve.String())
	if err != nil {
		return err
	}
	if !found || card.Stage() == domain.StageSuperseded {
		return nil
	}
	out.FaultlineID = string(card.ID())
	for _, src := range s.rangeGaps {
		if view := card.View(); len(view.AffectedRanges) > 0 || len(view.RangeStatements) > 0 {
			return nil
		}
		sg := SourceGather{Source: src.Name}
		facts, ferr := src.Src.VulnsForCVE(ctx, cve)
		if ferr != nil {
			sg.Err = ferr.Error()
			out.Sources = append(out.Sources, sg)
			continue
		}
		if !facts.Found {
			out.Sources = append(out.Sources, sg)
			continue
		}
		sg.Found = true
		f, recorded, serr := s.fold.FoldProposal(ctx, facts.Proposal.CVE, facts.Proposal.Proposal)
		if serr != nil {
			return serr
		}
		sg.Recorded = recorded
		card = f
		out.Sources = append(out.Sources, sg)
	}
	return nil
}
