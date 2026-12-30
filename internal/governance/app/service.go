package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/themis-project/themis/internal/governance/domain"
	"github.com/themis-project/themis/internal/kernel/value"
)

const maxSaveRetries = 5

// enrichmentActorID is the recorded proposer id for the system-generated proposal raised
// when a Faultline is enriched (D6). It is ActorSystem — a proposer with no authority.
const enrichmentActorID = "knowledge-enrichment"

// vexApplicabilityActorID is the proposer id for the system not_affected Proposal raised from
// a vendor VEX statement (EDR-VEX-01 D4). Also ActorSystem — it proposes suppression; a policy
// or human still decides. vexStatusNotAffected is the VEX vocabulary value it keys on.
const (
	vexApplicabilityActorID = "vex-applicability"
	vexStatusNotAffected    = "not_affected"
	vexStatusFixed          = "fixed"
)

// vexNoFixStatuses are the vendor statuses that say "the flaw is real and we ship no fix"
// (EDR-VEX-02 D18): an applicable one proposes `accepted_risk` for a person to take.
var vexNoFixStatuses = map[string]bool{"will_not_fix": true, "fix_deferred": true, "out_of_support": true}

// vexNoFixProposalPrefix marks the accepted_risk proposals raised from those statements; the
// disposition watcher recognizes a Position resting on one by it (D20).
const vexNoFixProposalPrefix = "vexwnf:"

// versionRangeActorID is the proposer id for the system not_affected Proposal raised by the
// deterministic version-range rule (EDR-TRUST-01 T5). ActorSystem — Governance's own
// automation, so policy may auto-accept it; the verdict rests on Observed evidence when the
// ranges do.
const versionRangeActorID = "version-range"

// errNoop signals that a use-case body made no persistable change (an idempotent
// re-delivery). The mutate loop treats it as success and skips the save entirely.
var errNoop = errors.New("governance: no change")

// FindingService orchestrates the Governance write use cases over its ports (BCK-0038). It
// never edits aggregate state directly — every mutation is a domain operation (DOM-0030).
type FindingService struct {
	repo     Repository
	ids      IDGenerator
	clock    Clock
	policies []domain.PolicyRule
	advisor  PositionAdvisor // optional AI seam (nil = AI disabled); set via WithAdvisor
	// epssDriftThreshold is the EPSS rise that re-surfaces a suppressed Finding (GOV-14b).
	// Zero means the domain default; the constructor seeds it so a zero value can never be
	// mistaken for "re-surface on any change".
	epssDriftThreshold float64
}

// WithEPSSDriftThreshold overrides the EPSS rise that counts as material drift
// (THEMIS_EPSS_DRIFT_THRESHOLD) and returns the service for chaining. An out-of-range value falls
// back to the domain default inside DetectDispositionDrift — a misconfigured knob must not silently
// disable the safety net under a live suppression mechanism.
func (s *FindingService) WithEPSSDriftThreshold(t float64) *FindingService {
	s.epssDriftThreshold = t
	return s
}

// NewFindingService wires the use-case ports and the Governance-owned auto-accept policies
// (D11). A nil/empty policy set means no proposal is ever auto-accepted (all decisions are
// human).
func NewFindingService(repo Repository, ids IDGenerator, clock Clock, policies ...domain.PolicyRule) *FindingService {
	return &FindingService{
		repo: repo, ids: ids, clock: clock, policies: policies,
		epssDriftThreshold: domain.DefaultEPSSDriftThreshold,
	}
}

// WithAdvisor sets the optional Intelligence seam and returns the service for chaining.
// The disable gate (D13) is this one wiring choice: a real Intelligence client enables AI;
// a no-op advisor (or leaving it unset) disables it. The pipeline is correct either way.
func (s *FindingService) WithAdvisor(a PositionAdvisor) *FindingService {
	s.advisor = a
	return s
}

// No-proposal reasons carried out of RecommendPosition (AI-204-1). Three of these demand
// completely different operator responses — fix the config, chase an outage, or do nothing
// because the model correctly declined — and a bare "no proposal" cannot distinguish them.
const (
	ReasonAIDisabled                 = "disabled"                     // no advisor wired
	ReasonAIUnreachable              = "unreachable"                  // transport failed or timed out
	ReasonAIDeclined                 = "declined"                     // the Gateway produced nothing and said no more
	ReasonBusinessVerificationFailed = "business_verification_failed" // the claim did not check out against OUR truth (T8)
	ReasonStanceNotAllowed           = "stance_not_allowed"           // this caller may not take the recommended stance (EDR-AITRIAGE-01 D8)
)

// RecommendPosition is the on-demand AI seam (D8/D13, Revision 2): a human asks for an AI
// position recommendation on a Finding. When AI is enabled it invokes the Intelligence
// Gateway and records the returned advice as an ADVISORY Governance Proposal (actor = AI,
// the capability ref as provenance) — never auto-accepted; a human still decides. AI being
// absent, unreachable, or declining is invisible: it simply produces no proposal
// (disabled ≡ unavailable), never blocking. This runs off the pipeline hot path.
// The third return is WHY nothing was produced (AI-204-1): "disabled", the Gateway's own
// reason (with its own detail kept in its own field), or "business_verification_failed" when
// the claim did not check out against our truth — whose detail is the ref that failed.
// It is diagnostic only — every no-proposal path behaves identically, leaving the Finding
// untouched. What it buys is that an operator can tell a correct refusal from an outage.
func (s *FindingService) RecommendPosition(ctx context.Context, findingID domain.FindingID) (domain.ProposalID, bool, NoProposal, error) {
	return s.recommend(ctx, findingID, nil)
}

// RecommendPositionExcept is RecommendPosition for a caller that may not take certain stances
// (EDR-AITRIAGE-01 D8: the breach worker never proposes accepted_risk, which needs a named
// owner). A recommendation of a refused stance is a no-proposal with reason
// `stance_not_allowed` and the stance as its detail; everything else is identical, because it
// is the same code.
func (s *FindingService) RecommendPositionExcept(ctx context.Context, findingID domain.FindingID, refused ...domain.Stance) (domain.ProposalID, bool, NoProposal, error) {
	return s.recommend(ctx, findingID, refused)
}

func (s *FindingService) recommend(ctx context.Context, findingID domain.FindingID, refused []domain.Stance) (domain.ProposalID, bool, NoProposal, error) {
	if s.advisor == nil {
		return "", false, NoProposal{Reason: ReasonAIDisabled}, nil // AI not wired — disabled
	}
	f, err := s.repo.GetByID(ctx, findingID)
	if err != nil {
		return "", false, NoProposal{}, err // re-check the Finding exists before spending AI (defense in depth)
	}
	rec, produced, no, err := s.advisor.RecommendPosition(ctx, string(findingID))
	if err != nil {
		return "", false, NoProposal{Reason: ReasonAIUnreachable}, nil // an outage is a safe no-proposal outcome
	}
	if !produced {
		if no.Reason == "" {
			no.Reason = ReasonAIDeclined
		}
		return "", false, no, nil
	}
	// Business Verification (EDR-TRUST-01 T8): before recording anything, check the claim
	// against OUR truth. The runtime's Grounding Verification proved the model reasoned only
	// from the context it was handed — but that context was supplied to it. Only the context
	// owner can confirm the claim is consistent with the system of record, which is what makes
	// a stale or forged projection useless rather than merely unlikely to be accepted.
	//
	// A failed check is a silent no-proposal, not an error: AI producing nothing usable is a
	// normal outcome and must never block a human's request (D13).
	for _, ref := range rec.Evidence {
		if !vouchesRef(f, ref) {
			return "", false, NoProposal{Reason: ReasonBusinessVerificationFailed, Detail: ref}, nil
		}
	}
	for _, st := range refused {
		if domain.Stance(rec.Stance) == st {
			return "", false, NoProposal{Reason: ReasonStanceNotAllowed, Detail: rec.Stance}, nil
		}
	}
	provenance := ""
	if rec.DecidedBy != "" {
		provenance = " [" + rec.DecidedBy + "]"
	}
	rationale := fmt.Sprintf("AI recommendation%s (confidence %.2f): %s", provenance, rec.Confidence, rec.Reasoning)
	// The caveat rides INSIDE the recorded rationale, not beside it (TRUST-8). The rationale is
	// the field a human reads when exercising the decision T4 reserves for them, and it is the
	// least-verified part of an AI proposal: its structured evidence was grounded and
	// Business-Verified above, while the narrative was not — prose cannot be. Anything stored
	// elsewhere is something a reviewer can miss; embedded, the warning cannot be read apart
	// from the sentence it qualifies, and it is preserved verbatim in the immutable Position
	// inputs if this proposal is ever accepted.
	if len(rec.RationaleWarnings) > 0 {
		rationale += fmt.Sprintf(" [UNVERIFIED MENTIONS — the reasoning above names identifiers "+
			"that were not in its grounding, so treat those specifics as unreliable: %s]",
			strings.Join(rec.RationaleWarnings, ", "))
	}
	proposer := domain.Actor{Kind: domain.ActorAI, ID: rec.Capability}
	// Inferred by definition: the output of non-deterministic reasoning. The constitutional
	// check (T4) bars it from automatic acceptance under any policy — a human decides.
	pid, err := s.RaiseProposal(ctx, findingID, proposer, domain.Stance(rec.Stance), rationale, value.TrustInferred)
	if err != nil {
		return "", false, NoProposal{}, err
	}
	return pid, true, NoProposal{}, nil
}

// OpenOrUpdateFinding find-or-creates the Finding for a (Release, Faultline) pair from a
// Knowledge ComponentMatched and absorbs the matched components (D5). It is the only birth
// path for a Finding; a new Finding starts Identified with no Position, emitting
// FindingOpened. Re-delivery is idempotent: an existing Finding absorbs only new components
// and, if nothing changed, performs no write. Retries on optimistic-concurrency conflicts.
// MirrorComponentVerdict writes a re-judged occurrence verdict onto the Finding's component
// row (EDR-VERDICT-01 D5). Pure mirroring: Knowledge computed the verdict where the card's
// fixes and comparators live; Governance stores the copy its queue derivation reads (D7).
// It never touches the Position — the machine's "the fix is installed" and a human's "we
// accept this" are different books, kept apart.
func (s *FindingService) MirrorComponentVerdict(ctx context.Context, releaseID, faultlineID string, comp domain.MatchedComponent) error {
	return s.repo.SetComponentVerdict(ctx, releaseID, faultlineID, comp)
}

// RetireComponent withdraws a mirrored component from the active projection (KN-SCAN-4(b)).
// Denormalized read-data Knowledge owns, exactly like MirrorComponentVerdict — no aggregate
// load, no Finding mutation, no Position touched.
func (s *FindingService) RetireComponent(ctx context.Context, releaseID, faultlineID, purl, reason string) error {
	return s.repo.RetireComponent(ctx, releaseID, faultlineID, purl, reason, s.clock.Now())
}

// RestoreComponent returns a component retired by a withdrawal to the active projection
// (EDR-EVIDENCE-01 D11). Like RetireComponent it is mirrored read-data: no aggregate load, no
// Finding mutation, no Position touched.
func (s *FindingService) RestoreComponent(ctx context.Context, releaseID, faultlineID, purl string) error {
	return s.repo.RestoreComponent(ctx, releaseID, faultlineID, purl)
}

func (s *FindingService) OpenOrUpdateFinding(ctx context.Context, in OpenFindingInput) (domain.FindingID, error) {
	releaseID, faultlineID, cve, comps := in.ReleaseID, in.FaultlineID, in.CVE, in.Components
	baseScore := in.BaseScore
	if strings.TrimSpace(releaseID) == "" || strings.TrimSpace(faultlineID) == "" {
		return "", ErrInvalidMatch
	}
	for attempt := 0; attempt < maxSaveRetries; attempt++ {
		existing, found, err := s.repo.GetByKey(ctx, releaseID, faultlineID)
		if err != nil {
			return "", err
		}
		now := s.clock.Now()

		var (
			f       domain.Finding
			created bool
			prev    int
			notes   []OutboxNote
		)
		if found {
			f = existing
			prev = f.Version()
		} else {
			f, err = domain.NewFinding(domain.FindingID(s.ids.NewID()), releaseID, faultlineID, cve)
			if err != nil {
				return "", err
			}
			created = true
			notes = append(notes, OutboxNote{EventType: EventFindingOpened, Event: domain.NewFindingOpened(f, now), OccurredAt: now})
		}

		added := false
		for _, c := range comps {
			a, err := f.AbsorbComponent(c)
			if err != nil {
				return "", err
			}
			added = added || a
		}
		if !created && !added {
			return f.ID(), nil // idempotent re-delivery — nothing to persist
		}

		switch err := s.repo.Save(ctx, f, created, prev, notes); {
		case err == nil:
			// Stamp the CVE-intrinsic base score onto the (possibly brand-new) Finding so a
			// Finding opened on an already-enriched card is not stranded at 0 (BUG-3). Guarded
			// on >0 so a pre-enrichment match (card not yet scored) never zeroes a live score;
			// SetBaseScore joins the inbox tx, so it sees this just-saved Finding.
			if baseScore > 0 {
				if err := s.repo.SetBaseScore(ctx, faultlineID, baseScore); err != nil {
					return "", err
				}
			}
			// Same stamp, same reason, one field later (BUG-3b): the band and this Finding's OWN
			// fixes. Without it a Finding opened after its card's last enrichment carries neither
			// forever — materializeBandAndFixes only ever visits Findings that already exist, and
			// a card no feed says anything new about emits no further enrichment to repair it.
			//
			// Selection runs here rather than downstream for the AI-GROUND-1 reason: a card holds
			// fixes for every package it touches, and handing this Finding the union is what
			// produced a recommendation citing another package's version.
			if in.Band != "" || len(in.Fixes) > 0 {
				mine := candidateFixesFor(in.Fixes, f.Components())
				if err := s.repo.SetBandAndFixes(ctx, string(f.ID()), in.Band, mine); err != nil {
					return "", err
				}
			}
			return f.ID(), nil
		case errors.Is(err, ErrConcurrent):
			continue
		default:
			return "", err
		}
	}
	return "", ErrConcurrent
}

// EnrichmentSignal is the app-level input distilled from a Knowledge FaultlineEnriched (or
// FaultlineSuperseded) event by the inbound adapter (D6). It carries just the facts the
// re-evaluation policy needs; the raw event shape stays at the adapter boundary.
type EnrichmentSignal struct {
	FaultlineID  string
	KEV          bool
	HighSeverity bool
	Withdrawn    bool // the Faultline was superseded (CVE withdrawn / rejected upstream)
	// WithdrawnTrust is the class of the source that reported the withdrawal (TRUST-4).
	// Only meaningful when Withdrawn.
	WithdrawnTrust value.TrustClass
	Score          int // CVE-intrinsic base priority 0–100 (C6); materialized onto the Findings.
	// Signals is the current exploitability picture, compared against what a suppressing decision
	// was taken with to detect drift (GOV-14b).
	Signals domain.ExploitSignals
	// Band is Knowledge's exploitability band, materialized onto every Finding of the Faultline so
	// a release rollup can answer "which are critical?" without a read per Faultline (DASH-2).
	Band string
	// Fixes are the card's package-attributed fixes; the ones matching a Finding's own components
	// are selected and stamped, so a plan can say what to upgrade TO (PLAN-3).
	Fixes []FixedVersion
	// Applicabilities carries the reconciled vendor VEX statements (EDR-VEX-01 D4). A
	// not_affected statement whose package matches a Finding's component raises a system
	// not_affected Proposal on that Finding (policy/human accepts — never auto-suppress).
	Applicabilities []Applicability
	// Per-field-group trust backing this signal (EDR-TRUST-01 T2/T3). Nothing consumes
	// these yet — the constitutional check (T4) and reservations (T12) arrive in later
	// groups; carrying them now means the seam does not change again.
	HeadlineTrust value.TrustClass
	RangeTrust    value.TrustClass
	SignalTrust   value.TrustClass
	// AffectedRanges is Knowledge's reconciled, backport-aware range (D3), against which the
	// deterministic version-range rule re-evaluates each Finding (EDR-TRUST-01 T5).
	AffectedRanges []string
	// RangeStatements are the same ranges with the ecosystem/package each was published for
	// (KN-RANGE-ECO-1); the rule judges a component against its own world's ranges. Empty on
	// a card folded before statements existed — the flat list is judged as before.
	RangeStatements []value.RangeStatement
}

// Applicability is one vendor VEX statement distilled from the enrichment event (the raw wire
// shape stays at the adapter boundary). Governance never imports Knowledge's type.
type Applicability struct {
	Package       string
	Status        string
	Justification string
	// Scope is the product the VENDOR said this statement covers (EDR-VEX-02 D5), carried from
	// Knowledge. Governance compares it against the release's own scope to determine
	// APPLICABILITY — its own conclusion, which never overwrites Status or Justification (D1).
	Scope value.ProductScope
	// Advisory and FixedVersion ride on a `fixed` statement (EDR-VEX-02 D14); empty otherwise.
	Advisory     string
	FixedVersion string
}

// applicabilityOf determines whether a vendor statement covers a release, given that release's
// already-resolved scope (EDR-VEX-02 D3/D4/D6/D11/D12).
//
// PURE on purpose. It used to derive the release scope itself, from the Finding's own components,
// and both of those were mistakes in turn: deriving it here made the resolution invisible to the
// caller, and deriving it from ONE FINDING reported a placeable release as unplaceable whenever
// that Finding happened to carry only Maven/PyPI/npm packages (D12). The scope is now resolved
// once, by the caller, from the widest evidence available — and this function only compares.
func applicabilityOf(release value.ProductScope, a Applicability) value.ScopeMatch {
	return value.MatchScope(a.Scope, release)
}

// findingScope places a release from ONE Finding's matched components: an `elN` marker IS the
// family+major statement, which is what lets a `Red Hat Enterprise Linux 8` statement cover a
// `Rocky Linux 8.10` release with no product-string comparison.
//
// This is the NARROW evidence, kept as a separate step because it is preferred: a component
// actually matched on the Finding being judged is more specific than a fact about the release
// around it, and on a single-major release the two agree anyway.
func findingScope(f *domain.Finding) value.ProductScope {
	for _, c := range f.Components() {
		if s := value.ScopeFromComponent(c.PURL, c.Version); s.Known() {
			return s
		}
	}
	return value.ProductScope{} // nothing on this Finding places the release
}

// resolveReleaseScope places the release for applicability, narrow evidence first (D12).
//
// ADDITIVE BY CONSTRUCTION, which is the whole safety argument: the Finding's own components are
// consulted first, so a Finding that already placed its release keeps exactly the scope it had,
// and the repository is asked only when it placed NOTHING. So this can fill in a verdict that was
// `not_comparable`; it can never change one that was `applicable` or `not_applicable`.
//
// A repository error degrades to the zero scope — today's behaviour — rather than failing the
// operation. An applicability determination is not worth failing a fold over, and the fail-safe
// direction is unchanged: an unplaced release yields `not_comparable`, which cannot clear anything.
// A free function rather than a method because BOTH services need it: FindingService decides
// whether to raise, and ReadService renders the same determination in the assessment. One
// resolution rule, or the drawer and the raise path would disagree about the same statement.
func releaseScopeFor(ctx context.Context, repo Repository, f *domain.Finding) value.ProductScope {
	if narrow := findingScope(f); narrow.Known() {
		return narrow
	}
	scope, err := repo.ReleaseScope(ctx, f.ReleaseID())
	if err != nil {
		return value.ProductScope{}
	}
	return scope
}

// proposalFor maps an enrichment signal to the Governance Proposal it should raise (D6). It
// returns raise=false for a change with no decision impact (advisory priority only — the
// Enterprise Position never auto-moves). The mapping is pure and deterministic.
func proposalFor(sig EnrichmentSignal) (stance domain.Stance, rationale string, raise bool) {
	switch {
	case sig.Withdrawn:
		return domain.StanceNotAffected, "CVE withdrawn or rejected upstream (Faultline superseded)", true
	// KEV and HighSeverity are DISTINCT reasons and must not share one rationale. This arm used
	// to be `sig.KEV || sig.HighSeverity` returning "severity increased / now KEV-listed", which
	// asserted BOTH facts whichever one fired — so every high-severity non-KEV CVE (the common
	// case) carried a permanent, append-only record claiming a KEV listing that did not exist.
	// A rationale is the audit trail's answer to "why was this raised"; one that names the wrong
	// evidence is worse than a vague one, because it will be believed.
	//
	// KEV is checked first: it is a CONFIRMED exploitation record, so when both hold it is the
	// stronger reason to state.
	case sig.KEV:
		return domain.StanceAffected, "CVE is listed in CISA KEV (known exploited) — re-prioritize", true
	case sig.HighSeverity:
		return domain.StanceAffected, "severity is high or critical — re-prioritize", true
	default:
		return "", "", false
	}
}

// vouchesRef is Business Verification's reference check, tolerating a human-readable LABEL
// around the identifier — the same narrow tolerance the Intelligence runtime applies in its
// Grounding Verification (T8).
//
// It has to match, or the false refusal is merely RELOCATED: the runtime would accept
// `faultline b1be6f86-…` and Governance would then reject the identical string, turning a
// cosmetic problem into a mysterious one. The two checks answer different questions — is this
// anchored in what the model was given, versus is this consistent with the system of record —
// but they read the same field, so they must agree on what the field says.
//
// Exact match first; only then extract identifier tokens, each of which must still clear the
// Finding's own exact check. No substring matching: "not CVE-2024-1" must not vouch, and
// "CVE-2024-1" must not match inside "CVE-2024-10".
func vouchesRef(f domain.Finding, ref string) bool {
	if f.Vouches(ref) {
		return true
	}
	tokens := value.IdentifierTokens(ref)
	if len(tokens) == 0 {
		return false
	}
	for _, tok := range tokens {
		if !f.Vouches(tok) {
			return false
		}
	}
	return true
}

// evidenceTrustFor returns the trust class of the evidence backing an enrichment-driven
// proposal (EDR-TRUST-01 T3). It folds in ONLY the field-groups that actually drove the
// stance — folding in an unset-but-irrelevant group would read as Inferred under MaxTrust
// and wrongly bar a well-evidenced proposal from policy.
func evidenceTrustFor(sig EnrichmentSignal) value.TrustClass {
	if sig.Withdrawn {
		// TRUST-4 (closed): the class now rides knowledge.faultline_superseded.v1, classified
		// by Knowledge from the source that reported the withdrawal. Governance reads it rather
		// than holding a second copy of the source→class table.
		//
		// An empty class means a payload predating the field, and it falls back to Observed —
		// which is what this code stated unconditionally before, so replay of an older event
		// behaves exactly as it did. That fallback is deliberately NOT fail-closed: the classes
		// it would fall closed to (Asserted/Inferred) would bar the withdrawn-CVE auto-accept
		// that works today, turning a wire-compatibility gap into a behaviour regression. The
		// producer always sets the field, and an unregistered source is already failed closed
		// to Asserted at classification time — so this path only ever sees genuinely old events.
		if sig.WithdrawnTrust.Valid() {
			return sig.WithdrawnTrust
		}
		return value.TrustObserved
	}
	if sig.KEV && sig.HighSeverity {
		return value.MaxTrust(sig.SignalTrust, sig.HeadlineTrust)
	}
	if sig.KEV {
		return value.MaxTrust(sig.SignalTrust)
	}
	return value.MaxTrust(sig.HeadlineTrust)
}

// ReactToEnrichment re-evaluates every Finding referencing an enriched Faultline by raising
// a single system-generated Governance Proposal against each and flagging it for review —
// it never auto-changes the Enterprise Position (D6/DOM-0026). A Governance-owned policy
// may auto-accept the raised proposal (D11); otherwise it waits for a human. The fan-out is
// many small per-aggregate transactions (D9). Re-delivery is idempotent (a proposal id
// derived from the finding + proposed stance dedups).
func (s *FindingService) ReactToEnrichment(ctx context.Context, sig EnrichmentSignal) error {
	// Materialize the CVE-intrinsic base score onto every Finding for this Faultline (C6), on
	// every enrichment — independent of whether a re-prioritize proposal is raised, so the
	// posture always reflects the current score. A superseded Faultline carries no score.
	if !sig.Withdrawn {
		if err := s.repo.SetBaseScore(ctx, sig.FaultlineID, sig.Score); err != nil {
			return err
		}
		// The premise any LATER decision will record (GOV-14b). Written on every enrichment so a
		// human accepting a risk tomorrow records what was true today, not what was true when the
		// Finding opened.
		if err := s.repo.SetSignals(ctx, sig.FaultlineID, sig.Signals); err != nil {
			return err
		}
		// The band + the per-component fix selection (DASH-2 / PLAN-3). Materialized here rather
		// than joined at read time because both arrive by EVENT from another bounded context, and
		// a join would be the cross-database read the context boundary exists to forbid.
		if err := s.materializeBandAndFixes(ctx, sig); err != nil {
			return err
		}
	}
	// Disposition watch (GOV-14b / D14): re-surface any SUPPRESSED Finding whose premise has
	// drifted. This is the safety net under `residual_priority` — zeroing a not_affected or
	// accepted_risk Finding removes it from the queue, which is only safe if something brings it
	// back when the world changes. Runs before the proposal pass and independently of it: a
	// suppressed Finding raises no re-prioritize proposal, so without this it is never revisited.
	if err := s.watchDispositions(ctx, sig); err != nil {
		return err
	}
	// Severity / withdrawn re-prioritization: one system proposal per Finding of the Faultline.
	if stance, rationale, raise := proposalFor(sig); raise {
		ids, err := s.repo.FindingsByFaultline(ctx, sig.FaultlineID)
		if err != nil {
			return err
		}
		proposer := domain.Actor{Kind: domain.ActorSystem, ID: enrichmentActorID}
		for _, id := range ids {
			pid := domain.ProposalID("enrich:" + string(id) + ":" + string(stance))
			if err := s.mutate(ctx, id, func(f *domain.Finding, now time.Time) ([]OutboxNote, error) {
				p, err := domain.NewGovernanceProposal(pid, proposer, stance, rationale, now, evidenceTrustFor(sig))
				if err != nil {
					return nil, err
				}
				notes, err := s.raiseAndMaybeAutoAccept(f, p, now)
				if errors.Is(err, domain.ErrDuplicateProposal) {
					return nil, errNoop // already raised for this signal — idempotent
				}
				return notes, err
			}); err != nil {
				return err
			}
		}
	}
	// Vendor VEX suppression overlay (EDR-VEX-01 D4): a not_affected statement covering a
	// Finding's component raises a system not_affected Proposal on that Finding.
	if err := s.reactToApplicability(ctx, sig); err != nil {
		return err
	}
	// Deterministic version-range inference (EDR-TRUST-01 T5): re-evaluate EXISTING Findings
	// against the reconciled range. Correlation applies the same rule, but only at match
	// time — a Finding born before the range was known is never revisited by it, and until
	// now only an on-demand AI call would catch that (contradicting D13: the pipeline must be
	// correct with AI switched off).
	return s.reactToVersionRange(ctx, sig)
}

// reactToApplicability raises a system not_affected Proposal on each Finding whose matched
// component a vendor not_affected VEX statement covers (EDR-VEX-01 D4). It never auto-suppresses:
// a Governance-owned policy may auto-accept the system proposal (D11), otherwise it awaits a
// human. The vendor justification is carried into the rationale so a suppression is explainable
// (D6). Idempotent — the proposal id derives from the Finding + a path-safe hash of the covered
// package (so it never embeds the PURL's '/', which would 404 the accept/reject REST path), and a
// re-delivery dedups.
func (s *FindingService) reactToApplicability(ctx context.Context, sig EnrichmentSignal) error {
	_, err := s.reactToApplicabilityCounted(ctx, sig)
	return err
}

// RejudgeApplicability re-applies the vendor-VEX overlay to every Finding of one Faultline
// against the card's current statements, exactly as an enrichment would, and returns how many
// proposals it raised (VEX-RAISE-1, 2026-10-14). The narrow entry the one-time re-judge pass
// needs, beside RejudgeVersionRange: a Finding born after the statement arrived, or judged
// unplaceable before its release could be placed from its own component (VEX-SCOPE-2), had
// no trigger — measured: 174 open compat-libtiff3 Findings with a Red Hat not_affected for
// RHEL 8 on the card and no proposal. The card's fixes come along because a fix build can
// contradict a statement (EDR-VEX-02 D26).
func (s *FindingService) RejudgeApplicability(ctx context.Context, faultlineID string, statements []Applicability, fixes []FixedVersion) (int, error) {
	if len(statements) == 0 {
		return 0, nil
	}
	return s.reactToApplicabilityCounted(ctx, EnrichmentSignal{FaultlineID: faultlineID, Applicabilities: statements, Fixes: fixes})
}

// reactToApplicabilityCounted is reactToApplicability reporting how many proposals it raised,
// so the re-judge pass can say what it did; the enrichment path discards the count.
func (s *FindingService) reactToApplicabilityCounted(ctx context.Context, sig EnrichmentSignal) (int, error) {
	var notAffected, noFix []Applicability
	for _, a := range sig.Applicabilities {
		if strings.TrimSpace(a.Package) == "" {
			continue
		}
		switch {
		case a.Status == vexStatusNotAffected:
			notAffected = append(notAffected, a)
		case vexNoFixStatuses[a.Status]:
			noFix = append(noFix, a)
		}
	}
	if len(notAffected) == 0 && len(noFix) == 0 {
		return 0, nil // nothing a stance can be proposed from
	}
	ids, err := s.repo.FindingsByFaultline(ctx, sig.FaultlineID)
	if err != nil {
		return 0, err
	}
	raised := 0
	// Two selections, one gate each: an applicable not_affected proposes not_affected (D4/D15),
	// an applicable will_not_fix / fix_deferred / out_of_support proposes accepted_risk (D18).
	// Only the first needs the WHOLE Finding settled (D26): not_affected says there is nothing
	// here, so one package's statement cannot carry it while another package is still open.
	wholeFinding := func(f *domain.Finding, release value.ProductScope) bool {
		return notAffectedGap(f, release, sig.Applicabilities, sig.Fixes) == ""
	}
	for _, id := range ids {
		n, err := s.raiseVendorProposal(ctx, id, notAffected, "vex:", domain.StanceNotAffected, wholeFinding)
		if err != nil {
			return raised, err
		}
		raised += n
		n, err = s.raiseVendorProposal(ctx, id, noFix, vexNoFixProposalPrefix, domain.StanceAcceptedRisk, nil)
		if err != nil {
			return raised, err
		}
		raised += n
	}
	return raised, nil
}

// raiseVendorProposal raises ONE vendor-statement proposal on one Finding from the statements of
// one selection, when a statement covers a component and applies to the release. It never
// auto-suppresses: a Governance-owned policy may auto-accept the system proposal (D11), otherwise
// it awaits a human. The vendor justification is carried into the rationale so a suppression is
// explainable (D6). Idempotent — the proposal id derives from the Finding + a path-safe hash of
// the covered package (so it never embeds the PURL's '/', which would 404 the accept/reject REST
// path), and a re-delivery dedups. `holds` is the last gate on the whole Finding; nil asks nothing.
func (s *FindingService) raiseVendorProposal(ctx context.Context, id domain.FindingID, statements []Applicability, prefix string, stance domain.Stance, holds func(*domain.Finding, value.ProductScope) bool) (int, error) {
	if len(statements) == 0 {
		return 0, nil
	}
	proposer := domain.Actor{Kind: domain.ActorSystem, ID: vexApplicabilityActorID}
	raised := 0
	err := s.mutate(ctx, id, func(f *domain.Finding, now time.Time) ([]OutboxNote, error) {
		// Resolved ONCE per Finding, before selection: the release scope is the same for every
		// statement on it, and both the selection and the block below must judge against the
		// same answer.
		release := releaseScopeFor(ctx, s.repo, f)
		covered, ok := coveringStatement(f, release, statements)
		if !ok {
			return nil, errNoop // no vendor statement covers this Finding's components
		}
		// EDR-VEX-02 D2/D9 — BLOCK a statement whose scope does not cover this release, and
		// block one whose scope cannot be established.
		//
		// The block is STRUCTURAL rather than a flag: a Proposal is the only thing that can
		// clear a Finding, so declining to raise one means the statement cannot be used for
		// disposition, by a policy or by a human. The statement itself is untouched and
		// remains on the card as vendor evidence (D8) — it is not "ignored", it is a valid
		// vendor assertion whose scope does not apply here.
		//
		// Measured reason: a Rocky 8.10 estate was shown "not affected in Red Hat Enterprise
		// Linux 7", and ~90% of surviving statements were scoped to products it does not run.
		// `unknown` is blocked for the same fail-safe reason an unknown claim class acts as
		// carrier: absent evidence must never suppress.
		if applicabilityOf(release, covered) != value.ScopeApplicable {
			return nil, errNoop
		}
		if holds != nil && !holds(f, release) {
			return nil, errNoop // the statement is true and does not settle the Finding (D26)
		}
		pid := domain.ProposalID(prefix + string(id) + ":" + packageKey(covered.Package))
		// A vendor VEX statement is Asserted: the vendor is the sole authority on their own
		// build, so nothing can re-run it. Hard-coded rather than read per-statement because
		// applicabilities carry no individual class yet (TRUST-1) — every one of them today
		// originates from vendor or uploaded VEX, so they are uniformly Asserted. For an
		// accepted_risk proposal that also means no policy can ever take it (D19).
		p, err := domain.NewGovernanceProposal(pid, proposer, stance, vexRationale(covered), now, value.TrustAsserted)
		if err != nil {
			return nil, err
		}
		notes, err := s.raiseAndMaybeAutoAccept(f, p, now)
		if errors.Is(err, domain.ErrDuplicateProposal) {
			return nil, errNoop // already raised for this statement — idempotent
		}
		if err == nil {
			raised++
		}
		return notes, err
	})
	return raised, err
}

// reactToVersionRange raises a system not_affected Proposal on each Finding whose every
// matched component is provably outside the reconciled affected range (EDR-TRUST-01 T5).
//
// It never auto-suppresses: like the vendor-VEX overlay it travels the governed road — a
// Governance-owned policy may auto-accept the system proposal, otherwise a human decides.
// The proposal's evidence class is the RANGE group's class specifically, not the card's
// worst — a vendor statement elsewhere on the card must not downgrade a verdict computed
// purely from public ranges.
//
// Idempotent: the proposal id derives from the Finding, so a re-delivery dedups.
func (s *FindingService) reactToVersionRange(ctx context.Context, sig EnrichmentSignal) error {
	_, err := s.reactToVersionRangeCounted(ctx, sig)
	return err
}

// reactToVersionRangeCounted is reactToVersionRange reporting how many proposals it raised,
// so the one-time re-judge pass (KN-GO-2) can say what it did; the enrichment path discards
// the count.
func (s *FindingService) reactToVersionRangeCounted(ctx context.Context, sig EnrichmentSignal) (int, error) {
	if len(sig.AffectedRanges) == 0 {
		return 0, nil // no reconciled range to decide against
	}
	ids, err := s.repo.FindingsByFaultline(ctx, sig.FaultlineID)
	if err != nil {
		return 0, err
	}
	proposer := domain.Actor{Kind: domain.ActorSystem, ID: versionRangeActorID}
	raised := 0
	for _, id := range ids {
		if err := s.mutate(ctx, id, func(f *domain.Finding, now time.Time) ([]OutboxNote, error) {
			if !domain.ProvablyOutOfRange(f.Components(), sig.AffectedRanges, sig.RangeStatements...) {
				return nil, errNoop // in range, undecidable, or unreadable — defer, never suppress
			}
			pid := domain.ProposalID("range:" + string(id))
			p, err := domain.NewGovernanceProposal(pid, proposer, domain.StanceNotAffected,
				"every matched component version is outside the reconciled affected range", now, sig.RangeTrust)
			if err != nil {
				return nil, err
			}
			notes, err := s.raiseAndMaybeAutoAccept(f, p, now)
			if errors.Is(err, domain.ErrDuplicateProposal) {
				return nil, errNoop // already raised for this Finding — idempotent
			}
			if err == nil {
				raised++
			}
			return notes, err
		}); err != nil {
			return raised, err
		}
	}
	return raised, nil
}

// coveringStatement returns the not_affected statement Governance should act on for this Finding:
// the first one covering a matched component whose scope is APPLICABLE to this release, and — when
// none is applicable — the first covering statement, so the caller blocks against the statement it
// actually saw and the reason it reports is the truth (EDR-VEX-01 D4, EDR-VEX-02 D7).
//
// Selecting by APPLICABILITY rather than by array position is D7's second half, and it became
// load-bearing the moment D7's first half landed. Before the dedup key gained the product, exactly
// one statement survived per (CVE, package); now a CVE where Red Hat states httpd not_affected for
// RHEL 7 AND RHEL 8 keeps both. Statements sort by package, then status, then justification, then
// scope — so for one package the LOWER major sorts first, and a first-match reader on a Rocky 8.10
// estate would pick the RHEL 7 statement, find it `not_applicable`, and block the applicable RHEL 8
// statement sitting right behind it. That is a false negative built out of two correct halves.
func coveringStatement(f *domain.Finding, release value.ProductScope, apps []Applicability) (Applicability, bool) {
	var fallback Applicability
	found := false
	for _, a := range apps {
		if !f.CoversPackage(a.Package) {
			continue
		}
		if applicabilityOf(release, a) == value.ScopeApplicable {
			return a, true
		}
		if !found {
			fallback, found = a, true
		}
	}
	return fallback, found
}

// vexRationale renders the rationale for a vendor not_affected suppression, carrying the vendor
// justification through for explainability (D6).
func vexRationale(a Applicability) string {
	if strings.TrimSpace(a.Justification) == "" {
		return "vendor VEX: " + a.Status + " for " + a.Package
	}
	return "vendor VEX: " + a.Status + " for " + a.Package + " (" + a.Justification + ")"
}

// packageKey derives a short, path-safe, deterministic token from a package identifier. The vex
// proposal id embeds this instead of the raw PURL so the id never carries a '/', which would make
// the accept/reject REST path (…/proposals/{id}/accept) 404. Deterministic ⇒ the same covered
// package always folds to the same proposal id (idempotent dedup); the human-readable package is
// preserved in the proposal rationale (vexRationale), so nothing is lost for explainability.
func packageKey(pkg string) string {
	sum := sha256.Sum256([]byte(pkg))
	return hex.EncodeToString(sum[:8])
}

// RaiseProposal records a Governance Proposal against a Finding from a human or AI proposer
// (D4/D11) — the single proposer entry. It raises the proposal and flags the Finding for
// review; a Governance-owned policy never auto-accepts a non-system proposal, so a human or
// AI proposal always awaits a human decision. Returns the new proposal id.
func (s *FindingService) RaiseProposal(
	ctx context.Context, findingID domain.FindingID, proposer domain.Actor, stance domain.Stance, rationale string,
	evidenceTrust value.TrustClass,
) (domain.ProposalID, error) {
	pid := domain.ProposalID(s.ids.NewID())
	err := s.mutate(ctx, findingID, func(f *domain.Finding, now time.Time) ([]OutboxNote, error) {
		p, err := domain.NewGovernanceProposal(pid, proposer, stance, rationale, now, evidenceTrust)
		if err != nil {
			return nil, err
		}
		return s.raiseAndMaybeAutoAccept(f, p, now)
	})
	if err != nil {
		return "", err
	}
	return pid, nil
}

// AcceptProposal is the governed decision: an authorized human (or a Governance-owned
// policy) accepts an open proposal, establishing a new Enterprise Position version and
// advancing the lifecycle in one transaction (D4/D9). AI and system actors are refused
// (ErrUnauthorized — D11).
// reviewBy is optional: when supplied, the Position records the date the decider asked to revisit
// it, and the disposition sweep re-surfaces the Finding once it passes. Suppressing a Finding
// forever is a choice; suppressing it until a stated date is a different and usually better one.
func (s *FindingService) AcceptProposal(ctx context.Context, findingID domain.FindingID, proposalID domain.ProposalID, decider domain.Actor, reviewBy ...time.Time) error {
	var rb time.Time
	if len(reviewBy) > 0 {
		rb = reviewBy[0]
	}
	return s.AcceptProposalWith(ctx, findingID, proposalID, decider, domain.AcceptanceTerms{ReviewBy: rb})
}

// AcceptProposalWith is AcceptProposal with the full acceptance terms (EDR-REMEDIATION-01 D2):
// for accepted_risk / deferred, the accountable owner (required from a person on accepted_risk,
// Q3), the treatment and a proof reference.
func (s *FindingService) AcceptProposalWith(ctx context.Context, findingID domain.FindingID, proposalID domain.ProposalID, decider domain.Actor, terms domain.AcceptanceTerms) error {
	if err := requireDecider(decider); err != nil {
		return err
	}
	return s.mutate(ctx, findingID, func(f *domain.Finding, now time.Time) ([]OutboxNote, error) {
		pos, err := f.AcceptProposalWith(proposalID, decider, now, terms)
		if err != nil {
			return nil, err
		}
		return []OutboxNote{
			{EventType: EventProposalAccepted, Event: domain.NewProposalAccepted(*f, proposalID, pos, now), OccurredAt: now},
			positionNote(*f, pos, now),
		}, nil
	})
}

// RejectProposal evaluates an open proposal to Rejected (retained as history — D4). Only an
// authorized human or policy may reject (D11); the Enterprise Position is unaffected.
func (s *FindingService) RejectProposal(ctx context.Context, findingID domain.FindingID, proposalID domain.ProposalID, decider domain.Actor) error {
	if err := requireDecider(decider); err != nil {
		return err
	}
	return s.mutate(ctx, findingID, func(f *domain.Finding, now time.Time) ([]OutboxNote, error) {
		if err := f.RejectProposal(proposalID, decider, now); err != nil {
			return nil, err
		}
		return []OutboxNote{{EventType: EventProposalRejected, Event: domain.NewProposalRejected(*f, proposalID, now), OccurredAt: now}}, nil
	})
}

// ResolveFinding closes a Finding's concern (D7). Idempotent (a no-op if already Resolved).
func (s *FindingService) ResolveFinding(ctx context.Context, id domain.FindingID) error {
	return s.lifecycle(ctx, id, (*domain.Finding).Resolve, EventFindingResolved, resolvedEvent)
}

// ReopenFinding takes the governed reopen path (D7). Idempotent-safe: an illegal reopen
// surfaces the domain error.
func (s *FindingService) ReopenFinding(ctx context.Context, id domain.FindingID) error {
	return s.lifecycle(ctx, id, (*domain.Finding).Reopen, EventFindingReopened, reopenedEvent)
}

// ArchiveFinding moves a Finding to the terminal Archived stage (D7). Idempotent.
func (s *FindingService) ArchiveFinding(ctx context.Context, id domain.FindingID) error {
	return s.lifecycle(ctx, id, (*domain.Finding).Archive, EventFindingArchived, archivedEvent)
}

// lifecycle runs a governed lifecycle transition, emitting its event only when the stage
// actually changed (an idempotent no-op emits nothing and performs no write).
func (s *FindingService) lifecycle(ctx context.Context, id domain.FindingID, op func(*domain.Finding) error, eventType string, build func(domain.Finding, time.Time) any) error {
	return s.mutate(ctx, id, func(f *domain.Finding, now time.Time) ([]OutboxNote, error) {
		before := f.Stage()
		if err := op(f); err != nil {
			return nil, err
		}
		if f.Stage() == before {
			return nil, errNoop // idempotent — nothing changed
		}
		return []OutboxNote{{EventType: eventType, Event: build(*f, now), OccurredAt: now}}, nil
	})
}

// mutate loads a Finding by id, applies fn, and saves under optimistic concurrency,
// retrying on conflict. fn returning errNoop means "no change" — the save is skipped and
// the call succeeds (idempotency).
func (s *FindingService) mutate(ctx context.Context, id domain.FindingID, fn func(*domain.Finding, time.Time) ([]OutboxNote, error)) error {
	for attempt := 0; attempt < maxSaveRetries; attempt++ {
		f, err := s.repo.GetByID(ctx, id)
		if err != nil {
			return err
		}
		prev := f.Version()
		now := s.clock.Now()

		notes, err := fn(&f, now)
		if errors.Is(err, errNoop) {
			return nil
		}
		if err != nil {
			return err
		}

		switch err := s.repo.Save(ctx, f, false, prev, notes); {
		case err == nil:
			return nil
		case errors.Is(err, ErrConcurrent):
			continue
		default:
			return err
		}
	}
	return ErrConcurrent
}

// raiseAndMaybeAutoAccept raises a proposal and, if a Governance-owned policy matches (only
// system proposals are eligible — D11), accepts it in the same transaction, appending the
// accept + Position events. It returns the outbox notes for the mutation.
func (s *FindingService) raiseAndMaybeAutoAccept(f *domain.Finding, p domain.GovernanceProposal, now time.Time) ([]OutboxNote, error) {
	if err := f.RaiseProposal(p); err != nil {
		return nil, err
	}
	notes := []OutboxNote{{EventType: EventProposalRaised, Event: domain.NewProposalRaised(*f, p, now), OccurredAt: now}}
	// Stage 1 — the constitutional check (EDR-TRUST-01 T6). Fixed, non-configurable, and
	// evaluated BEFORE any policy: a proposal resting on Inferred evidence is ineligible for
	// automatic acceptance no matter how policy is configured. Failing it is not an error —
	// the proposal simply stays open for a human.
	if !domain.ConstitutionallyAutoAcceptable(p) {
		return notes, nil
	}
	// Stage 2 — the configurable, Governance-owned policy.
	for _, rule := range s.policies {
		if ok, by := rule.Evaluate(p); ok {
			pos, err := f.AcceptProposal(p.ID(), by, now)
			if err != nil {
				return nil, err
			}
			notes = append(notes,
				OutboxNote{EventType: EventProposalAccepted, Event: domain.NewProposalAccepted(*f, p.ID(), pos, now), OccurredAt: now},
				positionNote(*f, pos, now),
			)
			break
		}
	}
	return notes, nil
}

// positionNote builds the correct outbound Position event note for a newly established
// version — Established for v1, Revised for v2+ (D8).
func positionNote(f domain.Finding, pos domain.Position, now time.Time) OutboxNote {
	est, rev := domain.NewPositionEvent(f, pos, now)
	if est != nil {
		return OutboxNote{EventType: EventPositionEstablished, Event: *est, OccurredAt: now}
	}
	return OutboxNote{EventType: EventPositionRevised, Event: *rev, OccurredAt: now}
}

// requireDecider enforces the ADR-fixed authority line (D11): only an authorized human or a
// Governance-owned policy may accept/reject; AI and system may propose only.
func requireDecider(a domain.Actor) error {
	if a.Kind != domain.ActorHuman && a.Kind != domain.ActorPolicy {
		return ErrUnauthorized
	}
	return nil
}

// Lifecycle event builders (adapt the typed domain constructors to the mutate signature).
func resolvedEvent(f domain.Finding, at time.Time) any { return domain.NewFindingResolved(f, at) }
func reopenedEvent(f domain.Finding, at time.Time) any { return domain.NewFindingReopened(f, at) }
func archivedEvent(f domain.Finding, at time.Time) any { return domain.NewFindingArchived(f, at) }

// watchDispositions emits a disposition-stale fact for every suppressed Finding on this Faultline
// whose decision premise has drifted (GOV-14b).
//
// It NEVER changes the Position (D6/D11). The decision stands until a human or a governed policy
// revises it; what this does is put the Finding back in front of someone. That separation is the
// whole design: automatic re-opening of a governed decision would be exactly the auto-deciding the
// context forbids, while leaving a suppression permanent makes `residual_priority` unsafe.
//
// It fires on TWO triggers, and they answer different questions. Signal DRIFT asks "has the world
// changed?"; review-by EXPIRY asks "has anyone looked at this lately?". An accepted risk with no
// signal movement is not thereby still acceptable — the compensating control may have been
// decommissioned, the component may have moved to a public network, the person who accepted it may
// have left, and none of that appears in EPSS or KEV.
//
// Skipped entirely for a withdrawal, where the CVE has been retired upstream: re-surfacing a
// Finding because its dead CVE's stale EPSS moved would be noise.
// vendorFixArrived reports, as the re-surfacing reason, that the Position accepted a vendor
// "no fix" statement (a `vexwnf:` proposal, EDR-VEX-02 D18) and the card now carries an
// APPLICABLE `fixed` statement for a package this Finding covers (D20): the premise the
// acceptance rested on — the vendor ships no fix — is gone. "" when nothing of the kind applies.
func vendorFixArrived(ctx context.Context, repo Repository, f domain.Finding, pos domain.Position, statements []Applicability) string {
	if !strings.HasPrefix(string(pos.Inputs().AcceptedProposalID), vexNoFixProposalPrefix) {
		return ""
	}
	var fixed []Applicability
	for _, a := range statements {
		if a.Status == vexStatusFixed && strings.TrimSpace(a.Package) != "" {
			fixed = append(fixed, a)
		}
	}
	if len(fixed) == 0 {
		return ""
	}
	release := releaseScopeFor(ctx, repo, &f)
	covered, ok := coveringStatement(&f, release, fixed)
	if !ok || applicabilityOf(release, covered) != value.ScopeApplicable {
		return ""
	}
	reason := "the vendor now ships a fix for " + covered.Package
	if covered.FixedVersion != "" {
		reason += " in " + covered.FixedVersion
	}
	if covered.Advisory != "" {
		reason += " (" + covered.Advisory + ")"
	}
	return reason
}

// reviewByExpiredReason is the one re-surfacing reason that is not a drift (D14).
const reviewByExpiredReason = "the review-by date on this decision has passed"

func (s *FindingService) watchDispositions(ctx context.Context, sig EnrichmentSignal) error {
	if sig.Withdrawn {
		return nil
	}
	ids, err := s.repo.FindingsByFaultline(ctx, sig.FaultlineID)
	if err != nil {
		return err
	}
	for _, id := range ids {
		// READ first, write only on actual drift. Going straight to mutate would take the write
		// path for every Finding on every enrichment — the overwhelmingly common case is "nothing
		// suppressed, nothing moved", and that must cost a read, not a transaction and a version
		// bump.
		f, err := s.repo.GetByID(ctx, id)
		if err != nil {
			return err
		}
		pos, ok := f.CurrentPosition()
		if !ok || !domain.SuppressesTriage(pos.Stance()) {
			continue // nothing suppressed here — not this watcher's business
		}
		if _, _, marked := f.DispositionStale(); marked {
			continue // already re-surfaced and not yet re-decided (RF-2) — asked once
		}
		drift := domain.DetectDispositionDrift(pos.Inputs().DecidedWith, sig.Signals, s.epssDriftThreshold)
		expired := domain.Expired(pos.Inputs().ReviewBy, s.clock.Now())
		vendorFix := vendorFixArrived(ctx, s.repo, f, pos, sig.Applicabilities)
		if !drift.Material() && !expired && vendorFix == "" {
			continue
		}
		if err := s.mutate(ctx, id, func(f *domain.Finding, now time.Time) ([]OutboxNote, error) {
			// Re-checked inside the transaction: between the read above and this write the Position
			// may have been revised, and re-surfacing a decision somebody has just re-taken would
			// send them back to a queue they had already emptied.
			pos, ok := f.CurrentPosition()
			if !ok || !domain.SuppressesTriage(pos.Stance()) {
				return nil, nil
			}
			d := domain.DetectDispositionDrift(pos.Inputs().DecidedWith, sig.Signals, s.epssDriftThreshold)
			reason := d.Reason()
			if !d.Material() {
				// Drift takes precedence when several fire: "the CVE entered KEV" is a stronger
				// call to action than "a fix is out" or "your review date passed", and a
				// re-surfacing gets read once. A vendor fix outranks the review date: it is the
				// answer, not a reminder (EDR-VEX-02 D20).
				switch fix := vendorFixArrived(ctx, s.repo, *f, pos, sig.Applicabilities); {
				case fix != "":
					reason = fix
				case domain.Expired(pos.Inputs().ReviewBy, now):
					reason = reviewByExpiredReason
				default:
					return nil, nil
				}
			}
			// The Finding itself records the re-surfacing (RF-2), so the queue, the drawer and
			// residual_priority see it; the event stays for subscribers. An already-marked
			// Finding is not re-marked — the first reason stands until a new Position.
			if !f.MarkDispositionStale(reason, now) {
				return nil, errNoop // marked between the read and the write — nothing to persist
			}
			return []OutboxNote{{
				EventType:  EventDispositionStale,
				Event:      domain.NewDispositionStale(*f, pos, reason, now),
				OccurredAt: now,
			}}, nil
		}); err != nil {
			return err
		}
	}
	return nil
}

// materializeBandAndFixes stamps Knowledge's exploitability band and each Finding's OWN fix
// versions onto the Findings of a Faultline (DASH-2 / PLAN-3).
//
// The band is CVE-intrinsic and identical for every Finding on the card. The fixes are not: a card
// holds fixes for every package the CVE touches, and handing a Finding the union is what produced
// a recommendation citing another package's version (AI-GROUND-1). So the selection runs per
// Finding, against that Finding's own components.
//
// Skipped for a withdrawal: a retired CVE has no band worth showing and no fix worth applying.
func (s *FindingService) materializeBandAndFixes(ctx context.Context, sig EnrichmentSignal) error {
	if sig.Band == "" && len(sig.Fixes) == 0 {
		return nil // nothing to stamp — an older payload, or a card with neither
	}
	ids, err := s.repo.FindingsByFaultline(ctx, sig.FaultlineID)
	if err != nil {
		return err
	}
	for _, id := range ids {
		f, err := s.repo.GetByID(ctx, id)
		if err != nil {
			return err
		}
		mine := candidateFixesFor(sig.Fixes, f.Components())
		if err := s.repo.SetBandAndFixes(ctx, string(id), sig.Band, mine); err != nil {
			return err
		}
	}
	return nil
}
