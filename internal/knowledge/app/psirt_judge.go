package app

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/themis-project/themis/internal/knowledge/domain"
)

// A candidate becomes a card, and the engine judges it (EDR-PSIRT-02 D5; step I4 part 2).
//
// The matching (CandidateService) stores ties and compares no version. This service is what
// follows a tie: for a tie the engine is asked about (domain.Association.Judgeable) it makes
// sure the CVE's card exists — fetching it through the on-demand gather, the same sources and
// the same fold path as every sweep — and then lets the engine give the version verdict against
// the inventory Knowledge judges the release from.
//
// Three rules it keeps:
//
//   - Fetching is never judging. The gather folds source Proposals; it creates no verdict, no
//     Position and no suppression, and a rung only decides WHETHER the card is fetched.
//   - Only the engine answers. The verdict comes from assessOccurrence, the one function every
//     path that records a verdict goes through, and an occurrence is recorded through the
//     assessment contract of D9 like any other.
//   - Not affected opens nothing. With no Finding yet, a not-affected answer creates none: it
//     is kept on the tie. Affected and cannot tell are recorded as an occurrence, and the
//     existing knowledge.component_matched path opens the Finding. Knowledge writes nothing to
//     Governance.

// CandidateJudgeStore is what the judging reads and writes; all of it is Knowledge's own.
type CandidateJudgeStore interface {
	// AssociationsToJudge returns ties in force the engine is asked about whose answer is
	// missing, or was computed from a card version, an inventory version or a judging
	// generation that is not today's. cve "" means every CVE. The ties a pass looked at longest
	// ago come first, so ties that keep waiting do not hold the front of every pass. Bounded.
	AssociationsToJudge(ctx context.Context, generation int, cve string, limit int) ([]domain.Association, error)
	// CardGathers returns what is on record about fetching the given CVEs' cards.
	CardGathers(ctx context.Context, cves []string) (map[string]domain.CardGather, error)
	SaveCardGather(ctx context.Context, g domain.CardGather) error
	// SaveJudgement records the answer (or the reason to wait) of one tie, and when the pass
	// looked at it.
	SaveJudgement(ctx context.Context, associationID int64, j domain.AssociationJudgement, triedAt time.Time) error
	// RequestCheck records a person's request to check the rung-4 ties in force of one CVE
	// and one component identity. It returns how many such ties there are; a tie already
	// asked for keeps its first request.
	RequestCheck(ctx context.Context, cve, componentIdentity, actor string, at time.Time) (int, error)
}

// DefaultPSIRTGatherLimit is how many CVE cards one background pass fetches at most
// (THEMIS_PSIRT_GATHER_LIMIT). Every fetch is a call to each gather source, so it is bounded.
const DefaultPSIRTGatherLimit = 20

// DefaultPSIRTJudgeBatch is how many ties one pass looks at.
const DefaultPSIRTJudgeBatch = 500

// ErrNoSuchTie is a check asked for a CVE and a component no rung-4 tie in force names.
var ErrNoSuchTie = errors.New("psirt: no name match in force for this CVE and component")

// ErrCheckInvalid is a check that names no CVE, no component or no actor.
var ErrCheckInvalid = errors.New("psirt: a check needs a CVE, a component identity and an actor")

// JudgeReport is what one pass did.
type JudgeReport struct {
	Ties        int // ties looked at
	Fetched     int // CVEs whose card the sources were asked for
	Affected    int
	NotAffected int
	CannotTell  int
	Waiting     int // ties with no answer yet, each with its reason on record
	Discarded   int // occurrences the store did not commit (D9); the next pass asks again
	// Changed is how many ties now state another answer, or another reason to wait, than
	// before the pass: what a page would show differently.
	Changed int
}

// CandidateJudgeService fetches cards for ties and lets the engine judge them.
type CandidateJudgeService struct {
	store     CandidateJudgeStore
	cards     Repository
	gather    *GatherService
	stamps    InventoryLedger
	inventory InventoryReader
	matches   MatchRecorder
	clock     Clock

	inferredBridge bool
	maxDiscards    int
	batch          int
	gatherLimit    int
}

// NewCandidateJudgeService wires the judging. gatherLimit is how many CVE cards one background
// pass may fetch; 0 switches automatic fetching off, and a person's check still fetches.
func NewCandidateJudgeService(store CandidateJudgeStore, cards Repository, gather *GatherService, stamps InventoryLedger,
	inventory InventoryReader, matches MatchRecorder, clock Clock, gatherLimit int) *CandidateJudgeService {
	return &CandidateJudgeService{
		store: store, cards: cards, gather: gather, stamps: stamps, inventory: inventory, matches: matches, clock: clock,
		inferredBridge: true, maxDiscards: DefaultMaxDiscards, batch: DefaultPSIRTJudgeBatch, gatherLimit: max(gatherLimit, 0),
	}
}

// WithInferredBridge sets the D4 switch, as on every other path that judges.
func (s *CandidateJudgeService) WithInferredBridge(enabled bool) *CandidateJudgeService {
	s.inferredBridge = enabled
	return s
}

// WithMaxDiscards bounds the consecutive discards of one occurrence (below 1 = the default).
func (s *CandidateJudgeService) WithMaxDiscards(n int) *CandidateJudgeService {
	s.maxDiscards = clampDiscards(n)
	return s
}

// WithBatch bounds the ties one pass looks at (below 1 = the default).
func (s *CandidateJudgeService) WithBatch(n int) *CandidateJudgeService {
	if n < 1 {
		n = DefaultPSIRTJudgeBatch
	}
	s.batch = n
	return s
}

// GatherLimit reports the bound on automatic fetches in force, for the composition root's log.
func (s *CandidateJudgeService) GatherLimit() int { return s.gatherLimit }

// RunOnce is one background pass over every CVE: it fetches at most the configured number of
// missing cards, never one whose wait has not run out, and judges every tie whose card and
// inventory are there.
func (s *CandidateJudgeService) RunOnce(ctx context.Context) (JudgeReport, error) {
	rows, err := s.store.AssociationsToJudge(ctx, domain.VerdictGeneration, "", s.batch)
	if err != nil {
		return JudgeReport{}, err
	}
	return s.judge(ctx, rows, judgeRun{budget: s.gatherLimit, requester: domain.GatherActorPass})
}

// Check is a person's action on a rung-4 tie (D5 item 2): the request is recorded on every
// rung-4 tie in force of the CVE and the component identity, and the CVE is judged at once.
// The person is the opt-in, so the card is fetched now whatever the automatic limit and the
// wait on record say. ErrNoSuchTie when there is nothing to check.
func (s *CandidateJudgeService) Check(ctx context.Context, cve, componentIdentity, actor string) (JudgeReport, error) {
	cve, componentIdentity, actor = strings.ToUpper(strings.TrimSpace(cve)), strings.TrimSpace(componentIdentity), strings.TrimSpace(actor)
	if cve == "" || componentIdentity == "" || actor == "" {
		return JudgeReport{}, ErrCheckInvalid
	}
	n, err := s.store.RequestCheck(ctx, cve, componentIdentity, actor, s.clock.Now().UTC())
	if err != nil {
		return JudgeReport{}, err
	}
	if n == 0 {
		return JudgeReport{}, ErrNoSuchTie
	}
	rows, err := s.store.AssociationsToJudge(ctx, domain.VerdictGeneration, cve, s.batch)
	if err != nil {
		return JudgeReport{}, err
	}
	return s.judge(ctx, rows, judgeRun{force: true, requester: actor})
}

// judgeRun is how one run may fetch: how many cards (budget), or without a bound and whatever
// the wait on record says (force), and on whose request.
type judgeRun struct {
	budget    int
	force     bool
	requester string
}

// cardState is one CVE's card as a run found it: the card, or why there is none.
type cardState struct {
	card    domain.Faultline
	found   bool
	pending string
	// quiet are the ties of this CVE the run answered without opening an occurrence, as stored.
	quiet []quietAnswer
	// advanced is set by the recording that advanced the card by a version of its own; left is
	// the version it left behind.
	advanced bool
	left     int
}

// quietAnswer is one stored answer that opened no occurrence.
type quietAnswer struct {
	id int64
	j  domain.AssociationJudgement
}

// releaseState is one release's judging context: the inventory Knowledge judges it from, read
// once per run. ok is false when there is none to read.
type releaseState struct {
	ok     bool
	bridge BridgeContext
	stamp  domain.InventoryStamp
	byKey  map[string]InventoryComponent
}

func (s *CandidateJudgeService) judge(ctx context.Context, rows []domain.Association, run judgeRun) (JudgeReport, error) {
	rep := JudgeReport{Ties: len(rows)}
	if len(rows) == 0 {
		return rep, nil
	}
	var cves []string
	seen := map[string]bool{}
	for _, a := range rows {
		if !seen[a.Key.CVE] {
			seen[a.Key.CVE] = true
			cves = append(cves, a.Key.CVE)
		}
	}
	gathers, err := s.store.CardGathers(ctx, cves)
	if err != nil {
		return rep, err
	}
	now := s.clock.Now().UTC()
	cards := map[string]*cardState{}
	releases := map[string]*releaseState{}
	for _, a := range rows {
		cs, ok := cards[a.Key.CVE]
		if !ok {
			if cs, err = s.cardFor(ctx, a.Key.CVE, gathers[a.Key.CVE], &run, &rep, now); err != nil {
				return rep, err
			}
			cards[a.Key.CVE] = cs
		}
		j := domain.Waiting(cs.pending)
		if cs.found {
			rs, ok := releases[a.Key.ReleaseID]
			if !ok {
				if rs, err = s.releaseFor(ctx, a.Key.ReleaseID); err != nil {
					return rep, err
				}
				releases[a.Key.ReleaseID] = rs
			}
			if j, err = s.answer(ctx, a, cs, rs, &rep, now); err != nil {
				return rep, err
			}
		}
		if err := s.store.SaveJudgement(ctx, a.ID, j, now); err != nil {
			return rep, err
		}
		if err := s.carryAdvance(ctx, cs, a.ID, j, now); err != nil {
			return rep, err
		}
		if j.Code != a.Judgement.Code || j.Pending != a.Judgement.Pending {
			rep.Changed++
		}
		switch j.Status() {
		case domain.VersionAffected:
			rep.Affected++
		case domain.VersionNotAffected:
			rep.NotAffected++
		case domain.VersionCannotTell:
			rep.CannotTell++
		default:
			if j.Pending != "" {
				rep.Waiting++
			}
		}
	}
	return rep, nil
}

// carryAdvance keeps the answers of one run in step with the card's own advance. The first
// occurrence of a card advances it by one version, and that is the recording's doing, not a
// change to what the card says. A tie of the same CVE answered earlier in the run without
// opening an occurrence was stamped with the version just left behind: it carries the new one
// too, or the next pass would ask about it again with nothing moved. An answer stamped with any
// other version is left alone, and so is every answer of an earlier run.
func (s *CandidateJudgeService) carryAdvance(ctx context.Context, cs *cardState, id int64, j domain.AssociationJudgement, now time.Time) error {
	if cs.advanced {
		cs.advanced = false
		for _, q := range cs.quiet {
			if q.j.CardVersion != cs.left {
				continue
			}
			q.j.CardVersion = cs.left + 1
			if err := s.store.SaveJudgement(ctx, q.id, q.j, now); err != nil {
				return err
			}
		}
		cs.quiet = nil
		return nil
	}
	if !j.JudgedAt.IsZero() && !j.OpensOccurrence() {
		cs.quiet = append(cs.quiet, quietAnswer{id: id, j: j})
	}
	return nil
}

// cardFor finds one CVE's card, fetching it when the run may. A source that fails or has
// nothing is on record afterwards with when it is asked again; only a fault of Knowledge's own
// store ends the run.
func (s *CandidateJudgeService) cardFor(ctx context.Context, cve string, g domain.CardGather, run *judgeRun, rep *JudgeReport, now time.Time) (*cardState, error) {
	card, found, err := s.cards.GetByCVE(ctx, cve)
	if err != nil {
		return nil, err
	}
	if found {
		return &cardState{card: card, found: true}, nil
	}
	may := s.gather.Enabled() && (run.force || (run.budget > 0 && g.Due(now)))
	if !may {
		pending := g.Pending()
		if pending == "" {
			pending = domain.PendingCard
		}
		return &cardState{pending: pending}, nil
	}
	run.budget--
	rep.Fetched++
	res, gerr := s.gather.GatherCVE(ctx, cve)
	if gerr != nil && !errors.Is(gerr, ErrInvalidCVE) {
		return nil, gerr // the fold could not be stored: nothing may be claimed about this fetch
	}
	if card, found, err = s.cards.GetByCVE(ctx, cve); err != nil {
		return nil, err
	}
	state, lastErr := domain.GatherFound, ""
	if !found {
		state, lastErr = gatherOutcome(res, gerr)
	}
	g.CVE = cve
	g = g.Attempted(state, lastErr, run.requester, now)
	if err := s.store.SaveCardGather(ctx, g); err != nil {
		return nil, err
	}
	return &cardState{card: card, found: found, pending: g.Pending()}, nil
}

// gatherOutcome names a fetch that left no card: failed when anything could not be asked, with
// what each such source said; not found when every source answered and none had the record.
func gatherOutcome(res GatherResult, gerr error) (state, lastErr string) {
	var errs []string
	if gerr != nil {
		errs = append(errs, gerr.Error())
	}
	for _, src := range res.Sources {
		if src.Err != "" {
			errs = append(errs, src.Source+": "+src.Err)
		}
	}
	if len(errs) == 0 {
		return domain.GatherNotFound, ""
	}
	return domain.GatherFailed, strings.Join(errs, "; ")
}

// releaseFor reads the inventory Knowledge judges one release from: the SBOM of its inventory
// stamp, never "the newest bytes Evidence holds" (D9). A release with no such SBOM, or whose
// inventory cannot be read now, has no context, and its ties wait.
func (s *CandidateJudgeService) releaseFor(ctx context.Context, releaseID string) (*releaseState, error) {
	stamp, err := s.stamps.InventoryOf(ctx, releaseID)
	if err != nil {
		return nil, err
	}
	if stamp.EvidenceID == "" {
		return &releaseState{}, nil
	}
	inv, err := s.inventory.GetInventory(ctx, stamp.EvidenceID)
	if err != nil {
		return &releaseState{}, nil
	}
	rs := &releaseState{
		ok: true, stamp: stamp, byKey: make(map[string]InventoryComponent, len(inv.Components)),
		bridge: BridgeContext{Siblings: inv.Components, Owners: inv.Owners, InferredBridge: s.inferredBridge},
	}
	for _, c := range inv.Components {
		rs.byKey[domain.ComponentKey(c.PURL, c.Name)] = c
	}
	return rs, nil
}

// answer lets the engine judge one tie against its card and its release's inventory. An answer
// that opens an occurrence is recorded through the assessment contract first; when the store
// discards it the card is read again and the engine is asked again, and after the bound the tie
// is left for the next pass with no answer.
func (s *CandidateJudgeService) answer(ctx context.Context, a domain.Association, cs *cardState, rs *releaseState, rep *JudgeReport, now time.Time) (domain.AssociationJudgement, error) {
	comp, held := rs.byKey[a.Key.ComponentKey]
	if !rs.ok || !held {
		return domain.Waiting(domain.PendingInventory), nil
	}
	if strings.TrimSpace(comp.PURL) == "" {
		return domain.Waiting(domain.PendingIdentity), nil
	}
	for attempt := 1; ; attempt++ {
		card := cs.card
		verdict := assessOccurrence(card.View(), comp, rs.bridge, OriginPSIRT)
		j := domain.AssociationJudgement{
			Code: verdict.Code, Reason: verdict.Reason, JudgedAt: now,
			CardVersion: card.Version(), InventoryVersion: rs.stamp.Version, Generation: domain.VerdictGeneration,
		}
		if !j.OpensOccurrence() {
			return j, nil
		}
		_, err := s.matches.RecordMatch(ctx, Match{
			ReleaseID: a.Key.ReleaseID, FaultlineID: card.ID(), CVE: a.Key.CVE, Component: comp,
			Score: card.View().Score(), Priority: card.View().Priority(),
			Fixes:       append([]domain.FixedVersion(nil), card.View().Fixes...),
			Verdict:     verdict,
			CardVersion: card.Version(),
			Inventory:   rs.stamp,
			ClaimClass: domain.ClassifyClaim(
				card.View().CarrierProducts, componentPackage(comp), comp.Name),
			DetectionOrigin: OriginPSIRT,
			OccurredAt:      now,
		})
		if err == nil {
			// The first occurrence of a card advances it to Correlated, which is a card version
			// of the recording's own: the row is stamped with the version it leaves behind. The
			// answer carries that version too, or it would be stale by one the moment it was
			// stored, and the next tie of this CVE would be judged against a version that is gone.
			// A version further on is somebody else's change, and the next pass asks again.
			if stage := card.Stage(); stage == domain.StageCreated || stage == domain.StageEnriched {
				fresh, lerr := s.cards.GetByID(ctx, card.ID())
				if lerr != nil {
					return domain.AssociationJudgement{}, lerr
				}
				cs.card = fresh
				if fresh.Version() == card.Version()+1 {
					j.CardVersion = fresh.Version()
					cs.advanced, cs.left = true, card.Version()
				}
			}
			return j, nil
		}
		if !discarded(err) {
			return domain.AssociationJudgement{}, err
		}
		if attempt >= s.maxDiscards {
			rep.Discarded++
			return domain.AssociationJudgement{}, nil
		}
		// What the verdict was computed from moved, or could not be held: the card is read
		// again, and so is the question whether the answer still opens an occurrence at all.
		fresh, lerr := s.cards.GetByID(ctx, card.ID())
		if lerr != nil {
			return domain.AssociationJudgement{}, lerr
		}
		cs.card = fresh
	}
}
