package app_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/themis-project/themis/internal/kernel/value"
	"github.com/themis-project/themis/internal/knowledge/app"
	"github.com/themis-project/themis/internal/knowledge/domain"
)

// EDR-PSIRT-02 D5, step I4 part 2: a tie becomes a card and the engine judges it. The store is
// in memory here; which ties it lists (the staleness rule) is the store's own test.

// judgeStore is Knowledge's store as the judging sees it. It lists every tie the engine is
// asked about, whatever its stamps say.
type judgeStore struct {
	rows    []domain.Association
	gathers map[string]domain.CardGather
	// failOn names the one call that fails: "list", "gathers", "saveGather", "save" or
	// "request". listFailsAt fails the n-th listing only (1-based; 0 = by failOn).
	// saveFailsAt fails the n-th stored answer only (1-based; 0 = by failOn).
	failOn      string
	listFailsAt int
	saveFailsAt int
	lists       int
	saves       int
	gotCVE      []string
	gotLimit    []int
	tried       map[int64]time.Time
}

var errJudgeStore = errors.New("store down")

func (s *judgeStore) AssociationsToJudge(_ context.Context, generation int, cve string, limit int) ([]domain.Association, error) {
	s.lists++
	s.gotCVE, s.gotLimit = append(s.gotCVE, cve), append(s.gotLimit, limit)
	if s.failOn == "list" || s.lists == s.listFailsAt || generation != domain.VerdictGeneration {
		return nil, errJudgeStore
	}
	var out []domain.Association
	for _, a := range s.rows {
		if a.Judgeable() && (cve == "" || a.Key.CVE == cve) {
			out = append(out, a)
		}
	}
	return out, nil
}

func (s *judgeStore) CardGathers(_ context.Context, cves []string) (map[string]domain.CardGather, error) {
	if s.failOn == "gathers" {
		return nil, errJudgeStore
	}
	out := map[string]domain.CardGather{}
	for _, c := range cves {
		if g, ok := s.gathers[c]; ok {
			out[c] = g
		}
	}
	return out, nil
}

func (s *judgeStore) SaveCardGather(_ context.Context, g domain.CardGather) error {
	if s.failOn == "saveGather" {
		return errJudgeStore
	}
	if s.gathers == nil {
		s.gathers = map[string]domain.CardGather{}
	}
	s.gathers[g.CVE] = g
	return nil
}

func (s *judgeStore) SaveJudgement(_ context.Context, id int64, j domain.AssociationJudgement, at time.Time) error {
	s.saves++
	if s.failOn == "save" || s.saves == s.saveFailsAt {
		return errJudgeStore
	}
	if s.tried == nil {
		s.tried = map[int64]time.Time{}
	}
	s.tried[id] = at
	for i := range s.rows {
		if s.rows[i].ID == id {
			s.rows[i].Judgement = j
		}
	}
	return nil
}

func (s *judgeStore) RequestCheck(_ context.Context, cve, identity, actor string, at time.Time) (int, error) {
	if s.failOn == "request" {
		return 0, errJudgeStore
	}
	n := 0
	for i := range s.rows {
		a := &s.rows[i]
		if a.Key.CVE == cve && a.ComponentIdentity == identity && a.Active() && a.Evidence.Rung == domain.RungName {
			n++
			if a.CheckRequestedAt.IsZero() {
				a.CheckRequestedAt, a.CheckRequestedBy = at, actor
			}
		}
	}
	return n, nil
}

func (s *judgeStore) answers() []string {
	var out []string
	for _, a := range s.rows {
		out = append(out, fmt.Sprintf("%d %s/%s", a.ID, a.Judgement.Code, a.Judgement.Pending))
	}
	return out
}

// cveSources is a per-CVE source that answers by CVE id.
type cveSources struct {
	facts map[string]app.CVEFacts
	errs  map[string]error
	asked []string
}

func (c *cveSources) VulnsForCVE(_ context.Context, id value.CVEID) (app.CVEFacts, error) {
	c.asked = append(c.asked, id.String())
	return c.facts[id.String()], c.errs[id.String()]
}

// releaseStamps is the inventory ledger, one stamp per release.
type releaseStamps struct {
	of  map[string]domain.InventoryStamp
	err error
}

func (l releaseStamps) AdvanceInventory(context.Context, string, string, time.Time) (domain.InventoryStamp, error) {
	return domain.InventoryStamp{}, errors.New("the judging never advances an inventory")
}

func (l releaseStamps) InventoryOf(_ context.Context, releaseID string) (domain.InventoryStamp, error) {
	return l.of[releaseID], l.err
}

// getFailsAt is a repository whose n-th by-CVE read fails (1-based).
type getFailsAt struct {
	*fakeRepo
	at, calls int
}

func (r *getFailsAt) GetByCVE(ctx context.Context, cve string) (domain.Faultline, bool, error) {
	r.calls++
	if r.calls == r.at {
		return domain.Faultline{}, false, errJudgeStore
	}
	return r.fakeRepo.GetByCVE(ctx, cve)
}

const (
	judgeCVE   = "CVE-2026-0900"
	judgeOther = "CVE-2026-0901"
)

func judgeTie(id int64, cve, release, purl string, rung int) domain.Association {
	name := purl[strings.LastIndex(purl, "/")+1 : strings.LastIndex(purl, "@")]
	return domain.Association{
		ID: id, Key: domain.AssociationKey{CVE: cve, ReleaseID: release, ComponentKey: purl},
		ComponentName: name, ComponentPURL: purl, ComponentIdentity: domain.ComponentIdentity(purl, name),
		Evidence: domain.Evidence{Rung: rung},
	}
}

func pypi(name, version string) app.InventoryComponent {
	return app.InventoryComponent{PURL: "pkg:pypi/" + name + "@" + version, Name: name, Version: version, Ecosystem: "pypi"}
}

// judgeWorld is one judging service over fakes a test can reach.
type judgeWorld struct {
	svc     *app.CandidateJudgeService
	store   *judgeStore
	repo    *fakeRepo
	src     *cveSources
	matches *scriptedMatches
	stamps  releaseStamps
	inv     psirtInventory
	clock   *movingClock
}

// newJudgeWorld builds a world with two releases: rel-a judged from ev-a (ordinal 3) and rel-b
// from ev-b (ordinal 1), a gather with one source, and the given automatic fetch limit.
func newJudgeWorld(gatherLimit int) *judgeWorld {
	w := &judgeWorld{
		store: &judgeStore{}, repo: newRepo(), matches: &scriptedMatches{},
		src:   &cveSources{facts: map[string]app.CVEFacts{}, errs: map[string]error{}},
		clock: &movingClock{now: time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)},
		stamps: releaseStamps{of: map[string]domain.InventoryStamp{
			"rel-a": {Version: 3, EvidenceID: "ev-a"},
			"rel-b": {Version: 1, EvidenceID: "ev-b"},
		}},
		inv: psirtInventory{errFor: map[string]error{}, inv: map[string]app.Inventory{
			"ev-a": {Components: []app.InventoryComponent{pypi("lib-old", "1.0"), pypi("lib-new", "3.0"), pypi("lib-odd", "")}},
			"ev-b": {Components: []app.InventoryComponent{pypi("lib-old", "1.5"), {Name: "bare", Version: "1.0", Ecosystem: "pypi"}}},
		}},
	}
	gather := app.NewGatherService(foldSvc(w.repo), app.GatherSource{Name: "nvd", Src: w.src})
	w.svc = app.NewCandidateJudgeService(w.store, w.repo, gather, w.stamps, w.inv, w.matches, w.clock, gatherLimit)
	return w
}

// card folds a card for cve that states the given ranges ("" for none).
func (w *judgeWorld) card(t *testing.T, cve string, ranges ...string) domain.Faultline {
	t.Helper()
	cveID, err := value.NewCVEID(cve)
	if err != nil {
		t.Fatal(err)
	}
	f, _, err := foldSvc(w.repo).FoldProposal(context.Background(), cveID, vulnFactsRanged(t, "nvd", ranges...))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// The three answers, against a card that is already there: affected and cannot tell are
// recorded as an occurrence with the PSIRT origin, the stamps and the reason code; not affected
// is recorded nowhere but on the tie.
func TestJudge_TheThreeAnswers(t *testing.T) {
	w := newJudgeWorld(0)
	card := w.card(t, judgeCVE, "<2.0")
	w.store.rows = []domain.Association{
		judgeTie(1, judgeCVE, "rel-a", "pkg:pypi/lib-old@1.0", domain.RungIdentity),
		judgeTie(2, judgeCVE, "rel-a", "pkg:pypi/lib-new@3.0", domain.RungAlias),
		judgeTie(3, judgeCVE, "rel-a", "pkg:pypi/lib-odd@", domain.RungIdentity),
		judgeTie(4, judgeCVE, "rel-b", "pkg:pypi/lib-old@1.5", domain.RungIdentity),
		judgeTie(5, judgeCVE, "rel-a", "pkg:pypi/lib-old@1.0", domain.RungName),  // nobody asked: not listed
		judgeTie(6, judgeCVE, "rel-a", "pkg:pypi/lib-old@1.0", domain.RungMatch), // the engine's own
	}

	rep, err := w.svc.WithInferredBridge(false).RunOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if rep != (app.JudgeReport{Ties: 4, Affected: 2, NotAffected: 1, CannotTell: 1, Changed: 4}) {
		t.Errorf("report = %+v", rep)
	}
	sameLines(t, "answers", w.store.answers(), []string{
		"1 in_range/", "2 out_of_range/", "3 version_unreadable/", "4 in_range/", "5 /", "6 /",
	})
	if len(w.src.asked) != 0 {
		t.Errorf("a card that is there was fetched again: %v", w.src.asked)
	}
	// The stamps of an answer are what it was computed from.
	j := w.store.rows[1].Judgement
	if !j.JudgedAt.Equal(w.clock.now) || j.CardVersion != card.Version() || j.InventoryVersion != 3 || j.Generation != domain.VerdictGeneration {
		t.Errorf("stamps of the not-affected answer = %+v", j)
	}
	if got := w.store.rows[3].Judgement.InventoryVersion; got != 1 {
		t.Errorf("rel-b was judged from ordinal %d, want its own 1", got)
	}
	if !w.store.tried[1].Equal(w.clock.now) {
		t.Error("the pass did not record when it looked")
	}

	// Three occurrences, none for the not-affected tie.
	if len(w.matches.asked) != 3 {
		t.Fatalf("recorded %d occurrences, want 3", len(w.matches.asked))
	}
	m := w.matches.asked[0]
	if m.ReleaseID != "rel-a" || m.FaultlineID != card.ID() || m.CVE != judgeCVE || m.Component != pypi("lib-old", "1.0") ||
		m.DetectionOrigin != app.OriginPSIRT || m.Verdict.Code != domain.ReasonInRange || !m.Verdict.State.IsOpen() ||
		m.CardVersion != card.Version() || m.Inventory != (domain.InventoryStamp{Version: 3, EvidenceID: "ev-a"}) ||
		!m.OccurredAt.Equal(w.clock.now) || m.Score != card.View().Score() || m.Priority != card.View().Priority() {
		t.Errorf("first occurrence = %+v", m)
	}
	if odd := w.matches.asked[1]; odd.Verdict.Code != domain.ReasonVersionUnreadable || odd.Verdict.Code.Status() != domain.VersionCannotTell {
		t.Errorf("cannot tell was recorded as %+v", odd.Verdict)
	}

	// A second pass over the same world gives the same answers and reports no change.
	rep, err = w.svc.RunOnce(context.Background())
	if err != nil || rep.Changed != 0 || rep.Affected != 2 {
		t.Errorf("second pass: %+v, %v", rep, err)
	}
}

// A card with no range at all is "cannot tell", never "not affected".
func TestJudge_NoRangeIsCannotTell(t *testing.T) {
	w := newJudgeWorld(0)
	w.card(t, judgeCVE)
	w.store.rows = []domain.Association{judgeTie(1, judgeCVE, "rel-a", "pkg:pypi/lib-new@3.0", domain.RungAlias)}
	rep, err := w.svc.RunOnce(context.Background())
	if err != nil || rep.CannotTell != 1 || w.store.rows[0].Judgement.Code != domain.ReasonNoRange || len(w.matches.asked) != 1 {
		t.Errorf("report %+v, %v, answer %+v", rep, err, w.store.rows[0].Judgement)
	}
}

// With no card, a tie waits, and says for what. Nothing is fetched when automatic fetching is
// off, when no source is wired, or while the wait on record has not run out.
func TestJudge_WaitsForTheCard(t *testing.T) {
	ctx := context.Background()
	tie := judgeTie(1, judgeCVE, "rel-a", "pkg:pypi/lib-old@1.0", domain.RungIdentity)

	// Automatic fetching off.
	w := newJudgeWorld(0)
	w.store.rows = []domain.Association{tie}
	rep, err := w.svc.RunOnce(ctx)
	if err != nil || rep != (app.JudgeReport{Ties: 1, Waiting: 1, Changed: 1}) || w.store.rows[0].Judgement != domain.Waiting(domain.PendingCard) {
		t.Errorf("fetching off: %+v, %v, %+v", rep, err, w.store.rows[0].Judgement)
	}
	if len(w.src.asked) != 0 || w.svc.GatherLimit() != 0 {
		t.Errorf("fetched with the limit at 0: %v", w.src.asked)
	}
	if app.NewCandidateJudgeService(w.store, w.repo, nil, w.stamps, w.inv, w.matches, w.clock, -5).GatherLimit() != 0 {
		t.Error("a negative limit is no limit below zero")
	}

	// No source wired: the limit alone fetches nothing.
	sourceless := app.NewCandidateJudgeService(w.store, w.repo, app.NewGatherService(foldSvc(w.repo)), w.stamps, w.inv, w.matches, w.clock, 5)
	if rep, err := sourceless.RunOnce(ctx); err != nil || rep.Fetched != 0 || rep.Waiting != 1 {
		t.Errorf("no source: %+v, %v", rep, err)
	}

	// A wait on record that has not run out: the reason on record is stated, nothing is asked.
	for state, pending := range map[string]string{
		domain.GatherNotFound: domain.PendingCardNotFound, domain.GatherFailed: domain.PendingCardFailed,
	} {
		w := newJudgeWorld(5)
		w.store.rows = []domain.Association{tie}
		w.store.gathers = map[string]domain.CardGather{
			judgeCVE: domain.CardGather{CVE: judgeCVE}.Attempted(state, "", domain.GatherActorPass, w.clock.now.Add(-time.Minute)),
		}
		rep, err := w.svc.RunOnce(ctx)
		if err != nil || rep.Fetched != 0 || rep.Waiting != 1 || w.store.rows[0].Judgement.Pending != pending || len(w.src.asked) != 0 {
			t.Errorf("%s, not due: %+v, %v, %+v, asked %v", state, rep, err, w.store.rows[0].Judgement, w.src.asked)
		}
	}
}

// A pass fetches missing cards up to its limit, records what came of each fetch, and judges
// at once where a card came back. Fetching says nothing about applicability: the answer is the
// engine's.
func TestJudge_FetchesTheCard(t *testing.T) {
	ctx := context.Background()
	w := newJudgeWorld(2)
	third := "CVE-2026-0902"
	w.store.rows = []domain.Association{
		judgeTie(1, judgeCVE, "rel-a", "pkg:pypi/lib-old@1.0", domain.RungIdentity),
		judgeTie(2, judgeCVE, "rel-a", "pkg:pypi/lib-new@3.0", domain.RungIdentity),
		judgeTie(3, judgeOther, "rel-a", "pkg:pypi/lib-old@1.0", domain.RungAlias),
		judgeTie(4, third, "rel-a", "pkg:pypi/lib-old@1.0", domain.RungAlias),
	}
	w.src.facts[judgeCVE] = app.CVEFacts{Found: true, Proposal: app.ProposalFor{CVE: cve(t, judgeCVE), Proposal: vulnFactsRanged(t, "nvd", "<2.0")}}
	// judgeOther: the source answers and has nothing.

	rep, err := w.svc.RunOnce(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if rep != (app.JudgeReport{Ties: 4, Fetched: 2, Affected: 1, NotAffected: 1, Waiting: 2, Changed: 4}) {
		t.Errorf("report = %+v", rep)
	}
	sameLines(t, "answers", w.store.answers(), []string{"1 in_range/", "2 out_of_range/", "3 /card_not_found", "4 /card"})
	sameLines(t, "asked, once per CVE and within the limit", w.src.asked, []string{judgeCVE, judgeOther})
	found, missing := w.store.gathers[judgeCVE], w.store.gathers[judgeOther]
	if found.State != domain.GatherFound || found.Attempts != 1 || !found.NextAttempt.IsZero() || found.LastRequester != domain.GatherActorPass {
		t.Errorf("found = %+v", found)
	}
	if missing.State != domain.GatherNotFound || !missing.NextAttempt.Equal(w.clock.now.Add(12*time.Hour)) || missing.LastError != "" {
		t.Errorf("not found = %+v", missing)
	}
	if _, asked := w.store.gathers[third]; asked {
		t.Error("the CVE past the limit has a fetch on record")
	}

	// Later, once the wait has run out, the missing CVE is asked again, and this time the
	// source fails: the failure is on record with what the source said.
	w.clock.now = w.clock.now.Add(13 * time.Hour)
	w.src.errs[judgeOther] = errors.New("status 503")
	w.src.asked = nil
	rep, err = w.svc.RunOnce(ctx)
	if err != nil || rep.Fetched != 2 {
		t.Fatalf("later pass: %+v, %v", rep, err)
	}
	sameLines(t, "asked later", w.src.asked, []string{judgeOther, third})
	failed := w.store.gathers[judgeOther]
	if failed.State != domain.GatherFailed || failed.Attempts != 2 || failed.LastError != "nvd: status 503" || w.store.rows[2].Judgement.Pending != domain.PendingCardFailed {
		t.Errorf("failed = %+v, tie %+v", failed, w.store.rows[2].Judgement)
	}
}

// A CVE id no source can be asked about is a failed fetch on record, not the end of the pass.
func TestJudge_UnusableCVEIsAFailedFetch(t *testing.T) {
	w := newJudgeWorld(1)
	w.store.rows = []domain.Association{judgeTie(1, "NOT-A-CVE", "rel-a", "pkg:pypi/lib-old@1.0", domain.RungIdentity)}
	rep, err := w.svc.RunOnce(context.Background())
	g := w.store.gathers["NOT-A-CVE"]
	if err != nil || rep.Fetched != 1 || g.State != domain.GatherFailed || !strings.Contains(g.LastError, "not a valid CVE id") {
		t.Errorf("report %+v, %v, record %+v", rep, err, g)
	}
}

// A tie waits for the inventory when Knowledge holds no SBOM for the release, cannot read it,
// or the SBOM it holds does not have the component; and for an identity when the SBOM gives
// the component no purl. None of these is "not affected".
func TestJudge_WaitsForTheInventory(t *testing.T) {
	w := newJudgeWorld(0)
	w.card(t, judgeCVE, "<2.0")
	w.stamps.of["rel-none"] = domain.InventoryStamp{}
	w.stamps.of["rel-down"] = domain.InventoryStamp{Version: 2, EvidenceID: "ev-down"}
	w.inv.errFor["ev-down"] = errors.New("evidence down")
	bare := domain.Association{ID: 5, Key: domain.AssociationKey{CVE: judgeCVE, ReleaseID: "rel-b", ComponentKey: "name:bare"},
		ComponentName: "bare", ComponentIdentity: "name:bare", Evidence: domain.Evidence{Rung: domain.RungAlias}}
	w.store.rows = []domain.Association{
		judgeTie(1, judgeCVE, "rel-none", "pkg:pypi/lib-old@1.0", domain.RungIdentity),
		judgeTie(2, judgeCVE, "rel-down", "pkg:pypi/lib-old@1.0", domain.RungIdentity),
		judgeTie(3, judgeCVE, "rel-down", "pkg:pypi/lib-new@3.0", domain.RungIdentity),
		judgeTie(4, judgeCVE, "rel-a", "pkg:pypi/lib-next@9.9", domain.RungIdentity), // from an SBOM not correlated yet
		bare,
	}
	rep, err := w.svc.RunOnce(context.Background())
	if err != nil || rep != (app.JudgeReport{Ties: 5, Waiting: 5, Changed: 5}) {
		t.Errorf("report = %+v, %v", rep, err)
	}
	sameLines(t, "answers", w.store.answers(), []string{"1 /inventory", "2 /inventory", "3 /inventory", "4 /inventory", "5 /identity"})
	if len(w.matches.asked) != 0 {
		t.Error("a waiting tie was recorded as an occurrence")
	}
}

// The store may discard an assessment (D9). The card is read again and the engine is asked
// again — and the fresh answer may be one that opens nothing. After the bound the tie is left
// for the next pass with no answer at all.
func TestJudge_DiscardedAssessments(t *testing.T) {
	ctx := context.Background()
	tie := judgeTie(1, judgeCVE, "rel-a", "pkg:pypi/lib-old@1.0", domain.RungIdentity)

	// Discarded once, then recorded against the reloaded card.
	w := newJudgeWorld(0)
	first := w.card(t, judgeCVE, "<2.0")
	w.store.rows = []domain.Association{tie}
	w.matches.script = []error{app.ErrAssessmentStale}
	w.matches.before = func(call int) {
		if call == 0 {
			w.card(t, judgeCVE, "<2.0", "<1.9") // the card moved under the assessment
		}
	}
	rep, err := w.svc.RunOnce(ctx)
	if err != nil || rep.Affected != 1 || rep.Discarded != 0 || len(w.matches.asked) != 2 {
		t.Fatalf("recomputed: %+v, %v, asked %d", rep, err, len(w.matches.asked))
	}
	if again := w.matches.asked[1]; again.CardVersion <= first.Version() || w.store.rows[0].Judgement.CardVersion != again.CardVersion {
		t.Errorf("the second attempt was not judged against the reloaded card: %d then %d", first.Version(), again.CardVersion)
	}

	// Discarded, and the reloaded card says the version is not affected: nothing is recorded.
	w = newJudgeWorld(0)
	w.card(t, judgeCVE, "<2.0")
	w.store.rows = []domain.Association{tie}
	w.matches.script = []error{app.ErrAssessmentBusy}
	w.matches.before = func(int) {
		id := w.repo.cards[judgeCVE].ID()
		fresh, err := domain.NewFaultline(id, cve(t, judgeCVE))
		if err != nil {
			t.Fatal(err)
		}
		fresh.FoldProposal(vulnFactsRanged(t, "nvd", "<0.5"), domain.NewPrecedence("nvd"), domain.NewTrustPolicy(nil))
		w.repo.cards[judgeCVE] = fresh
	}
	rep, err = w.svc.RunOnce(ctx)
	if err != nil || rep.NotAffected != 1 || len(w.matches.asked) != 1 || w.store.rows[0].Judgement.Code != domain.ReasonOutOfRange {
		t.Errorf("not affected after the reload: %+v, %v, asked %d, %+v", rep, err, len(w.matches.asked), w.store.rows[0].Judgement)
	}

	// Discarded as often as the bound allows: left for the next pass, with no answer kept.
	w = newJudgeWorld(0)
	w.card(t, judgeCVE, "<2.0")
	tie.Judgement = domain.AssociationJudgement{Code: domain.ReasonOutOfRange, JudgedAt: w.clock.now}
	w.store.rows = []domain.Association{tie}
	w.matches.script = []error{app.ErrAssessmentStale, app.ErrAssessmentBusy}
	rep, err = w.svc.WithMaxDiscards(2).RunOnce(ctx)
	if err != nil || rep != (app.JudgeReport{Ties: 1, Discarded: 1, Changed: 1}) || len(w.matches.asked) != 2 ||
		w.store.rows[0].Judgement != (domain.AssociationJudgement{}) {
		t.Errorf("bounded: %+v, %v, asked %d, %+v", rep, err, len(w.matches.asked), w.store.rows[0].Judgement)
	}
	// Below 1 the bound is the default, not "never retry".
	w.matches.asked, w.matches.script = nil, []error{app.ErrAssessmentStale, app.ErrAssessmentStale, app.ErrAssessmentStale}
	if _, err := w.svc.WithMaxDiscards(0).RunOnce(ctx); err != nil || len(w.matches.asked) != app.DefaultMaxDiscards {
		t.Errorf("default bound: asked %d, %v", len(w.matches.asked), err)
	}
}

// What ends a pass: a fault of Knowledge's own store, a fenced-out binary, a fold that could
// not be stored. What the pass judged before it is stored and counted.
func TestJudge_Failures(t *testing.T) {
	ctx := context.Background()
	tie := judgeTie(1, judgeCVE, "rel-a", "pkg:pypi/lib-old@1.0", domain.RungIdentity)
	world := func(limit int) *judgeWorld {
		w := newJudgeWorld(limit)
		w.store.rows = []domain.Association{tie}
		return w
	}

	for _, call := range []string{"list", "gathers", "save"} {
		w := world(0)
		w.card(t, judgeCVE, "<2.0")
		w.store.failOn = call
		if _, err := w.svc.RunOnce(ctx); !errors.Is(err, errJudgeStore) {
			t.Errorf("store fails on %s: %v", call, err)
		}
	}

	// The record of a fetch cannot be stored.
	w := world(1)
	w.store.failOn = "saveGather"
	if rep, err := w.svc.RunOnce(ctx); !errors.Is(err, errJudgeStore) || rep.Fetched != 1 {
		t.Errorf("fetch record: %+v, %v", rep, err)
	}

	// The card cannot be read: before the fetch, and after it.
	w = world(1)
	w.repo.getErr = errJudgeStore
	if _, err := w.svc.RunOnce(ctx); !errors.Is(err, errJudgeStore) {
		t.Errorf("card read: %v", err)
	}
	w = world(1)
	flaky := &getFailsAt{fakeRepo: w.repo, at: 2}
	svc := app.NewCandidateJudgeService(w.store, flaky, app.NewGatherService(foldSvc(w.repo), app.GatherSource{Name: "nvd", Src: w.src}),
		w.stamps, w.inv, w.matches, w.clock, 1)
	if _, err := svc.RunOnce(ctx); !errors.Is(err, errJudgeStore) {
		t.Errorf("card read after the fetch: %v", err)
	}

	// The fetched record cannot be folded: nothing may be claimed about that fetch.
	w = world(1)
	w.src.facts[judgeCVE] = app.CVEFacts{Found: true, Proposal: proposalFor(t, judgeCVE, "nvd")}
	w.repo.saveErr = errors.New("disk full")
	if _, err := w.svc.RunOnce(ctx); err == nil || len(w.store.gathers) != 0 {
		t.Errorf("fold failure: %v, records %v", err, w.store.gathers)
	}

	// The inventory stamp cannot be read.
	w = world(0)
	w.card(t, judgeCVE, "<2.0")
	w.stamps.err = errJudgeStore
	svc = app.NewCandidateJudgeService(w.store, w.repo, nil, w.stamps, w.inv, w.matches, w.clock, 0)
	if _, err := svc.RunOnce(ctx); !errors.Is(err, errJudgeStore) {
		t.Errorf("stamp read: %v", err)
	}

	// A fenced-out binary does not recompute, and a second tie is not looked at.
	w = world(0)
	w.card(t, judgeCVE, "<2.0")
	w.store.rows = append(w.store.rows, judgeTie(2, judgeCVE, "rel-b", "pkg:pypi/lib-old@1.5", domain.RungIdentity))
	w.matches.script = []error{app.ErrAssessmentFenced}
	if _, err := w.svc.RunOnce(ctx); !errors.Is(err, app.ErrAssessmentFenced) || len(w.matches.asked) != 1 {
		t.Errorf("fenced: %v, asked %d", err, len(w.matches.asked))
	}

	// The card cannot be read again after a discard.
	w = world(0)
	w.card(t, judgeCVE, "<2.0")
	w.matches.script = []error{app.ErrAssessmentStale}
	svc = app.NewCandidateJudgeService(w.store, byIDFails{fakeRepo: w.repo, err: errJudgeStore}, nil, w.stamps, w.inv, w.matches, w.clock, 0)
	if _, err := svc.RunOnce(ctx); !errors.Is(err, errJudgeStore) {
		t.Errorf("reload after a discard: %v", err)
	}
}

// A pass with nothing to look at does nothing, and the batch bounds what it asks the store for.
func TestJudge_EmptyPassAndBatch(t *testing.T) {
	w := newJudgeWorld(3)
	rep, err := w.svc.WithBatch(7).RunOnce(context.Background())
	if err != nil || rep != (app.JudgeReport{}) || w.store.gotLimit[0] != 7 || w.store.gotCVE[0] != "" || w.svc.GatherLimit() != 3 {
		t.Errorf("empty pass: %+v, %v, limit %v", rep, err, w.store.gotLimit)
	}
	if _, err := w.svc.WithBatch(0).RunOnce(context.Background()); err != nil || w.store.gotLimit[1] != app.DefaultPSIRTJudgeBatch {
		t.Errorf("default batch: %v, %v", w.store.gotLimit, err)
	}
}

// A person's check of a name-only tie: the request is recorded on every rung-4 tie of the CVE
// and the component, the card is fetched now whatever the limit and the wait on record say,
// and the engine answers.
func TestJudge_Check(t *testing.T) {
	ctx := context.Background()
	w := newJudgeWorld(0) // automatic fetching off: the person is the opt-in
	w.store.rows = []domain.Association{
		judgeTie(1, judgeCVE, "rel-a", "pkg:pypi/lib-old@1.0", domain.RungName),
		judgeTie(2, judgeCVE, "rel-b", "pkg:pypi/lib-old@1.5", domain.RungName),
		judgeTie(3, judgeCVE, "rel-a", "pkg:pypi/lib-new@3.0", domain.RungName),   // another component
		judgeTie(4, judgeOther, "rel-a", "pkg:pypi/lib-old@1.0", domain.RungName), // another CVE
	}
	w.store.gathers = map[string]domain.CardGather{
		judgeCVE: domain.CardGather{CVE: judgeCVE}.Attempted(domain.GatherNotFound, "", domain.GatherActorPass, w.clock.now.Add(-time.Minute)),
	}
	w.src.facts[judgeCVE] = app.CVEFacts{Found: true, Proposal: app.ProposalFor{CVE: cve(t, judgeCVE), Proposal: vulnFactsRanged(t, "nvd", "<1.2")}}

	rep, err := w.svc.Check(ctx, " cve-2026-0900 ", " pypi/lib-old ", " key:k1 ")
	if err != nil {
		t.Fatal(err)
	}
	if rep != (app.JudgeReport{Ties: 2, Fetched: 1, Affected: 1, NotAffected: 1, Changed: 2}) {
		t.Errorf("report = %+v", rep)
	}
	sameLines(t, "answers", w.store.answers(), []string{"1 in_range/", "2 out_of_range/", "3 /", "4 /"})
	for _, a := range w.store.rows[:2] {
		if !a.CheckRequestedAt.Equal(w.clock.now) || a.CheckRequestedBy != "key:k1" {
			t.Errorf("request not recorded on tie %d: %+v", a.ID, a)
		}
	}
	if !w.store.rows[2].CheckRequestedAt.IsZero() || !w.store.rows[3].CheckRequestedAt.IsZero() {
		t.Error("another component or another CVE was marked")
	}
	if g := w.store.gathers[judgeCVE]; g.State != domain.GatherFound || g.Attempts != 2 || g.LastRequester != "key:k1" {
		t.Errorf("fetch record = %+v", g)
	}
	if w.store.gotCVE[0] != judgeCVE {
		t.Errorf("the check listed %q, want only its own CVE", w.store.gotCVE[0])
	}

	// What a check refuses, and what ends it.
	for name, in := range map[string][3]string{
		"no CVE": {" ", "pypi/lib-old", "key:k1"}, "no component": {judgeCVE, "", "key:k1"}, "no actor": {judgeCVE, "pypi/lib-old", " "},
	} {
		if _, err := w.svc.Check(ctx, in[0], in[1], in[2]); !errors.Is(err, app.ErrCheckInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := w.svc.Check(ctx, judgeCVE, "pypi/unknown", "key:k1"); !errors.Is(err, app.ErrNoSuchTie) {
		t.Errorf("no such tie: %v", err)
	}
	w.store.listFailsAt = w.store.lists + 1
	if _, err := w.svc.Check(ctx, judgeCVE, "pypi/lib-old", "key:k1"); !errors.Is(err, errJudgeStore) {
		t.Errorf("listing fails after the request: %v", err)
	}
	w.store.failOn = "request"
	if _, err := w.svc.Check(ctx, judgeCVE, "pypi/lib-old", "key:k1"); !errors.Is(err, errJudgeStore) {
		t.Errorf("request fails: %v", err)
	}
}

// The first occurrence recorded for a card advances it to Correlated, which is a card version
// of the recording's own. The answer carries that version, so it is not stale by one the
// moment it is stored, and the next tie of the CVE is judged against the card as it now is
// instead of being discarded once.
func TestJudge_TheCardsOwnAdvance(t *testing.T) {
	advance := func(w *judgeWorld, by int) func(int) {
		return func(call int) {
			if call != 0 {
				return
			}
			c := w.repo.cards[judgeCVE]
			w.repo.cards[judgeCVE] = domain.Reconstitute(c.ID(), c.CVE(), c.Proposals(), c.View(), domain.StageCorrelated, c.Version()+by)
		}
	}
	rows := func() []domain.Association {
		return []domain.Association{
			judgeTie(1, judgeCVE, "rel-a", "pkg:pypi/lib-old@1.0", domain.RungIdentity),
			judgeTie(2, judgeCVE, "rel-b", "pkg:pypi/lib-old@1.5", domain.RungIdentity),
		}
	}

	w := newJudgeWorld(0)
	card := w.card(t, judgeCVE, "<2.0")
	w.store.rows, w.matches.before = rows(), advance(w, 1)
	rep, err := w.svc.RunOnce(context.Background())
	if err != nil || rep.Affected != 2 || rep.Discarded != 0 || len(w.matches.asked) != 2 {
		t.Fatalf("report = %+v, %v (%d recordings)", rep, err, len(w.matches.asked))
	}
	if got := w.store.rows[0].Judgement.CardVersion; got != card.Version()+1 {
		t.Errorf("the first answer carries card version %d, want the advanced %d", got, card.Version()+1)
	}
	if first, second := w.matches.asked[0].CardVersion, w.matches.asked[1].CardVersion; first != card.Version() || second != card.Version()+1 {
		t.Errorf("recorded against versions %d then %d, want %d then %d", first, second, card.Version(), card.Version()+1)
	}
	if got := w.store.rows[1].Judgement.CardVersion; got != card.Version()+1 {
		t.Errorf("the second answer carries card version %d", got)
	}

	// A version further on is somebody else's change: the answer keeps the version it was
	// computed from, and the next pass asks again.
	w = newJudgeWorld(0)
	card = w.card(t, judgeCVE, "<2.0")
	w.store.rows, w.matches.before = rows()[:1], advance(w, 2)
	if _, err := w.svc.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := w.store.rows[0].Judgement.CardVersion; got != card.Version() {
		t.Errorf("an answer took over a version it was not computed from: %d, want %d", got, card.Version())
	}

	// The card cannot be read after the recording: the pass ends, and the tie has no answer.
	w = newJudgeWorld(0)
	w.card(t, judgeCVE, "<2.0")
	w.store.rows = rows()[:1]
	w.matches.before = func(int) { delete(w.repo.cards, judgeCVE) }
	if _, err := w.svc.RunOnce(context.Background()); err == nil || w.store.rows[0].Judgement != (domain.AssociationJudgement{}) {
		t.Errorf("a card that cannot be read again: %v, answer %+v", err, w.store.rows[0].Judgement)
	}
}

// A tie answered "not affected" opens no occurrence, so it does not advance the card. When a
// later tie of the same CVE in the same run does, the earlier answer was stamped with the
// version just left behind: it carries the new one too, or the next pass would ask about it
// again with nothing moved. Whatever order the ties come in, one pass settles them.
func TestJudge_TheAdvanceReachesEarlierAnswers(t *testing.T) {
	ctx := context.Background()
	advance := func(w *judgeWorld, at, by int) func(int) {
		return func(call int) {
			if call != at {
				return
			}
			c := w.repo.cards[judgeCVE]
			w.repo.cards[judgeCVE] = domain.Reconstitute(c.ID(), c.CVE(), c.Proposals(), c.View(), domain.StageCorrelated, c.Version()+by)
		}
	}
	rows := func() []domain.Association {
		return []domain.Association{
			judgeTie(1, judgeCVE, "rel-a", "pkg:pypi/lib-new@3.0", domain.RungIdentity), // not affected
			judgeTie(2, judgeCVE, "rel-a", "pkg:pypi/lib-old@1.0", domain.RungIdentity), // affected: the first occurrence
		}
	}

	w := newJudgeWorld(0)
	card := w.card(t, judgeCVE, "<2.0")
	w.store.rows, w.matches.before = rows(), advance(w, 0, 1)
	rep, err := w.svc.RunOnce(ctx)
	if err != nil || rep != (app.JudgeReport{Ties: 2, Affected: 1, NotAffected: 1, Changed: 2}) || len(w.matches.asked) != 1 {
		t.Fatalf("report = %+v, %v (%d recordings)", rep, err, len(w.matches.asked))
	}
	for i, row := range w.store.rows {
		if got := row.Judgement.CardVersion; got != card.Version()+1 {
			t.Errorf("answer %d carries card version %d, want the advanced %d", i+1, got, card.Version()+1)
		}
	}
	if quiet := w.store.rows[0].Judgement; quiet.Code != domain.ReasonOutOfRange || quiet.JudgedAt.IsZero() {
		t.Errorf("the earlier answer itself changed: %+v", quiet)
	}

	// A version further on is somebody else's change: the earlier answer keeps the version it
	// was computed from, and the next pass asks again.
	w = newJudgeWorld(0)
	card = w.card(t, judgeCVE, "<2.0")
	w.store.rows, w.matches.before = rows(), advance(w, 0, 2)
	if _, err := w.svc.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if got := w.store.rows[0].Judgement.CardVersion; got != card.Version() {
		t.Errorf("an earlier answer took over a version it was not computed from: %d, want %d", got, card.Version())
	}

	// The card moved between the earlier answer and the first occurrence: the advance leaves a
	// version the earlier answer never saw, so that answer is not carried along.
	w = newJudgeWorld(0)
	card = w.card(t, judgeCVE, "<2.0")
	w.store.rows, w.matches.script = rows(), []error{app.ErrAssessmentStale}
	w.matches.before = func(call int) {
		if call == 0 {
			w.card(t, judgeCVE, "<2.0", "<1.9") // somebody else's change
		}
		advance(w, 1, 1)(call)
	}
	if rep, err := w.svc.RunOnce(ctx); err != nil || rep.Affected != 1 || len(w.matches.asked) != 2 {
		t.Fatalf("report = %+v, %v (%d recordings)", rep, err, len(w.matches.asked))
	}
	if got := w.store.rows[0].Judgement.CardVersion; got != card.Version() {
		t.Errorf("an earlier answer was carried over a change it never saw: %d, want %d", got, card.Version())
	}
	if got, want := w.store.rows[1].Judgement.CardVersion, w.repo.cards[judgeCVE].Version(); got != want {
		t.Errorf("the answer that advanced the card carries version %d, want %d", got, want)
	}

	// The earlier answer cannot be stored again: the pass ends with the store's error.
	w = newJudgeWorld(0)
	w.card(t, judgeCVE, "<2.0")
	w.store.rows, w.matches.before, w.store.saveFailsAt = rows(), advance(w, 0, 1), 3
	if _, err := w.svc.RunOnce(ctx); !errors.Is(err, errJudgeStore) {
		t.Errorf("an earlier answer that cannot be stored again: %v", err)
	}
}

// A fetched card that states no range reads "cannot tell" for every match. With a gap source
// wired into the gather (EDR-PSIRT-02 section 16), the same fetch brings the CNA's range, and the
// engine gives its answer in the same pass: the range speaks about the component it names, and
// about no other.
func TestJudge_AGapSourceGivesTheRange(t *testing.T) {
	ctx := context.Background()
	rows := func() []domain.Association {
		return []domain.Association{
			judgeTie(1, judgeCVE, "rel-a", "pkg:pypi/lib-old@1.0", domain.RungAlias),
			judgeTie(2, judgeCVE, "rel-b", "pkg:pypi/lib-old@1.5", domain.RungAlias),
			judgeTie(3, judgeCVE, "rel-a", "pkg:pypi/lib-new@3.0", domain.RungAlias),
		}
	}
	scored := app.CVEFacts{Found: true, Proposal: app.ProposalFor{CVE: cve(t, judgeCVE), Proposal: vulnFacts(t, "nvd", value.SeverityHigh)}}

	// Without a gap source: three times "cannot tell", each an occurrence a person must judge.
	w := newJudgeWorld(5)
	w.store.rows, w.src.facts[judgeCVE] = rows(), scored
	rep, err := w.svc.RunOnce(ctx)
	if err != nil || rep != (app.JudgeReport{Ties: 3, Fetched: 1, CannotTell: 3, Changed: 3}) {
		t.Fatalf("without a gap source: %+v, %v", rep, err)
	}

	// With it: the CNA's range names "lib-old", so the two lib-old matches are answered and the
	// lib-new match still reads "cannot tell", now because no range speaks about it.
	w = newJudgeWorld(5)
	w.store.rows, w.src.facts[judgeCVE] = rows(), scored
	gap := &cveSources{facts: map[string]app.CVEFacts{judgeCVE: rangeOnly(t, judgeCVE, "cveorg", "lib-old", "< 1.2")}, errs: map[string]error{}}
	gather := app.NewGatherService(foldSvc(w.repo), app.GatherSource{Name: "nvd", Src: w.src}).
		WithRangeGapSources(app.GatherSource{Name: "cveorg", Src: gap})
	svc := app.NewCandidateJudgeService(w.store, w.repo, gather, w.stamps, w.inv, w.matches, w.clock, 5)
	rep, err = svc.RunOnce(ctx)
	if err != nil || rep != (app.JudgeReport{Ties: 3, Fetched: 1, Affected: 1, NotAffected: 1, CannotTell: 1, Changed: 3}) {
		t.Fatalf("with a gap source: %+v, %v", rep, err)
	}
	codes := []domain.VerdictReasonCode{}
	for _, row := range w.store.rows {
		codes = append(codes, row.Judgement.Code)
	}
	if codes[0] != domain.ReasonInRange || codes[1] != domain.ReasonOutOfRange || codes[2] != domain.ReasonNoRangeForWorld {
		t.Errorf("answers = %v", codes)
	}
	if len(gap.asked) != 1 || len(w.matches.asked) != 2 {
		t.Errorf("gap source asked %d times, %d occurrences recorded (want 1 and 2)", len(gap.asked), len(w.matches.asked))
	}
	if g := w.store.gathers[judgeCVE]; g.State != domain.GatherFound || g.Attempts != 1 {
		t.Errorf("the fetch on record = %+v", g)
	}
}
