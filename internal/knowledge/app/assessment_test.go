package app_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/themis-project/themis/internal/kernel/value"
	"github.com/themis-project/themis/internal/knowledge/app"
	"github.com/themis-project/themis/internal/knowledge/domain"
)

// The assessment contract of EDR-PSIRT-02 D9, app side: every path that records a verdict
// captures the inventory stamp it judged against, takes the release's occurrences before its
// cards, and recomputes — a bounded number of times — when the store discards the assessment.
// What the LOCKS guarantee is the store's regression; here the store is scripted.

// scriptedMatches answers RecordMatch from a script: one entry per call, nil = recorded. It
// keeps every Match it was asked to record, and can change the world before it answers.
type scriptedMatches struct {
	script []error
	asked  []app.Match
	before func(call int)
}

func (s *scriptedMatches) RecordMatch(_ context.Context, m app.Match) (bool, error) {
	call := len(s.asked)
	s.asked = append(s.asked, m)
	if s.before != nil {
		s.before(call)
	}
	if call < len(s.script) && s.script[call] != nil {
		return false, s.script[call]
	}
	return true, nil
}

// stampLedger is the inventory ledger: one stamp, and a record of what was asked of it.
type stampLedger struct {
	stamp      domain.InventoryStamp
	advanced   []string
	advanceErr error
	ofErr      error
	ofCalls    int
}

func (l *stampLedger) AdvanceInventory(_ context.Context, releaseID, evidenceID string, _ time.Time) (domain.InventoryStamp, error) {
	if l.advanceErr != nil {
		return domain.InventoryStamp{}, l.advanceErr
	}
	l.advanced = append(l.advanced, releaseID+"|"+evidenceID)
	l.stamp = domain.InventoryStamp{Version: l.stamp.Version + 1, EvidenceID: evidenceID}
	return l.stamp, nil
}

func (l *stampLedger) InventoryOf(context.Context, string) (domain.InventoryStamp, error) {
	l.ofCalls++
	return l.stamp, l.ofErr
}

// occurrenceScope records the releases whose occurrences were taken, in order.
type occurrenceScope struct {
	locked []string
	err    error
}

func (o *occurrenceScope) LockReleaseOccurrences(_ context.Context, releaseID string) error {
	o.locked = append(o.locked, releaseID)
	return o.err
}

// byIDFails is a repository whose by-id read fails: the reload a discarded assessment needs.
type byIDFails struct {
	*fakeRepo
	err error
}

func (r byIDFails) GetByID(context.Context, domain.FaultlineID) (domain.Faultline, error) {
	return domain.Faultline{}, r.err
}

func oneOpenSSL(t *testing.T) (fakeInventory, fakeDiscovery) {
	t.Helper()
	return fakeInventory{inv: inventoryOf("pkg:deb/debian/openssl@3.0")},
		fakeDiscovery{byPURL: map[string][]app.ProposalFor{
			"pkg:deb/debian/openssl@3.0": {{CVE: cve(t, "CVE-2024-1"), Proposal: vulnFacts(t, "nvd", value.SeverityHigh)}},
		}}
}

// A correlation makes its SBOM the release's inventory, takes the release's occurrences first,
// and stamps every verdict with the inventory it judged against and a closed reason code.
func TestCorrelation_AssessesAgainstTheInventoryItAdvanced(t *testing.T) {
	inv, disc := oneOpenSSL(t)
	matches := &scriptedMatches{}
	ledger := &stampLedger{stamp: domain.InventoryStamp{Version: 4, EvidenceID: "ev-old"}}
	scope := &occurrenceScope{}
	s := correlation(t, inv, disc, matches, newRepo()).WithAssessment(ledger, scope, 0)

	if n, err := s.Correlate(context.Background(), "rel-1", "ev-1"); err != nil || n != 1 {
		t.Fatalf("correlate = %d, %v", n, err)
	}
	if len(scope.locked) != 1 || scope.locked[0] != "rel-1" {
		t.Errorf("occurrences taken = %v, want rel-1 once", scope.locked)
	}
	if len(ledger.advanced) != 1 || ledger.advanced[0] != "rel-1|ev-1" {
		t.Errorf("inventory advanced = %v, want rel-1|ev-1", ledger.advanced)
	}
	m := matches.asked[0]
	if m.Inventory != (domain.InventoryStamp{Version: 5, EvidenceID: "ev-1"}) {
		t.Errorf("verdict stamped with %+v, want the stamp the correlation advanced to", m.Inventory)
	}
	if m.CardVersion != 1 || m.Verdict.Code != domain.ReasonSourceMatched {
		t.Errorf("card version %d code %q, want 1 / source_matched (the feed matched the version)", m.CardVersion, m.Verdict.Code)
	}
}

// A discarded assessment is recomputed against the card as it stands, never committed against
// the one that was read; and the card the verdict was finally judged against is the run's card.
func TestCorrelation_DiscardRecomputesFromTheReloadedCard(t *testing.T) {
	inv, disc := oneOpenSSL(t)
	repo := newRepo()
	matches := &scriptedMatches{script: []error{app.ErrAssessmentStale, app.ErrAssessmentBusy}}
	fold := app.NewFaultlineService(repo, &seqIDs{}, fixedClock{}, domain.NewPrecedence("redhat", "nvd"), domain.NewTrustPolicy(nil))
	matches.before = func(call int) {
		if call == 0 {
			// Another writer teaches the card a fix bound while the first attempt is in flight.
			if _, _, err := fold.FoldProposal(context.Background(), cve(t, "CVE-2024-1"),
				vulnFactsFixedFor(t, "redhat", "openssl", "0:3.1")); err != nil {
				t.Fatal(err)
			}
		}
	}
	s := app.NewCorrelationService(inv, disc, fold, matches, fixedClock{})

	if n, err := s.Correlate(context.Background(), "rel-1", "ev-1"); err != nil || n != 1 {
		t.Fatalf("correlate = %d, %v", n, err)
	}
	if len(matches.asked) != 3 {
		t.Fatalf("attempts = %d, want 3 (stale, busy, recorded)", len(matches.asked))
	}
	if first, last := matches.asked[0], matches.asked[2]; first.CardVersion != 1 || last.CardVersion != 2 || len(last.Fixes) != 1 {
		t.Errorf("first judged at card v%d, last at v%d with %d fixes; want v1, then v2 with the new fix",
			first.CardVersion, last.CardVersion, len(last.Fixes))
	}
}

// The recomputation is bounded by the parameter (scenario S8): after MaxDiscards consecutive
// discards the occurrence is left to the sweep, and the error says why. A fenced-out binary
// does not recompute at all, and a failed reload ends the attempt.
func TestCorrelation_DiscardsAreBoundedAndFencedDoesNotRetry(t *testing.T) {
	ctx := context.Background()
	inv, disc := oneOpenSSL(t)
	for _, bound := range []int{1, 2, 5} {
		always := make([]error, 10)
		for i := range always {
			always[i] = app.ErrAssessmentStale
		}
		matches := &scriptedMatches{script: always}
		s := correlation(t, inv, disc, matches, newRepo()).WithAssessment(nil, nil, bound)
		if _, err := s.Correlate(ctx, "rel-1", "ev-1"); !errors.Is(err, app.ErrAssessmentStale) {
			t.Fatalf("bound %d: err = %v, want the discard after the last attempt", bound, err)
		}
		if len(matches.asked) != bound {
			t.Errorf("bound %d: attempts = %d — the bound must come from the parameter", bound, len(matches.asked))
		}
	}

	fenced := &scriptedMatches{script: []error{app.ErrAssessmentFenced}}
	s := correlation(t, inv, disc, fenced, newRepo())
	if _, err := s.Correlate(ctx, "rel-1", "ev-1"); !errors.Is(err, app.ErrAssessmentFenced) || len(fenced.asked) != 1 {
		t.Errorf("fenced: err %v after %d attempts, want one attempt and no recomputation", err, len(fenced.asked))
	}

	reload := errors.New("db down")
	repo := byIDFails{fakeRepo: newRepo(), err: reload}
	stale := &scriptedMatches{script: []error{app.ErrAssessmentStale}}
	s = correlation(t, inv, disc, stale, repo)
	if _, err := s.Correlate(ctx, "rel-1", "ev-1"); !errors.Is(err, reload) || len(stale.asked) != 1 {
		t.Errorf("failed reload: err %v after %d attempts, want the reload error", err, len(stale.asked))
	}
}

// Opening the assessments can fail three ways, and each ends the unit of work before a card is
// touched. The sibling-driven discovery advances no inventory: it reads the stamp.
func TestCorrelation_BeginAssessmentsFailuresAndDiscovery(t *testing.T) {
	ctx := context.Background()
	inv, disc := oneOpenSSL(t)
	boom := errors.New("busy")

	repo := newRepo()
	s := correlation(t, inv, disc, &scriptedMatches{}, repo).WithAssessment(&stampLedger{}, &occurrenceScope{err: boom}, 3)
	if _, err := s.Correlate(ctx, "rel-1", "ev-1"); !errors.Is(err, boom) || repo.saveCalls != 0 {
		t.Errorf("scope failure: err %v, saves %d; want the error before any card write", err, repo.saveCalls)
	}
	s = correlation(t, inv, disc, &scriptedMatches{}, newRepo()).WithAssessment(&stampLedger{advanceErr: boom}, nil, 3)
	if _, err := s.Correlate(ctx, "rel-1", "ev-1"); !errors.Is(err, boom) {
		t.Errorf("advance failure: err %v", err)
	}

	comp := app.InventoryComponent{PURL: "pkg:deb/debian/openssl@3.0"}
	ledger := &stampLedger{stamp: domain.InventoryStamp{Version: 7, EvidenceID: "ev-7"}}
	matches := &scriptedMatches{}
	s = correlation(t, inv, disc, matches, newRepo()).WithAssessment(ledger, nil, 3)
	if n, err := s.DiscoverComponents(ctx, "rel-1", []app.InventoryComponent{comp}, nil); err != nil || n != 1 {
		t.Fatalf("discover = %d, %v", n, err)
	}
	if len(ledger.advanced) != 0 || matches.asked[0].Inventory.Version != 7 {
		t.Errorf("discovery advanced %v and stamped %+v; want no advance and the stamp on record", ledger.advanced, matches.asked[0].Inventory)
	}
	s = correlation(t, inv, disc, &scriptedMatches{}, newRepo()).WithAssessment(&stampLedger{ofErr: boom}, nil, 3)
	if _, err := s.DiscoverComponents(ctx, "rel-1", []app.InventoryComponent{comp}, nil); !errors.Is(err, boom) {
		t.Errorf("stamp read failure: err %v", err)
	}
}

// A scanner report names components; it is not an inventory. It takes the release's occurrences
// and judges against the stamp on record, moving nothing.
func TestScannerReport_AssessesAgainstTheStampOnRecord(t *testing.T) {
	ctx := context.Background()
	src := fakeScannerSource{props: []app.ScannerProposal{
		{CVE: cve(t, "CVE-2024-1"), Proposal: vulnFacts(t, "scanner", value.SeverityHigh),
			Component: app.InventoryComponent{PURL: "pkg:pypi/foo@1", Name: "foo", Version: "1", Ecosystem: "pypi"}, Origin: "scanner/trivy"},
	}}
	fold := func() *app.FaultlineService {
		return app.NewFaultlineService(newRepo(), &seqIDs{}, fixedClock{}, domain.NewPrecedence("nvd"), domain.NewTrustPolicy(nil))
	}
	ledger := &stampLedger{stamp: domain.InventoryStamp{Version: 2, EvidenceID: "ev-sbom"}}
	scope := &occurrenceScope{}
	matches := &scriptedMatches{script: []error{app.ErrAssessmentStale}}
	svc := app.NewScannerReportService(src, fold(), matches, fixedClock{}).WithAssessment(ledger, scope, 0)
	if n, err := svc.Ingest(ctx, "rel-1", "ev-report"); err != nil || n != 1 {
		t.Fatalf("ingest = %d, %v", n, err)
	}
	if len(scope.locked) != 1 || len(ledger.advanced) != 0 {
		t.Errorf("locked %v, advanced %v; want the occurrences taken and no inventory advance", scope.locked, ledger.advanced)
	}
	if len(matches.asked) != 2 {
		t.Fatalf("attempts = %d, want the discard and the recomputation", len(matches.asked))
	}
	if m := matches.asked[1]; m.Inventory.Version != 2 || m.Verdict.Code != domain.ReasonSourceMatched || m.DetectionOrigin != "scanner/trivy" {
		t.Errorf("recorded %+v / code %q / origin %q", m.Inventory, m.Verdict.Code, m.DetectionOrigin)
	}

	boom := errors.New("busy")
	svc = app.NewScannerReportService(src, fold(), &scriptedMatches{}, fixedClock{}).WithAssessment(nil, &occurrenceScope{err: boom}, 3)
	if _, err := svc.Ingest(ctx, "rel-1", "ev-report"); !errors.Is(err, boom) {
		t.Errorf("scope failure: err %v", err)
	}
	// A scope with no ledger judges against the zero stamp.
	zero := &scriptedMatches{}
	svc = app.NewScannerReportService(src, fold(), zero, fixedClock{}).WithAssessment(nil, &occurrenceScope{}, 3)
	if _, err := svc.Ingest(ctx, "rel-1", "ev-report"); err != nil || zero.asked[0].Inventory != (domain.InventoryStamp{}) {
		t.Errorf("no ledger: err %v, stamp %+v", err, zero.asked[0].Inventory)
	}
	svc = app.NewScannerReportService(src, fold(), &scriptedMatches{}, fixedClock{}).WithAssessment(&stampLedger{ofErr: boom}, nil, 3)
	if _, err := svc.Ingest(ctx, "rel-1", "ev-report"); !errors.Is(err, boom) {
		t.Errorf("stamp read failure: err %v", err)
	}
}

// The sweep judges from the inventory Knowledge holds for the release and stamps the verdict
// with it. A discard drops what was read — the card AND the release's context — so the next
// attempt reads both again; after the bound the row is counted and left for the next sweep.
func TestReverdictSweep_AssessmentContract(t *testing.T) {
	ctx := context.Background()
	repo := newRepo()
	card := seedCard(t, repo, "CVE-2025-47273", "python-setuptools", "0:39.2.0-9.el8_10")
	shadow := app.InventoryComponent{PURL: "pkg:pypi/setuptools@39.2.0", Name: "setuptools", Version: "39.2.0", Ecosystem: "pypi"}
	row := app.StaleOccurrence{ReleaseID: "rel-1", FaultlineID: card.ID(), CVE: "CVE-2025-47273",
		Component: shadow, Current: domain.VerdictOpen, Origin: "scanner/trivy"}
	stale := fakeStale{rows: []app.StaleOccurrence{row}}
	other := &fakeEvidenceLedger{} // the re-discovery ledger: not asked while the inventory ledger is wired
	inv := &countingInventory{inv: app.Inventory{Components: []app.InventoryComponent{shadow}}}

	ledger := &stampLedger{stamp: domain.InventoryStamp{Version: 3, EvidenceID: "ev-3"}}
	matches := &scriptedMatches{script: []error{app.ErrAssessmentStale}}
	svc := app.NewReverdictService(stale, other, fakeRelComps{}, inv, repo, matches, fixedClock{}, 0).WithAssessment(ledger, 0)
	if svc.MaxDiscards() != app.DefaultMaxDiscards {
		t.Errorf("max discards = %d, want the default for a bound below 1", svc.MaxDiscards())
	}
	report, err := svc.SweepBatch(ctx)
	if err != nil || report.Rejudged != 1 || report.Discarded != 0 || report.Changed != 0 {
		t.Fatalf("sweep = %+v, %v; want the row re-judged on the second attempt", report, err)
	}
	if ledger.ofCalls != 2 || inv.calls != 2 || other.calls != 0 {
		t.Errorf("stamp reads %d, inventory reads %d, old-ledger reads %d; want 2, 2, 0 — a discard re-reads its inputs",
			ledger.ofCalls, inv.calls, other.calls)
	}
	if m := matches.asked[1]; m.Inventory.Version != 3 || m.DetectionOrigin != "scanner/trivy" || m.Verdict.Code == "" {
		t.Errorf("recorded stamp %+v origin %q code %q", m.Inventory, m.DetectionOrigin, m.Verdict.Code)
	}

	// The bound: two discards in a row with a bound of two leave the row to the next sweep.
	matches = &scriptedMatches{script: []error{app.ErrAssessmentBusy, app.ErrAssessmentStale, nil}}
	svc = app.NewReverdictService(stale, other, fakeRelComps{}, inv, repo, matches, fixedClock{}, 0).WithAssessment(ledger, 2)
	report, err = svc.SweepBatch(ctx)
	if err != nil || report.Rejudged != 0 || report.Discarded != 1 || len(matches.asked) != 2 {
		t.Errorf("bounded sweep = %+v, %v after %d attempts; want 1 discarded after exactly 2", report, err, len(matches.asked))
	}
	// The old signature still reports the three numbers it always did.
	if rejudged, changed, full, err := svc.Sweep(ctx); err != nil || rejudged != 1 || changed != 0 || full {
		t.Errorf("Sweep = %d/%d/%v/%v", rejudged, changed, full, err)
	}

	// A fenced-out binary stops the sweep and recomputes nothing.
	matches = &scriptedMatches{script: []error{app.ErrAssessmentFenced}}
	svc = app.NewReverdictService(stale, other, fakeRelComps{}, inv, repo, matches, fixedClock{}, 0).WithAssessment(ledger, 3)
	if _, err = svc.SweepBatch(ctx); !errors.Is(err, app.ErrAssessmentFenced) || len(matches.asked) != 1 {
		t.Errorf("fenced sweep: err %v after %d attempts", err, len(matches.asked))
	}

	// A stamp that cannot be read skips the release's rows, like an unreadable inventory.
	matches = &scriptedMatches{}
	svc = app.NewReverdictService(stale, other, fakeRelComps{}, inv, repo, matches, fixedClock{}, 0).
		WithAssessment(&stampLedger{ofErr: errors.New("db")}, 3)
	if report, err = svc.SweepBatch(ctx); err != nil || report.Rejudged != 0 || len(matches.asked) != 0 {
		t.Errorf("unreadable stamp: %+v, %v, %d attempts; want the row left stale", report, err, len(matches.asked))
	}

	// A release with no SBOM inventory (the zero stamp) falls back to its recorded components.
	matches = &scriptedMatches{}
	svc = app.NewReverdictService(stale, other, fakeRelComps{comps: map[string][]app.InventoryComponent{"rel-1": {shadow}}},
		inv, repo, matches, fixedClock{}, 0).WithAssessment(&stampLedger{}, 3)
	before := inv.calls
	if report, err = svc.SweepBatch(ctx); err != nil || report.Rejudged != 1 || inv.calls != before ||
		matches.asked[0].Inventory != (domain.InventoryStamp{}) {
		t.Errorf("zero stamp: %+v, %v, inventory reads +%d", report, err, inv.calls-before)
	}

	// A card that cannot be re-read after a discard is a store fault and surfaces.
	matches = &scriptedMatches{script: []error{app.ErrAssessmentStale}}
	failing := &flakyCards{fakeRepo: repo, failFrom: 2, err: errors.New("db down")}
	svc = app.NewReverdictService(stale, other, fakeRelComps{}, inv, failing, matches, fixedClock{}, 0).WithAssessment(ledger, 3)
	if _, err = svc.SweepBatch(ctx); err == nil || err.Error() != "db down" {
		t.Errorf("card reload failure: err %v", err)
	}
}

// flakyCards reads cards until its failFrom-th by-id read, then fails.
type flakyCards struct {
	*fakeRepo
	reads    int
	failFrom int
	err      error
}

func (f *flakyCards) GetByID(ctx context.Context, id domain.FaultlineID) (domain.Faultline, error) {
	f.reads++
	if f.reads >= f.failFrom {
		return domain.Faultline{}, f.err
	}
	return f.fakeRepo.GetByID(ctx, id)
}

// memFence is the fence row and its audit, in memory, with the store's contract: a refused
// change writes nothing.
type memFence struct {
	rec      app.FenceRecord
	seeded   bool
	audit    []app.FenceAuditEntry
	err      error
	auditErr error
}

func (m *memFence) EnsureFence(_ context.Context, implemented int, at time.Time) (app.FenceRecord, domain.FenceAction, error) {
	if m.err != nil {
		return app.FenceRecord{}, "", m.err
	}
	if !m.seeded {
		m.seeded, m.rec = true, app.FenceRecord{Fence: domain.Fence{Generation: implemented}, AdvancedAt: at}
	}
	action := m.rec.StartupAction(implemented)
	if action == domain.FenceAdvance {
		m.rec.Generation, m.rec.AdvancedAt = implemented, at
	}
	return m.rec, action, nil
}

func (m *memFence) FenceState(context.Context) (app.FenceRecord, bool, error) {
	return m.rec, m.seeded, m.err
}

func (m *memFence) FenceAudit(context.Context, int) ([]app.FenceAuditEntry, error) {
	return m.audit, m.auditErr
}

func (m *memFence) change(c domain.FenceChange, at time.Time, action string,
	decide func(domain.Fence, domain.FenceChange) (domain.Fence, domain.FenceChange, error)) (app.FenceRecord, error) {
	if m.err != nil {
		return app.FenceRecord{}, m.err
	}
	next, c, err := decide(m.rec.Fence, c)
	if err != nil {
		return app.FenceRecord{}, err
	}
	m.audit = append([]app.FenceAuditEntry{{ID: int64(len(m.audit) + 1), Action: action,
		FromGeneration: m.rec.Generation, ToGeneration: next.Generation, Pinned: next.Pinned,
		ActorID: c.ActorID, Reason: c.Reason, At: at}}, m.audit...)
	m.rec = app.FenceRecord{Fence: next, AdvancedAt: at}
	if next.Pinned {
		m.rec.PinnedBy, m.rec.PinnedAt, m.rec.PinnedReason = c.ActorID, at, c.Reason
	}
	return m.rec, nil
}

func (m *memFence) LowerFence(_ context.Context, c domain.FenceChange, at time.Time) (app.FenceRecord, error) {
	return m.change(c, at, app.FenceLowered, domain.Fence.Lower)
}

func (m *memFence) UnpinFence(_ context.Context, c domain.FenceChange, at time.Time) (app.FenceRecord, error) {
	return m.change(c, at, app.FenceUnpinned, domain.Fence.Unpin)
}

// The fence service: what a starting process may do, and the two deliberate changes.
func TestFenceService_StartupDecidesWhetherTheProcessAssesses(t *testing.T) {
	ctx := context.Background()
	store := &memFence{}

	older := app.NewFenceService(store, fixedClock{}, 11)
	if older.Assesses() {
		t.Error("nothing assesses before Startup has run")
	}
	if st, err := older.Status(ctx); err != nil || st.Seeded || st.Startup != "" || st.Assesses || st.Implemented != 11 {
		t.Errorf("status before any start = %+v, %v", st, err)
	}
	st, err := older.Startup(ctx)
	if err != nil || st.Startup != domain.FenceAssess || !st.Assesses || !st.Seeded || st.Fence.Generation != 11 {
		t.Fatalf("the first process seeds and assesses: %+v, %v", st, err)
	}

	newer := app.NewFenceService(store, fixedClock{}, 12)
	if st, err = newer.Startup(ctx); err != nil || st.Startup != domain.FenceAdvance || !newer.Assesses() || st.Fence.Generation != 12 {
		t.Fatalf("a newer binary advances and assesses: %+v, %v", st, err)
	}
	// The older binary restarts below the fence (scenario S6): it starts, and does not assess.
	restarted := app.NewFenceService(store, fixedClock{}, 11)
	if st, err = restarted.Startup(ctx); err != nil || st.Startup != domain.FenceRefuse || restarted.Assesses() || st.Assesses {
		t.Fatalf("a binary below the fence refuses: %+v, %v", st, err)
	}
	// The decision is not revisited while the process lives.
	if !older.Assesses() {
		t.Error("a decision taken at startup stands until the process restarts")
	}

	boom := errors.New("db down")
	if _, err = app.NewFenceService(&memFence{err: boom}, fixedClock{}, 12).Startup(ctx); !errors.Is(err, boom) {
		t.Errorf("startup failure: %v", err)
	}
	if _, err = app.NewFenceService(&memFence{err: boom}, fixedClock{}, 12).Status(ctx); !errors.Is(err, boom) {
		t.Errorf("status failure: %v", err)
	}
	if _, err = app.NewFenceService(&memFence{auditErr: boom}, fixedClock{}, 12).Status(ctx); !errors.Is(err, boom) {
		t.Errorf("audit failure: %v", err)
	}
}

func TestFenceService_LowerAndUnpin(t *testing.T) {
	ctx := context.Background()
	store := &memFence{}
	svc := app.NewFenceService(store, fixedClock{}, 12)
	if _, err := svc.Startup(ctx); err != nil {
		t.Fatal(err)
	}

	st, err := svc.Lower(ctx, 12, 11, "generation 12 clears too much", "key:k-admin")
	if err != nil || st.Fence.Generation != 11 || !st.Fence.Pinned || st.Fence.PinnedBy != "key:k-admin" ||
		len(st.Audit) != 1 || st.Audit[0].Action != app.FenceLowered || st.Audit[0].FromGeneration != 12 || st.Audit[0].ToGeneration != 11 {
		t.Fatalf("lower = %+v, %v", st, err)
	}
	// The process that lowered it keeps the decision it took at startup; the pin binds the
	// commit path and the next start.
	if st.Startup != domain.FenceAdvance && st.Startup != domain.FenceAssess {
		t.Errorf("startup decision after a lowering = %q", st.Startup)
	}
	if _, err = svc.Lower(ctx, 12, 10, "stale command", "key:k-admin"); !errors.Is(err, domain.ErrFenceExpectation) {
		t.Errorf("a lowering against a fence that moved: %v", err)
	}
	if _, err = svc.Unpin(ctx, 11, "", "key:k-admin"); !errors.Is(err, domain.ErrFenceInvalid) {
		t.Errorf("an unpin without a reason: %v", err)
	}
	if len(store.audit) != 1 {
		t.Errorf("audit rows after two refusals = %d, want still 1", len(store.audit))
	}

	st, err = svc.Unpin(ctx, 11, "fixed in 13", "key:k-admin")
	if err != nil || st.Fence.Generation != 11 || st.Fence.Pinned || len(st.Audit) != 2 || st.Audit[0].Action != app.FenceUnpinned {
		t.Fatalf("unpin = %+v, %v", st, err)
	}

	// The change is committed even when the audit cannot be read back afterwards.
	store.auditErr = errors.New("db down")
	if st, err = svc.Lower(ctx, 11, 11, "hold it here", "key:k-admin"); err != nil || !st.Fence.Pinned || st.Audit != nil {
		t.Errorf("a committed change must not become an error: %+v, %v", st, err)
	}
}
