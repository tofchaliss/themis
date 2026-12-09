package app_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/themis-project/themis/internal/governance/app"
	"github.com/themis-project/themis/internal/governance/domain"
	"github.com/themis-project/themis/internal/kernel/value"
)

// --- fakes ---------------------------------------------------------------------------

type fakeRepo struct {
	lastBand    string
	setBandErr  error
	lastFixes   []app.FixedVersion
	lastSignals domain.ExploitSignals
	lastVerdict domain.MatchedComponent
	retired     map[string]string
	restored    map[string]bool
	byID        map[domain.FindingID]domain.Finding
	order       []domain.FindingID
	saveCalls   int
	conflictFor int // return ErrConcurrent while saveCalls <= conflictFor
	getByIDErr  error
	getByKeyErr error
	// releaseScope is what ReleaseScope returns — the WIDE evidence a Finding's own components
	// could not supply (EDR-VEX-02 D12). Zero value means the release does not resolve, which is
	// the pre-D12 behaviour, so every existing test is unaffected by the new port method.
	releaseScope    value.ProductScope
	releaseScopeErr error
	releaseScopeFor string // records the release id asked about, to assert it is not guessed
	byFaultlineErr  error
	// byFaultlineCalls + byFaultlineErrOnCall fail a SPECIFIC call. ReactToEnrichment now walks
	// the Faultline's Findings up to four times (disposition watch, re-prioritize, applicability,
	// version-range), and a blanket error only ever exercises the first — the later three became
	// unreachable the moment the watcher was added in front of them.
	byFaultlineCalls     int
	byFaultlineErrOnCall int
	saveErr              error
	lastNotes            []app.OutboxNote
	baseScores           map[string]int
	setScoreErr          error
	setSignalsErr        error
	// getByIDCalls + onGetByID let a test change what a SECOND read sees, so a re-check inside a
	// transaction can be exercised — the disposition watcher reads, decides, then re-reads under
	// the write, and that gap is where a Position can be revised beneath it.
	getByIDCalls int
	onGetByID    func(n int, f domain.Finding) domain.Finding
}

func (r *fakeRepo) SetBaseScore(_ context.Context, fl string, score int) error {
	if r.setScoreErr != nil {
		return r.setScoreErr
	}
	if r.baseScores == nil {
		r.baseScores = map[string]int{}
	}
	r.baseScores[fl] = score
	return nil
}

// SetComponentVerdict mirrors the real store: it applies the verdict to the matching
// component row of the (Release, Faultline) Finding; a missing Finding or row is a no-op
// (EDR-VERDICT-01 D5).
func (r *fakeRepo) SetComponentVerdict(_ context.Context, releaseID, faultlineID string, comp domain.MatchedComponent) error {
	r.lastVerdict = comp
	for id, f := range r.byID {
		if f.ReleaseID() != releaseID || f.FaultlineID() != faultlineID {
			continue
		}
		comps := f.Components()
		for i := range comps {
			if comps[i].PURL == comp.PURL {
				comps[i].VerdictState, comps[i].VerdictGrade, comps[i].VerdictReason =
					comp.VerdictState, comp.VerdictGrade, comp.VerdictReason
			}
		}
		r.byID[id] = rebuilt(f, comps, f.Signals())
	}
	return nil
}

// rebuilt re-creates a stored Finding with new denormalized read data, carrying everything the
// write model owns that persistence would keep (commissions, the RF-2 re-surfacing mark).
func rebuilt(f domain.Finding, comps []domain.MatchedComponent, sig domain.ExploitSignals) domain.Finding {
	c := domain.ReconstituteFinding(f.ID(), f.ReleaseID(), f.FaultlineID(), f.CVE(),
		comps, f.Stage(), f.Proposals(), f.Positions(), f.Version(), sig)
	domain.ReconstituteCommissions(&c, f.Commissions())
	if since, reason, ok := f.DispositionStale(); ok {
		domain.RestoreDispositionStale(&c, since, reason)
	}
	return c
}

// retired records the components withdrawn from the active projection (KN-SCAN-4(b)).
func (r *fakeRepo) RetireComponent(_ context.Context, releaseID, faultlineID, purl, reason string, _ time.Time) error {
	if r.retired == nil {
		r.retired = map[string]string{}
	}
	r.retired[releaseID+"|"+faultlineID+"|"+purl] = reason
	return nil
}

// restored records the components returned to the active projection (EDR-EVIDENCE-01 D10).
func (r *fakeRepo) RestoreComponent(_ context.Context, releaseID, faultlineID, purl string) error {
	if r.restored == nil {
		r.restored = map[string]bool{}
	}
	r.restored[releaseID+"|"+faultlineID+"|"+purl] = true
	return nil
}

// SetSignals mirrors the real store: it APPLIES the picture to every Finding on the Faultline, so
// a Position established afterwards snapshots it. A fake that only recorded the call would let the
// disposition watcher pass its tests while never seeing a premise at all.
func (r *fakeRepo) SetSignals(_ context.Context, faultlineID string, sig domain.ExploitSignals) error {
	if r.setSignalsErr != nil {
		return r.setSignalsErr
	}
	r.lastSignals = sig
	for id, f := range r.byID {
		if f.FaultlineID() != faultlineID {
			continue
		}
		r.byID[id] = rebuilt(f, f.Components(), sig)
	}
	return nil
}

func (r *fakeRepo) SetBandAndFixes(_ context.Context, findingID, band string, fixes []app.FixedVersion) error {
	if r.setBandErr != nil {
		return r.setBandErr
	}
	r.lastBand = band
	r.lastFixes = fixes
	return nil
}

func newRepo() *fakeRepo { return &fakeRepo{byID: map[domain.FindingID]domain.Finding{}} }

func (r *fakeRepo) seed(f domain.Finding) {
	if _, ok := r.byID[f.ID()]; !ok {
		r.order = append(r.order, f.ID())
	}
	r.byID[f.ID()] = f
}

func (r *fakeRepo) GetByKey(_ context.Context, rel, fl string) (domain.Finding, bool, error) {
	if r.getByKeyErr != nil {
		return domain.Finding{}, false, r.getByKeyErr
	}
	for _, id := range r.order {
		if f := r.byID[id]; f.ReleaseID() == rel && f.FaultlineID() == fl {
			return clone(f), true, nil
		}
	}
	return domain.Finding{}, false, nil
}

func (r *fakeRepo) GetByID(_ context.Context, id domain.FindingID) (domain.Finding, error) {
	r.getByIDCalls++
	if r.getByIDErr != nil {
		return domain.Finding{}, r.getByIDErr
	}
	f, ok := r.byID[id]
	if !ok {
		return domain.Finding{}, errors.New("not found")
	}
	if r.onGetByID != nil {
		f = r.onGetByID(r.getByIDCalls, f)
	}
	// clone, ALWAYS: a returned aggregate must never alias the stored one, or a caller's in-flight
	// mutation leaks back into the repo and optimistic-concurrency tests stop meaning anything.
	return clone(f), nil
}

// clone reconstitutes an independent Finding so a returned aggregate never aliases the
// stored one — faithful to the real store, which rebuilds fresh objects on every load.
func clone(f domain.Finding) domain.Finding {
	c := domain.ReconstituteFinding(f.ID(), f.ReleaseID(), f.FaultlineID(), f.CVE(),
		f.Components(), f.Stage(), f.Proposals(), f.Positions(), f.Version())
	domain.ReconstituteCommissions(&c, f.Commissions())
	if since, reason, ok := f.DispositionStale(); ok {
		domain.RestoreDispositionStale(&c, since, reason)
	}
	return c
}

func (r *fakeRepo) FindingsByFaultline(_ context.Context, fl string) ([]domain.FindingID, error) {
	r.byFaultlineCalls++
	if r.byFaultlineErrOnCall != 0 && r.byFaultlineCalls == r.byFaultlineErrOnCall {
		return nil, errors.New("db down")
	}
	if r.byFaultlineErr != nil {
		return nil, r.byFaultlineErr
	}
	var out []domain.FindingID
	for _, id := range r.order {
		if r.byID[id].FaultlineID() == fl {
			out = append(out, id)
		}
	}
	return out, nil
}

func (r *fakeRepo) Save(_ context.Context, f domain.Finding, _ bool, _ int, notes []app.OutboxNote) error {
	r.saveCalls++
	if r.saveErr != nil {
		return r.saveErr
	}
	if r.saveCalls <= r.conflictFor {
		return app.ErrConcurrent
	}
	r.seed(f)
	r.lastNotes = notes
	return nil
}

type seqIDs struct{ n int }

func (g *seqIDs) NewID() string { g.n++; return fmt.Sprintf("id-%d", g.n) }

type emptyIDs struct{}

func (emptyIDs) NewID() string { return "" }

type fixedClock struct{}

func (fixedClock) Now() time.Time { return time.Unix(1_700_000_000, 0).UTC() }

type zeroClock struct{}

func (zeroClock) Now() time.Time { return time.Time{} }

func writeSvc(r app.Repository, pol ...domain.PolicyRule) *app.FindingService {
	return app.NewFindingService(r, &seqIDs{}, fixedClock{}, pol...)
}

var (
	human = domain.Actor{Kind: domain.ActorHuman, ID: "alice"}
	ai    = domain.Actor{Kind: domain.ActorAI, ID: "analyst"}
)

func comp(purl string) domain.MatchedComponent { return domain.MatchedComponent{PURL: purl} }

func identified(t *testing.T, id, rel, fl, cve string) domain.Finding {
	t.Helper()
	f, err := domain.NewFinding(domain.FindingID(id), rel, fl, cve)
	if err != nil {
		t.Fatalf("NewFinding: %v", err)
	}
	return f
}

func noteTypes(notes []app.OutboxNote) []string {
	out := make([]string, len(notes))
	for i, n := range notes {
		out[i] = n.EventType
	}
	return out
}

func eq(a, b []string) bool {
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

// --- OpenOrUpdateFinding (D5) --------------------------------------------------------

func TestOpenOrUpdateFinding_Create(t *testing.T) {
	repo := newRepo()
	id, err := writeSvc(repo).OpenOrUpdateFinding(context.Background(), app.OpenFindingInput{ReleaseID: "rel-1", FaultlineID: "fl-1", CVE: "CVE-2024-1", BaseScore: 0, Components: []domain.MatchedComponent{comp("pkg:a")}})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if id == "" {
		t.Fatal("empty finding id")
	}
	if got := noteTypes(repo.lastNotes); !eq(got, []string{app.EventFindingOpened}) {
		t.Errorf("notes = %v, want [finding_opened]", got)
	}
	if got := repo.byID[id]; len(got.Components()) != 1 || got.Stage() != domain.StageIdentified {
		t.Errorf("finding = %+v", got)
	}
}

func TestOpenOrUpdateFinding_AbsorbAndIdempotent(t *testing.T) {
	repo := newRepo()
	s := writeSvc(repo)
	ctx := context.Background()
	id, _ := s.OpenOrUpdateFinding(ctx, app.OpenFindingInput{ReleaseID: "rel-1", FaultlineID: "fl-1", CVE: "CVE-2024-1", BaseScore: 0, Components: []domain.MatchedComponent{comp("pkg:a")}})
	createSaves := repo.saveCalls

	// A new component on the same (release,faultline) is absorbed (no FindingOpened note).
	if _, err := s.OpenOrUpdateFinding(ctx, app.OpenFindingInput{ReleaseID: "rel-1", FaultlineID: "fl-1", CVE: "CVE-2024-1", BaseScore: 0, Components: []domain.MatchedComponent{comp("pkg:b")}}); err != nil {
		t.Fatal(err)
	}
	if repo.saveCalls != createSaves+1 {
		t.Errorf("expected one more save, got %d", repo.saveCalls)
	}
	if len(noteTypes(repo.lastNotes)) != 0 {
		t.Errorf("absorb must emit no event, got %v", noteTypes(repo.lastNotes))
	}
	if len(repo.byID[id].Components()) != 2 {
		t.Errorf("components = %d, want 2", len(repo.byID[id].Components()))
	}

	// Re-delivery of an already-present component performs no write (idempotent).
	saves := repo.saveCalls
	if _, err := s.OpenOrUpdateFinding(ctx, app.OpenFindingInput{ReleaseID: "rel-1", FaultlineID: "fl-1", CVE: "CVE-2024-1", BaseScore: 0, Components: []domain.MatchedComponent{comp("pkg:a")}}); err != nil {
		t.Fatal(err)
	}
	if repo.saveCalls != saves {
		t.Error("idempotent re-delivery must not write")
	}
}

func TestOpenOrUpdateFinding_Errors(t *testing.T) {
	ctx := context.Background()
	comps := []domain.MatchedComponent{comp("pkg:a")}

	if _, err := writeSvc(newRepo()).OpenOrUpdateFinding(ctx, app.OpenFindingInput{ReleaseID: "", FaultlineID: "fl-1", CVE: "CVE-1", BaseScore: 0, Components: comps}); !errors.Is(err, app.ErrInvalidMatch) {
		t.Errorf("empty release err = %v, want ErrInvalidMatch", err)
	}
	if _, err := writeSvc(newRepo()).OpenOrUpdateFinding(ctx, app.OpenFindingInput{ReleaseID: "rel-1", FaultlineID: " ", CVE: "CVE-1", BaseScore: 0, Components: comps}); !errors.Is(err, app.ErrInvalidMatch) {
		t.Errorf("blank faultline err = %v", err)
	}
	// Empty id from the generator → NewFinding fails.
	if _, err := app.NewFindingService(newRepo(), emptyIDs{}, fixedClock{}).OpenOrUpdateFinding(ctx, app.OpenFindingInput{ReleaseID: "rel-1", FaultlineID: "fl-1", CVE: "CVE-1", BaseScore: 0, Components: comps}); err == nil {
		t.Error("empty id: expected NewFinding error")
	}
	// Invalid component (empty PURL) on the create path.
	if _, err := writeSvc(newRepo()).OpenOrUpdateFinding(ctx, app.OpenFindingInput{ReleaseID: "rel-1", FaultlineID: "fl-1", CVE: "CVE-1", BaseScore: 0, Components: []domain.MatchedComponent{{Name: "x"}}}); err == nil {
		t.Error("empty PURL: expected error")
	}
	// GetByKey error.
	ge := newRepo()
	ge.getByKeyErr = errors.New("db down")
	if _, err := writeSvc(ge).OpenOrUpdateFinding(ctx, app.OpenFindingInput{ReleaseID: "rel-1", FaultlineID: "fl-1", CVE: "CVE-1", BaseScore: 0, Components: comps}); err == nil {
		t.Error("get error: expected error")
	}
	// Non-concurrent save error.
	se := newRepo()
	se.saveErr = errors.New("write failed")
	if _, err := writeSvc(se).OpenOrUpdateFinding(ctx, app.OpenFindingInput{ReleaseID: "rel-1", FaultlineID: "fl-1", CVE: "CVE-1", BaseScore: 0, Components: comps}); err == nil {
		t.Error("save error: expected error")
	}
}

func TestOpenOrUpdateFinding_ConcurrencyRetry(t *testing.T) {
	repo := newRepo()
	repo.conflictFor = 2 // first two saves conflict, third wins
	id, err := writeSvc(repo).OpenOrUpdateFinding(context.Background(), app.OpenFindingInput{ReleaseID: "rel-1", FaultlineID: "fl-1", CVE: "CVE-1", BaseScore: 0, Components: []domain.MatchedComponent{comp("pkg:a")}})
	if err != nil || id == "" || repo.saveCalls != 3 {
		t.Errorf("expected convergence after 3 saves: id=%q saves=%d err=%v", id, repo.saveCalls, err)
	}
	// Exhausted retries → ErrConcurrent.
	ce := newRepo()
	ce.conflictFor = 99
	if _, err := writeSvc(ce).OpenOrUpdateFinding(context.Background(), app.OpenFindingInput{ReleaseID: "rel-1", FaultlineID: "fl-1", CVE: "CVE-1", BaseScore: 0, Components: []domain.MatchedComponent{comp("pkg:a")}}); !errors.Is(err, app.ErrConcurrent) {
		t.Errorf("exhausted err = %v, want ErrConcurrent", err)
	}
}

func TestOpenOrUpdateFinding_StampsBaseScore(t *testing.T) {
	// A scored match stamps base_score at finding-open so a Finding on an already-enriched card
	// is not stranded at 0 (BUG-3).
	repo := newRepo()
	if _, err := writeSvc(repo).OpenOrUpdateFinding(context.Background(), app.OpenFindingInput{ReleaseID: "rel-1", FaultlineID: "fl-1", CVE: "CVE-1", BaseScore: 90, Components: []domain.MatchedComponent{comp("pkg:a")}}); err != nil {
		t.Fatalf("open: %v", err)
	}
	if repo.baseScores["fl-1"] != 90 {
		t.Errorf("base score at open = %d, want 90", repo.baseScores["fl-1"])
	}
	// A pre-enrichment match (score 0) must NOT stamp — it would zero a live score.
	repo0 := newRepo()
	if _, err := writeSvc(repo0).OpenOrUpdateFinding(context.Background(), app.OpenFindingInput{ReleaseID: "rel-2", FaultlineID: "fl-2", CVE: "CVE-2", BaseScore: 0, Components: []domain.MatchedComponent{comp("pkg:b")}}); err != nil {
		t.Fatalf("open: %v", err)
	}
	if _, set := repo0.baseScores["fl-2"]; set {
		t.Error("score 0 must not stamp base_score (would zero a live score)")
	}
	// A SetBaseScore failure propagates out of OpenOrUpdateFinding.
	se := newRepo()
	se.setScoreErr = errors.New("boom")
	if _, err := writeSvc(se).OpenOrUpdateFinding(context.Background(), app.OpenFindingInput{ReleaseID: "rel-3", FaultlineID: "fl-3", CVE: "CVE-3", BaseScore: 90, Components: []domain.MatchedComponent{comp("pkg:c")}}); err == nil {
		t.Error("SetBaseScore error must propagate")
	}
}

func TestOpenOrUpdateFinding_StampsBandAndFixesAtOpen(t *testing.T) {
	// BUG-3b — the same defect as BUG-3, one field later. DASH-2 delivered the band and the fix
	// list on FaultlineEnriched ALONE, and that handler stamps only Findings that already exist.
	// So a Finding opened AFTER its card's last enrichment got neither, and "the next enrichment
	// will fix it" is not a fallback that holds: enrichment is relevance-bounded, and
	// KN-PROPOSAL-BLOAT-1 drops a source's verbatim restatement, so a card nothing new is said
	// about emits no further event at all.
	//
	// Observed on a clean estate: of 120 Findings, exactly one CVE that no later feed touched
	// (enriched at bus seq 12, its Finding opened at seq 205) had a band on its card and a blank
	// band on its Finding — permanently.
	repo := newRepo()
	_, err := writeSvc(repo).OpenOrUpdateFinding(context.Background(), app.OpenFindingInput{
		ReleaseID: "rel-1", FaultlineID: "fl-1", CVE: "CVE-1", BaseScore: 70, Band: "high",
		Fixes: []app.FixedVersion{
			{Package: "PyYAML", Version: "5.4.1"},
			{Package: "openssl", Version: "3.0.7"}, // another package on the same card
		},
		Components: []domain.MatchedComponent{{PURL: "pkg:rpm/python3-pyyaml@3.12", Name: "python3-pyyaml", Source: "PyYAML"}},
	})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if repo.lastBand != "high" {
		t.Errorf("band at open = %q, want %q", repo.lastBand, "high")
	}
	// Selected, not the card's union (AI-GROUND-1): handing this Finding the openssl fix is what
	// produced a recommendation citing another package's version.
	if len(repo.lastFixes) != 1 || repo.lastFixes[0].Package != "PyYAML" {
		t.Errorf("fixes at open = %+v, want only the PyYAML one", repo.lastFixes)
	}

	// A match on a card with neither must not write — an empty band would erase a live one.
	bare := newRepo()
	if _, err := writeSvc(bare).OpenOrUpdateFinding(context.Background(), app.OpenFindingInput{
		ReleaseID: "rel-2", FaultlineID: "fl-2", CVE: "CVE-2",
		Components: []domain.MatchedComponent{comp("pkg:b")},
	}); err != nil {
		t.Fatalf("open: %v", err)
	}
	if bare.lastBand != "" || bare.lastFixes != nil {
		t.Errorf("an unenriched card must not stamp: band=%q fixes=%+v", bare.lastBand, bare.lastFixes)
	}

	// A SetBandAndFixes failure propagates rather than silently leaving the Finding blank.
	se := newRepo()
	se.setBandErr = errors.New("boom")
	if _, err := writeSvc(se).OpenOrUpdateFinding(context.Background(), app.OpenFindingInput{
		ReleaseID: "rel-3", FaultlineID: "fl-3", CVE: "CVE-3", Band: "critical",
		Components: []domain.MatchedComponent{comp("pkg:c")},
	}); err == nil {
		t.Error("SetBandAndFixes error must propagate")
	}
}

// --- ReactToEnrichment (D6) ----------------------------------------------------------

func TestReactToEnrichment_PersistsBaseScore(t *testing.T) {
	ctx := context.Background()

	// A non-escalating enrichment (no KEV / high severity) raises no proposal, but must still
	// materialize the CVE-intrinsic base score onto the Faultline's Findings (C6).
	repo := newRepo()
	repo.seed(identified(t, "fnd-1", "rel-1", "fl-1", "CVE-2024-1"))
	if err := writeSvc(repo).ReactToEnrichment(ctx, app.EnrichmentSignal{FaultlineID: "fl-1", Score: 87}); err != nil {
		t.Fatalf("react: %v", err)
	}
	if repo.baseScores["fl-1"] != 87 {
		t.Errorf("base score = %d, want 87", repo.baseScores["fl-1"])
	}

	// A superseded (withdrawn) Faultline carries no score → the update is skipped.
	repo2 := newRepo()
	repo2.seed(identified(t, "fnd-2", "rel-1", "fl-2", "CVE-2024-2"))
	if err := writeSvc(repo2).ReactToEnrichment(ctx, app.EnrichmentSignal{FaultlineID: "fl-2", Withdrawn: true}); err != nil {
		t.Fatalf("withdrawn react: %v", err)
	}
	if _, set := repo2.baseScores["fl-2"]; set {
		t.Error("a withdrawn Faultline must not set a base score")
	}

	// A store failure on the score update propagates.
	repo3 := newRepo()
	repo3.seed(identified(t, "fnd-3", "rel-1", "fl-3", "CVE-2024-3"))
	repo3.setScoreErr = errors.New("boom")
	if err := writeSvc(repo3).ReactToEnrichment(ctx, app.EnrichmentSignal{FaultlineID: "fl-3", Score: 50}); err == nil {
		t.Error("SetBaseScore error must propagate")
	}
}

func TestReactToEnrichment_RaisesProposalNoAutoDecide(t *testing.T) {
	repo := newRepo()
	repo.seed(identified(t, "fnd-1", "rel-1", "fl-1", "CVE-2024-1"))
	s := writeSvc(repo) // no policies → never auto-accept

	if err := s.ReactToEnrichment(context.Background(), app.EnrichmentSignal{FaultlineID: "fl-1", KEV: true}); err != nil {
		t.Fatalf("react: %v", err)
	}
	if got := noteTypes(repo.lastNotes); !eq(got, []string{app.EventProposalRaised}) {
		t.Errorf("notes = %v, want [proposal_raised]", got)
	}
	f := repo.byID["fnd-1"]
	if f.Stage() != domain.StageUnderInvestigation {
		t.Errorf("stage = %q, want under_investigation (flagged for review)", f.Stage())
	}
	if _, ok := f.CurrentPosition(); ok {
		t.Error("enrichment must never auto-establish a Position")
	}
	// The raised proposal proposes Affected (KEV → re-prioritize) by a system proposer.
	p := f.Proposals()[0]
	if p.Stance() != domain.StanceAffected || p.Proposer().Kind != domain.ActorSystem {
		t.Errorf("proposal = %+v", p)
	}
}

func TestReactToEnrichment_Idempotent(t *testing.T) {
	repo := newRepo()
	repo.seed(identified(t, "fnd-1", "rel-1", "fl-1", "CVE-2024-1"))
	s := writeSvc(repo)
	ctx := context.Background()
	sig := app.EnrichmentSignal{FaultlineID: "fl-1", HighSeverity: true}

	if err := s.ReactToEnrichment(ctx, sig); err != nil {
		t.Fatal(err)
	}
	saves := repo.saveCalls
	// Re-delivery of the same signal raises no duplicate proposal and performs no write.
	if err := s.ReactToEnrichment(ctx, sig); err != nil {
		t.Fatal(err)
	}
	if repo.saveCalls != saves {
		t.Errorf("re-delivery wrote (%d → %d); want idempotent", saves, repo.saveCalls)
	}
	if n := len(repo.byID["fnd-1"].Proposals()); n != 1 {
		t.Errorf("proposals = %d, want 1", n)
	}
}

func TestReactToEnrichment_PolicyAutoAccept(t *testing.T) {
	repo := newRepo()
	repo.seed(identified(t, "fnd-1", "rel-1", "fl-1", "CVE-2024-1"))
	policy := domain.NewPolicyRule("auto-not-affected", domain.StanceNotAffected)
	s := writeSvc(repo, policy)

	// Withdrawn → system proposes Not-Affected → policy auto-accepts → Position established.
	if err := s.ReactToEnrichment(context.Background(), app.EnrichmentSignal{FaultlineID: "fl-1", Withdrawn: true}); err != nil {
		t.Fatalf("react: %v", err)
	}
	want := []string{app.EventProposalRaised, app.EventProposalAccepted, app.EventPositionEstablished}
	if got := noteTypes(repo.lastNotes); !eq(got, want) {
		t.Errorf("notes = %v, want %v", got, want)
	}
	f := repo.byID["fnd-1"]
	pos, ok := f.CurrentPosition()
	if !ok || pos.Stance() != domain.StanceNotAffected || pos.Actor().Kind != domain.ActorPolicy {
		t.Errorf("auto-accepted position = %+v ok=%v", pos, ok)
	}
	if f.Stage() != domain.StagePositionEstablished {
		t.Errorf("stage = %q", f.Stage())
	}
}

func TestReactToEnrichment_NoDecisionImpactAndErrors(t *testing.T) {
	repo := newRepo()
	repo.seed(identified(t, "fnd-1", "rel-1", "fl-1", "CVE-2024-1"))
	s := writeSvc(repo)

	// Minor change (no KEV/high-sev/withdrawn) → advisory only, no proposal, no write.
	if err := s.ReactToEnrichment(context.Background(), app.EnrichmentSignal{FaultlineID: "fl-1"}); err != nil {
		t.Fatal(err)
	}
	if repo.saveCalls != 0 {
		t.Error("no-decision-impact enrichment must not write")
	}

	// FindingsByFaultline error propagates.
	fe := newRepo()
	fe.byFaultlineErr = errors.New("db down")
	if err := writeSvc(fe).ReactToEnrichment(context.Background(), app.EnrichmentSignal{FaultlineID: "fl-1", KEV: true}); err == nil {
		t.Error("byFaultline error: expected error")
	}
}

// --- RaiseProposal / Accept / Reject (D4/D11) ---------------------------------------

func TestRaiseProposal_Human(t *testing.T) {
	repo := newRepo()
	repo.seed(identified(t, "fnd-1", "rel-1", "fl-1", "CVE-2024-1"))
	s := writeSvc(repo, domain.NewPolicyRule("auto-na", domain.StanceNotAffected))

	// A human proposal is never auto-accepted, even for a policy-covered stance.
	pid, err := s.RaiseProposal(context.Background(), "fnd-1", human, domain.StanceNotAffected, "manual review", value.TrustAsserted)
	if err != nil || pid == "" {
		t.Fatalf("raise: pid=%q err=%v", pid, err)
	}
	if got := noteTypes(repo.lastNotes); !eq(got, []string{app.EventProposalRaised}) {
		t.Errorf("notes = %v, want [proposal_raised]", got)
	}
	if _, ok := repo.byID["fnd-1"].CurrentPosition(); ok {
		t.Error("human proposal must not auto-establish a Position")
	}

	// Unknown finding → error.
	if _, err := s.RaiseProposal(context.Background(), "nope", human, domain.StanceAffected, "", value.TrustAsserted); err == nil {
		t.Error("unknown finding: expected error")
	}
}

func TestAcceptProposal(t *testing.T) {
	repo := newRepo()
	repo.seed(identified(t, "fnd-1", "rel-1", "fl-1", "CVE-2024-1"))
	s := writeSvc(repo)
	ctx := context.Background()

	pid, _ := s.RaiseProposal(ctx, "fnd-1", human, domain.StanceAffected, "confirmed", value.TrustAsserted)

	// AI may not decide.
	if err := s.AcceptProposal(ctx, "fnd-1", pid, ai); !errors.Is(err, app.ErrUnauthorized) {
		t.Errorf("AI accept err = %v, want ErrUnauthorized", err)
	}
	// Human accepts → Position established.
	if err := s.AcceptProposal(ctx, "fnd-1", pid, human); err != nil {
		t.Fatalf("accept: %v", err)
	}
	want := []string{app.EventProposalAccepted, app.EventPositionEstablished}
	if got := noteTypes(repo.lastNotes); !eq(got, want) {
		t.Errorf("notes = %v, want %v", got, want)
	}
	f := repo.byID["fnd-1"]
	if pos, ok := f.CurrentPosition(); !ok || pos.Version() != 1 || pos.Stance() != domain.StanceAffected {
		t.Errorf("position = %+v ok=%v", pos, ok)
	}
	if f.Stage() != domain.StagePositionEstablished {
		t.Errorf("stage = %q", f.Stage())
	}

	// Accepting an unknown proposal surfaces the domain error (not swallowed as no-op).
	if err := s.AcceptProposal(ctx, "fnd-1", "ghost", human); !errors.Is(err, domain.ErrProposalNotFound) {
		t.Errorf("unknown proposal err = %v", err)
	}
}

func TestAcceptProposal_RevisionEmitsRevised(t *testing.T) {
	repo := newRepo()
	repo.seed(identified(t, "fnd-1", "rel-1", "fl-1", "CVE-2024-1"))
	s := writeSvc(repo)
	ctx := context.Background()

	// v1.
	pid1, _ := s.RaiseProposal(ctx, "fnd-1", human, domain.StanceAffected, "confirmed", value.TrustAsserted)
	if err := s.AcceptProposal(ctx, "fnd-1", pid1, human); err != nil {
		t.Fatal(err)
	}
	// v2 → PositionRevised.
	pid2, _ := s.RaiseProposal(ctx, "fnd-1", human, domain.StanceMitigated, "fixed", value.TrustAsserted)
	if err := s.AcceptProposal(ctx, "fnd-1", pid2, human); err != nil {
		t.Fatal(err)
	}
	want := []string{app.EventProposalAccepted, app.EventPositionRevised}
	if got := noteTypes(repo.lastNotes); !eq(got, want) {
		t.Errorf("notes = %v, want %v", got, want)
	}
	if pos, _ := repo.byID["fnd-1"].CurrentPosition(); pos.Version() != 2 {
		t.Errorf("current version = %d, want 2", pos.Version())
	}
}

func TestRaiseProposal_OnArchivedFails(t *testing.T) {
	repo := newRepo()
	f := identified(t, "fnd-1", "rel-1", "fl-1", "CVE-2024-1")
	_ = f.Archive()
	repo.seed(f)
	if _, err := writeSvc(repo).RaiseProposal(context.Background(), "fnd-1", human, domain.StanceAffected, "x", value.TrustAsserted); !errors.Is(err, domain.ErrIllegalTransition) {
		t.Errorf("raise on archived err = %v, want ErrIllegalTransition", err)
	}
}

func TestWriteService_MisconfiguredClockAndPolicy(t *testing.T) {
	ctx := context.Background()

	// A zero clock makes proposal construction fail — surfaced, not swallowed.
	zc := newRepo()
	zc.seed(identified(t, "fnd-1", "rel-1", "fl-1", "CVE-1"))
	badClock := app.NewFindingService(zc, &seqIDs{}, zeroClock{})
	if _, err := badClock.RaiseProposal(ctx, "fnd-1", human, domain.StanceAffected, "x", value.TrustAsserted); err == nil {
		t.Error("zero-clock RaiseProposal: expected error")
	}
	if err := badClock.ReactToEnrichment(ctx, app.EnrichmentSignal{FaultlineID: "fl-1", KEV: true}); err == nil {
		t.Error("zero-clock ReactToEnrichment: expected error")
	}

	// A policy with no name matches but yields an un-attributable (empty-id) decider, so
	// the auto-accept fails safely rather than establishing an unrecorded Position.
	np := newRepo()
	np.seed(identified(t, "fnd-1", "rel-1", "fl-1", "CVE-1"))
	svc := app.NewFindingService(np, &seqIDs{}, fixedClock{}, domain.NewPolicyRule("", domain.StanceNotAffected))
	if err := svc.ReactToEnrichment(ctx, app.EnrichmentSignal{FaultlineID: "fl-1", Withdrawn: true}); err == nil {
		t.Error("nameless-policy auto-accept: expected error")
	}
}

func TestReactToEnrichment_SaveErrorPropagates(t *testing.T) {
	repo := newRepo()
	repo.seed(identified(t, "fnd-1", "rel-1", "fl-1", "CVE-1"))
	repo.saveErr = errors.New("write failed")
	if err := writeSvc(repo).ReactToEnrichment(context.Background(), app.EnrichmentSignal{FaultlineID: "fl-1", KEV: true}); err == nil {
		t.Error("enrichment save error: expected error")
	}
}

func TestAcceptProposal_ConcurrencyExhausted(t *testing.T) {
	repo := newRepo()
	repo.seed(identified(t, "fnd-1", "rel-1", "fl-1", "CVE-2024-1"))
	// Seed an open proposal directly so accept has a target.
	f := repo.byID["fnd-1"]
	p, _ := domain.NewGovernanceProposal("p1", human, domain.StanceAffected, "x", fixedClock{}.Now(), value.TrustAsserted)
	_ = f.RaiseProposal(p)
	repo.seed(f)
	repo.conflictFor = 99

	if err := writeSvc(repo).AcceptProposal(context.Background(), "fnd-1", "p1", human); !errors.Is(err, app.ErrConcurrent) {
		t.Errorf("exhausted accept err = %v, want ErrConcurrent", err)
	}
}

func TestRejectProposal(t *testing.T) {
	repo := newRepo()
	repo.seed(identified(t, "fnd-1", "rel-1", "fl-1", "CVE-2024-1"))
	s := writeSvc(repo)
	ctx := context.Background()
	pid, _ := s.RaiseProposal(ctx, "fnd-1", human, domain.StanceNotAffected, "vendor VEX", value.TrustAsserted)

	// AI may not reject.
	if err := s.RejectProposal(ctx, "fnd-1", pid, ai); !errors.Is(err, app.ErrUnauthorized) {
		t.Errorf("AI reject err = %v", err)
	}
	if err := s.RejectProposal(ctx, "fnd-1", pid, human); err != nil {
		t.Fatalf("reject: %v", err)
	}
	if got := noteTypes(repo.lastNotes); !eq(got, []string{app.EventProposalRejected}) {
		t.Errorf("notes = %v, want [proposal_rejected]", got)
	}
	if repo.byID["fnd-1"].Proposals()[0].Status() != domain.StatusRejected {
		t.Error("proposal should be rejected")
	}

	// Rejecting an unknown proposal surfaces the domain error.
	if err := s.RejectProposal(ctx, "fnd-1", "ghost", human); !errors.Is(err, domain.ErrProposalNotFound) {
		t.Errorf("unknown reject err = %v, want ErrProposalNotFound", err)
	}
}

// --- Lifecycle ops (D7) --------------------------------------------------------------

func TestLifecycleOps(t *testing.T) {
	repo := newRepo()
	repo.seed(identified(t, "fnd-1", "rel-1", "fl-1", "CVE-2024-1"))
	s := writeSvc(repo)
	ctx := context.Background()

	if err := s.ResolveFinding(ctx, "fnd-1"); err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if got := noteTypes(repo.lastNotes); !eq(got, []string{app.EventFindingResolved}) {
		t.Errorf("notes = %v", got)
	}
	// Idempotent re-resolve: no event, no write.
	saves := repo.saveCalls
	if err := s.ResolveFinding(ctx, "fnd-1"); err != nil {
		t.Fatal(err)
	}
	if repo.saveCalls != saves {
		t.Error("re-resolve must not write")
	}

	// Reopen from Resolved.
	if err := s.ReopenFinding(ctx, "fnd-1"); err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if got := noteTypes(repo.lastNotes); !eq(got, []string{app.EventFindingReopened}) {
		t.Errorf("reopen notes = %v", got)
	}
	// Reopen from Under Investigation is illegal → domain error surfaces.
	if err := s.ReopenFinding(ctx, "fnd-1"); !errors.Is(err, domain.ErrIllegalTransition) {
		t.Errorf("illegal reopen err = %v", err)
	}

	// Archive → terminal; re-archive is a no-op.
	if err := s.ArchiveFinding(ctx, "fnd-1"); err != nil {
		t.Fatalf("archive: %v", err)
	}
	if got := noteTypes(repo.lastNotes); !eq(got, []string{app.EventFindingArchived}) {
		t.Errorf("archive notes = %v", got)
	}
	saves = repo.saveCalls
	if err := s.ArchiveFinding(ctx, "fnd-1"); err != nil {
		t.Fatal(err)
	}
	if repo.saveCalls != saves {
		t.Error("re-archive must not write")
	}
}

func TestLifecycleOps_RepoErrors(t *testing.T) {
	// GetByID error.
	ge := newRepo()
	ge.getByIDErr = errors.New("db down")
	if err := writeSvc(ge).ResolveFinding(context.Background(), "fnd-1"); err == nil {
		t.Error("get error: expected error")
	}
	// Save error.
	se := newRepo()
	se.seed(identified(t, "fnd-1", "rel-1", "fl-1", "CVE-1"))
	se.saveErr = errors.New("write failed")
	if err := writeSvc(se).ResolveFinding(context.Background(), "fnd-1"); err == nil {
		t.Error("save error: expected error")
	}
}

// ReleaseScope is the WIDE release evidence (EDR-VEX-02 D12). It records which release it was
// asked about, so a test can assert the resolution is driven by the Finding's own release id
// rather than by anything inferred.
func (r *fakeRepo) ReleaseScope(_ context.Context, releaseID string) (value.ProductScope, error) {
	r.releaseScopeFor = releaseID
	if r.releaseScopeErr != nil {
		return value.ProductScope{}, r.releaseScopeErr
	}
	return r.releaseScope, nil
}
