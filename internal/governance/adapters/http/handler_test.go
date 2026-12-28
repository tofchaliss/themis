package http_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	govhttp "github.com/themis-project/themis/internal/governance/adapters/http"
	"github.com/themis-project/themis/internal/governance/adapters/store"
	"github.com/themis-project/themis/internal/governance/app"
	"github.com/themis-project/themis/internal/governance/domain"
	"github.com/themis-project/themis/internal/kernel/value"
	"github.com/themis-project/themis/internal/platform/auth"
)

// --- fakes -----------------------------------------------------------------------------

type fakeRepo struct {
	lastBand    string
	lastFixes   []app.FixedVersion
	lastSignals domain.ExploitSignals
	byID        map[domain.FindingID]domain.Finding
	order       []domain.FindingID
	err         error
	// releaseScope is the WIDE release evidence (EDR-VEX-02 D12); zero = does not resolve,
	// which is the pre-D12 behaviour.
	releaseScope value.ProductScope
}

func newRepo() *fakeRepo { return &fakeRepo{byID: map[domain.FindingID]domain.Finding{}} }

func (r *fakeRepo) seed(f domain.Finding) {
	if _, ok := r.byID[f.ID()]; !ok {
		r.order = append(r.order, f.ID())
	}
	r.byID[f.ID()] = f
}

func clone(f domain.Finding) domain.Finding {
	c := domain.ReconstituteFinding(f.ID(), f.ReleaseID(), f.FaultlineID(), f.CVE(),
		f.Components(), f.Stage(), f.Proposals(), f.Positions(), f.Version())
	domain.ReconstituteCommissions(&c, f.Commissions())
	if since, reason, ok := f.DispositionStale(); ok {
		domain.RestoreDispositionStale(&c, since, reason)
	}
	return c
}

func (r *fakeRepo) GetByKey(_ context.Context, rel, fl string) (domain.Finding, bool, error) {
	if r.err != nil {
		return domain.Finding{}, false, r.err
	}
	for _, id := range r.order {
		if f := r.byID[id]; f.ReleaseID() == rel && f.FaultlineID() == fl {
			return clone(f), true, nil
		}
	}
	return domain.Finding{}, false, nil
}

func (r *fakeRepo) GetByID(_ context.Context, id domain.FindingID) (domain.Finding, error) {
	if r.err != nil {
		return domain.Finding{}, r.err
	}
	f, ok := r.byID[id]
	if !ok {
		return domain.Finding{}, store.ErrNotFound
	}
	return clone(f), nil
}

func (r *fakeRepo) SetBaseScore(context.Context, string, int) error { return nil }

func (r *fakeRepo) SetComponentVerdict(context.Context, string, string, domain.MatchedComponent) error {
	return nil
}

func (r *fakeRepo) RetireComponent(context.Context, string, string, string, string, time.Time) error {
	return nil
}

func (r *fakeRepo) RestoreComponent(context.Context, string, string, string) error { return nil }

func (r *fakeRepo) SetSignals(_ context.Context, faultlineID string, sig domain.ExploitSignals) error {
	r.lastSignals = sig
	return nil
}

func (r *fakeRepo) SetBandAndFixes(_ context.Context, findingID, band string, fixes []app.FixedVersion) error {
	r.lastBand = band
	r.lastFixes = fixes
	return nil
}

func (r *fakeRepo) FindingsByFaultline(_ context.Context, fl string) ([]domain.FindingID, error) {
	var out []domain.FindingID
	for _, id := range r.order {
		if r.byID[id].FaultlineID() == fl {
			out = append(out, id)
		}
	}
	return out, nil
}

func (r *fakeRepo) Save(_ context.Context, f domain.Finding, _ bool, _ int, _ []app.OutboxNote) error {
	if r.err != nil {
		return r.err
	}
	r.seed(f)
	return nil
}

type fakeProjection struct {
	posture []app.PostureEntry
	blast   []string
	err     error
}

func (p fakeProjection) ReleasePosture(context.Context, string) ([]app.PostureEntry, error) {
	return p.posture, p.err
}

func (p fakeProjection) FaultlineBlastRadius(context.Context, string) ([]string, error) {
	return p.blast, p.err
}

// stubProducts is the Registry read seam behind product-scope confinement (EDR-DELIVERY-01
// N-M0): a release → product map, plus an `err` that stands in for an unreachable Registry so
// the fail-closed path is provable without a network.
type stubProducts struct {
	byRelease map[string]string
	err       error
}

func (s stubProducts) ProductOfRelease(_ context.Context, releaseID string) (string, error) {
	if s.err != nil {
		return "", s.err
	}
	if p, ok := s.byRelease[releaseID]; ok {
		return p, nil
	}
	return "", fmt.Errorf("registry: no product for release %q", releaseID)
}

type seqIDs struct{ n int }

func (g *seqIDs) NewID() string { g.n++; return fmt.Sprintf("id-%d", g.n) }

type fixedClock struct{}

func (fixedClock) Now() time.Time { return time.Unix(1_700_000_000, 0).UTC() }

var human = domain.Actor{Kind: domain.ActorHuman, ID: "alice"}

func server(t *testing.T, repo *fakeRepo, proj fakeProjection) *httptest.Server {
	t.Helper()
	write := app.NewFindingService(repo, &seqIDs{}, fixedClock{})
	read := app.NewReadService(repo, proj, nil, 0)
	srv := httptest.NewServer(govhttp.NewHandler(write, read).Router())
	t.Cleanup(srv.Close)
	return srv
}

func identified(t *testing.T, id, rel, fl, cve string) domain.Finding {
	t.Helper()
	f, err := domain.NewFinding(domain.FindingID(id), rel, fl, cve)
	if err != nil {
		t.Fatalf("NewFinding: %v", err)
	}
	return f
}

func do(t *testing.T, method, url string, body any) (int, []byte) {
	t.Helper()
	var rdr *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rdr = bytes.NewReader(b)
	} else {
		rdr = bytes.NewReader(nil)
	}
	req, err := http.NewRequest(method, url, rdr)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	var buf [8192]byte
	n, _ := resp.Body.Read(buf[:])
	return resp.StatusCode, buf[:n]
}

// --- reads -----------------------------------------------------------------------------

func TestGetFinding(t *testing.T) {
	repo := newRepo()
	f := identified(t, "fnd-1", "rel-1", "fl-1", "CVE-2024-1")
	_, _ = f.AbsorbComponent(domain.MatchedComponent{PURL: "pkg:a", DetectionOrigin: "scanner/trivy"})
	// A raised + accepted proposal exercises the proposal + position + current-position mappers.
	p, _ := domain.NewGovernanceProposal("p1", human, domain.StanceAffected, "confirmed", fixedClock{}.Now(), value.TrustAsserted)
	_ = f.RaiseProposal(p)
	_, _ = f.AcceptProposal("p1", human, fixedClock{}.Now())
	repo.seed(f)
	srv := server(t, repo, fakeProjection{})

	status, body := do(t, http.MethodGet, srv.URL+"/findings/fnd-1", nil)
	if status != http.StatusOK {
		t.Fatalf("status = %d: %s", status, body)
	}
	var v struct {
		Id              string           `json:"id"`
		ReleaseId       string           `json:"release_id"`
		Stage           string           `json:"stage"`
		Components      []map[string]any `json:"components"`
		Proposals       []map[string]any `json:"proposals"`
		Positions       []map[string]any `json:"positions"`
		CurrentPosition map[string]any   `json:"current_position"`
	}
	if err := json.Unmarshal(body, &v); err != nil {
		t.Fatal(err)
	}
	if v.Id != "fnd-1" || v.ReleaseId != "rel-1" || v.Stage != "position_established" || len(v.Components) != 1 {
		t.Errorf("view = %+v", v)
	}
	// RF-2: a Finding that was not re-surfaced carries no disposition_stale.
	if _, present := func() (any, bool) {
		var raw map[string]any
		_ = json.Unmarshal(body, &raw)
		x, ok := raw["disposition_stale"]
		return x, ok && x != nil
	}(); present {
		t.Error("disposition_stale must be absent when nothing was re-surfaced")
	}
	// KN-SCAN-2: the wire carries which engine found the occurrence.
	if got, _ := v.Components[0]["detection_origin"].(string); got != "scanner/trivy" {
		t.Errorf("detection_origin = %q, want scanner/trivy", got)
	}
	if len(v.Proposals) != 1 || len(v.Positions) != 1 || v.CurrentPosition == nil {
		t.Errorf("proposals/positions/current = %d/%d/%v", len(v.Proposals), len(v.Positions), v.CurrentPosition)
	}

	// Unknown → 404.
	if status, _ := do(t, http.MethodGet, srv.URL+"/findings/nope", nil); status != http.StatusNotFound {
		t.Errorf("unknown finding status = %d, want 404", status)
	}

	// Repo error → 500 (writeErr default branch).
	bad := newRepo()
	bad.err = errors.New("db down")
	badSrv := server(t, bad, fakeProjection{})
	if status, _ := do(t, http.MethodGet, badSrv.URL+"/findings/fnd-1", nil); status != http.StatusInternalServerError {
		t.Errorf("repo-error status = %d, want 500", status)
	}
}

func TestGetFindingByKey(t *testing.T) {
	repo := newRepo()
	repo.seed(identified(t, "fnd-1", "rel-1", "fl-1", "CVE-1"))
	srv := server(t, repo, fakeProjection{})

	if status, _ := do(t, http.MethodGet, srv.URL+"/findings?release=rel-1&faultline=fl-1", nil); status != http.StatusOK {
		t.Errorf("by key status = %d, want 200", status)
	}
	if status, _ := do(t, http.MethodGet, srv.URL+"/findings?release=x&faultline=y", nil); status != http.StatusNotFound {
		t.Errorf("unknown key status = %d, want 404", status)
	}

	// Repo error → 500.
	bad := newRepo()
	bad.err = errors.New("db down")
	badSrv := server(t, bad, fakeProjection{})
	if status, _ := do(t, http.MethodGet, badSrv.URL+"/findings?release=r&faultline=f", nil); status != http.StatusInternalServerError {
		t.Errorf("error status = %d, want 500", status)
	}
}

func TestGetPosition(t *testing.T) {
	repo := newRepo()
	f := identified(t, "fnd-1", "rel-1", "fl-1", "CVE-1")
	p, _ := domain.NewGovernanceProposal("p1", human, domain.StanceAffected, "x", fixedClock{}.Now(), value.TrustAsserted)
	_ = f.RaiseProposal(p)
	_, _ = f.AcceptProposal("p1", human, fixedClock{}.Now())
	repo.seed(f)
	srv := server(t, repo, fakeProjection{})

	if status, _ := do(t, http.MethodGet, srv.URL+"/findings/fnd-1/position", nil); status != http.StatusOK {
		t.Errorf("latest position status = %d, want 200", status)
	}
	if status, _ := do(t, http.MethodGet, srv.URL+"/findings/fnd-1/position?version=1", nil); status != http.StatusOK {
		t.Errorf("v1 status = %d, want 200", status)
	}
	if status, _ := do(t, http.MethodGet, srv.URL+"/findings/fnd-1/position?version=9", nil); status != http.StatusNotFound {
		t.Errorf("unknown version status = %d, want 404", status)
	}
	if status, _ := do(t, http.MethodGet, srv.URL+"/findings/ghost/position", nil); status != http.StatusNotFound {
		t.Errorf("unknown finding status = %d, want 404", status)
	}
}

func TestPostureAndBlastRadius(t *testing.T) {
	proj := fakeProjection{
		posture: []app.PostureEntry{{FindingID: "fnd-1", Stage: domain.StagePositionEstablished, Stance: domain.StanceAffected, HasPosition: true}},
		blast:   []string{"rel-1", "rel-2"},
	}
	srv := server(t, newRepo(), proj)

	status, body := do(t, http.MethodGet, srv.URL+"/releases/rel-1/posture", nil)
	if status != http.StatusOK {
		t.Fatalf("posture status = %d", status)
	}
	var entries []map[string]any
	if err := json.Unmarshal(body, &entries); err != nil || len(entries) != 1 {
		t.Errorf("posture = %v err=%v", entries, err)
	}

	status, body = do(t, http.MethodGet, srv.URL+"/faultlines/fl-1/blast-radius", nil)
	if status != http.StatusOK {
		t.Fatalf("blast status = %d", status)
	}
	var rels []string
	if err := json.Unmarshal(body, &rels); err != nil || len(rels) != 2 {
		t.Errorf("blast = %v err=%v", rels, err)
	}

	// Projection errors → 500.
	bad := server(t, newRepo(), fakeProjection{err: errors.New("proj down")})
	if status, _ := do(t, http.MethodGet, bad.URL+"/releases/rel-1/posture", nil); status != http.StatusInternalServerError {
		t.Errorf("posture error status = %d, want 500", status)
	}
	if status, _ := do(t, http.MethodGet, bad.URL+"/faultlines/fl-1/blast-radius", nil); status != http.StatusInternalServerError {
		t.Errorf("blast error status = %d, want 500", status)
	}
}

// EDR-GUI-02 D13: one CVE's Finding in every release, with the release and the decision's
// author and time on each row.
func TestFaultlineFindings(t *testing.T) {
	at := time.Date(2026, 11, 2, 10, 0, 0, 0, time.UTC)
	proj := fakeProjection{
		posture: []app.PostureEntry{
			{FindingID: "fnd-1", ReleaseID: "rel-1", FaultlineID: "fl-1", HasPosition: true, Stance: domain.StanceNotAffected,
				DecidedByKind: domain.ActorHuman, DecidedAt: at,
				OriginalScore: ptrF(9.8), ExpertScore: ptrF(6.1), ExpertStatus: "provisional", ScoreState: "scored"},
			{FindingID: "fnd-9", ReleaseID: "rel-1", FaultlineID: "fl-9"},
		},
		blast: []string{"rel-1"},
	}
	srv := server(t, newRepo(), proj)
	status, body := do(t, http.MethodGet, srv.URL+"/faultlines/fl-1/findings", nil)
	if status != http.StatusOK {
		t.Fatalf("status = %d", status)
	}
	var rows []map[string]any
	if err := json.Unmarshal(body, &rows); err != nil || len(rows) != 1 {
		t.Fatalf("rows = %v err=%v", rows, err)
	}
	if rows[0]["release_id"] != "rel-1" || rows[0]["decided_by_kind"] != "human" || rows[0]["decided_at"] != "2026-11-02T10:00:00Z" {
		t.Errorf("row = %v", rows[0])
	}
	// The two severities of the CVE list, each with its rating (D13 amendment).
	if rows[0]["original_score"] != 9.8 || rows[0]["original_severity"] != "critical" ||
		rows[0]["expert_score"] != 6.1 || rows[0]["expert_severity"] != "medium" ||
		rows[0]["expert_status"] != "provisional" || rows[0]["score_state"] != "scored" {
		t.Errorf("scores = %v", rows[0])
	}

	bad := server(t, newRepo(), fakeProjection{err: errors.New("proj down")})
	if status, _ := do(t, http.MethodGet, bad.URL+"/faultlines/fl-1/findings", nil); status != http.StatusInternalServerError {
		t.Errorf("error status = %d, want 500", status)
	}
}

// --- writes ----------------------------------------------------------------------------

func TestRaiseProposal(t *testing.T) {
	repo := newRepo()
	repo.seed(identified(t, "fnd-1", "rel-1", "fl-1", "CVE-1"))
	srv := server(t, repo, fakeProjection{})

	status, body := do(t, http.MethodPost, srv.URL+"/findings/fnd-1/proposals",
		map[string]any{"stance": "affected", "rationale": "confirmed"})
	if status != http.StatusCreated {
		t.Fatalf("status = %d: %s", status, body)
	}
	var out struct {
		ProposalId string `json:"proposal_id"`
	}
	if err := json.Unmarshal(body, &out); err != nil || out.ProposalId == "" {
		t.Errorf("response = %s err=%v", body, err)
	}

	// An AI proposer with an explicit id (covers the ai + proposer_id mapping branches).
	if status, _ := do(t, http.MethodPost, srv.URL+"/findings/fnd-1/proposals",
		map[string]any{"stance": "not_affected", "proposer_kind": "ai", "proposer_id": "triage-bot"}); status != http.StatusCreated {
		t.Errorf("ai proposer status = %d, want 201", status)
	}
	// AI-RF-2: the evidence class follows the proposer — a human's word is Asserted, a model's is
	// Inferred (the class the constitutional bar keys on), the same as RecommendPosition records.
	trusts := map[domain.ActorKind]value.TrustClass{}
	for _, p := range repo.byID["fnd-1"].Proposals() {
		trusts[p.Proposer().Kind] = p.EvidenceTrust()
	}
	if trusts[domain.ActorHuman] != value.TrustAsserted || trusts[domain.ActorAI] != value.TrustInferred {
		t.Errorf("evidence by proposer = %v, want human=asserted ai=inferred", trusts)
	}
	// Invalid stance → 400.
	if status, _ := do(t, http.MethodPost, srv.URL+"/findings/fnd-1/proposals", map[string]any{"stance": "bogus"}); status != http.StatusBadRequest {
		t.Errorf("bad stance status = %d, want 400", status)
	}
	// Invalid proposer kind → 400.
	if status, _ := do(t, http.MethodPost, srv.URL+"/findings/fnd-1/proposals", map[string]any{"stance": "affected", "proposer_kind": "system"}); status != http.StatusBadRequest {
		t.Errorf("bad proposer status = %d, want 400", status)
	}
	// Malformed body → 400.
	if status, _ := doRaw(t, srv.URL+"/findings/fnd-1/proposals", "{not json"); status != http.StatusBadRequest {
		t.Errorf("malformed body status = %d, want 400", status)
	}
	// Unknown finding → 404.
	if status, _ := do(t, http.MethodPost, srv.URL+"/findings/ghost/proposals", map[string]any{"stance": "affected"}); status != http.StatusNotFound {
		t.Errorf("unknown finding status = %d, want 404", status)
	}
}

func TestAcceptAndRejectProposal(t *testing.T) {
	repo := newRepo()
	f := identified(t, "fnd-1", "rel-1", "fl-1", "CVE-1")
	p, _ := domain.NewGovernanceProposal("p1", human, domain.StanceAffected, "x", fixedClock{}.Now(), value.TrustAsserted)
	_ = f.RaiseProposal(p)
	repo.seed(f)
	srv := server(t, repo, fakeProjection{})
	base := srv.URL + "/findings/fnd-1/proposals/p1"

	// Missing actor_id → 400.
	if status, _ := do(t, http.MethodPost, base+"/accept", map[string]any{}); status != http.StatusBadRequest {
		t.Errorf("missing actor status = %d, want 400", status)
	}
	// AI decider → app refuses → 403.
	if status, _ := do(t, http.MethodPost, base+"/accept", map[string]any{"actor_id": "bot", "actor_kind": "ai"}); status != http.StatusForbidden {
		t.Errorf("ai decider status = %d, want 403", status)
	}
	// Unsupported decider kind → 400.
	if status, _ := do(t, http.MethodPost, base+"/accept", map[string]any{"actor_id": "x", "actor_kind": "wizard"}); status != http.StatusBadRequest {
		t.Errorf("bad kind status = %d, want 400", status)
	}
	// Human accepts (explicit kind, covers the human switch branch) → 204.
	if status, _ := do(t, http.MethodPost, base+"/accept", map[string]any{"actor_id": "alice", "actor_kind": "human"}); status != http.StatusNoContent {
		t.Errorf("accept status = %d, want 204", status)
	}
	// Re-accept the now-decided proposal → 409.
	if status, _ := do(t, http.MethodPost, base+"/accept", map[string]any{"actor_id": "alice"}); status != http.StatusConflict {
		t.Errorf("re-accept status = %d, want 409", status)
	}
}

func TestRejectProposal(t *testing.T) {
	repo := newRepo()
	f := identified(t, "fnd-1", "rel-1", "fl-1", "CVE-1")
	p, _ := domain.NewGovernanceProposal("p1", human, domain.StanceNotAffected, "vendor VEX", fixedClock{}.Now(), value.TrustAsserted)
	_ = f.RaiseProposal(p)
	repo.seed(f)
	srv := server(t, repo, fakeProjection{})

	// Happy reject → 204.
	if status, _ := do(t, http.MethodPost, srv.URL+"/findings/fnd-1/proposals/p1/reject", map[string]any{"actor_id": "alice"}); status != http.StatusNoContent {
		t.Errorf("reject status = %d, want 204", status)
	}
	// Rejecting an absent proposal → 404.
	if status, _ := do(t, http.MethodPost, srv.URL+"/findings/fnd-1/proposals/ghost/reject", map[string]any{"actor_id": "alice"}); status != http.StatusNotFound {
		t.Errorf("reject unknown status = %d, want 404", status)
	}
}

func TestLifecycleEndpoints(t *testing.T) {
	repo := newRepo()
	repo.seed(identified(t, "fnd-1", "rel-1", "fl-1", "CVE-1"))
	srv := server(t, repo, fakeProjection{})

	// Resolve → 204.
	if status, _ := do(t, http.MethodPost, srv.URL+"/findings/fnd-1/resolve", nil); status != http.StatusNoContent {
		t.Errorf("resolve status = %d, want 204", status)
	}
	// Reopen → 204.
	if status, _ := do(t, http.MethodPost, srv.URL+"/findings/fnd-1/reopen", nil); status != http.StatusNoContent {
		t.Errorf("reopen status = %d, want 204", status)
	}
	// Reopen again (from Under Investigation) is illegal → 409.
	if status, _ := do(t, http.MethodPost, srv.URL+"/findings/fnd-1/reopen", nil); status != http.StatusConflict {
		t.Errorf("illegal reopen status = %d, want 409", status)
	}
	// Archive → 204; unknown finding → 404.
	if status, _ := do(t, http.MethodPost, srv.URL+"/findings/fnd-1/archive", nil); status != http.StatusNoContent {
		t.Errorf("archive status = %d, want 204", status)
	}
	if status, _ := do(t, http.MethodPost, srv.URL+"/findings/ghost/resolve", nil); status != http.StatusNotFound {
		t.Errorf("unknown resolve status = %d, want 404", status)
	}
	if status, _ := do(t, http.MethodPost, srv.URL+"/findings/ghost/archive", nil); status != http.StatusNotFound {
		t.Errorf("unknown archive status = %d, want 404", status)
	}
}

func TestBlastRadiusEmpty(t *testing.T) {
	// A Faultline with no matches returns an empty (non-null) array.
	srv := server(t, newRepo(), fakeProjection{})
	status, body := do(t, http.MethodGet, srv.URL+"/faultlines/fl-x/blast-radius", nil)
	if status != http.StatusOK || string(body) != "[]\n" {
		t.Errorf("empty blast = %q status=%d", body, status)
	}
}

func doRaw(t *testing.T, url, raw string) (int, []byte) {
	t.Helper()
	resp, err := http.Post(url, "application/json", bytes.NewReader([]byte(raw)))
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	var buf [4096]byte
	n, _ := resp.Body.Read(buf[:])
	return resp.StatusCode, buf[:n]
}

type stubKnowledgeReader struct {
	k   app.FaultlineKnowledge
	err error
}

func (s stubKnowledgeReader) GetFaultline(context.Context, string) (app.FaultlineKnowledge, error) {
	return s.k, s.err
}

// The FindingAssessment Domain Projection on the wire (EDR-TRUST-01 T10). It is business-named
// and self-contained, which is what makes it reusable by a dashboard, a report and the AI
// Runtime alike — and replayable as a fixture.
func TestGetFindingAssessment(t *testing.T) {
	newSrv := func(t *testing.T, kr app.FaultlineKnowledgeReader) *httptest.Server {
		t.Helper()
		repo := newRepo()
		f := identified(t, "fnd-1", "rel-1", "fl-1", "CVE-2024-1")
		_, _ = f.AbsorbComponent(domain.MatchedComponent{PURL: "pkg:golang/x@1.0.0", Name: "x"})
		repo.seed(f)
		write := app.NewFindingService(repo, &seqIDs{}, fixedClock{})
		read := app.NewReadService(repo, fakeProjection{}, nil, 0)
		if kr != nil {
			read = read.WithKnowledge(kr)
		}
		srv := httptest.NewServer(govhttp.NewHandler(write, read).Router())
		t.Cleanup(srv.Close)
		return srv
	}

	t.Run("both halves", func(t *testing.T) {
		srv := newSrv(t, stubKnowledgeReader{k: app.FaultlineKnowledge{
			FaultlineID: "fl-1", CVE: "CVE-2024-1", Severity: "high", KEV: true,
			AffectedRanges: []string{"<2.0"}, RangeTrust: value.TrustObserved,
			Fixes: []app.FixedVersion{
				{Package: "x", Version: "1.2.0", Vendor: "redhat", Advisory: "RHSA-2026:0001"},
				{Package: "x", Version: "1.3.0"},
			},
		}})
		status, body := do(t, http.MethodGet, srv.URL+"/findings/fnd-1/assessment", nil)
		if status != http.StatusOK {
			t.Fatalf("status = %d: %s", status, body)
		}
		var v struct {
			Finding   map[string]any `json:"finding"`
			Knowledge map[string]any `json:"knowledge"`
		}
		if err := json.Unmarshal(body, &v); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if v.Finding["id"] != "fnd-1" {
			t.Errorf("finding half = %v", v.Finding)
		}
		if v.Knowledge["severity"] != "high" || v.Knowledge["range_trust"] != "observed" {
			t.Errorf("knowledge half = %v", v.Knowledge)
		}
		// The vendor that built a fix rides beside it (EDR-VERDICT-01 D12); none is invented.
		fixes, _ := v.Knowledge["fixes"].([]any)
		if len(fixes) != 2 {
			t.Fatalf("fixes = %v, want 2", v.Knowledge["fixes"])
		}
		if got := fixes[0].(map[string]any)["vendor"]; got != "redhat" {
			t.Errorf("stated vendor = %v, want redhat", got)
		}
		if _, present := fixes[1].(map[string]any)["vendor"]; present {
			t.Error("a fix with no stated vendor must serialize with none")
		}
		// The advisory chosen for the fix rides beside it (EDR-VEX-02 D25); none is invented.
		if got := fixes[0].(map[string]any)["advisory"]; got != "RHSA-2026:0001" {
			t.Errorf("advisory = %v, want RHSA-2026:0001", got)
		}
		if _, present := fixes[1].(map[string]any)["advisory"]; present {
			t.Error("a fix with no advisory must serialize with none")
		}
	})

	// Absent rather than zero-valued, so a consumer can tell "Knowledge was unreachable" from
	// "this CVE has no enrichment". Collapsing both into zeros would hide an outage.
	t.Run("knowledge omitted when unavailable", func(t *testing.T) {
		srv := newSrv(t, stubKnowledgeReader{err: errors.New("knowledge down")})
		status, body := do(t, http.MethodGet, srv.URL+"/findings/fnd-1/assessment", nil)
		if status != http.StatusOK {
			t.Fatalf("status = %d: %s", status, body)
		}
		if strings.Contains(string(body), `"knowledge"`) {
			t.Errorf("knowledge must be omitted when absent; body=%s", string(body))
		}
	})

	t.Run("unknown finding", func(t *testing.T) {
		srv := newSrv(t, nil)
		if status, _ := do(t, http.MethodGet, srv.URL+"/findings/nope/assessment", nil); status != http.StatusNotFound {
			t.Errorf("status = %d, want 404", status)
		}
	})
}

// The trust class must reach the READ API, because it is the field the constitutional check
// turns on and a human is the one exercising that check.
//
// Observed live 2026-08-09: a Finding carried a system proposal on re-derivable evidence and an
// AI proposal on `inferred`, and GET /findings/{id} rendered them identically. A reviewer could
// not tell which one policy is forbidden to auto-accept — a guarantee nobody can see is one
// nobody can act on (T4, CON-0003 explainability).
func TestGetFindingExposesProposalEvidenceTrust(t *testing.T) {
	repo := newRepo()
	f := identified(t, "fnd-1", "rel-1", "fl-1", "CVE-2024-1")
	sys, _ := domain.NewGovernanceProposal("p-sys", domain.Actor{Kind: domain.ActorSystem, ID: "knowledge-enrichment"},
		domain.StanceAffected, "severity is high or critical", fixedClock{}.Now(), value.TrustObserved)
	_ = f.RaiseProposal(sys)
	ai, _ := domain.NewGovernanceProposal("p-ai", domain.Actor{Kind: domain.ActorAI, ID: "recommend_position@v1"},
		domain.StanceAffected, "AI recommendation", fixedClock{}.Now(), value.TrustInferred)
	_ = f.RaiseProposal(ai)
	repo.seed(f)
	srv := server(t, repo, fakeProjection{})

	status, body := do(t, http.MethodGet, srv.URL+"/findings/fnd-1", nil)
	if status != http.StatusOK {
		t.Fatalf("status = %d: %s", status, body)
	}
	var v struct {
		Proposals []map[string]any `json:"proposals"`
	}
	if err := json.Unmarshal(body, &v); err != nil {
		t.Fatal(err)
	}
	got := map[string]any{}
	for _, p := range v.Proposals {
		got[p["proposer_id"].(string)] = p["evidence_trust"]
	}
	if got["knowledge-enrichment"] != string(value.TrustObserved) {
		t.Errorf("system proposal evidence_trust = %v, want observed", got["knowledge-enrichment"])
	}
	// The one that matters: an AI proposal must be visibly `inferred`, because that is what bars
	// it from auto-acceptance under any policy.
	if got["recommend_position@v1"] != string(value.TrustInferred) {
		t.Errorf("AI proposal evidence_trust = %v, want inferred", got["recommend_position@v1"])
	}
}

// A posture row carrying everything the dashboard reads in one call (DASH-2 / PLAN-3 /
// EDR-VERDICT-01 D8). The minimal row above leaves every optional field absent, so the
// serializer's branches — position version and rationale, components with their mirrored
// verdicts, the band, the per-occurrence fix selection and the evidence reservation — were
// unreachable from the tests. That is most of the gap this package sat in (DEV-COV-1).
func TestPostureEntrySerializesEveryOptionalField(t *testing.T) {
	proj := fakeProjection{posture: []app.PostureEntry{{
		FindingID:         "fnd-1",
		FaultlineID:       "fl-1",
		CVE:               "CVE-2023-31122",
		Stage:             domain.StagePositionEstablished,
		Stance:            domain.StanceNotAffected,
		HasPosition:       true,
		PositionVersion:   3,
		PositionRationale: "vendor states not affected",
		BaseScore:         75,
		Multiplier:        1.5,
		EffectivePriority: 112,
		ResidualPriority:  0,
		OpenCarriers:      0,
		Band:              "high",
		Reservation:       value.TrustInferred,
		Components: []domain.MatchedComponent{{
			PURL: "pkg:rpm/rocky/httpd@2.4.37", Name: "httpd", Version: "2.4.37",
			Ecosystem: "rpm", Source: "httpd", ClaimClass: "carrier",
			DetectionOrigin: "scanner/cortex",
			VerdictState:    "cleared_vendor_fix", VerdictGrade: "observed",
			VerdictReason: "vendor fix present", VerdictReasonCode: "vendor_fix_present",
		}, {
			// An open occurrence the engine could not judge: the label that keeps it apart
			// from "affected" (EDR-PSIRT-02 D5).
			PURL: "pkg:generic/lib@1.0", Name: "lib", VerdictState: "open", VerdictReasonCode: "no_range",
		}, {
			// Mirrored before the code existed: nothing is guessed.
			PURL: "pkg:generic/old@1.0", Name: "old", VerdictState: "open",
		}, {
			// A second, still OPEN copy of the package: the one the fixes below are for. A
			// cleared copy needs none, and the read leaves its fixes out (GOV-FIX-STALE-1).
			PURL: "pkg:rpm/rocky/httpd@2.4.37-1.el8", Name: "httpd", Version: "2.4.37-1.el8",
			Ecosystem: "rpm", Source: "httpd", VerdictState: "open",
		}},
		Fixes: []app.FixedVersion{
			{Package: "httpd", Version: "0:2.4.37-64.el8", Ecosystem: "rpm", Vendor: "redhat"},
			{Package: "httpd", Version: "2.4.58"}, // unstamped: ecosystem and vendor omitted, not invented
		},
	}}}
	srv := server(t, newRepo(), proj)

	status, body := do(t, http.MethodGet, srv.URL+"/releases/rel-1/posture", nil)
	if status != http.StatusOK {
		t.Fatalf("posture status = %d", status)
	}
	var entries []map[string]any
	if err := json.Unmarshal(body, &entries); err != nil || len(entries) != 1 {
		t.Fatalf("posture = %v err=%v", entries, err)
	}
	e := entries[0]

	for _, k := range []string{"position_version", "position_rationale", "band", "fixes",
		"components", "reservation"} {
		if _, ok := e[k]; !ok {
			t.Errorf("%q absent from a fully-populated posture row: %v", k, e)
		}
	}

	// The fix pairing is what lets a consumer say what to upgrade TO without a second read,
	// and an unstamped bound must NOT acquire an ecosystem it was never given.
	fixes, ok := e["fixes"].([]any)
	if !ok || len(fixes) != 2 {
		t.Fatalf("fixes = %v, want 2", e["fixes"])
	}
	if eco := fixes[0].(map[string]any)["ecosystem"]; eco != "rpm" {
		t.Errorf("stamped fix ecosystem = %v, want rpm", eco)
	}
	if _, present := fixes[1].(map[string]any)["ecosystem"]; present {
		t.Error("an unstamped fix must serialize with no ecosystem, never a guessed one")
	}
	// The vendor that built a bound is shown beside it (EDR-VERDICT-01 D12), and never guessed.
	if vendor := fixes[0].(map[string]any)["vendor"]; vendor != "redhat" {
		t.Errorf("stated fix vendor = %v, want redhat", vendor)
	}
	if _, present := fixes[1].(map[string]any)["vendor"]; present {
		t.Error("a fix with no stated vendor must serialize with none")
	}

	// The mirrored verdict reaches the wire; absent would read as open, the fail-safe default.
	comps, ok := e["components"].([]any)
	if !ok || len(comps) != 4 {
		t.Fatalf("components = %v, want 4", e["components"])
	}
	c := comps[0].(map[string]any)
	if c["verdict_state"] != "cleared_vendor_fix" || c["verdict_grade"] != "observed" {
		t.Errorf("component verdict = %v/%v, want cleared_vendor_fix/observed",
			c["verdict_state"], c["verdict_grade"])
	}
	// The reason code and the engine's word about the version ride with it (EDR-PSIRT-02 O8,
	// D5): "cannot tell" is stated as such on an open occurrence, and a row with no code reads
	// unknown with the code absent.
	if c["verdict_reason_code"] != "vendor_fix_present" || c["version_status"] != "not_affected" {
		t.Errorf("cleared component = %v/%v", c["verdict_reason_code"], c["version_status"])
	}
	if c := comps[1].(map[string]any); c["verdict_reason_code"] != "no_range" || c["version_status"] != "cannot_tell" {
		t.Errorf("undecidable component = %v/%v, want no_range/cannot_tell", c["verdict_reason_code"], c["version_status"])
	}
	c = comps[2].(map[string]any)
	if _, present := c["verdict_reason_code"]; present || c["version_status"] != "unknown" {
		t.Errorf("a component with no code = %v, want the code absent and status unknown", c)
	}
}

// authedServer wraps the Governance router in middleware that attaches an authenticated
// principal, standing in for auth.RequireAPIKey without needing a key store.
func authedServer(t *testing.T, repo *fakeRepo, keyID string) *httptest.Server {
	t.Helper()
	write := app.NewFindingService(repo, &seqIDs{}, fixedClock{})
	read := app.NewReadService(repo, fakeProjection{}, nil, 0)
	router := govhttp.NewHandler(write, read).Router()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := auth.WithPrincipal(r.Context(), auth.Principal{KeyID: keyID, Name: "ci", Scopes: []string{auth.ScopeAdmin}})
		router.ServeHTTP(w, r.WithContext(ctx))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func decidedIDOf(t *testing.T, repo *fakeRepo, finding, proposal string) string {
	t.Helper()
	for _, p := range repo.byID[domain.FindingID(finding)].Proposals() {
		if string(p.ID()) == proposal {
			return p.DecidedBy().ID
		}
	}
	t.Fatalf("proposal %q not found on %q", proposal, finding)
	return ""
}

// DEF_GOV_DECIDER_UNVERIFIED: the recorded decider must come from the AUTHENTICATED principal,
// and a body value must not be able to overwrite one the server can verify.
//
// Nothing asserted this before — every decision test checked only the HTTP status, which is
// exactly why the defect could exist. The recorded identity was whatever string the caller sent,
// and 138 rejections were eventually written against a pasted placeholder.
func TestDecisionActorIsBoundToAuthenticatedPrincipal(t *testing.T) {
	repo := newRepo()
	f := identified(t, "fnd-1", "rel-1", "fl-1", "CVE-1")
	p, _ := domain.NewGovernanceProposal("p1", human, domain.StanceAffected, "x", fixedClock{}.Now(), value.TrustAsserted)
	_ = f.RaiseProposal(p)
	repo.seed(f)
	srv := authedServer(t, repo, "key-7")

	// The body claims to be someone else entirely. The principal wins.
	if status, _ := do(t, http.MethodPost, srv.URL+"/findings/fnd-1/proposals/p1/accept",
		map[string]any{"actor_id": "somebody.else@example.com"}); status != http.StatusNoContent {
		t.Fatalf("accept status = %d, want 204", status)
	}
	if got := decidedIDOf(t, repo, "fnd-1", "p1"); got != "key:key-7" {
		t.Errorf("decided_by = %q, want key:key-7 — a claimed identity must never beat a verified one", got)
	}
}

// With auth DISABLED (single-context dev) the declared id is accepted, because that path is
// supported by design — but it is MARKED, so a dev decision can never be read as authenticated.
// This is the half that matters for the 138: had it existed, they would have been recorded as
// `dev:your.name@example.com`, still a placeholder but visibly unverified.
func TestDecisionActorIsMarkedWhenUnauthenticated(t *testing.T) {
	repo := newRepo()
	f := identified(t, "fnd-1", "rel-1", "fl-1", "CVE-1")
	p, _ := domain.NewGovernanceProposal("p1", human, domain.StanceAffected, "x", fixedClock{}.Now(), value.TrustAsserted)
	_ = f.RaiseProposal(p)
	repo.seed(f)
	srv := server(t, repo, fakeProjection{})

	if status, _ := do(t, http.MethodPost, srv.URL+"/findings/fnd-1/proposals/p1/accept",
		map[string]any{"actor_id": "alice"}); status != http.StatusNoContent {
		t.Fatalf("accept status = %d, want 204", status)
	}
	if got := decidedIDOf(t, repo, "fnd-1", "p1"); got != "dev:alice" {
		t.Errorf("decided_by = %q, want dev:alice — an unverified identity must be marked as one", got)
	}
}

// A caller cannot FORGE authenticated provenance by sending the prefix itself: the dev marker is
// applied to whatever arrives, so "key:key-7" becomes "dev:key:key-7" rather than impersonating
// a principal. The prefix is a server-side fact, not a claimable string.
func TestDecisionActorCannotForgeAuthenticatedPrefix(t *testing.T) {
	repo := newRepo()
	f := identified(t, "fnd-1", "rel-1", "fl-1", "CVE-1")
	p, _ := domain.NewGovernanceProposal("p1", human, domain.StanceAffected, "x", fixedClock{}.Now(), value.TrustAsserted)
	_ = f.RaiseProposal(p)
	repo.seed(f)
	srv := server(t, repo, fakeProjection{})

	if status, _ := do(t, http.MethodPost, srv.URL+"/findings/fnd-1/proposals/p1/accept",
		map[string]any{"actor_id": "key:key-7"}); status != http.StatusNoContent {
		t.Fatalf("accept status = %d, want 204", status)
	}
	if got := decidedIDOf(t, repo, "fnd-1", "p1"); got != "dev:key:key-7" {
		t.Errorf("decided_by = %q, want dev:key:key-7 — the authenticated prefix must not be claimable", got)
	}
}

// A whitespace-only actor_id is no identity at all, and with auth disabled there is nothing to
// fall back to. 400, rather than recording a blank or a `dev:` with nothing after it.
func TestDecisionActorRejectsBlankIdentity(t *testing.T) {
	repo := newRepo()
	f := identified(t, "fnd-1", "rel-1", "fl-1", "CVE-1")
	p, _ := domain.NewGovernanceProposal("p1", human, domain.StanceAffected, "x", fixedClock{}.Now(), value.TrustAsserted)
	_ = f.RaiseProposal(p)
	repo.seed(f)
	srv := server(t, repo, fakeProjection{})

	if status, _ := do(t, http.MethodPost, srv.URL+"/findings/fnd-1/proposals/p1/accept",
		map[string]any{"actor_id": "   "}); status != http.StatusBadRequest {
		t.Error("a whitespace-only actor_id must be refused, not recorded")
	}
}

// The PROPOSER path carries the same binding. It used to default the id to the literal "api" —
// provenance fabricated from no input at all — so with auth on it now records the principal, and
// with auth off an undeclared proposer is honestly `dev:api`.
func TestProposerActorIsBoundToAuthenticatedPrincipal(t *testing.T) {
	repo := newRepo()
	repo.seed(identified(t, "fnd-1", "rel-1", "fl-1", "CVE-1"))
	srv := authedServer(t, repo, "key-9")

	if status, _ := do(t, http.MethodPost, srv.URL+"/findings/fnd-1/proposals",
		map[string]any{"stance": "affected", "proposer_id": "pretend"}); status != http.StatusCreated {
		t.Fatalf("raise status = %d, want 201", status)
	}
	props := repo.byID["fnd-1"].Proposals()
	if got := props[len(props)-1].Proposer().ID; got != "key:key-9" {
		t.Errorf("proposer = %q, want key:key-9", got)
	}

	repo2 := newRepo()
	repo2.seed(identified(t, "fnd-2", "rel-1", "fl-1", "CVE-1"))
	open := server(t, repo2, fakeProjection{})
	if status, _ := do(t, http.MethodPost, open.URL+"/findings/fnd-2/proposals",
		map[string]any{"stance": "affected"}); status != http.StatusCreated {
		t.Fatalf("raise status = %d, want 201", status)
	}
	p2 := repo2.byID["fnd-2"].Proposals()
	if got := p2[len(p2)-1].Proposer().ID; got != "dev:api" {
		t.Errorf("proposer = %q, want dev:api — an undeclared proposer must not read as a real one", got)
	}
}

func (r *fakeRepo) ReleaseScope(_ context.Context, _ string) (value.ProductScope, error) {
	return r.releaseScope, nil
}

// The Attribution projection on the wire (EDR-ATTRIBUTION-01 D10/D11/D14). Both sides are named,
// `unresolved_because` carries only what varies, and the whole structure is absent when Knowledge
// did not answer — an outage must not read as "the carrier question was settled".
func TestGetFindingAssessment_Attribution(t *testing.T) {
	newSrv := func(t *testing.T, kr app.FaultlineKnowledgeReader) *httptest.Server {
		t.Helper()
		repo := newRepo()
		f := identified(t, "fnd-1", "rel-1", "fl-1", "CVE-2026-33006")
		_, _ = f.AbsorbComponent(domain.MatchedComponent{
			PURL: "pkg:rpm/rocky/httpd@2.4.37", Name: "httpd", ClaimClass: domain.ClaimScope,
		})
		repo.seed(f)
		read := app.NewReadService(repo, fakeProjection{}, nil, 0)
		if kr != nil {
			read = read.WithKnowledge(kr)
		}
		srv := httptest.NewServer(govhttp.NewHandler(
			app.NewFindingService(repo, &seqIDs{}, fixedClock{}), read).Router())
		t.Cleanup(srv.Close)
		return srv
	}

	t.Run("unresolved names both sides", func(t *testing.T) {
		srv := newSrv(t, stubKnowledgeReader{k: app.FaultlineKnowledge{
			FaultlineID: "fl-1", CVE: "CVE-2026-33006", CarrierProducts: []string{"http_server"},
		}})
		status, body := do(t, http.MethodGet, srv.URL+"/findings/fnd-1/assessment", nil)
		if status != http.StatusOK {
			t.Fatalf("status = %d: %s", status, body)
		}
		var v struct {
			Attribution struct {
				Status            string   `json:"status"`
				Carriers          []string `json:"carriers"`
				Components        []string `json:"components"`
				UnresolvedBecause []string `json:"unresolved_because"`
			} `json:"attribution"`
			Knowledge struct {
				CarrierProducts []string `json:"carrier_products"`
			} `json:"knowledge"`
		}
		if err := json.Unmarshal(body, &v); err != nil {
			t.Fatalf("decode: %v; body=%s", err, body)
		}
		if v.Attribution.Status != "unresolved" {
			t.Errorf("status = %q, want unresolved", v.Attribution.Status)
		}
		if len(v.Attribution.Carriers) != 1 || v.Attribution.Carriers[0] != "http_server" {
			t.Errorf("carriers = %v, want the card's carrier named", v.Attribution.Carriers)
		}
		if len(v.Attribution.Components) != 1 || v.Attribution.Components[0] != "httpd" {
			t.Errorf("components = %v, want the installed side named", v.Attribution.Components)
		}
		if len(v.Attribution.UnresolvedBecause) == 0 {
			t.Error("unresolved_because is empty — the reviewer is left inferring the gap again")
		}
		if len(v.Knowledge.CarrierProducts) != 1 {
			t.Errorf("knowledge.carrier_products = %v, want the card's list carried through",
				v.Knowledge.CarrierProducts)
		}
	})

	t.Run("omitted when knowledge is unavailable", func(t *testing.T) {
		srv := newSrv(t, stubKnowledgeReader{err: errors.New("knowledge down")})
		status, body := do(t, http.MethodGet, srv.URL+"/findings/fnd-1/assessment", nil)
		if status != http.StatusOK {
			t.Fatalf("status = %d: %s", status, body)
		}
		if strings.Contains(string(body), `"attribution"`) {
			t.Errorf("attribution must be absent when it could not be derived; body=%s", string(body))
		}
	})
}

// EDR-VEX-02 validation 7 — the three outcomes on the wire, for a Rocky 8 release (an el8
// component places it): a RHEL 8 `fixed` statement applies and carries its advisory and build;
// statements about other products only all read not_applicable; no statement at all is an
// empty list, which the drawer renders as silence, never as a clearance.
func TestGetFindingAssessment_VendorStatementOutcomes(t *testing.T) {
	newSrv := func(t *testing.T, apps []app.Applicability) *httptest.Server {
		t.Helper()
		repo := newRepo()
		f := identified(t, "fnd-1", "rel-1", "fl-1", "CVE-2022-30632")
		_, _ = f.AbsorbComponent(domain.MatchedComponent{PURL: "pkg:rpm/rocky/git-lfs@2.13.3-2.el8", Name: "git-lfs", Version: "2.13.3-2.el8", Ecosystem: "rpm"})
		repo.seed(f)
		write := app.NewFindingService(repo, &seqIDs{}, fixedClock{})
		read := app.NewReadService(repo, fakeProjection{}, nil, 0).WithKnowledge(stubKnowledgeReader{k: app.FaultlineKnowledge{FaultlineID: "fl-1", CVE: "CVE-2022-30632", Applicabilities: apps}})
		srv := httptest.NewServer(govhttp.NewHandler(write, read).Router())
		t.Cleanup(srv.Close)
		return srv
	}
	type stmt struct {
		Package, Status, Advisory, FixedVersion, Applicability string
		ScopeMajor                                             string `json:"scope_major"`
		CoversComponent                                        *bool  `json:"covers_component"`
	}
	fetch := func(t *testing.T, srv *httptest.Server) []stmt {
		t.Helper()
		status, body := do(t, http.MethodGet, srv.URL+"/findings/fnd-1/assessment", nil)
		if status != http.StatusOK {
			t.Fatalf("status = %d: %s", status, body)
		}
		var v struct {
			VendorStatements []struct {
				Package, Status, Advisory, Applicability string
				FixedVersion                             string `json:"fixed_version"`
				ScopeMajor                               string `json:"scope_major"`
				CoversComponent                          *bool  `json:"covers_component"`
			} `json:"vendor_statements"`
		}
		if err := json.Unmarshal(body, &v); err != nil {
			t.Fatalf("decode: %v", err)
		}
		out := make([]stmt, 0, len(v.VendorStatements))
		for _, s := range v.VendorStatements {
			out = append(out, stmt{s.Package, s.Status, s.Advisory, s.FixedVersion, s.Applicability, s.ScopeMajor, s.CoversComponent})
		}
		return out
	}
	el := func(pkg, status, major string) app.Applicability {
		return app.Applicability{Package: pkg, Status: status, Justification: "Red Hat: " + status, Scope: value.ProductScope{Family: value.FamilyEnterpriseLinux, Major: major}}
	}

	t.Run("RHEL 8 fixed statement applies with its advisory", func(t *testing.T) {
		fixed := el("git-lfs", "fixed", "8")
		fixed.Advisory, fixed.FixedVersion = "RHSA-2022:7129", "git-lfs-0:2.13.3-3.el8_6"
		got := fetch(t, newSrv(t, []app.Applicability{el("conmon", "not_affected", "9"), fixed}))
		if len(got) != 2 || got[1].Applicability != "applicable" || got[1].Advisory != "RHSA-2022:7129" || got[1].FixedVersion != "git-lfs-0:2.13.3-3.el8_6" || got[1].Status != "fixed" {
			t.Fatalf("statements = %+v, want the RHEL 8 fixed one applicable with advisory and build", got)
		}
		if got[0].Applicability != "not_applicable" {
			t.Errorf("the RHEL 9 statement = %+v, want not_applicable", got[0])
		}
	})
	t.Run("other products only", func(t *testing.T) {
		got := fetch(t, newSrv(t, []app.Applicability{el("conmon", "not_affected", "9"), {Package: "qpid-proton", Status: "not_affected", Justification: "Red Hat: not affected in OpenStack", Scope: value.ProductScope{Family: "openstack", Major: "16.2"}}}))
		if len(got) != 2 {
			t.Fatalf("statements = %+v", got)
		}
		for _, s := range got {
			if s.Applicability != "not_applicable" {
				t.Errorf("%+v, want not_applicable", s)
			}
		}
	})
	// EDR-VEX-02 D23: the second facet is on the wire — true for this finding's package, false
	// for an applicable statement about another package, always present.
	t.Run("covers_component on the wire", func(t *testing.T) {
		got := fetch(t, newSrv(t, []app.Applicability{el("git-lfs", "fixed", "8"), el("git", "not_affected", "8")}))
		if len(got) != 2 || got[0].CoversComponent == nil || !*got[0].CoversComponent || got[1].CoversComponent == nil || *got[1].CoversComponent {
			t.Fatalf("statements = %+v, want covers_component true for git-lfs and false for git", got)
		}
		if got[1].Applicability != "applicable" {
			t.Errorf("the other-package statement = %+v, want applicable (scope matches) with covers_component false", got[1])
		}
	})
	// EDR-VEX-02 D27: whether the vendor's not_affected settles the finding, and what is missing.
	t.Run("vendor_not_affected on the wire", func(t *testing.T) {
		for want, apps := range map[string][]app.Applicability{
			`"vendor_not_affected":{"settles_finding":true}`:              {el("git-lfs", "not_affected", "8")},
			`"vendor_not_affected":{"gap":"the vendor also says affected`: {el("git-lfs", "not_affected", "8"), el("git-lfs", "affected", "8")},
		} {
			if _, body := do(t, http.MethodGet, newSrv(t, apps).URL+"/findings/fnd-1/assessment", nil); !strings.Contains(string(body), want) {
				t.Errorf("body = %s, want %s", body, want)
			}
		}
		if _, body := do(t, http.MethodGet, newSrv(t, []app.Applicability{el("git", "not_affected", "8")}).URL+"/findings/fnd-1/assessment", nil); strings.Contains(string(body), "vendor_not_affected") {
			t.Errorf("body = %s, want no vendor_not_affected when no statement names a component", body)
		}
	})
	t.Run("no statement at all", func(t *testing.T) {
		if got := fetch(t, newSrv(t, nil)); len(got) != 0 {
			t.Fatalf("statements = %+v, want none", got)
		}
	})
	// VEX-SCOPE-2: the release's own placement rides on the wire so the drawer can fold other
	// families and say "no statement covers this release" only for the release's own family.
	t.Run("release scope on the wire", func(t *testing.T) {
		srv := newSrv(t, []app.Applicability{el("git-lfs", "fixed", "8")})
		_, body := do(t, http.MethodGet, srv.URL+"/findings/fnd-1/assessment", nil)
		var v struct {
			ReleaseScope *struct{ Family, Major string } `json:"release_scope"`
		}
		if err := json.Unmarshal(body, &v); err != nil || v.ReleaseScope == nil || v.ReleaseScope.Family != "enterprise-linux" || v.ReleaseScope.Major != "8" {
			t.Fatalf("release_scope = %+v err=%v, want enterprise-linux 8", v.ReleaseScope, err)
		}
	})
}

// RF-2: a re-surfaced suppression is on the wire, on the Finding view and on the posture.
func TestDispositionStaleOnTheWire(t *testing.T) {
	repo := newRepo()
	f := identified(t, "fnd-1", "rel-1", "fl-1", "CVE-2024-1")
	p, _ := domain.NewGovernanceProposal("p1", human, domain.StanceNotAffected, "quiet", fixedClock{}.Now(), value.TrustAsserted)
	_ = f.RaiseProposal(p)
	_, _ = f.AcceptProposal("p1", human, fixedClock{}.Now())
	if !f.MarkDispositionStale("the review-by date on this decision has passed", fixedClock{}.Now().Add(time.Hour)) {
		t.Fatal("mark refused")
	}
	repo.seed(f)
	srv := server(t, repo, fakeProjection{posture: []app.PostureEntry{{
		FindingID: "fnd-1", Stance: domain.StanceNotAffected, HasPosition: true, BaseScore: 50,
		StaleSince: fixedClock{}.Now().Add(time.Hour), StaleReason: "the review-by date on this decision has passed",
	}}})

	_, body := do(t, http.MethodGet, srv.URL+"/findings/fnd-1", nil)
	var v struct {
		DispositionStale *struct {
			Since  string `json:"since"`
			Reason string `json:"reason"`
		} `json:"disposition_stale"`
	}
	if err := json.Unmarshal(body, &v); err != nil || v.DispositionStale == nil || v.DispositionStale.Reason == "" || v.DispositionStale.Since == "" {
		t.Fatalf("finding view disposition_stale = %+v err=%v: %s", v.DispositionStale, err, body)
	}
	_, body = do(t, http.MethodGet, srv.URL+"/releases/rel-1/posture", nil)
	var posture []struct {
		Residual         int `json:"residual_priority"`
		DispositionStale *struct {
			Reason string `json:"reason"`
		} `json:"disposition_stale"`
	}
	if err := json.Unmarshal(body, &posture); err != nil || len(posture) != 1 || posture[0].DispositionStale == nil || posture[0].Residual != 50 {
		t.Fatalf("posture = %+v err=%v: %s", posture, err, body)
	}
}

func ptrF(v float64) *float64 { return &v }
