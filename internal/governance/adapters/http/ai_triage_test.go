package http_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	govhttp "github.com/themis-project/themis/internal/governance/adapters/http"
	"github.com/themis-project/themis/internal/governance/adapters/http/gen"
	"github.com/themis-project/themis/internal/governance/app"
	"github.com/themis-project/themis/internal/governance/domain"
	"github.com/themis-project/themis/internal/kernel/value"
)

type memTriage struct {
	outcomes  []app.AITriageOutcome
	waiting   int
	err       error
	gotSince  time.Time
	gotLimit  int
	listCalls int
}

func (m *memTriage) RecordAITriageSkips(context.Context, time.Time) (int, error) { return 0, nil }
func (m *memTriage) AITriageCandidates(context.Context, []string, int) ([]app.AITriageCandidate, error) {
	return nil, nil
}
func (m *memTriage) RecordAITriageOutcome(context.Context, app.AITriageOutcome) error { return nil }
func (m *memTriage) AITriageOutcomeCounts(context.Context, time.Time) (map[string]int, error) {
	out := map[string]int{}
	for _, o := range m.outcomes {
		out[o.Outcome]++
	}
	return out, m.err
}
func (m *memTriage) AITriageWaiting(context.Context) (int, error) { return m.waiting, nil }
func (m *memTriage) AITriageOutcomes(_ context.Context, since time.Time, limit int) ([]app.AITriageOutcome, error) {
	m.listCalls++
	m.gotSince, m.gotLimit = since, limit
	return m.outcomes, nil
}

func (m *memTriage) AITriageForRelease(context.Context, string) (map[domain.FindingID]app.AITriageOutcome, error) {
	return nil, nil
}
func (m *memTriage) AITriageProposals(context.Context, domain.FindingID) ([]domain.ProposalID, error) {
	var out []domain.ProposalID
	for _, o := range m.outcomes {
		if o.ProposalID != "" {
			out = append(out, o.ProposalID)
		}
	}
	return out, m.err
}

type noAsk struct{}

func (noAsk) RecommendPositionExcept(context.Context, domain.FindingID, ...domain.Stance) (domain.ProposalID, bool, app.NoProposal, error) {
	return "", false, app.NoProposal{}, nil
}

func triageServer(t *testing.T, st *memTriage) *httptest.Server {
	t.Helper()
	repo := newRepo()
	h := govhttp.NewHandler(app.NewFindingService(repo, &seqIDs{}, fixedClock{}), app.NewReadService(repo, fakeProjection{}, nil, 0))
	if st != nil {
		h = h.WithAITriage(app.NewAITriageService(st, noAsk{}, fixedClock{}, app.AITriageConfig{Enabled: true, DailyLimit: 50}))
	}
	srv := httptest.NewServer(h.Router())
	t.Cleanup(srv.Close)
	return srv
}

func TestGetAITriage(t *testing.T) {
	at := time.Unix(1_699_990_000, 0).UTC()
	st := &memTriage{waiting: 7, outcomes: []app.AITriageOutcome{
		{FindingID: "F1", ReleaseID: "rel-1", CVE: "CVE-2026-0001", Bucket: "critical", PeriodStart: at, Outcome: app.AITriageProposed, ProposalID: "p-1", RecordedAt: at},
		{FindingID: "F2", ReleaseID: "rel-1", CVE: "CVE-2026-0002", Bucket: "high", PeriodStart: at, Outcome: app.AITriageNoAnswer, Reason: "insufficient", Detail: "no fix data", RecordedAt: at},
		{FindingID: "F3", ReleaseID: "rel-2", CVE: "CVE-2026-0003", Bucket: "high", PeriodStart: at, Outcome: app.AITriageSkipped, Reason: app.AITriageSkipSystemProposal, RecordedAt: at},
	}}
	srv := triageServer(t, st)
	code, body := do(t, http.MethodGet, srv.URL+"/ai-triage", nil)
	if code != http.StatusOK {
		t.Fatalf("status = %d %s", code, body)
	}
	var got gen.AITriageStatus
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if !got.Enabled || got.DailyLimit != 50 || got.AskedInWindow != 2 || got.Waiting != 7 || len(got.Outcomes) != 3 {
		t.Fatalf("status = %+v", got)
	}
	if got.Counts.Proposed != 1 || got.Counts.NoAnswer != 1 || got.Counts.Skipped != 1 {
		t.Fatalf("counts = %+v", got.Counts)
	}
	p := got.Outcomes[0]
	if p.FindingId != "F1" || p.Outcome != "proposed" || p.ProposalId == nil || *p.ProposalId != "p-1" || p.Reason != nil || p.Bucket != "critical" || !p.RecordedAt.Equal(at) {
		t.Fatalf("proposed = %+v", p)
	}
	n := got.Outcomes[1]
	if n.Reason == nil || *n.Reason != "insufficient" || n.Detail == nil || *n.Detail != "no fix data" || n.ProposalId != nil {
		t.Fatalf("no answer = %+v", n)
	}
	if st.gotLimit != app.DefaultAITriageOutcomeLimit || !st.gotSince.Equal(fixedClock{}.Now().Add(-app.AITriageWindow)) {
		t.Fatalf("defaults: since=%v limit=%d", st.gotSince, st.gotLimit)
	}

	// since and limit reach the read.
	since := "2023-11-01T00:00:00Z"
	if code, _ = do(t, http.MethodGet, srv.URL+"/ai-triage?since="+since+"&limit=5", nil); code != http.StatusOK {
		t.Fatalf("with params = %d", code)
	}
	if want, _ := time.Parse(time.RFC3339, since); !st.gotSince.Equal(want) || st.gotLimit != 5 {
		t.Fatalf("params: since=%v limit=%d", st.gotSince, st.gotLimit)
	}
	if code, _ = do(t, http.MethodGet, srv.URL+"/ai-triage?since=yesterday", nil); code != http.StatusBadRequest {
		t.Fatalf("bad since = %d", code)
	}

	st.err = errors.New("db down")
	if code, _ = do(t, http.MethodGet, srv.URL+"/ai-triage", nil); code != http.StatusInternalServerError {
		t.Fatalf("store error = %d", code)
	}
	if code, _ = do(t, http.MethodGet, triageServer(t, nil).URL+"/ai-triage", nil); code != http.StatusServiceUnavailable {
		t.Fatalf("not wired = %d", code)
	}
}

// D10 on the wire: the posture row carries the mark, and the Finding read names the proposal
// the breach worker asked for. Neither read fails when the mark cannot be read.
func TestAITriageMarkOnPostureAndFinding(t *testing.T) {
	at := time.Unix(1_699_990_000, 0).UTC()
	repo := newRepo()
	f := identified(t, "fnd-1", "rel-1", "fl-1", "CVE-2024-1")
	ai := domain.Actor{Kind: domain.ActorAI, ID: "recommend_position@v1"}
	for _, id := range []domain.ProposalID{"p-breach", "p-click"} {
		p, _ := domain.NewGovernanceProposal(id, ai, domain.StanceNotAffected, "r", fixedClock{}.Now(), value.TrustInferred)
		_ = f.RaiseProposal(p)
	}
	repo.seed(f)
	proj := fakeProjection{posture: []app.PostureEntry{
		{FindingID: "fnd-1", ReleaseID: "rel-1", CVE: "CVE-2024-1", BaseScore: 95,
			AITriage: &app.AITriageOutcome{Outcome: app.AITriageProposed, ProposalID: "p-breach", RecordedAt: at}},
		{FindingID: "fnd-2", ReleaseID: "rel-1", CVE: "CVE-2024-2", BaseScore: 75,
			AITriage: &app.AITriageOutcome{Outcome: app.AITriageNoAnswer, Reason: "insufficient", RecordedAt: at}},
		{FindingID: "fnd-3", ReleaseID: "rel-1", CVE: "CVE-2024-3", BaseScore: 75},
	}}
	st := &memTriage{outcomes: []app.AITriageOutcome{{FindingID: "fnd-1", Outcome: app.AITriageProposed, ProposalID: "p-breach"}}}
	h := govhttp.NewHandler(app.NewFindingService(repo, &seqIDs{}, fixedClock{}), app.NewReadService(repo, proj, nil, 0)).
		WithAITriage(app.NewAITriageService(st, noAsk{}, fixedClock{}, app.AITriageConfig{}))
	srv := httptest.NewServer(h.Router())
	t.Cleanup(srv.Close)

	_, body := do(t, http.MethodGet, srv.URL+"/releases/rel-1/posture", nil)
	var rows []gen.PostureEntry
	if err := json.Unmarshal(body, &rows); err != nil || len(rows) != 3 {
		t.Fatalf("posture = %s %v", body, err)
	}
	if m := rows[0].AiTriage; m == nil || m.Outcome != "proposed" || m.ProposalId == nil || *m.ProposalId != "p-breach" || m.Reason != nil || !m.RecordedAt.Equal(at) {
		t.Fatalf("proposed mark = %+v", m)
	}
	if m := rows[1].AiTriage; m == nil || m.Outcome != "no_answer" || m.Reason == nil || *m.Reason != "insufficient" || m.ProposalId != nil {
		t.Fatalf("no-answer mark = %+v", m)
	}
	if rows[2].AiTriage != nil {
		t.Fatalf("an unlooked Finding carries a mark: %+v", rows[2].AiTriage)
	}

	origins := func() map[string]string {
		_, body := do(t, http.MethodGet, srv.URL+"/findings/fnd-1", nil)
		var v gen.FindingView
		if err := json.Unmarshal(body, &v); err != nil || v.Proposals == nil || len(*v.Proposals) != 2 {
			t.Fatalf("finding = %s %v", body, err)
		}
		// The assessment carries the same Finding, so it says the same.
		_, abody := do(t, http.MethodGet, srv.URL+"/findings/fnd-1/assessment", nil)
		var a gen.FindingAssessment
		if err := json.Unmarshal(abody, &a); err != nil || a.Finding == nil || a.Finding.Proposals == nil {
			t.Fatalf("assessment = %s %v", abody, err)
		}
		for i, p := range *a.Finding.Proposals {
			if (p.Origin == nil) != ((*v.Proposals)[i].Origin == nil) {
				t.Fatalf("the assessment and the Finding disagree on proposal %d", i)
			}
		}
		out := map[string]string{}
		for _, p := range *v.Proposals {
			if p.Origin != nil {
				out[*p.Id] = string(*p.Origin)
			}
		}
		return out
	}
	if got := origins(); len(got) != 1 || got["p-breach"] != app.AITriageOriginSLABreach {
		t.Fatalf("origins = %v", got)
	}
	// The mark cannot be read: the Finding still answers, with no origin on any proposal.
	st.err = errors.New("db down")
	if got := origins(); len(got) != 0 {
		t.Fatalf("origins on a failed read = %v", got)
	}
}
