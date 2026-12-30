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
