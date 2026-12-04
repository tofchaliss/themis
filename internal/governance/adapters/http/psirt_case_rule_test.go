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
	"github.com/themis-project/themis/internal/governance/app"
	"github.com/themis-project/themis/internal/governance/domain"
	"github.com/themis-project/themis/internal/platform/auth"
)

// ruleStore is the rule's settings and the signal list in memory.
type ruleStore struct {
	versions   []domain.CaseRuleVersion
	inForceErr error
	historyErr error
	saveErr    error
	signals    []app.CaseSignalRecord
	signalsErr error
	asked      [2]any
}

func (s *ruleStore) CaseRuleInForce(context.Context) (domain.CaseRuleVersion, bool, error) {
	if s.inForceErr != nil || len(s.versions) == 0 {
		return domain.CaseRuleVersion{}, false, s.inForceErr
	}
	return s.versions[len(s.versions)-1], true, nil
}

func (s *ruleStore) SaveCaseRule(_ context.Context, v domain.CaseRuleVersion) (domain.CaseRuleVersion, error) {
	if s.saveErr != nil {
		return domain.CaseRuleVersion{}, s.saveErr
	}
	v.Version = len(s.versions) + 1
	s.versions = append(s.versions, v)
	return v, nil
}

func (s *ruleStore) CaseRuleHistory(context.Context, int) ([]domain.CaseRuleVersion, error) {
	if s.historyErr != nil {
		return nil, s.historyErr
	}
	out := make([]domain.CaseRuleVersion, 0, len(s.versions))
	for i := len(s.versions) - 1; i >= 0; i-- {
		out = append(out, s.versions[i])
	}
	return out, nil
}

func (s *ruleStore) PendingCaseSignals(context.Context, int) ([]domain.CaseSignal, error) {
	return nil, nil
}

func (s *ruleStore) SettleCaseSignal(context.Context, int64, string, string, domain.CaseID, time.Time) error {
	return nil
}

func (s *ruleStore) CaseRuleFindings(context.Context, string) ([]domain.CaseRuleFinding, error) {
	return nil, nil
}

func (s *ruleStore) CaseSignals(_ context.Context, cve string, limit int) ([]app.CaseSignalRecord, error) {
	s.asked = [2]any{cve, limit}
	return s.signals, s.signalsErr
}

// serveRule serves the handler with the rule service; scopes nil = an auth-off node.
func serveRule(t *testing.T, st *ruleStore, scopes []string, wired bool) *httptest.Server {
	t.Helper()
	repo := newRepo()
	h := govhttp.NewHandler(app.NewFindingService(repo, &seqIDs{}, fixedClock{}), app.NewReadService(repo, fakeProjection{}, nil, 0))
	if wired {
		h = h.WithCaseRule(app.NewCaseRuleService(st, st, fixedClock{}))
	}
	router := h.Router()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if scopes != nil {
			r = r.WithContext(auth.WithPrincipal(r.Context(), auth.Principal{KeyID: "k-1", Name: "ci-key", Scopes: scopes}))
		}
		router.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv
}

type ruleVersionView struct {
	Version          int     `json:"version"`
	Enabled          bool    `json:"enabled"`
	OnSeverity       bool    `json:"on_severity"`
	OnKnownExploited bool    `json:"on_known_exploited"`
	SetBy            *string `json:"set_by"`
	SetAt            *string `json:"set_at"`
	Note             *string `json:"note"`
}

type ruleView struct {
	InForce ruleVersionView   `json:"in_force"`
	History []ruleVersionView `json:"history"`
}

func TestPSIRTCaseRule(t *testing.T) {
	st := &ruleStore{}
	admin := serveRule(t, st, []string{auth.ScopeAdmin}, true)
	url := admin.URL + "/psirt/case-rule"

	// Never set: version 0, off, no history.
	status, body := call(t, http.MethodGet, url, nil)
	var got ruleView
	if err := json.Unmarshal(body, &got); status != http.StatusOK || err != nil {
		t.Fatalf("GET = %d %s (%v)", status, body, err)
	}
	if got.InForce.Version != 0 || got.InForce.Enabled || got.InForce.SetBy != nil || got.InForce.SetAt != nil || len(got.History) != 0 {
		t.Fatalf("never set = %+v", got)
	}

	// Switched on for known exploited: the actor is the key, never the body.
	status, body = call(t, http.MethodPut, url, map[string]any{"enabled": true, "on_known_exploited": true, "note": "start small", "actor_id": "somebody-else"})
	if err := json.Unmarshal(body, &got); status != http.StatusOK || err != nil {
		t.Fatalf("PUT = %d %s (%v)", status, body, err)
	}
	if got.InForce.Version != 1 || !got.InForce.Enabled || got.InForce.OnSeverity || !got.InForce.OnKnownExploited ||
		got.InForce.SetBy == nil || *got.InForce.SetBy != "key:k-1" || got.InForce.Note == nil || *got.InForce.Note != "start small" || len(got.History) != 1 {
		t.Fatalf("after the first setting = %+v", got)
	}
	// Switched off again: both settings are kept, newest first.
	status, body = call(t, http.MethodPut, url, map[string]any{"enabled": false})
	if err := json.Unmarshal(body, &got); status != http.StatusOK || err != nil || got.InForce.Version != 2 || got.InForce.Enabled ||
		len(got.History) != 2 || got.History[0].Version != 2 || got.History[1].Version != 1 {
		t.Fatalf("after the second setting = %d %+v (%v)", status, got, err)
	}

	// Refusals.
	if status, _ := call(t, http.MethodPut, url, map[string]any{"enabled": true}); status != http.StatusBadRequest {
		t.Fatalf("on with no trigger = %d", status)
	}
	if status, _ := call(t, http.MethodPut, url, "{"); status != http.StatusBadRequest {
		t.Fatalf("broken body = %d", status)
	}
	reader := serveRule(t, st, []string{"product:p1"}, true)
	if status, _ := call(t, http.MethodPut, reader.URL+"/psirt/case-rule", map[string]any{"enabled": false}); status != http.StatusForbidden {
		t.Fatalf("a key that is not admin sets the rule = %d", status)
	}
	if status, _ := call(t, http.MethodGet, reader.URL+"/psirt/case-rule", nil); status != http.StatusOK {
		t.Fatalf("a read key reads the rule = %d", status)
	}
	// An auth-off node needs a declared actor.
	open := serveRule(t, st, nil, true)
	if status, _ := call(t, http.MethodPut, open.URL+"/psirt/case-rule", map[string]any{"enabled": false}); status != http.StatusBadRequest {
		t.Fatalf("auth off, no actor = %d", status)
	}
	if status, _ := call(t, http.MethodPut, open.URL+"/psirt/case-rule", map[string]any{"enabled": false, "actor_id": "dana"}); status != http.StatusOK ||
		st.versions[len(st.versions)-1].SetBy != "dev:dana" {
		t.Fatalf("auth off with an actor = %d, set by %q", status, st.versions[len(st.versions)-1].SetBy)
	}

	// Not wired: 503 on every route.
	bare := serveRule(t, st, []string{auth.ScopeAdmin}, false)
	for _, route := range [][2]string{{http.MethodGet, "/psirt/case-rule"}, {http.MethodPut, "/psirt/case-rule"}, {http.MethodGet, "/psirt/case-signals"}} {
		if status, _ := call(t, route[0], bare.URL+route[1], map[string]any{"enabled": false}); status != http.StatusServiceUnavailable {
			t.Fatalf("%s %s not wired = %d", route[0], route[1], status)
		}
	}

	// Store failures are 500s.
	st.saveErr = errors.New("db down")
	if status, _ := call(t, http.MethodPut, url, map[string]any{"enabled": false}); status != http.StatusInternalServerError {
		t.Fatalf("save fails = %d", status)
	}
	st.saveErr, st.historyErr = nil, errors.New("db down")
	if status, _ := call(t, http.MethodGet, url, nil); status != http.StatusInternalServerError {
		t.Fatalf("history fails = %d", status)
	}
	st.historyErr, st.inForceErr = nil, errors.New("db down")
	if status, _ := call(t, http.MethodGet, url, nil); status != http.StatusInternalServerError {
		t.Fatalf("in force fails = %d", status)
	}
}

func TestPSIRTCaseSignals(t *testing.T) {
	at := fixedClock{}.Now()
	st := &ruleStore{signals: []app.CaseSignalRecord{
		{CaseSignal: domain.CaseSignal{ID: 2, CVE: "CVE-2026-0001", Kind: domain.CaseSignalSeverity, From: "medium", To: "high", NotedAt: at},
			Settled: true, SettledAt: at, Outcome: domain.CaseSignalOpened, Reason: "severity: high (score 75)", CaseID: "case-1"},
		{CaseSignal: domain.CaseSignal{ID: 1, CVE: "CVE-2026-0001", Kind: domain.CaseSignalMatch, FindingID: "f1", NotedAt: at}},
	}}
	srv := serveRule(t, st, []string{"product:p1"}, true)
	status, body := call(t, http.MethodGet, srv.URL+"/psirt/case-signals?cve=cve-2026-0001&limit=7", nil)
	var got []struct {
		ID        int64   `json:"id"`
		CVE       string  `json:"cve"`
		FindingID *string `json:"finding_id"`
		Kind      string  `json:"kind"`
		From      *string `json:"from"`
		To        *string `json:"to"`
		Settled   bool    `json:"settled"`
		SettledAt *string `json:"settled_at"`
		Outcome   *string `json:"outcome"`
		Reason    *string `json:"reason"`
		CaseID    *string `json:"case_id"`
	}
	if err := json.Unmarshal(body, &got); status != http.StatusOK || err != nil || len(got) != 2 {
		t.Fatalf("GET = %d %s (%v)", status, body, err)
	}
	if st.asked != [2]any{"CVE-2026-0001", 7} {
		t.Fatalf("asked = %v", st.asked)
	}
	first, second := got[0], got[1]
	if !first.Settled || first.Outcome == nil || *first.Outcome != "opened" || first.SettledAt == nil || first.CaseID == nil || *first.CaseID != "case-1" ||
		first.From == nil || *first.From != "medium" || first.To == nil || *first.To != "high" || first.FindingID != nil {
		t.Fatalf("settled signal = %+v", first)
	}
	if second.Settled || second.Outcome != nil || second.SettledAt != nil || second.CaseID != nil || second.Reason != nil ||
		second.FindingID == nil || *second.FindingID != "f1" || second.Kind != "match" {
		t.Fatalf("open signal = %+v", second)
	}

	// No filter: the default limit.
	if status, _ := call(t, http.MethodGet, srv.URL+"/psirt/case-signals", nil); status != http.StatusOK || st.asked != [2]any{"", app.CaseSignalsDefaultLimit} {
		t.Fatalf("no filter = %d, asked %v", status, st.asked)
	}
	if status, _ := call(t, http.MethodGet, srv.URL+"/psirt/case-signals?cve=nope", nil); status != http.StatusBadRequest {
		t.Fatalf("bad CVE = %d", status)
	}
	st.signalsErr = errors.New("db down")
	if status, _ := call(t, http.MethodGet, srv.URL+"/psirt/case-signals", nil); status != http.StatusInternalServerError {
		t.Fatalf("read fails = %d", status)
	}
}
