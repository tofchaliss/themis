package http_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	knhttp "github.com/themis-project/themis/internal/knowledge/adapters/http"
	"github.com/themis-project/themis/internal/knowledge/app"
	"github.com/themis-project/themis/internal/knowledge/domain"
	"github.com/themis-project/themis/internal/platform/auth"
)

// judgeMem is the judging's side of Knowledge's store over the same rows the matching and the
// alert read: a tie the engine is asked about is returned until it has an answer or a reason
// to wait on record.
type judgeMem struct {
	*psirtMem
	toJudgeErr error
}

func (m *judgeMem) AssociationsToJudge(_ context.Context, _ int, cve string, _ int) ([]domain.Association, error) {
	if m.toJudgeErr != nil {
		return nil, m.toJudgeErr
	}
	var out []domain.Association
	for _, a := range m.rows {
		if a.Judgeable() && (cve == "" || a.Key.CVE == cve) && a.Judgement.Code == "" && a.Judgement.Pending == "" {
			out = append(out, a)
		}
	}
	return out, nil
}

func (m *judgeMem) CardGathers(context.Context, []string) (map[string]domain.CardGather, error) {
	return map[string]domain.CardGather{}, nil
}

func (m *judgeMem) SaveCardGather(context.Context, domain.CardGather) error { return nil }

func (m *judgeMem) SaveJudgement(_ context.Context, id int64, j domain.AssociationJudgement, _ time.Time) error {
	m.rows[id-1].Judgement = j
	return nil
}

func (m *judgeMem) RequestCheck(_ context.Context, cve, identity, actor string, at time.Time) (int, error) {
	n := 0
	for i, a := range m.rows {
		if a.Active() && a.Evidence.Rung == domain.RungName && a.Key.CVE == cve && a.ComponentIdentity == identity {
			n++
			if a.CheckRequestedAt.IsZero() {
				m.rows[i].CheckRequestedAt, m.rows[i].CheckRequestedBy = at, actor
			}
		}
	}
	return n, nil
}

// noStamps is a Knowledge that holds no assessment inventory for any release. These tests wire
// no gather source and hold no card for the CVE, so a tie the engine is asked about waits for
// the card — which is all they need the engine to say.
type noStamps struct{}

func (noStamps) AdvanceInventory(context.Context, string, string, time.Time) (domain.InventoryStamp, error) {
	return domain.InventoryStamp{}, nil
}

func (noStamps) InventoryOf(context.Context, string) (domain.InventoryStamp, error) {
	return domain.InventoryStamp{}, nil
}

type noMatches struct{}

func (noMatches) RecordMatch(context.Context, app.Match) (bool, error) { return false, nil }

type checkWorld struct {
	srv   *httptest.Server
	h     *knhttp.Handler
	mem   *judgeMem
	src   *fakePublishedSrc
	judge *app.CandidateJudgeService
}

// checkServer serves the alert and the check over one store. The estate ships "libfoo", the
// index names it for CVE-2026-1, so one name-only match is in force.
func checkServer(t *testing.T, fence *app.FenceService) checkWorld {
	t.Helper()
	src := &fakePublishedSrc{rows: []app.PublishedCVE{{CVE: "CVE-2026-1", Published: time.Unix(1_700_000_000, 0).UTC(), Severity: "critical", Score: 9.8}}}
	svc, _, mem := psirtWithMatching(fakeWorldIndex{src: src}, true)
	repo := fakeRepo{card: sampleCard(t), found: true}
	jm := &judgeMem{psirtMem: mem}
	judge := app.NewCandidateJudgeService(jm, repo, nil, noStamps{}, psirtInv{}, noMatches{}, feedClock{}, 0)
	h := knhttp.NewHandler(app.NewReadService(repo, fakeProjection{}), app.NewFeedHealthService(fakeFeedStore{}, feedClock{})).
		WithPSIRT(svc).WithCandidateJudge(judge)
	if fence != nil {
		h = h.WithFence(fence)
	}
	srv := httptest.NewServer(asKey(h.Router()))
	t.Cleanup(srv.Close)
	return checkWorld{srv: srv, h: h, mem: jm, src: src, judge: judge}
}

type matchOut struct {
	Kind           string     `json:"kind"`
	VersionStatus  *string    `json:"version_status"`
	ReasonCode     *string    `json:"reason_code"`
	Pending        *string    `json:"pending"`
	CheckedAt      *time.Time `json:"checked_at"`
	CheckRequested *bool      `json:"check_requested"`
}

// theMatch reads the alert and returns its one match.
func (w checkWorld) theMatch(t *testing.T) matchOut {
	t.Helper()
	_, body := get(t, w.srv.URL+"/psirt/alerts")
	var out struct {
		Alerts []struct {
			Matches []matchOut `json:"matches"`
		} `json:"alerts"`
	}
	if err := json.Unmarshal(body, &out); err != nil || len(out.Alerts) != 1 || len(out.Alerts[0].Matches) != 1 {
		t.Fatalf("alerts: %v: %s", err, body)
	}
	return out.Alerts[0].Matches[0]
}

// EDR-PSIRT-02 D5 item 2: a person asks the engine to look at a name-only match. The request
// is recorded under the key and never the body, the answer says what the engine did, and the
// next read of the alert shows the match as it is now.
func TestCheckPSIRTMatch(t *testing.T) {
	w := checkServer(t, nil)
	u := w.srv.URL + "/psirt/checks"

	m := w.theMatch(t)
	if m.Kind != "name" || m.VersionStatus == nil || *m.VersionStatus != "unknown" || m.Pending == nil || *m.Pending != "person" ||
		m.ReasonCode != nil || m.CheckedAt != nil || m.CheckRequested != nil || w.src.calls != 1 {
		t.Fatalf("a name match nobody asked about waits for a person: %+v (index reads %d)", m, w.src.calls)
	}

	body := `{"cve":"cve-2026-1","component_identity":"name:libfoo","actor_id":"somebody-else"}`
	s, raw := call(t, http.MethodPost, u, auth.ScopeAdmin, body)
	var res struct {
		Matches     int `json:"matches"`
		Fetched     int `json:"fetched"`
		Affected    int `json:"affected"`
		NotAffected int `json:"not_affected"`
		CannotTell  int `json:"cannot_tell"`
		Waiting     int `json:"waiting"`
	}
	if err := json.Unmarshal(raw, &res); err != nil || s != http.StatusOK {
		t.Fatalf("check: status %d, %v: %s", s, err, raw)
	}
	if res.Matches != 1 || res.Waiting != 1 || res.Fetched+res.Affected+res.NotAffected+res.CannotTell != 0 {
		t.Errorf("check = %+v", res)
	}
	if by := w.mem.rows[0].CheckRequestedBy; by != "key:k-admin" {
		t.Errorf("asked by %q, want the key", by)
	}
	m = w.theMatch(t)
	if m.Pending == nil || *m.Pending != "card" || m.CheckRequested == nil || !*m.CheckRequested || w.src.calls != 2 {
		t.Errorf("after the check the match waits for the card: %+v (index reads %d)", m, w.src.calls)
	}

	// Asked again: nothing new to judge, and the request alone still drops the kept answers.
	if s, raw = call(t, http.MethodPost, u, auth.ScopeAdmin, body); s != http.StatusOK {
		t.Fatalf("second check: status %d: %s", s, raw)
	}
	if w.theMatch(t); w.src.calls != 3 {
		t.Errorf("index reads after the second check = %d", w.src.calls)
	}

	// The engine's answer is stated with its code and when it was given.
	at := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	w.mem.rows[0].Judgement = domain.AssociationJudgement{Code: domain.ReasonOutOfRange, JudgedAt: at}
	if s, raw = call(t, http.MethodPost, u, "", body); s != http.StatusOK {
		t.Fatalf("auth off: status %d: %s", s, raw)
	}
	m = w.theMatch(t)
	if m.VersionStatus == nil || *m.VersionStatus != "not_affected" || m.ReasonCode == nil || *m.ReasonCode != "out_of_range" ||
		m.Pending != nil || m.CheckedAt == nil || !m.CheckedAt.Equal(at) {
		t.Errorf("an answered match = %+v", m)
	}
}

func TestCheckPSIRTMatch_Refusals(t *testing.T) {
	w := checkServer(t, nil)
	u := w.srv.URL + "/psirt/checks"
	good := `{"cve":"CVE-2026-1","component_identity":"name:libfoo"}`
	for name, c := range map[string]struct {
		scope, body string
		want        int
	}{
		"a read key":         {auth.ScopeRead, good, http.StatusForbidden},
		"not JSON":           {auth.ScopeAdmin, `{`, http.StatusBadRequest},
		"no CVE":             {auth.ScopeAdmin, `{"cve":" ","component_identity":"name:libfoo"}`, http.StatusBadRequest},
		"no such name match": {auth.ScopeAdmin, `{"cve":"CVE-2026-1","component_identity":"name:other"}`, http.StatusNotFound},
	} {
		if s, raw := call(t, http.MethodPost, u, c.scope, c.body); s != c.want {
			t.Errorf("%s: status %d, want %d: %s", name, s, c.want, raw)
		}
	}
	if w.theMatch(t); w.src.calls != 1 {
		t.Fatalf("index reads = %d", w.src.calls)
	}

	// The store fails after the request was recorded: an error, and what is kept stays.
	w.mem.toJudgeErr = errors.New("db down")
	if s, raw := call(t, http.MethodPost, u, auth.ScopeAdmin, good); s != http.StatusInternalServerError {
		t.Errorf("store down: status %d: %s", s, raw)
	}
	w.mem.toJudgeErr = app.ErrAssessmentFenced
	if s, raw := call(t, http.MethodPost, u, auth.ScopeAdmin, good); s != http.StatusConflict {
		t.Errorf("fenced while judging: status %d: %s", s, raw)
	}
	if w.theMatch(t); w.src.calls != 1 {
		t.Errorf("a refused check keeps the answer: index reads %d", w.src.calls)
	}

	// A process the fence holds out records no request it cannot serve.
	held := checkServer(t, app.NewFenceService(&fenceMem{}, feedClock{}, domain.VerdictGeneration))
	if s, raw := call(t, http.MethodPost, held.srv.URL+"/psirt/checks", auth.ScopeAdmin, good); s != http.StatusConflict {
		t.Errorf("held out: status %d: %s", s, raw)
	}
	if !held.mem.rows[0].CheckRequestedAt.IsZero() {
		t.Error("a held-out process recorded the request")
	}
	// A process that assesses serves it.
	fence := app.NewFenceService(&fenceMem{}, feedClock{}, domain.VerdictGeneration)
	if _, err := fence.Startup(context.Background()); err != nil {
		t.Fatal(err)
	}
	if s, raw := call(t, http.MethodPost, checkServer(t, fence).srv.URL+"/psirt/checks", auth.ScopeAdmin, good); s != http.StatusOK {
		t.Errorf("assessing: status %d: %s", s, raw)
	}

	// Not wired on this node.
	plain := psirtServer(t, w.src, true)
	if s, raw := call(t, http.MethodPost, plain.URL+"/psirt/checks", auth.ScopeAdmin, good); s != http.StatusServiceUnavailable {
		t.Errorf("unwired: status %d: %s", s, raw)
	}
}

// The background judging drops the kept alert answers only when a match now states another
// answer than before; a pass that judged nothing, or failed before it judged, keeps them.
func TestJudgePSIRT(t *testing.T) {
	ctx := context.Background()
	w := checkServer(t, nil)
	pass := w.h.JudgePSIRT(w.judge)
	reads := func() int {
		w.theMatch(t)
		return w.src.calls
	}
	if reads() != 1 {
		t.Fatalf("first read: %d index reads", w.src.calls)
	}
	if rep, err := pass(ctx); err != nil || rep.Ties != 0 || reads() != 1 {
		t.Errorf("nobody asked, nothing judged: %+v, %v, index reads %d", rep, err, w.src.calls)
	}
	w.mem.rows[0].CheckRequestedAt = time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	if rep, err := pass(ctx); err != nil || rep.Ties != 1 || rep.Changed != 1 || reads() != 2 {
		t.Errorf("a new reason to wait drops the answer: %+v, %v, index reads %d", rep, err, w.src.calls)
	}
	if rep, err := pass(ctx); err != nil || rep.Changed != 0 || reads() != 2 {
		t.Errorf("a pass that changed nothing keeps the answer: %+v, %v, index reads %d", rep, err, w.src.calls)
	}
	w.mem.toJudgeErr = errors.New("db down")
	if _, err := pass(ctx); err == nil || reads() != 2 {
		t.Errorf("a failed pass keeps the answer: %v, index reads %d", err, w.src.calls)
	}
}
