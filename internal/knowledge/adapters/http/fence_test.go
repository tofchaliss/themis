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

// fenceMem is the fence row and its audit with the store's contract: a refused change writes
// nothing, and the decision is the domain's.
type fenceMem struct {
	rec    app.FenceRecord
	seeded bool
	audit  []app.FenceAuditEntry
	err    error
}

func (m *fenceMem) EnsureFence(_ context.Context, implemented int, at time.Time) (app.FenceRecord, domain.FenceAction, error) {
	if !m.seeded {
		m.seeded, m.rec = true, app.FenceRecord{Fence: domain.Fence{Generation: implemented}, AdvancedAt: at}
	}
	return m.rec, m.rec.StartupAction(implemented), nil
}

func (m *fenceMem) FenceState(context.Context) (app.FenceRecord, bool, error) {
	return m.rec, m.seeded, m.err
}

func (m *fenceMem) FenceAudit(context.Context, int) ([]app.FenceAuditEntry, error) {
	return m.audit, nil
}

func (m *fenceMem) change(c domain.FenceChange, at time.Time, action string,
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
	m.rec = app.FenceRecord{Fence: next, AdvancedAt: m.rec.AdvancedAt}
	if next.Pinned {
		m.rec.PinnedBy, m.rec.PinnedAt, m.rec.PinnedReason = c.ActorID, at, c.Reason
	}
	return m.rec, nil
}

func (m *fenceMem) LowerFence(_ context.Context, c domain.FenceChange, at time.Time) (app.FenceRecord, error) {
	return m.change(c, at, app.FenceLowered, domain.Fence.Lower)
}

func (m *fenceMem) UnpinFence(_ context.Context, c domain.FenceChange, at time.Time) (app.FenceRecord, error) {
	return m.change(c, at, app.FenceUnpinned, domain.Fence.Unpin)
}

type fenceOut struct {
	Seeded       bool       `json:"seeded"`
	Generation   *int       `json:"generation"`
	Pinned       *bool      `json:"pinned"`
	AdvancedAt   *time.Time `json:"advanced_at"`
	PinnedBy     *string    `json:"pinned_by"`
	PinnedAt     *time.Time `json:"pinned_at"`
	PinnedReason *string    `json:"pinned_reason"`
	Implemented  int        `json:"implemented_generation"`
	Startup      *string    `json:"startup"`
	Assesses     bool       `json:"assesses"`
	Audit        []struct {
		ID             int64     `json:"id"`
		Action         string    `json:"action"`
		FromGeneration int       `json:"from_generation"`
		ToGeneration   int       `json:"to_generation"`
		Pinned         bool      `json:"pinned"`
		ActorID        string    `json:"actor_id"`
		Reason         string    `json:"reason"`
		At             time.Time `json:"at"`
	} `json:"audit"`
}

func fenceServer(t *testing.T, mem *fenceMem, implemented int) (*httptest.Server, *app.FenceService) {
	t.Helper()
	repo := fakeRepo{card: sampleCard(t), found: true}
	svc := app.NewFenceService(mem, feedClock{}, implemented)
	h := knhttp.NewHandler(app.NewReadService(repo, fakeProjection{}), app.NewFeedHealthService(fakeFeedStore{}, feedClock{})).WithFence(svc)
	srv := httptest.NewServer(asKey(h.Router()))
	t.Cleanup(srv.Close)
	return srv, svc
}

func readFence(t *testing.T, status int, raw []byte, want int) fenceOut {
	t.Helper()
	var out fenceOut
	if err := json.Unmarshal(raw, &out); err != nil || status != want {
		t.Fatalf("status %d (want %d), %v: %s", status, want, err, raw)
	}
	return out
}

// EDR-PSIRT-02 D9: the fence is readable by anyone who may read; lowering and unpinning are an
// admin's, are recorded against the key and never against a field of the body, and answer with
// the row they left and its audit.
func TestVerdictFence_ReadLowerUnpin(t *testing.T) {
	mem := &fenceMem{}
	srv, svc := fenceServer(t, mem, 12)
	u := srv.URL + "/verdict-fence"

	// Before any process started on this database there is no generation to state.
	s, raw := call(t, http.MethodGet, u, auth.ScopeRead, "")
	if out := readFence(t, s, raw, http.StatusOK); out.Seeded || out.Generation != nil || out.Pinned != nil || out.Startup != nil ||
		out.Assesses || out.Implemented != 12 || out.Audit == nil || len(out.Audit) != 0 {
		t.Errorf("unseeded fence = %s", raw)
	}

	if _, err := svc.Startup(context.Background()); err != nil {
		t.Fatal(err)
	}
	s, raw = call(t, http.MethodGet, u, auth.ScopeRead, "")
	out := readFence(t, s, raw, http.StatusOK)
	if !out.Seeded || out.Generation == nil || *out.Generation != 12 || out.Pinned == nil || *out.Pinned || out.AdvancedAt == nil ||
		out.Startup == nil || *out.Startup != "assess" || !out.Assesses || out.PinnedBy != nil || out.PinnedAt != nil {
		t.Errorf("seeded fence = %s", raw)
	}

	lower := `{"expected_generation":12,"to_generation":11,"reason":"generation 12 clears too much","actor_id":"somebody-else"}`
	s, raw = call(t, http.MethodPost, u+"/lower", auth.ScopeAdmin, lower)
	out = readFence(t, s, raw, http.StatusOK)
	if *out.Generation != 11 || !*out.Pinned || out.PinnedBy == nil || *out.PinnedBy != "key:k-admin" || out.PinnedAt == nil ||
		out.PinnedReason == nil || *out.PinnedReason != "generation 12 clears too much" {
		t.Errorf("lowered fence = %s", raw)
	}
	if len(out.Audit) != 1 || out.Audit[0].Action != "lowered" || out.Audit[0].FromGeneration != 12 || out.Audit[0].ToGeneration != 11 ||
		!out.Audit[0].Pinned || out.Audit[0].ActorID != "key:k-admin" || out.Audit[0].Reason != "generation 12 clears too much" {
		t.Errorf("audit after the lowering = %+v", out.Audit)
	}

	// Auth off on this node: there is no principal, and the record says so.
	s, raw = call(t, http.MethodPost, u+"/unpin", "", `{"expected_generation":11,"reason":"fixed in 13"}`)
	out = readFence(t, s, raw, http.StatusOK)
	if *out.Generation != 11 || *out.Pinned || out.PinnedBy != nil || len(out.Audit) != 2 ||
		out.Audit[0].Action != "unpinned" || out.Audit[0].ActorID != "dev:unauthenticated" {
		t.Errorf("unpinned fence = %s", raw)
	}
}

// The floor is admin and nothing less, and a refusal writes nothing: a malformed request is the
// caller's (400), and a request about a fence that is not in the state the operator saw is a
// conflict (409).
func TestVerdictFence_RefusalsAndFailures(t *testing.T) {
	mem := &fenceMem{}
	srv, svc := fenceServer(t, mem, 12)
	if _, err := svc.Startup(context.Background()); err != nil {
		t.Fatal(err)
	}
	lower, unpin := srv.URL+"/verdict-fence/lower", srv.URL+"/verdict-fence/unpin"
	ok := `{"expected_generation":12,"to_generation":11,"reason":"roll back"}`
	for name, tc := range map[string]struct {
		url, scope, body string
		want             int
	}{
		"lower, product key":      {lower, auth.ProductScopePrefix + "p1", ok, http.StatusForbidden},
		"lower, read key":         {lower, auth.ScopeRead, ok, http.StatusForbidden},
		"unpin, read key":         {unpin, auth.ScopeRead, `{"expected_generation":12,"reason":"x"}`, http.StatusForbidden},
		"lower, bad body":         {lower, auth.ScopeAdmin, `{`, http.StatusBadRequest},
		"unpin, bad body":         {unpin, auth.ScopeAdmin, `{`, http.StatusBadRequest},
		"lower, no reason":        {lower, auth.ScopeAdmin, `{"expected_generation":12,"to_generation":11,"reason":" "}`, http.StatusBadRequest},
		"lower, no generation":    {lower, auth.ScopeAdmin, `{"expected_generation":12,"to_generation":0,"reason":"x"}`, http.StatusBadRequest},
		"lower, fence moved":      {lower, auth.ScopeAdmin, `{"expected_generation":13,"to_generation":11,"reason":"x"}`, http.StatusConflict},
		"lower, would raise":      {lower, auth.ScopeAdmin, `{"expected_generation":12,"to_generation":13,"reason":"x"}`, http.StatusConflict},
		"unpin, nothing to clear": {unpin, auth.ScopeAdmin, `{"expected_generation":12,"reason":"x"}`, http.StatusConflict},
	} {
		if s, raw := call(t, http.MethodPost, tc.url, tc.scope, tc.body); s != tc.want {
			t.Errorf("%s: status %d, want %d: %s", name, s, tc.want, raw)
		}
	}
	if len(mem.audit) != 0 || mem.rec.Generation != 12 || mem.rec.Pinned {
		t.Errorf("a refused change left a trace: fence %+v, audit %+v", mem.rec, mem.audit)
	}

	mem.err = errors.New("db down")
	if s, _ := call(t, http.MethodPost, lower, auth.ScopeAdmin, ok); s != http.StatusInternalServerError {
		t.Errorf("store down on a change = %d, want 500", s)
	}
	if s, _ := call(t, http.MethodGet, srv.URL+"/verdict-fence", auth.ScopeRead, ""); s != http.StatusInternalServerError {
		t.Errorf("store down on a read = %d, want 500", s)
	}

	// A node without the fence says so on every route.
	repo := fakeRepo{card: sampleCard(t), found: true}
	bare := httptest.NewServer(knhttp.NewHandler(app.NewReadService(repo, fakeProjection{}), app.NewFeedHealthService(fakeFeedStore{}, feedClock{})).Router())
	defer bare.Close()
	for _, r := range []struct{ method, path string }{
		{http.MethodGet, "/verdict-fence"}, {http.MethodPost, "/verdict-fence/lower"}, {http.MethodPost, "/verdict-fence/unpin"},
	} {
		if s, _ := call(t, r.method, bare.URL+r.path, "", ok); s != http.StatusServiceUnavailable {
			t.Errorf("%s %s, not wired = %d, want 503", r.method, r.path, s)
		}
	}
}
