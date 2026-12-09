package http_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	commhttp "github.com/themis-project/themis/internal/communication/adapters/http"
	"github.com/themis-project/themis/internal/communication/adapters/http/gen"
	"github.com/themis-project/themis/internal/communication/app"
	"github.com/themis-project/themis/internal/platform/auth"
)

type psirtMem struct {
	rows     []app.PSIRTNotice
	listErr  error
	closeErr error
	closedBy string
}

func (p *psirtMem) RecordPSIRTNotice(context.Context, app.PSIRTNotice) error { return nil }
func (p *psirtMem) WaitingPSIRTNotices(context.Context) ([]app.PSIRTNotice, error) {
	return p.rows, p.listErr
}
func (p *psirtMem) MarkPSIRTNoticesSent(context.Context, []string, string, string, time.Time) error {
	return nil
}
func (p *psirtMem) SentPSIRTNotices(context.Context, time.Time, time.Time) ([]app.PSIRTNotice, error) {
	return nil, nil
}
func (p *psirtMem) RecordPSIRTResolveFailure(context.Context, app.PSIRTResolveFailure) error {
	return nil
}
func (p *psirtMem) ClosePSIRTNoticesUndeliverable(_ context.Context, rel, actor, _ string, _ time.Time) (int, error) {
	if p.closeErr != nil {
		return 0, p.closeErr
	}
	n := 0
	for _, r := range p.rows {
		if r.ReleaseID == rel {
			n++
		}
	}
	p.closedBy = actor
	return n, nil
}

type nowClock struct{ t time.Time }

func (c nowClock) Now() time.Time { return c.t }

func psirtServer(t *testing.T, store *psirtMem, scopes []string) *httptest.Server {
	t.Helper()
	repo := &memRepo{}
	h := commhttp.NewHandler(app.NewPublicationService(repo, nil, nil, nil, nil), app.NewReadService(repo, nil, nil))
	if store != nil {
		svc := app.NewDeliveryIntentService(nil, nil, nil, app.DeliveryIntentConfig{})
		h = h.WithPSIRTNotices(app.NewPSIRTDigest(store, svc, nil, nil, nowClock{t: time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)}, time.Hour))
	}
	router := h.Router()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		if scopes != nil {
			ctx = auth.WithPrincipal(ctx, auth.Principal{KeyID: "k-1", Scopes: scopes})
		}
		router.ServeHTTP(w, r.WithContext(ctx))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// EDR-PSIRT-02 D9: the waiting read shows how long a release has failed to resolve.
func TestGetPSIRTNoticesWaiting(t *testing.T) {
	at := time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)
	store := &psirtMem{rows: []app.PSIRTNotice{
		{EventID: "e1", ReleaseID: "rel-1", RecordedAt: at, ResolveAttempts: 3, FirstFailedAt: at, LastError: "registry: 404", NextAttemptAt: at.Add(time.Hour)},
		{EventID: "e2", ReleaseID: "rel-2", RecordedAt: at.Add(time.Minute)},
	}}
	code, body := do(t, http.MethodGet, psirtServer(t, store, nil).URL+"/psirt-notices/waiting", nil)
	var got []gen.PSIRTWaitingRelease
	if code != http.StatusOK || json.Unmarshal(body, &got) != nil || len(got) != 2 {
		t.Fatalf("waiting = %d %s", code, body)
	}
	if !got[0].Stuck || got[0].FailingForSeconds == nil || *got[0].FailingForSeconds != 3*3600 || got[0].LastError == nil ||
		got[0].NextAttemptAt == nil || got[1].Stuck || got[1].FailingForSeconds != nil || got[1].LastError != nil || got[1].FirstFailedAt != nil {
		t.Fatalf("rows = %s", body)
	}
	if code, _ := do(t, http.MethodGet, psirtServer(t, &psirtMem{listErr: errors.New("db")}, nil).URL+"/psirt-notices/waiting", nil); code != http.StatusInternalServerError {
		t.Fatalf("error = %d", code)
	}
	if code, _ := do(t, http.MethodGet, psirtServer(t, nil, nil).URL+"/psirt-notices/waiting", nil); code != http.StatusServiceUnavailable {
		t.Fatalf("unwired = %d", code)
	}
}

// D9's second move: admin only, with a reason, recorded against the key.
func TestClosePSIRTNoticesUndeliverable(t *testing.T) {
	url := "/psirt-notices/releases/rel-1/undeliverable"
	store := &psirtMem{rows: []app.PSIRTNotice{{EventID: "e1", ReleaseID: "rel-1"}, {EventID: "e2", ReleaseID: "rel-1"}}}
	if code, _ := do(t, http.MethodPost, psirtServer(t, store, []string{auth.ScopeRead}).URL+url, map[string]string{"reason": "gone"}); code != http.StatusForbidden {
		t.Fatalf("read key = %d", code)
	}
	code, body := do(t, http.MethodPost, psirtServer(t, store, []string{auth.ScopeAdmin}).URL+url, map[string]string{"reason": "release deleted"})
	var res gen.PSIRTCloseResult
	if code != http.StatusOK || json.Unmarshal(body, &res) != nil || res.Closed != 2 || res.ReleaseId != "rel-1" || store.closedBy != "key:k-1" {
		t.Fatalf("admin = %d %s %q", code, body, store.closedBy)
	}
	// Auth off (dev): the dev marker is the actor.
	if code, _ := do(t, http.MethodPost, psirtServer(t, store, nil).URL+url, map[string]string{"reason": "x"}); code != http.StatusOK || store.closedBy != "dev:unauthenticated" {
		t.Fatalf("dev = %d %q", code, store.closedBy)
	}
	srv := psirtServer(t, store, nil)
	for name, c := range map[string]struct {
		url  string
		body any
		want int
	}{
		"no reason":       {url, map[string]string{"reason": " "}, http.StatusBadRequest},
		"bad body":        {url, "{", http.StatusBadRequest},
		"nothing waiting": {"/psirt-notices/releases/rel-9/undeliverable", map[string]string{"reason": "x"}, http.StatusNotFound},
	} {
		if code, body := do(t, http.MethodPost, srv.URL+c.url, c.body); code != c.want {
			t.Errorf("%s = %d %s", name, code, body)
		}
	}
	if code, _ := do(t, http.MethodPost, psirtServer(t, &psirtMem{closeErr: errors.New("db")}, nil).URL+url, map[string]string{"reason": "x"}); code != http.StatusInternalServerError {
		t.Fatalf("store error = %d", code)
	}
	if code, _ := do(t, http.MethodPost, psirtServer(t, nil, nil).URL+url, map[string]string{"reason": "x"}); code != http.StatusServiceUnavailable {
		t.Fatalf("unwired = %d", code)
	}
}
