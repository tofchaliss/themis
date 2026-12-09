package http_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	evhttp "github.com/themis-project/themis/internal/evidence/adapters/http"
	"github.com/themis-project/themis/internal/evidence/adapters/store"
	"github.com/themis-project/themis/internal/evidence/app"
	"github.com/themis-project/themis/internal/evidence/domain"
	"github.com/themis-project/themis/internal/kernel/value"
	"github.com/themis-project/themis/internal/platform/auth"
)

// memWithdrawer is the in-memory withdrawal store: one withdrawal per document.
type memWithdrawer struct {
	done map[domain.EvidenceID]bool
	err  error
}

func (m *memWithdrawer) Withdraw(_ context.Context, ev domain.EvidenceWithdrawn) (bool, error) {
	if m.err != nil {
		return false, m.err
	}
	if m.done[ev.EvidenceID] {
		return false, nil
	}
	m.done[ev.EvidenceID] = true
	return true, nil
}

func withdrawServer(t *testing.T, kind domain.Kind, w *memWithdrawer, getErr error) http.Handler {
	t.Helper()
	e, err := domain.NewEvidence("ev-1", kind, value.NewContentFingerprint([]byte("raw")),
		domain.SubjectRef{ReleaseID: "rel-1"}, domain.Provenance{}, domain.TrustAccepted, inventory(t), time.Unix(1, 0))
	if err != nil {
		t.Fatal(err)
	}
	repo := &memRepo{byID: map[domain.EvidenceID]domain.Evidence{"ev-1": e}, getErr: getErr}
	svc := app.NewEvidenceService(stubTrust{}, stubParser{}, stubSubject{ok: true}, repo, stubIDs{}, stubClock{})
	if w != nil {
		svc = svc.WithWithdrawer(w)
	}
	return evhttp.NewHandler(svc).Router()
}

func withdrawAs(t *testing.T, h http.Handler, p *auth.Principal, target, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(body))
	if p != nil {
		req = req.WithContext(auth.WithPrincipal(req.Context(), *p))
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

const withdrawBody = `{"actor_id":"alice","reason":"older scan uploaded by mistake"}`

func TestWithdrawEvidence_OK(t *testing.T) {
	w := &memWithdrawer{done: map[domain.EvidenceID]bool{}}
	h := withdrawServer(t, domain.KindSBOM, w, nil)
	admin := auth.Principal{Name: "alice", Scopes: []string{auth.ScopeAdmin}}
	rec := withdrawAs(t, h, &admin, "/evidence/ev-1/withdraw", withdrawBody)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body)
	}
	var got struct {
		EvidenceID string `json:"evidence_id"`
		ReleaseID  string `json:"subject_release_id"`
		ActorID    string `json:"actor_id"`
		Reason     string `json:"reason"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.EvidenceID != "ev-1" || got.ReleaseID != "rel-1" || got.ActorID != "alice" || got.Reason == "" {
		t.Errorf("body = %+v", got)
	}
	// A second withdrawal is refused: a withdrawal is final.
	if rec := withdrawAs(t, h, &admin, "/evidence/ev-1/withdraw", withdrawBody); rec.Code != http.StatusConflict {
		t.Errorf("second withdrawal = %d, want 409", rec.Code)
	}
}

func TestWithdrawEvidence_Refusals(t *testing.T) {
	product := auth.Principal{Name: "ci", Scopes: []string{auth.ProductScopePrefix + "p1"}}
	cases := []struct {
		name   string
		kind   domain.Kind
		w      *memWithdrawer
		getErr error
		p      *auth.Principal
		target string
		body   string
		want   int
	}{
		{"product key", domain.KindSBOM, &memWithdrawer{done: map[domain.EvidenceID]bool{}}, nil, &product, "/evidence/ev-1/withdraw", withdrawBody, http.StatusForbidden},
		{"bad json", domain.KindSBOM, &memWithdrawer{done: map[domain.EvidenceID]bool{}}, nil, nil, "/evidence/ev-1/withdraw", "{", http.StatusBadRequest},
		{"no reason", domain.KindSBOM, &memWithdrawer{done: map[domain.EvidenceID]bool{}}, nil, nil, "/evidence/ev-1/withdraw", `{"actor_id":"alice","reason":""}`, http.StatusBadRequest},
		{"vex", domain.KindVEX, &memWithdrawer{done: map[domain.EvidenceID]bool{}}, nil, nil, "/evidence/ev-1/withdraw", withdrawBody, http.StatusUnprocessableEntity},
		{"unknown", domain.KindSBOM, &memWithdrawer{done: map[domain.EvidenceID]bool{}}, nil, nil, "/evidence/ev-9/withdraw", withdrawBody, http.StatusNotFound},
		{"not wired", domain.KindSBOM, nil, nil, nil, "/evidence/ev-1/withdraw", withdrawBody, http.StatusInternalServerError},
		{"store fails", domain.KindSBOM, &memWithdrawer{err: errors.New("down")}, nil, nil, "/evidence/ev-1/withdraw", withdrawBody, http.StatusInternalServerError},
		{"read fails", domain.KindSBOM, &memWithdrawer{done: map[domain.EvidenceID]bool{}}, store.ErrNotFound, nil, "/evidence/ev-1/withdraw", withdrawBody, http.StatusNotFound},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := withdrawServer(t, c.kind, c.w, c.getErr)
			if rec := withdrawAs(t, h, c.p, c.target, c.body); rec.Code != c.want {
				t.Errorf("status = %d, want %d; body=%s", rec.Code, c.want, rec.Body)
			}
		})
	}
}

func TestListEvidence_ShowsWithdrawal(t *testing.T) {
	at := time.Unix(5, 0).UTC()
	repo := listRepo{rows: []app.EvidenceSummary{{ID: "ev-1", Kind: domain.KindSBOM, FiledAt: time.Unix(1, 0), WithdrawnAt: &at}}}
	svc := app.NewEvidenceService(stubTrust{}, stubParser{}, stubSubject{ok: true}, repo, stubIDs{}, stubClock{})
	rec := do(t, evhttp.NewHandler(svc).Router(), http.MethodGet, "/evidence?release=rel-1", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"withdrawn_at":"1970-01-01T00:00:05Z"`) {
		t.Errorf("status %d body %s", rec.Code, rec.Body)
	}
}

// listRepo serves only the list read.
type listRepo struct {
	app.Repository
	rows []app.EvidenceSummary
}

func (l listRepo) ListByRelease(context.Context, string) ([]app.EvidenceSummary, error) {
	return l.rows, nil
}
