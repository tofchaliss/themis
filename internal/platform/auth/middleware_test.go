package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// fakeKeys is an in-memory KeyStore for middleware unit tests.
type fakeKeys struct {
	keys []APIKey
	err  error
}

func (f fakeKeys) ActiveKeys(context.Context) ([]APIKey, error) { return f.keys, f.err }

// matchHash is a stand-in Compare: KeyHash "H:<raw>" matches raw, so tests need no bcrypt.
func matchHash(hash, pw []byte) error {
	if string(hash) == "H:"+string(pw) {
		return nil
	}
	return errors.New("mismatch")
}

func at(ts time.Time) *time.Time { return &ts }

func newAuth(store KeyStore) Authenticator {
	return Authenticator{
		Keys:    store,
		Now:     func() time.Time { return time.Unix(1000, 0) },
		Compare: matchHash,
	}
}

func TestRequireAPIKey(t *testing.T) {
	past := time.Unix(500, 0)
	future := time.Unix(5000, 0)

	tests := []struct {
		name       string
		header     string
		store      fakeKeys
		wantStatus int
		wantKeyID  string
	}{
		{"missing header", "", fakeKeys{keys: []APIKey{{ID: "k", KeyHash: "H:secret"}}}, http.StatusUnauthorized, ""},
		{"store error", "secret", fakeKeys{err: errors.New("db down")}, http.StatusUnauthorized, ""},
		{"valid no expiry", "secret", fakeKeys{keys: []APIKey{{ID: "k1", Name: "ci", KeyHash: "H:secret", Scopes: []string{ScopeAdmin}}}}, http.StatusOK, "k1"},
		{"valid future expiry", "secret", fakeKeys{keys: []APIKey{{ID: "k2", KeyHash: "H:secret", ExpiresAt: at(future)}}}, http.StatusOK, "k2"},
		{"expired key", "secret", fakeKeys{keys: []APIKey{{ID: "k3", KeyHash: "H:secret", ExpiresAt: at(past)}}}, http.StatusUnauthorized, ""},
		{"wrong key", "nope", fakeKeys{keys: []APIKey{{ID: "k", KeyHash: "H:secret"}}}, http.StatusUnauthorized, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var seen Principal
			var sawPrincipal bool
			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				seen, sawPrincipal = PrincipalFrom(r.Context())
				w.WriteHeader(http.StatusOK)
			})
			h := newAuth(tt.store).RequireAPIKey(next)

			req := httptest.NewRequest(http.MethodGet, "/api/v1/x", nil)
			if tt.header != "" {
				req.Header.Set(APIKeyHeader, tt.header)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d", rec.Code, tt.wantStatus)
			}
			if tt.wantKeyID != "" {
				if !sawPrincipal {
					t.Fatalf("handler saw no principal")
				}
				if seen.KeyID != tt.wantKeyID {
					t.Errorf("principal KeyID = %q, want %q", seen.KeyID, tt.wantKeyID)
				}
			}
		})
	}
}

func TestRequireWriteScope(t *testing.T) {
	tests := []struct {
		name       string
		method     string
		principal  *Principal
		wantStatus int
	}{
		{"GET passes without principal", http.MethodGet, nil, http.StatusOK},
		{"GET passes read-only", http.MethodGet, &Principal{Scopes: []string{ScopeRead}}, http.StatusOK},
		{"POST admin passes", http.MethodPost, &Principal{Scopes: []string{ScopeAdmin}}, http.StatusOK},
		{"POST product-scoped passes", http.MethodPost, &Principal{Scopes: []string{ProductScopePrefix + "p1"}}, http.StatusOK},
		{"POST read-only forbidden", http.MethodPost, &Principal{Scopes: []string{ScopeRead}}, http.StatusForbidden},
		// The closed vocabulary at the seam every non-Governance context mounts (EDR-DELIVERY-01
		// D5). These three used to pass — the floor granted write to anything that was not `read`.
		{"POST unknown scope forbidden", http.MethodPost, &Principal{Scopes: []string{"governance:write"}}, http.StatusForbidden},
		{"POST typo'd product scope forbidden", http.MethodPost, &Principal{Scopes: []string{"produc:p1"}}, http.StatusForbidden},
		{"POST delivery callback forbidden", http.MethodPost, &Principal{Scopes: []string{ScopeDeliveryCallback}}, http.StatusForbidden},
		{"DELETE no principal unauthorized", http.MethodDelete, nil, http.StatusUnauthorized},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
			h := RequireWriteScope(next)
			req := httptest.NewRequest(tt.method, "/x", nil)
			if tt.principal != nil {
				req = req.WithContext(WithPrincipal(req.Context(), *tt.principal))
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tt.wantStatus {
				t.Errorf("status = %d, want %d", rec.Code, tt.wantStatus)
			}
		})
	}
}

func TestRequireScope(t *testing.T) {
	tests := []struct {
		name       string
		principal  *Principal
		required   string
		wantStatus int
	}{
		{"no principal", nil, ScopeRead, http.StatusUnauthorized},
		{"admin passes any", &Principal{KeyID: "k", Scopes: []string{ScopeAdmin}}, "whatever", http.StatusOK},
		{"exact scope passes", &Principal{KeyID: "k", Scopes: []string{ScopeRead}}, ScopeRead, http.StatusOK},
		{"missing scope forbidden", &Principal{KeyID: "k", Scopes: []string{ScopeRead}}, ScopeAdmin, http.StatusForbidden},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
			h := RequireScope(tt.required)(next)

			req := httptest.NewRequest(http.MethodGet, "/x", nil)
			if tt.principal != nil {
				req = req.WithContext(WithPrincipal(req.Context(), *tt.principal))
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			if rec.Code != tt.wantStatus {
				t.Errorf("status = %d, want %d", rec.Code, tt.wantStatus)
			}
		})
	}
}

// mutableKeys is a KeyStore whose list a test can change between requests.
type mutableKeys struct{ keys []APIKey }

func (m *mutableKeys) ActiveKeys(context.Context) ([]APIKey, error) { return m.keys, nil }

// AUTH-PERF-1: a verified token is not put through bcrypt again — and the memo never outlives
// what it rests on. A key that is revoked, expires, or is re-issued under the same id is
// refused or re-verified on the very next request.
func TestRequireAPIKey_VerifiesOnceAndNeverOutlivesTheKey(t *testing.T) {
	compares := 0
	store := &mutableKeys{keys: []APIKey{
		{ID: "other", KeyHash: "H:other"},
		{ID: "k1", Name: "ci", KeyHash: "H:secret", Scopes: []string{ScopeAdmin}},
	}}
	clock := time.Unix(1000, 0)
	a := Authenticator{
		Keys: store,
		Now:  func() time.Time { return clock },
		Compare: func(hash, pw []byte) error {
			compares++
			return matchHash(hash, pw)
		},
	}
	var seen Principal
	h := a.RequireAPIKey(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen, _ = PrincipalFrom(r.Context())
		w.WriteHeader(http.StatusOK)
	}))
	call := func(token string) int {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/x", nil)
		req.Header.Set(APIKeyHeader, token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}

	if call("secret") != http.StatusOK || compares != 2 {
		t.Fatalf("first call: compares = %d, want the full scan (2)", compares)
	}
	if call("secret") != http.StatusOK || compares != 2 || seen.KeyID != "k1" || seen.Name != "ci" {
		t.Fatalf("second call: compares = %d principal = %+v, want no further comparison and the same principal", compares, seen)
	}
	// A wrong token is never remembered: it pays the scan every time and is refused.
	first, second := call("nope"), call("nope")
	if first != http.StatusUnauthorized || second != http.StatusUnauthorized || compares != 6 {
		t.Fatalf("wrong token: compares = %d, want 6", compares)
	}

	// Expiry is read from the live list on every call.
	store.keys[1].ExpiresAt = at(time.Unix(2000, 0))
	if call("secret") != http.StatusOK {
		t.Fatal("an unexpired key must still pass")
	}
	clock = time.Unix(3000, 0)
	if call("secret") != http.StatusUnauthorized {
		t.Fatal("an expired key passed on the memo")
	}
	clock = time.Unix(1000, 0)

	// Re-issued under the same id with another hash: the old token no longer names it.
	store.keys[1].KeyHash = "H:rotated"
	if call("secret") != http.StatusUnauthorized {
		t.Fatal("a token for a replaced hash passed on the memo")
	}
	if call("rotated") != http.StatusOK {
		t.Fatal("the new token must verify")
	}

	// Revoked: gone from the active list, refused at once.
	store.keys = store.keys[:1]
	if call("rotated") != http.StatusUnauthorized {
		t.Fatal("a revoked key passed on the memo")
	}
}

// The memo is bounded: at the limit it is emptied, never grown.
func TestVerifiedMemoIsBounded(t *testing.T) {
	m := &verifiedMemo{}
	var d [32]byte
	for i := 0; i < verifiedLimit; i++ {
		d[0], d[1] = byte(i), byte(i>>8)
		m.put(d, verifiedKey{id: "k"})
	}
	if len(m.keys) != verifiedLimit {
		t.Fatalf("len = %d, want %d", len(m.keys), verifiedLimit)
	}
	d[2] = 1
	m.put(d, verifiedKey{id: "k"})
	if len(m.keys) != 1 {
		t.Errorf("len after the limit = %d, want 1", len(m.keys))
	}
	m.forget(d)
	if _, ok := m.get(d); ok {
		t.Error("forget left the entry")
	}
}
