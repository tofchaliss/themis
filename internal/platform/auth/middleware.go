package auth

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// APIKeyHeader is the header carrying the bearer token (D3).
const APIKeyHeader = "X-API-Key"

type principalCtxKey struct{}

// WithPrincipal stores the authenticated principal on the context.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalCtxKey{}, p)
}

// PrincipalFrom returns the authenticated principal, if any.
func PrincipalFrom(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(principalCtxKey{}).(Principal)
	return p, ok
}

// Authenticator validates X-API-Key headers against the identity store and attaches the
// resolved Principal to the request context. Now and Compare are injectable for tests; they
// default to time.Now and bcrypt.CompareHashAndPassword.
type Authenticator struct {
	Keys    KeyStore
	Now     func() time.Time
	Compare func(hashedPassword, password []byte) error
}

// RequireAPIKey is the authentication middleware: it rejects any request without a valid,
// non-expired, non-revoked key (401), otherwise runs the next handler with the principal on
// the context. Ported from the monolith's APIKeyAuth.Middleware. A token it has verified once
// is not compared again while its key stays active (see verifiedMemo).
func (a Authenticator) RequireAPIKey(next http.Handler) http.Handler {
	now := a.Now
	if now == nil {
		now = time.Now
	}
	compare := a.Compare
	if compare == nil {
		compare = bcrypt.CompareHashAndPassword
	}
	verified := &verifiedMemo{}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := strings.TrimSpace(r.Header.Get(APIKeyHeader))
		if raw == "" {
			writeProblem(w, http.StatusUnauthorized, "Unauthorized", "missing "+APIKeyHeader+" header")
			return
		}
		keys, err := a.Keys.ActiveKeys(r.Context())
		if err != nil {
			writeProblem(w, http.StatusUnauthorized, "Unauthorized", "invalid API key")
			return
		}
		accept := func(key APIKey) bool {
			if key.ExpiresAt != nil && !key.ExpiresAt.After(now()) {
				return false
			}
			principal := Principal{KeyID: key.ID, Name: key.Name, Scopes: key.Scopes}
			next.ServeHTTP(w, r.WithContext(WithPrincipal(r.Context(), principal)))
			return true
		}
		// A token this process already verified names its key without a second bcrypt — but
		// only while that key is still in the ACTIVE list just read, with the same stored hash,
		// and unexpired. The list is read on every request, so a revoked or expired key is
		// refused on the next call exactly as before; the memo only spares the comparison.
		digest := sha256.Sum256([]byte(raw))
		if known, ok := verified.get(digest); ok {
			for _, key := range keys {
				if key.ID == known.id && key.KeyHash == known.hash {
					if accept(key) {
						return
					}
					break
				}
			}
			verified.forget(digest)
		}
		for _, key := range keys {
			if compare([]byte(key.KeyHash), []byte(raw)) != nil {
				continue
			}
			if accept(key) {
				verified.put(digest, verifiedKey{id: key.ID, hash: key.KeyHash})
				return
			}
		}
		writeProblem(w, http.StatusUnauthorized, "Unauthorized", "invalid API key")
	})
}

// verifiedKey is what the memo keeps for a token that passed bcrypt: WHICH stored key it
// matched. Never the token, and nothing that grants access by itself — the key must still be
// in the active list, with this hash, on every request.
type verifiedKey struct {
	id   string
	hash string
}

// verifiedLimit bounds the memo. An estate has a handful of keys; the bound only stops a
// process from growing without limit, and a full memo is emptied rather than tuned.
const verifiedLimit = 1024

// verifiedMemo remembers, per middleware and in memory only, the tokens already verified
// (EDR-SECURITY-01, AUTH-PERF-1). Keyed by the token's SHA-256 so the token itself is never
// kept.
//
// It exists because bcrypt is deliberately slow and the middleware ran it against EVERY active
// key on EVERY request. Measured 2026-12-21: each inter-node read cost a uniform 0.45 s of CPU,
// a score sweep (two reads per Finding) held one node at 160% CPU for most of an hour, and the
// local model sharing those cores fell to 0.3 tokens/s — every AI call timed out.
type verifiedMemo struct {
	mu   sync.Mutex
	keys map[[sha256.Size]byte]verifiedKey
}

func (m *verifiedMemo) get(d [sha256.Size]byte) (verifiedKey, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k, ok := m.keys[d]
	return k, ok
}

func (m *verifiedMemo) put(d [sha256.Size]byte, k verifiedKey) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.keys == nil || len(m.keys) >= verifiedLimit {
		m.keys = map[[sha256.Size]byte]verifiedKey{}
	}
	m.keys[d] = k
}

func (m *verifiedMemo) forget(d [sha256.Size]byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.keys, d)
}

// RequireScope is the authorization middleware: it must run *after* RequireAPIKey and rejects
// (403) any principal that does not satisfy the required scope (admin always satisfies). A
// request with no principal on the context is treated as unauthenticated (401) — a wiring
// guard, since RequireAPIKey should always precede this.
func RequireScope(required string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p, ok := PrincipalFrom(r.Context())
			if !ok {
				writeProblem(w, http.StatusUnauthorized, "Unauthorized", "authentication required")
				return
			}
			if !p.AuthorizeScope(required) {
				writeProblem(w, http.StatusForbidden, "Forbidden", "requires scope "+required)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RequireWriteScope is the method-based authorization middleware. Because oapi-codegen does
// not emit per-operation security from the OpenAPI `security`/`securitySchemes` blocks, scope
// enforcement is applied at mount time here rather than per route: read methods (GET/HEAD/
// OPTIONS) pass for any authenticated principal (the `read` floor), while mutating methods
// require a write-capable key (admin or product-scoped — not a read-only key). It must run
// after RequireAPIKey. It is only the floor: isolation to a specific product is each node's
// own check at its write routes, because only that node can read which product a route's
// id belongs to (Evidence's intake + release_id, Governance's decisions, Registry's
// registrations — EDR-SECURITY-01 2026-10-13 Registry note).
func RequireWriteScope(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			next.ServeHTTP(w, r)
			return
		}
		p, ok := PrincipalFrom(r.Context())
		if !ok {
			writeProblem(w, http.StatusUnauthorized, "Unauthorized", "authentication required")
			return
		}
		if !p.AuthorizeWrite() {
			writeProblem(w, http.StatusForbidden, "Forbidden", "a write-capable key is required for this operation")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// writeProblem renders an RFC-7807 problem+json error (mirrors the per-context handlers'
// writeProblem, kept local so the platform package imports no bounded context).
func writeProblem(w http.ResponseWriter, status int, title, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"title":  title,
		"detail": detail,
		"status": status,
	})
}
