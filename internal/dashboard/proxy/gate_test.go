package proxy_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/themis-project/themis/internal/dashboard/proxy"
	"github.com/themis-project/themis/internal/dashboard/session"
	"github.com/themis-project/themis/internal/dashboard/userstore"
	"github.com/themis-project/themis/internal/platform/auth"
)

var (
	adminOp   = auth.Principal{KeyID: "k-1", Name: "alice", Scopes: []string{"admin"}}
	readOp    = auth.Principal{KeyID: "k-2", Name: "bob", Scopes: []string{"read"}}
	productOp = auth.Principal{KeyID: "k-3", Name: "carol", Scopes: []string{"product:p1"}}
)

// gateFor wires a Gate whose session and reverify outcomes are scripted, in front of a
// backend that records whether the request got through and what body arrived.
func gateFor(p auth.Principal, hasSession, keyActive bool) (http.Handler, *string) {
	var forwarded string
	backend := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		forwarded = "hit:" + string(b)
		w.WriteHeader(http.StatusOK)
	})
	g := proxy.Gate{
		Principal: func(*http.Request) (auth.Principal, bool) { return p, hasSession },
		Reverify:  func(*http.Request) (auth.Principal, bool) { return p, keyActive },
	}
	return g.Wrap(backend), &forwarded
}

func do(h http.Handler, method, path, body string) *httptest.ResponseRecorder {
	var r *http.Request
	if body != "" {
		r = httptest.NewRequest(method, path, strings.NewReader(body))
	} else {
		r = httptest.NewRequest(method, path, nil)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

// The D11 route-class matrix, the grill's question 1 made executable: without this gate
// a read-only operator's restriction is enforced NOWHERE (the nodes only ever see the
// admin node key).
func TestGate_ScopeMatrix(t *testing.T) {
	cases := []struct {
		name     string
		p        auth.Principal
		method   string
		path     string
		wantCode int
	}{
		{"read op reads", readOp, http.MethodGet, "/api/governance/findings/f-1", http.StatusOK},
		{"read op runs plan_remediation (Information, T7)", readOp, http.MethodPost,
			"/api/intelligence/capabilities/plan_remediation/invoke", http.StatusOK},
		{"read op runs explain_vulnerability (Information, T7)", readOp, http.MethodPost,
			"/api/intelligence/capabilities/explain_vulnerability/invoke", http.StatusOK},
		{"read op previews a render (non-recording, D9)", readOp, http.MethodPost,
			"/api/communication/previews", http.StatusOK},
		{"read op CANNOT publish — a Publication is recorded", readOp, http.MethodPost,
			"/api/communication/publications", http.StatusForbidden},
		{"read op CANNOT invoke recommend_position — it records a Proposal", readOp, http.MethodPost,
			"/api/intelligence/capabilities/recommend_position/invoke", http.StatusForbidden},
		{"read op CANNOT accept", readOp, http.MethodPost,
			"/api/governance/findings/f-1/proposals/p-1/accept", http.StatusForbidden},
		{"admin writes", adminOp, http.MethodPost,
			"/api/governance/findings/f-1/proposals/p-1/accept", http.StatusOK},
		// EDR-GUI-02 D15 (owner, 2026-11-25): a read operator may ASK the AI through Governance's
		// own route. The ask records an advisory proposal only; deciding stays a write.
		{"read op asks the AI for a position", readOp, http.MethodPost,
			"/api/governance/findings/f-1/recommend", http.StatusOK},
		{"read op CANNOT raise a proposal", readOp, http.MethodPost,
			"/api/governance/findings/f-1/proposals", http.StatusForbidden},
		{"read op CANNOT reach a deeper path through the ask", readOp, http.MethodPost,
			"/api/governance/findings/f-1/proposals/p-1/recommend", http.StatusForbidden},
		{"read op CANNOT ask with no finding", readOp, http.MethodPost,
			"/api/governance/findings//recommend", http.StatusForbidden},
		{"read op CANNOT delete through the ask path", readOp, http.MethodDelete,
			"/api/governance/findings/f-1/recommend", http.StatusForbidden},
		// EDR-PSIRT-01 R2: the bulletin register is admin-only, and the node sees only the
		// injected key, so the gate is where a product-scoped operator is refused.
		{"product op CANNOT add a bulletin", productOp, http.MethodPost, "/api/knowledge/psirt/bulletins", http.StatusForbidden},
		{"product op CANNOT remove a bulletin", productOp, http.MethodDelete, "/api/knowledge/psirt/bulletins/b-1", http.StatusForbidden},
		{"product op reads bulletins", productOp, http.MethodGet, "/api/knowledge/psirt/bulletins", http.StatusOK},
		{"product op still writes elsewhere", productOp, http.MethodPost, "/api/knowledge/psirt/bulletins-other", http.StatusOK},
		{"admin adds a bulletin", adminOp, http.MethodPost, "/api/knowledge/psirt/bulletins", http.StatusOK},
		{"product op CANNOT state an alias", productOp, http.MethodPost, "/api/knowledge/psirt/aliases", http.StatusForbidden},
		{"product op reads the alias list", productOp, http.MethodGet, "/api/knowledge/psirt/aliases", http.StatusOK},
		{"admin states an alias", adminOp, http.MethodPost, "/api/knowledge/psirt/aliases", http.StatusOK},
		// EDR-PSIRT-02 D9: the verdict fence is read by anyone and changed by an admin only.
		{"product op CANNOT lower the verdict fence", productOp, http.MethodPost, "/api/knowledge/verdict-fence/lower", http.StatusForbidden},
		{"product op CANNOT unpin the verdict fence", productOp, http.MethodPost, "/api/knowledge/verdict-fence/unpin", http.StatusForbidden},
		{"product op reads the verdict fence", productOp, http.MethodGet, "/api/knowledge/verdict-fence", http.StatusOK},
		{"admin lowers the verdict fence", adminOp, http.MethodPost, "/api/knowledge/verdict-fence/lower", http.StatusOK},
		{"product op CANNOT ask for a check of a name match", productOp, http.MethodPost, "/api/knowledge/psirt/checks", http.StatusForbidden},
		{"admin asks for a check of a name match", adminOp, http.MethodPost, "/api/knowledge/psirt/checks", http.StatusOK},
		{"product op CANNOT tell a tie's state again", productOp, http.MethodPost, "/api/knowledge/psirt/associations/7/announce", http.StatusForbidden},
		{"admin tells a tie's state again", adminOp, http.MethodPost, "/api/knowledge/psirt/associations/7/announce", http.StatusOK},
		{"product op still reads the ties of a CVE", productOp, http.MethodGet, "/api/knowledge/psirt/associations?cve=CVE-2026-0001", http.StatusOK},
		{"product op CANNOT close waiting PSIRT notices", productOp, http.MethodPost, "/api/communication/psirt-notices/releases/r1/undeliverable", http.StatusForbidden},
		{"admin closes waiting PSIRT notices", adminOp, http.MethodPost, "/api/communication/psirt-notices/releases/r1/undeliverable", http.StatusOK},
		{"product op reads the waiting PSIRT notices", productOp, http.MethodGet, "/api/communication/psirt-notices/waiting", http.StatusOK},
		{"product op CANNOT open a PSIRT case", productOp, http.MethodPost, "/api/governance/psirt/cases", http.StatusForbidden},
		{"product op CANNOT close a PSIRT case", productOp, http.MethodPost, "/api/governance/psirt/cases/c-1/close", http.StatusForbidden},
		{"product op CANNOT set a triage state", productOp, http.MethodPut, "/api/governance/psirt/triage/CVE-2026-0001", http.StatusForbidden},
		{"product op reads the PSIRT cases", productOp, http.MethodGet, "/api/governance/psirt/cases", http.StatusOK},
		{"admin opens a PSIRT case", adminOp, http.MethodPost, "/api/governance/psirt/cases", http.StatusOK},
		{"admin sets a triage state", adminOp, http.MethodPut, "/api/governance/psirt/triage/CVE-2026-0001", http.StatusOK},
		{"product op CANNOT set the PSIRT case rule", productOp, http.MethodPut, "/api/governance/psirt/case-rule", http.StatusForbidden},
		{"product op reads the PSIRT case rule", productOp, http.MethodGet, "/api/governance/psirt/case-rule", http.StatusOK},
		{"admin sets the PSIRT case rule", adminOp, http.MethodPut, "/api/governance/psirt/case-rule", http.StatusOK},
		// EDR-PSIRT-02 I9: joins, splits and merges of a Security Issue are admin only; reading stays open.
		{"product op CANNOT join an identifier", productOp, http.MethodPost, "/api/governance/psirt/issues/i-1/identifiers", http.StatusForbidden},
		{"product op CANNOT merge issues", productOp, http.MethodPost, "/api/governance/psirt/issues/i-1/merges", http.StatusForbidden},
		{"product op CANNOT split a merge", productOp, http.MethodPost, "/api/governance/psirt/issue-merges/m-1/split", http.StatusForbidden},
		{"product op reads an issue", productOp, http.MethodGet, "/api/governance/psirt/issues?cve=CVE-2026-0001", http.StatusOK},
		{"admin joins an identifier", adminOp, http.MethodPost, "/api/governance/psirt/issues/i-1/identifiers", http.StatusOK},
		{"admin splits a merge", adminOp, http.MethodPost, "/api/governance/psirt/issue-merges/m-1/split", http.StatusOK},
		{"product op CANNOT file a report", productOp, http.MethodPost, "/api/governance/psirt/reports", http.StatusForbidden},
		{"product op CANNOT open a case on an issue", productOp, http.MethodPost, "/api/governance/psirt/issues/i-1/case", http.StatusForbidden},
		{"product op CANNOT record a report outcome", productOp, http.MethodPost, "/api/governance/psirt/cases/c-1/report-exposures/r-1.1/outcome", http.StatusForbidden},
		{"product op reads report duplicates", productOp, http.MethodGet, "/api/governance/psirt/reports/duplicates?product=P1", http.StatusOK},
		{"product op reads the case-required queue", productOp, http.MethodGet, "/api/governance/psirt/case-required", http.StatusOK},
		{"admin files a report", adminOp, http.MethodPost, "/api/governance/psirt/reports", http.StatusOK},
		{"admin edits a bulletin", adminOp, http.MethodPut, "/api/knowledge/psirt/bulletins/b-1", http.StatusOK},
		// EDR-SCORING-01 OS4: setting or removing an owner-set severity is admin only, enforced
		// here for the same reason. Reading it and the preview (records nothing) stay reads.
		{"product op CANNOT set a severity", productOp, http.MethodPut, "/api/governance/findings/f-1/severity", http.StatusForbidden},
		{"product op CANNOT remove a severity", productOp, http.MethodPost, "/api/governance/findings/f-1/severity/remove", http.StatusForbidden},
		{"admin sets a severity", adminOp, http.MethodPut, "/api/governance/findings/f-1/severity", http.StatusOK},
		{"admin removes a severity", adminOp, http.MethodPost, "/api/governance/findings/f-1/severity/remove", http.StatusOK},
		{"read op reads a severity", readOp, http.MethodGet, "/api/governance/findings/f-1/severity", http.StatusOK},
		{"read op previews a severity", readOp, http.MethodPost, "/api/governance/findings/f-1/severity/preview", http.StatusOK},
		{"read op CANNOT set a severity", readOp, http.MethodPut, "/api/governance/findings/f-1/severity", http.StatusForbidden},
		{"product op still writes a look-alike route", productOp, http.MethodPost, "/api/governance/findings/f-1/severity-other", http.StatusOK},
		{"product op still writes with no finding id", productOp, http.MethodPost, "/api/governance/findings//severity", http.StatusOK},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, _ := gateFor(tc.p, true, true)
			if rec := do(h, tc.method, tc.path, ""); rec.Code != tc.wantCode {
				t.Errorf("%s %s = %d, want %d", tc.method, tc.path, rec.Code, tc.wantCode)
			}
		})
	}
}

// No session → 401 JSON, never a login redirect: a fetch cannot follow a redirect to an
// HTML form, and the SPA turns the 401 into the redirect itself.
func TestGate_NoSessionIs401JSON(t *testing.T) {
	h, forwarded := gateFor(auth.Principal{}, false, true)
	rec := do(h, http.MethodGet, "/api/governance/findings/f-1", "")
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "authentication required") {
		t.Fatalf("no session = %d %q, want 401 problem JSON", rec.Code, rec.Body.String())
	}
	if *forwarded != "" {
		t.Error("an unauthenticated request reached the backend")
	}
}

// D13: a body claiming someone else's identity is refused and never forwarded — a lie
// must not reach an append-only audit trail. A matching claim passes with the body
// intact (the backend needs it back after the check read it).
func TestGate_IdentityValidation(t *testing.T) {
	t.Run("mismatch is 403, not forwarded", func(t *testing.T) {
		h, forwarded := gateFor(adminOp, true, true)
		rec := do(h, http.MethodPost, "/api/governance/findings/f-1/proposals",
			`{"proposer_id":"mallory","proposer_kind":"human"}`)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "identity mismatch") {
			t.Fatalf("mismatch = %d %q, want 403 identity mismatch", rec.Code, rec.Body.String())
		}
		if *forwarded != "" {
			t.Error("a lying body reached the backend")
		}
	})
	t.Run("actor_id mismatch on accept", func(t *testing.T) {
		h, _ := gateFor(adminOp, true, true)
		rec := do(h, http.MethodPost, "/api/governance/findings/f-1/proposals/p-1/accept",
			`{"actor_id":"mallory","actor_kind":"human"}`)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("actor mismatch = %d, want 403", rec.Code)
		}
	})
	t.Run("matching identity forwards with the body intact", func(t *testing.T) {
		h, forwarded := gateFor(adminOp, true, true)
		body := `{"actor_id":"alice","actor_kind":"human"}`
		if rec := do(h, http.MethodPost, "/api/governance/findings/f-1/proposals/p-1/accept", body); rec.Code != http.StatusOK {
			t.Fatalf("match = %d, want 200", rec.Code)
		}
		if *forwarded != "hit:"+body {
			t.Errorf("backend saw %q — the checked body must be restored byte-for-byte", *forwarded)
		}
	})
	t.Run("a body without identity fields passes", func(t *testing.T) {
		h, _ := gateFor(adminOp, true, true)
		if rec := do(h, http.MethodPost, "/api/communication/publications", `{"position_ref":"p-1"}`); rec.Code != http.StatusOK {
			t.Fatalf("no-claims body = %d, want 200 — route validation owns its shape", rec.Code)
		}
	})
	t.Run("a non-JSON body passes untouched", func(t *testing.T) {
		h, _ := gateFor(adminOp, true, true)
		if rec := do(h, http.MethodPost, "/api/evidence/evidence", "raw-sbom-bytes"); rec.Code != http.StatusOK {
			t.Fatalf("non-JSON body = %d, want 200", rec.Code)
		}
	})
}

// D12 at the gate: a write on a session whose key was revoked answers 401 — reads were
// already served upstream of this check, which is exactly the decided damage bound.
func TestGate_WriteReverifiesKey(t *testing.T) {
	h, forwarded := gateFor(adminOp, true, false) // session live, key revoked
	if rec := do(h, http.MethodGet, "/api/governance/findings/f-1", ""); rec.Code != http.StatusOK {
		t.Fatalf("read on revoked key = %d, want 200 (reads ride the session until expiry)", rec.Code)
	}
	rec := do(h, http.MethodPost, "/api/governance/findings/f-1/proposals/p-1/accept", `{"actor_id":"alice"}`)
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "credential no longer valid") {
		t.Fatalf("write on revoked key = %d %q, want 401 credential-no-longer-valid", rec.Code, rec.Body.String())
	}
	if !strings.HasPrefix(*forwarded, "hit:") {
		t.Log("backend saw only the read, as intended")
	}
}

// D12's password half, through the REAL session machinery rather than a scripted hook: a
// browser signed in with a password keeps reading after someone else changes that password,
// and is refused the moment it tries to decide something. The two halves — the stamp the
// session captured at login and the stamp the row now carries — have no compiler between
// them, so the wiring is what this test exercises.
func TestGate_PasswordChangeRefusesTheMutation(t *testing.T) {
	ctx := context.Background()
	users := &stubUsers{rows: map[string]userstore.User{
		userstore.AdminUsername: {
			Username:     userstore.AdminUsername,
			PasswordHash: hash(t, "Themis@123"),
			UpdatedAt:    time.Unix(1_700_000_000, 0).UTC(),
		},
	}}
	mgr := session.NewManager(nil, users, 0, nil)
	sh := session.Handler{Manager: mgr}
	g := proxy.Gate{Principal: sh.Principal, Reverify: sh.Reverify}

	var forwarded int
	backend := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		forwarded++
		w.WriteHeader(http.StatusOK)
	})
	gated := g.Wrap(backend)

	token, _, ok := mgr.LoginPassword(ctx, userstore.AdminUsername, "Themis@123")
	if !ok {
		t.Fatal("password login failed")
	}
	withCookie := func(method, path, body string) *httptest.ResponseRecorder {
		var r *http.Request
		if body != "" {
			r = httptest.NewRequest(method, path, strings.NewReader(body))
		} else {
			r = httptest.NewRequest(method, path, nil)
		}
		r.AddCookie(&http.Cookie{Name: session.CookieName, Value: token})
		rec := httptest.NewRecorder()
		gated.ServeHTTP(rec, r)
		return rec
	}

	// Before the change: the admin-scope password session reads and writes.
	if rec := withCookie(http.MethodGet, "/api/governance/findings/f-1", ""); rec.Code != http.StatusOK {
		t.Fatalf("read = %d, want 200", rec.Code)
	}
	// D13: the body's identity must be the session's operator, and for a password session
	// that operator IS the username.
	if rec := withCookie(http.MethodPost, "/api/governance/findings/f-1/proposals",
		`{"actor_id":"admin"}`); rec.Code != http.StatusOK {
		t.Fatalf("write = %d, want 200 — the username is the operator id (D13)", rec.Code)
	}
	if rec := withCookie(http.MethodPost, "/api/governance/findings/f-1/proposals",
		`{"actor_id":"someone-else"}`); rec.Code != http.StatusForbidden {
		t.Errorf("identity mismatch = %d, want 403", rec.Code)
	}

	users.bump(userstore.AdminUsername) // the password changes elsewhere
	before := forwarded
	rec := withCookie(http.MethodPost, "/api/governance/findings/f-1/proposals", `{"actor_id":"admin"}`)
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "credential no longer valid") {
		t.Fatalf("write after the password change = %d %q, want 401", rec.Code, rec.Body.String())
	}
	if forwarded != before {
		t.Error("a mutation was forwarded on a session whose password had changed")
	}
}

// stubUsers is the dashboard_users table in a map — enough to drive the session machinery
// this test wires, without a database.
type stubUsers struct {
	rows map[string]userstore.User
}

func (s *stubUsers) GetUser(_ context.Context, username string) (userstore.User, error) {
	u, ok := s.rows[username]
	if !ok {
		return userstore.User{}, userstore.ErrNotFound
	}
	return u, nil
}

func (s *stubUsers) UpdatePassword(_ context.Context, username string, h []byte) (time.Time, error) {
	u := s.rows[username]
	u.PasswordHash = h
	u.UpdatedAt = u.UpdatedAt.Add(time.Second)
	s.rows[username] = u
	return u.UpdatedAt, nil
}

func (s *stubUsers) bump(username string) {
	u := s.rows[username]
	u.UpdatedAt = u.UpdatedAt.Add(time.Second)
	s.rows[username] = u
}

func hash(t *testing.T, password string) []byte {
	t.Helper()
	h, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	return h
}

// A nil Reverify hook skips the re-check (composition choice), everything else holds.
func TestGate_NilReverify(t *testing.T) {
	g := proxy.Gate{Principal: func(*http.Request) (auth.Principal, bool) { return adminOp, true }}
	backend := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	rec := do(g.Wrap(backend), http.MethodPost, "/api/governance/findings/f-1/proposals/p-1/accept", `{"actor_id":"alice"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("nil reverify write = %d, want 200", rec.Code)
	}
}

// GUI-14, measured live 2026-08-19: the identity buffer used to hand the proxy a
// TRUNCATED body under a full-length Content-Length, so every SBOM over 1 MiB died
// mid-forward as a fake 502. Document routes stream through intact; oversized decision
// bodies refuse honestly.
func TestGate_LargeBodies(t *testing.T) {
	big := strings.Repeat("x", (1<<20)+64) // just over the identity cap

	// A document route forwards the FULL body — byte-for-byte, however large.
	h, forwarded := gateFor(adminOp, true, true)
	rec := do(h, http.MethodPost, "/api/evidence/evidence", `{"kind":"sbom","document":"`+big+`"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("document upload = %d, want 200", rec.Code)
	}
	if wantLen := len(`{"kind":"sbom","document":"`+big+`"}`) + len("hit:"); len(*forwarded) != wantLen {
		t.Errorf("forwarded body truncated: got %d bytes, want %d", len(*forwarded), wantLen)
	}

	// The intake door is the same class and is the one that will actually carry 60 MB:
	// its body is the artifact unwrapped (EDR-INTAKE-01 D1), with the metadata in the
	// query string, so nothing in it can name an actor and nothing may be buffered.
	h, forwarded = gateFor(adminOp, true, true)
	rec = do(h, http.MethodPost, "/api/evidence/intake?release_id=rel-1", big)
	if rec.Code != http.StatusOK {
		t.Fatalf("intake upload = %d, want 200", rec.Code)
	}
	if len(*forwarded) != len(big)+len("hit:") {
		t.Errorf("forwarded intake body truncated: got %d bytes, want %d", len(*forwarded), len(big)+len("hit:"))
	}

	// A decision route refuses an oversized body with 413 — never a truncated forward,
	// and never a skipped identity check a padded body could hide a claim behind.
	h, forwarded = gateFor(adminOp, true, true)
	rec = do(h, http.MethodPost, "/api/governance/findings/f-1/proposals", `{"actor_id":"mallory","pad":"`+big+`"}`)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized decision = %d, want 413", rec.Code)
	}
	if *forwarded != "" {
		t.Error("an oversized decision body must never reach the backend")
	}

	// A document route is still a WRITE: scope and session are enforced before it streams.
	h, _ = gateFor(readOp, true, true)
	if rec = do(h, http.MethodPost, "/api/evidence/evidence", `{"kind":"sbom"}`); rec.Code != http.StatusForbidden {
		t.Errorf("read-only operator upload = %d, want 403", rec.Code)
	}
}

// A project rename goes to Registry with the admin node key, so the gate holds Registry's
// admin-only rule for the operator (EDR-KERNEL-01 D5): a write-capable product operator is
// refused, an admin passes, and a PATCH elsewhere is not affected.
func TestGate_ProjectRenameIsAdminOnly(t *testing.T) {
	productOp := auth.Principal{KeyID: "k-3", Name: "carol", Scopes: []string{auth.ProductScopePrefix + "p1"}}
	h, fwd := gateFor(productOp, true, true)
	if rec := do(h, http.MethodPatch, "/api/registry/projects/j1", `{"name":"x"}`); rec.Code != http.StatusForbidden || *fwd != "" {
		t.Fatalf("product operator rename = %d forwarded=%q, want 403 and nothing forwarded", rec.Code, *fwd)
	}
	if rec := do(h, http.MethodPut, "/api/registry/projects/j1/tags", `{"tags":[]}`); rec.Code != http.StatusOK {
		t.Fatalf("product operator tags = %d, want forwarded", rec.Code)
	}
	h, fwd = gateFor(adminOp, true, true)
	if rec := do(h, http.MethodPatch, "/api/registry/projects/j1", `{"name":"x"}`); rec.Code != http.StatusOK || *fwd == "" {
		t.Fatalf("admin rename = %d forwarded=%q, want forwarded", rec.Code, *fwd)
	}
}

// A project merge (EDR-KERNEL-01 D6) is admin-only like a rename, dry run included: a
// write-capable product operator is refused, an admin passes, and the body's actor must be
// the signed-in operator.
func TestGate_ProjectMergeIsAdminOnly(t *testing.T) {
	productOp := auth.Principal{KeyID: "k-3", Name: "carol", Scopes: []string{auth.ProductScopePrefix + "p1"}}
	h, fwd := gateFor(productOp, true, true)
	if rec := do(h, http.MethodPost, "/api/registry/projects/j1/merge", `{"into":"j2","actor_id":"carol","dry_run":true}`); rec.Code != http.StatusForbidden || *fwd != "" {
		t.Fatalf("product operator merge = %d forwarded=%q, want 403 and nothing forwarded", rec.Code, *fwd)
	}
	h, fwd = gateFor(adminOp, true, true)
	if rec := do(h, http.MethodPost, "/api/registry/projects/j1/merge", `{"into":"j2","actor_id":"someone-else"}`); rec.Code != http.StatusForbidden || *fwd != "" {
		t.Fatalf("admin merge in another's name = %d forwarded=%q, want 403", rec.Code, *fwd)
	}
	if rec := do(h, http.MethodPost, "/api/registry/projects/j1/merge", `{"into":"j2","actor_id":"`+adminOp.Name+`"}`); rec.Code != http.StatusOK || *fwd == "" {
		t.Fatalf("admin merge = %d forwarded=%q, want forwarded", rec.Code, *fwd)
	}
}

// Withdrawing an uploaded document (EDR-EVIDENCE-01 D10) is admin only, and the body's actor
// must be the signed-in operator; uploading stays open to a write-capable product operator.
func TestGate_EvidenceWithdrawIsAdminOnly(t *testing.T) {
	productOp := auth.Principal{KeyID: "k-3", Name: "carol", Scopes: []string{auth.ProductScopePrefix + "p1"}}
	h, fwd := gateFor(productOp, true, true)
	if rec := do(h, http.MethodPost, "/api/evidence/evidence/ev-1/withdraw", `{"actor_id":"carol","reason":"x"}`); rec.Code != http.StatusForbidden || *fwd != "" {
		t.Fatalf("product operator withdraw = %d forwarded=%q, want 403 and nothing forwarded", rec.Code, *fwd)
	}
	h, fwd = gateFor(adminOp, true, true)
	if rec := do(h, http.MethodPost, "/api/evidence/evidence/ev-1/withdraw", `{"actor_id":"someone-else","reason":"x"}`); rec.Code != http.StatusForbidden || *fwd != "" {
		t.Fatalf("admin withdraw in another's name = %d forwarded=%q, want 403", rec.Code, *fwd)
	}
	if rec := do(h, http.MethodPost, "/api/evidence/evidence/ev-1/withdraw", `{"actor_id":"`+adminOp.Name+`","reason":"x"}`); rec.Code != http.StatusOK || *fwd == "" {
		t.Fatalf("admin withdraw = %d forwarded=%q, want forwarded", rec.Code, *fwd)
	}
}

// PSIRT-BULLETIN-ACTOR-1: the gate puts the session operator on the forwarded request.
func TestGate_PutsTheOperatorOnTheRequest(t *testing.T) {
	var got string
	backend := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = auth.OperatorFrom(r.Context())
		w.WriteHeader(http.StatusOK)
	})
	g := proxy.Gate{
		Principal: func(*http.Request) (auth.Principal, bool) { return adminOp, true },
		Reverify:  func(*http.Request) (auth.Principal, bool) { return adminOp, true },
	}
	if rec := do(g.Wrap(backend), http.MethodPost, "/api/knowledge/psirt/bulletins", `{"title":"x"}`); rec.Code != http.StatusOK || got != "alice" {
		t.Fatalf("status %d, operator %q", rec.Code, got)
	}
}
