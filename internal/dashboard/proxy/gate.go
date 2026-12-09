package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/themis-project/themis/internal/platform/auth"
)

// Gate is the v1 scope-and-identity enforcement in front of the proxy (EDR-GUI-01
// D11/D13). It exists because D4 injects the ADMIN node key toward the nodes for every
// request — the nodes never see the operator's key until v2 pass-through — so the proxy
// is the only place that knows both WHO is asking (the session) and WHAT they ask (the
// route). Without this gate, a read-only operator's restriction is enforced nowhere.
type Gate struct {
	// Principal resolves the request's session to its operator (session.Handler.Principal).
	Principal func(*http.Request) (auth.Principal, bool)
	// Reverify is the mutation-path re-check (D12): the session's CREDENTIAL must still
	// be good before a write is forwarded — the API key still active, or, for a password
	// session, the user row still present with the password it had at login. Nil skips
	// the re-check (tests compose it separately; production always sets it).
	Reverify func(*http.Request) (auth.Principal, bool)
}

// maxIdentityBody bounds how much of a mutation body the identity check reads. Real
// decision bodies are well under 1 KiB; the bound only stops a hostile client from
// making the proxy buffer gigabytes.
const maxIdentityBody = 1 << 20

// documentPosts are mutation routes whose payload is a DOCUMENT, not a decision: they
// carry no identity claims for D13 to check, and their bodies routinely exceed
// maxIdentityBody (a real SBOM is megabytes). They skip the identity buffer and stream
// through intact. Measured 2026-08-19 (GUI-14): the buffer used to hand the proxy a
// TRUNCATED body under a full-length Content-Length, so every SBOM over 1 MiB died
// mid-forward as a fake 502 "node unreachable". Membership requires a route that is a
// pure document intake, never one whose body can name an actor.
var documentPosts = map[string]bool{
	"/api/evidence/evidence": true,
	// The intake door is the same class, more so: its body is the artifact UNWRAPPED
	// (EDR-INTAKE-01 D1) — a raw SBOM or a Cortex CSV, routinely tens of megabytes, with
	// the metadata in the query string, so there is no field in it that could name an
	// actor. Omitting it here would 413 every upload over 1 MiB, which is GUI-14 again.
	"/api/evidence/intake": true,
}

// statelessPosts are POST routes that RECORD NOTHING, so a read-scoped operator may use
// them (D11): the two Information-capability invokes (T7 — they propose no stance and
// nothing reaches Governance) and the publication preview (a non-recording render —
// "what WOULD this position render as", D9). The recommend_position invoke is
// deliberately ABSENT — it records an advisory Proposal in Governance, which makes it a
// write however reversible it looks. Membership requires positive evidence of
// statelessness, never "it looks read-ish".
var statelessPosts = map[string]bool{
	"/api/intelligence/capabilities/plan_remediation/invoke":      true,
	"/api/intelligence/capabilities/explain_vulnerability/invoke": true,
	"/api/intelligence/capabilities/compare_releases/invoke":      true,
	"/api/communication/previews":                                 true,
}

// adminWrites are mutation route prefixes that only an admin operator may use, where the node's
// own rule is admin-only. The node cannot enforce it for the GUI: it sees the injected node
// key, never the operator's. The PSIRT bulletin register is admin-only (EDR-PSIRT-01 R2), and
// so is the PSIRT alias list (EDR-PSIRT-02 D6): an alias changes matching for every product.
// Lowering or unpinning the verdict fence (EDR-PSIRT-02 D9) decides which judging logic the
// whole estate runs. A check of a name match (EDR-PSIRT-02 D5) has a CVE's card fetched, which
// every product's page then shows. A PSIRT case and the triage state of a CVE span products
// (EDR-PSIRT-02 D7), so a product-scoped operator may read them and not change them; the rule
// that opens a case by itself (D13) acts on every product. Telling a PSIRT tie's state again
// (D9) publishes to the release's audience and is the one way out of "told once, ever"; closing
// a release's waiting PSIRT notices unsent (D9) decides that nobody will be told.
var adminWrites = []string{
	"/api/knowledge/psirt/bulletins", "/api/knowledge/psirt/aliases", "/api/knowledge/psirt/checks", "/api/knowledge/verdict-fence",
	"/api/knowledge/psirt/associations",
	"/api/governance/psirt/cases", "/api/governance/psirt/triage", "/api/governance/psirt/case-rule",
	"/api/governance/psirt/issues", "/api/governance/psirt/issue-merges", "/api/governance/psirt/reports",
	"/api/communication/psirt-notices",
}

// isAdminWrite also covers a project rename (EDR-KERNEL-01 D5): PATCH on a Registry project,
// and a project merge (D6): POST /api/registry/projects/{id}/merge. Both are matched by METHOD
// as well as path, because a product-scoped operator may still PUT that project's tags. And it
// covers withdrawing an uploaded document (EDR-EVIDENCE-01 D11):
// POST /api/evidence/evidence/{id}/withdraw, which changes what a release is judged from.
func isAdminWrite(r *http.Request) bool {
	const evidence = "/api/evidence/evidence/"
	if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, evidence) && strings.HasSuffix(r.URL.Path, "/withdraw") {
		return true
	}
	const projects = "/api/registry/projects/"
	if r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, projects) {
		return true
	}
	if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, projects) && strings.HasSuffix(r.URL.Path, "/merge") {
		return true
	}
	for _, prefix := range adminWrites {
		if r.URL.Path == prefix || strings.HasPrefix(r.URL.Path, prefix+"/") {
			return true
		}
	}
	return false
}

// isAdvisoryAsk reports the one recording POST a read-scoped operator may send (owner rule,
// 2026-11-25, EDR-GUI-02 D15): asking the AI for a position on one Finding,
// POST /api/governance/findings/{id}/recommend. It records an ADVISORY proposal on inferred
// evidence, which no rule can accept and which changes no Position: the Finding stays exactly
// as open as it was until a write-capable person decides. Accepting, rejecting and raising a
// proposal stay writes. The direct Gateway invoke of recommend_position stays refused: this
// route is the one Governance owns and audits.
func isAdvisoryAsk(r *http.Request) bool {
	if r.Method != http.MethodPost {
		return false
	}
	const prefix, suffix = "/api/governance/findings/", "/recommend"
	p := r.URL.Path
	if !strings.HasPrefix(p, prefix) || !strings.HasSuffix(p, suffix) {
		return false
	}
	id := p[len(prefix) : len(p)-len(suffix)]
	return id != "" && !strings.Contains(id, "/")
}

// severityRoute returns what follows "/severity" on an owner-set severity route
// (/api/governance/findings/{id}/severity[/...]), and whether the path is one.
func severityRoute(path string) (string, bool) {
	const prefix = "/api/governance/findings/"
	if !strings.HasPrefix(path, prefix) {
		return "", false
	}
	id, rest, ok := strings.Cut(path[len(prefix):], "/")
	if !ok || id == "" || (rest != "severity" && !strings.HasPrefix(rest, "severity/")) {
		return "", false
	}
	return strings.TrimPrefix(rest, "severity"), true
}

// isSeverityPreview reports the owner-set severity preview: it computes a score and records
// nothing, so a read-scoped operator may use it.
func isSeverityPreview(r *http.Request) bool {
	rest, ok := severityRoute(r.URL.Path)
	return ok && r.Method == http.MethodPost && rest == "/preview"
}

// isOwnerSeverityWrite reports a route that sets or removes an owner-set severity. Governance's
// rule is admin only (EDR-SCORING-01 OS4), and for the GUI only this gate can enforce it.
func isOwnerSeverityWrite(path string) bool {
	_, ok := severityRoute(path)
	return ok
}

// isRead classifies a request for D11: read methods, the stateless POSTs, and the advisory ask.
func isRead(r *http.Request) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	return statelessPosts[r.URL.Path] || isAdvisoryAsk(r) || isSeverityPreview(r)
}

// Wrap enforces, in order: a session exists (401), the scope covers the route class
// (403), the body's identity claims match the session operator (403, D13), and — writes
// only — the session's credential is still good (401, D12). Only a request that clears all
// four is forwarded; the API answers JSON problems, never login redirects, because a fetch
// cannot follow a redirect to an HTML form.
func (g Gate) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, ok := g.Principal(r)
		if !ok {
			writeProblem(w, http.StatusUnauthorized, "authentication required", "sign in at /login")
			return
		}
		// The proxy forwards who is signed in beside the node key (PSIRT-BULLETIN-ACTOR-1).
		r = r.WithContext(auth.WithOperator(r.Context(), p.Name))
		if isRead(r) {
			next.ServeHTTP(w, r)
			return
		}
		if !p.AuthorizeWrite() {
			writeProblem(w, http.StatusForbidden, "read-only operator", "this operation records a decision and requires a write-capable key")
			return
		}
		if (isAdminWrite(r) || isOwnerSeverityWrite(r.URL.Path)) && !p.IsAdmin() {
			writeProblem(w, http.StatusForbidden, "admin only", "this operation requires the "+auth.ScopeAdmin+" scope")
			return
		}
		if !documentPosts[r.URL.Path] && !g.identityMatches(w, r, p) {
			return // identityMatches wrote the problem
		}
		if g.Reverify != nil {
			if _, active := g.Reverify(r); !active {
				// One refusal for both session kinds, because the operator's next step is
				// the same and the proxy has no business naming which credential failed.
				writeProblem(w, http.StatusUnauthorized, "credential no longer valid",
					"the session's API key was revoked or expired, or its password was changed; sign in again")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// identityMatches enforces D13: if the mutation body claims an identity
// (proposer_id / actor_id), it must be the session's operator — a client that can send
// JSON can lie, and a lie must never reach an append-only audit trail. Validate-and-403
// over silent rewriting: refusing a lie loudly is the Themis direction, and a
// well-behaved SPA never notices the check exists. A body that is not JSON (or has no
// identity fields) passes — those routes' own validation owns their shape.
func (g Gate) identityMatches(w http.ResponseWriter, r *http.Request, p auth.Principal) bool {
	if r.Body == nil {
		return true
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxIdentityBody+1))
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "unreadable body", err.Error())
		return false
	}
	// Over the cap ⇒ refuse HONESTLY (413), never forward: handing the proxy a truncated
	// body under a full-length Content-Length kills the outbound write and reads as a fake
	// 502 (GUI-14) — and skipping the check instead would let a padded body smuggle an
	// identity claim past D13. Decision bodies are tiny; a document belongs in documentPosts.
	if len(raw) > maxIdentityBody {
		writeProblem(w, http.StatusRequestEntityTooLarge, "body too large for a decision",
			"mutation bodies are capped at 1 MiB; document uploads use the evidence route")
		return false
	}
	r.Body = io.NopCloser(bytes.NewReader(raw)) // the forwarded request needs the body back
	var claims struct {
		ProposerID *string `json:"proposer_id"`
		ActorID    *string `json:"actor_id"`
	}
	if json.Unmarshal(raw, &claims) != nil {
		return true
	}
	for _, c := range []*string{claims.ProposerID, claims.ActorID} {
		if c != nil && *c != p.Name {
			writeProblem(w, http.StatusForbidden, "identity mismatch",
				"the body claims an identity that is not the signed-in operator")
			return false
		}
	}
	return true
}
