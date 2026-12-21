# EDR-SECURITY-01 — Inbound API Authentication, Authorization & Webhook Trust

Status: **Accepted — implementation in progress** (topology confirmed 2026-07-31: shared platform auth;
see "Realization notes" for the codegen-driven D4/D7 adaptation)
Date: 2026-07-31
Author: parity-closure session (gap cluster F1/F2/F3)

## Purpose

Engineering Decision Record for the greenfield's **inbound edge security** — API-key authentication,
scope-based authorization, and HMAC-verified CI webhook ingest — across the six independently-deployed context
services (Evidence, Knowledge, Governance, Communication, Intelligence, Registry).

It closes parity gaps **F1** (no inbound auth), **F2** (no HMAC webhook), **F3** (no admin key CLI) from
[`PARITY-GAP.md`](../PARITY-GAP.md). Today **every** greenfield service mounts only
`observability.RequestLogger` — every endpoint is open. The monolith had a full model (bcrypt `X-API-Key`
store, three-tier scopes, HMAC webhook, `themis admin` key CLI); this EDR carries that model forward, adapted
to the greenfield's database-per-context topology.

Ground rule: **ADR wins; the PoC (`internal/{domain,usecase,adapter,infrastructure}`) is reference only.**

## Why this is a NEW decision, not a realization of an existing ADR

A deliberate check of the ADR set (2026-07-31) found **no ADR — and no EDR — governs inbound REST
authentication.** The three "Enterprise Security Domain" ADRs (**BCK-0036**, **DOM-0034**, **DOM-0035**) are
about the *business* model (findings, positions, VEX, ownership) — not API auth. **ADR-INT-0069** is a real
Security-category ADR but is scoped to the **Intelligence Gateway's outbound** data governance (enforce
authn/authz/sanitization *before enterprise data leaves the platform*). The monolith implemented API-key auth
as an un-decided infrastructure detail. Inbound edge security is therefore a genuine architectural gap in the
decision record on **both** trees. This EDR establishes it. (Recommend backfilling a companion ADR if the ADR
corpus is meant to be complete; the mechanics below are the decision of record meanwhile.)

## Realizes (ADR traceability)

- **DOM-0035 / BCK-0036** — the Domain is the single authoritative business model; the backend *realizes* it
  and must not redefine business concepts. → **Auth is an implementation concern.** Principals, keys, and
  scopes live in the platform/adapter rings and the domain/app rings never import them (enforced, D1).
- **ADR-INT-0069** — "security enforcement precedes provider invocation; security is an architectural
  responsibility, not a per-component feature." → **Generalized from Intelligence's outbound edge to every
  context's inbound edge:** enforcement happens in shared platform middleware before any handler runs, not
  hand-rolled per service.
- **CON-0016** (complete traceability) — every authenticated request carries a resolvable principal
  (`KeyID`) alongside the existing `X-Correlation-ID`, so who-did-what is auditable.
- **Precedent:** `internal/platform/{observability,eventbus}` — the two existing shared platform concerns, and
  the already-accepted principle (EDR-EVENTBUS-01) that a **shared infrastructure database** (`bus`) does not
  violate context isolation because it carries no business-domain join.

## Grilled against (current-state slice)

Greenfield: every `cmd/<ctx>/main.go` router mounts only `observability.RequestLogger` (evidence:100,
knowledge:161, governance:125, communication:116, registry:76, intelligence:76); no `securitySchemes` in any
`api/*.openapi.yaml`. Monolith reference: `internal/adapter/api/middleware/{auth.go,webhook.go}`,
`internal/adapter/api/{auth.go,hmac.go,mount.go}`, `internal/domain/catalog.go:157-188` (`APIKeyRecord`,
scopes), `internal/infrastructure/cli/admin.go`, `api/openapi.yaml:509-517` (the two security schemes).

---

## Headline architectural invariant

**Inbound edge security is a shared platform capability that no bounded context owns.** Exactly as the
Platform owns message *transport* (eventbus) and *telemetry* (observability), it now owns *edge security*.
Contexts own business state; the Platform authenticates and authorizes the request before a context handler
sees it; **the domain and app rings never import auth** (a principal is passed in as data, if at all). One
credential, issued once, is honored by all six services.

## Governing principle — freeze the contract, mature the mechanism

| Decision | Contract (frozen now) | Implementation (matures later) |
| --- | --- | --- |
| D1/D2 | a shared `auth` port + middleware carrying an `AuthPrincipal`; one identity store | bcrypt key table now → OIDC/JWT/mTLS behind the same middleware later |
| D4 | three scope tiers (`admin`/`read`/`product:<id>`) as the authorization contract | per-route checks now → policy engine later, same scope vocabulary |
| D5 | HMAC-signed webhook ingest as a distinct trust path | shared-secret HMAC now → per-CI signing keys later |

---

## Decisions (proposed)

### D1 — Inbound auth is the third shared platform package

`internal/platform/auth` is created as a peer of `observability` and `eventbus`. It exports the middleware
(`RequireAPIKey`, `RequireScope`), the `AuthPrincipal` value, and the identity store port. **Only `adapters`
and the `cmd` composition root may import it** — enforced by a new depguard rule `platform-auth-infra-only`
(mirroring `platform-eventbus-infra-only`) and an arch test `TestPlatformAuthIsBusinessAgnostic` (auth imports
no bounded context and no registry — kernel + drivers only). The `domain` and `app` rings never see it.

### D2 — Identity lives in one shared `auth` database (the confirmed topology)

A small dedicated database `auth` holds a single `api_keys` table
(`id, name, key_hash, scopes text[], created_at, expires_at, revoked_at`). Every context's composition root
opens a read pool against it and mounts the same middleware. Justified exactly as the shared `bus` DB is:
it is **infrastructure identity, not business state**, so no cross-context *business* join is created and
database-per-context isolation for business data is preserved.

- Config switch **`THEMIS_AUTH_DATABASE_DSN`**, mirroring `THEMIS_BUS_DATABASE_DSN`. Set ⇒ auth enforced;
  unset ⇒ auth **disabled with a loud startup warning** (`AUTH DISABLED — dev only`), so local single-service
  dev stays frictionless (same ergonomics as the bus stub).
- **`THEMIS_AUTH_REQUIRED=1`** hard-fails startup if the DSN is unset — production (systemd) sets this, so a
  prod node can never silently boot open. (Fail-open is a *dev* affordance only, never the prod default.)

### D3 — Credential format & verification (ported from the monolith)

Opaque random bearer token presented in the **`X-API-Key`** header; stored **bcrypt-hashed** at rest
(`golang.org/x/crypto/bcrypt`, already in the tree). The middleware loads active keys, `bcrypt`-compares,
rejects expired/revoked, and attaches `AuthPrincipal{KeyID, Scopes}` to the request context. Failures return
RFC-7807 `problem+json 401` (the existing error envelope). Linear-scan-over-active-keys is retained from the
monolith (acceptable at expected key counts; a lookup index is a later mechanism change, not a contract one).

### D4 — Authorization: three scope tiers (ported)

`admin` (global), `read` (authenticated but blocked from mutating endpoints), `product:<id>` (scoped to one
product's resources). Middleware `RequireScope(...)` guards routes in the adapter layer. Product-scoped keys
authorize only routes carrying that product/release id (Registry, Evidence, Knowledge, Governance,
Communication); Intelligence exposes no product-scoped routes, so it honors `admin`/`read` only.

### D5 — HMAC-verified CI webhook ingest (F2) on Evidence

`POST /webhooks/scan` on the **Evidence** service (the ingest context). Header **`X-Themis-Signature`** = hex
`HMAC-SHA256(rawBody, secret)`, **constant-time** compared; secret from **`THEMIS_WEBHOOK_SECRET`**. This path
is **exempt from `X-API-Key`** (it has its own trust mechanism) and drives an Evidence register with
provenance `actor=webhook` + CI job/pipeline metadata. No secret ⇒ the route returns 401 (never open).

### D6 — Admin key CLI (F3)

A small `cmd/authadmin` binary (`create-key --name --scope ... --expires`, `revoke-key --id`) writes to the
shared `auth` DB: it generates the token, prints it **once**, and stores only the bcrypt hash. This is the
greenfield equivalent of the monolith's `themis admin create-key/revoke-key`.

### D7 — Spec-first: security schemes in every OpenAPI (API change)

Add `securitySchemes` (`ApiKeyAuth`: `apiKey`/header/`X-API-Key`; `WebhookSignature`: `apiKey`/header/
`X-Themis-Signature`) and the appropriate `security:` requirement to **every** `api/*.openapi.yaml`, then
`make generate-api-<context>`. The spec documents the contract; the D1 middleware enforces it. Handlers stay
generated, never hand-edited.

### D8 — Enforcement boundary

Middleware wraps all `/api/v1` business routes. **Exempt (always unauthenticated):** `/healthz`, `/readyz`
(parity gap F5, when added), `/metrics` (F4), and `POST /webhooks/scan` (its own HMAC trust). A future dev
`DELETE /dev/*` purge route stays gated behind its existing dev flag *and* `admin` scope.

### D9 — Quality gates

`internal/platform/auth` (middleware + store) sits in the adapters/infra coverage tier (**90%**); the key
store in the aggregate-store tier (**80%**). The `auth` DB owns an up/down-reversible migration under a
`migrations/` dir. Middleware unit tests cover: valid key, missing header, expired, revoked, wrong scope,
and (webhook) good/bad/missing signature. New package + new DB + new depguard rule + API change are all
"Must ask" items — **this EDR is that ask**, and its sign-off authorizes them.

### D10 — The authenticated principal IS the audit actor (added 2026-09-21)

Decided by the user after `DEF_GOV_DECIDER_UNVERIFIED`: *"Governance decisions are audit records. A
free-text `decided_by` that has no relationship to the authenticated principal is not sufficient
provenance."*

**The invariant.** Every Governance decision carries an explicit, machine-identifiable actor
provenance, and **a decision cannot claim an authenticated actor when authentication was not
performed.**

**What was wrong.** `DecisionRequest.actor_id` was free text taken verbatim. The API key
authenticated the CALLER and the audit trail recorded a self-declaration, with nothing relating the
two. Measured consequence: 138 proposal rejections recorded as decided by
`your.name@example.com`, a placeholder pasted out of a command.

And it was worse than unverified — it was **forgeable**. A caller sending
`actor_id: "key:whatever"` was recorded as exactly that, so once any prefix convention existed a
request could impersonate a principal. Proven by the guard test against the pre-fix code.

The identity was already present and already named for this purpose: `auth.Principal.KeyID` is
documented as *"the auditable actor id (CON-0016 traceability)"*. The gap was that the Governance
HTTP adapter never read it — the package doc even claimed *"a real deployment derives it from auth
middleware"*, describing an intention nothing implemented.

**The resolution.**

    principal present  →  key:<KeyID>      server-derived; actor_id IGNORED
    principal absent   →  dev:<actor_id>   caller-declared, explicitly MARKED
    neither            →  400

`key:` is unforgeable because the `dev:` marker is applied to **whatever** the caller sends: a body
claiming `key:key-7` becomes `dev:key:key-7`. The prefix is a server-side fact, not a claimable
string.

**Why the unauthenticated path is supported rather than refused.** Auth is optional by design (D8 —
`THEMIS_AUTH_DATABASE_DSN` unset = disabled for single-context dev), so refusing would break
development. Per the user: *"I would not silently invent a production-looking identity when auth is
disabled."* Hence marked, never dressed up. Had this existed, the 138 would read
`dev:your.name@example.com` — still a placeholder, but visibly unverified.

**Production needs no new switch.** `THEMIS_AUTH_REQUIRED=1` already hard-fails startup when the
auth DSN is empty, so a production node cannot boot without auth; every request therefore carries a
principal, and every decision is authenticated. The existing guard delivers the invariant's second
half with no new configuration.

**Scope: the PROPOSER path is bound too.** A raised proposal is an audit record as well, and
`proposerFrom` was worse — it defaulted the id to the literal `"api"`, fabricating provenance from
no input at all. Fixing only the decider would have left the identical defect in the adjacent
function, which is the mistake `DEF_VEX_COVERING_FIRST_MATCH` was made of. The proposer path still
accepts a missing id (raising has always worked without one) and records `dev:api`.

**`actor_id` stays REQUIRED in the spec**, deliberately, even though it is ignored when
authenticated. Making it optional turns it into a pointer in the generated server and ripples
through every caller and test for no gain in the invariant. Its description states that it is the
development identity and is ignored under authentication.

**Historical records are NOT rewritten.** The 138 keep their placeholder attribution, recorded in
`docs/OPERATIONAL-ACTIONS.md`. Per the user: correcting them *"would make the database look cleaner
while making the audit trail less honest"*, and would risk implying the corrected identity was
present at decision time. This decision prevents recurrence; it does not edit history.

## Realization notes (2026-07-31 — discovered during implementation)

A codegen constraint changed *how* D4/D7 are enforced (the contract — the scope vocabulary and the
"authenticate-then-authorize at the edge" invariant — is unchanged; only the mechanism moved, per the
governing principle):

- **oapi-codegen does not emit per-operation auth** from the OpenAPI `security` / `securitySchemes` blocks.
  Its generated chi handler applies `ChiServerOptions.Middlewares` uniformly to every operation. So
  per-route scope enforcement **cannot** come from the spec; it is applied at **mount time** in each
  `cmd/<ctx>/main.go`.
- **D4 is realized as method-based enforcement** (`auth.RequireWriteScope`): read methods (GET/HEAD/OPTIONS)
  pass for any authenticated principal (the `read` floor); mutating methods require a write-capable key
  (`AuthorizeWrite()` — admin or product-scoped, not read-only). The three-scope **vocabulary** is preserved
  and stored; only the enforcement granularity changed.
- **Product-scope *isolation* to a specific product is deferred.** Greenfield routes key on release / finding
  / faultline, not product, so restricting a `product:<id>` key to one product needs resource→product
  resolution — a follow-up. Product-scoped keys are currently treated as write-capable (BACKLOG follow-up).
  **CLOSED 2026-09-30 for the Governance write surface by `EDR-DELIVERY-01` (N-M0):** those routes now
  resolve Finding → release → product over the Registry read API and authorize `admin` or that product
  explicitly, fail-closed. `AuthorizeWrite` remains the method floor for the other contexts, where the
  deferral stands. The vocabulary gained a fourth scope there (`delivery:callback`) and is now CLOSED —
  validated at mint time, and an unknown scope no longer counts as write-capable anywhere.
  **Also CLOSED 2026-10-12 for Evidence's two write doors** (`POST /intake` and `POST /evidence`) — see the
  paragraph below this list.
- **D7 spec `securitySchemes` are documentation-only** under the current codegen (they annotate the API
  contract but do not generate enforcement). Still worth adding for accurate API docs; enforcement stays in
  the composition-root middleware.

**D4's product-scope deferral is now closed for the Evidence write doors too (2026-10-12,
`phase3-bot-intake` Group 2 / EDR-INTAKE-01 B3 + B7).** **Both** `POST /api/v1/intake` **and** the older
`POST /api/v1/evidence` resolve their target release to its owning Product and authorize `admin` or exactly
that product — `auth.Principal.AuthorizeProduct` — read-only and **before anything is written**, in the same
shape N-M0 closed it for the Governance write surface. On the name road the Product is resolved first and
authorized before the Project is even looked up; on the `release_id` road the release's project and owning
product are loaded and authorized the same way, which is why a `product:<P>` key naming another product's
release id no longer reaches the floor's "a principal and no resource" blind spot. The check is
**fail-closed** (an unreadable or unwired Registry seam refuses) and **non-disclosing**: for a confined key,
another product's name, a name that resolves to nothing, an ambiguous name, another product's release id and
a release id that does not exist are all one `403 unauthorized`, byte-identical, because a status code that
distinguished them would make either door a product-existence oracle for the holder of any product key; only
`admin` is told `404 unknown_release` or `422 ambiguous_name`. The **one** existing response that moved is a
`product:<P>` key naming a non-existent `release_id`, which used to get `404`. Everything else on the
Evidence write surface, and every other context except Governance, keeps the method-based `AuthorizeWrite`
floor — widening that is still its own decision, and the deferral above stands for it.

## Realization note (2026-10-13) — "inbound-edge only" was not a model, it was a hole

**What was claimed.** That auth is *inbound-edge only* and **inter-service read clients send no
key** — written in `CLAUDE.md`, in `internal/intelligence/adapters/readapi/proposal_writer.go`'s
package doc ("Read clients elsewhere in this package send no key (inbound-edge auth is read-open
for inter-service reads)") and in `registry.go`'s header ("Read-only; sends no key (inter-service
reads are auth-open)").

**Why it is false.** There is no such thing as "read-open" at the inbound edge. The edge is one
switch per node (`THEMIS_AUTH_DATABASE_DSN`), and the method floor (`RequireWriteScope`) lets an
*authenticated* principal read — it does not let an *anonymous* caller read. A node whose peers
send no credential therefore cannot have auth switched on at all. Measured on the enterprise VM
(2026-10-13): **Evidence, Registry and Governance were all running `AUTH DISABLED`**, not by
choice but because turning them on broke reads that sent no key. The sentence described an
accident as a design.

It was also already untrue in two places that had hit the wall: Communication's two read seams
(M1b-8, 2026-10-05) and Governance's three (#131). Each fix was written as a local one, so the
claim stayed in the documents while the code outgrew it twice.

**What it cost, concretely.** The worst case is not a degraded read; it is a **silent stop**.
Knowledge's inventory read is correlation's input, so with auth on at Evidence an uploaded SBOM
correlated to nothing, no Finding opened, and every dashboard stayed green while the estate went
blind — the failure visible only as a 401 in a bus reader's log.

**The rule, stated once.** *Every* Themis node that calls another Themis node reads
`THEMIS_API_KEY` and sends it as `X-API-Key` on every such call; unset means no header (the
auth-off dev case); the key is never logged (a boolean `api_key_set` is logged at startup
instead); and a 401/403 from a peer produces an error that names the variable and the scope the
call needs, distinguishing *no key sent* from *a key the peer refused*. Scope follows the call:
`read` for reads, write-capable for a write.

**One consequence worth stating, because it is the surprise in this change.** A *capability
invocation* is a POST. Intelligence's edge applies the same method floor as everyone's, so
Governance calling `recommend_position` on an authenticated Intelligence node needs a
**write-capable (`admin`) key** — a read-only key authenticates and is then refused. Nothing in
Intelligence is mutated by it; the floor is method-based (D4 realization), not semantic. That is
a known cost of the method floor, not a new decision, and the client's 403 says so.

**Audit of every inter-service HTTP client under `internal/*/adapters`** (external feed, Jira and
LLM-provider clients excluded — they talk to third parties, not to Themis nodes):

| Client | Calls | Before | After |
| --- | --- | --- | --- |
| `communication/adapters/governance` | Governance (read) | sends key (M1b-8) | unchanged |
| `communication/adapters/registry` | Registry (read) | sends key (M1b-8) | unchanged |
| `governance/adapters/registry` | Registry (read) | sends key (#131) | unchanged |
| `governance/adapters/knowledge` | Knowledge (read) | sends key (#131) | unchanged |
| `governance/adapters/evidence` | Evidence (read) | sends key (#131) | unchanged |
| `governance/adapters/intelligence` | Intelligence (**POST** invoke) | **no key** | `WithAPIKey`; needs a **write-capable** key |
| `knowledge/adapters/evidence` | Evidence (read ×3) | **no key** | `WithAPIKey`, wired in `knowledge/adapters/wiring` |
| `intelligence/adapters/readapi/assessment` | Governance (read ×3) | **no key** | `WithAPIKey`, wired |
| `intelligence/adapters/readapi/precedent` | Governance (read ×2) | **no key** | `WithAPIKey`, wired |
| `intelligence/adapters/readapi/registry` | Registry (read walk) | **no key** | `WithAPIKey`, wired |
| `intelligence/adapters/readapi/proposal_writer` | Governance (**POST**) | sends key | key now trimmed; 403 names the scope |
| `dashboard/proxy` | all six nodes | injects the key | unchanged (not under `internal/*/adapters`) |

Evidence and Registry call no other node: Evidence resolves releases through Registry's **store**
in the shared `evidence` database, not over HTTP.

**Where it is proven.** A header test beside each client (key set ⇒ `X-API-Key` present and
exactly the configured value, trimmed; key unset ⇒ the header is ABSENT; 401/403 ⇒ an error that
names `THEMIS_API_KEY` and never echoes the credential), a wiring guard for the two compositions
that had to hand the key over (`knowledge/adapters/wiring`, `intelligence/adapters/wiring` —
"wiring is no gate"), and the end-to-end proof
`TestPipeline_SBOMToPublishedVEX_WithInboundAuthOnEveryNode` (`make e2e-pipeline`): the same
SBOM → published-OpenVEX scenario with `THEMIS_AUTH_DATABASE_DSN` set on **every** node of the
pipeline and each node holding its own minted key, asserting first that an unauthenticated call
is refused. Intelligence is not in that harness (it needs a provider, and its client would have
to be wired into Governance before Governance exists), so its five seams are covered by the
header and wiring tests.

Operator guidance: `INSTALLATION.md` → "Switching auth on for every node";
`deploy/node.env.example` names the scope each node's key needs.

## Realization note (2026-10-13, later) — Registry confined product keys

D4 says a `product:<id>` key authorizes only its own product's resources. Registry never
checked: behind `RequireWriteScope`'s method floor, any product key could register projects,
releases, microservices, customers and deployments under **any** product, and could create
new products. Found while answering how a CI pipeline creates a project under its product.

Registry's write handlers now confine the key (`internal/registry/adapters/http/handler.go`):

| Route | `product:<P>` key | `admin` / auth off |
| --- | --- | --- |
| `POST /products` | `200` + `P`'s existing id when the name is `P`'s (case-insensitive); otherwise `403`. Never creates. | find-or-create, unchanged |
| `POST /projects` | only under `P` | unchanged |
| `POST /releases` | only under a project `P` owns | unchanged |
| `POST /products/{id}/microservices` | only `{id}` = `P` | unchanged |
| `POST /customers`, `POST /microservices/{id}/deployments` | `403` — they span products | unchanged |

The refusal is one constant `403`, byte-identical for a foreign, a missing and an unreadable
parent, so a product key cannot use Registry as an existence oracle — the rule intake already
keeps (EDR-INTAKE-01 B3). An `admin` key keeps its `422 unknown product/project`. Proven in
`internal/registry/adapters/http/handler_auth_test.go`.

## Not in scope (explicit non-goals)

OAuth2 / OIDC / JWT / SSO; per-human user identity (keys are service/tenant credentials, not users); mTLS;
automated secret rotation; inbound rate limiting (a separate concern, absent in both trees today); and
signature verification of SBOM/VEX *documents* (tracked separately; both trees only stub it).

## Implementation plan (post-sign-off — one PR per numbered step, `make check-ci` green each)

1. `internal/platform/auth` package: `AuthPrincipal`, store port + Postgres store, `RequireAPIKey` /
   `RequireScope` middleware, `auth` DB migration. Unit + store tests. depguard rule + arch test.
2. `cmd/authadmin` create-key/revoke-key.
3. Wire the middleware into all six `cmd/<ctx>/main.go` routers (behind `THEMIS_AUTH_DATABASE_DSN`);
   per-route `RequireScope`.
4. D5 webhook route on Evidence (spec + generated handler + HMAC verify).
5. D7 spec `securitySchemes` across all `api/*.openapi.yaml`; regenerate.
6. `deploy/node.env.example` + `INSTALLATION.md` + systemd env: document `THEMIS_AUTH_DATABASE_DSN`,
   `THEMIS_AUTH_REQUIRED`, `THEMIS_WEBHOOK_SECRET`, and the `auth` DB in the create-databases step.

### 2026-12-21 realization note — a verified key is not compared twice (AUTH-PERF-1)

**Measured 2026-12-21.** `RequireAPIKey` read every active key and ran bcrypt against each, in
turn, on every request, and kept nothing. bcrypt is slow on purpose, so each inter-node call
cost a uniform 0.45 s of CPU on an installation with a handful of keys. Governance's score
sweep makes two Knowledge reads per Finding: after a restart it held Knowledge at about 160%
CPU for most of an hour. The local model shares those cores; it fell from about 16 tokens/s to
0.3, and every AI call ran into the 300 s limit and was reported as `unreachable`.

The middleware now keeps, in memory and per process, WHICH stored key a token matched, keyed by
the token's SHA-256. The token is not kept. What is unchanged, and is the point:

- the active-key list is still read on every request;
- a remembered token is accepted only while its key is in that list, with the same stored
  hash, and unexpired — so a revoked, expired or re-issued key is refused on the next request,
  exactly as before;
- a token that never verified is never remembered and pays the full scan each time;
- the memo is bounded and is emptied when full; a restart empties it.

Stored keys, their hashes, scopes and the per-node enforcement are untouched. What changed is
the cost of asking the same question again.

**Measured on the estate after the change (2026-12-21).** The first call with a key took
0.295 s (one bcrypt scan), the next four 0.003 s each. With Governance's score sweep running
after a full restart, the local model wrote 16.3 tokens/s and a `recommend_position` call
answered in 88 s. Knowledge still ran above one core during the sweep, so the sweep's own cost
is now what remains of it (backlog AUTH-PERF-2).
