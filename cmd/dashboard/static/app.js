/* Themis dashboard — vanilla JS, no dependencies.
   Every fact on screen is fetched live through the same-origin proxy
   (/api/<node>/...); nothing is stored here. Views are functions of API
   responses; the hash is the only client state that survives a refresh. */

"use strict";

/* ---------- tiny utilities ---------- */

const $ = (sel, el = document) => el.querySelector(sel);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({
  "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
}[c]));

const asArray = (j) => Array.isArray(j) ? j : (j && typeof j === "object" ? (j.items || j.entries || []) : []);

function timeAgo(iso) {
  if (!iso) return "never";
  const s = (Date.now() - new Date(iso).getTime()) / 1000;
  if (!isFinite(s)) return "—";
  if (s < 90) return "just now";
  if (s < 5400) return `${Math.round(s / 60)} min ago`;
  if (s < 172800) return `${Math.round(s / 3600)} h ago`;
  return `${Math.round(s / 86400)} d ago`;
}

function toast(msg) {
  const t = $("#toast");
  t.textContent = msg;
  t.hidden = false;
  clearTimeout(toast._t);
  toast._t = setTimeout(() => { t.hidden = true; }, 3500);
}

/* ---------- API ---------- */

class NodeDown extends Error { constructor(node) { super(`${node} unreachable`); this.node = node; } }

/* A 401 means the session expired or the key was revoked mid-use (D12): the only
   honest continuation is the login form — data fetched on a dead session would render
   as a broken page, not as "signed out". */
function sessionGone() { location.href = "/login"; }

async function apiGET(node, path) {
  const r = await fetch(`/api/${node}${path}`, { headers: { Accept: "application/json" } });
  if (r.status === 401) { sessionGone(); throw new Error("session expired"); }
  if (r.status === 502) throw new NodeDown(node);
  if (r.status === 404) return null;
  if (!r.ok) throw new Error(`${node} ${path} → ${r.status}`);
  if (r.status === 204) return null;
  return r.json();
}

/* apiRaw returns the response itself for callers that read a non-200 status as an answer
   (a 503 scope preview means "no Registry seam", not "nothing"). */
async function apiRaw(node, path) {
  const r = await fetch(`/api/${node}${path}`, { headers: { Accept: "application/json" } });
  if (r.status === 401) { sessionGone(); throw new Error("session expired"); }
  if (r.status === 502) throw new NodeDown(node);
  return r;
}

async function apiPOST(node, path, body) {
  const r = await fetch(`/api/${node}${path}`, {
    method: "POST",
    headers: { Accept: "application/json", ...(body ? { "Content-Type": "application/json" } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (r.status === 401) { sessionGone(); throw new Error("session expired"); }
  if (r.status === 502) throw new NodeDown(node);
  return r;
}

async function apiPUT(node, path, body) {
  const r = await fetch(`/api/${node}${path}`, {
    method: "PUT",
    headers: { Accept: "application/json", "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (r.status === 401) { sessionGone(); throw new Error("session expired"); }
  if (r.status === 502) throw new NodeDown(node);
  return r;
}

async function apiDELETE(node, path) {
  const r = await fetch(`/api/${node}${path}`, { method: "DELETE", headers: { Accept: "application/json" } });
  if (r.status === 401) { sessionGone(); throw new Error("session expired"); }
  if (r.status === 502) throw new NodeDown(node);
  return r;
}

async function problemDetail(r) {
  const j = await r.json().catch(() => ({}));
  return j.detail || j.title || `status ${r.status}`;
}

/* ---------- theme: a two-position toggle (VM feedback #1) ---------- */

const THEMES = ["enterprise", "midnight"];

function applyTheme(name) {
  // "ops-night" is a shade of the new GUI (EDR-GUI-02 D7) this page does not have: show it as
  // Midnight here WITHOUT saving, so visiting this page does not reset the choice made there.
  if (name === "ops-night") {
    document.documentElement.dataset.theme = "midnight";
    $("#theme-toggle .tt-icon", document).textContent = "☾";
    $("#theme-toggle .tt-name", document).textContent = "Midnight";
    return;
  }
  if (!THEMES.includes(name)) name = "enterprise"; // migrates retired theme names
  document.documentElement.dataset.theme = name;
  localStorage.setItem("themis-theme", name);
  const dark = name === "midnight";
  $("#theme-toggle .tt-icon", document).textContent = dark ? "☾" : "☀";
  $("#theme-toggle .tt-name", document).textContent = dark ? "Midnight" : "Enterprise";
}

$("#theme-toggle").addEventListener("click", () =>
  applyTheme(document.documentElement.dataset.theme === "midnight" ? "enterprise" : "midnight"));
applyTheme(localStorage.getItem("themis-theme") || "enterprise");

/* ---------- who is looking (the authenticated session, or config when auth is off) ---------- */

let WHO = "operator"; // filled by /whoami; becomes actor_id / proposer_id on decisions
let CAN_WRITE = true; // D11: the proxy is the enforcement; this greying is the courtesy
/* Nobody is admin until an ANSWER says so. It starts false, not true, so a read-scoped
   operator never sees the Admin link flash into view while /whoami is in flight — the
   server refuses the routes either way, but a control that appears and then vanishes reads
   as a permission being taken away. */
let IS_ADMIN = false;

(async () => {
  try {
    const r = await fetch("/whoami");
    if (r.status === 401) { sessionGone(); return; }
    const j = await r.json();
    const user = j.user || "operator";
    WHO = user;
    CAN_WRITE = j.can_write !== false;
    if (!CAN_WRITE) document.body.classList.add("readonly");
    $("#user-name").textContent = user;
    $("#user-initials").textContent = user.split(/[\s._-]+/).map((w) => w[0]).join("").slice(0, 2).toUpperCase() || "·";
    if (Array.isArray(j.scopes)) {
      // Scopes only exist on an authenticated session — that is when sign-out means something.
      IS_ADMIN = j.scopes.includes("admin");
      $("#user-chip").title = `Signed in as ${user} (${j.scopes.join(", ") || "no scopes"})`;
      $("#logout-form").style.display = "";
    }
    refreshAdminChrome();
  } catch { $("#user-name").textContent = "operator"; $("#user-initials").textContent = "OP"; }
})();

/* ---------- the dashboard's own administration (EDR-GUI-01 D3 amendment 2026-10-12) ----------
   These two routes are the only ones the DASHBOARD answers itself: no node owns the GUI's
   login table, so there is nothing to proxy them to. They keep the /api/… prefix so the page
   has one URL shape, but each uses a plain fetch rather than apiGET/apiPOST, because those
   two turn a 401 into "the session is gone, go to /login" — correct for a node route, wrong
   here, where a 401 means "that is not your current password". */

let ADMIN_STATUS = null; // {auth_enabled, is_default_password} — null until first read

/* The status read has its own fetch rather than apiGET so the three answers stay
   distinguishable: 403 means "you are not an admin" (a fact about the session), while a
   network or server failure means "we do not know" — and the tab must say different things
   about those two. A status we could not read asserts nothing. */
async function loadAdminStatus() {
  try {
    const r = await fetch("/api/dashboard/admin/status", { headers: { Accept: "application/json" } });
    if (r.status === 401) { sessionGone(); ADMIN_STATUS = null; return ADMIN_STATUS; }
    if (r.status === 403) { ADMIN_STATUS = { forbidden: true }; return ADMIN_STATUS; }
    ADMIN_STATUS = r.ok ? await r.json() : null;
  } catch {
    ADMIN_STATUS = null;
  }
  return ADMIN_STATUS;
}

/* The change-password POST needs its OWN fetch rather than apiPOST: apiPOST reads a 401 as
   "the session is gone — go to /login", which is right for every node route, but here a 401
   means "that is not your current password". Logging an operator out over a typo would be
   absurd, so this one route reads its own status codes. */
async function postAdminPassword(body) {
  return fetch("/api/dashboard/admin/password", {
    method: "POST",
    headers: { Accept: "application/json", "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}

/* The two pieces of chrome the Admin feature owns, both decided from one status read.
   The rail link is visible for an admin-scope session — or, when auth is DISABLED, for
   everyone, because then the tab's whole job is to say there is no sign-in and no password
   here. The topbar notice is plain and persistent: it has to still be there the next time
   somebody looks, so it is not a toast. */
async function refreshAdminChrome() {
  const s = await loadAdminStatus();
  const authOff = !!(s && s.auth_enabled === false);
  const rail = $("#rail-admin");
  if (rail) rail.hidden = !(IS_ADMIN || authOff);
  const notice = $("#default-pw-notice");
  if (notice) notice.hidden = !(IS_ADMIN && s && s.auth_enabled && s.is_default_password);
}

/* ---------- chips & mappings ---------- */

/* Exploitability band → the FIXED status palette. critical/high+/high are risk
   states; elevated is "notable" (sequential blue); informational is neutral.
   Color never carries alone: every chip pairs a dot with its label. */
const BANDS = [
  ["critical", "chip-crit", "var(--st-crit)"],
  ["high+", "chip-serious", "var(--st-serious)"],
  ["high", "chip-warn", "var(--st-warn)"],
  ["elevated", "chip-elevated", "var(--band-elevated)"],
  ["informational", "chip-info", "var(--band-info)"],
];
const bandChip = (band) => {
  const [, cls] = BANDS.find(([b]) => b === band) || ["", "chip-info"];
  return `<span class="chip ${cls}"><i></i>${esc(band || "unbanded")}</span>`;
};

function fmtWhen(iso) {
  const d = new Date(iso);
  return isNaN(d) ? String(iso || "") : d.toISOString().slice(0, 10);
}

/* RF-2: a suppressed Finding whose decision was re-surfaced (premise drifted or review date
   passed) wears a chip beside its stance, and residual_priority no longer suppresses it. */
function staleChip(ds) {
  if (!ds) return "";
  return ` <span class="chip chip-warn" title="${esc(ds.reason || "")}">re-surfaced</span>`;
}

/* EDR-REMEDIATION-01 D1: the remediation clock. The deadline is derived on every read and a
   breach changes nothing about the Finding; this cell only shows it. */
function slaCell(sla) {
  if (!sla || sla.state === "not_applicable") return `<span class="card-sub">—</span>`;
  const due = sla.due ? fmtWhen(sla.due) : "";
  const kev = sla.kev_due_applied ? ` <span class="chip chip-crit" title="CISA's KEV due date is earlier than the policy's and is the deadline">KEV date</span>` : "";
  const moved = sla.bucket_changed ? ` <span class="chip chip-info" title="severity is now ${esc(sla.current_bucket || "unknown")}; the deadline still follows the ${esc(sla.bucket)} bucket it started with">severity changed</span>` : "";
  const age = `${sla.age_days} day${sla.age_days === 1 ? "" : "s"} old${sla.days_under_acceptance ? `, ${sla.days_under_acceptance} under acceptance` : ""}`;
  const chip = {
    breached: `<span class="chip chip-crit" title="${esc(age)}">breached ${Math.abs(sla.days_left || 0)}d ago</span>`,
    due_soon: `<span class="chip chip-warn" title="${esc(age)}">due in ${sla.days_left}d</span>`,
    within: `<span class="chip" title="${esc(age)}">${sla.days_left}d left</span>`,
    paused: `<span class="chip chip-info" title="paused under a valid acceptance; a new period starts when it expires or is re-surfaced. ${esc(age)}">paused</span>`,
    met: `<span class="chip chip-good" title="${esc(age)}">met</span>`,
    missed: `<span class="chip chip-elevated" title="${esc(age)}">missed</span>`,
  }[sla.state] || `<span class="chip">${esc(sla.state)}</span>`;
  return `${chip}${due && sla.state !== "paused" ? ` <span class="mono card-sub">${esc(due)}</span>` : ""}${kev}${moved}`;
}

const stanceChip = (stance, hasPosition) => {
  if (!hasPosition) return `<span class="chip"><i></i>undecided</span>`;
  const cls = { affected: "chip-crit", not_affected: "chip-good", accepted_risk: "chip-warn", mitigated: "chip-elevated" }[stance] || "";
  return `<span class="chip ${cls}"><i></i>${esc(stance || "decided")}</span>`;
};

/* EDR-SYNC-01 D7: after the click the page says how wide the decision was and, on a propagated
   target, where it came from. The names live in the rationale ("applied by scope product from
   <project> <version>"); the chips state the fact. */
const scopeChips = (pos) => {
  if (!pos) return "";
  const out = [];
  if (pos.propagated_from_finding_id) {
    out.push(`<span class="chip chip-accent" title="this Position was applied from a decision taken with scope ${esc(pos.scope || "")} on Finding ${esc(pos.propagated_from_finding_id)} (v${esc(pos.propagated_from_version ?? "?")}); the rationale below names the source release. It is the same person's decision, recorded here, never a rule's">applied from another release</span>`);
  } else if (pos.scope && pos.scope !== "release") {
    out.push(`<span class="chip chip-accent" title="decided once for the whole ${esc(pos.scope)}: Themis applies it to every undecided same-CVE same-package finding in scope, now and for releases uploaded later">decided for ${esc(pos.scope)}</span>`);
  }
  return out.join(" ");
};
const proposalOriginChip = (id) => {
  if (!id) return "";
  if (id.startsWith("scoped:")) return `<span class="chip chip-accent" title="raised in the decider's own name by scope propagation (EDR-SYNC-01) and accepted at once">applied by scope</span>`;
  if (id.startsWith("rollforward:")) return `<span class="chip" title="proposed from a sibling release's judged decision (EDR-ROLLFORWARD-01); a person decides">roll-forward</span>`;
  return "";
};
const trustChip = (t) => t ? `<span class="chip ${t === "inferred" ? "chip-warn" : ""}" title="evidence trust (EDR-TRUST-01): an inferred proposal can never be auto-accepted">${esc(t)}</span>` : "";

const claimNote = (c) => c === "scope"
  ? ` <span class="chip chip-info" title="in the advisory's rebuild set; no evidence it carries the flaw">scope</span>`
  : (c === "carrier" ? ` <span class="chip" title="evidence says this package carries the flaw">carrier</span>` : "");

/* The carrier ATTRIBUTION GAP (EDR-ATTRIBUTION-01 D1/D3/D6).

   gap = the card names carrier products AND none of them matched any component here.

   It says exactly one thing: Themis has insufficient identity evidence to attribute this carrier
   to an installed component. It says NOTHING about whether anything is affected — the measured
   proof is CVE-2023-32681, a `requests` flaw whose only components are python3-ply and
   python3-pyyaml with no python3-requests installed: carriers known, zero matches, and every
   component a legitimate bystander. So a gap is an OBSERVATION, never a verdict, and it is
   deliberately NOT the `unknown` claim class, which means something different (affected,
   attribution missing, acts as carrier).

   DERIVED here, not served and not stored (D3): ClassifyClaim returns `scope` only when carriers
   are non-empty and the component matched none of them, so "every component is scope" is exactly
   equivalent to the gap. The data is already in this response; an API field would duplicate a
   derivation, and a column would turn an observability question into another domain object. */
const isAttributionGap = (components) => {
  const cs = components || [];
  return cs.length > 0 && cs.every((c) => c.claim_class === "scope");
};

/* Occurrence verdicts (EDR-VERDICT-01 D9). A cleared row is the MACHINE's "handled" — the
   installed files provably carry the vendor's fix — distinct from a human decision, and its
   evidence grade is always shown: `observed` = direct evidence (own build vs the bound, or an
   SBOM ownership edge); `inferred` = a same-inventory match Themis worked out itself. */
const verdictCleared = (c) => c.verdict_state === "cleared_vendor_fix";
const verdictChip = (c) => !verdictCleared(c) ? ""
  : (c.verdict_grade === "inferred"
    ? ` <span class="chip chip-accent" title="cleared by Themis's own match (no ownership proof in the SBOM) — see the stated reason; THEMIS_VERDICT_INFERRED_BRIDGE=0 disables this grade">✓ cleared — inferred</span>`
    : ` <span class="chip chip-accent" title="cleared on direct evidence — see the stated reason">✓ cleared — vendor fix</span>`);

/* The canonical package world, mirroring kernel value.CanonicalEcosystem + the KN-SCAN-3
   aliases — used ONLY to pair a fix with the occurrence it applies to; verdicts stay
   server-side. */
function worldOf(eco) {
  const e = (eco || "").toLowerCase().trim();
  const alias = { "python-pkg": "pypi", "python": "pypi", "node-pkg": "npm", "gobinary": "go",
    "gomod": "go", "golang": "go", "jar": "maven", "pom": "maven", "gemspec": "gem" };
  const w = alias[e] || e;
  if (["rpm", "redhat", "rhel", "rocky", "rocky linux", "almalinux", "alma", "centos", "fedora"].includes(w)
    || w.includes("rocky") || w.includes("rhel") || w.includes("centos")) return "rpm";
  if (["apk", "alpine", "wolfi", "chainguard"].includes(w) || w.includes("alpine")) return "apk";
  if (w === "deb" || w.includes("debian") || w.includes("ubuntu")) return "deb";
  return w;
}

/* Per-occurrence fix advice (D8): each OPEN copy gets the fix from its OWN world — "update the
   RPM" and "upgrade the pip install" are different work. A fix that states no world matches any
   (the source did not say — fail-open, display only); a component with no stated world gets the
   advice with an explicit confirm-first caveat rather than a guess. */
function occurrenceFixAdvice(c, fixes) {
  if (verdictCleared(c) || !(fixes || []).length) return "";
  const cw = worldOf(c.ecosystem);
  const mine = fixes.filter((f) => !f.ecosystem || !cw || worldOf(f.ecosystem) === cw);
  if (!mine.length) return "";
  const vs = mine.map((f) => `<span class="mono">${esc(f.version)}</span>`).join(" ");
  const caveat = !cw ? ` <span class="chip chip-warn" title="this copy states no ecosystem — confirm how it was installed before applying the fix">confirm install method</span>` : "";
  return ` <span class="chip chip-info" title="fix published for this copy's world">fix: </span>${vs}${caveat}`;
}

/* The X-Themis-AI-Reason taxonomy (AI-204-1), rendered instead of a vanishing
   toast: each no-answer states what KIND of no-answer it was.

   The list must cover EVERY reason the Gateway and Governance can state. It once held six of
   fifteen, so the other nine rendered as "the Gateway stated no reason" — an assertion, and a
   false one: the server implemented AI-204-1 correctly and the page put the ambiguity back on
   this side of the wire (DEF_GUI_AI_REASON_MAP_INCOMPLETE). Keep it in step with
   intelligence/app/gateway.go's Reason* constants and governance/app's ReasonAI* constants. */
const AI_REASONS = {
  // Intelligence Gateway (internal/intelligence/app/gateway.go)
  insufficient: ["declined honestly", "chip-accent", "Not enough grounded evidence to answer — the safety seam working, not a failure."],
  no_subject: ["not asked — no carrier", "chip-accent", "No installed component is evidenced to carry this flaw, so there was no subject to take a position on. Themis did not spend a model call to establish that, and this says nothing about whether these components are affected — see Attribution above."],
  business_invalid: ["failed grounding", "chip-crit", "The model answered but its citations failed Grounding Verification — the answer was refused rather than shown."],
  provider_error: ["provider error", "chip-warn", "The model provider failed mid-call. A caller timeout shorter than the model's latency also lands here."],
  budget_exhausted: ["budget exhausted", "chip-warn", "This capability's token ceiling for the current window is spent; it resets when the window rolls."],
  no_grounding: ["no grounding assembled", "chip-warn", "The Gateway found nothing to reason from for this subject — a data gap upstream, not a model verdict."],
  schema_invalid: ["malformed answer", "chip-crit", "The model's answer did not match the capability's schema and was discarded — the contract gate working."],
  prompt_error: ["prompt error", "chip-crit", "The prompt could not be built for this capability — a contract problem on this node, not an AI outcome."],
  unauthorized: ["not permitted", "chip-crit", "Admission refused the caller before any model ran — a credentials or policy problem."],
  selection_mismatch: ["wrong subject", "chip-crit", "This capability does not accept the subject it was handed — a caller bug, not a decline."],
  unknown_capability: ["capability not registered", "chip-crit", "This node's Gateway does not know that capability — an older or differently-configured Intelligence node."],
  ok: ["empty answer", "chip-warn", "The Gateway reported success and returned nothing — an empty answer counted as one that worked."],
  // Governance's own no-proposal reasons (internal/governance/app/service.go)
  disabled: ["AI disabled", "chip-info", "The AI plane is switched off on this node."],
  unreachable: ["Intelligence unreachable", "chip-warn", "The Intelligence node did not answer — an operations problem, not an AI verdict."],
  declined: ["no reason stated", "chip-info", "The Gateway produced nothing and sent no reason — typically an Intelligence node older than AI-204-1."],
  business_verification_failed: ["failed our own check", "chip-crit", "The answer cited evidence Governance could not vouch for against its own record, so nothing was recorded."],
  stance_not_allowed: ["stance not allowed here", "chip-info", "The AI first look after an SLA breach may not propose this stance (accepted risk needs a named owner), so nothing was recorded. A person can still ask the AI on the Finding."],
};

/* Render a no-answer. `detail` is the Gateway's free-form elaboration (X-Themis-AI-Detail) and
   is never parsed — only shown. The split on ": " is belt-and-braces for a node that still
   flattens the two into one header (the pre-fix Governance shape); it keeps the lookup working
   whatever shape arrives. */
function aiOutcomeHTML(reason, detail) {
  let key = (reason || "").trim();
  let extra = (detail || "").trim();
  const cut = key.indexOf(": ");
  if (cut > 0 && !AI_REASONS[key]) {
    if (!extra) extra = key.slice(cut + 2);
    key = key.slice(0, cut);
  }
  // An unrecognised reason is NAMED, never denied: the next reason the server grows degrades to
  // something an operator can act on instead of "no reason was stated".
  const [label, cls, why] = AI_REASONS[key] || (key
    ? [key, "chip-warn", "The Gateway stated a reason this page does not recognise — it is shown verbatim above."]
    : ["no answer", "chip-info", "The Gateway returned no proposal and stated no reason."]);
  const detailHTML = extra ? `<div class="ai-detail mono">${esc(extra)}</div>` : "";
  return `<div class="ai-outcome"><span class="chip ${cls}"><i></i>${esc(label)}</span><span>${esc(why)}${detailHTML}</span></div>`;
}

/* Both halves of the no-answer, from a fetch Response. */
const aiOutcomeFrom = (r) => aiOutcomeHTML(r.headers.get("X-Themis-AI-Reason"), r.headers.get("X-Themis-AI-Detail"));

/* Provenance the wire already states (GUI-9): which plan step decided, and
   whether the enterprise's own decision history was consulted. */
const aiProvenance = (j) => [
  j.decided_by ? `<span class="chip" title="which plan step produced this — a deterministic rule or the model">${esc(j.decided_by)}</span>` : "",
  Number.isInteger(j.precedents_used) ? `<span class="chip" title="past Enterprise Positions that grounded this — the only visible evidence the retrieval plane contributed">${j.precedents_used} precedent${j.precedents_used === 1 ? "" : "s"} used</span>` : "",
].filter(Boolean).join(" ");

const LOCAL_ONLY_CHIP = `<span class="chip" title="the AI path is hard-marked local-only: prompts go to the on-prem model and nothing leaves the building">local-only</span>`;

/* TRUST-8 inline caveats stay in the prose; make them impossible to skim past. */
const aiProse = (t) => esc(t).replace(/\[UNVERIFIED MENTIONS[^\]]*\]/g,
  (m) => `<mark class="unverified" title="this identifier was NOT in the model's grounding — verify before acting on it">${m}</mark>`);

/* The signature mark: residual over effective. The track spans the FULL range 0–200
   (base ≤ 100 × blast ≤ 2.0, unclamped per EDR-GOVERNANCE-01 D17/GOV-15): a bar past the
   midpoint is blast amplification made visible, and the numbers are ranking numbers, not
   percentages — clamping them here would re-create in pixels the ordering bug D17 removed. */
function pbar(effective, residual) {
  const eff = Math.max(0, Math.min(200, effective | 0));
  const res = Math.max(0, Math.min(200, residual | 0));
  const hot = res >= 70 ? " hot" : "";
  return `<div class="pbar" title="effective ${eff} → residual ${res} (what remains after the decision; scale 0–200 = base × blast)">
    <div class="pbar-track"><span class="pbar-eff" style="width:${eff / 2}%"></span><span class="pbar-res${hot}" style="width:${res / 2}%"></span></div>
    <span class="pbar-num">${res}</span></div>`;
}

/* ---------- breadcrumbs ---------- */

function crumbs(parts) {
  $("#crumbs").innerHTML = parts.map((p, i) =>
    i === parts.length - 1
      ? `<span class="crumb-current">${esc(p.label)}</span>`
      : `<a href="${esc(p.href)}">${esc(p.label)}</a><span class="crumb-sep">/</span>`
  ).join("");
}

function setRail(view) {
  document.querySelectorAll(".rail-link").forEach((a) =>
    a.classList.toggle("active", a.dataset.view === view));
}

/* ---------- views ---------- */

/* Find a CVE (owner ask 2026-10-21): one box, on the Overview and on What's new. It opens the
   card view, which lists the products, projects and releases the CVE is filed under. */
function cveSearchForm(id) {
  return `<form class="row" id="${id}" style="gap:8px;align-items:center;margin-top:10px" autocomplete="off">
    <input type="text" name="cve" placeholder="Find a CVE, e.g. CVE-2026-21441" style="min-width:260px" pattern="\\s*[Cc][Vv][Ee]-\\d{4}-\\d{4,}\\s*" title="a CVE id" required>
    <button class="btn" type="submit">Find</button>
    <span class="card-sub">lists the products, projects and releases it is filed under</span></form>`;
}
function bindCveSearch(id) {
  const f = document.getElementById(id);
  if (!f) return;
  f.addEventListener("submit", (e) => {
    e.preventDefault();
    const cve = (f.elements.cve.value || "").trim().toUpperCase();
    if (cve) location.hash = `#/cve/${encodeURIComponent(cve)}`;
  });
}

/* releaseIdentity resolves a release id to "Product / Project / vVersion" through the Registry's
   name chain (DASH-1), memoised per page load. Each hop is optional: a missing name leaves the
   id in place rather than failing the view. */
const identityCache = new Map();
async function releaseIdentity(releaseId) {
  if (identityCache.has(releaseId)) return identityCache.get(releaseId);
  const out = { release: releaseId, version: "", project: "", projectId: "", product: "", productId: "" };
  try {
    const r = await apiGET("registry", `/releases/${encodeURIComponent(releaseId)}`);
    out.version = r.version || ""; out.projectId = r.project_id || "";
    if (out.projectId) {
      const p = await apiGET("registry", `/projects/${encodeURIComponent(out.projectId)}`);
      out.project = p.name || ""; out.productId = p.product_id || "";
      if (out.productId) {
        const pr = await apiGET("registry", `/products/${encodeURIComponent(out.productId)}`);
        out.product = pr.name || "";
      }
    }
  } catch { /* the chain is best-effort */ }
  identityCache.set(releaseId, out);
  return out;
}
function identityLine(i) {
  const parts = [i.product ? `<b>${esc(i.product)}</b>` : "", i.project ? esc(i.project) : "", i.version ? `v${esc(i.version)}` : ""].filter(Boolean);
  return parts.length ? parts.join(" <span class=\"muted\">/</span> ") : `<span class="mono">${esc(i.release)}</span>`;
}

const main = $("#main");
const loading = (what) => { main.innerHTML = `<div class="loading"><span class="spin"></span>Loading ${esc(what)}…</div>`; };
const nodeDownCard = (e) => `<div class="err">The ${esc(e.node)} node did not answer. Check its service and the proxy target URL, then click the node dots to re-probe.</div>`;

/* --- Overview --- */

async function viewOverview() {
  setRail("overview");
  crumbs([{ label: "Overview" }]);
  loading("overview");

  let products = null, feeds = null;
  try { products = asArray(await apiGET("registry", "/products")); } catch { /* tile shows dash */ }
  try { feeds = await apiGET("knowledge", "/feeds"); } catch { /* tiles show dash */ }

  const entries = feeds ? asArray(feeds.feeds) : [];
  const healthy = entries.filter((f) => f.status === "healthy").length;

  main.innerHTML = `
    <div class="grid-2">
      <div class="card hero">
        <div class="hero-word">Themis · Enterprise Security Decisions</div>
        <h1>Evidence in, positions out</h1>
        <p>SBOMs become Findings, Findings get governed Positions, Positions publish as VEX.
           Pick a release to see its posture — every number here is read live from the pipeline,
           and the AI only ever proposes.</p>
        <a class="btn btn-primary" href="#/estate">Browse the estate</a>
        <a class="btn" href="#/sbom">Upload an SBOM</a>
        ${cveSearchForm("cve-search-overview")}
      </div>
      <div class="card">
        <h2 class="card-title">Estate risk</h2>
        <p class="card-sub">Every open Finding across every release, by exploitability band.</p>
        <div id="estate-pie"><div class="loading"><span class="spin"></span>Sweeping the estate…</div></div>
      </div>
    </div>

    <div class="grid-tiles">
      <div class="tile tile-a"><div class="tile-value">${products === null ? "—" : products.length}</div>
        <div class="tile-label">Products</div><div class="tile-note">registered in the estate</div></div>
      <div class="tile tile-b"><div class="tile-value">${feeds ? `${healthy}/${entries.length}` : "—"}</div>
        <div class="tile-label">Feeds healthy</div><div class="tile-note">enrichment sources reporting</div></div>
      <div class="tile ${feeds && feeds.signals_stale ? "tile-d" : "tile-c"}">
        <div class="tile-value">${feeds ? (feeds.signals_stale ? "STALE" : "OK") : "—"}</div>
        <div class="tile-label">Exploit signals</div><div class="tile-note">${feeds && feeds.signals_stale ? "a critical feed has gone quiet" : "tier-1 feeds current"}</div></div>
      <div class="tile tile-d"><div class="tile-value">${feeds ? asArray(feeds.degraded_feeds).length : "—"}</div>
        <div class="tile-label">Degraded feeds</div><div class="tile-note">failing, non-blocking</div></div>
    </div>

    <div class="card">
      <h2 class="card-title">Quick links</h2>
      <div class="grid-links">
        <a class="qlink" href="#/estate"><span class="qi">▦</span><span><b>Releases</b><span>Products → projects → releases, down to a posture</span></span></a>
        <a class="qlink" href="#/feeds"><span class="qi">⌁</span><span><b>Feed health</b><span>OSV, NVD, EPSS/KEV, Red Hat, CSAF-VEX — who is delivering</span></span></a>
      </div>
    </div>`;
  bindCveSearch("cve-search-overview");

  renderEstatePie(products);
}

/* Estate sweep: every posture in the estate, aggregated by band. One read per
   release (the DASH-2 rollup), fanned out in parallel — fine at estate scale;
   revisit if an estate ever holds hundreds of releases. */
async function sweepEstate(products) {
  const projects = (await Promise.all((products || []).map((p) =>
    apiGET("registry", `/products/${encodeURIComponent(p.id)}/projects`).then(asArray).catch(() => [])))).flat();
  const releases = (await Promise.all(projects.map((j) =>
    apiGET("registry", `/projects/${encodeURIComponent(j.id)}/releases`).then(asArray).catch(() => [])))).flat();
  const postures = (await Promise.all(releases.map((r) =>
    apiGET("governance", `/releases/${encodeURIComponent(r.id)}/posture`).then(asArray).catch(() => [])))).flat();
  return { releases: releases.length, findings: postures };
}

async function renderEstatePie(products) {
  const host = $("#estate-pie");
  if (products === null) { host.innerHTML = `<div class="err">Registry unreachable — the estate cannot be swept.</div>`; return; }
  let sweep;
  try { sweep = await sweepEstate(products); }
  catch (e) { host.innerHTML = `<div class="err">${esc(e.message)}</div>`; return; }
  const { findings } = sweep;
  if (!findings.length) {
    host.innerHTML = `<div class="empty"><b>No findings anywhere yet</b>Upload an SBOM and correlation fills this in.</div>`;
    return;
  }
  const counts = BANDS.map(([b]) => [b, findings.filter((f) => f.band === b).length]);
  const unb = findings.length - counts.reduce((t, [, n]) => t + n, 0);
  if (unb > 0) counts.push(["unbanded", unb]);
  host.innerHTML = donut(counts.filter(([, n]) => n > 0), findings.length);
  wireDonutTips(host);
}

/* One donut, band order fixed, fixed status colors, always-on legend with counts —
   identity never rides on hue alone; the center carries the total. */
function donut(slices, total) {
  const R = 74, r = 46, C = { x: 84, y: 84 };
  let a0 = -Math.PI / 2;
  const paths = slices.map(([band, n]) => {
    const a1 = a0 + (n / total) * Math.PI * 2;
    const large = a1 - a0 > Math.PI ? 1 : 0;
    const p = (ang, rad) => `${(C.x + rad * Math.cos(ang)).toFixed(2)} ${(C.y + rad * Math.sin(ang)).toFixed(2)}`;
    // 0.008 rad shaved per edge ≈ the 2px spacer between marks
    const s0 = a0 + 0.008, s1 = Math.max(s0 + 0.001, a1 - 0.008);
    const d = `M ${p(s0, R)} A ${R} ${R} 0 ${large} 1 ${p(s1, R)} L ${p(s1, r)} A ${r} ${r} 0 ${large} 0 ${p(s0, r)} Z`;
    a0 = a1;
    const fill = band === "unbanded" ? "var(--muted)" : BAND_FILL[band];
    return `<path d="${d}" fill="${fill}" data-band="${esc(band)}" data-n="${n}"><title>${esc(band)}: ${n}</title></path>`;
  }).join("");
  const legend = slices.map(([band, n]) =>
    `<div class="row">${band === "unbanded" ? `<span class="chip chip-info"><i></i>unbanded</span>` : bandChip(band)}<span class="n">${n}</span></div>`).join("");
  return `<div class="pie-wrap">
    <svg class="pie-svg" viewBox="0 0 168 168" role="img" aria-label="Findings by exploitability band">
      ${paths}
      <text class="pie-center" x="84" y="82" text-anchor="middle">${total}</text>
      <text class="pie-center-sub" x="84" y="98" text-anchor="middle">findings</text>
    </svg>
    <div class="pie-legend">${legend}</div></div>`;
}

function wireDonutTips(host) {
  let tip = null;
  host.querySelectorAll("path[data-band]").forEach((el) => {
    el.addEventListener("mousemove", (ev) => {
      if (!tip) { tip = document.createElement("div"); tip.className = "seg-tip"; document.body.appendChild(tip); }
      tip.textContent = `${el.dataset.band}: ${el.dataset.n} finding${el.dataset.n === "1" ? "" : "s"}`;
      tip.style.left = `${ev.clientX + 12}px`;
      tip.style.top = `${ev.clientY - 30}px`;
    });
    el.addEventListener("mouseleave", () => { if (tip) { tip.remove(); tip = null; } });
  });
}

/* --- Estate cascade --- */

const estate = { productId: null, projectId: null };

/* EDR-REMEDIATION-01 D7: tags are filters only — a chip beside a name, and a filter that keeps
   the entries carrying the tag in their effective set (own plus parents'). */
let estateTag = "";
const tagQuery = (sep) => estateTag ? `${sep}tag=${encodeURIComponent(estateTag)}` : "";
const tagChips = (tags) => (tags || []).map((t) => ` <span class="chip chip-info">${esc(t)}</span>`).join("");

async function viewEstate() {
  setRail("estate");
  crumbs([{ label: "Overview", href: "#/" }, { label: "Estate" }]);
  loading("estate");
  try {
    const products = asArray(await apiGET("registry", `/products${tagQuery("?")}`));
    main.innerHTML = `
      <form class="card" id="estate-tag-form" style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
        <label for="estate-tag" class="card-sub">Filter by tag</label>
        <input id="estate-tag" class="mono" placeholder="e.g. team:payments" value="${esc(estateTag)}" autocomplete="off">
        <button class="btn" type="submit">Apply</button>
        ${estateTag ? `<button class="btn" type="button" id="estate-tag-clear">Clear</button>` : ""}
        <span class="card-sub">A release carries its project's and product's tags too.</span>
      </form>
      <div class="cascade">
        <div class="card"><h2 class="card-title">Products</h2><div class="list" id="col-products"></div></div>
        <div class="card"><h2 class="card-title">Projects</h2><div class="list" id="col-projects"><div class="empty">Pick a product</div></div></div>
        <div class="card"><h2 class="card-title">Releases</h2><div class="list" id="col-releases"><div class="empty">Pick a project</div></div></div>
      </div>
      <div class="card" id="tag-editor" hidden>
        <h2 class="card-title">Tags — <span id="tag-editor-name"></span></h2>
        <p class="card-sub">Filters only: tags never change a priority. A release also carries its project's and product's tags (<span id="tag-editor-inherited">none</span>).
          Lower-case letters, digits and <span class="mono">: . _ / -</span>; up to 20. Needs a write-capable key.</p>
        <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">
          <input id="tag-editor-input" class="mono" style="min-width:320px" placeholder="team:payments, env:prod" autocomplete="off">
          <button class="btn btn-primary" id="tag-editor-save">Save tags</button>
          <span class="card-sub" id="tag-editor-note"></span>
        </div>
      </div>
      <div class="card" id="bp-editor" hidden>
        <h2 class="card-title">Build profile — <span id="bp-name"></span></h2>
        <p class="card-sub">Tells your build system how to rebuild the image of a release. Themis stores it and passes it on with a rebuild request; it does not read inside it.
          A profile is stored on a project. A release may have its own, which then replaces the project's as a whole.
          It must be one JSON object, at most 16 KiB and 5 levels deep. Needs a write-capable key.</p>
        <p class="card-sub"><b>No secrets here.</b> Passwords, tokens and keys stay on the build side; a key named like one is refused.
          With no profile, Themis only recommends a rebuild and never asks for one.</p>
        <p class="card-sub" id="bp-status"></p>
        <textarea id="bp-input" class="mono" rows="10" style="width:100%;box-sizing:border-box" spellcheck="false"
          placeholder='{"image": "registry.example/app", "branch": "main"}'></textarea>
        <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-top:8px">
          <button class="btn btn-primary" id="bp-save">Save profile</button>
          <button class="btn" id="bp-remove" hidden>Remove profile</button>
          <span class="card-sub" id="bp-note"></span>
        </div>
        <div id="bp-history"></div>
      </div>`;
    $("#estate-tag-form").addEventListener("submit", (ev) => {
      ev.preventDefault();
      estateTag = $("#estate-tag").value.trim().toLowerCase();
      viewEstate();
    });
    const clear = $("#estate-tag-clear");
    if (clear) clear.addEventListener("click", () => { estateTag = ""; viewEstate(); });
    const col = $("#col-products");
    col.innerHTML = products.length ? products.map((p) =>
      `<div class="list-row" data-id="${esc(p.id)}" data-name="${esc(p.name)}">${esc(p.name)}${tagChips(p.tags)}<span class="mono">${esc(p.id.slice(0, 8))}</span></div>`
    ).join("") : estateTag ? `<div class="empty"><b>No product carries ${esc(estateTag)}</b>Tags are set with PUT /products/{id}/tags (or on a project or release).</div>` : `<div class="empty"><b>No products yet</b>Upload the first SBOM via the <a href="#/sbom">SBOM manager</a> (“＋ New product…” registers the chain), or run scripts/gf-upload-sbom.sh.</div>`;
    col.querySelectorAll(".list-row").forEach((row) => row.addEventListener("click", () => {
      col.querySelectorAll(".list-row").forEach((r) => r.classList.remove("active"));
      row.classList.add("active");
      editTags("product", row.dataset.id, row.dataset.name);
      loadProjects(row.dataset.id, row.dataset.name);
    }));
    $("#tag-editor-save").addEventListener("click", saveTags);
    $("#bp-save").addEventListener("click", saveBuildProfile);
    $("#bp-remove").addEventListener("click", removeBuildProfile);
  } catch (e) {
    main.innerHTML = e instanceof NodeDown ? nodeDownCard(e) : `<div class="err">${esc(e.message)}</div>`;
  }
}

async function loadProjects(productId, productName) {
  const col = $("#col-projects");
  $("#col-releases").innerHTML = `<div class="empty">Pick a project</div>`;
  col.innerHTML = `<div class="loading"><span class="spin"></span></div>`;
  const projects = asArray(await apiGET("registry", `/products/${encodeURIComponent(productId)}/projects${tagQuery("?")}`));
  col.innerHTML = projects.length ? projects.map((p) =>
    `<div class="list-row" data-id="${esc(p.id)}" data-name="${esc(p.name)}">${esc(p.name)}${tagChips(p.tags)}<span class="mono">${esc(p.id.slice(0, 8))}</span></div>`
  ).join("") : `<div class="empty"><b>No projects</b>under ${esc(productName)}</div>`;
  col.querySelectorAll(".list-row").forEach((row) => row.addEventListener("click", () => {
    col.querySelectorAll(".list-row").forEach((r) => r.classList.remove("active"));
    row.classList.add("active");
    editTags("project", row.dataset.id, row.dataset.name);
    loadReleases(row.dataset.id, row.dataset.name);
  }));
}

async function loadReleases(projectId, projectName) {
  const col = $("#col-releases");
  col.innerHTML = `<div class="loading"><span class="spin"></span></div>`;
  const releases = asArray(await apiGET("registry", `/projects/${encodeURIComponent(projectId)}/releases${tagQuery("?")}`));
  col.innerHTML = releases.length ? releases.map((r) =>
    `<div class="list-row" data-id="${esc(r.id)}" data-v="${esc(r.version)}">v${esc(r.version)}${tagChips(r.tags)}<span class="mono">${esc(r.id.slice(0, 8))}</span></div>`
  ).join("") : `<div class="empty"><b>No releases</b>under ${esc(projectName)} — register one, then upload its SBOM.</div>`;
  col.querySelectorAll(".list-row").forEach((row) => {
    row.addEventListener("click", () => {
      location.hash = `#/release/${row.dataset.id}?v=${encodeURIComponent(row.dataset.v)}`;
    });
    // A double purpose would be a trap: the row opens the release, the small link edits its tags.
    const tagLink = document.createElement("a");
    tagLink.href = "#"; tagLink.className = "card-sub"; tagLink.textContent = " tags, build profile…";
    tagLink.addEventListener("click", (ev) => { ev.preventDefault(); ev.stopPropagation(); editTags("release", row.dataset.id, "v" + row.dataset.v); });
    row.appendChild(tagLink);
  });
}

/* EDR-REMEDIATION-01 D7: the tag editor follows the last product or project picked, or the
   release whose "tags, build profile…" link was clicked. A PUT replaces the entity's own set. */
let tagTarget = null;
async function editTags(kind, id, name) {
  tagTarget = { kind, id };
  const card = $("#tag-editor");
  if (!card) return;
  card.hidden = false;
  $("#tag-editor-name").textContent = `${kind} ${name}`;
  $("#tag-editor-note").textContent = "";
  try {
    const ts = await apiGET("registry", `/${kind}s/${encodeURIComponent(id)}/tags`);
    $("#tag-editor-input").value = asArray(ts && ts.tags).join(", ");
    const own = new Set(asArray(ts && ts.tags));
    const inherited = asArray(ts && ts.effective).filter((t) => !own.has(t));
    $("#tag-editor-inherited").textContent = inherited.length ? inherited.join(", ") : "none";
  } catch (e) { $("#tag-editor-note").textContent = `could not read tags: ${e.message}`; }
  editBuildProfile(kind, id, name);
}

/* EDR-REBUILD-01 D10 (step R2a): the build profile editor follows the tag editor's target. A
   product has no profile, so the card hides for one. Themis never reads inside the profile:
   the form only checks that the text is one JSON object before it sends it. */
let bpTarget = null;
function bpPath(t) { return `/${t.kind}s/${encodeURIComponent(t.id)}/build-profile`; }
async function editBuildProfile(kind, id, name) {
  const card = $("#bp-editor");
  if (!card) return;
  if (kind !== "project" && kind !== "release") { bpTarget = null; card.hidden = true; return; }
  bpTarget = { kind, id };
  card.hidden = false;
  $("#bp-name").textContent = `${kind} ${name}`;
  $("#bp-note").textContent = "";
  await showBuildProfile();
}
async function showBuildProfile() {
  const t = bpTarget;
  const status = $("#bp-status"), input = $("#bp-input"), hist = $("#bp-history");
  status.textContent = "reading…"; hist.innerHTML = "";
  try {
    const got = await apiGET("registry", bpPath(t));
    if (bpTarget !== t) return; // another row was picked while this one was read
    if (!got) { status.textContent = "This Registry has no build profiles yet (upgrade the Registry node)."; return; }
    const cur = got.current;
    input.value = cur ? JSON.stringify(cur.profile, null, 2) : "";
    $("#bp-remove").hidden = !cur;
    let line = cur
      ? `Stored here: revision ${cur.revision}, saved by ${cur.actor}, ${fmtWhen(cur.recorded_at)}.`
      : `No profile is stored on this ${t.kind}.`;
    if (t.kind === "release") {
      const res = await apiGET("registry", `${bpPath(t)}/resolved`);
      if (bpTarget !== t) return;
      if (res && res.found) line += ` In force for this release: the ${res.scope}'s profile, revision ${res.record.revision}.`;
      else if (res) line += " No profile is in force for this release: a rebuild can only be recommended.";
    }
    status.textContent = line;
    const rows = asArray(got.history);
    hist.innerHTML = rows.length ? `<h3 class="card-title" style="margin-top:14px">History</h3>
      <div class="tbl-wrap"><table class="tbl"><thead><tr><th>Revision</th><th>Change</th><th>By</th><th>When</th><th>SHA-256</th></tr></thead><tbody>${
        rows.map((h) => `<tr><td>${esc(h.revision)}</td><td>${h.removed ? "removed" : "saved"}</td><td>${esc(h.actor)}</td>
          <td>${esc(fmtWhen(h.recorded_at))}</td><td class="mono">${esc((h.sha256 || "").slice(0, 12))}</td></tr>`).join("")
      }</tbody></table></div>` : "";
  } catch (e) { status.textContent = `could not read the build profile: ${e.message}`; }
}
async function saveBuildProfile() {
  if (!bpTarget) return;
  const note = $("#bp-note");
  let profile;
  try { profile = JSON.parse($("#bp-input").value); }
  catch (e) { note.textContent = `not saved: this is not valid JSON (${e.message})`; return; }
  if (profile === null || typeof profile !== "object" || Array.isArray(profile)) {
    note.textContent = "not saved: the profile must be one JSON object, in { }"; return;
  }
  note.textContent = "saving…";
  const r = await apiPUT("registry", bpPath(bpTarget), { profile, actor: WHO });
  if (r.status !== 200) { note.textContent = `not saved: ${await problemDetail(r)}`; return; }
  await showBuildProfile();
  note.textContent = "saved";
}
async function removeBuildProfile() {
  if (!bpTarget) return;
  const note = $("#bp-note");
  if (!confirm(`Remove the build profile of this ${bpTarget.kind}? The history is kept.`)) return;
  note.textContent = "removing…";
  const r = await apiDELETE("registry", `${bpPath(bpTarget)}?actor=${encodeURIComponent(WHO)}`);
  if (r.status !== 200) { note.textContent = `not removed: ${await problemDetail(r)}`; return; }
  await showBuildProfile();
  note.textContent = "removed";
}
async function saveTags() {
  if (!tagTarget) return;
  const tags = $("#tag-editor-input").value.split(",").map((t) => t.trim()).filter(Boolean);
  const note = $("#tag-editor-note");
  note.textContent = "saving…";
  const r = await apiPUT("registry", `/${tagTarget.kind}s/${encodeURIComponent(tagTarget.id)}/tags`, { tags });
  if (r.status !== 200) { note.textContent = `not saved: ${await problemDetail(r)}`; return; }
  const ts = await r.json();
  $("#tag-editor-input").value = asArray(ts.tags).join(", ");
  note.textContent = "saved";
}

/* --- Release posture --- */

/* The rollup's worklist row (D13.2): staleness is COMPUTED from the recorded input set, so
   the chip states fact — "current" means a republish would change nothing. */
function rollupStatusLine(rollup) {
  if (!rollup) return `<span class="chip chip-info" title="the communication node did not answer the rollup-status read">status unavailable</span>`;
  if (!rollup.found) return `<span class="chip chip-info">none published yet</span>`;
  const meta = ` <span class="mono" style="font-size:.85em">${esc(rollup.statements)} statements · as of ${esc(rollup.as_of || "")}</span>`;
  if (rollup.stale) {
    return `<span class="chip chip-warn" title="the live posture differs from what the published document was built from — republish when ready; nothing happens automatically">${esc(rollup.summary || "STALE")}</span>${meta}`;
  }
  return `<span class="chip chip-accent" title="the live posture matches the published document's recorded inputs exactly">✓ current</span>${meta}`;
}

async function viewRelease(releaseId, version) {
  setRail("estate");
  crumbs([{ label: "Overview", href: "#/" }, { label: "Estate", href: "#/estate" },
          { label: version ? `Release v${version}` : "Release" }]);
  loading("release posture");

  let posture, blast = null, pubs = [], queue = [];
  try {
    posture = asArray(await apiGET("governance", `/releases/${encodeURIComponent(releaseId)}/posture`));
  } catch (e) {
    main.innerHTML = e instanceof NodeDown ? nodeDownCard(e) : `<div class="err">${esc(e.message)}</div>`;
    return;
  }
  try { blast = await apiGET("registry", `/releases/${encodeURIComponent(releaseId)}/blast-radius`); } catch { /* estate optional */ }
  try { pubs = asArray(await apiGET("communication", `/publications?release=${encodeURIComponent(releaseId)}`)); } catch { /* optional */ }
  let rollup = null;
  try { rollup = await apiGET("communication", `/releases/${encodeURIComponent(releaseId)}/rollup-status?audience=customer`); } catch { /* optional — older comm node */ }
  try { queue = asArray(await apiGET("communication", "/publishable-positions")).filter((q) => q.release_id === releaseId); } catch { /* optional */ }
  let scans = [];
  try { scans = asArray(await apiGET("evidence", `/evidence?release=${encodeURIComponent(releaseId)}`)).filter((e) => e.kind === "scanner-report"); } catch { /* optional */ }
  let outcome = null;
  try { outcome = await apiGET("governance", `/releases/${encodeURIComponent(releaseId)}/upload-outcome`); } catch { /* none yet, or an older node */ }

  posture.sort((a, b) => (b.residual_priority - a.residual_priority) || (b.effective_priority - a.effective_priority));

  const undecided = posture.filter((p) => !p.has_position).length;
  const suppressed = posture.filter((p) => p.has_position && ["not_affected", "accepted_risk"].includes(p.stance)).length;
  // The machine's "handled": findings whose every CARRIER copy provably carries its vendor fix
  // (the identified-false-positive class — EDR-VERDICT-01). Scope-only findings don't count:
  // no carrier means there was nothing to clear, and counting them would inflate the number.
  const clearedAll = posture.filter((p) => {
    const carriers = (p.components || []).filter((c) => c.claim_class !== "scope");
    return carriers.length > 0 && carriers.every(verdictCleared);
  }).length;
  // Attribution gaps, counted SEPARATELY from `clearedAll` on purpose (EDR-ATTRIBUTION-01 D6).
  // Folding them into the cleared tile would assert that their components are carriers, which is
  // the one thing the gap explicitly does not claim. The operator should read "verified
  // clearances on cards whose carrier we could not attribute", never "carriers".
  const gaps = posture.filter((p) => isAttributionGap(p.components));
  const gapCleared = gaps.filter((p) => (p.components || []).every(verdictCleared)).length;
  const mult = posture.length ? Math.max(...posture.map((p) => p.blast_multiplier || 1)) : 1;
  const bandCounts = BANDS.map(([b]) => [b, posture.filter((p) => p.band === b).length]);
  const unbanded = posture.length - bandCounts.reduce((s, [, n]) => s + n, 0);
  const breached = posture.filter((p) => p.sla && p.sla.state === "breached");

  main.innerHTML = `
    <div class="grid-tiles">
      <div class="tile tile-b"><div class="tile-value">${posture.length}</div><div class="tile-label">Findings</div>
        <div class="tile-note">on this release</div></div>
      <div class="tile tile-d"><div class="tile-value">${undecided}</div><div class="tile-label">Undecided</div>
        <div class="tile-note">awaiting a Position</div></div>
      <div class="tile tile-c"><div class="tile-value">${suppressed}</div><div class="tile-label">Suppressed</div>
        <div class="tile-note">not_affected / accepted_risk — kept, not deleted</div></div>
      <div class="tile tile-c"><div class="tile-value">${clearedAll}</div><div class="tile-label">Cleared — no action</div>
        <div class="tile-note">vendor fix proven on every copy (identified false positives)</div></div>
      <div class="tile tile-d"><div class="tile-value">${gaps.length}<span style="font-size:14px;color:var(--ink2)"> · ${gapCleared} cleared</span></div>
        <div class="tile-label">Attribution gap</div>
        <div class="tile-note" title="the card names carrier products and none matched a component here, so Themis cannot attribute the carrier to anything installed. An OBSERVATION, not a verdict: it says nothing about whether these components are affected. The cleared half is verified vendor fixes that the Cleared tile cannot count, because counting them there would assert these components are carriers.">carrier named, none matched — not a verdict</div></div>
      <div class="tile tile-d"><div class="tile-value">${breached.length}</div><div class="tile-label">SLA breached</div>
        <div class="tile-note">past the days-to-fix for their severity</div></div>
      <div class="tile tile-a"><div class="tile-value">${blast ? blast.unique_customers : "—"}<span style="font-size:14px;color:var(--ink2)"> · ×${mult.toFixed(1)}</span></div>
        <div class="tile-label">Blast radius</div><div class="tile-note">unique customers · priority multiplier</div></div>
    </div>

    <div class="card">
      <h2 class="card-title">Exploitability bands</h2>
      <p class="card-sub">Knowledge's deterministic band, not raw CVSS — critical means CVSS ≥ 9 <em>and</em> KEV-listed.</p>
      ${segBar(bandCounts, unbanded, posture.length)}
    </div>

    ${uploadOutcomeCard(outcome)}

    <div class="card">
      <h2 class="card-title">Posture <span class="chip chip-accent">sorted by residual priority</span></h2>
      <p class="card-sub">Residual = effective × stance weight — what still deserves attention after decisions. The bar keeps the effective track visible: a suppressed Finding is dispositioned, not deleted.
        Due is the SLA deadline (days to fix per severity, GET /sla-policy); a breach is shown, it never changes a decision.</p>
      ${breached.length ? `<button class="btn" id="btn-sla-breached" aria-pressed="false">Show only SLA breached (${breached.length})</button>` : ""}
      <div id="posture-host">${postureTable(posture)}</div>
    </div>

    ${scans.length ? `<div class="card">
      <h2 class="card-title">Scans</h2>
      <p class="card-sub">Each scanner report filed against this release. The stored document is the complete
        per-tool record — match recording is first-wins, so only the document can say what one tool asserted (D15).
        Open a report to see every claim beside its enterprise state.</p>
      ${scansTable(scans, releaseId, version)}
    </div>` : ""}

    <div class="card">
      <h2 class="card-title">Remediation plan <span class="chip chip-accent" title="Information class (T7): rendered now, stored nowhere — the worst outcome is you disagreeing with it">AI · ephemeral</span> ${LOCAL_ONLY_CHIP}</h2>
      <p class="card-sub">Groups this release's open findings into the package upgrades that clear them — the grouping is deterministic, the model only writes the narrative. Nothing is recorded; ask again any time.</p>
      <button class="btn btn-primary" id="btn-plan">Draft a remediation plan</button>
      <div id="plan-out" hidden></div>
    </div>

    <div class="card">
      <h2 class="card-title">Customer VEX document</h2>
      <p class="card-sub">One multi-statement OpenVEX file for this whole release (EDR-COMMUNICATION-01 D13):
        decided findings speak their Position; everything else is <span class="mono">under_investigation</span>;
        machine clearances annotate, never assert. Publishing is always a human act.</p>
      <div style="margin:6px 0">${rollupStatusLine(rollup)}</div>
      <button class="btn" id="btn-vex-preview">Preview</button>
      ${rollup && rollup.found ? `<button class="btn" id="btn-vex-view">View published</button>` : ""}
      <button class="btn btn-primary" id="btn-vex-publish">${rollup && rollup.found ? "Republish (supersedes the current one)" : "Publish"}</button>
      <div id="vex-out" hidden style="margin-top:10px"></div>
    </div>

    <div class="card">
      <h2 class="card-title">Publications</h2>
      ${pubs.length ? pubTable(pubs) : `<div class="empty"><b>Nothing published for this release</b>Decide a Position, then POST /publications — publication is always human-triggered.</div>`}
      ${queue.length ? `<h2 class="card-title" style="margin-top:16px">Publishable queue</h2>${queueTable(queue)}` : ""}
    </div>`;

  segBarWireTips();
  main.querySelectorAll("tr.rowlink").forEach((tr) => tr.addEventListener("click", () => {
    if (tr.dataset.pubid) return openPublication(tr.dataset.pubid);
    const entry = posture.find((p) => p.finding_id === tr.dataset.id);
    openDrawer(entry);
  }));
  const breachedBtn = main.querySelector("#btn-sla-breached");
  if (breachedBtn) breachedBtn.addEventListener("click", () => {
    const only = breachedBtn.getAttribute("aria-pressed") !== "true";
    breachedBtn.setAttribute("aria-pressed", String(only));
    breachedBtn.textContent = only ? `Show all ${posture.length} findings` : `Show only SLA breached (${breached.length})`;
    const host = main.querySelector("#posture-host");
    host.innerHTML = postureTable(only ? breached : posture);
    host.querySelectorAll("tr.rowlink").forEach((tr) => tr.addEventListener("click", () => {
      openDrawer(posture.find((p) => p.finding_id === tr.dataset.id));
    }));
  });
  main.querySelectorAll(".q-preview").forEach((btn) => btn.addEventListener("click", (ev) => {
    ev.stopPropagation();
    openPreview(queue[Number(btn.dataset.qi)]);
  }));
  main.querySelectorAll("tr.scanlink").forEach((tr) => tr.addEventListener("click", () => {
    location.hash = `#/scan/${tr.dataset.id}?rel=${encodeURIComponent(releaseId)}&v=${encodeURIComponent(version || "")}`;
  }));
  fillScanCounts(scans);

  // The customer VEX card (D13): preview renders without recording (a stateless POST the
  // read scope may use); publish/republish is a write; the document is shown verbatim.
  const vexOut = $("#vex-out");
  const showVexDoc = (payload, note) => {
    vexOut.hidden = false;
    vexOut.innerHTML = `${note ? `<div class="card-sub">${note}</div>` : ""}
      <pre class="mono" style="max-height:420px;overflow:auto;border:1px solid var(--line);border-radius:6px;padding:10px;font-size:12px">${esc(payload)}</pre>`;
  };
  const vexErr = (msg) => { vexOut.hidden = false; vexOut.innerHTML = `<div class="err">${esc(msg)}</div>`; };
  $("#btn-vex-preview").addEventListener("click", async () => {
    vexOut.hidden = false;
    vexOut.innerHTML = `<div class="empty"><b>Rendering…</b>Two reads (posture + Registry names), one deterministic transform.</div>`;
    try {
      const r = await apiPOST("communication", "/previews",
        { release_id: releaseId, artifact_type: "vex", format: "openvex" });
      if (r.status !== 200) { vexErr(`preview refused (${r.status}): ${await problemDetail(r)}`); return; }
      const j = await r.json();
      showVexDoc(j.payload || "", "Preview — rendered now, recorded nowhere.");
    } catch (e) { vexErr(e instanceof NodeDown ? "Communication node unreachable." : e.message); }
  });
  const vexViewBtn = $("#btn-vex-view");
  if (vexViewBtn && rollup && rollup.found) {
    vexViewBtn.addEventListener("click", async () => {
      try {
        const doc = await apiGET("communication", `/rollups/${encodeURIComponent(rollup.publication_id)}`);
        showVexDoc(doc.payload || "", `Published document ${esc(rollup.publication_id)} — as of ${esc(doc.as_of || "")}.`);
      } catch (e) { vexErr(e instanceof NodeDown ? "Communication node unreachable." : e.message); }
    });
  }
  $("#btn-vex-publish").addEventListener("click", async () => {
    const btn = $("#btn-vex-publish");
    btn.disabled = true;
    try {
      const r = await apiPOST("communication", "/publications",
        { release_id: releaseId, artifact_type: "vex", format: "openvex", audience: "customer" });
      if (r.status !== 201) { vexErr(`publish refused (${r.status}): ${await problemDetail(r)}`); btn.disabled = false; return; }
      toast("Published — the previous document, if any, is superseded (both kept).");
      viewRelease(releaseId, version); // re-render: the status chip reads the new record
    } catch (e) {
      vexErr(e instanceof NodeDown ? "Communication node unreachable." : e.message);
      btn.disabled = false;
    }
  });

  const planBtn = $("#btn-plan");
  planBtn.addEventListener("click", async () => {
    const out = $("#plan-out");
    planBtn.disabled = true;
    planBtn.innerHTML = `<span class="spin"></span> Drafting — local model, may take a minute…`;
    out.hidden = false;
    out.innerHTML = `<div class="empty"><b>Drafting…</b>Deterministic grouping first; the model writes only the narrative.</div>`;
    try {
      const r = await apiPOST("intelligence",
        "/capabilities/plan_remediation/invoke", // registry id is the bare name; @v1 is the ref notation
        { subject: { type: "release", ids: [releaseId] } });
      if (r.status === 200) {
        const j = await r.json();
        out.innerHTML = `<div class="plan-head">${aiProvenance(j)}</div>
          <div class="plan-text">${aiProse(j.information || "")}</div>`;
      } else if (r.status === 204) {
        out.innerHTML = aiOutcomeFrom(r);
      } else {
        out.innerHTML = `<div class="err">plan_remediation returned ${r.status}: ${esc(await problemDetail(r))}</div>`;
      }
    } catch (e) {
      out.innerHTML = `<div class="err">${esc(e instanceof NodeDown ? "Intelligence node unreachable." : e.message)}</div>`;
    }
    planBtn.disabled = false;
    planBtn.textContent = "Draft a remediation plan";
  });
}

const BAND_FILL = {
  critical: "var(--st-crit)", "high+": "var(--st-serious)", high: "var(--st-warn)",
  elevated: "var(--band-elevated)", informational: "var(--band-info)",
};

function segBar(bandCounts, unbanded, total) {
  if (!total) return `<div class="empty"><b>No findings yet</b>Upload an SBOM to this release and correlation opens Findings here.</div>`;
  const segs = bandCounts.filter(([, n]) => n > 0).map(([band, n]) =>
    `<div class="seg" data-band="${esc(band)}" data-n="${n}" style="flex:${n};background:${BAND_FILL[band]}"><span class="seg-name">${esc(band)}</span>${n}</div>`);
  if (unbanded > 0) segs.push(`<div class="seg" data-band="unbanded" data-n="${unbanded}" style="flex:${unbanded};background:var(--muted)"><span class="seg-name">unbanded</span>${unbanded}</div>`);
  const legend = bandCounts.filter(([, n]) => n > 0).map(([band]) => bandChip(band)).join(" ")
    + (unbanded > 0 ? ` <span class="chip chip-info"><i></i>unbanded</span>` : "");
  return `<div class="seg-wrap"><div class="seg-bar">${segs.join("")}</div><div class="seg-legend">${legend}</div></div>`;
}

function segBarWireTips() {
  let tip = null;
  main.querySelectorAll(".seg").forEach((seg) => {
    seg.addEventListener("mousemove", (ev) => {
      if (!tip) { tip = document.createElement("div"); tip.className = "seg-tip"; document.body.appendChild(tip); }
      tip.textContent = `${seg.dataset.band}: ${seg.dataset.n} finding${seg.dataset.n === "1" ? "" : "s"}`;
      tip.style.left = `${ev.clientX + 12}px`;
      tip.style.top = `${ev.clientY - 30}px`;
    });
    seg.addEventListener("mouseleave", () => { if (tip) { tip.remove(); tip = null; } });
  });
}

/* Vendor VEX statements, with Themis's applicability determination beside each
   (EDR-VEX-02 D2).

   This section exists because of a measured defect: a Rocky 8.10 release was shown
   "not_affected for httpd (Red Hat: not affected in Red Hat Enterprise Linux 7)" as an
   acceptable proposal, with nothing saying RHEL 7 is not what the release runs. ~90% of the
   vendor statements on that estate were scoped to products it does not run.

   A statement whose scope does not cover the release now raises no proposal at all — the block
   is structural, since a proposal is the only thing that can clear a finding. So without this
   section the statement would DISAPPEAR, and "Red Hat said nothing" would look identical to
   "Red Hat spoke about another product". It is not ignored: it is a valid vendor assertion whose
   scope does not apply here, and that distinction is the whole audit trail.

   Three facts, three columns, never merged: the vendor's words, the scope the VENDOR stated, and
   Themis's determination. */
const applicabilityChip = (a, coversComponent) => {
  // EDR-VEX-02 D23 (VEX-GUI-2): "applies here" needs BOTH facets — the product scope covers
  // this release AND the statement is about one of this finding's packages. A statement that
  // passes the first and fails the second (lz4-java on an lz4 finding) applies to the release
  // and clears nothing here; the old single chip read it as a clearance.
  if (a === "applicable" && coversComponent === false) {
    return `<span class="chip chip-info" title="the vendor's product scope covers this release, but the statement is about a different package than this finding's components — so it applies to the release and says nothing about THIS finding. No proposal was raised from it (the raise rule requires the package to match), and it is shown so the vendor's words about the product stay visible.">applies to this release, other package</span>`;
  }
  if (a === "applicable") {
    return `<span class="chip chip-good" title="the vendor's product scope covers this release and the statement is about this finding's package, so this statement is usable — it still needs a decision, and policy cannot auto-accept vendor VEX because it is Asserted evidence">applies here</span>`;
  }
  if (a === "not_applicable") {
    return `<span class="chip chip-warn" title="Themis established the vendor's product scope and it does NOT cover this release, so the statement cannot clear this finding. The statement is kept as evidence — it is not ignored.">does not apply here</span>`;
  }
  // not_comparable needs its OWN branch, not the fallthrough: the whole point of adding the
  // state (EDR-VEX-02 D11) is that it stops reading as "scope unknown". The vendor was clear
  // here — it is this release that could not be placed, which is why it shows on every statement
  // of the finding at once.
  if (a === "not_comparable") {
    return `<span class="chip chip-warn" title="The vendor DID state a readable product scope — it is THIS RELEASE that Themis could not place, so the two cannot be compared. Typical cause: a Maven, npm or PyPI component, which carries no distribution build. This is not a product mismatch and not a missing vendor statement; it appears on every statement of this finding because it describes the release, not the statement.">release not placeable</span>`;
  }
  return `<span class="chip" title="Themis could not establish the statement's product scope — the CPE was absent, malformed or unclassifiable. That is uncertainty, NOT a product mismatch, and an unplaceable statement cannot clear a finding.">scope unknown</span>`;
};

const STATUS_CHIP = {
  not_affected: ["chip-good", "the vendor says this package is not affected in that product"],
  fixed: ["chip-good", "the vendor shipped a fix for that product; the advisory and build are shown"],
  affected: ["chip-warn", "the vendor says this package is affected in that product"],
  will_not_fix: ["chip-warn", "the vendor says this package is affected in that product and will not ship a fix"],
  fix_deferred: ["chip-warn", "the vendor says a fix for that product is deferred"],
  out_of_support: ["", "that product is out of support; the vendor makes no claim"],
  under_investigation: ["", "the vendor is still investigating that product"],
};
const statusChip = (status) => {
  const [cls, title] = STATUS_CHIP[status] || ["", "a vendor status outside the closed set"];
  return `<span class="chip ${cls}" title="${esc(title)}">${esc(status || "\u2014")}</span>`;
};
const vendorStatementRow = (v) => `<div class="prec">
        <div class="prec-top">
          ${statusChip(v.status)}
          <span class="mono">${esc(v.package || "\u2014")}</span>
          ${v.scope_family ? `<span class="chip chip-info" title="the product the VENDOR scoped this statement to">${esc(v.scope_family)} ${esc(v.scope_major || "")}</span>` : `<span class="chip chip-info" title="the vendor supplied no readable product scope">no stated scope</span>`}
          ${v.status === "fixed" && (v.advisory || v.fixed_version) ? `<span class="mono" title="the advisory that shipped the fix, and the build it shipped">${esc(v.advisory || "")}${v.advisory && v.fixed_version ? " \u00b7 " : ""}${esc(v.fixed_version || "")}</span>` : ""}
          ${applicabilityChip(v.applicability, v.covers_component)}
        </div>
        ${v.justification ? `<div class="prec-rationale">${esc(v.justification)}</div>` : ""}
      </div>`;

/* EDR-VEX-02 D16: what applies to THIS release comes first; what the vendor said about other
   products is kept (D2, D8) but folded; and when the release is placeable and nothing applies,
   the drawer SAYS so — the measured defect was CVE-2022-30632 on a Rocky 8.10 release showing
   RHEL 9 and OpenStack rows and nothing for RHEL 8, which read as "Red Hat has not spoken",
   when Red Hat's RHEL 8 rows had been dropped at the door (D13). An empty applicable set must
   never render as nothing. */
function vendorStatementsSection(assessment) {
  const vs = (assessment && assessment.vendor_statements) || [];
  if (!vs.length) return "";
  // D23: three groups, not two. "applies here" = scope AND package; "other package" = scope
  // only (an API older than the facet omits covers_component, and then the scope alone decides,
  // as before); everything else is folded.
  const applicable = vs.filter((v) => v.applicability === "applicable" && v.covers_component !== false);
  const otherPackage = vs.filter((v) => v.applicability === "applicable" && v.covers_component === false);
  const others = vs.filter((v) => v.applicability !== "applicable");
  const notComparable = vs.length > 0 && vs.every((v) => v.applicability === "not_comparable");
  const vendor = (vs[0].justification || "").split(":")[0] || "The vendor";
  // VEX-SCOPE-2: the vendor "spoke about this release" only when some statement shares the
  // release's own product FAMILY (RHEL rows on a Rocky release). Red Hat rows on an Alpine
  // release are a different vendor's world entirely — they fold away quietly, and no sentence
  // claims Red Hat silence about a product Red Hat never covers. Without a known release scope
  // (the API omits it) the sentence stays, which is the pre-VEX-SCOPE-2 behaviour.
  const rs = assessment.release_scope || null;
  const sameFamily = rs ? vs.some((v) => v.scope_family === rs.family) : true;
  let silence = "";
  if (!applicable.length && !notComparable && sameFamily) {
    const where = rs ? ` (${esc(rs.family)} ${esc(rs.major || "")})` : "";
    if (otherPackage.length) {
      // D23(c): the vendor DID speak about this product — about other packages. That is a third
      // thing, different from silence and from clearance, and it is named as such.
      silence = `<p class="attr-note"><b>No ${esc(vendor)} statement covers this finding's package for this release's product${where}.</b> The vendor spoke about ${otherPackage.length} other package${otherPackage.length === 1 ? "" : "s"} of this product (shown below)${others.length ? ` and about ${others.length} other product${others.length === 1 ? "" : "s"} (folded)` : ""}. That is not a clearance of this finding and not an "affected": the vendor's words are about something else.</p>`;
    } else {
      silence = `<p class="attr-note"><b>No ${esc(vendor)} statement covers this release's product${where}.</b> The vendor spoke about ${others.length} other product${others.length === 1 ? "" : "s"} only (folded below). That is not a clearance and not an "affected": it is silence, shown as silence.</p>`;
    }
  }
  return `
    <section>
      <h3 class="section-h">Vendor statements${applicable.length ? ` <span class="chip chip-good">${applicable.length} appl${applicable.length === 1 ? "ies" : "y"} here</span>` : ""}${otherPackage.length ? ` <span class="chip chip-info" title="product scope matches this release; the package is not this finding's">${otherPackage.length} other package${otherPackage.length === 1 ? "" : "s"}</span>` : ""}${others.length ? ` <span class="chip chip-warn">${others.length} not usable here</span>` : ""}</h3>
      <p class="card-sub" style="margin:0 0 6px">What the vendor asserted, and whether Themis determined it covers <em>this</em> release <em>and</em> this finding's package. A statement applies here when both hold; one about the right product but another package applies to the release and says nothing about this finding; one whose product scope does not match is kept as evidence, never deleted. Only an applicable <span class="mono">not_affected</span> about this finding's package can become a proposal; every other status is information.</p>
      ${applicable.map(vendorStatementRow).join("")}
      ${silence}
      ${otherPackage.map(vendorStatementRow).join("")}
      ${others.length ? `<details><summary class="card-sub">${others.length} statement${others.length === 1 ? "" : "s"} about other products</summary>${others.map(vendorStatementRow).join("")}</details>` : ""}
    </section>`;
}

/* The Attribution Gap, stated rather than labelled (EDR-ATTRIBUTION-01 D10/D11).

   The drawer used to show a single `attribution gap` chip and leave the reviewer to infer the
   rest from claim classes. The measured cost: CVE-2026-33006 names carrier `http_server`, the
   release runs `httpd`, and nothing on the page connected the two names — so a vocabulary
   problem read as an unexplained silence, and the AI's matching refusal read as a second one.

   TWO HALVES, deliberately split. `unresolved_because` is DATA and varies per Finding, so it
   comes from the server. What evidence would RESOLVE the gap is identical on every instance of
   it, so it is DOCUMENTATION and is written here once — a value that never varies carries no
   information, and shipping it per row would turn a projection into a CMS. */
function attributionSection(assessment) {
  const a = assessment && assessment.attribution;
  if (!a || a.status !== "unresolved") return ""; // an attributed finding says it with claim classes
  const carriers = a.carriers || [];
  const components = a.components || [];
  const why = a.unresolved_because || [];
  return `
    <section>
      <h3 class="section-h">Attribution <span class="chip chip-warn" title="the card's carrier could not be related to anything installed here. An OBSERVATION about the evidence, never a verdict that this release is unaffected.">unresolved</span></h3>
      <div class="attr">
        <div class="attr-sides">
          <div><span class="attr-label">Vulnerability carrier</span>
            ${carriers.length ? carriers.map((c) => `<span class="mono">${esc(c)}</span>`).join(" ")
              : `<span class="chip chip-info" title="no source named a product that carries this flaw — a different gap from 'named, none matched'">none named by any source</span>`}</div>
          <div class="attr-arrow" aria-hidden="true">⇄</div>
          <div><span class="attr-label">Installed here</span>
            ${components.length ? components.map((c) => `<span class="mono">${esc(c)}</span>`).join(" ") : "—"}</div>
        </div>
        ${why.length ? `<ul class="attr-why">${why.map((w) => `<li>${esc(w)}</li>`).join("")}</ul>` : ""}
        <p class="attr-note">This says <b>nothing</b> about whether these components are affected — only that Themis has no deterministic way to relate the two names. Resolving it needs independent identity evidence: a vendor package-identity mapping, an authoritative CPE mapping, or another product-identity source. A name-derived CPE does <b>not</b> qualify (measured, EDR-ATTRIBUTION-01 D7a), which is why nothing is guessed here.</p>
      </div>
    </section>`;
}

function componentCell(components) {
  const cs = components || [];
  if (!cs.length) return `<span class="chip chip-info">none recorded</span>`;
  // The head is the copy that still MATTERS: an open carrier beats a cleared one — the
  // measured case is a cleared distro shadow beside a live pip copy, and leading with the
  // cleared row would read as "nothing to do here" (EDR-VERDICT-01 D9).
  const carriers = cs.filter((c) => c.claim_class !== "scope");
  const openCarriers = carriers.filter((c) => !verdictCleared(c));
  const head = openCarriers[0] || carriers[0] || cs[0];
  const more = cs.length - 1;
  // A gap finding has no carrier copy, so the `all cleared` chip above can never fire for it and
  // its verified clearances were invisible in this column (EDR-ATTRIBUTION-01 D6 — the measured
  // cost). It gets its OWN chip, worded so it asserts nothing about carrier status.
  const gap = isAttributionGap(cs);
  const gapAllCleared = gap && cs.every(verdictCleared);
  return `<span class="mono">${esc(head.name)}${head.version ? "@" + esc(head.version) : ""}</span>`
    + claimNote(head.claim_class)
    + (carriers.length > 0 && openCarriers.length === 0
      ? ` <span class="chip chip-accent" title="every carrier copy provably carries its vendor fix — the finding has left the ranked queue without any row being deleted; open the drawer for each copy's stated reason">✓ all cleared</span>` : "")
    + (gap ? ` <span class="chip chip-warn" title="the card names carrier products and none matched a component here — Themis cannot attribute the carrier to anything installed. This says NOTHING about whether these components are affected; it is an attribution observation, not a verdict.">attribution gap</span>` : "")
    + (gapAllCleared ? ` <span class="chip chip-info" title="every recorded copy provably carries its vendor fix, but the carrier itself could not be attributed — so this is NOT counted as an identified false positive">✓ cleared · unattributed</span>` : "")
    + (more > 0 ? ` <span class="chip chip-info">+${more} more</span>` : "");
}

/* EDR-REMEDIATION-01 D3: what the latest SBOM changed against the one before it. A report, never
   a state — "no longer present" closes nothing; those Findings stay open with their decisions. */
function uploadOutcomeCard(o) {
  if (!o) return "";
  const list = (cves) => (cves || []).length ? `<div class="card-sub mono">${(cves || []).map(esc).join(", ")}</div>` : "";
  return `<div class="card">
      <h2 class="card-title">What the latest SBOM changed</h2>
      <p class="card-sub">SBOM <span class="mono">${esc(o.sbom_id)}</span>, evaluated ${esc(fmtWhen(o.evaluated_at))}${o.has_baseline ? ", against the SBOM filed before it" : " — the first SBOM of this release, so everything present is new"}.
        "No longer present" closes nothing: those findings stay open with their decisions until someone resolves them.</p>
      <div class="grid-tiles">
        <div class="tile tile-d"><div class="tile-value">${o.new}</div><div class="tile-label">New</div>${list(o.new_cves)}</div>
        <div class="tile tile-d"><div class="tile-value">${o.reappeared}</div><div class="tile-label">Reappeared</div>${list(o.reappeared_cves)}</div>
        <div class="tile tile-c"><div class="tile-value">${o.no_longer_present}</div><div class="tile-label">No longer present</div>${list(o.no_longer_present_cves)}</div>
        <div class="tile tile-b"><div class="tile-value">${o.unchanged}</div><div class="tile-label">Unchanged</div>
          <div class="tile-note">${o.not_judged} not judged (in neither SBOM, or closed)</div></div>
      </div>
    </div>`;
}

function postureTable(posture) {
  if (!posture.length) return `<div class="empty"><b>No findings</b>Either nothing correlates yet, or this release is genuinely clean.</div>`;
  return `<div class="tbl-wrap"><table class="tbl">
    <thead><tr><th>CVE</th><th>Band</th><th class="num">Base</th><th class="num">Blast</th>
    <th>Priority — residual over effective</th><th>Stance</th><th>Due</th><th>Component</th><th>Fix</th></tr></thead>
    <tbody>${posture.map((p) => `
      <tr class="rowlink" data-id="${esc(p.finding_id)}" title="Open finding detail">
        <td class="cve"><span class="mono">${esc(p.cve)}</span>${p.reservation ? ` <span class="chip chip-warn" title="a reservation is recorded on this position">⚑ ${esc(p.reservation)}</span>` : ""}</td>
        <td>${bandChip(p.band)}</td>
        <td class="num">${p.base_score ?? "—"}</td>
        <td class="num">×${(p.blast_multiplier || 1).toFixed(1)}</td>
        <td>${pbar(p.effective_priority, p.residual_priority)}</td>
        <td>${stanceChip(p.stance, p.has_position)}${staleChip(p.disposition_stale)}</td>
        <td>${slaCell(p.sla)}</td>
        <td>${componentCell(p.components)}</td>
        <td>${(p.fixes || []).length ? `<span class="mono">${esc(p.fixes[0].version)}</span>${p.fixes.length > 1 ? ` <span class="chip chip-info">+${p.fixes.length - 1}</span>` : ""}` : `<span class="chip chip-info">none attributed</span>`}</td>
      </tr>`).join("")}</tbody></table></div>`;
}

function pubTable(pubs) {
  return `<div class="tbl-wrap"><table class="tbl">
    <thead><tr><th>Artifact</th><th>Format</th><th>CVE</th><th>Stance</th><th>Delivery</th><th>Superseded</th></tr></thead>
    <tbody>${pubs.map((p) => `<tr class="rowlink" data-pubid="${esc(p.id)}" title="open the recorded document">
      <td>${esc(p.artifact_type)}</td><td><span class="mono">${esc(p.format)}</span></td>
      <td><span class="mono">${esc(p.cve)}</span></td><td>${stanceChip(p.stance, true)}</td>
      <td>${esc(p.delivery_status)}</td><td>${p.superseded ? "yes" : "no"}</td></tr>`).join("")}</tbody></table></div>`;
}

/* Open a recorded Publication as the document it is. The payload is capped +
   regenerable server-side, so GET /publications/{id} always has content. */
/* docView is the shared document overlay: the published artifact and the D9 preview are
   the same reading surface, differing only in their chips and filename. */
function docView({ cve, format, stance, extraChips = "", payload }) {
  let text = payload || "";
  try { text = JSON.stringify(JSON.parse(text), null, 2); } catch { /* markdown/text formats stay as-is */ }
  const ext = { markdown: "md", text: "txt" }[format] || "json";
  const scrim = document.createElement("div");
  scrim.className = "docview-scrim";
  scrim.innerHTML = `<div class="docview" role="dialog" aria-label="publication document">
    <div class="docview-top">
      <span class="mono">${esc(cve)}</span>
      <span class="chip">${esc(format)}</span>
      ${stanceChip(stance, true)}
      ${extraChips}
      <a class="btn" id="docview-dl">Download</a>
      <button class="btn" id="docview-close">Close</button>
    </div>
    <pre class="docview-body">${esc(text)}</pre>
  </div>`;
  document.body.appendChild(scrim);
  const close = () => scrim.remove();
  scrim.addEventListener("click", (ev) => { if (ev.target === scrim) close(); });
  $("#docview-close", scrim).addEventListener("click", close);
  document.addEventListener("keydown", function onEsc(e) {
    if (e.key === "Escape") { close(); document.removeEventListener("keydown", onEsc); }
  });
  const dl = $("#docview-dl", scrim);
  dl.href = URL.createObjectURL(new Blob([payload || ""], { type: "text/plain" }));
  dl.download = `${cve || "publication"}.${format || "artifact"}.${ext}`;
}

async function openPublication(id) {
  let p;
  try { p = await apiGET("communication", `/publications/${encodeURIComponent(id)}`); }
  catch (e) { toast(e instanceof NodeDown ? "Communication unreachable." : e.message); return; }
  if (!p) { toast("Publication not found."); return; }
  docView({
    cve: p.cve, format: p.format, stance: p.stance, payload: p.payload,
    extraChips: p.superseded ? `<span class="chip chip-warn">superseded</span>` : "",
  });
}

/* The D9 preview: render the queue row's CURRENT Position as the artifact it would
   publish, without recording anything — the whole point is seeing the document before
   the decision to publish it exists anywhere. */
async function openPreview(q) {
  let r;
  try {
    r = await apiPOST("communication", "/previews",
      { finding_id: q.finding_id, artifact_type: "vex", format: "openvex" });
  } catch (e) { toast(e instanceof NodeDown ? "Communication unreachable." : e.message); return; }
  if (!r.ok) { toast(`Preview failed: ${await problemDetail(r)}`); return; }
  const { payload } = await r.json();
  docView({
    cve: q.cve, format: "openvex", stance: q.stance, payload,
    extraChips: `<span class="chip chip-warn" title="A non-recording render (D9): nothing was published or stored — this is what POST /publications WOULD produce">preview — not recorded</span>`,
  });
}

function queueTable(queue) {
  return `<div class="tbl-wrap"><table class="tbl">
    <thead><tr><th>CVE</th><th>Stance</th><th class="num">Version</th><th>Stale</th><th></th></tr></thead>
    <tbody>${queue.map((q, i) => `<tr>
      <td><span class="mono">${esc(q.cve)}</span></td><td>${stanceChip(q.stance, true)}</td>
      <td class="num">${esc(q.version)}</td><td>${q.stale ? `<span class="chip chip-warn"><i></i>stale</span>` : "current"}</td>
      <td><button class="btn q-preview" data-qi="${i}" title="Render this position as OpenVEX without recording anything (D9)">Preview</button></td></tr>`).join("")}</tbody></table></div>`;
}

/* --- Scans: the per-scan report is a VIEW — stored document ⋈ posture, joined by CVE
   in the browser (EDR-GUI-01 D15). No backend truth exists for this page: the verbatim
   per-tool document (immune to first-wins match dedup) and the posture are both already
   stored, and the join is presentation. --- */

const scanToolChip = (source) => source
  ? `<span class="chip chip-accent" title="who produced the document (D14) — labeling only, never authority">${esc(source)}</span>`
  : `<span class="chip chip-info" title="uploaded without a provenance_source — reports uploaded before Phase A, or hand-curated ones, have no tool label">unlabeled</span>`;

function scansTable(scans, releaseId, version) {
  return `<div class="tbl-wrap"><table class="tbl">
    <thead><tr><th>Tool</th><th>Filed</th><th class="num">Findings asserted</th><th>Evidence id</th></tr></thead>
    <tbody>${scans.map((s) => `<tr class="rowlink scanlink" data-id="${esc(s.id)}" title="Open the per-scan report">
      <td>${scanToolChip(s.provenance_source)}</td>
      <td title="${esc(s.filed_at || "")}">${esc(timeAgo(s.filed_at))}</td>
      <td class="num" data-scancount="${esc(s.id)}"><span class="spin"></span></td>
      <td><span class="mono">${esc(s.id)}</span></td></tr>`).join("")}</tbody></table></div>`;
}

/* Counts fill in AFTER the posture renders — one small document fetch per scan,
   never blocking the page (a missing document reads as "?", not as a broken view). */
function fillScanCounts(scans) {
  scans.forEach(async (s) => {
    const cell = main.querySelector(`[data-scancount="${CSS.escape(s.id)}"]`);
    if (!cell) return;
    try {
      const doc = await apiGET("evidence", `/evidence/${encodeURIComponent(s.id)}/document`);
      const report = doc ? JSON.parse(doc.document) : null;
      cell.textContent = report && Array.isArray(report.findings) ? report.findings.length : "?";
    } catch { cell.textContent = "?"; }
  });
}

async function viewScan(evidenceId, releaseId, version) {
  setRail("estate");
  const relHref = `#/release/${releaseId}?v=${encodeURIComponent(version || "")}`;
  crumbs([{ label: "Overview", href: "#/" }, { label: "Estate", href: "#/estate" },
          { label: version ? `Release v${version}` : "Release", href: relHref }, { label: "Scan report" }]);
  loading("scan report");

  let facts = null, doc = null, posture = [];
  try {
    [facts, doc, posture] = await Promise.all([
      apiGET("evidence", `/evidence/${encodeURIComponent(evidenceId)}`),
      apiGET("evidence", `/evidence/${encodeURIComponent(evidenceId)}/document`),
      apiGET("governance", `/releases/${encodeURIComponent(releaseId)}/posture`).then(asArray),
    ]);
  } catch (e) {
    main.innerHTML = e instanceof NodeDown ? nodeDownCard(e) : `<div class="err">${esc(e.message)}</div>`;
    return;
  }
  if (!doc) { main.innerHTML = `<div class="err">Evidence document not found.</div>`; return; }

  let report = null;
  try { report = JSON.parse(doc.document); } catch { /* handled below */ }
  const findings = report && Array.isArray(report.findings) ? report.findings : null;
  if (!findings) {
    main.innerHTML = `<div class="err">This document is not a curated scanner report ({findings:[…]}) — nothing to join.</div>`;
    return;
  }

  // The join: one Finding per (release, CVE) however many tools asserted it, so CVE is the key.
  const byCVE = new Map(posture.map((p) => [p.cve, p]));
  const rows = findings.map((f) => ({ f, entry: f && f.cve ? byCVE.get(f.cve) : undefined }));
  rows.sort((a, b) => ((b.entry ? b.entry.residual_priority : -1) - (a.entry ? a.entry.residual_priority : -1)));

  const asserted = findings.length;
  const matched = rows.filter((r) => r.entry).length;
  const decided = rows.filter((r) => r.entry && r.entry.has_position).length;
  const unmatched = asserted - matched;

  main.innerHTML = `
    <div class="grid-tiles">
      <div class="tile tile-b"><div class="tile-value">${asserted}</div><div class="tile-label">Asserted</div>
        <div class="tile-note">findings in this report</div></div>
      <div class="tile tile-a"><div class="tile-value">${matched}</div><div class="tile-label">Matched</div>
        <div class="tile-note">have a Finding on this release</div></div>
      <div class="tile tile-c"><div class="tile-value">${decided}</div><div class="tile-label">Decided</div>
        <div class="tile-note">carry an Enterprise Position</div></div>
      <div class="tile tile-d"><div class="tile-value">${unmatched}</div><div class="tile-label">No Finding</div>
        <div class="tile-note">filtered at ingestion — the claim stays in this report</div></div>
    </div>

    <div class="card">
      <h2 class="card-title">Scan report ${scanToolChip(facts ? facts.provenance_source : "")}
        <span class="chip" title="${esc(facts && facts.filed_at ? facts.filed_at : "")}">filed ${esc(timeAgo(facts && facts.filed_at))}</span></h2>
      <p class="card-sub">Every claim this tool asserted, beside what the enterprise did with it. "Ingested the
        report" and "ingested most of the report" must never look alike: a claim with no Finding was skipped in
        translation, out of the correlated range, or vendor-fixed — filtered, not lost.</p>
      ${rows.length ? `<div class="tbl-wrap"><table class="tbl">
        <thead><tr><th>CVE</th><th>Claimed severity</th><th>Component as claimed</th><th>Claimed fix</th>
        <th>Band</th><th>Stance</th><th>Priority — residual over effective</th></tr></thead>
        <tbody>${rows.map(({ f, entry }) => entry ? `
          <tr class="rowlink" data-id="${esc(entry.finding_id)}" title="Open finding detail">
            <td class="cve"><span class="mono">${esc(f.cve)}</span></td>
            <td>${esc((f.severity || "").toLowerCase() || "—")}${f.cvss_score ? ` <span class="mono">${esc(String(f.cvss_score))}</span>` : ""}</td>
            <td><span class="mono">${esc(f.component && f.component.name ? f.component.name : "?")}${f.component && f.component.version ? "@" + esc(f.component.version) : ""}</span></td>
            <td>${(f.fixed || []).length ? `<span class="mono">${esc(f.fixed[0])}</span>` : "—"}</td>
            <td>${bandChip(entry.band)}</td>
            <td>${stanceChip(entry.stance, entry.has_position)}${staleChip(entry.disposition_stale)}</td>
            <td>${pbar(entry.effective_priority, entry.residual_priority)}</td>
          </tr>` : `
          <tr class="dim">
            <td class="cve"><span class="mono">${esc(f && f.cve ? f.cve : "?")}</span></td>
            <td>${esc(((f && f.severity) || "").toLowerCase() || "—")}${f && f.cvss_score ? ` <span class="mono">${esc(String(f.cvss_score))}</span>` : ""}</td>
            <td><span class="mono">${esc(f && f.component && f.component.name ? f.component.name : "?")}${f && f.component && f.component.version ? "@" + esc(f.component.version) : ""}</span></td>
            <td>${(f && f.fixed || []).length ? `<span class="mono">${esc(f.fixed[0])}</span>` : "—"}</td>
            <td colspan="3"><span class="chip chip-info" title="skipped in translation, out of the correlated range, or vendor-fixed — the assertion is preserved verbatim in this stored report">no Finding — filtered at ingestion</span></td>
          </tr>`).join("")}</tbody></table></div>`
        : `<div class="empty"><b>Empty report</b>This document asserts no findings.</div>`}
      <p class="card-sub" style="margin-top:10px"><a href="${esc(relHref)}">← Back to the release posture</a></p>
    </div>`;

  main.querySelectorAll("tr.rowlink[data-id]").forEach((tr) => tr.addEventListener("click", () => {
    const entry = posture.find((p) => p.finding_id === tr.dataset.id);
    if (entry) openDrawer(entry);
  }));
}

/* --- Compare releases (IDEA-1): fixed / new / persisting by CVE.
   "Fixed" is deliberately ABSENCE PROVEN BY NEW EVIDENCE — the fix build registers as a
   new Release, its evidence correlates, and the CVE's Finding simply does not open there
   while the old release keeps its honest record. The diff comes from Governance's
   comparison read (EDR-GOVERNANCE-01 D16, GET /releases/{id}/compare/{candidate}) — the
   server owns the join, the buckets, the ordering AND the honesty guard (422 when a side
   has no evidence; 502 when Evidence cannot be asked), so the GUI and the AI consumers
   read one answer. This view used to compute the join client-side; it was the working
   spec for the endpoint and now merely renders it. --- */

async function viewCompare() {
  setRail("compare");
  crumbs([{ label: "Overview", href: "#/" }, { label: "Compare releases" }]);
  loading("compare");

  let products = [];
  try { products = asArray(await apiGET("registry", "/products")); }
  catch (e) { main.innerHTML = e instanceof NodeDown ? nodeDownCard(e) : `<div class="err">${esc(e.message)}</div>`; return; }

  main.innerHTML = `
    <div class="card">
      <h2 class="card-title">Compare two releases</h2>
      <p class="card-sub">Fix verification by absence: a CVE is <b>fixed</b> when the new release's evidence opens
        no Finding for it while the old release keeps its record. Pick a baseline (the release you shipped) and a
        candidate (the build that claims to fix things) from the same project.</p>
      <div class="form-grid">
        <label>Product
          <select id="cmp-product"><option value="">— pick a product —</option>
            ${products.map((p) => `<option value="${esc(p.id)}">${esc(p.name)}</option>`).join("")}</select></label>
        <label>Project
          <select id="cmp-project" disabled><option value="">—</option></select></label>
        <label>Baseline release
          <select id="cmp-a" disabled><option value="">—</option></select></label>
        <label>Candidate release
          <select id="cmp-b" disabled><option value="">—</option></select></label>
        <div><button class="btn btn-primary" id="cmp-run" disabled>Compare</button></div>
      </div>
    </div>
    <div id="cmp-out"></div>`;

  const sel = { product: $("#cmp-product"), project: $("#cmp-project"), a: $("#cmp-a"), b: $("#cmp-b") };
  const runBtn = $("#cmp-run"), out = $("#cmp-out");
  const gate = () => { runBtn.disabled = !(sel.a.value && sel.b.value && sel.a.value !== sel.b.value); };

  sel.product.addEventListener("change", async () => {
    sel.project.innerHTML = `<option value="">—</option>`; sel.project.disabled = true;
    for (const s of [sel.a, sel.b]) { s.innerHTML = `<option value="">—</option>`; s.disabled = true; }
    gate();
    if (!sel.product.value) return;
    const projects = asArray(await apiGET("registry", `/products/${encodeURIComponent(sel.product.value)}/projects`));
    sel.project.innerHTML = `<option value="">— pick a project —</option>` +
      projects.map((j) => `<option value="${esc(j.id)}">${esc(j.name)}</option>`).join("");
    sel.project.disabled = false;
  });

  sel.project.addEventListener("change", async () => {
    for (const s of [sel.a, sel.b]) { s.innerHTML = `<option value="">—</option>`; s.disabled = true; }
    gate();
    if (!sel.project.value) return;
    const releases = asArray(await apiGET("registry", `/projects/${encodeURIComponent(sel.project.value)}/releases`));
    const opts = releases.map((r) => `<option value="${esc(r.id)}">v${esc(r.version)}</option>`).join("");
    sel.a.innerHTML = `<option value="">— baseline —</option>` + opts;
    sel.b.innerHTML = `<option value="">— candidate —</option>` + opts;
    sel.a.disabled = sel.b.disabled = false;
  });

  sel.a.addEventListener("change", gate);
  sel.b.addEventListener("change", gate);

  runBtn.addEventListener("click", async () => {
    const aId = sel.a.value, bId = sel.b.value;
    const aVer = sel.a.selectedOptions[0].textContent, bVer = sel.b.selectedOptions[0].textContent;
    runBtn.disabled = true; runBtn.innerHTML = `<span class="spin"></span> Comparing…`;
    out.innerHTML = `<div class="loading"><span class="spin"></span></div>`;
    try {
      // The dedicated fetch (not apiGET): the endpoint's refusals carry their reason in the
      // Problem detail — 422 "a side has no evidence" and 502 "cannot verify evidence" are
      // honest answers to render, not transport failures to swallow.
      const r = await fetch(`/api/governance/releases/${encodeURIComponent(aId)}/compare/${encodeURIComponent(bId)}`,
        { headers: { Accept: "application/json" } });
      if (r.status === 401) { sessionGone(); return; }
      if (!r.ok) {
        let detail = await r.json().then((j) => [j.title, j.detail].filter(Boolean).join(" — ")).catch(() => "");
        // The Problem names releases by id; the operator picked them by version.
        detail = detail.replaceAll(aId, aVer).replaceAll(bId, bVer);
        out.innerHTML = `<div class="err">${esc(detail || `governance → ${r.status}`)}</div>`;
        return;
      }
      const cmp = await r.json();

      // Buckets arrive joined + sorted (residual then effective priority, descending);
      // fixed rows carry the baseline's state, new/persisting the candidate's.
      const bucketTable = (list, emptyMsg) => list.length ? postureTable(list) : `<div class="empty">${emptyMsg}</div>`;
      const fixed = asArray(cmp.fixed);
      const fresh = asArray(cmp.new);
      const persisting = asArray(cmp.persisting);

      out.innerHTML = `
        <div class="grid-tiles">
          <div class="tile tile-a"><div class="tile-value">${fixed.length}</div><div class="tile-label">Fixed</div>
            <div class="tile-note">on ${esc(aVer)}, no Finding on ${esc(bVer)}</div></div>
          <div class="tile tile-d"><div class="tile-value">${fresh.length}</div><div class="tile-label">New</div>
            <div class="tile-note">on ${esc(bVer)} only</div></div>
          <div class="tile tile-b"><div class="tile-value">${persisting.length}</div><div class="tile-label">Persisting</div>
            <div class="tile-note">open on both — the fix did not cover these</div></div>
          <div class="tile tile-c"><div class="tile-value">${persisting.filter((p) => p.has_position).length}</div><div class="tile-label">Decided</div>
            <div class="tile-note">of the persisting, carry a Position</div></div>
        </div>

        <div class="card">
          <h2 class="card-title">Fixed in ${esc(bVer)} <span class="chip chip-good"><i></i>${fixed.length}</span></h2>
          <p class="card-sub">These Findings exist on ${esc(aVer)} and open no Finding on ${esc(bVer)} — shown with
            their baseline state, which stays on record (a fix closes the question forward, it never rewrites history).
            A just-uploaded candidate may still be correlating; re-check once its posture settles.</p>
          <div data-cmp="fixed">${bucketTable(fixed, `<b>Nothing fixed</b>Every baseline Finding still opens on the candidate.`)}</div>
        </div>

        <div class="card">
          <h2 class="card-title">New in ${esc(bVer)} <span class="chip chip-crit"><i></i>${fresh.length}</span></h2>
          <p class="card-sub">No Finding on ${esc(aVer)} — introduced by new components, or published after the
            baseline's last correlation (the re-discovery sweep keeps old releases current).</p>
          <div data-cmp="fresh">${bucketTable(fresh, `<b>Nothing new</b>The candidate introduces no Finding the baseline did not already have.`)}</div>
        </div>

        <div class="card">
          <h2 class="card-title">Persisting <span class="chip chip-warn"><i></i>${persisting.length}</span></h2>
          <p class="card-sub">Open on both releases, shown with the candidate's state. Positions do not carry
            across releases — a persisting CVE on the candidate is decided there, or it is undecided.</p>
          <div data-cmp="persisting">${bucketTable(persisting, `<b>Nothing persists</b>No CVE is open on both releases.`)}</div>
        </div>

        <div class="card">
          <h2 class="card-title">Ask the advisor</h2>
          <p class="card-sub">A local-model narration of exactly the buckets above (compare_releases, AI-CMP-1) —
            it cites only what the comparison contains, weighs buckets by residual priority, and decides
            nothing. Advisory prose; judging a release is a governed step.</p>
          <button class="btn" id="cmp-ai-btn">Narrate this comparison</button>
          <div id="cmp-ai-out" style="margin-top:10px"></div>
        </div>`;

      $("#cmp-ai-btn").addEventListener("click", async () => {
        const btn = $("#cmp-ai-btn"), aiOut = $("#cmp-ai-out");
        btn.disabled = true; btn.innerHTML = `<span class="spin"></span> Narrating…`;
        aiOut.innerHTML = `<div class="empty"><b>Asking the local model…</b>May take a minute; the diff above is the deterministic truth either way.</div>`;
        try {
          const r = await apiPOST("intelligence", "/capabilities/compare_releases/invoke",
            { subject: { type: "release", ids: [aId, bId] } });
          if (r.status === 200) {
            const j = await r.json();
            aiOut.innerHTML = `<div class="plan-head">${aiProvenance(j)}</div>
              <div class="plan-text">${aiProse(j.information || "")}</div>`;
          } else if (r.status === 204) {
            const reason = r.headers.get("X-Themis-AI-Reason");
            aiOut.innerHTML = (reason === "disabled" || reason === "unreachable")
              ? `<div class="empty"><b>Advisor unavailable</b>The AI plane is ${esc(reason)} — the comparison above stands on its own.</div>`
              : aiOutcomeFrom(r);
          } else if (r.status === 404) {
            aiOut.innerHTML = `<div class="empty"><b>Not on this node yet</b>The intelligence node predates compare_releases.</div>`;
          } else {
            aiOut.innerHTML = `<div class="err">advisor returned ${r.status}: ${esc(await problemDetail(r))}</div>`;
          }
        } catch (e) {
          aiOut.innerHTML = e instanceof NodeDown ? nodeDownCard(e) : `<div class="err">${esc(e.message)}</div>`;
        }
        btn.disabled = false; btn.textContent = "Narrate this comparison";
      });

      const buckets = { fixed, fresh, persisting };
      for (const [key, list] of Object.entries(buckets)) {
        out.querySelectorAll(`[data-cmp="${key}"] tr.rowlink`).forEach((tr) => tr.addEventListener("click", () => {
          const entry = list.find((p) => p.finding_id === tr.dataset.id);
          if (entry) openDrawer(entry);
        }));
      }
    } catch (e) {
      out.innerHTML = e instanceof NodeDown ? nodeDownCard(e) : `<div class="err">${esc(e.message)}</div>`;
    } finally {
      runBtn.disabled = false; runBtn.textContent = "Compare";
      gate();
    }
  });
}

/* --- Feeds --- */

/* EDR-REMEDIATION-01 D6: remediation metrics, estate-wide and per product. Time to remediation
   (no longer in an evaluated SBOM, THEN decided by a person) and time to resolution are two
   separate measures and are never shown as one. */
let reportsTag = "";
async function viewReports() {
  setRail("reports");
  crumbs([{ label: "Overview", href: "#/" }, { label: "Reports" }]);
  loading("remediation metrics");
  try {
    const q = reportsTag ? `?tag=${encodeURIComponent(reportsTag)}` : "";
    const rep = await apiGET("governance", `/metrics/remediation${q}`);
    if (!rep) { main.innerHTML = `<div class="empty"><b>No metrics</b>This Governance node does not serve them yet.</div>`; return; }
    const bands = ["0-7", "8-30", "31-90", "over-90"], sevs = ["critical", "high", "medium", "low", "unknown"];
    const meanCell = (m) => m && m.count ? `${m.mean_days.toFixed(1)} d <span class="card-sub">(n=${m.count})</span>` : `<span class="card-sub">no sample</span>`;
    const share = (m) => m.sla_applicable ? `${Math.round(m.within_sla_share * 100)}% <span class="card-sub">(${m.within_sla}/${m.sla_applicable})</span>` : `<span class="card-sub">—</span>`;
    const row = (m) => `<tr><td><b>${esc(m.scope || "Estate")}</b></td><td class="num">${m.open}</td><td>${share(m)}</td>
      <td class="num">${m.breached_now}</td><td>${meanCell(m.time_to_decision)}</td><td>${meanCell(m.time_to_remediation)}</td><td>${meanCell(m.time_to_resolution)}</td></tr>`;
    const e = rep.estate;
    main.innerHTML = `
      <form class="card" id="reports-tag-form" style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
        <label for="reports-tag" class="card-sub">Only releases tagged</label>
        <input id="reports-tag" class="mono" placeholder="e.g. env:prod" value="${esc(reportsTag)}" autocomplete="off">
        <button class="btn" type="submit">Apply</button>
        <span class="card-sub">${reportsTag ? `Every figure below, estate included, covers only releases tagged <b>${esc(reportsTag)}</b>.` : "Tags filter; they never change a priority."}</span>
      </form>
      <div class="grid-tiles">
        <div class="tile tile-b"><div class="tile-value">${e.open}</div><div class="tile-label">Open findings</div><div class="tile-note">estate-wide</div></div>
        <div class="tile tile-c"><div class="tile-value">${e.sla_applicable ? Math.round(e.within_sla_share * 100) + "%" : "—"}</div><div class="tile-label">Within SLA</div><div class="tile-note">${e.within_sla} of ${e.sla_applicable} running clocks</div></div>
        <div class="tile tile-d"><div class="tile-value">${e.breached_now}</div><div class="tile-label">Breached now</div><div class="tile-note">a breach changes no decision</div></div>
        <div class="tile tile-a"><div class="tile-value">${e.time_to_decision.count ? e.time_to_decision.mean_days.toFixed(1) : "—"}</div><div class="tile-label">Days to decision</div><div class="tile-note">creation to first human position</div></div>
      </div>
      <div class="card">
        <h2 class="card-title">By product</h2>
        <p class="card-sub">Time to remediation counts a finding only when an evaluated SBOM stopped carrying it <em>and</em> a person decided afterwards; time to resolution is creation to a person resolving it. ${rep.products_unavailable ? "<b>Per-product figures are unavailable: the product list could not be read.</b>" : ""}
          ${rep.unattributed ? `${rep.unattributed} finding(s) sit on releases the product list does not include.` : ""}
          <a href="/api/communication/reports/remediation-metrics${q}" target="_blank" rel="noopener">Markdown report</a> ·
          <a href="/api/communication/reports/remediation-metrics?format=json${reportsTag ? `&tag=${encodeURIComponent(reportsTag)}` : ""}" target="_blank" rel="noopener">JSON</a></p>
        <div class="tbl-wrap"><table class="tbl">
          <thead><tr><th>Scope</th><th class="num">Open</th><th>Within SLA</th><th class="num">Breached</th><th>To decision</th><th>To remediation</th><th>To resolution</th></tr></thead>
          <tbody>${row(e)}${asArray(rep.products).map(row).join("")}</tbody></table></div>
      </div>
      <div class="card">
        <h2 class="card-title">Open findings by age (estate)</h2>
        <div class="tbl-wrap"><table class="tbl">
          <thead><tr><th>Days open</th>${sevs.map((s) => `<th class="num">${esc(s)}</th>`).join("")}</tr></thead>
          <tbody>${bands.map((b) => `<tr><td>${b}</td>${sevs.map((s) => `<td class="num">${(e.open_by_age[b] || {})[s] || 0}</td>`).join("")}</tr>`).join("")}</tbody></table></div>
      </div>`;
    $("#reports-tag-form").addEventListener("submit", (ev) => {
      ev.preventDefault();
      reportsTag = $("#reports-tag").value.trim().toLowerCase();
      viewReports();
    });
  } catch (err) {
    main.innerHTML = err instanceof NodeDown ? nodeDownCard(err) : `<div class="err">${esc(err.message)}</div>`;
  }
}

async function viewFeeds() {
  setRail("feeds");
  crumbs([{ label: "Overview", href: "#/" }, { label: "Feed health" }]);
  loading("feed health");
  try {
    const feeds = await apiGET("knowledge", "/feeds");
    const entries = feeds ? asArray(feeds.feeds) : [];
    // EDR-REMEDIATION-01 D4: outbound webhook destinations beside the inbound feeds.
    let hooks = null;
    try { hooks = asArray(await apiGET("communication", "/webhook-health")); } catch { /* delivery off, or an older node */ }
    const hookChip = (s) => `<span class="chip ${s === "active" ? "chip-good" : (s === "inactive_permanent" ? "chip-crit" : "chip-warn")}"><i></i>${esc(s)}</span>`;
    main.innerHTML = `
      ${feeds && feeds.signals_stale ? `<div class="err">⚠ Signals are STALE — a tier-1 feed has gone quiet, so exploitability data may be out of date.</div>` : ""}
      <div class="card">
        <h2 class="card-title">Enrichment feeds</h2>
        <p class="card-sub">Tier 1 stale blocks trust in signals; tier 2 failures degrade quietly. OSV runs on every upload; the rest are opt-in schedulers.</p>
        ${entries.length ? `<div class="tbl-wrap"><table class="tbl">
          <thead><tr><th>Source</th><th class="num">Tier</th><th>Status</th><th class="num">Consecutive failures</th><th>Last success</th></tr></thead>
          <tbody>${entries.map((f) => `<tr>
            <td><b>${esc(f.source)}</b></td><td class="num">${esc(f.tier)}</td>
            <td><span class="chip ${f.status === "healthy" ? "chip-good" : (f.status === "stale" ? "chip-crit" : "chip-warn")}"><i></i>${esc(f.status)}</span></td>
            <td class="num">${f.consecutive_failures || 0}</td>
            <td>${timeAgo(f.last_success_at)}</td></tr>`).join("")}</tbody></table></div>`
        : `<div class="empty"><b>No feed activity recorded</b>Feeds record health per poll — enable one and it appears here.</div>`}
      </div>
      ${hooks ? `<div class="card">
        <h2 class="card-title">Outbound webhooks</h2>
        <p class="card-sub">One-way posts to Slack, Teams or another receiver, by audience name. A paused destination is tried again after its pause; a disabled one waits for <span class="mono">deliveryctl webhook-enable</span>.</p>
        ${hooks.length ? `<div class="tbl-wrap"><table class="tbl">
          <thead><tr><th>Destination</th><th>Status</th><th class="num">Consecutive failures</th><th>Last success</th><th>Paused until</th><th>Last error</th></tr></thead>
          <tbody>${hooks.map((h) => `<tr><td><b>${esc(h.destination)}</b></td><td>${hookChip(h.state)}</td>
            <td class="num">${h.consecutive_failures || 0}</td><td>${h.last_success_at ? timeAgo(h.last_success_at) : "never"}</td>
            <td>${h.paused_until ? esc(fmtWhen(h.paused_until)) : "—"}</td><td class="card-sub">${esc(h.last_error || "")}</td></tr>`).join("")}</tbody></table></div>`
        : `<div class="empty"><b>No webhook sent yet</b>A destination appears here after its first post.</div>`}
      </div>` : ""}`;
  } catch (e) {
    main.innerHTML = e instanceof NodeDown ? nodeDownCard(e) : `<div class="err">${esc(e.message)}</div>`;
  }
}

/* --- What's new (GUI-16, layer 1) ---
   The newest CARDED Faultlines by card-creation time. A card exists only because something in
   this estate, a feed sweep or an operator's gather put it there, so this is "the newest things
   that concern us", read from persisted data — never a page over the world's CVE feed, which
   would persist uncarded CVEs (EDR-KNOWLEDGE-01 D5) and be a worse copy of NVD. */

const SEV_RANK = { critical: 0, high: 1, medium: 2, low: 3 };

/* A pager for the two What's new tables (owner ask 2026-10-21): ten rows per page, ‹ › buttons,
   and the left/right arrow keys move the table that was last clicked or focused. State lives in
   the closure; re-rendering the page resets it. */
const PAGE_SIZE = 10;
function makePager(host, rows, renderRow, head, emptyHtml) {
  let page = 0;
  const pages = Math.max(1, Math.ceil(rows.length / PAGE_SIZE));
  const draw = () => {
    if (!rows.length) { host.innerHTML = emptyHtml; return; }
    page = Math.min(Math.max(page, 0), pages - 1);
    const from = page * PAGE_SIZE, to = Math.min(from + PAGE_SIZE, rows.length);
    host.innerHTML = `<div class="tbl-wrap" tabindex="0" title="← → move between pages"><table class="tbl">
        <thead><tr>${head}</tr></thead>
        <tbody>${rows.slice(from, to).map(renderRow).join("")}</tbody></table></div>
      <div class="row" style="justify-content:space-between;align-items:center;margin-top:6px">
        <span class="card-sub">${from + 1}–${to} of ${rows.length}</span>
        <span><button class="btn btn-sm" data-pg="-1" ${page === 0 ? "disabled" : ""} title="previous (←)">‹</button>
        <span class="card-sub" style="margin:0 8px">page ${page + 1} / ${pages}</span>
        <button class="btn btn-sm" data-pg="1" ${page >= pages - 1 ? "disabled" : ""} title="next (→)">›</button></span>
      </div>`;
    host.querySelectorAll("button[data-pg]").forEach((b) => b.addEventListener("click", () => { page += Number(b.dataset.pg); draw(); host.querySelector(".tbl-wrap").focus(); }));
    const wrap = host.querySelector(".tbl-wrap");
    wrap.addEventListener("keydown", (e) => {
      if (e.key === "ArrowRight" && page < pages - 1) { page++; draw(); host.querySelector(".tbl-wrap").focus(); e.preventDefault(); }
      if (e.key === "ArrowLeft" && page > 0) { page--; draw(); host.querySelector(".tbl-wrap").focus(); e.preventDefault(); }
    });
    wrap.addEventListener("click", () => wrap.focus());
    if (host.dataset.bound) return;
  };
  draw();
  return { draw, focus: () => { const w = host.querySelector(".tbl-wrap"); if (w) w.focus(); } };
}

/* Severity order for the live NVD list (owner ask 2026-10-21): critical first, then high,
   medium, low, unknown; ties by score, then newest. */
function bySeverity(a, b) {
  const ra = SEV_RANK[(a.severity || "").toLowerCase()] ?? 4, rb = SEV_RANK[(b.severity || "").toLowerCase()] ?? 4;
  if (ra !== rb) return ra - rb;
  const sa = a.cvss_score || 0, sb = b.cvss_score || 0;
  if (sa !== sb) return sb - sa;
  return String(b.published || "").localeCompare(String(a.published || ""));
}

/* EDR-REMEDIATION-01 D7: a tag narrows What's new to the cards whose Findings sit on releases
   carrying it (one Registry read for the tagged releases, one blast-radius read per card). */
let newTag = "";
async function filterByTag(rows, tag) {
  const tagged = new Set(asArray(await apiGET("registry", `/tagged-releases?tag=${encodeURIComponent(tag)}`)).map((r) => r.id));
  if (!tagged.size) return [];
  const keep = await Promise.all(rows.map(async (r) => {
    const id = (r.card || {}).id;
    if (!id) return false;
    try {
      const rels = asArray(await apiGET("governance", `/faultlines/${encodeURIComponent(id)}/blast-radius`));
      return rels.some((rel) => tagged.has(rel));
    } catch { return false; }
  }));
  return rows.filter((_, i) => keep[i]);
}

async function viewNew() {
  setRail("new");
  crumbs([{ label: "Overview", href: "#/" }, { label: "What's new" }]);
  loading("the newest cards");
  try {
    let rows = asArray(await apiGET("knowledge", "/faultlines/recent?limit=100"));
    const unfiltered = rows.length;
    if (newTag) rows = await filterByTag(rows, newTag);
    const sevChip = (s) => {
      const k = (s || "").toLowerCase();
      const cls = k === "critical" ? "chip-crit" : k === "high" ? "chip-elevated" : k === "medium" ? "chip-warn" : "";
      return `<span class="chip ${cls}" title="reconciled severity, the winning source decides">${esc(s || "unknown")}</span>`;
    };
    const signals = (v) => [v.kev ? `<span class="chip chip-crit" title="CISA Known Exploited Vulnerabilities">KEV</span>` : "",
      v.exploit_public ? `<span class="chip chip-warn" title="a public exploit is known">exploit</span>` : "",
      typeof v.epss === "number" && v.epss > 0 ? `<span class="chip" title="EPSS: probability of exploitation in 30 days">EPSS ${(v.epss * 100).toFixed(1)}%</span>` : ""].join(" ");
    const fixes = (v) => {
      const fx = asArray(v.fixed_versions);
      if (!fx.length) return `<span class="card-sub">none published</span>`;
      return fx.slice(0, 3).map((f) => `<span class="mono">${esc(typeof f === "string" ? f : (f.package ? f.package + " " : "") + (f.version || ""))}</span>`).join(", ") + (fx.length > 3 ? ` <span class="card-sub">+${fx.length - 3}</span>` : "");
    };
    main.innerHTML = `
      <div class="card">
        <h2 class="card-title">What's new</h2>
        <p class="card-sub">The newest CVEs that entered this estate's knowledge, newest first: a card is created when a component carries the CVE, a feed sweep finds it for a component you ship, or an operator gathers it. This is not the world's CVE feed; it is what concerns you. Click a CVE to see the card.</p>
        ${cveSearchForm("cve-search-new")}
        <form id="new-tag-form" style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin:8px 0">
          <label for="new-tag" class="card-sub">Only CVEs on releases tagged</label>
          <input id="new-tag" class="mono" placeholder="e.g. team:payments" value="${esc(newTag)}" autocomplete="off">
          <button class="btn" type="submit">Apply</button>
          <span class="card-sub" id="new-tag-note"></span>
        </form>
        <div id="new-rows"></div>
      </div>
      <div class="card" id="published-card">
        <h2 class="card-title">Latest published <span class="chip" title="fetched live from NVD when you ask; nothing here is stored until you gather it">live, not stored</span></h2>
        <p class="card-sub">What the world published in the last days, read live from NVD on request and shown as-is. Themis keeps none of it: a row becomes a card only when you press <b>Gather</b>, which is the explicit act that admits a CVE into the estate's knowledge.</p>
        <div class="row" style="gap:8px;align-items:center">
          <label class="card-sub">Days <select id="published-days"><option>3</option><option selected>7</option><option>14</option><option>30</option></select></label>
          <button class="btn" id="published-load">Load from NVD</button>
          <span class="card-sub" id="published-note"></span>
        </div>
        <div id="published-rows"></div>
      </div>`;
    const cardsPager = makePager(document.getElementById("new-rows"), rows, (r) => {
      const c = r.card || {}; const v = c.view || {};
      return `<tr>
        <td title="${esc(r.created_at || "")}">${timeAgo(r.created_at)}</td>
        <td><a class="mono" href="#/cve/${encodeURIComponent(c.cve || "")}" title="open the card">${esc(c.cve || "")}</a></td>
        <td>${sevChip(v.severity)}${typeof v.cvss_score === "number" && v.cvss_score > 0 ? ` <span class="card-sub">${v.cvss_score.toFixed(1)}</span>` : ""}</td>
        <td>${signals(v)}</td>
        <td class="wrap">${esc((v.summary || "").slice(0, 220))}${(v.summary || "").length > 220 ? "…" : ""}</td>
        <td>${fixes(v)}</td>
        <td><span class="chip">${esc(c.stage || "")}</span></td></tr>`;
    }, `<th>Entered</th><th>CVE</th><th>Severity</th><th>Signals</th><th>What it is</th><th>Published fix</th><th>Stage</th>`,
      `<div class="empty"><b>No cards yet</b>Upload an SBOM, or gather a CVE, and it appears here.</div>`);
    bindCveSearch("cve-search-new");
    if (newTag) document.getElementById("new-tag-note").textContent = `${rows.length} of the newest ${unfiltered} cards are on releases tagged ${newTag}`;
    document.getElementById("new-tag-form").addEventListener("submit", (ev) => {
      ev.preventDefault();
      newTag = document.getElementById("new-tag").value.trim().toLowerCase();
      viewNew();
    });
    cardsPager.focus();
    const sevChip2 = sevChip;
    const loadPublished = async () => {
      const days = document.getElementById("published-days").value;
      const note = document.getElementById("published-note");
      const box = document.getElementById("published-rows");
      note.textContent = "asking NVD…";
      try {
        const rows = asArray(await apiGET("knowledge", `/faultlines/published-recently?days=${encodeURIComponent(days)}`)).sort(bySeverity);
        note.textContent = `${rows.length} published in the last ${days} days, worst first; ${rows.filter((r) => r.carded).length} already carded`;
        const bindGather = () => box.querySelectorAll("button[data-gather]").forEach((b) => b.addEventListener("click", async () => {
          b.disabled = true; b.textContent = "gathering…";
          try {
            await apiPOST("knowledge", "/faultlines/gather", { cve: b.dataset.gather });
            const row = rows.find((r) => r.cve === b.dataset.gather); if (row) row.carded = true;
            b.closest("tr").querySelector("td:last-child").innerHTML = `<span class="chip chip-good">carded</span>`;
            note.textContent = `${b.dataset.gather} gathered; it is in the list above after a reload`;
          } catch (e) {
            b.disabled = false; b.textContent = "Gather";
            note.textContent = `gather failed: ${e.message}`;
          }
        }));
        const pager = makePager(box, rows, (r) => `<tr data-cve="${esc(r.cve)}">
            <td title="${esc(r.published || "")}">${timeAgo(r.published)}</td>
            <td class="mono">${r.carded ? `<a href="#/cve/${encodeURIComponent(r.cve)}">${esc(r.cve)}</a>` : esc(r.cve)}</td>
            <td>${sevChip2(r.severity)}${typeof r.cvss_score === "number" && r.cvss_score > 0 ? ` <span class="card-sub">${r.cvss_score.toFixed(1)}</span>` : ""}</td>
            <td class="wrap">${esc((r.summary || "").slice(0, 200))}${(r.summary || "").length > 200 ? "…" : ""}</td>
            <td>${r.carded ? `<span class="chip chip-good">carded</span>` : `<button class="btn btn-sm" data-gather="${esc(r.cve)}">Gather</button>`}</td></tr>`,
          `<th>Published</th><th>CVE</th><th>Severity</th><th>What it is</th><th>In the estate</th>`,
          `<div class="empty"><b>Nothing published in that window</b>NVD answered with no CVEs for these days.</div>`);
        // Gather buttons are re-bound after every page draw: the pager rewrites the rows.
        bindGather();
        const observer = new MutationObserver(bindGather);
        observer.observe(box, { childList: true });
        pager.focus();
      } catch (e) {
        note.textContent = "";
        box.innerHTML = e instanceof NodeDown ? nodeDownCard(e) : `<div class="err">${esc(e.message)}</div>`;
      }
    };
    document.getElementById("published-load").addEventListener("click", loadPublished);
  } catch (e) {
    main.innerHTML = e instanceof NodeDown ? nodeDownCard(e) : `<div class="err">${esc(e.message)}</div>`;
  }
}

/* The card itself: what Knowledge holds for one CVE, and the releases it touches. Read-only;
   decisions live on the Findings of each release, reached through the release links. */
async function viewCVE(cve) {
  setRail("new");
  crumbs([{ label: "Overview", href: "#/" }, { label: "What's new", href: "#/new" }, { label: cve }]);
  loading(cve);
  try {
    const c = await apiGET("knowledge", `/faultlines?cve=${encodeURIComponent(cve)}`);
    const v = (c && c.view) || {};
    let releases = [];
    try { releases = asArray(await apiGET("knowledge", `/faultlines/${encodeURIComponent(c.id)}/releases`)); } catch (e) { releases = []; }
    let ratings;
    try { ratings = await apiGET("knowledge", `/faultlines/${encodeURIComponent(c.id)}/ratings`); } catch (e) { ratings = undefined; }
    const list = (xs, f) => { const a = asArray(xs); return a.length ? a.map(f).join(", ") : `<span class="card-sub">none</span>`; };
    main.innerHTML = `
      <div class="card">
        <h2 class="card-title"><span class="mono">${esc(c.cve)}</span> <span class="chip">${esc(c.stage || "")}</span></h2>
        <p class="card-sub">${esc(v.summary || "No stored summary yet; the next enrichment sweep fills it.")}${v.summary_source ? ` <span class="card-sub">(from ${esc(v.summary_source)})</span>` : ""}</p>
        <div class="tbl-wrap"><table class="tbl"><tbody>
          <tr><th>Severity</th><td>${esc(v.severity || "unknown")}${typeof v.cvss_score === "number" && v.cvss_score > 0 ? ` · CVSS ${v.cvss_score.toFixed(1)}` : ""}${v.cvss_vector ? ` <span class="mono">${esc(v.cvss_vector)}</span>` : ""}${v.severity_source ? ` <span class="card-sub">(from ${esc(v.severity_source)})</span>` : ""}</td></tr>
          <tr><th>Exploit signals</th><td>${v.kev ? `<span class="chip chip-crit">KEV</span> ` : ""}${v.exploit_public ? `<span class="chip chip-warn">public exploit</span> ` : ""}${typeof v.epss === "number" ? `EPSS ${(v.epss * 100).toFixed(1)}%` : ""}${!v.kev && !v.exploit_public && typeof v.epss !== "number" ? `<span class="card-sub">none recorded</span>` : ""}</td></tr>
          <tr><th>Affected ranges</th><td>${list(v.affected_range_statements && v.affected_range_statements.length ? v.affected_range_statements : v.affected_ranges, (r) => `<span class="mono">${esc(typeof r === "string" ? r : [r.ecosystem, r.package, r.range].filter(Boolean).join(" "))}</span>`)}</td></tr>
          <tr><th>Published fixes</th><td>${list(v.fixed_versions, (f) => `<span class="mono">${esc(typeof f === "string" ? f : [f.package, f.version].filter(Boolean).join(" "))}</span>`)}</td></tr>
          <tr><th>Filed under</th><td id="cve-releases">${releases.length ? `<span class="card-sub">resolving ${releases.length} release${releases.length === 1 ? "" : "s"}…</span>` : `<span class="card-sub">none in the estate</span>`}</td></tr>
          <tr><th>Source proposals</th><td>${asArray(c.proposals).length}</td></tr>
          <tr><th>Source ratings</th><td>${ratings === undefined ? `<span class="card-sub">unavailable (Knowledge did not answer)</span>` : sourceRatingsRows(ratings)}</td></tr>
        </tbody></table></div>
      </div>`;
    if (releases.length) {
      const ids = await Promise.all(releases.map(releaseIdentity));
      const cell = document.getElementById("cve-releases");
      if (cell) cell.innerHTML = `<ul style="margin:0;padding-left:18px">${ids.map((i) => `<li>${identityLine(i)} <a href="#/release/${encodeURIComponent(i.release)}?v=${encodeURIComponent(i.version)}" class="card-sub">open posture →</a></li>`).join("")}</ul>`;
    }
  } catch (e) {
    main.innerHTML = e instanceof NodeDown ? nodeDownCard(e) : `<div class="err">${esc(e.message)}</div>`;
  }
}


/* ---------- CVSS: how Themis got this score (EDR-SCORING-01 S5, read only) ----------
   Every number below comes from Governance's stored assessment (GET /findings/{id}/score);
   nothing is computed in the browser. In this release the score is SHADOW: priority, SLA and
   notifications still use the old headline score. Provisional is always labelled, with the
   conditions that made it provisional, in words. */
const SCORE_STATE_WORDS = {
  no_components: "No component is currently matched",
  no_carrier: "Only rebuild-set (scope) components; none is evidenced to carry the flaw",
  no_open_occurrences: "Every carrier copy is cleared by a vendor fix",
  unavailable: "No usable rating for any open component",
  scored: "Scored",
};
const SCORE_COND_WORDS = {
  independent_assessor_disagreement: "two assessors give different vectors",
  assessor_self_inconsistency: "one assessor gives two different vectors",
  unscorable_peer_assessment: "another assessor's rating is CVSS 4.0 or 2.0, which Themis cannot score yet",
  higher_class_unresolved: "a higher-ranked rating (for example the vendor's) may apply; not yet decided",
  same_class_unresolved: "a rating of the same rank may apply; not yet decided",
};
const SCORE_UNSCORED_WORDS = {
  unsupported_cvss_version: "only CVSS 4.0 / 2.0 ratings, which are not scored yet",
  invalid_vector: "the rating's vector is invalid",
  no_calculable_rating: "no rating Themis can calculate",
  no_vector: "no source gave a CVSS vector",
  no_applicable_rating: "no rating applies to this component",
  rating_applicability_unresolved: "a vendor rating may apply; not yet decided",
};
const SCORE_FLAG_WORDS = {
  peer_rating_invalid: "another assessor's rating could not be validated",
  context_ambiguity: "one assessor rated this in two contexts that cannot be ranked (same vector)",
};
const SCORE_CLASS_WORDS = {
  vendor_platform: "platform vendor", cna: "CNA", adp: "CISA ADP", nvd_analyst: "NVD",
  other_assessor: "other assessor", unattributed: "assessor unknown",
};
const SCORE_DISP_WORDS = {
  reference: "used", supporting: "same assessment, another copy", competing: "disagrees",
  unresolved: "may apply, not decided", available_not_selected: "lower rank, not used",
  available_not_compared: "cannot be calculated", not_selected: "set aside", rejected: "not used",
};
const SCORE_REASON_WORDS = {
  same_identity: "same assessment", higher_class: "decides the outcome", same_class: "same rank",
  differs_from_competing_vectors: "a different vector", cannot_affect: "cannot change the result",
  same_vector_as_competing_identity: "same vector as a competing one",
  lower_supported_version_unresolved: "older CVSS version", lower_class: "lower rank",
  unsupported_peer: "CVSS 4.0 / 2.0", unsupported_same_assessor: "CVSS 4.0 / 2.0 beside a 3.x one",
  unsupported_only: "CVSS 4.0 / 2.0", unsupported_lower_class: "CVSS 4.0 / 2.0, lower rank",
  invalid_peer: "invalid vector", invalid_vector: "invalid vector", invalid_lower_class: "invalid vector, lower rank",
  less_specific_same_assessor: "less specific than the assessor's other rating",
  lower_supported_version: "CVSS 3.0 beside the assessor's 3.1", inactive: "withdrawn or superseded",
  does_not_apply: "for another product", independent_assessor_disagreement: "another assessor disagrees",
  assessor_self_inconsistency: "the assessor disagrees with itself",
};
const words = (map, code) => esc(map[code] || code || "");
const scoreNum = (x) => (typeof x === "number" ? x.toFixed(1) : "—");

function scoreStatusChip(status) {
  if (status === "final") return `<span class="chip chip-good" title="selection settled">final</span>`;
  if (status === "provisional") return `<span class="chip chip-warn" title="a condition keeps this score open; the conditions say which">provisional</span>`;
  return `<span class="chip chip-info">unavailable</span>`;
}

function coverageText(r, noun) {
  if (!r || r.value === "not_applicable") return `<span class="card-sub">not applicable</span>`;
  return `${esc(r.numerator)} of ${esc(r.denominator)} ${noun} <span class="chip chip-info">${esc(r.value)}</span>`;
}

function scoreSection(score) {
  const head = `<h3 class="section-h">How Themis got this score <span class="chip chip-info" title="EDR-SCORING-01: shown for review; priority, SLA and notifications still use the old score">shadow</span></h3>`;
  if (score === undefined) return `<section>${head}<div class="empty"><b>Score unavailable</b>Governance did not answer, or the assessment is not wired on this node.</div></section>`;
  if (!score || !score.rollup) return `<section>${head}<div class="empty"><b>Not yet assessed</b>The assessment sweep has not reached this Finding yet.</div></section>`;
  const r = score.rollup.snapshot || {};
  const comps = asArray(score.components);
  const conds = new Set();
  comps.forEach((c) => {
    const s = c.snapshot || {};
    if ((r.at_maximum || []).includes(c.purl)) [...(s.conflict_conditions || []), ...(s.applicability_conditions || [])].forEach((x) => conds.add(x));
  });
  const unassessed = asArray(r.unassessed);
  return `<section>${head}
    <dl class="kv">
      <dt>Score</dt><dd>${r.state === "scored"
        ? `<b>${scoreNum(r.score)}</b> ${bandChip(r.band)} ${scoreStatusChip(r.score_status)} <span class="card-sub">highest Environmental score among ${asArray(r.contributors).length} contributing component${asArray(r.contributors).length === 1 ? "" : "s"}</span>`
        : `<span class="chip chip-info">${words(SCORE_STATE_WORDS, r.state)}</span> <span class="card-sub">no number, and never 0</span>`}</dd>
      ${r.score_status === "provisional" && conds.size ? `<dt>Why provisional</dt><dd>${[...conds].map((c) => words(SCORE_COND_WORDS, c)).join("; ")}</dd>` : ""}
      <dt>Scoring coverage</dt><dd>${coverageText(r.scoring_coverage, "open carrier components scored")}</dd>
      <dt>Assessment finality</dt><dd>${coverageText(r.assessment_finality, "scored components final")}</dd>
      ${unassessed.length ? `<dt>Not scored</dt><dd>${unassessed.map((u) => `<div><span class="mono">${esc(u.purl)}</span> <span class="card-sub">${words(SCORE_UNSCORED_WORDS, u.reason)}</span></div>`).join("")}</dd>` : ""}
    </dl>
    ${comps.map(componentScoreBlock).join("")}
    ${scoreHistory(score.history)}
  </section>`;
}

function componentScoreBlock(rev) {
  const s = rev.snapshot || {};
  const conds = [...(s.conflict_conditions || []), ...(s.applicability_conditions || [])];
  const sc = s.scores || null;
  const req = s.requirements || {};
  const reqCell = (k) => { const v = req[k] || {}; return `${esc(k.toUpperCase())}:${esc(v.value || "X")} <span class="card-sub">(${esc(v.level || "default")})</span>`; };
  const roles = {};
  asArray(s.identities).forEach((i) => { roles[i.identity_key] = i; });
  const cands = asArray(s.candidates);
  return `<details class="score-comp" style="margin:8px 0">
    <summary><span class="mono">${esc(rev.purl)}</span> ${sc ? `<b>${scoreNum(sc.environmental)}</b>` : ""} ${scoreStatusChip(s.score_status)}
      ${s.eligible === false ? `<span class="chip chip-info" title="rebuild-set component: shown, never in the roll-up">scope, not counted</span>` : ""}
      ${s.open === false ? `<span class="chip chip-good" title="cleared by a vendor fix: shown, not in the current roll-up">cleared, not counted</span>` : ""}
      <span class="card-sub">revision ${esc(rev.revision)} · ${esc(rev.cause)} · ${esc(fmtWhen(rev.recorded_at))}</span></summary>
    <dl class="kv">
      <dt>Outcome</dt><dd>${s.outcome ? esc(s.outcome) : `<span class="card-sub">no outcome</span>`}${s.deciding_class ? ` <span class="card-sub">deciding rank: ${words(SCORE_CLASS_WORDS, s.deciding_class)}</span>` : ""}${s.unscored_reason ? ` — ${words(SCORE_UNSCORED_WORDS, s.unscored_reason)}` : ""}</dd>
      ${conds.length ? `<dt>Conditions</dt><dd>${conds.map((c) => words(SCORE_COND_WORDS, c)).join("; ")}</dd>` : ""}
      ${(s.flags || []).length ? `<dt>Notes</dt><dd>${s.flags.map((f) => words(SCORE_FLAG_WORDS, f)).join("; ")}</dd>` : ""}
      ${sc ? `<dt>Scores</dt><dd>Base ${scoreNum(sc.base)} · Temporal ${scoreNum(sc.temporal)} · Environmental ${scoreNum(sc.environmental)}<div class="mono" style="font-size:.85em">${esc(s.assessment_vector || "")}</div></dd>` : ""}
      <dt>Temporal</dt><dd>${asArray(s.temporal).map((m) => `${esc(m.metric)}:${esc(m.used)} <span class="card-sub">(${esc(m.state.replace(/_/g, " "))}${m.proposed && m.used !== m.proposed ? `, ${esc(m.metric)}:${esc(m.proposed)} proposed, not counted` : ""})</span>`).join(" · ")}</dd>
      <dt>Requirements</dt><dd>${reqCell("cr")} · ${reqCell("ir")} · ${reqCell("ar")}</dd>
    </dl>
    ${cands.length ? `<div class="tbl-wrap"><table class="tbl"><thead><tr><th>Assessor</th><th>Rank</th><th>Rating</th><th>Applies?</th><th>Result</th><th title="the value this rating put into a provisional maximum">In maximum</th></tr></thead><tbody>
      ${cands.map((c) => {
        const role = roles[c.identity_key];
        return `<tr${c.disposition === "rejected" ? ` class="muted"` : ""}>
          <td>${esc(c.assessor || "unknown")}<div class="card-sub">${esc([c.publisher, c.feed].filter(Boolean).join(" via "))}</div></td>
          <td>${c.class ? words(SCORE_CLASS_WORDS, c.class) : "—"}</td>
          <td>${c.scores ? `<b>${scoreNum(c.scores.environmental)}</b> ` : ""}<span class="card-sub">CVSS ${esc(c.cvss_version || "?")}</span><div class="mono" style="font-size:.75em;word-break:break-all">${esc(c.vector || "")}</div>${c.validation_reason ? `<div class="card-sub">${esc(c.validation_reason)}</div>` : ""}</td>
          <td>${esc(c.applicability || "—")}${c.context_inherited ? ` <span class="card-sub" title="the publication states no context of its own; this is the document's product list">(document list)</span>` : ""}</td>
          <td>${words(SCORE_DISP_WORDS, c.disposition)}${c.reason ? ` <span class="card-sub">${words(SCORE_REASON_WORDS, c.reason)}${c.cannot_affect ? ` (${esc(c.cannot_affect)})` : ""}</span>` : ""}${role && role.representative && c.disposition === "reference" ? ` <span class="chip chip-info" title="technical anchor for one link; implies no authority">representative</span>` : ""}</td>
          <td>${typeof c.contribution === "number" ? scoreNum(c.contribution) : "—"}</td>
        </tr>`;
      }).join("")}
    </tbody></table></div>` : `<div class="empty">No source rating for this CVE.</div>`}
  </details>`;
}

function scoreHistory(hist) {
  const h = asArray(hist);
  if (h.length <= 1) return "";
  return `<details style="margin:8px 0"><summary class="card-sub">History (${h.length} revisions; older ones are kept unchanged)</summary>
    <div class="tbl-wrap"><table class="tbl"><thead><tr><th>When</th><th>Component</th><th>Revision</th><th>Why</th><th>Score</th></tr></thead><tbody>
    ${h.map((x) => `<tr><td>${esc(fmtWhen(x.recorded_at))}</td><td class="mono">${esc(x.purl)}</td><td>${esc(x.revision)}</td><td>${esc(x.cause)}</td><td>${scoreNum(x.score)} ${scoreStatusChip(x.score_status)}</td></tr>`).join("")}
    </tbody></table></div></details>`;
}

/* Source ratings of one CVE (EDR-SCORING-01 S5, 5.2): one row per assessment; the same
   assessment seen in several publications (for example the vendor's site and its NVD copy) is
   ONE row listing every place it was seen. */
function sourceRatingsRows(ratings) {
  const rs = asArray(ratings && ratings.ratings);
  if (!rs.length) return `<span class="card-sub">no source rating recorded</span>`;
  const groups = new Map();
  rs.forEach((r) => {
    const key = (r.identity && r.identity.key) || r.id;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(r);
  });
  return `<div class="tbl-wrap"><table class="tbl"><thead><tr><th>Assessor</th><th>Rating</th><th>Seen in</th><th>Status</th></tr></thead><tbody>
    ${[...groups.values()].map((g) => {
      const r = g[0];
      const v = r.validation || {};
      return `<tr>
        <td>${esc(r.assessor_key || r.assessor)}${r.nvd_type ? ` <span class="chip chip-info">${esc(r.nvd_type)}</span>` : ""}</td>
        <td>CVSS ${esc(r.cvss_version)} <span class="mono" style="font-size:.85em">${esc(r.vector)}</span>${typeof v.base_score === "number" ? ` <b>${scoreNum(v.base_score)}</b>` : ""}${v.result && v.result !== "valid" ? ` <span class="chip chip-warn">${esc(v.result.replace(/_/g, " "))}</span>` : ""}</td>
        <td>${g.map((x) => `<div>${esc([x.publisher || x.source, x.feed].filter(Boolean).join(" via "))}${x.effective_context ? ` <span class="card-sub">${esc(x.effective_context.length > 60 ? x.effective_context.slice(0, 60) + "…" : x.effective_context)}</span>` : ""}</div>`).join("")}</td>
        <td>${g.map((x) => `<div>${esc(x.status)}</div>`).join("")}</td>
      </tr>`;
    }).join("")}
  </tbody></table></div>`;
}

/* --- Admin: the dashboard's own sign-in --- */

async function viewAdmin() {
  setRail("admin");
  crumbs([{ label: "Overview", href: "#/" }, { label: "Admin" }]);
  loading("admin");

  const s = await loadAdminStatus();
  if (s && s.forbidden) {
    // A fact about the session, not a failure: the server said no, and said why.
    main.innerHTML = `<div class="card">
        <h2 class="card-title">Admin</h2>
        <p class="card-sub">This tab administers the dashboard itself and is restricted to
          <b>admin-scope</b> operators. Your session is signed in as
          <span class="mono">${esc(WHO)}</span> without that scope, so there is nothing here for you —
          and the routes behind it refuse the request, not just the page.</p>
      </div>`;
    return;
  }
  if (!s) {
    main.innerHTML = `<div class="err">The dashboard could not read its own admin status. Reload the page; if it persists, check the dashboard node's log.</div>`;
    return;
  }
  if (!s.auth_enabled) {
    // No auth DSN: there is no sign-in and therefore no password to change. Say so rather
    // than offering a form with nothing behind it.
    main.innerHTML = `
      <div class="card">
        <h2 class="card-title">Sign-in</h2>
        <p class="card-sub">Authentication is <b>disabled</b> on this dashboard, so there is no login and no
          password to change. Every visitor reaches the GUI directly and acts as
          <span class="mono">${esc(WHO)}</span>.</p>
        <p class="card-sub">To require sign-in, set <span class="mono">THEMIS_AUTH_DATABASE_DSN</span> on the
          dashboard node and restart it: operators then sign in with a username and password (or their own
          API key), and this tab gains the change-password form. Beyond a firewalled network, front the
          dashboard with a TLS-terminating proxy (EDR-GUI-01 D3).</p>
      </div>`;
    return;
  }

  main.innerHTML = `
    ${s.is_default_password ? `<div class="notice" id="pw-default-banner"><b>The default password is still in use.</b>
      This deployment's <span class="mono">admin</span> account holds the password it shipped with.
      Change it below.</div>` : ""}
    <div class="card">
      <h2 class="card-title">Change the dashboard password</h2>
      <p class="card-sub">This is the password for signing in to this GUI — the dashboard's own account,
        stored only as a bcrypt hash and owned by no node. Changing it signs out every other browser
        signed in as the same user; this one stays signed in. There are no complexity requirements.
        Operators who sign in with their own API key change nothing here — they rotate the key with
        <span class="mono">authadmin</span>.</p>
      <form class="form-grid" id="pw-form" autocomplete="off">
        <label>Current password
          <input type="password" id="pw-current" autocomplete="current-password" required></label>
        <label>New password
          <input type="password" id="pw-new" autocomplete="new-password" required></label>
        <label>Confirm new password
          <input type="password" id="pw-confirm" autocomplete="new-password" required></label>
        <div><button class="btn btn-primary" type="submit" id="pw-submit">Change password</button></div>
      </form>
      <div id="pw-outcome"></div>
    </div>`;

  const outcome = $("#pw-outcome");
  $("#pw-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const current = $("#pw-current").value;
    const next = $("#pw-new").value;
    const confirm = $("#pw-confirm").value;
    // The browser checks the obvious two so a typo costs no round trip; the SERVER checks
    // both again, because it is the only side that cannot be skipped.
    if (!next) { outcome.innerHTML = `<div class="err">The new password cannot be empty.</div>`; return; }
    if (next !== confirm) { outcome.innerHTML = `<div class="err">The new password and its confirmation differ.</div>`; return; }

    const btn = $("#pw-submit");
    btn.disabled = true;
    outcome.innerHTML = `<div class="loading"><span class="spin"></span>Changing the password…</div>`;
    try {
      const r = await postAdminPassword({ current, new: next, confirm });
      if (r.status !== 204) {
        outcome.innerHTML = `<div class="err">${esc(await problemDetail(r))}</div>`;
        return;
      }
      $("#pw-form").reset();
      outcome.innerHTML = `<div class="notice"><b>Password changed.</b> Any other browser signed in as this
        user has been signed out. Use the new password next time you sign in.</div>`;
      await refreshAdminChrome();
      const banner = $("#pw-default-banner");
      if (banner) banner.remove(); // the default-password warning is spent
    } catch (e) {
      outcome.innerHTML = `<div class="err">${esc(e.message)}</div>`;
    } finally {
      btn.disabled = false;
    }
  });
}

/* --- The in-browser scanner-report translators are GONE (EDR-INTAKE-01 D4).
   They lived here as EDR-GUI-01 D16: one pure translate function per tool, run in
   the browser, so the server never learned a vendor dialect. D4 reverses that for
   one reason — a dialect must be converted in exactly ONE place, and a copy in
   JavaScript is a second converter however pure it is (the 2026-09-10 case traced
   579 permanently-unclearable occurrences to an ad-hoc variant). The one converter
   now lives server-side behind `POST /api/v1/intake`
   (internal/evidence/adapters/report), which takes raw Trivy JSON, Cortex JSON and
   Cortex CSV as the request BODY. This page sends the file untouched and keeps its
   file-note UX by reading `detected_format` / `findings_total` / `findings_skipped`
   off the intake receipt instead of computing them.
   `translateTrivy` is frozen as a TEST ORACLE at
   internal/evidence/adapters/report/testdata/oracle/translate_trivy.js, which is
   what proves the Go converter reproduces it byte for byte. --- */

/* intakeContentType names the request ENCODING, which is all a content type is here:
   `text/csv` is decisive at the door (a body declared CSV is never tried as JSON), a
   .nessus/.xml file rides as XML (the door reads its root element), and everything else
   rides as JSON. It says nothing about what the document IS — that is
   `detected_kind` / `detected_format` on the receipt (EDR-INTAKE-01 D2/D5a). */
function intakeContentType(f) {
  const name = f && f.name ? f.name : "";
  if (/\.csv$/i.test(name)) return "text/csv";
  if (/\.(nessus|xml)$/i.test(name)) return "application/xml";
  return "application/json";
}

/* The intake refusal taxonomy (EDR-INTAKE-01 D11 + the 2026-10-12 amendment's last
   four), one plain line each. The reason itself is always shown verbatim — this table
   only says what it MEANS, so the page never turns a closed enum back into free text.

   It must cover EVERY reason the intake door can state. The AI-reason table above held
   six of fifteen and the other nine rendered as "no reason stated" (#116,
   DEF_GUI_AI_REASON_MAP_INCOMPLETE); keep this one in step with
   internal/evidence/domain/intake.go's AllRejectReasons and the RejectReason enum in
   api/evidence.openapi.yaml, which grow in the same change. */
const INTAKE_REASONS = {
  unknown_release: "the release id, or the product/project/version triple, does not resolve",
  no_inventory_for_release: "no SBOM is filed for this release — upload the SBOM first, or allow it without one",
  unrecognised_format: "the document's dialect could not be identified; nothing was filed",
  declared_format_mismatch: "the declared kind/format contradicts the body, or is not a valid combination",
  malformed_body: "not well-formed JSON, unparseable CSV, or invalid UTF-8",
  source_invalid: "the dialect was recognised but the input failed its rules — the detail names the element or row",
  schema_invalid: "the converted document failed its contract, so it was refused instead of filed unreadable",
  empty_report: "zero findings, an empty array, or an SBOM with no components",
  observed_at_underivable: "no observation time could be derived and none was supplied — intake never stamps “now”",
  observed_at_invalid: "an observation time was supplied but is unparseable or implausible",
  conversion_failed: "the dialect was valid but no finding survived translation",
  checksum_mismatch: "the expected checksum does not match the submitted bytes",
  duplicate_other_release: "these exact bytes are already filed against a different release — a new build is a new release",
  payload_too_large: "the body is over this node's intake size bound",
  too_many_records: "more findings or CSV rows than this node's record bound",
  unauthorized: "the API key is missing, invalid, or not permitted to write here",
  // The 2026-10-12 amendment's four (B2/B4/B5). Vocabulary for now — nothing produces
  // them yet, and a reason this page learns only when it first fires is #116 again.
  create_release_conflict: "release_id and create_release were both supplied — they are mutually exclusive",
  incomplete_release_triple: "create_release needs the whole product/project/version triple",
  ambiguous_name: "the name matches more than one registered item — ambiguous, not unregistered",
  build_id_invalid: "build_id is invalid UTF-8, or over 256 code points",
  metadata_invalid: "metadata must be one JSON object of string values, within its size limits",
};

/* --- SBOM manager (VM feedback #8 — the tab that will grow) --- */

async function viewSBOM() {
  setRail("sbom");
  crumbs([{ label: "Overview", href: "#/" }, { label: "SBOM manager" }]);
  loading("SBOM manager");
  let products = [];
  try { products = asArray(await apiGET("registry", "/products")); }
  catch (e) { main.innerHTML = e instanceof NodeDown ? nodeDownCard(e) : `<div class="err">${esc(e.message)}</div>`; return; }

  main.innerHTML = `
    <div class="card">
      <h2 class="card-title">Upload evidence</h2>
      <p class="card-sub">An SBOM (CycloneDX / SPDX), a VEX, or a scanner report, filed against a release.
        A build that is not registered yet is the normal case for a fresh SBOM — pick “＋ New…” and the
        release (and, if needed, its product/project) is registered on upload, the same
        Product→Project→Release chain scripts/gf-upload-sbom.sh drives. SBOMs and scanner reports go
        through the one <b>intake door</b>, which detects the format itself and converts vendor dialects
        server-side (EDR-INTAKE-01): raw <b>Trivy JSON</b>, <b>Grype JSON</b>, <b>Cortex JSON</b>, <b>Cortex CSV</b> and <b>Nessus CSV</b> upload
        as they came out of the tool — no jq recipe, no in-browser translation. A <b>Nessus .nessus</b> export is
        filed as the release's <b>SBOM</b> (its installed-package list); the Nessus CSV of the same scan is its
        scan report, and needs the scan date below, because the CSV does not carry one. A report needs its
        release's SBOM filed first, and is refused by name if it is missing. Byte-identical re-uploads to
        the same release dedup to the same evidence id, and the same bytes pointed at a different release
        are refused — a new build needs its own document.</p>
      <div class="form-grid">
        <label>Product
          <select id="sb-product"><option value="">— pick a product —</option>
            ${products.map((p) => `<option value="${esc(p.id)}">${esc(p.name)}</option>`).join("")}
            <option value="__new__">＋ New product…</option></select>
          <input type="text" id="sb-product-new" placeholder="new product name" style="display:none"></label>
        <label>Project
          <select id="sb-project" disabled><option value="">—</option></select>
          <input type="text" id="sb-project-new" placeholder="new project name" style="display:none"></label>
        <label>Release
          <select id="sb-release" disabled><option value="">—</option></select>
          <input type="text" id="sb-release-new" placeholder="version, e.g. 20.1.0.1-110" style="display:none"></label>
        <label>Kind
          <select id="sb-kind"><option value="sbom">SBOM or scanner report</option><option value="vex">VEX</option></select></label>
        <label>Document
          <input type="file" id="sb-file" accept=".json,.csv,.nessus,.xml,application/json,text/csv,application/xml">
          <span class="file-note" id="sb-detect">Pick a .json, .csv or .nessus file — the intake door identifies it (CycloneDX · SPDX · Nessus · Trivy · Grype · Cortex · already-curated).</span></label>
        <label id="sb-observed-wrap" style="display:none">Scan date
          <input type="date" id="sb-observed">
          <span class="file-note">When the scan ran. A CSV export does not say, and Themis never stamps “now” — a Nessus CSV is refused without it.</span></label>
        <div><button class="btn btn-primary" id="sb-upload" disabled>Upload</button></div>
      </div>
      <div id="sb-outcome"></div>
    </div>
    <div class="card">
      <h2 class="card-title">Evidence on the selected release</h2>
      <div id="sb-list"><div class="empty">Pick a release to list its evidence.</div></div>
    </div>`;

  const sel = { product: $("#sb-product"), project: $("#sb-project"), release: $("#sb-release") };
  const inp = { product: $("#sb-product-new"), project: $("#sb-project-new"), release: $("#sb-release-new") };
  const fileInput = $("#sb-file"), detect = $("#sb-detect"), uploadBtn = $("#sb-upload");
  const observedWrap = $("#sb-observed-wrap"), observedInput = $("#sb-observed");
  const outcome = $("#sb-outcome");
  // The picked File is kept as-is and sent as the request body: the door wants the
  // artifact, not a transcription of it (EDR-INTAKE-01 D1/D2).
  let file = null;
  let loadedProjects = [], loadedReleases = []; // for reuse-not-duplicate guards on "＋ New"

  const NEW = "__new__";
  const showNew = (input, show) => { input.style.display = show ? "" : "none"; if (!show) input.value = ""; };
  const onlyNew = (select, label) => { select.innerHTML = `<option value="${NEW}" selected>＋ New ${label}…</option>`; select.disabled = false; };

  // Upload needs a release: an existing one, or a fully-named new chain (a "＋ New" pick
  // upstream forces "＋ New" downstream — a product that does not exist has no projects).
  const gate = () => {
    const relOK = sel.release.value && (sel.release.value !== NEW || (
      inp.release.value.trim() &&
      (sel.project.value !== NEW || inp.project.value.trim()) &&
      (sel.product.value !== NEW || inp.product.value.trim())));
    uploadBtn.disabled = !(relOK && file);
  };
  for (const input of Object.values(inp)) input.addEventListener("input", gate);

  sel.product.addEventListener("change", async () => {
    const isNew = sel.product.value === NEW;
    showNew(inp.product, isNew);
    loadedProjects = []; loadedReleases = [];
    if (isNew) { onlyNew(sel.project, "project"); onlyNew(sel.release, "release"); showNew(inp.project, true); showNew(inp.release, true); refreshEvidence(""); gate(); return; }
    sel.project.innerHTML = `<option value="">—</option>`; sel.project.disabled = true;
    sel.release.innerHTML = `<option value="">—</option>`; sel.release.disabled = true;
    showNew(inp.project, false); showNew(inp.release, false); refreshEvidence(""); gate();
    if (!sel.product.value) return;
    loadedProjects = asArray(await apiGET("registry", `/products/${encodeURIComponent(sel.product.value)}/projects`));
    sel.project.innerHTML = `<option value="">— pick a project —</option>` +
      loadedProjects.map((j) => `<option value="${esc(j.id)}">${esc(j.name)}</option>`).join("") +
      `<option value="${NEW}">＋ New project…</option>`;
    sel.project.disabled = false;
  });

  sel.project.addEventListener("change", async () => {
    const isNew = sel.project.value === NEW;
    showNew(inp.project, isNew);
    loadedReleases = [];
    if (isNew) { onlyNew(sel.release, "release"); showNew(inp.release, true); refreshEvidence(""); gate(); return; }
    sel.release.innerHTML = `<option value="">—</option>`; sel.release.disabled = true;
    showNew(inp.release, false); refreshEvidence(""); gate();
    if (!sel.project.value) return;
    loadedReleases = asArray(await apiGET("registry", `/projects/${encodeURIComponent(sel.project.value)}/releases`));
    sel.release.innerHTML = `<option value="">— pick a release —</option>` +
      loadedReleases.map((r) => `<option value="${esc(r.id)}">v${esc(r.version)}</option>`).join("") +
      `<option value="${NEW}">＋ New release…</option>`;
    sel.release.disabled = false;
  });

  sel.release.addEventListener("change", () => {
    const isNew = sel.release.value === NEW;
    showNew(inp.release, isNew);
    gate();
    if (isNew) { $("#sb-list").innerHTML = `<div class="empty"><b>A new release starts empty</b>Upload its first document above — it is registered on upload.</div>`; return; }
    refreshEvidence(sel.release.value);
  });

  // Picking a file says what WILL be sent; what it turned out to be is the receipt's to
  // say (`detected_kind` / `detected_format`), and this page does not guess ahead of it.
  // Identification is the door's single closed table (D5a) — a second copy of it here is
  // how the browser came to own a converter in the first place.
  fileInput.addEventListener("change", () => {
    file = fileInput.files[0] || null;
    outcome.innerHTML = "";
    detect.textContent = file
      ? `${file.name} · ${(file.size / 1024).toFixed(0)} KB · sent as ${intakeContentType(file)} — the door identifies it`
      : "Pick a .json, .csv or .nessus file — the intake door identifies it (CycloneDX · SPDX · Nessus · Trivy · Grype · Cortex · already-curated).";
    // The scan date is asked for a CSV only: every other format carries its own time.
    const csv = !!file && /\.csv$/i.test(file.name);
    observedWrap.style.display = csv ? "" : "none";
    if (!csv) observedInput.value = "";
    gate();
  });

  // regCreate registers one Registry entity and returns its id; a refusal surfaces verbatim.
  async function regCreate(path, body, what) {
    const r = await apiPOST("registry", path, body);
    if (r.status !== 201 && r.status !== 200) throw new Error(`cannot register ${what}: ${await problemDetail(r)}`);
    const j = await r.json();
    if (!j.id) throw new Error(`cannot register ${what}: the Registry returned no id`);
    return j.id;
  }

  // solidify turns a just-registered entity into a normal dropdown entry, selected — so a
  // follow-up upload (a scan against the build just filed) needs no re-typing.
  function solidify(select, input, id, label) {
    const opt = document.createElement("option");
    opt.value = id; opt.textContent = label;
    select.insertBefore(opt, select.querySelector(`option[value="${NEW}"]`));
    select.value = id;
    showNew(input, false);
  }

  // resolveRelease returns the release id to file against, registering the "＋ New" chain
  // first (product → project → release — the same order scripts/gf-upload-sbom.sh drives).
  // Typing a name that already exists in the dropdown is refused: reuse is a pick, never a
  // duplicate registration.
  async function resolveRelease() {
    if (sel.release.value !== NEW) return sel.release.value;
    let productId = sel.product.value;
    if (productId === NEW) {
      const name = inp.product.value.trim();
      const dup = products.find((p) => p.name.toLowerCase() === name.toLowerCase());
      if (dup) throw new Error(`A product named “${name}” already exists — pick it from the list instead.`);
      productId = await regCreate("/products", { name }, "product");
      products.push({ id: productId, name });
      solidify(sel.product, inp.product, productId, name);
    }
    let projectId = sel.project.value;
    if (projectId === NEW) {
      const name = inp.project.value.trim();
      const dup = loadedProjects.find((j) => j.name.toLowerCase() === name.toLowerCase());
      if (dup) throw new Error(`A project named “${name}” already exists here — pick it from the list instead.`);
      projectId = await regCreate("/projects", { product_id: productId, name }, "project");
      loadedProjects.push({ id: projectId, name });
      solidify(sel.project, inp.project, projectId, name);
    }
    const version = inp.release.value.trim();
    const dup = loadedReleases.find((r) => r.version === version);
    if (dup) throw new Error(`Release v${version} already exists — pick it from the list instead.`);
    const releaseId = await regCreate("/releases", { project_id: projectId, version }, "release");
    loadedReleases.push({ id: releaseId, version });
    solidify(sel.release, inp.release, releaseId, `v${version}`);
    toast(`Registered v${version} — new release id ${releaseId.slice(0, 8)}…`);
    return releaseId;
  }

  uploadBtn.addEventListener("click", async () => {
    uploadBtn.disabled = true; uploadBtn.innerHTML = `<span class="spin"></span> Uploading…`;
    outcome.innerHTML = "";
    try {
      const releaseId = await resolveRelease();
      // A VEX still goes through `POST /evidence`: intake's identification table (D5a)
      // names SBOMs and vulnerability reports, and a door that cannot identify a
      // document must refuse it rather than guess. One road each, both honest.
      if ($("#sb-kind").value === "vex") await uploadVEX(releaseId);
      else await uploadIntake(releaseId);
      refreshEvidence(sel.release.value);
    } catch (e) { toast(e.message); }
    uploadBtn.disabled = false; uploadBtn.textContent = "Upload";
  });

  // uploadIntake sends the file through the ONE intake door (EDR-INTAKE-01 D1): the body
  // is the artifact, unwrapped, and the metadata rides the query string — which is what
  // lets a 60 MB SBOM and a Cortex CSV take the same road with only a content type
  // between them. It goes through the dashboard's own proxy (EDR-GUI-01 D1/D4), so the
  // browser never talks to Evidence directly and never holds a node key.
  async function uploadIntake(releaseId) {
    // A picked scan date is the caller's assertion about WHICH observation this is (D3),
    // sent as midnight UTC of that day; nothing picked sends nothing.
    let query = `release_id=${encodeURIComponent(releaseId)}`;
    if (observedInput.value) query += `&observed_at=${encodeURIComponent(`${observedInput.value}T00:00:00Z`)}`;
    const r = await fetch(`/api/evidence/intake?${query}`, {
      method: "POST",
      headers: { Accept: "application/json", "Content-Type": intakeContentType(file) },
      body: file,
    });
    if (r.status === 401) { sessionGone(); return; }
    if (r.status === 502) { toast("Evidence node unreachable."); return; }
    const receipt = await r.json().catch(() => ({}));
    if (r.ok) return showReceipt(r.status, receipt);
    // 503 carries no receipt at all — the backlog is full, nothing was filed, and the
    // whole request is safe to retry verbatim.
    if (r.status === 503) {
      renderOutcome("err", "Intake is saturated", "", "Nothing was filed and no receipt was created — retry this upload in a moment.");
      toast("Intake busy — nothing was filed; retry shortly.");
      return;
    }
    showRefusal(r.status, receipt);
  }

  // uploadVEX is the unchanged `POST /evidence` road, JSON envelope and all.
  async function uploadVEX(releaseId) {
    const text = await file.text();
    const r = await fetch("/api/evidence/evidence", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ kind: "vex", subject_release_id: releaseId, document: text }),
    });
    if (r.status === 401) { sessionGone(); return; }
    if (r.status === 502) { toast("Evidence node unreachable."); return; }
    const j = await r.json().catch(() => ({}));
    if (r.status === 201) {
      renderOutcome("ok", "VEX filed", "", `evidence <span class="mono">${esc(j.id || "")}</span> — Knowledge overlays it on the cards it covers; it never deletes a finding.`);
      toast("VEX filed — the overlay reaches Governance as a proposal, not a suppression.");
      return;
    }
    if (r.status === 200 && j.created === false) {
      renderOutcome("ok", "Already filed against this release", "", "Byte-identical content dedups to the same evidence id.");
      return;
    }
    renderOutcome("err", `Refused (${r.status})`, "", esc(j.detail || j.title || "no detail given"));
    toast(`VEX refused — ${r.status}.`);
  }

  // showReceipt keeps the file-note UX the in-browser translators used to provide, now
  // read off the receipt rather than computed here: `detected_format` and, per kind,
  // `components` or `findings_total` / `findings_skipped`. The counts are always shown as
  // a PAIR — "427 of 427" and "427 of 500" must not look alike.
  function showReceipt(status, rec) {
    if (rec.status === "accepted" || rec.status === "validating" || rec.status === "converting" || rec.status === "registering") {
      // D9's slow path: over the inline budget the work continues server-side and the
      // receipt is the thing to come back to. The form comes back to it for you.
      renderOutcome("note", "Accepted — still working", "", `Larger than the inline budget, so intake answered ${status} and is finishing server-side. Receipt <span class="mono">${esc(rec.intake_id || "?")}</span>; following it…`);
      toast("Accepted — intake is still working; following the receipt.");
      return followReceipt(rec);
    }
    if (rec.status === "rejected" || rec.status === "failed") return showRefusal(status, rec);
    // A converted SBOM (a .nessus package list) also says what it left out — "1249 of
    // 1249" and "1249 of 1291" must not look alike either.
    const counts = rec.detected_kind === "sbom"
      ? `${rec.components ?? "?"} components${rec.components_unmanaged ? ` (${rec.components_unmanaged} hand-installed)` : ""}${rec.components_skipped ? `, ${rec.components_skipped} packages skipped (no identity)` : ""}`
      : `${rec.findings_total ?? "?"} findings considered, ${rec.findings_skipped ?? 0} skipped`;
    const parts = [
      `${esc(rec.detected_kind || "?")} / <b>${esc(rec.detected_format || "?")}</b>`,
      esc(counts),
      rec.converted_by ? `converted by ${esc(rec.converted_by)}` : "",
      rec.observed_at ? `observed ${esc(rec.observed_at)}` : "",
      `evidence <span class="mono">${esc((rec.evidence_id || "").slice(0, 16))}</span>`,
    ].filter(Boolean);
    const dedup = rec.created === false;
    renderOutcome("ok", dedup ? "Already filed — same bytes, same evidence id" : "Filed", "", parts.join(" · "));
    toast(dedup
      ? "Already registered against this release — byte-identical content dedups."
      : "Filed — correlation runs in the background; check the release posture shortly.");
  }

  // followReceipt polls the receipt to its terminal state. Leaving the operator with an
  // intake id and no outcome is what a status endpoint exists to prevent.
  async function followReceipt(rec) {
    const wait = Math.max(1, rec.retry_after_seconds || 2) * 1000;
    for (let i = 0; i < 60; i++) {
      await new Promise((done) => setTimeout(done, wait));
      let next = null;
      try { next = await apiGET("evidence", `/intake/${encodeURIComponent(rec.intake_id)}`); }
      catch { return; } // the node went away mid-poll; the receipt is still readable later
      if (!next) return;
      if (next.status === "filed") return showReceipt(200, next);
      if (next.status === "rejected" || next.status === "failed") return showRefusal(422, next);
    }
    if (outcome.isConnected) toast(`Still working — read the receipt at /api/v1/intake/${rec.intake_id}.`);
  }

  // showRefusal renders the refusal as TWO fields. The reason is a closed-enum value a
  // consumer SWITCHES ON; the detail is prose a consumer DISPLAYS (EDR-INTAKE-01 D11).
  // They are never concatenated: Governance flattened exactly this pair into
  // "<reason>: <detail>", which turned a closed enum into free text and made every table
  // lookup miss — a safety refusal rendered as "no reason given" (fixed 2026-09-22).
  function showRefusal(status, body) {
    const reason = body.reason || "";
    const detail = body.detail || body.title || `status ${status}`;
    // No reason at all means the outcome is a statement about Themis, not about the
    // document (a 500, or a receipt that `failed`) — there is nothing to switch on.
    renderOutcome("err", reason ? "Intake refused" : "Intake could not be carried out", reason, esc(detail));
    toast(reason ? `Refused: ${reason} — see the form for the detail.` : `Intake failed (${status}).`);
  }

  // renderOutcome's `detail` is HTML — every caller escapes what came off the wire. The
  // reason is escaped here because it is always a bare enum value. Two states only: a
  // refusal is loud, everything else is a note.
  //
  // The reason is shown VERBATIM and its meaning beside it, never instead of it: the
  // enum value is what an operator quotes and what the API documents, and a page that
  // showed only prose would be free text again (D11).
  function renderOutcome(cls, title, reason, detail) {
    if (!outcome.isConnected) return; // the tab was left while a receipt was being followed
    const meaning = reason ? (INTAKE_REASONS[reason] || "a reason this page does not recognise — it is shown verbatim above") : "";
    outcome.innerHTML = `<div class="${cls === "err" ? "err" : "card-sub"}" style="margin-top:10px">
      <b>${esc(title)}</b>
      ${reason ? `<div>Reason <code class="mono">${esc(reason)}</code> <span class="muted">— ${esc(meaning)}</span></div>` : ""}
      <div>${detail}</div></div>`;
  }

  async function refreshEvidence(releaseId) {
    const host = $("#sb-list");
    if (!releaseId) { host.innerHTML = `<div class="empty">Pick a release to list its evidence.</div>`; return; }
    host.innerHTML = `<div class="loading"><span class="spin"></span></div>`;
    // Which release this list is about, said plainly (owner ask 2026-10-21): the names come from
    // the pickers above, the id from the Registry.
    const label = (s) => (s.selectedOptions && s.selectedOptions[0] ? s.selectedOptions[0].text : "");
    const where = `<p class="card-sub" style="margin:0 0 8px"><b>${esc(label(sel.product))}</b> <span class="muted">/</span> ${esc(label(sel.project))} <span class="muted">/</span> release ${esc(label(sel.release))} <span class="mono muted">(${esc(releaseId)})</span></p>`;
    try {
      const ev = asArray(await apiGET("evidence", `/evidence?release=${encodeURIComponent(releaseId)}`));
      host.innerHTML = where + (ev.length ? `<div class="tbl-wrap"><table class="tbl">
        <thead><tr><th>Kind</th><th>Source</th><th>Evidence id</th><th>Fingerprint</th><th>Filed</th></tr></thead>
        <tbody>${ev.map((e) => `<tr><td>${esc(e.kind)}</td>
          <td>${e.provenance_source ? `<span class="chip chip-accent" title="who produced the document (D14) — labeling only, never authority">${esc(e.provenance_source)}</span>` : "—"}</td>
          <td><span class="mono">${esc(e.id)}</span></td>
          <td><span class="mono">${esc((e.fingerprint || "").slice(0, 16))}…</span></td>
          <td title="${esc(e.filed_at || "")}">${esc(timeAgo(e.filed_at))}</td></tr>`).join("")}</tbody></table></div>
        <p class="card-sub" style="margin-top:10px"><a href="#/release/${esc(releaseId)}">Open this release's posture →</a></p>`
        : `<div class="empty"><b>No evidence filed yet</b>Upload the first SBOM above.</div>`);
    } catch (e) { host.innerHTML = where + `<div class="err">${esc(e.message)}</div>`; }
  }
}

/* ---------- drawer: one Finding ---------- */

let drawerDirty = false; // a decision happened — the posture behind is stale
let highlightPid = null; // a proposal that just arrived — emphasized once on the next render

/* GUI-1, decided D1: the explanation AUTO-RUNS when the drawer opens. The three mitigations
   that make auto-run affordable: a SESSION CACHE (reopening the same drawer costs nothing —
   in-memory only, gone on refresh), a NON-BLOCKING load (the drawer renders its evidence first
   and never waits on the AI), and ENABLED-ONLY rendering (a disabled or unreachable AI plane
   leaves no dead placeholder — the section simply stays hidden). */
const explainCache = new Map(); // finding_id → rendered HTML (200s only)
const explainInflight = new Map(); // finding_id → pending request, so a reload never double-spends

function explainRequest(fid) {
  let p = explainInflight.get(fid);
  if (p) return p;
  p = (async () => {
    const r = await apiPOST("intelligence", "/capabilities/explain_vulnerability/invoke",
      { subject: { type: "finding", ids: [fid] } });
    if (r.status === 200) {
      const j = await r.json();
      const html = `<div class="plan-head">${aiProvenance(j)}</div>
        <div class="plan-text">${aiProse(j.information || "")}</div>`;
      explainCache.set(fid, html);
      return html;
    }
    if (r.status === 204) {
      const reason = r.headers.get("X-Themis-AI-Reason");
      if (reason === "disabled" || reason === "unreachable") return null; // enabled-only
      return aiOutcomeFrom(r); // insufficient / budget / grounding — worth showing
    }
    if (r.status === 404) return null; // an older node without the capability — no placeholder
    return `<div class="err">explain returned ${r.status}: ${esc(await problemDetail(r))}</div>`;
  })();
  explainInflight.set(fid, p);
  p.catch(() => {}).then(() => explainInflight.delete(fid));
  return p;
}

async function loadExplain(fid, body) {
  const sec = $("#explain-sec", body), out = $("#explain-out", body);
  if (!sec || !fid) return;
  const show = (html) => { sec.hidden = false; out.innerHTML = html; };
  const cached = explainCache.get(fid);
  if (cached) return show(cached);
  show(`<div class="empty"><b>Explaining…</b>Local model — may take a minute; the drawer stays usable and the answer fills in here.</div>`);
  let html = null;
  try { html = await explainRequest(fid); } catch { /* NodeDown → no dead placeholder */ }
  if (!sec.isConnected) return; // the drawer re-rendered while we waited; the next render re-asks the cache
  if (html === null) { sec.hidden = true; out.innerHTML = ""; return; }
  show(html);
}

function closeDrawer() {
  $("#drawer").hidden = true; $("#drawer-scrim").hidden = true;
  if (drawerDirty) { drawerDirty = false; route(); }
}
$("#drawer-close").addEventListener("click", closeDrawer);
$("#drawer-scrim").addEventListener("click", closeDrawer);
document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeDrawer(); });

async function openDrawer(entry) {
  const d = $("#drawer"), body = $("#drawer-body");
  $("#drawer-title").innerHTML = `<span class="mono">${esc(entry.cve)}</span> ${bandChip(entry.band)} ${stanceChip(entry.stance, entry.has_position)}`;
  body.innerHTML = `<div class="loading"><span class="spin"></span>Loading assessment…</div>`;
  d.hidden = false; $("#drawer-scrim").hidden = false;

  let assessment = null, similar = null;
  try { assessment = await apiGET("governance", `/findings/${encodeURIComponent(entry.finding_id)}/assessment`); } catch { /* rendered below */ }
  try { similar = await apiGET("intelligence", `/findings/${encodeURIComponent(entry.finding_id)}/similar?k=5`); } catch { /* node optional */ }
  let score;
  try { score = await apiGET("governance", `/findings/${encodeURIComponent(entry.finding_id)}/score`); } catch { score = undefined; }

  const k = assessment ? (assessment.knowledge || {}) : {};
  const f = assessment ? (assessment.finding || {}) : {};
  const ranges = (k.affected_ranges || []);
  const shownRanges = ranges.slice(0, 6);
  const proposals = (f.proposals || []);
  const precedents = similar ? (similar.precedents || []) : null;

  body.innerHTML = `
    <section>
      <h3 class="section-h">What Knowledge knows</h3>
      ${assessment && k.summary ? `<p class="cve-summary">${esc(k.summary)}${k.summary_source ? ` <span class="chip chip-info" title="which source's words these are">${esc(k.summary_source)}</span>` : ""}</p>` : ""}
      ${assessment ? `<dl class="kv">
        <dt>Severity</dt><dd>${esc(k.severity || "unknown")}${k.cvss_score ? ` · CVSS ${esc(k.cvss_score)}` : ""}</dd>
        <dt>Exploit signals</dt><dd>
          ${k.kev ? `<span class="chip chip-crit"><i></i>KEV</span> ` : ""}
          ${k.exploit_public ? `<span class="chip chip-serious"><i></i>public exploit</span> ` : ""}
          ${typeof k.epss === "number" ? `<span class="chip">EPSS ${(k.epss * 100).toFixed(1)}%</span>` : ""}
          ${!k.kev && !k.exploit_public && typeof k.epss !== "number" ? "none recorded" : ""}</dd>
        <dt>Affected ranges</dt><dd>${shownRanges.length ? shownRanges.map((r) => `<span class="mono">${esc(r)}</span>`).join(" ") : "none recorded"}${ranges.length > shownRanges.length ? ` <span class="chip chip-info">+${ranges.length - shownRanges.length} more (not shown)</span>` : ""}</dd>
        <dt>Fixes (attributed)</dt><dd>${(k.fixes || []).length ? k.fixes.map((x) => `<span class="mono">${esc(x.package ? x.package + " → " : "")}${esc(x.version)}</span>`).join(" ") : "none for these components"}</dd>
      </dl>` : `<div class="err">Assessment unavailable — Governance (or its Knowledge read) did not answer.</div>`}
    </section>

    <section id="explain-sec" hidden>
      <h3 class="section-h">What it means here <span class="chip chip-accent" title="Information (T7): ephemeral, never stored. The summary above is evidence; this is the AI's overlay on it — what the flaw means for THESE components">AI</span> ${LOCAL_ONLY_CHIP}</h3>
      <div id="explain-out"></div>
    </section>

    ${scoreSection(score)}

    ${attributionSection(assessment)}

    <section>
      <h3 class="section-h">Matched components</h3>
      ${(() => {
        /* Per-occurrence verdicts (EDR-VERDICT-01 D9): open copies first, each with the fix
           for its OWN world; cleared copies below in a quiet section with their stated reason —
           "checked and fine" is a visible row, never silence. One finding can honestly hold
           both: the measured case is a patched rpm's .egg-info shadow (cleared) beside a
           pip-installed copy below the upstream fix (open). */
        const comps = f.components || entry.components || [];
        if (!comps.length) return `<div class="empty">none recorded</div>`;
        // LIVE assessment fixes first, the stamped posture value only as a fallback.
        // `findings.selected_fixes` is materialized by whatever rule was current when the
        // enrichment event arrived and is never re-derived, so a corrected rule does not reach
        // it: measured 2026-09-22, this line advertised an el9 and an el10 build for an el8
        // install while the panel above — computed live — correctly said none. An empty live
        // list is a real answer and must win; an ABSENT one (no assessment loaded) falls back.
        const fixes = (k && k.fixes) || entry.fixes || [];
        const row = (c) =>
          `<div style="margin:3px 0"><span class="mono">${esc(c.purl || c.name)}</span>${claimNote(c.claim_class)}${verdictChip(c)}${c.source ? ` <span class="chip chip-info" title="source package a fix ships under">src: ${esc(c.source)}</span>` : ""}${c.detection_origin && c.detection_origin !== "discovery" ? ` <span class="chip chip-accent" title="which engine produced this match (KN-SCAN-2) — provenance only, never authority; unmarked components came from feed discovery">found by ${esc(c.detection_origin)}</span>` : ""}${occurrenceFixAdvice(c, fixes)}${c.verdict_reason ? `<div class="muted" style="margin:1px 0 0 12px;font-size:.85em" title="${verdictCleared(c) ? "the clearance's stated premise, verbatim from Knowledge" : "why this copy is still open — what Knowledge compared it against, verbatim (EDR-VERDICT-01 D10); a row that predates D10 says nothing until the catch-up sweep reaches it"}">${esc(c.verdict_reason)}</div>` : ""}</div>`;
        const open = comps.filter((c) => !verdictCleared(c));
        const cleared = comps.filter(verdictCleared);
        return open.map(row).join("")
          + (open.length === 0 ? `<div class="empty"><b>Every copy is cleared</b>Nothing on this finding is live — the rows below say why each copy needs no action.</div>` : "")
          + (cleared.length ? `<div class="muted" style="margin:8px 0 2px;font-size:.8em;letter-spacing:.04em;text-transform:uppercase" title="the machine's 'handled' — the installed files provably carry the vendor's fix; a human decision is a Position, shown above, and the two never mix">Cleared — no action needed</div>` + cleared.map(row).join("") : "");
      })()}
    </section>

    <section>
      <h3 class="section-h">Similar past decisions <span class="chip chip-accent" title="semantic precedent — retrieved, no model runs">no AI</span></h3>
      <div id="precedents">
        ${precedents === null ? `<div class="empty"><b>Precedent unavailable</b>The Intelligence node is not running, or has no retrieval plane (no store DSN).</div>`
          : precedents.length === 0 ? `<div class="empty"><b>No precedent found</b>Nothing decided so far resembles this Finding — the ordinary answer on a young deployment.</div>`
          : precedents.map((p) => `<div class="prec">
              <div class="prec-top"><span class="mono">${esc(p.source_cve || "same CVE")}</span>
                ${stanceChip(p.stance, true)}
                <span class="chip chip-info">release ${esc((p.release_id || "").slice(0, 8))}</span>
                <span class="prec-score"><span class="prec-score-bar"><i style="width:${Math.round((p.score || 0) * 100)}%"></i></span>${p.score ? (p.score).toFixed(2) : "exact"}</span></div>
              ${p.rationale ? `<div class="prec-rationale">${esc(p.rationale)}</div>` : ""}
            </div>`).join("")}
      </div>
      <p class="card-sub" style="margin-top:8px">Contradictory stances here are information, not an error — it is exactly when the AI declines and a human should look.</p>
    </section>

    <section>
      <h3 class="section-h">Decide</h3>
      ${f.current_position ? `<p class="card-sub" style="margin:0 0 10px">Current position:
        ${stanceChip(f.current_position.stance, true)} <span class="chip chip-info">v${esc(f.current_position.version ?? "?")}</span>
        ${scopeChips(f.current_position)}
        — a new accepted proposal appends the next immutable version; nothing is ever overwritten.</p>` : ""}
      ${f.disposition_stale ? `<p class="attr-note"><b>Re-surfaced ${esc(fmtWhen(f.disposition_stale.since))}:</b> ${esc(f.disposition_stale.reason)}. The decision still stands; it is back in the queue because its premise moved or its review date passed. Accepting a new proposal clears this.</p>` : ""}
      <div class="form-grid">
        <label>Stance
          <select id="dc-stance">
            <option value="affected">affected — it applies here</option>
            <option value="not_affected">not_affected — suppresses (with the premise recorded)</option>
            <option value="mitigated">mitigated — compensating control in place</option>
            <option value="accepted_risk">accepted_risk — suppresses until review</option>
            <option value="under_investigation">under_investigation</option>
            <option value="deferred">deferred</option>
          </select></label>
        <label>Rationale — why, in your words (this becomes the audit record)
          <textarea id="dc-rationale" rows="2" placeholder="e.g. vulnerable function unreachable; loader is SafeLoader throughout"></textarea></label>
        <label>Scope — how wide the subject of this decision is (EDR-SYNC-01)
          <select id="dc-scope">
            <option value="release">this release only</option>
            <option value="project">every release of this project</option>
            <option value="product">every project and release of this product</option>
          </select></label>
        <div id="dc-scope-preview" class="card-sub" style="margin:-4px 0 0"></div>
        <label id="dc-review-wrap" hidden>Review by — when this suppression should resurface (optional; empty means no date was agreed)
          <input type="date" id="dc-review"></label>
        <div id="dc-terms-wrap" hidden>
          <label>Owner — who is accountable for this risk (required for accepted_risk; often not you)
            <input type="text" id="dc-owner" placeholder="e.g. jane.doe@example.com"></label>
          <label>Treatment
            <select id="dc-treatment"><option value="">not stated</option><option value="accept">accept — carry it as is</option>
              <option value="transfer">transfer — someone else carries it</option><option value="avoid">avoid — remove the exposure</option>
              <option value="mitigate_later">mitigate later — fix in a later release</option></select></label>
          <label>Proof — link or document id for the justification (optional; stored, never fetched)
            <input type="text" id="dc-proof" placeholder="https://…"></label>
        </div>
        <div style="display:flex;gap:8px;flex-wrap:wrap">
          <button class="btn" id="dc-raise">Raise proposal</button>
          <button class="btn btn-primary" id="dc-raise-accept">Raise &amp; accept</button>
        </div>
        <p class="card-sub" style="margin:0">Raise records your view for someone else to decide; Raise &amp; accept performs both steps as ${esc(WHO)} — still two audit entries, never one.</p>
      </div>
    </section>

    <section>
      <h3 class="section-h">Proposals on record</h3>
      ${proposals.length ? proposals.map((p) => `<div class="prec" data-pid="${esc(p.id)}">
          <div class="prec-top">${stanceChip(p.stance, true)}
            <span class="chip">${esc(p.proposer_kind)}</span>${trustChip(p.evidence_trust)}${proposalOriginChip(p.id)}
            <span class="chip ${p.status === "accepted" ? "chip-good" : (p.status === "rejected" ? "chip-crit" : "")}">${esc(p.status)}</span>
            <span class="act-when">${timeAgo(p.raised_at)}</span></div>
          ${p.rationale ? `<div class="prec-rationale">${esc(p.rationale)}</div>` : ""}
          ${p.status === "pending" ? `<div style="display:flex;gap:8px;margin-top:4px">
            <button class="btn dc-accept" data-pid="${esc(p.id)}" data-stance="${esc(p.stance)}">Accept</button>
            <button class="btn dc-reject" data-pid="${esc(p.id)}">Reject</button>
            ${p.evidence_trust === "inferred" ? `<span class="chip chip-warn" title="EDR-TRUST-01 T4: no policy may auto-accept inferred evidence — these buttons ARE the human decision it reserves">policy cannot auto-accept this; you can</span>` : ""}
          </div>` : ""}
        </div>`).join("") : `<div class="empty">No proposals yet — raise one above, or ask the AI below.</div>`}
    </section>

    ${vendorStatementsSection(assessment)}

    ${entry.has_position ? `<section>
      <h3 class="section-h">Publish</h3>
      <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
        <select id="pub-format" class="btn" style="padding:6px 10px">
          <option value="openvex">OpenVEX</option><option value="cyclonedx-vex">CycloneDX-VEX</option>
          <option value="csaf">CSAF</option><option value="markdown">Markdown advisory</option>
        </select>
        <button class="btn btn-primary" id="btn-publish">Publish this position</button>
      </div>
      <p class="card-sub" style="margin-top:8px">Human-triggered, always — materializes the current Position as an immutable artifact; a later revision supersedes, never edits.</p>
    </section>` : ""}

    <section>
      <h3 class="section-h">Ask the AI ${LOCAL_ONLY_CHIP}</h3>
      <button class="btn btn-primary" id="btn-recommend">Recommend a position</button>
      <div id="ai-outcome-wrap"></div>
      <p class="card-sub" style="margin-top:8px">Records an <b>advisory</b> proposal a human or policy must accept — it never decides. A quiet answer is a safe outcome, not an error.</p>
    </section>`;

  /* --- the human decision flow (DOM-0024: proposal -> accept -> Position) --- */

  const fid = entry.finding_id;
  const reload = () => { drawerDirty = true; openDrawer(entry); };

  const suppressing = (st) => st === "not_affected" || st === "accepted_risk" || st === "deferred";
  // EDR-REMEDIATION-01 D2: an acceptance names its owner, treatment and proof.
  const acceptance = (st) => st === "accepted_risk" || st === "deferred";
  const stanceSel = $("#dc-stance");
  stanceSel.addEventListener("change", () => {
    $("#dc-review-wrap").hidden = !suppressing(stanceSel.value);
    $("#dc-terms-wrap").hidden = !acceptance(stanceSel.value);
  });

  /* EDR-SYNC-01 D7: the preview says what a scope reaches BEFORE the click — the same list the
     sweep will apply, from the same endpoint — so the person knows what they are signing.
     "Nobody" and "cannot tell" are different answers: a Registry outage shows as an error, never
     as zero. */
  const scopeSel = $("#dc-scope");
  const scopePreview = $("#dc-scope-preview");
  let previewSeq = 0;
  async function previewScope() {
    const scope = scopeSel.value;
    const seq = ++previewSeq;
    if (scope === "release") { scopePreview.innerHTML = ""; return; }
    scopePreview.innerHTML = `<span class="spin"></span> Checking what ${esc(scope)} scope reaches…`;
    try {
      const r = await apiRaw("governance", `/findings/${encodeURIComponent(fid)}/scope-targets?scope=${encodeURIComponent(scope)}`);
      if (seq !== previewSeq) return;
      if (r.status === 503) { scopePreview.innerHTML = `<span class="err">Scope preview unavailable: Governance has no Registry seam, so a wider scope would not be applied either.</span>`; return; }
      if (r.status !== 200) { scopePreview.innerHTML = `<span class="err">Scope preview failed (${r.status}): ${esc(await problemDetail(r))}</span>`; return; }
      const j = await r.json();
      const targets = j.targets || [];
      if (!targets.length) { scopePreview.innerHTML = `Reaches <b>no other finding</b> right now — every same-package sibling is decided or absent. A release uploaded later still gets this decision.`; return; }
      scopePreview.innerHTML = `Will also apply to <b>${esc(j.count)} finding${j.count === 1 ? "" : "s"} in ${esc(j.projects)} project${j.projects === 1 ? "" : "s"}</b>, recorded in your name:
        ${targets.slice(0, 8).map((t) => `<span class="chip" title="${esc(t.level)} level — ${esc(t.product_name || t.product_id || "")}">${esc(t.project_name || t.project_id || "?")} ${esc(t.version || "")}</span>`).join(" ")}
        ${targets.length > 8 ? `<span class="chip chip-info">+${targets.length - 8} more</span>` : ""}
        A finding already decided by someone keeps its decision.`;
    } catch (e) {
      if (seq === previewSeq) scopePreview.innerHTML = `<span class="err">Scope preview failed: ${esc(e.message)}</span>`;
    }
  }
  scopeSel.addEventListener("change", previewScope);

  async function raiseProposal() {
    const body = {
      stance: stanceSel.value,
      rationale: $("#dc-rationale").value.trim(),
      proposer_kind: "human",
      proposer_id: WHO,
    };
    const r = await apiPOST("governance", `/findings/${encodeURIComponent(fid)}/proposals`, body);
    if (r.status !== 201 && r.status !== 200) throw new Error(`raise: ${await problemDetail(r)}`);
    const j = await r.json().catch(() => ({}));
    return j.proposal_id;
  }

  async function acceptProposal(pid, stance) {
    const body = { actor_id: WHO, actor_kind: "human" };
    if (scopeSel.value !== "release") body.scope = scopeSel.value; // EDR-SYNC-01 D1
    if (suppressing(stance) && $("#dc-review").value) {
      body.review_by = new Date($("#dc-review").value + "T00:00:00Z").toISOString();
    }
    if (acceptance(stance)) {
      const owner = $("#dc-owner").value.trim();
      if (stance === "accepted_risk" && !owner) {
        $("#dc-terms-wrap").hidden = false;
        $("#dc-review-wrap").hidden = false;
        throw new Error("Name the accountable owner in the decision form above, then accept again.");
      }
      if (owner) body.owner = owner;
      if ($("#dc-treatment").value) body.treatment = $("#dc-treatment").value;
      if ($("#dc-proof").value.trim()) body.proof = $("#dc-proof").value.trim();
    }
    const r = await apiPOST("governance",
      `/findings/${encodeURIComponent(fid)}/proposals/${encodeURIComponent(pid)}/accept`, body);
    if (r.status === 403) throw new Error(`not authorized to decide: ${await problemDetail(r)}`);
    if (r.status !== 204) throw new Error(`accept: ${await problemDetail(r)}`);
  }

  $("#dc-raise").addEventListener("click", async (ev) => {
    const b = ev.currentTarget; b.disabled = true;
    try {
      await raiseProposal();
      toast("Proposal raised — pending a decision.");
      reload();
    } catch (e) { toast(e.message); b.disabled = false; }
  });

  $("#dc-raise-accept").addEventListener("click", async (ev) => {
    const b = ev.currentTarget; b.disabled = true;
    try {
      const pid = await raiseProposal();
      if (!pid) throw new Error("raise returned no proposal id");
      await acceptProposal(pid, stanceSel.value);
      toast(`Position established: ${stanceSel.value} (decided by ${WHO})${scopeSel.value !== "release" ? ` for the whole ${scopeSel.value} — siblings follow within a minute` : ""}.`);
      reload();
    } catch (e) { toast(e.message); b.disabled = false; }
  });

  body.querySelectorAll(".dc-accept").forEach((btn) => btn.addEventListener("click", async () => {
    btn.disabled = true;
    try {
      await acceptProposal(btn.dataset.pid, btn.dataset.stance);
      toast(`Position established: ${btn.dataset.stance} (decided by ${WHO})${scopeSel.value !== "release" ? ` for the whole ${scopeSel.value} — siblings follow within a minute` : ""}.`);
      reload();
    } catch (e) { toast(e.message); btn.disabled = false; }
  }));

  body.querySelectorAll(".dc-reject").forEach((btn) => btn.addEventListener("click", async () => {
    btn.disabled = true;
    try {
      const r = await apiPOST("governance",
        `/findings/${encodeURIComponent(fid)}/proposals/${encodeURIComponent(btn.dataset.pid)}/reject`,
        { actor_id: WHO, actor_kind: "human" });
      if (r.status !== 204) throw new Error(`reject: ${await problemDetail(r)}`);
      toast("Proposal rejected — the Finding keeps its current state.");
      reload();
    } catch (e) { toast(e.message); btn.disabled = false; }
  }));

  const pubBtn = $("#btn-publish");
  if (pubBtn) pubBtn.addEventListener("click", async () => {
    pubBtn.disabled = true;
    try {
      const r = await apiPOST("communication", "/publications", {
        finding_id: fid, artifact_type: "vex", format: $("#pub-format").value,
      });
      if (r.status !== 201 && r.status !== 200) throw new Error(`publish: ${await problemDetail(r)}`);
      toast("Published — see the Publications section on the release.");
      drawerDirty = true;
    } catch (e) { toast(e.message); }
    pubBtn.disabled = false;
  });

  $("#btn-recommend").addEventListener("click", async (ev) => {
    const btn = ev.currentTarget;
    btn.disabled = true; btn.innerHTML = `<span class="spin"></span> Asking — local model, may take a minute…`;
    try {
      const r = await apiPOST("governance", `/findings/${encodeURIComponent(entry.finding_id)}/recommend`);
      if (r.status === 201) {
        const j = await r.json().catch(() => ({}));
        highlightPid = j.proposal_id || null;
        toast("Advisory proposal recorded.");
        reload();
        return; // the reload re-renders the drawer; this button no longer exists
      } else if (r.status === 204) {
        $("#ai-outcome-wrap").innerHTML = aiOutcomeFrom(r);
      } else {
        toast(`Recommend returned ${r.status}.`);
      }
    } catch (e) {
      toast(e instanceof NodeDown ? "Governance unreachable." : e.message);
    }
    btn.disabled = false; btn.textContent = "Recommend a position";
  });

  if (highlightPid) {
    const el = body.querySelector(`.prec[data-pid="${CSS.escape(highlightPid)}"]`);
    highlightPid = null;
    if (el) {
      el.classList.add("prec-arrived");
      el.scrollIntoView({ behavior: "smooth", block: "center" });
    }
  }

  // Deliberately not awaited (D1: non-blocking) — the drawer is fully usable while it runs.
  loadExplain(entry.finding_id, body);
}

/* --- Watches (EDR-INCIDENT-01 D2) ---
   A Watch is a named list of CVE and advisory ids an operator pastes during a vulnerability
   wave. Its table is computed by Governance on every read from the Findings, the Positions and
   the cards — this page stores nothing and decides nothing. "Fix available" is the vendor's
   statement; "fixed" is an occurrence cleared by evidence; "patched" is never inferred. */

const WATCH_STATES = [
  ["open_fix_available", "chip-crit", "open, a vendor fix is on record for the package — re-scan to prove it applied"],
  ["open_no_fix", "chip-warn", "open, no vendor fix known for the package"],
  ["accepted", "chip-elevated", "a person accepted, mitigated or deferred it; the Position stands"],
  ["fixed", "chip-good", "every occurrence is cleared by evidence newer than the fix"],
  ["not_affected", "", "no component of the release matches, or a not_affected Position stands"],
  ["unknown", "chip-info", "no card for the CVE, or the advisory names nothing Themis has seen"],
];
const watchStateChip = (state) => {
  const [, cls, title] = WATCH_STATES.find(([k]) => k === state) || ["", "", ""];
  return `<span class="chip ${cls}" title="${esc(title)}"><i></i>${esc((state || "").replace(/_/g, " "))}</span>`;
};

async function viewWatches() {
  setRail("watches");
  crumbs([{ label: "Overview", href: "#/" }, { label: "Watches" }]);
  loading("watches");
  try {
    const r = await apiRaw("governance", "/watches");
    if (r.status === 503) {
      main.innerHTML = `<div class="err">This Governance node does not serve watches yet (older build).</div>`;
      return;
    }
    if (!r.ok) throw new Error(`governance /watches → ${r.status}`);
    const list = asArray(await r.json());
    main.innerHTML = `
      <div class="card">
        <h2 class="card-title">Watches</h2>
        <p class="card-sub">Paste the CVE and Red Hat advisory ids of a wave (RHSA-, RHBA-, RHEA-), name the list, and read one table: every release that has any of them, with its state now. The table is computed from what Themis already knows on every open; it stores nothing and decides nothing. <b>Fix available is the vendor's statement. Patched is proven only by a new scan or SBOM of this release.</b></p>
        <form id="watch-new" class="form-grid">
          <label>Name <input type="text" id="watch-name" placeholder="e.g. wave 2026-11" required autocomplete="off"></label>
          <label>Identifiers <textarea id="watch-ids" rows="4" placeholder="CVE-2026-1234 CVE-2026-2345 RHSA-2026:1234 — any separator" required></textarea></label>
          <div><button class="btn btn-primary" type="submit">Create watch</button> <span id="watch-new-msg" class="card-sub"></span></div>
        </form>
      </div>
      <div class="card">
        <h2 class="card-title">Your watches</h2>
        ${list.length ? `<div class="tbl-wrap"><table class="tbl">
          <thead><tr><th>Name</th><th class="num">Identifiers</th><th class="num">Resolved CVEs</th><th>Created</th><th>By</th></tr></thead>
          <tbody>${list.map((w) => `<tr class="rowlink" data-id="${esc(w.id)}">
            <td><b>${esc(w.name)}</b></td><td class="num">${asArray(w.identifiers).length}</td>
            <td class="num">${w.resolved_at ? asArray(w.resolved_cves).length : "—"}</td>
            <td>${timeAgo(w.created_at)}</td><td>${esc(w.created_by)}</td></tr>`).join("")}</tbody></table></div>`
        : `<div class="empty"><b>No watch yet</b>Create one above; it appears here and opens as a table.</div>`}
      </div>`;
    main.querySelectorAll("tr.rowlink").forEach((row) => row.addEventListener("click", () => { location.hash = `#/watches/${encodeURIComponent(row.dataset.id)}`; }));
    $("#watch-new").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const msg = $("#watch-new-msg");
      msg.textContent = "Creating…";
      try {
        const res = await apiPOST("governance", "/watches", { name: $("#watch-name").value, identifiers: $("#watch-ids").value, created_by: WHO });
        if (!res.ok) { msg.textContent = await problemDetail(res); return; }
        const out = await res.json();
        const rej = asArray(out.rejected);
        toast(`Watch created: ${out.added} identifier(s)${rej.length ? `, ${rej.length} not understood` : ""}`);
        location.hash = `#/watches/${encodeURIComponent(out.watch.id)}`;
      } catch (e) { msg.textContent = e.message; }
    });
  } catch (e) {
    main.innerHTML = e instanceof NodeDown ? nodeDownCard(e) : `<div class="err">${esc(e.message)}</div>`;
  }
}

/* The table of one Watch. Filter chips narrow by state; CSV export writes what is shown. */
let watchFilter = "";
async function viewWatch(id) {
  setRail("watches");
  loading("the watch");
  try {
    const r = await apiRaw("governance", `/watches/${encodeURIComponent(id)}/status`);
    if (r.status === 404) { main.innerHTML = `<div class="empty"><b>No such watch</b>It may have been deleted. <a href="#/watches">Back to watches</a>.</div>`; return; }
    if (r.status === 503) { main.innerHTML = `<div class="err">${esc(await problemDetail(r))}</div>`; return; }
    if (!r.ok) throw new Error(await problemDetail(r));
    const st = await r.json();
    const w = st.watch || {};
    crumbs([{ label: "Overview", href: "#/" }, { label: "Watches", href: "#/watches" }, { label: w.name || id }]);
    const rows = asArray(st.rows), idents = asArray(st.identifiers), counts = st.counts || {};
    const unresolved = idents.filter((i) => !i.resolved);
    const shown = watchFilter ? rows.filter((x) => x.state === watchFilter) : rows;
    const relName = (x) => x.release_id ? `${esc(x.project_name || x.project_id || "")} ${esc(x.version || "")}`.trim() || `<span class="mono">${esc(x.release_id)}</span>` : `<span class="card-sub">—</span>`;
    const proof = (x) => x.last_evidence_at ? `${esc(x.last_evidence_kind || "evidence")} ${esc(fmtWhen(x.last_evidence_at))}` : (x.release_id ? `<span class="card-sub">none filed</span>` : "");
    main.innerHTML = `
      <div class="card">
        <h2 class="card-title">${esc(w.name || "")} <span class="card-sub">watch · ${idents.length} identifier(s) · ${asArray(w.resolved_cves).length} CVE(s) · created ${timeAgo(w.created_at)} by ${esc(w.created_by || "")}</span></h2>
        <p class="card-sub">${esc(st.note || "")} Computed ${timeAgo(st.generated_at)}.</p>
        <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center">
          <button class="btn ${watchFilter ? "" : "btn-primary"}" data-filter="">all ${rows.length}</button>
          ${WATCH_STATES.map(([k, cls]) => `<button class="btn ${watchFilter === k ? "btn-primary" : ""}" data-filter="${k}"><span class="chip ${cls}"><i></i>${esc(k.replace(/_/g, " "))}</span> ${counts[k] || 0}</button>`).join("")}
          <span style="flex:1"></span>
          <button class="btn" id="watch-csv">Export CSV</button>
          <button class="btn" id="watch-delete" title="admin only; the Findings are untouched">Delete watch</button>
        </div>
        ${unresolved.length ? `<p class="card-sub" style="margin-top:10px">Not resolved: ${unresolved.map((i) => `<span class="mono">${esc(i.id)}</span>`).join(", ")} — ${unresolved.some((i) => i.kind === "advisory") ? "an advisory resolves through the cards' recorded RHSA ids; one Themis has not seen on any card names nothing." : "no card exists for it yet; gather it from the CVE page."}</p>` : ""}
      </div>
      <div class="card">
        ${shown.length ? `<div class="tbl-wrap"><table class="tbl">
          <thead><tr><th>Product</th><th>Project · version</th><th>CVE</th><th>State</th><th>Stance</th><th>Packages</th><th>Vendor fix</th><th>Last proof</th></tr></thead>
          <tbody>${shown.map((x) => `<tr>
            <td>${esc(x.product_name || x.product_id || "")}</td><td>${relName(x)}</td>
            <td><a href="#/cve/${encodeURIComponent(x.cve)}" class="mono">${esc(x.cve)}</a></td>
            <td>${watchStateChip(x.state)}</td><td>${x.stance ? stanceChip(x.stance, true) : `<span class="card-sub">undecided</span>`}</td>
            <td>${asArray(x.packages).map((p) => `<span class="mono">${esc(p)}</span>`).join(", ")}</td>
            <td>${asArray(x.fixes).map((f) => `<span class="mono">${esc(f)}</span>`).join(", ")}</td>
            <td>${proof(x)}</td></tr>`).join("")}</tbody></table></div>`
        : `<div class="empty"><b>${rows.length ? "Nothing in this state" : "Nothing to show"}</b>${rows.length ? "Pick another filter." : "No release in the estate has a finding for these identifiers."}</div>`}
      </div>
      <div class="card">
        <h2 class="card-title">Add identifiers</h2>
        <p class="card-sub">A watch only grows: paste more ids, nothing already listed is dropped.</p>
        <form id="watch-add" class="form-grid">
          <label>Identifiers <textarea id="watch-add-ids" rows="3" required></textarea></label>
          <div><button class="btn" type="submit">Add</button> <span id="watch-add-msg" class="card-sub"></span></div>
        </form>
      </div>`;
    main.querySelectorAll("button[data-filter]").forEach((b) => b.addEventListener("click", () => { watchFilter = b.dataset.filter; viewWatch(id); }));
    $("#watch-csv").addEventListener("click", () => {
      const q = (v) => `"${String(v ?? "").replace(/"/g, '""')}"`;
      const head = ["product", "project", "version", "release_id", "cve", "state", "stance", "packages", "vendor_fixes", "last_evidence_kind", "last_evidence_at", "finding_id"];
      const lines = [head.join(",")].concat(shown.map((x) => [x.product_name || x.product_id, x.project_name || x.project_id, x.version, x.release_id, x.cve, x.state, x.stance,
        asArray(x.packages).join(" "), asArray(x.fixes).join(" "), x.last_evidence_kind, x.last_evidence_at, x.finding_id].map(q).join(",")));
      const blob = new Blob([lines.join("\n") + "\n"], { type: "text/csv" });
      const dl = document.createElement("a");
      dl.href = URL.createObjectURL(blob);
      dl.download = `watch-${(w.name || id).replace(/[^A-Za-z0-9_-]+/g, "_")}${watchFilter ? "-" + watchFilter : ""}.csv`;
      dl.click();
      setTimeout(() => URL.revokeObjectURL(dl.href), 1000);
    });
    $("#watch-delete").addEventListener("click", async () => {
      if (!confirm(`Delete the watch "${w.name}"? Nothing else changes.`)) return;
      try {
        const res = await apiDELETE("governance", `/watches/${encodeURIComponent(id)}`);
        if (!res.ok) { toast(await problemDetail(res)); return; }
        toast("Watch deleted");
        location.hash = "#/watches";
      } catch (e) { toast(e.message); }
    });
    $("#watch-add").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const msg = $("#watch-add-msg");
      msg.textContent = "Adding…";
      try {
        const res = await apiPOST("governance", `/watches/${encodeURIComponent(id)}/identifiers`, { identifiers: $("#watch-add-ids").value });
        if (!res.ok) { msg.textContent = await problemDetail(res); return; }
        const out = await res.json();
        const rej = asArray(out.rejected);
        toast(`${out.added} identifier(s) added${rej.length ? `, not understood: ${rej.join(", ")}` : ""}`);
        viewWatch(id);
      } catch (e) { msg.textContent = e.message; }
    });
  } catch (e) {
    main.innerHTML = e instanceof NodeDown ? nodeDownCard(e) : `<div class="err">${esc(e.message)}</div>`;
  }
}

/* ---------- router ---------- */

function route() {
  closeDrawer();
  const h = location.hash || "#/";
  const rel = h.match(/^#\/release\/([^?]+)(?:\?v=([^&]*))?/);
  if (rel) return viewRelease(decodeURIComponent(rel[1]), rel[2] ? decodeURIComponent(rel[2]) : "");
  const scan = h.match(/^#\/scan\/([^?]+)\?rel=([^&]*)(?:&v=([^&]*))?/);
  if (scan) return viewScan(decodeURIComponent(scan[1]), decodeURIComponent(scan[2]), scan[3] ? decodeURIComponent(scan[3]) : "");
  if (h.startsWith("#/estate")) return viewEstate();
  if (h.startsWith("#/sbom")) return viewSBOM();
  if (h.startsWith("#/compare")) return viewCompare();
  const cveRoute = h.match(/^#\/cve\/([^?]+)/);
  if (cveRoute) return viewCVE(decodeURIComponent(cveRoute[1]));
  if (h.startsWith("#/new")) return viewNew();
  if (h.startsWith("#/reports")) return viewReports();
  if (h.startsWith("#/feeds")) return viewFeeds();
  const watch = h.match(/^#\/watches\/([^?]+)/);
  if (watch) return viewWatch(decodeURIComponent(watch[1]));
  if (h.startsWith("#/watches")) return viewWatches();
  if (h.startsWith("#/admin")) return viewAdmin();
  return viewOverview();
}

window.addEventListener("hashchange", route);
route();
