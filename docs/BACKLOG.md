# Themis — Backlog

The single project backlog. Two parts:

- **Part 1 — Greenfield (go-forward, ACTIVE):** the live tracker for the Phase-3 rebuild — start here.
  Milestones not yet implemented, full-pipeline verification, deferred follow-ups, observability, process.
- **Part 2 — Legacy PoC history (frozen — reference only):** the Phase 1/2/3 planning history and the
  Layer-0 refactor log from the v0.3.x monolith. Kept for provenance and defect IDs (D-NVD-2, D-FEED-2);
  do not action against the frozen tree.

## Part 1 — Greenfield (go-forward, ACTIVE)

> **2026-10-22 — remediation policy design ACCEPTED** (owner pick from
> `docs/engineering/DEFECTDOJO-COMPARISON.md`, ports 1–5, 7, 8; port 6, more intake dialects,
> deferred): [`EDR-REMEDIATION-01`](engineering/decisions/EDR-REMEDIATION-01.md) D1 SLA policy ·
> D2 risk-acceptance owner/treatment/proof + review warning · D3 upload outcome buckets · D4
> one-way webhook channel with health · D5 KEV date-added/due/ransomware · D6 remediation metrics
> · D7 tags on Product/Project/Release. Owner's answers to Q1–Q5 and safeguards S1–S3 recorded
> 2026-10-22 as D8; **ACCEPTED by the owner 2026-10-22**. Build order: D5 KEV detail → D1 SLA → D2
> risk acceptance → D3 upload outcomes → D4 webhook → D6 metrics → D7 tags, one PR each.
> **D5 KEV detail shipped 2026-10-22** (Knowledge: `ExploitSignal.KEVAdded/KEVDue/KEVRansomware`
> from CISA's catalogue, earliest-date and OR reconciliation, on the card and on
> `FaultlineEnriched`; Governance: migration 000018, signals on the Finding, the ransomware flag
> on a Position's premise, drift reason "CISA now marks this CVE as known to be used in
> ransomware campaigns"). VM check: after the next EPSS/KEV sweep, a KEV card shows the dates.
> **D1 SLA shipped 2026-10-22** (Governance: pure `domain.EvaluateSLA`, migration 000019 with
> `findings.sla_bucket` frozen at the first score, `stage_stopped_at`, `sla_policies`,
> `sla_breaches`; `sla` on every posture row; `GET/PUT /api/v1/sla-policy`, admin to change,
> 7/30/90/180 default; breach sweep on the review-by cadence emits `governance.sla_breached.v1`
> once per period and writes only the breach log and the outbox — S1 and S2 have named tests;
> dashboard: Due column, SLA-breached tile and filter). VM check: migration 19, then
> `GET /sla-policy` answers the defaults and a release's posture rows carry `sla`.
> **D2 risk acceptance shipped 2026-10-22** (Governance: `AcceptanceTerms` — owner, treatment
> `accept|transfer|avoid|mitigate_later`, proof — on `PositionInputs`; a person accepting an
> `accepted_risk` must name the owner (Q3, 400 otherwise), policy/system accepts may omit it;
> terms refused on stances other than accepted_risk/deferred; migration 000020 adds the three
> columns and `review_warnings`; the review-by timer announces `governance.review_due_soon.v1`
> once per Position version `THEMIS_REVIEW_WARNING` (default 14 days) ahead; `owner`, `treatment`,
> `proof`, `review_by` on the Position view; dashboard decision form fields;
> `vex-accept-applicable.sh --include-will-not-fix --apply` now needs `THEMIS_RISK_OWNER`). Not
> in this PR: mailing the owner — the event rides the bus and D4's webhook can carry it; a
> Communication mail for it is a follow-up. VM check: migration 20, then accepting an
> accepted_risk without an owner answers 400.
> **D3 upload outcome shipped 2026-10-22** (Governance: pure `domain.ClassifyUpload` over the
> release's Findings and the two SBOM inventories by purl; the release-evaluation worker reads
> this SBOM and the one filed before it from Evidence for a `new_sbom` evaluation and adds
> `upload_outcome {new, reappeared, no_longer_present, unchanged, not_judged, lists ≤ 50}` to
> `governance.release_evaluated.v1` — an Evidence failure publishes the event without it, never
> defers it; `GET /releases/{id}/upload-outcome` reads the latest from the feed, no new table;
> dashboard card on the release page; Communication copies it onto the ticket and evaluation
> mail, "What this SBOM changed", stating that no-longer-present is still open). Not built: the
> intake receipt's link to the evaluation event. VM check: upload a changed SBOM to a release
> that already has one, then `GET /releases/<id>/upload-outcome`.
> **D4 outbound webhook shipped 2026-10-22** (Communication: intent kind `webhook`, migration
> 000011 extends the type CHECK and adds `webhook_health` + `sla_breach_digest`; a real HTTPS
> sender (loopback http excepted), optional HMAC signature per audience, the URL never logged;
> a stable JSON document `event, product, project, release, release_id, finding_id, summary,
> link, text`; events opt-in by `THEMIS_COMMUNICATION_WEBHOOK_ROUTES`: release_evaluated,
> rebuild_exhausted (replaces the evaluation post when the loop gave up), review_due_soon,
> disposition_stale, and sla_breached as a per-Product digest every 24h; destination health in
> four states, refusing to call a paused or disabled destination; `GET /webhook-health`, the
> Feeds page section, `deliveryctl webhook-health` / `webhook-enable`). Limit: a paused
> destination's intents dead-letter on the ordinary retry budget and are re-sent with
> `deliveryctl retry` after re-enabling. VM check: migration 11, then a route to a test receiver.
> **D6 remediation metrics shipped 2026-10-22** (Governance: pure
> `domain.ComputeRemediationMetrics`; migration 000021 `findings.absent_since`, set by the upload
> outcome on the first SBOM that drops an open Finding and cleared when one carries it again;
> `GET /metrics/remediation[?product=]` — open by age band × severity, within-SLA share, breached
> now, mean time to decision, time to remediation (absent, THEN decided by a person — Q4) and
> time to resolution, kept apart; products via one Registry estate walk, estate-only when it
> fails. Communication: `GET /reports/remediation-metrics?format=markdown|json`, rendered on
> request. Dashboard: Reports page). Not built: a STORED, versioned metrics Publication and its
> scheduled delivery — the report is rendered on request; a schedule would ride D4's webhook.
> Time to remediation counts only absences recorded from this release on (no back-fill).
> **D7 tags shipped 2026-10-22** (Registry: migration 000004 `registry_tags`; `GET/PUT
> /{products,projects,releases}/{id}/tags` — own and effective (a release adds its project's and
> product's), admin or the owning product's key; `?tag=` on the three list reads, which also
> return each entry's own tags. Governance: `GET /metrics/remediation?tag=` (estate figures
> included; 503 when the Registry estate cannot be read). Communication: report `?tag=`,
> webhook routes `kind#tag=audience`. Dashboard: tag chips and a filter on Estate, a tag filter
> on Reports). Tags never weight priority and Findings carry none. Not built: a tag filter on
> What's new, tag editing in the dashboard (API only), tag routing for the SLA digest.
> **Remediation follow-ups shipped 2026-10-23:** REVIEW-DEFER-1 DONE — `domain.ExpiresOnReview`
> (suppressing stances + `deferred`): a deferral past its review date is re-surfaced by the
> review-by sweep (the drift watcher stays with the suppressing stances). D2 owner mail DONE —
> `governance.review_due_soon.v1` also mails `THEMIS_COMMUNICATION_REVIEW_AUDIENCE` (default the
> decision audience), naming the owner. D7 dashboard tag editor on Estate and the What's new tag
> filter DONE (Registry `GET /tagged-releases?tag=`). D6 schedule DONE — a weekly
> `remediation_metrics` webhook summary (`THEMIS_COMMUNICATION_METRICS_REPORT_INTERVAL`). Still
> open: a STORED, versioned metrics Publication; tag routing for the SLA digest.

### Work order (set 2026-10-17, by owner ask: "add Jira and email with all the moving parts, then reprioritize")

The Jira and mail SENDERS exist and were live-tested on the estate in early October
(EDR-DELIVERY-01 Revision 4, N-M1b: one ticket per Release in a Data Center project, decision mail
and dead-letter mail over SMTP, both off by default behind `THEMIS_COMMUNICATION_{JIRA,MAIL}_*`).
What is NOT built is the chain that makes them a remediation loop — the trigger, the comparison,
the CI rebuild and its callback, the stop rules — recorded as N-M2c..N-M2j in
`openspec/changes/phase3-outward-actions/tasks.md` (6.3–6.10). "Image creation tasks" in the
owner's words = N-M2g/h, the `ci_rebuild` intent over Jenkins and its callback. Ordered by what
unblocks the most, highest first:

1. **N-M2c — ticket on `release_evaluated`, not on `finding_opened`** (6.3). Retires the proxy
   trigger; one Release evaluation = one event = one ticket, product and project populated. No
   API, no schema. *Unblocks every later step.* **Shipped 2026-10-17** (`consumer.go` dispatches on
   `release_evaluated`/`new_sbom`, `finding_opened` out of the interest set). **VM-verified
   2026-10-19:** one ticket intent per changed upload, none with delivery off.
2. **N-M2d — the release-evaluated event table + cursor read API** (6.4; API + schema). What the
   runtime's poller and any subscriber reads; `GET /api/v1/governance/events/release-evaluated`. **Shipped 2026-10-17** (migration 000017, feed row in the
   publish transaction, cursor read with the paging rules in the app; **VM-verified 2026-10-19:** 401 without a
   key, empty page then seq 3–4 with the operator key.
3. **N-M2e — the comparison baseline** (6.5): previous SBOM by upload order; closure of the
   targeted set. **Shipped 2026-10-17** (pure domain rules with the two named
   tests; fed by the N-M2f worker).
4. **N-M2f — Jira update + mail AFTER the comparison** (6.6): the ticket says what changed; mail
   goes to the audience; never from the callback. **Shipped 2026-10-17** (evaluation mail beside the ticket, one
   intent per channel per event; the closed/open wording follows with the stop rules in N-M2i). **VM-verified 2026-10-19 with the real senders:** one upload → the Jira ticket and the mail. **2026-10-21, owner ask:** the ticket, the evaluation mail and the rebuild instruction
   now say "Product / Project vVersion" in the subject and carry the names in the body with the
   ids beside them (Registry chain through `OutwardRenderer.WithIdentity`; ids alone when the
   chain is unavailable).
5. **N-M2g — `ci_rebuild` over Jenkins** (6.7; CHECK-constraint migration): the intent kind, the
   `buildWithParameters` sender, https enforced, max attempts. **Shipped 2026-10-17** (sender, knobs, constraint migration; nothing
   raises the intent until N-M2i).
6. **N-M2h — the CI callback endpoint** (6.8; API): `POST /communication/callbacks/ci-rebuild`,
   `delivery:callback` scope only, evidence on the intent. **Shipped 2026-10-17** (route, scope rule, evidence table 000009).
7. **N-M2i — stop conditions** (6.9): success or exhaustion → stop, tell a person, never
   auto-resolve. **Shipped 2026-10-17** (the loop on the reader path, cycle table 000010,
   decision written on ticket and mail). **VM-verified 2026-10-19:** opened/1 → continuing/2 →
   exhausted, no third rebuild, "ATTEMPTS EXHAUSTED (2 of 2)" on the mail.
8. **N-M2j — the runtime poller** (6.10; `themis-ai-runtime`, not this repo).
9. **VEX-GUI-2** — the "applies here" chip vs package coverage (clarity, LOW). **Shipped 2026-10-17** (D23; `covers_component` on the wire).
10. **VEX-SRC-1** — source-package statements cover their binaries (precision, design first). **Shipped 2026-10-17** (D24; rpm source join in `CoversPackage`).
11. **EV-CURRENT-SBOM-1** — current SBOM and finding cleanup (design-gated).
12. **OBS-CORR-1**, **VM-NET-1**, and the rest of this part in their filed order. OBS-CORR-1 **shipped 2026-10-17** (progress line); VM-NET-1 **shipped and applied 2026-10-19** (§7a, `deploy/edge/`, ufw + firewalld).

13. **INC-1 — behaviour during a vulnerability wave** (EDR-INCIDENT-01, **ACCEPTED 2026-11-02**,
    owner-agreed order A → B → C; beta-period change, each step on explicit go). **A BUILT
    2026-11-02** (realization note in the EDR; VM measurement pending): a vendor fix learned for an
    open occurrence becomes `fix_available` on the webhook / mail routes (Jira comment deferred),
    and Red Hat joins `POST /faultlines/gather`; **VM PASS 2026-11-03** (forced re-verdict →
    one Teams card). **B BUILT 2026-11-03** (realization note in the EDR; VM pending): a Watch
    (CVE ids and/or RHSA ids in → one per-(release, CVE) state table out: not_affected ·
    open_no_fix · open_fix_available · fixed · accepted · unknown), `/watches` API, Knowledge
    `by-advisory` lookup, Watches GUI page with CSV export; D2a `notify` stored, not emitted. C: `rescan_due` when a fix is known `THEMIS_RESCAN_AFTER`
    (7d) with no newer evidence. Patched is proven only by new evidence; nothing auto-decides.

14. **SYNC-1 — one decision, chosen scope** (EDR-SYNC-01, **ACCEPTED 2026-11-03; S1 BUILT
    2026-11-03** — scope on the decision, sweep + worker propagation, `scope-targets` preview,
    governance migration 23; **S2 GUI BUILT 2026-11-03** — scope picker, preview, chips;
    S3 follow/flags open; owner picked
    "scope at decision time" over auto-copy and proposals-only). A decision carries a scope
    (`release` default · `project` · `product`); Themis establishes the same Position, recorded
    against the same person, on every same-CVE same-component Finding in scope — now, on a 1m
    sweep and the release worker, and for Findings born later. A different component is never
    synced (roll-forward proposal instead); a local decision is never overwritten; two scoped
    decisions that disagree apply nothing and are flagged. S1 API+domain+worker, S2 GUI picker +
    preview, S3 re-decision follow + flags. Beta-period change; each step on explicit go.

Owner-side, not Themis work: the Go toolchain upgrade (13 real stdlib CVEs), one real VAMS pair
through intake (audit C1). Each delivered step records its VM measurement here and in the tasks
file before the next is started.


> **2026-10-06 — `phase3-harness-integration` (EDR-HARNESS-01) COMPLETE and MERGED to `main` as
> `552c4e1` (PR #126), CI green.** Commissions, harness-evidence proposals, the intake adapter +
> `themis-intake` CLI, walls. Every item the 2026-09-26 banner carried as open is now closed and
> measured: the runtime pin resolves from `proxy.golang.org` into a cold module cache;
> `TestHarnessCommissionAndEvidenceRoundTrip` and the two event `schema_ref`s pass; and
> **`GOWORK=off make check-ci` exits 0** — which is the real gate, because `go.work` is excluded via
> `.git/info/exclude` and never reaches CI, as PR #126's own CI run then confirmed by downloading the
> pinned module. The same PR carried **N-M0** (below), so merging it landed a live authorization
> change — **audit `api_keys` before deploying `main`** (EDR-DELIVERY-01 D5).
>
> Two defects were found while verifying, both invisible to a green suite, both fixed here:
> an architecture test that named a reachability wall and asserted nothing (`_ = ex` loop body), and
> the intake adapter unregistered in `scripts/check-coverage.sh` and therefore silently unmeasured.
> Open follow-ups: **`HARNESS-COV-1`** and **`HARNESS-SEAM-1`** (§C). See
> `openspec/changes/archive/2026-11-10-phase3-harness-integration/tasks.md`.

> **2026-09-30 — `phase3-outward-actions` N-M0 (EDR-DELIVERY-01) implemented.** Governance write
> routes authorize EXPLICITLY: `delivery:callback` refused on every write, `admin` allowed,
> `product:<id>` confined to the Finding's own product (route resolves Finding → release → product
> over the Registry read API, fail-closed). `AuthorizeWrite` retired as Governance's decision and
> the scope vocabulary CLOSED AT BOTH ENDS (refused at mint time AND at read time — the write floor
> is `admin` ∪ `product:<id>` in every context) — which **closes the deferral in EDR-SECURITY-01
> D4's realization note and the gap EDR-HARNESS-01 D4 carried** (`product:<id>` was write-capable
> estate-wide, and any scope that was not `read` granted write anywhere). **OPERATOR ACTION on
> deploy:** audit `api_keys` for scopes outside the vocabulary — they silently had write capability
> and now have none; query + remediation in EDR-DELIVERY-01 D5. A refused write now states the rule
> only, with the estate detail on the log (D5a). CARRIED LIMIT: the Governance → Registry read seam
> sends no API key, so on an auth-enabled estate a `product:<id>` key cannot resolve its product and
> therefore cannot write (admin is unaffected) — a credential for that seam is M1's business, see
> `openspec/changes/phase3-outward-actions/tasks.md` group 2. M1–M3 (delivery, CI, mail) NOT STARTED.

### 🔢 Priority order agreed 2026-09-21 (start of the next session)

The tracker holds item STATE; this is the order to work them in. It lives here because a list of
open items with no order is how the credential rotation survived five sessions.

| # | item | why here | who |
| --- | --- | --- | --- |
**Revised 2026-09-22 (post-VM-round, ATTR-GAP-2 landed on `main` as `95a780a`).** The whole arc is
verified on the running estate, both measurements are closed, and three defects were found and two
fixed while verifying. What follows is the forward list, ordered by what it costs to be wrong.

| # | item | why here | who |
| --- | --- | --- | --- |
| **P0** | **Rotate the exposed PostgreSQL credential** (`OPERATIONAL-ACTIONS.md`) | the only LIVE exposure; seven sessions old. **Independent of all code work — it gates nothing, which is exactly how it has survived seven sessions** | human |
| **P1** | **`DEF_GOV_STAMPED_FIXES_NEVER_REDERIVE`** — start at the **Knowledge event boundary**, not the drawer | **25 of 349 Findings with stamped advice name a fix matching no component's EL stream (≈7.2%)**, and it cannot heal. Generation-stamp class, **third instance**. The proof obligation comes first: *what event or state transition tells Knowledge a stamp is invalid?* Define the 0/1/>1 cardinalities before code — **0 is the dangerous one**. Never an `UPDATE` | design, then implement |
| **P2** | **`DEF_GOV_PROPOSAL_IDENTITY_TOO_COARSE`** — decide the id shape, measure the noise, repair the 8 via the event path | the last user-visible wrongness; 5th instance of the CONVENTIONS R5 cardinality pattern. Decision first: is a proposal about a package, or a package + statement + scope? | decide, then implement |
| **P3** | **verify `DEF_GOV_RELEASE_SCOPE_FROM_FINDING`'s payoff** — does `proposed` rise above 8 after a Knowledge sweep? | one restart + one query, and the only open question that could still expose a defect in the raise path. **Carried from 2026-09-21 and still not run** | human runs, then review |
| **P4** | `DEF_AI_DECLINE_METRIC_BLIND_TO_ESCALATION` | `themis_ai_declines_total` is empty whenever escalation fires, so "does escalation earn its keep" is unmeasurable. Small, and it unblocks a question | implement |
| **P5** | **enable inbound auth** so `EDR-SECURITY-01` D10's `key:` provenance engages | D10's production half is INERT while nodes log `AUTH DISABLED` — easy to mistake for done. The dashboard's gate is already on; the API nodes are not. **After P0** | human |
| **P6** | `DEF_GOV_RETIRED_ROWS_IN_DECISION_INPUTS` | `ProvablyOutOfRange` and the signal-driven fix selection still read retired components. **Fail-safe direction** (an extra row can only refuse a suppression, never grant one), so LOW — but it is the same root as the projection defect fixed this round | implement |
| **P7** | **`ATTR-GAP-3`** — the one reason string D13's measurement supports | *the card names no package-level carrier at all* (`fedora` 105, `debian_linux` 85, `leap` 35, NetApp/Oracle appliances). Not an identity failure, and today indistinguishable from one. Settle what makes a name "package-shaped" before encoding anything (CONVENTIONS R4) | design |
| **P8** | `DEF_VEX_NONRPM_RELEASE_UNPLACEABLE` · `DEF_AI_EMPTY_INFORMATION_REPORTED_OK` — **do not design against either** | measured population ZERO and latent-unobserved respectively (CONVENTIONS R4c) | wait |
| **P9** | CSAF/non-Red-Hat scope path · `KN-IDENT-1` · `KN-STREAM-1` | unchanged deferrals, reasons on record | wait |

**P2 before D12** was a hard constraint, not a preference: D12 adds a new outcome reason, and the
page mapped 6 of 15 reasons — shipping D12 first would have rendered it as "the Gateway stated no
reason", the exact defect P2 fixes. **Satisfied 2026-09-22**: the page now maps every reason both
servers can state, a guard test fails when either vocabulary grows, and an unrecognised reason is
NAMED rather than denied.

**P3 is a measurement that could change what P4 is for**, and it costs one restart and one query.

**One operational item that is NOT a defect:** the escalation model tier is a 7B Q4 behind a 20B
primary, inverting escalation (`THEMIS_INTELLIGENCE_MODEL_ESCALATION`). Recommended: unset it, so
cyberpal's honest `insufficient` stands. Recorded under
`DEF_AI_DECLINE_METRIC_BLIND_TO_ESCALATION`; operator's call, and P5 is what would let it be
judged on a rate rather than on two log lines.


**Updated:** 2026-08-27 · The one consolidated list of everything **not yet done** in the Phase-3 rebuild.
Status of what **is** done lives in `PHASE3-STATUS.md`; the monolith→greenfield capability diff lives in
[`engineering/PARITY-GAP.md`](engineering/PARITY-GAP.md). This file is only the open work. Each item states
**what**, **why it's open**, **where it plugs in**, and its **dependency**.

**Tracking rule (agreed 2026-08-27):** this file is **the ONE tracking document**. When a feature ships,
its item here is marked done **in the same change** — and every other doc that lists the item (tier EDRs,
plan docs, status resume blocks) gets its marker updated then too, until tracking moves to a tool. The
rule exists because the 2026-08-26 work order below was written against two items (GUI-2 bounds, GUI-4)
that had shipped two weeks earlier: closure was recorded in `GUI-UPGRADE-PLAN.md` but the checkboxes here
were never ticked, and the stale text was then trusted.

Snapshot: the four-context pipeline **plus M4 Intelligence Δ1+Δ2 and M5 (event bus) are merged to `main`**,
and the stack is **deployed end-to-end on a Linux VM under systemd** (2026-07-30). The first monolith→greenfield
**parity cluster (correlation + enrichment) is closed** — distro (rpm) correlation, NVD/EPSS/KEV/ExploitDB
enrichment, and a deterministic priority+score (PRs #60–#63). Open work: the **delivery/security parity
cluster** (notifications, org blast-radius graph, API auth — see PARITY-GAP.md §B), M4 Δ3–Δ4, and the
per-context follow-ups below.

---

### 0. Cluster index — read this before picking work

**Added 2026-08-06 · counts re-derived 2026-08-10.** The item list below is organized by *where code
lives*, which is right for finding things and wrong for deciding what to do. **17 open items resolve to 7
areas**, none of them P0 or P1. Fix a cluster, not an item — several entries in each cluster close
together, and some close for free.

Ordered by priority; **cluster IDs are stable, so they are not in numeric order** — R6/R7 were added after
R1–R5 and outrank them. "Measured" means the claim rests on an observation from a running system, not a
code reading.

> **Two R-series exist in this repo and they are unrelated.** The `R1`–`R7` here are WORK CLUSTERS
> (this table). The `R1`–`R6` in [`CONVENTIONS.md`](engineering/CONVENTIONS.md) are standing
> cross-cutting RULES. They collided on 2026-09-22 when the convention R6 was added beside the
> long-closed cluster R6. **Always cite a rule as `CONVENTIONS Rn`**; a bare `Rn` in this file
> means a cluster.

| # | Cluster | Priority | What is actually wrong | Items |
|---|---|---|---|---|
| **R7** | ~~The blast multiplier destroys the order it exists to create~~ ✅ **CLOSED 2026-08-23** | ~~P2, measured~~ | Resolved by **EDR-GOVERNANCE-01 D17**: the output clamp is removed — `effective_priority`/`residual_priority` are unclamped ranking numbers (0–200; the bound lives on the multiplier's saturation). A constant multiplier now provably preserves within-release order and amplifies across releases as C2 intended. | GOV-15 ✅ |
| **R6** | ~~A node that fails announces nothing~~ ✅ **CLOSED 2026-08-23** (orchestration residual filed LOW-MED) | ~~P2, measured~~ | Resolved by the `internal/platform/health` seam: `/healthz` + `/readyz` on every node (DB ping · migrations probe · fresh-connection credential watch), systemd `StartLimitBurst` turning crash loops into visible failed units, and a vm-verify Readiness section. The rotation *rewrite-the-fleet* verb remains as its own LOW-MED item. | F5 ✅ · rotation detection ✅ · rotation orchestration (open) |
| **R1** | **AI harness build-out** | **P2** | Roadmap, not defects — the largest remaining body of work and the only cluster that is about capability rather than correctness. Kept separate so it never competes with correctness work. | M4 Δ4 · G-AI-1 · G-AI-2(c) · G-AI-3 · G-AI-4 (remaining scopes) · G-AI-5 · PLAN-5 · Δ3a component-embedding · AI-TEL-1 · AI-204-2 — *(closed 2026-08-13: G-AI-2b escalation, G-AI-4 degrade-not-fail, GUI-1 explain)* |
| **R2** | **Governance decision depth** | **P2** | The governed road works end to end, but a proposal still records AI confidence as prose in its rationale, so a confidence-threshold policy has nothing to read. | structured AI-proposal fields |
| **R3** | **Communication has one delivery channel, and it is a log line** | **P2** | The exactly-once / idempotent / outcome-recorded mechanics are done; what is missing is anywhere real to send an artifact. | concrete delivery channels (SMTP / Slack / webhook) |
| **R4** | **Guarded deferrals** | **P3** | Correct today, with a TEST that fails the build the moment they stop being correct. They are on the list to be found, not to be done. | TRUST-1 (applicabilities uniformly Asserted) · TRUST-3 (no AI→Knowledge path exists yet) |
| **R5** | **Consciously deferred, with the trade stated** | **P3** | Judged not worth doing now, in writing, so nobody re-decides them by reflex. | store fault-injection · feed-health-after-poll residual · Δ3a component-embedding design |

**Re-derived 2026-08-07 (third time that day).** The N1–N10 clusters are gone because the work in them is
done: **31 open → 13**, and the four P0/P1 clusters closed entirely.

**GUI batch filed 2026-08-11:** the first live dashboard days added six items (GUI-1…6 in §C) —
one R1 roadmap capability, one MED-HIGH data gap (Alpine, GUI-2), three LOW-MED feed items, one
productization marker. The CVE-summary gap those days ALSO found was fixed the same day
(`feat/knowledge-cve-summary`), so it is deliberately not an entry. Still no P0/P1.

**Re-counted 2026-08-10 against the checkboxes.** The 13 above was right on 2026-08-07 and then went stale
in the ordinary way: the 2026-08-08/09 VM session filed four new items (GOV-15, F5, DB-password rotation,
PLAN-5) and closed one (CORR-1, both steps implemented + verified live). **17 open**, plus three M5
maturations nested under a completed parent that the clusters deliberately do not carry (Kafka transport
swap · subject-aware scheduler · explicit integration DTOs — the contract is stable, only the mechanism
evolves). Three counts have circulated — 13 (clusters), 18 (`PHASE3-STATUS.md`, before CORR-1 closed) and
21 (raw `- [ ]`); they differ only by those two conventions, not by disagreement.

**Tiered enhancement roadmap (2026-08-21, PROPOSED — EDR-ENHANCE-T1…T5).** The open items above,
arranged as an execution sequence rather than a filing system. The tiers do not replace the
R-clusters — they order them: each tier maps to existing IDs (no duplication), and only two items
are NEW with this roadmap (GUI-15, AI-CMP-1, filed below). One decision record per tier under
`docs/engineering/decisions/EDR-ENHANCE-T<n>.md`, all **awaiting confirmation before any
implementation**:

| Tier | Theme | Items (existing IDs) | Order rule |
| --- | --- | --- | --- |
| **T1** | Basic polish | GUI-12 ✅ (2026-08-28) · GUI-10 · GUI-4 ✅ (shipped PR #95, 2026-08-13) · KN-SCAN-3 · vanilla-JS decision note | opportunistic, each self-contained |
| **T2** | Correctness & robustness | ✅ **EXECUTED 2026-08-23**: R7 (GOV-15 ✅ D17) · R6 (F5 ✅ + rotation detection ✅) · EV-DEDUP-2 design ✅ (D10 PROPOSED) · GUI-11 re-scoped design-first (aliases not persisted) · R4/R5 stay guarded/deferred | done first, as required |
| **T3** | Enterprise & platform | **R2** (structured AI-proposal fields) · **R3** (SMTP/webhook delivery) · F2 · GUI-15 · GUI-3 · GUI-5 · (Kafka swap stays parked) | after T2, R-table order within |
| **T4** | AI groundwork (deterministic) | AI-204-2 · AI-TEL-1 · PLAN-5 · Δ3a per-CVE embedding | before/interleaved with T5 as prerequisites |
| **T5** | AI capabilities (R1) | AI-CMP-1 · G-AI-3 · G-AI-1 · G-AI-2(c) · G-AI-4 · G-AI-5 · Δ4 (eval harness, then autonomy) | entry via AI-CMP-1 → G-AI-3 |

**GUI/Scanner work order (agreed 2026-08-26; CORRECTED 2026-08-27 against the code).** The 2026-08-26
paragraph clubbed GUI-2 · GUI-4 · GUI-3 · GUI-5 as one **"Distro-feed completeness"** cluster — the
seam was right (all `internal/knowledge/adapters/feed/` + `app/feed_health.go`, all bounded by the D5
relevance rule, one EDR-VEX-01 delta) but the state was stale on two of the four: **GUI-2's bounds half
and ALL of GUI-4 had already shipped 2026-08-13 in PR #95** (`b4ed088`: EDR-VEX-01 D7 + the `alpine`
ACL/client/sweep behind `THEMIS_ALPINE_ENABLED`, and the per-distro `<source>/<distro>` Tier-3 health
rows in `adapters/feed/health_source.go`; live-verified — 78 bounds folded in 28s, `osv/rocky` row
observed). **The cluster COMPLETED 2026-08-27** — all three remaining items grilled/designed and
shipped in one arc on `feat/knowledge-apk-verdict`: **(1) GUI-2b ✅** (apk fixed-verdict, EDR-VEX-01
D9); **(2) GUI-3 ✅** (VEXFEED-coverage verified NO first, then the D10 per-CVE-VEX changes.csv gate);
**(3) GUI-5 ✅** (D11 Rocky RXSA feed, 29-advisory universe measured live). One consolidated VM test
round covers all three (plus live-verifying GUI-2b needs an Alpine SBOM). This SUPERSEDES the T1/T3 scattering of these IDs for scheduling purposes —
the tiers still describe theme, this describes the seam. After the cluster: **GUI-12** (measured MED
dedup fix, pure code) → **KN-SCAN-3** (ecosystem canon, Go-side) → **GUI-10 → GUI-15** (translator test
harness, then Grype — build-change, Must-ask). GUI-11 + EV-DEDUP-2 stay design-blocked (own EDR/domain
decision each). ~~NEXT SESSION: grill GUI-2b as the EDR-VEX-01 delta~~ — **the whole cluster is done
2026-08-27** (D9 + D10 + D11, one branch, `make check` green). **NEXT: the consolidated VM test round**
(GUI-2b apk verdict with an Alpine SBOM · D10 gate log lines · `rocky` feed + health row), then
**GUI-12** (measured MED dedup fix, pure code) per the after-cluster order.

**The shape of the list changed again, and not in the good direction.** On 2026-08-07 it was dominated by
"we have decided not to build this yet". Two clusters now hold **measured defects** — R7 (triage order) and
R6 (silent failure) — both found by running the system rather than by reading it, which is the argument for
the VM sessions in one line.

**Suggested next move:** **R7** or **R6** before any feature. Both are correctness/operability, both were
observed live, and both are small next to R1. After them the next work is a CHOICE — most likely **R1**
(the AI harness: Δ4 evaluation loop, model escalation, the remaining budget scopes) or **R3** (a real
delivery channel, which is what makes a published artifact reach anyone). Pick by what a user is waiting
for, not by this list.

**Filing rule going forward:** a new item names its cluster, and states whether its claim is **measured**
or **read from code**. Three items in C1 were filed separately over three weeks describing one defect from
three angles, and two of them proposed fixes that would not have worked.

---

### A. Milestones not yet implemented (in dependency order)

- [ ] **Estate components: package search, licence, malware, bad-package flag, release check**
  (id `ESTATE-COMP-1`, owner ask 2026-12-22, feature, PLANNED). From the comparison with the
  OpenSSF projects GUAC and Trustify (2026-12-15): Themis cannot find a package across the
  estate, drops OSV `MAL-` records (no CVE), cannot flag a bad package before a CVE exists, drops
  SBOM licence fields, and has no pass / fail answer for a build. Plan in
  `openspec/changes/phase3-estate-components`: E1 package search (Evidence component index, no
  behaviour change) → E2 licence → E3 malware (a card without a CVE, the one wide design change)
  → E4 bad-package flag → E5 release check. EDR-ESTATE-01 to be written; six owner decisions
  open in `design.md`. Each step on the owner's go.

- [ ] **Ideas parked from the same comparison** (id `ESTATE-COMP-2`, 2026-12-22, not planned):
  most-used component ranking, end-of-life signal, an "unknowns" page, signature check on
  uploads, OpenSSF Scorecard signal, GUAC as a side system, a chat front end over the read
  calls. No public report of steady production use was found for the ranking, the unknowns page,
  the side system or the chat front end (checked 2026-12-21). Also noted: the repository has no
  `SECURITY.md` or `CONTRIBUTING.md`, no dependency update bot or Go vulnerability scan in CI,
  workflow actions pinned by tag, and no signed release workflow (OpenSSF Baseline / Scorecard).

- [ ] **Dashboard front end on React + shadcn/ui + Tailwind CSS** (id `GUI-REACT-1`, owner ask
  2026-11-22). EDR-GUI-02 (PROPOSED) + `openspec/changes/phase3-gui-react`. Vite SPA committed as
  build output and embedded (no Node for `go build`), today's hash routes kept, three shades
  (Enterprise default, Midnight, Ops night), new GUI at `/next/` screen by screen, then the
  switch. Steps G1-G7, one PR each on the owner's go.

- [ ] **Policy-driven image rebuild per release** (id `COMM-REBUILD-POLICY-1`, owner ask
  2026-11-26, feature). A fixed-field rebuild policy in Governance replaces the fixed "open
  Critical or High" rule of the rebuild loop; it also evaluates on `fix_available`; releases opt
  in by tag (`rebuild:auto` / `rebuild:ask`); the request leaves as one signed
  `rebuild_requested` event to a build connector outside this repository (owner pick
  2026-11-26), so no enterprise build setup enters Themis core. Callback, comparison and attempt
  limit unchanged. The build configuration is a build profile, an opaque JSON block per Project
  with Release override, stored in Registry and copied into the event (D10, owner pick
  2026-11-26). Policy scope is installation, Product and Release, nearest wins as a whole (D11,
  owner pick 2026-11-27); review points decided as D12 to D16 (one build per request, one open
  cycle per release, cool-down from dispatch, approval record, profile revision on the event).
  D17 to D21 from a second review: the installation policy is the ceiling for automation and a
  tag only restricts (owner pick 2026-11-27), mandatory connector allow-lists, the exact meaning
  of "fix known", a refusal is not an attempt, a new fix waits for the next cycle.
  D22 to D26 from a third review: approval by admin or product key with a named person (owner
  pick 2026-11-27), four ids so an equal later request is new, the record of a settled uncertain
  build, the state words (delivered is not built), expiry of a recommendation as an event.
  D27 to D32 from a fourth review, no new owner choice: a recommendation is its decision id and
  the cycle follows the approval, attempts are reserved / used / given back, the request carries
  the facts used, version order is Knowledge's verdict, a parameter schema per job, an expiry
  sweep. D33 to D36 from a fifth review, no new owner choice: the CI credential is narrow in the
  build system and the connector fails closed, required fields of a targeted entry, what a
  missing assessment revision means, one intent sends one payload byte for byte. D37 and D38
  from a sixth review, no new owner choice: the connector's stored states with a recovery worker
  after a restart, and the attempt is used at `submitted` (the build system accepted the build),
  not at execution. D39 from a seventh review, no new owner choice: one worker per intent in the
  connector (a conditional write claims it), and "no build found" is believed only where the
  build system's search is complete. D40 to D43 from an own read of the whole record: a request
  made again gets a new intent id (try number), one standing recommendation per Release, every
  receiver meets the connector contract (the "no connector needed" sentence is withdrawn), and
  which rules reach the built-in Jenkins sender. D44 from a review of D40 to D43: the states of
  a recommendation (an expired one is no longer standing), and one standing recommendation per
  Release kept by a database unique rule. D45 from a review of D44: approval only while the
  effective mode is exactly `ask`, and one notice per created recommendation. D46 from a review
  of D45: the approval locks the policies it checks, reads the tags fresh and fails closed, and
  expiry is recorded before withdrawal. Not decided: stopping an open cycle on mode `off`.
  Owner choice 10 (2026-11-27): the tag limit of D46 item 9 is accepted.
  Design in EDR-REBUILD-01 (PROPOSED); owner choices 2, 3 and 4 answered 2026-11-27, choice 5
  asked again at R5. Steps R1-R6 plus R1a and R2a, one PR each on the owner's go (release
  freeze). **R1 built 2026-11-27** (installation policy record, pure evaluation rule, Governance
  migration 28, `GET/PUT /rebuild-policy` and `/rebuild-policy/history`; nothing triggers a build
  yet); VM check PASSED 2026-11-28 (EDR "Step R1 as built"). **R1a API built 2026-11-28**
  (Product and Release policies, removal with history, list read, in-force read with the mode
  ceiling; Governance migration 29); VM check PASSED 2026-11-28 (EDR "Step R1a as built").
  **R2 part 1 built 2026-11-28** (owner go for R2 the same day): tag scope and effective mode,
  the judgement of one Release as a read (`GET /releases/{id}/rebuild-evaluation`), and one new
  Knowledge read (`GET /releases/{id}/fix-verdicts`); no migration, nothing is sent; VM check
  PASSED 2026-11-28 on the second run (the first found a tag-read defect, fixed the same day).
  The module-stream point (`KN-BEHIND-MODULE-1`) was decided and built for the judgement
  2026-11-28. **R2 part 2 built 2026-11-28** (owner confirmed the scope the same day): rebuild
  triggers written with the `release_evaluated` (new SBOM) and `fix_available` notes, a worker
  that judges them, the decision record with frozen facts, the events
  `governance.rebuild_recommended.v1` and `governance.rebuild_requested.v1`, and the read
  `GET /releases/{id}/rebuild-decisions`; Governance migration 30; nothing consumes the events
  and no build starts; VM check PASSED 2026-11-28 with two hand-written test triggers (EDR "VM
  check of part 2"). Next: R2a (build
  profile) or R3 (Communication keeps the cycle from the events), each on the owner's go.

- [ ] **A known fix for language packages** (id `KN-FIX-STANDING-LANG-1`, from EDR-REBUILD-01
  step R2 part 1, 2026-11-28, feature). Knowledge records the vendor bounds an open occurrence is
  below (`verdict_behind`) only for RPM and APK components, where its fixed-verdict compares.
  For npm, Go, Maven, PyPI and the rest, `GET /releases/{id}/fix-verdicts` answers `unknown`, so
  such a component never counts toward a rebuild while `fix_required` is on (the safe direction
  of D30), and no fix-available alert is raised for it either. To widen it: judge "below the
  published fix" with the per-ecosystem comparison that already gates a match
  (`value.CompareVersions`, `value.VersionParsable`, the per-world fixes of the card), record
  the result on the match row, and bump `VerdictGeneration` so the sweep writes it once.

- [x] **A bundled package of a module build stays open beside its cleared interpreter** (id
  `KN-MODULE-BUILD-1`, found 2026-12-15 while checking a scanner's list against a patched RHEL 8
  release, defect). An inventory that states no source package left sub-packages with their own
  name (`rubygem-openssl`, `ruby-libs`, `rubygems`, `httpd-tools`, `mod_ssl`) open as "below the
  vendor fix": the card held the installed stream's fix under the source package only, and the
  other streams' builds under the binary names. 376 of 1,434 open modular rows on the checked
  estate. **Built 2026-12-15** (EDR-VERDICT-01 D11): such a row is cleared, at the Inferred
  grade, through another rpm of the SAME module build that the vendor fix clears, when every
  bound it is below belongs to a build the sibling's package also has a bound from;
  `VerdictGeneration` 7. **VM check PASSED 2026-12-15** (`phase3-pending-tests` section 3c): 390
  rows cleared at the Inferred grade, open modular rows 1,434 to 1,044.

- [x] **A Red Hat module package was cleared by a clone vendor's build of the same fix** (id
  `KN-VENDOR-BUILD-1`, found 2026-12-15 reading one `httpd` CVE, defect; the first measured
  case of `KN-STREAM-1`). The build number in a module build marker comes from each vendor's
  own build service, so a Red Hat install (`+21653+…`) read as "above" a Rocky bound
  (`+1775+…`) for the same release and was cleared at the Observed grade, while Red Hat's own
  bound (`+24521+…`) was newer than the install. About 337 of 647 cleared modular Red Hat rows
  on the checked estate rest on a bound the Rocky feed published. **Built 2026-12-15**
  (EDR-VERDICT-01 D12): a fix bound carries its vendor; a module build bound of another known
  vendor is left out of the verdict; plain bounds and unknown vendors are judged as before;
  `VerdictGeneration` 8. **VM check PASSED 2026-12-15** (`phase3-pending-tests` section 3d):
  cleared modular Red Hat rows 647 to 478, none left on a Rocky-only bound, 169 reopened
  (all 125 `mod_http2` rows open), plain rows and Rocky rows unchanged.

- [ ] **Discovery-feed bounds stored before the vendor field stay un-narrowed until restated**
  (id `KN-VENDOR-BUILD-2`, from EDR-VERDICT-01 D12, 2026-12-15, follow-up). A Proposal of the
  discovery feed written before D12 names no vendor, and that feed relays several vendors, so
  nothing can be read from its source name. It heals when the feed observes the record again.
  Measure after the D12 VM check how many cleared modular rows still rest on a bound of unknown
  vendor (82 before), and decide whether a one-time re-read of those cards is worth building.
  **Measured 2026-12-15 after the D12 sweep: 84 cleared modular rows** of Red Hat packages rest
  on a bound only the discovery feed published. Still to decide: read those cards again once,
  or wait for the feed to restate them.

- [x] **A Finding's fix list went stale after a withdrawal or a verdict change** (id
  `GOV-FIX-STALE-1`, found 2026-12-15 on the release list, defect). The list was selected once,
  over the components open and installed at that moment, and stored; a withdrawn upload, a
  restored component or a reopened verdict never wrote it again. One Finding showed the fix of
  three withdrawn httpd packages and none for the package still open. **Built 2026-12-15**
  (EDR-VERDICT-01 D8 amendment): the Finding stores every fix that applies to any component it
  holds, and the posture read selects those of installed, open components. The one-time pass
  restamps undecided Faultlines (`fixes_restamped`). VM check: `phase3-pending-tests` section 3e.
  **VM check passed 2026-12-15** (F.1-F.4; F.3/F.4 close `GOV-FIX-VENDOR-1` and
  `AI-MENTION-PURL-1` on the VM too): 10,752 fix lists rewritten over 2,287 undecided
  Faultlines in 21 minutes; the measured row shows its open package's own-vendor fix only.

- [x] **The fix list of a Red Hat package offered another vendor's module builds** (id
  `GOV-FIX-VENDOR-1`, found 2026-12-15 in the drawer and in an AI explanation, defect). D12
  changed the verdict but not the list Governance shows and grounds the AI on, so an
  explanation advised "upgrade to one of" nine builds, five of them another vendor's. **Built
  2026-12-15**: the vendor rides on the match event's fixes (additive) and Governance's
  selection leaves out a module build of another known vendor.

- [x] **A correctly cited purl was flagged as an unverified mention** (id `AI-MENTION-PURL-1`,
  found 2026-12-15, defect). The identifier pattern for a package URL had no `+`, `~`, `?`, `=`
  or `&`, so an rpm module build was cut at its first `+` and the stump reported as an
  identifier nobody supplied. **Built 2026-12-15**: the whole purl, version marks and
  qualifiers included, is one token.

- [ ] **A decided Finding's fix candidates are not restamped by the one-time pass** (id
  `GOV-FIX-STALE-2`, from `GOV-FIX-STALE-1`, 2026-12-15, follow-up). The pass lists undecided
  Faultlines. A decided Finding written before the change keeps the narrower stored list until
  its card next enriches. Count them after the VM check; widen the pass only if the number
  matters.

- [ ] **`knowledge.faultline_enriched.v1` schema names no `Fixes` property, the event carries
  one** (id `KN-SCHEMA-ENRICHED-FIXES-1`, seen 2026-12-15 while adding the vendor, check). The
  event struct has `Fixes` (omitted when empty) and Governance's consumer reads it; the schema
  forbids additional properties and lists none. The contract test's sample has no fixes, so it
  passes. Either the schema is not applied at publish time, or enrichments with fixes are being
  refused: find out which, then add the property (with `Vendor`) or fix the publisher.

- [ ] **The local model answers slowly right after it is loaded, and the drawer asks it on
  every open** (id `AI-DRAWER-ASK-1`, measured 2026-12-15, follow-up). One model gave 0.86
  tokens per second on some runs and 16 on others on the same host; the slow runs were right
  after a load or beside other calls, and a call that outlives `THEMIS_LLM_TIMEOUT` reads as
  `provider_error`. The explanation box starts a call each time a drawer opens, so several
  queue behind one another. Proposed: ask on a button press as the decision page does, one call
  at a time; document keeping the model loaded in INSTALLATION.md.

- [ ] **UBI images: prove on a real SBOM that they are judged by the Red Hat feed** (id
  `KN-UBI-1`, owner ask 2026-12-15, **HIGH**, check). UBI packages are Red Hat builds and their
  fixes ship in Red Hat's advisories, so by design the Red Hat feed and the D12 vendor rule
  cover them: `value.RPMVendor` reads the purl namespaces `redhat` and `rhel` as Red Hat. That
  is read from the code, not measured: no UBI image SBOM was looked at. To do: (1) upload or
  pick a UBI image SBOM (one scan tool at least, better two) and record how its rpm purls are
  written (namespace, `distro=` qualifier, source package); (2) confirm its modular rows are
  judged against Red Hat module bounds only and its plain rows clear as on RHEL; (3) check the
  discovery query uses the right `distro=` hint for a UBI image (a UBI 8 image reports the RHEL
  minor it was built from); (4) if any purl names no vendor, this becomes `KN-VENDOR-BUILD-3`
  and takes its priority.
  **Measured 2026-12-30 on a real UBI 9 minimal image** (165 rpm packages, two Trivy SBOMs and
  one Syft SBOM):
  (1) all 165 purls are `pkg:rpm/redhat/…`; Trivy writes `distro=redhat-9.9` (epoch as a
  qualifier), Syft `distro=rhel-9.9`. (3) Both spellings map to OSV's Red Hat ecosystem and the
  image has matches: 84 rows on 15 packages. (2) The ten rows read (dbus, expat, gnupg2, nss) are
  each compared with el9 fix builds and are really below them. (4) No purl lacks a vendor, so
  `KN-VENDOR-BUILD-3` is not raised by UBI.
  **Still open, so not ticked:** no row is cleared (84 of 84 open), so clearing is not shown on
  this image; and it holds no module package, so the modular half of (2) waits for a UBI image
  that has one (for example a UBI 8 language image).
  **Base images of the whole estate the same day (121 releases):** Rocky 77, Alpine 23, BusyBox 15,
  Red Hat 5 (four are host scans), UBI 1. One of the Red Hat ones is a small container image
  whose SBOM carries no image labels, so it may be UBI without saying so; the owner looks at its
  Dockerfile later. Its verdicts do not depend on the answer: its packages name Red Hat.

- [ ] **An inventory whose purls name no vendor gets no vendor rule** (id `KN-VENDOR-BUILD-3`,
  from EDR-VERDICT-01 D12, 2026-12-15, follow-up). The occurrence's vendor is its purl
  namespace. A document that writes `pkg:rpm/<name>@…` with no namespace, or a namespace that
  is not a vendor, is judged against every bound as before. The `distro=` qualifier and the
  release's sibling components could supply the vendor; count such rows first.

- [ ] **Two modular rows stayed open beside a cleared row of the same build** (id
  `KN-MODULE-BUILD-2`, from the VM check of `KN-MODULE-BUILD-1`, 2026-12-15, check). After the
  generation 7 sweep two open rows still share a module build with a cleared row of the same
  CVE. Either rule 4 of EDR-VERDICT-01 D11 held them back (an own bound from a build the sibling
  has no bound from — the intended outcome), or the cleared row is one the rule does not accept
  as a sibling (cleared by a plain bound, or itself cleared through the bridge). Read both rows
  with their bounds and write down which; no change is expected.

- [ ] **"Fix only in another stream" misses a bundled package whose own series did not move**
  (id `KN-BEHIND-MODULE-2`, from `KN-MODULE-BUILD-1`, 2026-12-15, gap). The other-stream rule
  (`KN-BEHIND-MODULE-1`) compares the upstream series of the install with that of its bounds. A
  bundled gem can keep its series across interpreter streams (`2.1.2` in one, `2.1.4` in the
  next), so where the interpreter itself is NOT fixed in the installed stream the gem's row
  reads `fix: known` and "below the vendor fix" instead of `other_stream`. The same-build fact
  D11 uses would answer it: the bounds belong to builds whose interpreter bound is of another
  series. Needs the sibling inventory on the read that derives `FixOtherStream`
  (`ReleaseFixVerdicts` reads match rows only today). Not built.

- [ ] **A module-stream bound is not a fix for an install outside that stream** (id
  `KN-BEHIND-MODULE-1`, from the VM check of EDR-REBUILD-01 step R2 part 1, 2026-11-28, defect
  in the making). `verdict_behind` holds every same-EL-major vendor bound an open rpm occurrence
  is below, including builds of another module stream (`python3-ply 3.9-9.el8` reads as below
  four `3.11-10.module+el8...` builds). `fix: known` follows from it, so the rebuild judgement
  counts the occurrence (44 of 92 counted entries on the checked Release had only module-stream
  bounds), and the fix-available alert announces it. A plain rebuild cannot pick such a build
  up. To settle before R2 part 2 sends any event: keep reachable and unreachable bounds apart on
  the verdict (the open reason already tells them apart in prose), and let only a reachable
  bound make a known fix. Needs a `VerdictGeneration` bump.
  **Judgement side done 2026-11-28** (owner decision: do not count, show as own group): the
  fix-verdict read answers `other_stream`, derived on read with no stored change, and the
  rebuild judgement lists such components apart. **Still open:** the fix-available alert
  announces a bound of another stream like any other; give it the same rule, or say so on the
  card.
  **VM check PASS 2026-11-28:** 92 counted entries became 48 counted and 44 listed apart.

- [ ] **See a rebuild trigger written by a real event** (id `GOV-REBUILD-TRIGGER-LIVE-1`, from
  the VM check of EDR-REBUILD-01 step R2 part 2, 2026-11-28, check). The VM check used two
  triggers written by hand. The two places that write a trigger with its event (a new SBOM's
  evaluation, a fix-available announcement) are proven by the integration tests only. After
  the next SBOM upload or real fix on a deployment, read `GET /releases/{id}/rebuild-decisions`
  and confirm a trigger with source `governance` is there and closed. Mode `auto`, the
  `rebuild_requested` event and the `gave_up` path are also not exercised outside the tests.

- [ ] **Sample the `other_stream` fix answers by hand** (id `KN-OTHER-STREAM-SAMPLE-1`, from the
  VM check of `KN-BEHIND-MODULE-1`, 2026-11-28, check). On the checked Release Knowledge answers
  `other_stream` for 379 of 563 occurrences with a bound (67%), against 48% among the entries the
  judgement counted. The higher share fits the data (module-stream advisories list their whole
  rebuild set), but nobody has read the rows. Read 20 across different packages from
  `GET /releases/{id}/fix-verdicts` and confirm for each that no bound is a plain build or a
  module build of the install's own series. One wrong row means a real fix is hidden from the
  rebuild judgement, so do this before R2 part 2 sends an event.
  **2026-11-28:** the 379 rows are 39 packages; the first 20 by purl were read and all are
  right (base-repository install, every bound a module build of a newer Perl stream). Open:
  the other 19 packages.

- [ ] **Registry's single-entity views list `tags` and never fill them** (id `RG-VIEW-TAGS-1`,
  from the same VM check, 2026-11-28, defect). `ProductView`, `ProjectView` and `ReleaseView`
  carry `tags` in the API schema; the list reads fill it, `GET /products/{id}`,
  `GET /projects/{id}` and `GET /releases/{id}` do not. A client that trusts the schema reads
  every entity as untagged (it cost the first VM run of the rebuild judgement). Fill the field
  in the three handlers, or take it out of the schema for those reads.

- [x] **The build profile on the rebuild event is the same value, not the same bytes** (id
  `GOV-BUILD-BYTES-1`, from EDR-REBUILD-01 step R2a, 2026-11-28, design). Closed in step R3,
  2026-11-28: the request carries the profile as a JSON value plus the SHA-256 of the stored
  revision, and "byte for byte" (D36) holds for the intent payload that the signature covers.
  A connector that wants the profile bytes reads the revision from Registry.

- [ ] **Make `decision` the default for opening a rebuild cycle** (id
  `COMM-REBUILD-OPEN-FROM-1`, from EDR-REBUILD-01 step R3, 2026-11-28, follow-up).
  `THEMIS_COMMUNICATION_REBUILD_OPEN_FROM` defaults to `evaluation` so the beta estate does
  not change by upgrading. Flip the default after the VM check of R6 passes.

- [ ] **A refusal is two statements, not one transaction** (id `COMM-REBUILD-REFUSAL-TX-1`,
  from EDR-REBUILD-01 step R3, 2026-11-28, hardening). The status call marks the request
  refused and then counts the refusal on the cycle. A crash between the two leaves a refused
  request the cycle has not counted. Put both in one store call.

- [ ] **A dead-lettered rebuild request stays `requested`** (id `COMM-REBUILD-DEAD-LETTER-1`,
  from EDR-REBUILD-01 step R3, 2026-11-28, hardening). The request row moves only when the
  intent is delivered. If the intent dead-letters, the row and its cycle wait until an
  operator runs `deliveryctl retry`. Mark the request `uncertain` when its intent dead-letters.

- [ ] **An approved recommendation whose request is held shows no hold** (id
  `GOV-REBUILD-APPROVED-HELD-1`, from EDR-REBUILD-01 step R4, 2026-11-28, follow-up). After an
  approval Communication may hold the request (cool-down, unsigned route). Governance shows
  the recommendation as approved; the hold is only on Communication's
  `GET /releases/{id}/rebuild-cycle`. Show the hold beside the approval.

- [ ] **Move the build connector to its own repository** (id `CONN-REBUILD-OWN-REPO-1`, from
  EDR-REBUILD-01 step R5, 2026-11-28, owner action). D8 wants a repository of its own. The
  connector lives in `connectors/jenkins-rebuild/` as a nested Go module until the owner
  creates one. Then: `git subtree split`, push, remove the directory and the Makefile target
  `connector-check` here.

- [ ] **Run the build connector against a real Jenkins** (id `CONN-REBUILD-REAL-JENKINS-1`,
  from EDR-REBUILD-01 step R5, 2026-11-28, verification). Only a fake Jenkins has seen it.
  To see: the `Location` of a queued build, the queue and build lists with the
  `THEMIS_INTENT_ID` parameter, `whoAmI`, and the job tree of a user with a narrow right.

- [ ] **A database store for the build connector** (id `CONN-REBUILD-STORE-DB-1`, from
  EDR-REBUILD-01 step R5, 2026-11-28, follow-up). The file store needs one host or a file
  system with working locks. Several hosts need the `Store` interface on a database.

- [ ] **The build connector is outside the coverage gate** (id `CONN-REBUILD-COVERAGE-1`, from
  EDR-REBUILD-01 step R5, 2026-11-28, hardening). `make connector-check` runs its tests;
  `scripts/check-coverage.sh` does not measure the nested module. Settle together with the
  move to its own repository.

- [ ] **A request sent by the fake Jenkins sender reads `submitted`** (id
  `COMM-REBUILD-FAKE-SUBMITTED-1`, from the R6 VM check, 2026-11-30, hardening). With
  `THEMIS_COMMUNICATION_JENKINS_ENABLED=0` and no `rebuild_requested` route the fake sender
  logs and the request moves to `submitted`. Nothing was submitted. Give it a state or a
  channel name of its own (for example channel `fake`), so the cycle read does not look like
  a real build.

- [ ] **Show the rebuild cycle and its requests in the GUI** (id `GUI-REBUILD-CYCLE-1`, from
  EDR-REBUILD-01 step R4, 2026-11-28, follow-up). The Release page shows the recommendation
  and "Start rebuild". The cycle, its requests, the hold, and the actions settle, request
  again and stop exist only as API.

- [ ] **The dashboard gate does not check `actor`** (id `GUI-ACTOR-GATE-1`, from EDR-REBUILD-01
  step R2a, 2026-11-28, hardening). The gate compares `actor_id` and `proposer_id` in a write
  body with the signed-in user. The build profile, the rebuild policy and the security
  requirements use `actor`, and their `DELETE` carries it in the query. Through the dashboard a
  write-capable user could record another name. Add `actor` (body and query) to the gate's
  check; this changes the security model, so it needs the owner's go.

- [ ] **Build profile paths not yet exercised on a deployment** (id `GUI-BUILD-PROFILE-CHECK-1`,
  from the VM check of EDR-REBUILD-01 step R2a, 2026-11-28, check). Seen on the VM: the API,
  and the card in the React GUI with save and remove. Still covered by the tests only: a
  Release's own profile replacing its Project's, mode `auto` with a profile (the
  `rebuild_requested` event with `build`), and Registry's refusal of a secret-like key shown
  in the card. Check them with the first real use, at the latest in step R6.

- [x] **GUI page for the rebuild policies** (id `GUI-REBUILD-POLICY-1`, from EDR-REBUILD-01 step
  R1a, 2026-11-28, feature). Built 2026-11-30 on the owner's go, React GUI only. A page
  "Rebuild policy" (`#/rebuild-policy`, own entry in the left rail) lists every policy in force
  and holds the form of the installation policy with its history. On Estate, a picked product
  or release shows the same form for its own policy, with "Remove policy"; for a release it
  also says which policy is in force, the mode the policies allow, and the mode after the
  tags. Open: the owner's look on the VM (`GUI-REBUILD-POLICY-CHECK-1`).

- [ ] **Look at the rebuild policy page on the VM** (id `GUI-REBUILD-POLICY-CHECK-1`, from
  `GUI-REBUILD-POLICY-1`, 2026-11-30, verification). Save the installation policy, save and
  remove a product and a release policy, and try a read-only key. The list names a product,
  and shows a release by the first 8 characters of its id only (`GUI-REBUILD-POLICY-NAMES-1`).

- [ ] **Release names in the list of rebuild policies** (id `GUI-REBUILD-POLICY-NAMES-1`, from
  `GUI-REBUILD-POLICY-1`, 2026-11-30, follow-up). The list shows a release policy by a short
  id. Registry has no read "release by id with its project and product names" that the page
  could use without walking the whole estate.

- [ ] **Buildback SBOM beside the original** (id `REBUILD-BUILDBACK-1`, owner 2026-12-10,
  feature, EDR-REBUILD-01 D48 PROPOSED). The SBOM of a rebuilt image is uploaded tagged as a
  buildback, assessed apart from the original, and shown in the same release row. Without it a
  good rebuild still looks vulnerable (`EV-CURRENT-SBOM-1`). Owner choice 2026-12-10: a person
  promotes the buildback once the image ships. Built on the owner's go.

- [ ] **Image job, then scan job, per Product** (id `REBUILD-CHAIN-1`, owner 2026-12-14,
  feature, EDR-REBUILD-01 D49 PROPOSED). The build connection names a scan job to start after
  the image job; the connector watches the image build and starts the scan job only when it
  passes. Open: how the scan job learns the new image tag, `THEMIS_CREDENTIAL_ID` against the
  secret rule, `IMAGES` as a list. Built on the owner's go.

- [ ] **Look at the build connection form on the VM** (id `GUI-BUILD-CONNECTION-CHECK-1`, from
  EDR-REBUILD-01 D47, 2026-11-30, verification). Registry migration 7, save and remove a
  connection for a product, a read-only key, and the connector taking a change without a
  restart (`rules` on its `/status`).

- [ ] **Governance does not know a Product has no build connection** (id
  `GOV-REBUILD-NO-CONNECTION-1`, from D47, 2026-11-30, follow-up). The request is sent and the
  connector refuses it. Better: end the decision as a recommendation, like "no build profile".

- [ ] **Warn when a build profile names a job outside the build connection** (id
  `GUI-REBUILD-PROFILE-JOB-HINT-1`, from D47, 2026-11-30, follow-up). The build profile form
  could read the Product's build connection and say "will be refused".

- [ ] **Route a rebuild request by the Product's build server** (id
  `COMM-REBUILD-ROUTE-BY-PRODUCT-1`, from D47, 2026-11-30, follow-up). Today one audience gets
  every request; with two build servers each connector refuses the other's Products.

- [ ] **Show the connector's state in the GUI** (id `GUI-REBUILD-CONNECTOR-STATUS-1`, from
  D47, 2026-11-30, follow-up). Rules in force, last read and the last error are on the
  connector's `/status` only.

- [ ] **PSIRT early alert on the Overview** (id `GUI-PSIRT-1`, owner 2026-11-23, feature).
  Newly published critical/high CVEs in the world (original source score, no Themis score),
  tied to the products whose components they may hit, as the first bucket before the Themis
  engine. Design in EDR-PSIRT-01 revision 2 (PROPOSED); Q1 settled as (a) name match. P1
  (#242), P2 (#243), P3 (#244) merged; P4 VM check run 2026-11-24 (one false path match and
  78% unnamed rows, both fixed in #245); second round 2026-11-24 (newest CVEs cut off, CVEs
  already in Themis without products, libexpat vs expat) fixed in #247. The bulletin register
  (EDR-PSIRT-01 revision 3, design #248): B1 (Knowledge table, history, API) and B2 (Bulletins
  tab, Bulletin column, admin form) built 2026-11-24. Next: B3 VM check. **Still not run
  (2026-12-04): B3 steps 2 and 3**, adding, changing and removing a bulletin in the GUI and
  reading the stored rows afterwards. Owner 2026-12-04: taken together with the small PSIRT
  items, after steps I3 to I9 of EDR-PSIRT-02.

- [x] **The PSIRT alert reads only the newest part of its window** (id `PSIRT-WINDOW-1`, found
  2026-11-30 on the test VM by the owner, S2: an alert that looks wider than it is). A CVE
  published 11 days before, with a High source score, was not in the alert table. On the
  30-day window the read answered `older_not_read: 14457`: the world published about 16,500
  CVEs in that window and the read's budget is 10 pages of 200, so only the newest 2,000 are
  read, about the last 3 to 4 days. The 7-day window is cut the same way, and the default
  7-day window could not hold that CVE at all. The card states the skipped count, but the 7
  and 30 day buttons still promise more than is read. Fix idea: ask NVD for pages of 2,000
  (its limit), so the same 10 calls cover 20,000 CVEs; keep `older_not_read` for a busier
  window. **Not taken (owner, 2026-12-01):** a bigger page only moves the limit, and the page
  is 200 because wide windows at the full size were reset by the source. The fix is step I1 of
  EDR-PSIRT-02 (a stored world index filled by a background worker). See EDR-PSIRT-01, P4
  second round, cause 1. **Fix built 2026-12-03 (step I1):** the alert reads a
  stored index that a worker fills in one-day slices with a checkpoint, so there is no page
  budget left to cut a window; `older_not_read` is gone from the API. **Closed 2026-12-03 by
  the VM check** (EDR-PSIRT-02 section 7.6): the worker stored 18,918 records for 30 days, the
  missing CVE is in the index and in the list, and the checkpoint survived a restart.

- [x] **The CVE.org gap lookup still runs on the PSIRT page view** (id `PSIRT-LOOKUP-1`,
  2026-12-03, found by the I1 VM check, S2: the list is incomplete and says so only as a count).
  With the whole window stored, the 30-day read counted 8,549 rows that needed a CVE.org lookup
  and did not get one (200 lookups per read, 20 seconds, answers kept 6 hours). 1,744 stored
  records carry no NVD score yet, and an unscored row is not an alert, so a High CVE that only
  its CNA has scored is missing until its lookup happens. A cold read took 48 seconds (30 days)
  and 13.7 seconds (7 days). A failed lookup is neither counted nor shown: `fillOne` reports a
  failure as done. One CVE.org record took about one second from the VM, so 200 lookups do not
  fit the 20-second bound on a new connection. **Fix: step I2 of EDR-PSIRT-02** (the enrichment queue: lookups in the
  background, with state, attempts and last error per record), on the owner's go. Not to be
  fixed by raising the cap. See EDR-PSIRT-02 section 7.6. **Fix built 2026-12-03** (step I2,
  EDR-PSIRT-02 section 8): the lookup is a queue on the stored records, the read makes none,
  the answer is CVE.org's own source record, and a failed lookup is counted and kept with its
  error. **Closed 2026-12-03 by the VM check** (EDR-PSIRT-02 section 8.6): 16,861 waiting
  records and the ones that arrived meanwhile asked about in 2 hours 6 minutes, every one
  answered, none failed; the read makes no
  lookup and `lookups_skipped` is gone; 8,593 alerts on 30 days where the morning had 8,121.

- [x] **The PSIRT card waits about 40 seconds when nothing is in memory** (id
  `PSIRT-COLD-READ-1`, 2026-12-03, found by the I2 VM check, S2: the first person on the
  Overview after 15 quiet minutes waits, every time). With the lookups gone the rest of the cost
  shows: the product inventory walk, which reads every release's SBOM from Evidence one after
  the other inside the page read, took about 34 seconds on the test VM; the index read and the
  matching took about 8 (30 days). The walk is kept 15 minutes and the answer 5. Not measured:
  where the 34 seconds go (the number of releases, the size of each inventory, the key check on
  every call). **The fix of record is step I3** (stored candidates: no walk on a read). A
  smaller step before it: Knowledge refreshes the inventory memory in the background before it
  expires, so no page read pays for it. EDR-PSIRT-02 section 8.6, point 1. **The smaller
  step is built 2026-12-03** (owner go; section 8.7): Knowledge walks the inventory in the
  background when its copy is older than 8 minutes and keeps the answer of the Overview's
  opening view ready (`THEMIS_PSIRT_WARM_INTERVAL`, default 4m); a read no longer waits for a
  walk under way. **VM check passed 2026-12-03** (section 8.7): the opening view answers in
  0.3 seconds right after a restart (34 before) and after 17 quiet minutes; the 30-day view's
  first read is 10 seconds where it was 42, because the inventory is in memory and only the
  index read and the matching are left. **Stays open for I3**, which removes the walk and that
  remaining first read; until then the views the Overview does not open with (1 day, 30 days,
  Critical only) cost about 10 seconds the first time and are kept 5 minutes.
  **Step I3 is built 2026-12-04** (EDR-PSIRT-02 section 9): the matches are stored by a
  background pass, so a read walks no inventory and compares no name, and the warm-up only
  keeps the opening view's answer. **Closed 2026-12-04 by the I3 VM check** (section 9.6):
  the 30-day view's first read after a restart is 1.2 seconds where it was about 10, with the
  matches on it; the 7-day view is 0.28 seconds; the warm-up takes 0.36 seconds where it took
  35. What is left is in the background and is not this item: one matching pass of about 33
  seconds every 10 minutes, which reads every release again (EDR-PSIRT-02 section 9.4).

- [x] **The nodes could ask Postgres for more connections than it allows** (id `OPS-PGPOOL-1`,
  2026-12-03, found on the test VM during the I2 check, S2: a full Postgres refuses every new
  connection, for every node and for the operator). pgx sizes a pool by the host's CPU count. A
  node holds up to three pools (its own database, the bus, the auth store), an unused connection
  is kept 30 minutes, and Postgres allows 100 by default. On a 24-CPU host the seven nodes could
  ask for about 400. Measured: 94 held, all idle (auth 47, governance 23, evidence 11, bus 6,
  knowledge 4, communication 3), and `psql` was refused with "remaining connection slots are
  reserved". The worker that was being checked held 4 of them, so it was not the cause; a
  restart with an open GUI page was the busy minute. **Fix built 2026-12-03:** every pool has a
  stated bound that does not follow the machine: `THEMIS_DB_POOL_MAX` (default 8) for a node's
  own database, 3 for the bus pool and 3 for the auth pool, so a full installation asks for at
  most 84 (`internal/platform/health/pool.go`, `internal/platform/auth/open.go`, every
  `cmd/<node>/main.go`). Each node logs `db pool bounded` at start. **Closed 2026-12-03 by the
  VM check:** all seven nodes active, six log `max_conns 8`; the installation held 43
  connections right after the restart, 46 half an hour later and 40 two hours later (auth 11
  to 13, evidence 9, governance 8, bus 6 to 8, knowledge 3 to 4, communication 2 to 3), every
  database inside its bound. The owner also raised `max_connections` to 400 on that VM.
  Raising `max_connections` on the server is the operator's other lever and needs no code.

- [x] **No metric for the PSIRT enrichment queue length** (id `PSIRT-ENRICH-METRIC-1`,
  2026-12-03, S4). The number of waiting records is on `GET /psirt/alerts` (`enrichment`) and
  in `psirt_source_statements.enrichment_state`, and the worker logs each pass, but there is no
  gauge to alert on. Add one when the queue has run on the estate long enough to know what a
  normal length is. EDR-PSIRT-02 section 8.4.
  **Done 2026-12-08** (EDR-PSIRT-02 section 25): gauge `themis_psirt_enrichment_queue{state}`.

- [ ] **PSIRT intelligence and triage** (id `PSIRT-INTEL-1`, owner 2026-12-01, feature). The
  alert does discovery, matching and showing in one page read, stores nothing and matches by
  name only. Design in EDR-PSIRT-02 (PROPOSED 2026-12-01): a slim stored index of every
  published CVE filled by a background worker with checkpoints, an enrichment queue, a
  matching ladder where only the engine gives a version verdict, candidates that become
  cards, a person-confirmed alias list, an owner and a triage state on the Finding, and the
  Overview as a projection. Owner answers Q1-Q4 recorded there. **Revision 2 (2026-12-01)**
  after the owner's review: a PSIRT Case of its own (one per issue, a workstream per product,
  linked to Findings), issue identity without a CVE, recorded and reversible correlation of
  source records, and the owner's policy answers P-1 to P-5. **Revision 3 (2026-12-01)**
  after a second review: every join into a Security Issue needs a person (the engine's alias
  handling for cards is unchanged), three identities (source record, world CVE index,
  Security Issue), the severity the opening rule reads, workstreams per associated product,
  a reason on every close, a duplicate check at report intake (P-6, P-7). Open choices O1-O6. Steps I0
  (this record) to I9, each on the owner's go. **Step I1 built 2026-12-03** (owner go, with
  O1, O2, O4, O5, O6 answered as proposed): the stored source records with history, the world
  index, the ingest worker, and the alert reading the index (EDR-PSIRT-02 section 7). **I1 VM
  check passed 2026-12-03** (section 7.6). **Step I2 built 2026-12-03** (owner go): the CVE.org
  enrichment queue (section 8). **I2 VM check passed 2026-12-03** (section 8.6);
  `PSIRT-LOOKUP-1` is closed, `PSIRT-COLD-READ-1` is what it left visible.
  **Step I3 built 2026-12-04** (owner "ok" on its ask the same day; section 9): two tables
  (`psirt_associations`, `psirt_aliases`, Knowledge migration 17), a background matching
  (`THEMIS_PSIRT_MATCH_INTERVAL`, 10m) that stores each tie with its strength 1 to 4, the alert
  reading those rows, `GET` and `POST /psirt/aliases` (admin only), and on the card a strength
  label per match with "Confirm" and "Not ours". **I3 VM check passed 2026-12-04** (section
  9.6): 6,400 ties stored by the first pass, the 30-day read at 1.2 seconds, and an alias
  statement retiring, raising and restoring the same rows; `PSIRT-COLD-READ-1` is closed. Next: I4,
  which needs its own ask (a domain-model change, gate F4, and the record correction first).
  **The record correction is made (2026-12-04, EDR revision 19):** D9 now says that the
  transaction which takes a contested row first decides, states the isolation level, the failure
  paths, the bounds and the pinned startup order, and counts the I4 regression as 13 scenarios /
  24 test cases. It raises two owner choices asked with I4: **O12** (a change binds from its own
  commit onward) and **O13** (the defaults of the three bounds).
  **Owner 2026-12-04: I3 to I9 are taken up in one go**, with no separate go per step. The
  ask before a step that adds a table, an API or a domain model stays (I3, I4, I5, I9), the
  gates F1 to F4 stay, and O3 and O7 to O10 were put to the owner together and answered as
  proposed (EDR-PSIRT-02 section 5). **The small items
  wait until I9 is done** (owner, same day): `PSIRT-RETAIN-1`, `PSIRT-BACKFILL-1`,
  `PSIRT-ENRICH-METRIC-1`, `KN-NVD-PACE-1`, `PSIRT-BULLETIN-ACTOR-1`, and the bulletin VM
  check B3 (`GUI-PSIRT-1`).
  **Owner 2026-12-04: "go I4, 5, 6, 7"**, and **O12 and O13 answered as proposed** the same day.
  **Step I4, part 1, built 2026-12-04** (section 10): the assessment contract of D9. A verdict
  is written only if the card, the release's inventory and the judging generation it was computed
  from are still current at the commit. Knowledge migration 18 (tables
  `release_inventory_versions`, `active_verdict_generation`, `verdict_fence_audit`, six columns
  on `faultline_matches`), a closed reason code beside every verdict, `GET /verdict-fence` and
  two admin routes to hold the estate at an older judging generation and to let it go, three
  settings, and the 24-case locking regression on a real database. **VM check passed 2026-12-04**
  (section 10.6: all 19,318 occurrence rows re-judged once, every one with a reason code, nothing
  announced for it).
  **Step I4, part 2, built 2026-12-04** (section 11): a match the engine is asked about gets its
  CVE's card fetched through the existing gather and the engine's version verdict. "Same
  package" and "Confirmed name" by themselves, "Name only" after an admin's "Check"
  (`POST /psirt/checks`). Affected and cannot tell are recorded as an occurrence and open a
  Finding over the existing path; not affected is kept on the match and opens nothing. A new
  SBOM and an alias statement wake the loop. Knowledge migration 19 (table `psirt_card_gathers`,
  ten columns on `psirt_associations`), setting `THEMIS_PSIRT_GATHER_LIMIT` (20). **Its VM check
  (task 4.15) was run 2026-12-04** (section 11.6): the mechanics pass; after two passes 71
  affected, 8 not affected, 103 cannot tell; 21 of 41 fetched cards state no range
  (`PSIRT-GATHER-RANGE-1` below); a new SBOM judged at once was not seen on the VM yet. The
  owner let the automatic fetch run on the VM.
  **Step I5, part 1, built 2026-12-04** (section 12): the PSIRT Case in Governance. One case per
  CVE, a workstream per product, release exposures with their evidence (the engine's matches
  from Governance's own Findings, the candidates from Knowledge's new
  `GET /psirt/associations?cve=`), the closing guard, reopening, the account of a workstream
  that is not done, and a triage state per CVE. API only, every write admin only. Governance
  migration 33 (six `psirt_` tables, `finding_components.verdict_reason_code`). A person opens
  a case. **Its VM check (task 5.8, the part-1 half) passed 2026-12-04** (section 12.6; one
  product on the VM, so a case across two products rests on the tests).
  **Step I5, part 2, built 2026-12-04** (section 13): the rule that opens a case by itself
  (D13), a stored setting that is off until a person switches it on over
  `PUT /psirt/case-rule`, with the triggers "severity High or Critical" and "known exploited".
  A new match, a known-exploited change and a severity change are recorded as case signals
  (only when the CVE has a case or the rule is on) and settled by a worker: a case opened with
  its recorded trigger, an open case brought in line, a closed case reopened on a new exposure
  or shown the change. Open cases are also refreshed every
  `THEMIS_PSIRT_CASE_REFRESH_INTERVAL` (1h). Governance migration 34 (`psirt_case_rules`,
  `psirt_case_signals`). **The first look of its VM check passed 2026-12-04** (section 13.6);
  a case opened by the rule and a refresh without a person need time to show.
  **Step I6, part 1, built 2026-12-04** (section 14): the case pages in the React GUI
  (`#/psirt/cases`): the list, one case with its workstreams, exposures and grouped history,
  the admin's acts, the case rule and the signals. GUI only. **Its look on the VM is not done
  yet.**
  **Step I6, part 2, built 2026-12-04** (section 15): the Overview as a projection (D8).
  Knowledge `GET /psirt/alerts` gains `window` (published, updated, associated),
  `min_severity=unscored`, and per alert `known_exploited` (carded CVEs only) and
  `incomplete`. Governance gains `GET /psirt/overview?cves=` (triage state, case and Findings
  with their Position per CVE, and the case counters). The PSIRT card shows the counters, the
  filters, the triage state and the case of a row, the engine's verdict and the Position as
  two filters, and the completeness note of O9. No new table. **Its look on the VM is not
  done yet** (its API half passed 2026-12-04, EDR section 15.5). `PSIRT-GATHER-RANGE-1`: the
  owner chose CVE.org only, as a gap filler, and it is **built (2026-12-04, EDR section 16);
  its VM check passed 2026-12-05 (section 16.7).**
  **Step I7 built 2026-12-07** (section 17): Red Hat's list of security advisories as one more
  source of the world index, behind its own switch `THEMIS_PSIRT_ADVISORIES` (off by default).
  One advisory is one stored record that names its CVEs. The vendor's severity word is shown
  beside the vendor and never turned into a score; a CVE no source has scored is listed at the
  band of the word (**O14, answered 2026-12-07 as proposed**). A CVE that only an
  advisory names is asked about at CVE.org and takes its own date once known. No table; three
  optional fields on `GET /psirt/alerts`. **Its VM check (task 7.4) passed 2026-12-07**
  (section 17.6): 1,869 advisories stored, 2,923 CVEs named, 3 CVEs of the last 7 days listed
  on the vendor's word alone. One finding, `PSIRT-ADVISORY-TIES-1` below.
  Next: I8 (not in the owner's go for I4 to I7).

- [x] **A card fetched for a PSIRT match states no version range** (id `PSIRT-GATHER-RANGE-1`,
  2026-12-04, found by the I4 part 2 VM check, S2). The fetch asks NVD and Red Hat. For a new
  CVE neither may state a range yet, so the engine answers "cannot tell" (`no_range`) and, by
  D5, a Finding opens for a person to judge by hand. Measured on the VM: 21 of 41 fetched cards
  state no range (NVD answered for all 41, Red Hat for 40), giving 84 `no_range` answers beside
  71 affected and 8 not affected. Two sources that could state a range are not asked: the
  CVE.org record already stored for the CVE (its `affected` versions) and OSV by CVE id.
  Wanted: the owner's choice of which source joins the fetch and at which precedence. A range
  source is a feed change, so it needs its own ask. First step when it is taken up: measure,
  read-only, how many of the cards with no range CVE.org and OSV would fill. The owner let the
  automatic fetch run on the VM meanwhile. EDR-PSIRT-02 section 11.6.
  **Measured 2026-12-04:** of 174 fetched cards 53 state no range; CVE.org states a range for
  52 of them, OSV for 6, and all 6 are among the 52. **Owner choice 2026-12-04: CVE.org only,
  as a gap filler** (its range is taken only when NVD and Red Hat state none, and never
  overrides them). **Built 2026-12-04** (EDR section 16): a second measurement found a
  comparable "affected" bound for 82 of the 84 cards with no range by then; the gather asks
  CVE.org last and only for a card with no range; the translation takes the safe side. No
  table, no API change, no setting. **VM check passed 2026-12-05** (EDR section 16.7): 83 of
  the 84 cards with no range gained one, 252 of 253 fetched cards state a range, and on the
  cards CVE.org filled 353 of 432 matches are answered by arithmetic. `no_range` is left on 5
  matches. What stays "cannot tell" is `no_range_for_world` (`KN-RANGE-NAME-1` below).

- [ ] **The engine compares the name of a range's product as it is spelled** (id
  `KN-RANGE-NAME-1`, 2026-12-04, seen while building the CVE.org gap filler, S3). A range with no
  ecosystem speaks about a component only when its product name equals the component's name or
  source package exactly (`value.SelectRanges`). NVD names a product by its CPE spelling, a CNA
  as it likes, and a component by its package name, so a card can state a range and still
  answer "cannot tell" (`no_range_for_world`; 19 such answers on the VM at the I4 check, and
  **248 of the 1,282 matches of the fetched cards on 2026-12-05**, 79 of them on cards CVE.org
  filled; with `no_range` nearly gone this is now the largest group of "cannot tell", and the
  count does not say how many are a spelling and how many truly another product). The gap
  filler stores CVE.org's name in three spellings to get by; NVD's statements are stored in one.
  A card that states a range for another spelling is also not a gap, so CVE.org is not asked
  about it. Wanted: one normalized comparison of names in `SelectRanges`, the PSIRT ladder's own
  (`NormalizeProductName`), and for a confirmed alias the source name the alias names. It
  changes verdicts of every source, so it needs a new judging generation and the owner's go.
  EDR-PSIRT-02 section 16.4, readings 5, and 16.5 item 2.

- [ ] **A failed read of CVE.org during a card fetch is not tried again by itself** (id
  `PSIRT-GATHER-RANGE-RETRY-1`, 2026-12-04, left out on purpose, S4). The card is there, so its
  fetch record reads `found` and the pass does not come back; the card keeps no range until
  NVD states one or an operator gathers the CVE again. The same holds for a card fetched
  before the gap filler existed. Wanted: the fetch record remembers that the range was asked
  for and not answered, and the pass asks again with the waits it already uses. EDR-PSIRT-02
  section 16.4, readings 6 and 7.

- [ ] **Two different products that share a name are tied by a confirmed name** (id
  `PSIRT-ALIAS-SAME-NAME-1`, 2026-12-04, seen in the second range measurement, S3). On the VM
  52 of the 84 fetched cards with no range are the CVEs of a database server, tied to a Java
  driver that carries the server's name. With the gap filler those matches read "not
  affected", because the driver's version is outside every range of the server; the tie is
  still wrong, and a version of the driver inside a server range would read "affected".
  Wanted: the owner looks at that name in the alias list and rejects it for the driver's
  package identity (the alias list already keeps a rejection; `PSIRT-ALIAS-GUI-1` is the page
  for it). EDR-PSIRT-02 section 16.1.

- [ ] **Findings from before step I5 carry no reason code** (id `PSIRT-CODE-MIRROR-BACKFILL-1`,
  2026-12-04, left out of I5 part 1 on purpose, S4). Governance stores the engine's reason
  code beside the verdict it mirrors from the day of migration 33. Knowledge did not announce
  the one-time re-judge of step I4, so an older Finding's component reads
  `version_status: unknown` (a cleared one `not_affected`) until its verdict next changes. A
  case's exposure fills the gap from Knowledge's answer where Knowledge can be read. Wanted: a
  one-time pass that reads the codes from Knowledge per release, the way the range re-judge
  catches up. EDR-PSIRT-02 section 12.3, reading 8.

- [ ] **A PSIRT case read is not confined to a product** (id `PSIRT-CASE-READ-SCOPE-1`,
  2026-12-04, left out of I5 part 1 on purpose, S4). Every case write is admin only. A read
  key of any scope reads a case whole, with every product's workstream, as it reads any
  Governance record today. Wanted when product-scoped people use the case pages (I6): show a
  product-scoped reader its own product's workstream and only the count of the others.
  EDR-PSIRT-02 section 12.4.

- [ ] **A case opened on an original score does not name the feed** (id
  `PSIRT-CASE-RULE-SOURCE-1`, 2026-12-04, left out of I5 part 2 on purpose, S4). D13 asks for
  the original score "with that source named". A case the rule opens records the trigger, the
  value and the Finding it was read from, and says whether the severity was owner-set; for an
  original score it does not say which feed supplied it, because Governance does not hold that
  name. Wanted: the source of the selected score carried on the Finding (it is known in
  Knowledge), then written into the opening. EDR-PSIRT-02 section 13.3, reading 7.

- [ ] **A person setting a higher severity does not trigger the case rule** (id
  `PSIRT-CASE-RULE-OWNER-SEV-1`, 2026-12-04, left out of I5 part 2 on purpose, S4). The case
  signals come from a new match and from an enrichment. An owner-set severity is written on
  another path and raises no signal, so a Finding a person raises to High opens no case by
  rule until something else happens to the CVE. Wanted: a `severity` signal from the
  owner-severity write. EDR-PSIRT-02 section 13.3, reading 8.

- [ ] **Settled case signals are kept for ever** (id `PSIRT-CASE-SIGNAL-RETAIN-1`, 2026-12-04,
  left out of I5 part 2 on purpose, S4). Every signal recorded while the rule is on, or for a
  CVE with a case, stays in `psirt_case_signals` with its outcome. With the rule on, most are
  `none`. Wanted: a retention rule for settled `none` rows; it fits with `PSIRT-RETAIN-1`.
  EDR-PSIRT-02 section 13.4.

- [ ] **"Known exploited" is not stated for a CVE Themis holds no card for** (id
  `PSIRT-KEV-WORLD-1`, 2026-12-04, found building I6 part 2, S3). Exploit signals are gathered
  for cards only (EDR-KNOWLEDGE-01 D5), so on the Overview a CVE of the world index with no
  card has no "known exploited" mark, and the filter and the counter cover carded CVEs only.
  The API leaves the field out for such a CVE and the page says so in a hint: it is "not
  stated", never "no". Wanted: the known-exploited list read for the CVEs of the world index
  too, as a stored fact of the index. A feed change, so it needs the owner's choice.
  EDR-PSIRT-02 section 15.2 reading 5.

- [ ] **The new Overview filters show no count** (id `PSIRT-OVERVIEW-COUNTS-1`, 2026-12-04,
  left out of I6 part 2 on purpose, S4). "Our products" and "All world" show their count.
  "Awaiting investigation", "Known exploited", "Unscored or incomplete", "Recently updated"
  and "Newly associated" do not: three of them are another question to Knowledge, and a count
  on each would ask every question on every page load. Wanted, if the team asks for it: one
  read that answers the counts of every filter. EDR-PSIRT-02 section 15.3.

- [ ] **A world row cannot be triaged from the Overview** (id `PSIRT-OVERVIEW-TRIAGE-WORLD-1`,
  2026-12-04, left out of I6 part 2 on purpose, S4). The Overview asks Governance about the
  CVEs tied to our products, so only those rows show a triage state and its control. The API
  sets a triage state for any CVE. EDR-PSIRT-02 section 15.2 reading 2.

- [ ] **An account of a closed case cannot be corrected on the page** (id
  `PSIRT-CASE-GUI-ACCOUNT-1`, 2026-12-04, left out of I6 part 1 on purpose, S4). The API
  corrects a workstream's account on a closed case with a new version
  (`POST /psirt/cases/{id}/workstreams/{product}/disposition`) and takes who supplied the
  reason (`source`). The case page shows the accounts with their versions and has no form for
  either. EDR-PSIRT-02 section 14.3.

- [ ] **A request to check a name-only match cannot be taken back** (id `PSIRT-CHECK-UNDO-1`,
  2026-12-04, left out of I4 part 2 on purpose, S4). After an admin's "Check" the match stays
  one the engine is asked about until the match is retired ("Not ours", or the component leaves
  the release). The request is a recorded fact with who and when. Wanted only if a wrong click
  turns out to cost something: an occurrence it opened is judged like any other and a Finding
  is decided in Governance. EDR-PSIRT-02 section 11.4.

- [ ] **What was asked of the sources for a match has no page** (id `PSIRT-GATHER-VIEW-1`,
  2026-12-04, left out of I4 part 2 on purpose, S4). `psirt_card_gathers` holds, per CVE, the
  state (`found`, `not_found`, `failed`), the attempts, the last error and the next attempt.
  The alert states only why a match waits. Wanted: the attempts and the next attempt in the
  match's tooltip or on the CVE page, so "asked three times, nothing there, again on Friday"
  is readable without SQL. EDR-PSIRT-02 section 11.4.

- [ ] **"Cannot tell" is a reason code on an open row, not a state** (id
  `PSIRT-VERDICT-STATE-1`, 2026-12-04, left out of I4 on purpose, S3). The engine's third
  answer is read from `verdict_reason_code` (`version_unreadable`, `no_range`,
  `no_range_for_world`) on a row whose state stays open. A stored third state would change the
  three verdict columns Governance mirrors and every reader of them, so it needs its own ask.
  Wanted only if a reader turns out to need the state itself. EDR-PSIRT-02 section 10.4.

- [ ] **The verdict fence has no page** (id `KN-FENCE-GUI-1`, 2026-12-04, left out of I4 on
  purpose, S4). The estate's judging generation, whether a person pinned it and the audit of
  the changes are on `GET /verdict-fence`; holding and releasing it are two admin POSTs. Wanted:
  a small admin page that shows the fence and its audit and says which nodes do not assess. The
  two changes can stay on the API: a rollback is rare and deliberate. EDR-PSIRT-02 section 10.4.

- [ ] **Discards and refused input writes are logged, not counted** (id `KN-ASSESS-HEALTH-1`,
  2026-12-04, found building I4, S3: a node that keeps discarding looks healthy). The re-verdict
  sweep logs how many rows it gave up on, and a writer that could not take its row fails with an
  error that names the row and the stamp. Neither is a metric or a health row, so nothing
  alerts. Wanted: a counter for discards (stale, busy), one for input writes that gave up, and
  the fence's "this process does not assess" on the node's health. EDR-PSIRT-02 section 10.3,
  reading 14.

- [x] **Stored CVE.org records carry no package identity** (id `PSIRT-IDENTITY-BACKFILL-1`,
  2026-12-04, found building I3, S3: the "Same package" strength stays rare until it is done).
  Strength 2 of the PSIRT ladder needs the source to state a package identity. Only CVE.org
  does (`packageURL`, or `packageName` in the registry of `collectionURL`), and only a record
  read after step I3 keeps it. The CVE.org records stored before are asked again only while
  they still lack a score or names, at most 30 days. Wanted: one operator-started pass that
  asks CVE.org again about every stored CVE.org record, at the queue's pace, so the identity
  is stored for the history too. It belongs with `PSIRT-BACKFILL-1` (one history run, not
  two). EDR-PSIRT-02 section 9.3, readings 3 and 4.
  **Done 2026-12-08** (EDR-PSIRT-02 section 25): step 1 of the history run `THEMIS_PSIRT_HISTORY_FROM`.

- [ ] **A change to an advisory released more than 14 days ago is not seen** (id
  `PSIRT-ADVISORY-CHANGES-1`, 2026-12-07, left out of I7 on purpose, S3). The vendor's advisory
  list cannot be walked by change date, so the worker reads by release date only and reads the
  last 14 days again once a day. An advisory that gains a CVE or changes its severity later
  than that keeps its old statement. Red Hat publishes a list of changed advisory files with
  the time of each change (`changes.csv` of its CSAF directory, about 33,000 lines on
  2026-12-07), and the advisory list answers for one advisory id (both seen on the VM that
  day). A changes walk over the first, with the advisory then read again by its id, would
  close this. EDR-PSIRT-02 section 17.3, reading 5, and 17.6.

- [ ] **Red Hat's own CVE list is not a PSIRT source** (id `PSIRT-REDHAT-CVE-LIST-1`,
  2026-12-07, seen in the I7 probe, feature). Red Hat lists the CVEs it tracks with its own
  score and severity, most of them long before an advisory ships: in 3 days, 86 CVEs, all
  scored, 3 with an advisory. Read as a source it would give a vendor score beside NVD's for a
  CVE NVD has not scored yet. It is one more outbound read and one more reader behind
  `app.WorldSource`; its records would be the CVE's own (keyed by the CVE id). EDR-PSIRT-02
  section 17.6.

- [ ] **Vendor advisories add many "Name only" ties for old CVEs** (id
  `PSIRT-ADVISORY-TIES-1`, 2026-12-07, measured by the I7 VM check, S2: it drowns the "newly
  associated" view and the tie counts). The matching ties every index line that has names. An
  advisory names the packages it ships for every CVE it fixes, however old, and a Red Hat based
  estate carries those packages. Measured on the VM one hour after the switch: rung 4 went from
  4,399 to 18,728 ties; 8,583 of the new ones rest on a Red Hat package name, over 853 CVEs
  (the kernel packages alone, about 340 CVEs each); about 5,700 more were not traced (likely
  the CNA names of the CVE.org records fetched for the named CVEs). Rung 1 went from 2,181 to
  10,184 with no new match: engine matches of old CVEs that now have an index line. Such a
  rung-4 tie opens no Finding, raises no case signal and is not judged by itself, and the
  default 7-day view is not flooded (20 rows tied to our products). **Owner choice
  2026-12-07: tie an advisory's names only for a CVE published in the last 30 days or one no
  other source holds yet. Built the same day** (`domain.NamingRecordNamesTie`); **VM look
  passed the same day** (task 7.5): ties on a Red Hat package name 8,583 -> 1,475, 5,636
  retired `no_longer_tied`. The 5,700 are traced: names of the CVEs' own CVE.org records (CNA
  vendor names), fetched by the queue for the CVEs the advisories named; own-record names tie
  by design, so the change does not touch them. **Open (owner choice, not asked yet):** whether
  to limit those too, for an old CVE that is in the index only because an advisory named it.
  EDR-PSIRT-02 section 17.3 reading 12, and 17.6.

- [ ] **An advisory gives no package identity, so its names are never judged automatically**
  (id `PSIRT-ADVISORY-IDENTITY-1`, 2026-12-07, left out of I7 on purpose, feature). The list
  names builds, not package URLs, so an advisory ties on rung 4 only. The full CSAF document of
  an advisory states product identifiers; reading it (one fetch per advisory) would give rung
  2 ties and with them the automatic card fetch and the engine's version verdict. EDR-PSIRT-02
  section 17.3, reading 11.

- [ ] **The PSIRT Overview no longer says what it cannot vouch for** (id `PSIRT-COMPLETENESS-1`,
  owner 2026-12-08, S3). The owner removed the on-page note (EDR-GUI-02 D18, EDR-PSIRT-02 O9
  note). The limitation itself is unchanged: while `KN-CLAIM-1` (a component that carries a
  flaw may be classed as scope only and leave the queue) and `GOV-MIRROR-1` (Governance's copy
  of the engine's verdict may lag) are open, an empty PSIRT list is not proof that nothing is
  exposed. Close this when both are closed; review at the latest on 2027-03-01 (the O9
  acceptance).

- [ ] **Two PSIRT counters wait for step I9** (id `PSIRT-COUNTERS-I9-1`, 2026-12-08, S4).
  "Consolidations outstanding" and "Issues awaiting a case" (D8) are no longer shown as "not
  counted yet" (EDR-GUI-02 D18). When I9 counts them, add them as numbers beside the triage pie
  (they overlap the pie's whole, so not as slices).

- [ ] **No page for Security Issues** (id `PSIRT-ISSUE-GUI-1`, 2026-12-08, left out of I9 part
  1 on purpose, S3: the routes exist). `GET /psirt/issues?cve=` and `GET /psirt/issues/{id}`
  on Governance show an issue with its identifiers, merges, cases and proposed joins; the
  joins, merges and their splits are admin `POST`s with a reason, called with `curl`. A panel
  on the PSIRT case page (identifiers, proposals with a Join button, merge and split) would do.
  EDR-PSIRT-02 20.3.

- [ ] **No button to consolidate two PSIRT cases** (id `PSIRT-CONSOLIDATE-GUI-1`, 2026-12-08,
  left out of I9 part 3a on purpose, S3: the route exists). The case page says when another
  open case is about the same issue; the consolidation itself is
  `POST /api/v1/psirt/cases/{survivor}/consolidate` with `duplicate_case` and `reason`, called
  with `curl`. A "Consolidate into this case" button beside the notice would do. EDR-PSIRT-02
  22.3.

- [ ] **A PSIRT case notice cannot reach the named owner** (id `PSIRT-CASE-NOTICE-OWNER-1`,
  2026-12-08, left out of I9 part 3b on purpose). O10 names the case owner as the audience of
  `psirt_case_opened`, but a case owner is a free-text name with no address, and a rule-opened
  or required case has none. The two kinds go to the audience of their route
  (`psirt_case_opened=` / `psirt_case_required=` in `THEMIS_COMMUNICATION_WEBHOOK_ROUTES`).
  Mailing the owner needs a mapping from an owner name to an address. EDR-PSIRT-02 23.2.

- [ ] **No page for customer report intake** (id `PSIRT-REPORT-GUI-1`, 2026-12-08, left out of
  I9 part 2 on purpose, S3: the routes exist). Filing a report (`POST /psirt/reports`, after
  `GET /psirt/reports/duplicates` shows the possible duplicates), the queue of issues waiting
  for a case (`GET /psirt/case-required`), opening the case of an issue
  (`POST /psirt/issues/{id}/case`) and the outcome of a report exposure are reached with
  `curl`. A "File a report" form with the duplicates shown before Save, the queue on the PSIRT
  page, and an outcome menu on each report exposure would do. EDR-PSIRT-02 21.3.

- [ ] **No page for PSIRT summaries that wait** (id `PSIRT-NOTICE-GUI-1`, 2026-12-07, left out
  of I8 part 2 on purpose, S3: the routes exist). `GET /api/v1/psirt-notices/waiting` on
  Communication lists the releases whose PSIRT summary waits because the Registry cannot name
  them, with the tries, the first failure, its age and `stuck`; `POST
  /psirt-notices/releases/{release_id}/undeliverable` (admin, reason) closes them. A row on the
  Feeds page beside webhook health would do. EDR-PSIRT-02 19.3.

- [ ] **No button to tell a PSIRT tie's state again** (id `PSIRT-ANNOUNCE-GUI-1`, 2026-12-07,
  left out of I8 part 1 on purpose, S3: the route exists). `POST
  /psirt/associations/{id}/announce` is admin only and takes a required reason; it is called
  with `curl`, and the tie's id is read from `GET /psirt/associations?cve=`. A button on the
  CVE's row of the PSIRT case page, asking for the reason, would do. EDR-PSIRT-02 18.3.

- [ ] **Only Red Hat's advisories are a PSIRT source** (id `PSIRT-ADVISORY-VENDORS-1`,
  2026-12-07, left out of I7 on purpose, feature). `THEMIS_PSIRT_ADVISORIES` knows one vendor.
  The generic CSAF directories of `THEMIS_VEXFEED_URLS` and the other distro feeds are read for
  cards only. Each further vendor is one more reader behind the same port (`app.WorldSource`)
  and one more name of the setting. EDR-PSIRT-02 section 17.4.

- [ ] **The daily PSIRT mail does not say how many name-only ties wait in all** (id
  `PSIRT-MAIL-NAME-TOTAL-1`, 2026-12-28, S4). Since EDR-PSIRT-02 26.3 the mail lists the day's
  new High and Critical CVEs tied by a name only. The ties in force of older or lower-rated CVEs
  (several hundred on the estate) are counted nowhere in the mail. It needs a count read on
  Knowledge (an API change) and one line in the mail.

- [ ] **AI first look at a Finding that breached its SLA** (id `AI-TRIAGE-1`, 2026-12-30, S3,
  design agreed; T1-T3 built, **T4 VM check open**). At breach, for Critical and High only,
  a Governance worker asks the AI once and stores the answer as an AI proposal; a person still
  decides, the SLA clock and the breach are untouched. Skips a Finding that already holds an
  open vendor or rule proposal. 50 asks a day, off by default, one daily summary to the
  operations audience. Steps T1 (Governance: migration, worker, switch), T2 (GUI badge and
  filter), T3 (daily summary), T4 (VM check). EDR-AITRIAGE-01.
  **T1 done 2026-12-30:** migration 38 (`ai_triage_outcomes`), the worker, `GET /ai-triage`,
  the two settings; safeguards A1-A6 each under a named test.
  **T2 and T3 done 2026-12-30:** posture rows carry `ai_triage`, a proposal carries
  `origin: sla_breach`, the release list has the "AI triaged" badge and filter, the decision
  page says "after SLA breach"; one daily mail to the operations audience
  (`THEMIS_COMMUNICATION_AI_TRIAGE_MAIL_AT` / `_TZ`). Open: the VM check
  (`phase3-pending-tests` section 3h), an estate-wide list of AI-triaged Findings (the mail has
  no link because of it).

- [ ] **How many waiting system proposals on breached Findings could be signed today is not
  measured** (id `AI-TRIAGE-SIGN-1`, 2026-12-30, S3). On the beta estate 1,339 of 1,621
  breached, undecided Critical and High Findings hold an open vendor or rule proposal that
  nobody signed. `scripts/vex-accept-applicable.sh` and `scripts/range-accept-provable.sh` in
  dry-run would say how many qualify. EDR-AITRIAGE-01 AT-1.

- [x] **No page for the PSIRT alias list** (id `PSIRT-ALIAS-GUI-1`, 2026-12-04, left out of I3
  on purpose, S3: a wrong "Not ours" can only be taken back on the API). The card states an
  alias from a row ("Confirm", "Not ours"). The list in force and its history are on
  `GET /psirt/aliases` (`?history=true`) and nowhere in the GUI, and a rejected pair leaves the
  row it was stated from, so the way back is `POST /psirt/aliases` with a new statement.
  Wanted: a list of the statements in force with who, when and why, each with its history and
  a way to state the opposite. Admin only, like the write. EDR-PSIRT-02 section 9.4.
  **Done 2026-12-08** (EDR-PSIRT-02 section 25): Settings tab "PSIRT aliases", admin only.

- [x] **Retention of PSIRT index rows is answered and not enforced** (id `PSIRT-RETAIN-1`,
  2026-12-03, S4 today). The owner answered O1 and O5 of EDR-PSIRT-02: an index row is kept 13
  months, and a row, a source record or any of its history that a candidate, a card, a join, an
  alias or a case refers to is never pruned. Step I1 prunes nothing. No row can be 13 months
  old before 2028-01, and nothing points at an index row until I3, I5 and I9 exist, so the one
  rule that matters could not be tested yet. Build the pruner when the first thing that can
  point at a row exists, with a test that a referenced row survives at any age.
  **Done 2026-12-08** (EDR-PSIRT-02 section 25): daily pass, `THEMIS_PSIRT_RETAIN_MONTHS`, Governance `GET /psirt/references` read first; nothing is pruned without it.

- [x] **A longer PSIRT history is a separate run that does not exist yet** (id
  `PSIRT-BACKFILL-1`, 2026-12-03, feature). The owner answered O6 of EDR-PSIRT-02: history
  beyond the first 30 days is an operator-started run. Step I1 reads `THEMIS_PSIRT_BACKFILL_DAYS`
  on the first run only, and the modified-date walk takes in no record published before the
  covered range. To build: a one-time run that walks an older publish-date range in one-day
  slices and then moves the covered start back, with its own progress line.
  **Done 2026-12-08** (EDR-PSIRT-02 section 25): `THEMIS_PSIRT_HISTORY_FROM=YYYY-MM-DD`, NVD only.

- [x] **Every NVD client paces itself, so together they can pass NVD's limit** (id
  `KN-NVD-PACE-1`, 2026-12-03, S3). The per-CVE enrichment, the gather, the latest-published
  read, the optional discovery and now the PSIRT worker each build their own NVD client, and
  the request gap is kept per client. With one key NVD allows 50 calls in 30 seconds for all
  of them together. A refused call fails its sweep or slice and is retried, so nothing is
  lost, but a busy hour is slower than it needs to be. Fix: one shared pacer per NVD base URL
  and key.
  **Done 2026-12-08** (EDR-PSIRT-02 section 25): one pacer per base URL and key.

- [x] **Bulletin history names the dashboard key, not the GUI user** (id
  `PSIRT-BULLETIN-ACTOR-1`, 2026-11-24). A bulletin changed in the GUI is recorded with the
  dashboard's node key as its actor, like every GUI write (EDR-GUI-01 D4). Fix with key
  pass-through, or a verified operator name sent by the proxy. Also open: a GUI view of a
  bulletin's history, and product-scoped editing (EDR-PSIRT-01 R2).
  **Done 2026-12-08** (EDR-PSIRT-02 section 25): `X-Themis-Operator` from the dashboard session; recorded as `key:<id> operator:<name>`; history shown in the edit form. Product-scoped editing stays open (EDR-PSIRT-01 R2); other writes: `GUI-OPERATOR-ACTOR-1`.

- [ ] **Most GUI writes still record only the dashboard's key** (id `GUI-OPERATOR-ACTOR-1`,
  2026-12-08, S4). Since `PSIRT-BULLETIN-ACTOR-1` the dashboard forwards the signed-in person in
  `X-Themis-Operator`, and Knowledge records it on bulletin changes and alias statements. Every
  other write (Governance decisions, cases, issues, the rebuild policy) still records
  `key:<dashboard key>`. Wanted: the same `key:<id> operator:<name>` where a node records an
  actor, or per-operator key pass-through (EDR-GUI-01 D4 v2). EDR-PSIRT-02 section 25.3.

- [x] **AI recommendation on the decision page** (id `GUI-AI-DECIDE-1`, owner 2026-11-24).
  The new GUI could not ask the AI for a position. The decision page now has an **Ask the AI**
  button (never asked on opening), puts the answer into the form on request (asking first when
  the form holds values), and records an unchanged fill as an acceptance of the AI's proposal
  (EDR-GUI-02 D15). VM check 2026-11-25: the model answered (141 s and 24 s) and Governance
  recorded both proposals, but the page showed none. Cause: the page filtered proposals on
  status `pending`; Governance's word is `proposed`, so "Proposals waiting" had been empty in
  the new GUI since the page was built, and the test fixture carried the same wrong word.
  Fixed, with a seconds counter while the AI works. Open: re-check on the VM; the drawer's AI
  explanation still hides without a word when the AI is off (`GUI-AI-DRAWER-OFF-1`).

- [ ] **Copy a decision to picked releases** (id `GOV-COPY-1`, owner 2026-11-25, feature).
  One CVE decision copied once to the projects and releases the person picks, in the same
  product only; a target with its own decision may be picked and is replaced with a notice.
  Design in EDR-SYNC-01 revision 2 (D9-D12). **C1 (Governance) built 2026-11-25**: `copy_to`
  on the decision, the pick list (`scope-targets?scope=product&all=true`), the one-time copy
  on the scope sweep, governance migration 000026; see the C1 realization note; VM check PASS 2026-11-25. **C2 (GUI) built
  2026-11-25**: "Copy to" pick list on the decision page in place of "Applies to", asks before
  a decision is replaced. **C4 built 2026-11-25** (the owner-set severity goes with the
  copy). **C3 VM check PASS 2026-11-26** (a real copy from the GUI to 14 more Findings, owner's
  word; see the C3 note). Open: a link from a copy to its source.

- [ ] **Owner-set severity** (id `GOV-SEVERITY-OWNER-1`, owner 2026-11-25, feature). The
  product owner decides the severity that counts for the product, whatever the original score
  says. Design: EDR-SCORING-01 section 7.1 (OS1-OS6, PROPOSED 2026-11-25), the first part of
  step S6. The owner sets a level or changes CVSS metric values, Themis computes the score
  either way; any release under the product from a pick list; admin now, product security
  lead later; copies along with a decision; a later change of the original flags it for
  review. Steps V0 (docs) to V4 (VM check), each on the owner's go. The level rule
  (OS1 item 2) was settled by the owner on 2026-11-25.
  **V1 (Governance) and V2 (GUI) built 2026-11-25**: governance migration 000027, the
  `/findings/{id}/severity` routes, the read columns priority and deadline use, the "Severity"
  card on the decision page; see the realization note in section 7.1. **V3 built 2026-11-25**:
  the "severity to review" notice when the original changes (derived on read, with "Keep it"),
  and the severity travelling with a copied decision. **V4 VM check 2026-11-26, part done**:
  migration 27 and the reads from the GUI pass; a save from the GUI is still to be shown (see
  the V4 note in section 7.1). Open: the rest of V4, an event when a severity is set, offering
  the severity with a roll-forward proposal on a later upload.

- [ ] **The pick list of releases is slow** (id `GOV-COPY-PICKLIST-SLOW-1`, found 2026-11-26
  on the test VM, S3). Opening "Copy to" on the decision page, or "Also set on" in the
  Severity card, took about 16 seconds for one CVE. `ScopePropagation.CopyCandidates` loads
  each sibling Finding and asks Registry for its owners one at a time. Fix idea: read the
  siblings in one query and ask Registry once per release (or keep the answers for the
  request). Measure first on the VM, with the count of siblings.

- [ ] **The severity form is easy to miss** (id `GUI-SEVERITY-FORM-1`, found 2026-11-26, S4).
  On the decision page the owner recorded the decision and took the severity as saved with
  it; the severity form opens only after "Set severity" and has its own Save. To decide with
  the owner: open the form by default for an admin, or say on the card that it is saved
  apart from the decision.

- [ ] **A model that is not in memory can cost the whole AI wait** (id `AI-COLDSTART-1`, found
  2026-11-26 on the test VM, S3). "Ask the AI" answered "Intelligence unreachable" after the
  full 300 seconds, twice, with 0 tokens. The model server was up, the model was installed
  and fast when asked directly (the same chat call in JSON mode answered in about 3 seconds),
  but it was not loaded in memory at that time. After one direct call had loaded it, the GUI
  got its answer again. The cause is not proven: the model server's log of the failed calls
  was not captured. Next time: read that log straight after the error. Possible fixes: keep
  the model loaded (`OLLAMA_KEEP_ALIVE=-1` on the model server), or have the Intelligence
  node warm the model at start; and the message could tell "the model did not answer in
  time" apart from "the node is unreachable".

- [ ] **Edit configuration from the GUI** (id `GUI-CONFIG-EDIT-1`, owner 2026-12-08, feature,
  to be discussed). The owner wants an admin page that edits whatever configuration can be
  edited. Open point: each node keeps its own configuration (`/etc/themis/<node>.env`) and the
  nodes will run on different hosts, so the page cannot simply write one file. Not designed;
  talk with the owner first (EDR-GUI-02 D18 point 5).

- [x] **Link the new user guide** (id `GUI-USER-GUIDE-1`, owner 2026-12-08; done 2026-12-22).
  The guide is `docs/USER-GUIDE.md`. The GUI build turns it into one static page
  (`web/dashboard/scripts/guide.mjs`, served at `/next/guide.html` under the GUI's CSP) and the
  top bar's User guide link opens it in a new tab, so the guide shown is the guide of the
  running version. A link in the guide to no heading fails the build. Build-only package
  `marked` (owner approved 2026-12-22). The `#/guide` page stays for old links and points to it.

- [ ] **Assessment-type detail per release** (id `GUI-ASSESS-TYPE-1`, owner 2026-11-23, later
  feature). The owner's reference table shows per-release assessment-type markers (five status
  dots next to the AUTO / MANUAL column). Deferred: the Vulnerabilities dropdown (EDR-GUI-02 D13)
  ships without them. Needs a definition of each assessment type and where Themis records it
  before any GUI work.

- [ ] **Layered CVSS scoring** (id `KN-CVSS-LAYERS-1`, S3 severity: the shown score does not
  match the vendor's or CNA's for the component). EDR-SCORING-01 (ACCEPTED 2026-11-21; domain
  model accepted by the owner 2026-11-19) + `openspec/changes/phase3-cvss-scoring`. Steps S1-S8,
  one PR each on the owner's go; S1-S5 (calculator, source ratings, CR/IR/AR, per-component
  assessment in shadow, read-only GUI panel) change no existing behaviour. Depends on
  EV-CURRENT-SBOM-1 (removal), GUI users and roles (S6 only).
  **S1-S5 DONE 2026-11-23**: merged #230-#234, VM check PASS (EDR 12.4). S6-S8 open.
  - [ ] **KN-CVSS-SWEEP-WAIT-1** (S4 follow-up, low): after all nodes restart together, the first
    assessment sweep starts before Knowledge answers; on the VM 16 of 1,058 Findings failed with
    "connection refused" and were assessed on the next run (nothing wrong written). Fix: let the
    first sweep wait (bounded) until Knowledge's read API answers, or retry failed Findings once.
  - [x] **AI-FIX-DATA-1** (owner report 2026-12-21, defect): the model was given the fix data
    as a bare list of version strings. No package beside a version, no advisory id, no vendor
    status, and fixes for other OS versions were left out without a word. Governance's
    assessment projection already carried `fixes` (package, vendor, version) and
    `vendor_statements` (status, advisory, fixed build, applicability); the Gateway's read
    client decoded neither. Fixed: the client decodes both, and `recommend_position` and
    `explain_vulnerability` print one `package → fix build` line per fix, the vendor statements
    that apply to the release's own components, and a count of what was left out and why.
  - [x] **AI-FIX-DATA-2** (from AI-FIX-DATA-1, measured on the estate 2026-12-21, defect): one
    CVE, four Findings, three on el8.10 modular builds and one on el9. Knowledge held the right
    builds and advisories for both majors. The el9 Finding's projection still carried (a) the el8
    module NEVRA `httpd:2.4-81000…` as a fix, because a module NEVRA has no `.elN` marker and the
    EL-major check failed open on it, and (b) four el8 module ranges and no el9 one, because
    `affected_ranges` was the card's flat union. Fixed in the Governance projection:
    `value.RPMModuleNEVRAMajor` places a module NEVRA, and ranges of another EL major than
    anything installed are left out. Display and grounding only; no verdict reads either.
    **Estate check 2026-12-21: PASS.** The el9 Finding lists five el9 fixes, no module NEVRA
    and no range; the el8 Finding keeps its el8 fixes and four el8 ranges.
  - [x] **AUTH-PERF-1** (measured 2026-12-21, defect): every request ran bcrypt against every
    active key and remembered nothing: 0.45 s of CPU per inter-node call. A score sweep kept
    one node at 160% CPU for most of an hour after a restart and starved the local model
    (0.3 tokens/s, every AI call `unreachable` at 300 s). Fixed: a verified token is not
    compared again while its key is active, unexpired and unchanged (EDR-SECURITY-01 note).
    **Estate check 2026-12-21, after the fix: PASS.** First call with a key 0.295 s, the next
    four 0.003 s each (0.45 s each before). With the score sweep running, the local model
    wrote 16.3 tokens/s (0.3 before) and `recommend_position` answered in 88 s.
  - [x] **AI-CPU-1** (measured 2026-12-21, deployment, no code): a CPU-only local model runs
    one thread per host core, so any busy neighbour makes generation collapse (the second half
    of what AUTH-PERF-1 showed). Estate, 24 cores, another node busy during every run:
    no split 16.3 tokens/s and `recommend_position` in 88 s; model limited to 16 cores but
    still 24 threads 0.07 tokens/s; 16 cores with 16 threads 20.4 tokens/s (12 threads 18.6,
    8 threads 14.5), then a steady 17.9 / 18.4 / 18.6 and `recommend_position` in 72 s.
    Rule written into INSTALLATION.md (Intelligence Gateway step).
  - [x] **AI-CPU-2** (measured 2026-12-21, deployment, no code): the model on its own host of
    the same size (24 cores, no GPU), nothing else running there. Thread test alone: 24 threads
    38.1 tokens/s, 22 = 36.0, 20 = 36.2, 16 = 33.3. Chosen: 22 threads. From the Themis host:
    32.2 / 31.6 / 31.6 tokens/s and `recommend_position` in 42 s (88 s with no split, 72 s with
    split cores on one host). Steps written into INSTALLATION.md.
  - [x] **AI-REASON-1** (found 2026-12-21, defect): with the model server unreachable
    (connection timed out) the Gateway logged `reason: insufficient` with an empty provider and
    model. `insufficient` means the model declined, so the operator looked at the prompt
    instead of the network. Fixed 2026-12-22: the timeout guard now ends as `provider_error`
    with a detail naming the timeout, and every other provider failure carries its (redacted)
    error as detail. Still a no-proposal outcome, never a blocked pipeline.
  - [x] **AI-ANSWER-1** (owner review 2026-12-21 of a live answer): the answer had the right
    fix builds but named no advisory, and said the flaw's conditions (a protocol and a lookup
    setting) "match" although nothing in the grounding says how a release is configured.
    Prompt rules added to `recommend_position` and `explain_vulnerability`: quote the advisory
    id given beside the fix build; never state a configuration condition as met, name it as
    "to check" and keep confidence at or below 0.7.
    **Estate re-ask 2026-12-22: two of three.** The answer names the advisory beside the fix
    build (the installed vendor's own id) and now says the configuration state "is unknown and
    cannot be assumed". It did NOT lower its confidence: still 0.95. See AI-ANSWER-3.
  - [x] **AI-EVAL-1** (found and fixed 2026-12-27, defect): `intelligence-eval` passed every
    decline and never read the expected answer, so a model that never helps scored 100%. It now
    compares the stance with the expected one (`promote --expect` states it when the logged one
    was wrong), replays the frozen precedents, and prints what an always-declining model would
    pass. Entries promoted earlier hold no stance and need promoting again. First estate
    baseline 2026-12-28: 9 of 11 (always `affected`: 5 of the 10 `recommend_position` cases).
  - [x] **AI-EVAL-2** (from the baseline, done 2026-12-28): the two
    failures were a vendor `not_affected` overruled by comparing a plain rpm with a module fix
    build (CVE-2020-14343), and a stance argued from a component of a past decision, not of the
    Finding (CVE-2023-47038). `recommend_position` now says that an applicable vendor
    `not_affected` settles the components it names, unless the vendor's evidence conflicts, and
    that only the Finding's own OPEN components count. Accept when both cases pass and no other
    case regresses.
    **Second step 2026-12-28:** with the whole prompt read, prompt rules alone still failed the
    perl case: the model did not see that the sub-packages are built from the source package the
    vendor named. Themis now does that match itself (`FindingAssessment.ComponentLines`) and
    labels each component SETTLED, CONFLICTING EVIDENCE, TO CHECK or OPEN. **Live 2026-12-28:
    12 of 12** (`num_ctx 32768`, `json_schema`), the conflicting openssl case still not cleared.
  - [x] **AI-ASKAGAIN-1** (owner, 2026-12-28): the decision page hid the ask button while an AI
    proposal waited, so an answer from before an update could only be replaced by rejecting it
    first. The button now stays, and the page says when the answer was given.
  - [ ] **AI-RAG-1** (opened 2026-12-29, measurement only): nothing scored the past-decision
    search on real decisions; `make e2e-embed` uses 12 made-up findings. `intelligence-eval
    search` now asks the production search about every indexed decision and counts how often a
    decision on the SAME CVE is returned. Read from the code: CVEs with the same packages and
    severity have identical search text, so the tie-break picks among them, and the exact-CVE
    lookup runs only when the similarity search returns nothing. **Estate baseline 2026-12-29:** 70
    decisions on 17 CVEs; the same CVE was in the top 5 for 63 of 63 and first for 61, and no
    two CVEs shared a search text. So "same CVE first" is not needed on this data. Next suspect:
    the search has no minimum similarity, so an undecided CVE is always shown five decisions,
    related or not. `search --open N` measures that. **Estate 2026-12-29,
    100 of 1461 open CVEs:** 443 of the 500 decisions shown shared no package, and 81 CVEs were
    shown nothing else. A minimum of 0.95 removed all 443 and kept 54 of 57 related ones; 0.75
    removed 15. `THEMIS_INTELLIGENCE_PRECEDENT_MIN_SCORE` adds that minimum, off by default. Set
    it on the estate only if the answer eval does not fall (`run --min 0` against
    `run --min 0.95`). "Shares a package" is a stand-in for relevance, not a person's judgement.
  - [ ] **AI-RUNAWAY-1** (found 2026-12-28 by the eval, code done, cause to confirm): with a
    32,768-token context one case never finished and hit a 15-minute limit; it takes 14 s with
    the small context. Suspected: in `json_object` mode a model can write blanks without end.
    An answer is now limited to 4,096 tokens and a cut one is a `provider_error` that says so.
    `THEMIS_LLM_RESPONSE_FORMAT=json_schema` holds the model to the exact shape. Live
    2026-12-28: the case did not hang again in either mode (34 s and 13 s), so the cause stays
    unconfirmed. Close when the live node has run with the limit and no hang is seen.
  - [x] **AI-CTX-2** (found 2026-12-28 by the eval, code done the same day, **HIGH**): the estate model ran with a
    context of 4,096 tokens. Ollama cuts a longer prompt and says nothing, so on a Finding with
    many packages the model never saw the Finding and argued from the past decisions at the end
    of the prompt. Measured: a question with 7 times the context used fewer tokens (2,310
    against 2,537). A model copy with `num_ctx 32768` reads all of it (152 s for the longest
    case). Estate step, done: `THEMIS_INTELLIGENCE_MODEL` points at the copy. Code step, done: the
    Gateway compares the prompt size the server reports with an estimate made from the text, and
    refuses the answer (`provider_error`, the detail says the question was cut). Ollama keeps
    about half the context when it cuts, so the gap is wide; a server that cuts to exactly its
    context, on a prompt barely over it, would not be noticed. AI answers on long prompts
    given while the limit was 4,096 are suspect.
  - [x] **VEX-PARTIAL-1** (found and fixed 2026-12-28, **HIGH**, EDR-VEX-02 D26/D27; proposals
    raised before the rule stay until a person rejects them, and are marked): the raise
    rule proposes `not_affected` for the WHOLE Finding when an applicable statement covers any
    one component (`coveringStatement`). It does not look at the other components, or at a
    statement or same-stream fix that disagrees. Measured on two openssl Findings: the fix build
    is newer than the installed one, yet `vex-accept-applicable.sh` lists both for acceptance.
    The script now skips those. The first live dry run found the rule also true of a Finding with no
    live component at all; corrected the same day (D26). Estate step: dry-run it after the upgrade and reject the marked ones.
  - [ ] **AI-MON-1** (owner 2026-12-28, plan step "monitoring"): what each AI call cost and
    answered is now stored per call (time, prompt and output tokens, stance, confidence,
    subject; migration 000006), exposed on `/metrics` (`themis_ai_invocation_duration_seconds`,
    `themis_ai_tokens_total`, `themis_ai_prompt_cut_total`) and reported by
    `scripts/ai-monitor.sh`, which joins it to what a person decided: accepted and rejected per
    prompt version, with limits that make it exit 1. The same numbers are on the GUI's
    **Settings, AI health** page (owner's choice 2026-12-29), over `GET /monitoring` on the
    Intelligence node; it reads the decisions from Governance per Finding (at most 200, newest
    first, and says how many it could not read). Open: a run on a schedule so a warning reaches
    someone, and adjusting the limits after two weeks of measuring.
  - [ ] **AI-ANSWER-3** (open, from the re-ask): a prompt rule does not hold the model's
    confidence down. If a ceiling is wanted it has to be a deterministic step after the
    answer, and that needs a rule for WHEN it applies that does not read the prose.
  - [ ] **AI-ANSWER-2** (open, from AI-ANSWER-1): tell the model whether the module the CVE
    text names is among the release's components; today it cannot know. Needs a look at how
    to derive that fact cleanly.
  - [ ] **AI-CPU-3** (open, low): Themis cannot state a thread count to the provider, so the
    count has to live in a model copy. A setting on the Intelligence node would remove that
    step; needs a decision because it changes the provider request.
  - [ ] **AUTH-PERF-2** (from AUTH-PERF-1, open, low): the active-key list is still one database
    read per request. Cheap beside bcrypt; measure after AUTH-PERF-1 before touching it, since
    it is what keeps revocation immediate.
  - [x] **AI-FIX-DATA-4** (owner rule 2026-12-21): a Rocky package was shown a Red Hat advisory
    id, because the Rocky sweep kept the fix build and dropped the advisory's name. A fix now
    keeps the advisory that shipped it, and the projection shows the installed vendor's own
    first, Red Hat's as the fallback (EDR-VEX-02 D25). Existing cards get the id when the Rocky
    sweep next reads them.
    **Estate check 2026-12-21: PASS for the fallback.** Every fix of the Rocky 9 Finding carries
    an advisory (the Red Hat one, from the applicable `fixed` statement); the Rocky id is still
    to be seen once the Rocky sweep has read the CVE again.
  - [ ] **AI-FIX-DATA-5** (from AI-FIX-DATA-4, open): the discovery feed's Rocky and AlmaLinux
    records carry their advisory id as the record id and are not read for it. Reading it changes
    every such Proposal's payload, so the next sweep would re-propose them all at once (the
    one-time load seen when the vendor was added). Decide: accept the one-time load, or heal the
    id at load from the record reference.
  - [ ] **GUI-SBOM-DOWNLOAD-1** (owner question 2026-12-21, open): the stored SBOM is served by
    `GET /evidence/{id}/document` and the GUI offers no way to fetch it. Add a download action
    beside Withdraw. Editing in place stays out: evidence is immutable (EDR-EVIDENCE-01), the
    correction path is download, fix, withdraw, upload.
  - [ ] **AI-FIX-DATA-3** (from AI-FIX-DATA-2, open, low): the el8 `fixed` vendor statement
    names the module NEVRA as its build, not the rpm build the advisory shipped; and el9 fix
    bounds for a Red Hat package carry vendor `rocky` (the discovery feed stated them). Both
    are true to their source and read oddly beside each other. Decide whether the statement
    should also carry the rpm build.
  - [ ] **AI-EXPLAIN-BAND-1** (low): `explain_vulnerability` text called CVSS 7.0 "medium"; in
    CVSS 3.1, 7.0 to 8.9 is "high". Seen on the VM 2026-11-23 (CVE-2023-47038). Ground the band
    word on the stored score band instead of letting the model name it.

- [x] **M4 Δ1 — Intelligence (AI Gateway) walking skeleton** — `phase3-intelligence`, `EDR-INTELLIGENCE-01`
  (Revision 2, D1–D13). **IMPLEMENTED + gated** (2026-07-18): one reactive capability `recommend_position`
  (affected/not-affected triage) end-to-end, pure Go, **disable-able** (D13 no-op gate) — `internal/intelligence/
  {domain,app,adapters}` + `cmd/intelligence` (stateless) + the Governance caller seam (`adapters/intelligence`
  client + no-op + on-demand `POST /findings/{id}/recommend`). Ollama (OpenAI-compatible) + fake provider;
  3-stage validation; read-API grounding.
- [x] **M4 Δ2–Δ4 — Intelligence, the rest of the harness** ✅ **PARENT CLOSED 2026-08-28**
  (checkbox ticked late under the tracking rule — every delta had already shipped: Δ2 2026-07-24,
  Δ3a 2026-08-04, Δ4a 2026-08-24, Δ4b + AUTO-VOL-1 live-verified 2026-08-26; R1 declared COMPLETE
  in PHASE3-STATUS). What the umbrella still holds, all demand-gated, tracked in the R-clusters
  not here: the deferred Δ4b refinements (analyst portfolio · event-reactive triggering · cloud
  tiers) and the consciously-replaced Δ3 Python/pgvector idea (all-Go won; Δ3a component-embedding
  design stays R5-deferred). Original plan text below for provenance.
  (`docs/engineering/THEMIS-AI-HARNESS.md`): **Δ2**
  typed Engine Dispatcher + Rule Engine + budget (4 scopes) + security/privacy admission; **Δ3** Python LLM
  engine (DSPy/LangGraph, a service behind the engine port) + RAG/Knowledge Engine (pgvector); **Δ4**
  autonomous engine + push seam + the LLMOps plane (prompt registry, golden datasets, A/B, model registry,
  capability promotion) + the operational store. Each additive behind the Δ1 seams; each safe because the
  plane is disable-able. **Δ2 is grilled + scaffolded (2026-07-24):** `EDR-INTELLIGENCE-01` **Revision 3**
  (Δ2 concrete cut, grounded component decisions C1–C7) + `openspec/changes/phase3-intelligence-d2`
  (proposal/design/tasks, 9 task groups) — **IMPLEMENTED + gated (9/9 groups, `make check` green, 2026-07-24)**.
  The grill narrowed Δ2 scope: budget =
  **meter only** (enforcement → G-AI-4), admission = **local-only** (classification/clearance → G-AI-5); plus
  the two-step `[Rule → LLM]` plan, the honest `insufficient` outcome, precedent-Positions grounding, and a
  which-step-decided provenance stamp.
  **Δ3a IMPLEMENTED + gated (A1–A6, 2026-08-04):** the RAG / Knowledge Engine, **all-Go, NO pgvector** —
  in-memory cosine over embeddings persisted in a plain-Postgres `intelligence` DB (`EDR-INTELLIGENCE-01`
  **Revision 4**; Book IV Ch 8 RC-1). Adds Intelligence's first datastore + first bus-consumer role (populates
  from Governance Position events, exactly-once). The plan is now `[Rule → Knowledge → LLM]`; the demo — a
  semantic precedent flips a recommendation — is the acceptance test. Still deferred: **Δ3b** (Python DSPy
  reasoning engine, only if a task needs it) + **Δ4** (autonomy + push + LLMOps). **R5** (embedding-model pick,
  leaning `nomic-embed-text`) pending the local Ollama eval.

- [x] **M5 — Event Infrastructure (the shared event bus)** — **DONE (2026-07-29)** on branch
  `phase3-event-infrastructure`. `docs/engineering/decisions/EDR-EVENTBUS-01.md` (D1–D11) +
  `openspec/changes/phase3-event-infrastructure/` (**43/43 tasks — all 10 groups EB-01…EB-11**), gated
  `make check` + `make e2e-pipeline` green. The platform-owned channel (`internal/platform/eventbus` +
  a `bus` database) now carries the full kernel `Envelope` between contexts: schema-guarded integration
  contract v1, `Publisher` → `bus.event_log`, gap-free stream `Reader` (txid watermark) + D8 stream-halt,
  per-consumer inbox (exactly-once **application**), stream/interest-set subscriptions, `cmd/knowledge` +
  readers in every cmd, and an in-process runner proving **SBOM → published-OpenVEX** black-box. The staged
  maturations are their own low-priority entries now (M5 shipped the stable contract, not the final mechanism):
  the **Kafka transport swap** (D1/D2), the **subject-aware scheduler** (D8 target — M5 halts the whole
  stream), and **explicit integration DTOs** (D9 target — M5 froze the current wire shapes as v1). See §C/§E.
  - **Progress (2026-07-28):** ✅ **Group 1 (EB-01)** — `internal/platform/eventbus` scaffold + `bus` database
    + `platform-eventbus-infra-only` depguard / `TestPlatformEventbusIsBusinessAgnostic` arch guard. ✅
    **Group 2 (EB-02)** — full kernel `Envelope` threaded through all four producers' outboxes
    (`000002_*_envelope` migrations rename the context-specific subject column and add
    `source_context`/`schema_ref`/`correlation_id`) and both inbound consumers (`Consumer.Handle(ctx,
    Envelope)`). Both gated (`make check` green). **Two M5-cut seams noted:** `schema_ref` is a placeholder
    (`= event type`) until Group 3 pins it; `correlation_id` is each context's own aggregate id (cross-context
    propagation deferred to the Group 9 e2e). **Next: Group 3 (EB-03)** — integration-contract v1 + per-event
    JSON-schema guard.
  - **M5 maturations (LOW — contract stable, mechanism evolves; not blocking):**
    - [ ] **Kafka transport swap (D1/D2).** Replace the Postgres event_log + cursor with a broker behind the
      same `Envelope` + Publisher/Reader ports; the inbox (exactly-once application) and per-subject ordering
      guarantees are transport-independent and carry over unchanged.
    - [ ] **Subject-aware scheduler (D8).** M5 halts the *whole stream* on a poison event; the architectural
      target isolates the halt to the failing `Subject` so unrelated aggregates keep flowing — replace the
      single drain loop with a per-Subject scheduler, no changes to D5/D6/D7 or the event contracts.
    - [ ] **Explicit integration DTOs (D9).** M5 froze the current wire shapes as v1 (Knowledge/Governance/
      Communication still marshal the raw domain struct — PascalCase). Introduce per-type outbound DTOs while
      keeping the bytes identical (else a v2 `schema_ref`); Evidence already has one (`eventPayload`).

---

### B. Full-pipeline verification

- [x] **SBOM → published-VEX pipeline e2e** ✅ **DONE** (M5 landed; verified still true 2026-08-07).
  `tests/pipeline/pipeline_test.go` `TestPipeline_SBOMToPublishedVEX` is a black-box run across **five**
  services — Registry → Evidence → Knowledge → Governance → Communication — over the **real** event bus
  (database-per-context + the `bus` DB), asserting only through public HTTP APIs and never reading a
  context's tables. It registers a release, uploads an SBOM, lets correlation open a Finding, has a human
  govern an `affected` Position, triggers an OpenVEX publication, and asserts the rendered artifact names
  the CVE. **CI runs it on both `pr.yml` and `main.yml`** (`make e2e-pipeline`), so it is a merge gate, not
  an optional target. As of 2026-08-07 it also wires the shipped auto-accept policy (D15), so the proof
  exercises the real composition rather than an empty one. _(This entry sat open claiming "awaits M5" long
  after M5 landed — see the C3 note on stale assurance items.)_

---

### C. Deferred follow-ups inside completed contexts

- [x] **KN-RANGE-ECO-1 — a card's ranges lose their ecosystem, so a range published for another
  product keeps a Go Finding open (filed and closed 2026-10-16, the measured tail of the KN-GO
  arc; EDR-KNOWLEDGE-01 D13–D14, `openspec/changes/archive/2026-11-10-phase3-range-ecosystem`).** MED,
  false-positive. The 60 open stdlib Findings are 17 CVEs. Thirteen (CVE-2026-56857, -56866,
  -78659/60/63/67/69, -94439/40/48, -97030/31/32) carry `>=0,<1.26.9` and `>=1.27.0-0,<1.27.2`:
  go1.27.1 and 1.26.8 are IN range — genuinely affected, fix in Go 1.27.2 / 1.26.9 — and the
  Findings are open correctly. Four (CVE-2019-17596, -2020-15586, -2021-34558, -2021-36221) would
  clear on their Go range (`<1.13.2`, `<1.14.5`, `<1.16.6`, `<1.16.7`) but the card's reconciled
  list also holds ranges from OTHER products of the same CVE — `<=4.23.1f`, `<21.1.1.1.0`,
  `<13.7.0`, `<2.0`, `<=0.25` (Oracle, vendor appliances, a Python package) — and
  `ProvablyOutOfRange` requires EVERY range to exclude the version, so a foreign range that
  "contains" 1.27.1 keeps the Finding open forever. The kernel `AffectedRange` carries an
  Ecosystem; the card's `AffectedRanges []string` (proposal, reconcile, event, codec, read API)
  drops it, so Governance cannot tell a Go range from an Oracle one. **Do (design before code,
  Knowledge domain + event + API change):** carry the range's ecosystem/package through the
  card (`affected_ranges[] {ecosystem, package, range}`; the flat strings stay for one release
  as a compatibility view), and let the version-range rule judge a component against the ranges
  of ITS ecosystem/package only — a range with no ecosystem stays applicable to everything
  (fail-safe, the EDR-CORRELATION-01 "unknown acts as carrier" line). Measure first with
  `match-census.sh` sign 4 how many cards mix ecosystems. **Done:** `RangeStatements` carried
  end to end (OSV fills them; flat list unchanged); `EnterpriseView.RangesFor` /
  `value.SelectRanges` is the one road to a per-component verdict, at match time and in
  Governance's rule and re-judge pass; a card with no statements judges the flat list as before,
  a card with statements for other worlds only is undecidable. **Measured on the VM
  (2026-10-16):** after a 20-minute fast sweep restated the cards, the enrichment event cleared
  the four CVEs (eight Findings, 0 open / 2 decided each) before the pass ran. Range verdicts
  accepted that afternoon: 8, on exactly those 4 CVEs — no other card on the estate was held by a
  foreign-product range. (The pass's 448 undecided cards, down from 773 in the morning, came from
  the 1008 accepted_risk signings, not from this change.) Open Findings on the estate afterwards:
  2223.

- [x] **VEX-SRC-1 — a vendor statement about a SOURCE package does not cover its binary
  sub-packages (filed 2026-10-17, closed 2026-10-17; EDR-VEX-02 D24).** LOW, precision. **Done:**
  `CoversPackage` also matches an rpm component's recorded `Source` (never a name prefix; rpm
  only), so Red Hat's per-SRPM statements reach the binaries; the raise and `covers_component`
  share the one test. Fixture: `compat-libtiff3` stays uncovered by `libtiff`. **Measure on the
  VM:** after the next re-judge pass, the `perl-Carp` Finding shows Red Hat's `perl` statement as
  "applies here" and carries its proposal. Red Hat's `not_affected` for `perl` (the
  SRPM) sat beside a Finding carrying `perl-Carp`, `perl-Encode`, … (its binary sub-packages,
  `Source: perl` on each component) and raised nothing, because `CoversPackage` matches purl and
  name only. The safe side today; a statement covering by `MatchedComponent.Source` would be
  both more precise and more complete. **Do:** decide (EDR-VEX-02) whether a source-package
  statement covers every binary built from it — Red Hat's `package_state` is per SRPM, so the
  answer is probably yes for rpm — then extend `CoversPackage` to `Source` for rpm components
  only, with the fixture that `compat-libtiff3` (its own SRPM) must still not cover `libtiff`.

- [x] **VEX-GUI-2 — the drawer's "applies here" chip is coarser than the raise rule (filed
  2026-10-17, closed 2026-10-17; EDR-VEX-02 D23).** LOW, clarity. **Done:** `VendorStatement`
  carries `covers_component` (the raise's own `CoversPackage` test) beside `applicability`; the
  drawer counts "applies here" only when both hold, shows an applicable statement about another
  package as "applies to this release, other package" after the covering ones, and the silence
  sentence names the other-package statements instead of reading as a clearance. **Measure on
  the VM:** the Rocky 8 `lz4` Finding's drawer reads "other package" on the `lz4-java` row.

- [x] **KN-SANITY-1 — a feed answering with a package's whole history opens every CVE it ever had
  (filed 2026-10-16, closed 2026-10-17; the shape of KN-GO-1; EDR-CORRELATION-01 D9,
  `openspec/changes/archive/2026-11-10-phase3-correlation-sanity`).** MED, false-positive guard. **Done:** the
  fan-out guard flags (never drops) a component whose discovery returns ≥
  `THEMIS_CORRELATION_FANOUT_SUSPECT_AT` (50) distinct CVEs for a version
  `value.VersionParsable` cannot read — `correlation_sanity` row, `GET /sanity`, census section
  0, reason on open verdicts. **Measured on the VM (2026-10-17):** `GET /sanity` 200, empty, guard
  on; census section 0 clean — nothing on the estate trips it today, as expected. One Go component spelled
  `go1.27.1` opened 165 CVEs because the feed could not parse the version and answered with the
  package's entire history; nothing noticed until a person read the queue. **Do:** at correlation,
  when ONE component's discovery returns more than N distinct CVEs (N configurable, default 50)
  AND the version could not be parsed into the ecosystem's comparator, record the matches at
  `unknown`/held verdict with a `feed-health` row naming the component and the count, and surface
  it in `match-census.sh` sign 1 as "suspect fan-out" rather than open findings. A parseable
  version with a genuinely long history (binutils) must NOT trip it — the guard is on the
  unparseable-version case only. Design the held state against EDR-VERDICT-01 before code.

#### Roll-forward (EDR-ROLLFORWARD-01, 2026-10-16)

- [x] **RF-1 — same-CVE roll-forward as a deterministic Governance proposal (filed and closed
  2026-10-16; audit B1/B2).** HIGH, the behaviour the investigation asked for. A new release of a
  project re-opened every Finding its predecessor had already judged, and nothing in the queue
  said so; the only cross-release reuse was the AI sweep. **Done:** when a release's correlation
  completes and its project is resolved (the release-evaluation worker, N-M2b — off the inbox
  transaction, so a Registry failure defers and retries), every undecided Finding whose Faultline
  carries a JUDGED Position on a sibling release of the same project gets a system proposal
  `rollforward:<target>:<source>` on **Inferred** evidence (no policy can accept it; a person
  does), at **artifact** level (same purls) or **component** level (same packages, versions
  moved) — never at vulnerability level, and never from a rule's verdict (policy-decided, or a
  human confirming a system proposal — the AI-RF-4b line). The scope-only fixture
  CVE-2026-33006 gets no proposal. The one-time re-judge pass sweeps it for existing Findings
  (`rollforward_raised`). EDR-ROLLFORWARD-01 D1–D6; `openspec/changes/archive/2026-11-10-phase3-rollforward`.
  **Measured on the VM (2026-10-16):** the pass raised `rollforward:` proposals — ten listed, all
  artifact level, stances affected / not_affected / mitigated, rationale as designed (source
  release, Position v1, decided by human, original reason). Same-project confirmed: 11 proposals
  in total, every target in the source's project (two projects on the estate, no crossing).
- [x] **RF-2 — review-by has no timer, and nothing consumed the stale event (audit B3; filed and
  closed 2026-10-16).** MED. A suppressed Finding whose `review_by` date passed was re-surfaced
  only when its CVE was next enriched (`watchDispositions` runs on FaultlineEnriched), so a quiet
  CVE never came back; and `governance.disposition_stale.v1` had no consumer, so even a drift
  changed nothing a person could see. **Done** (EDR-GOVERNANCE-01 D14 amendment 2026-10-16): the
  Finding records the re-surfacing (`stale_since` / `stale_reason`, migration 000016; set once by
  the watcher or by the new `ReviewBySweep` on `THEMIS_REVIEW_BY_INTERVAL`, default 1h, "0"
  disables; cleared by the next Position); `disposition_stale {since, reason}` on the Finding
  view and the posture; `residual_priority` equals `effective_priority` while set, so the
  Finding is back in the queue; the GUI shows a `re-surfaced` chip and the reason in the drawer.
  The sweep decides nothing. **Measure on the VM:** `review-by sweep` log line (checked /
  resurfaced) after the first tick; a re-surfaced Finding's residual bar back at full.

#### Roll-forward audit defects (filed and closed 2026-10-14, from the Phase 1 audit)

- [x] **AI-RF-1 — the Δ4b sweep never reached its exact-CVE precedent (filed and closed
  2026-10-14).** HIGH, correctness. `gather` passed `FaultlineID: ""`, so `Retrieve` returned
  before the fallback and the "same CVE decided on a sibling release" road — the VAMS roll-forward
  behaviour — was dead code; the one test for it faked a Score-0 hit. **Done:** the posture row
  carries `faultline_id`; the sweep asks `RetrieveExact` first (same Faultline, other releases,
  delta-ranked) and only then the semantic road; a test drives the real fallback.
- [x] **AI-RF-2 — AI proposals over HTTP were stored Asserted, not Inferred (filed and closed
  2026-10-14).** MED, authority model. `RaiseProposal` stamped every non-harness proposal
  `TrustAsserted`, including `proposer_kind: ai`, so only the proposer check stood between the
  sweep's proposals and auto-accept, and the two AI roads recorded different classes for the same
  claim. **Done:** the trust class follows the proposer (`ai` → Inferred), with a test that an AI
  proposal through the handler carries Inferred evidence.
- [x] **AI-RF-3 — precedent ties fell to load order, and score 0 doubled as the exact-CVE flag
  (filed and closed 2026-10-14).** LOW, determinism (the investigation's R6). **Done:**
  `PrecedentPosition.ExactCVE`, set by the fallback; `RankScore` ranks an unflagged non-positive
  cosine at 0; `Before` pins ties (exact first, then cosine, release id, source CVE) in the memory
  index and in `deltaRank`; tests for the table and for a reversed load order.

- [x] **AI-RF-4 — rule-decided Positions are served as "similar past decisions" and as sweep
  precedent (filed and closed 2026-10-14, user observation).** MED, advisory quality. CVE-2026-56857 on
  stdlib 1.26.8 (genuinely affected, fix 1.26.9) showed five `not_affected` precedents at 0.99:
  all version-range decisions from the same day on OTHER CVEs, rationale "every matched component
  version is outside the reconciled affected range". That is arithmetic about another CVE's
  range, not a judgement that transfers; shown as precedent it nudges a human and the Δ4b sweep
  toward `not_affected` on an affected Finding. **Do:** a Position whose decider is a policy or
  whose accepted proposal came from a deterministic system proposer (`version-range`,
  `knowledge-enrichment` withdrawal) is NOT precedent — Intelligence's inbound indexer skips it
  and `GET /findings/{id}/similar` and the sweep never see it; human and AI-judged Positions
  stay. **Done:** `PositionEstablished`/`PositionRevised` carry `DecidedBy` (additive; schemas
  updated); the `current_position` read already carried `actor_kind` and the Intelligence client
  now decodes it; the inbound indexer drops a policy-decided Position (and deletes an earlier
  embedding of that Finding — a judgement revised into a rule leaves the index), the exact-CVE
  fallback skips them, and `THEMIS_INTELLIGENCE_PRUNE_RULE_PRECEDENTS=1` runs a one-time pass
  that removes the rows an index populated before this change still holds. Seen twice on the
  estate the same evening: CVE-2026-56857 (stdlib 1.26.8, affected) and CVE-2026-85091 (zlib on
  Alpine, affected), each offered five version-range `not_affected` decisions on other CVEs as
  0.8–0.99 "similar" precedent.
  **AI-RF-4b (2026-10-14, same evening):** the VM prune removed 162 of 479 index rows, and the
  Alpine zlib drawer still listed five version-range decisions. The 311 range verdicts accepted
  by hand through `range-accept-provable.sh` are recorded with a HUMAN decider, so a filter on
  the decider alone keeps them. The Intelligence client now reads the verdict's kind, not the
  clicker's: a Position whose accepted proposal came from Governance's `system` proposer is the
  rule's whoever accepted it (`current_position.accepted_proposal_id` joined to
  `proposals[].proposer_kind`, both already on the read). Re-run the one-time prune after
  deploying; a human's own or an AI-proposed decision is untouched. **Measured on the VM
  (2026-10-14):** first prune 479 checked / 162 pruned (policy-decided); second prune after 4b
  317 checked / 311 pruned — exactly the hand-accepted range verdicts — leaving 6 judged
  Positions as precedent.

#### Scanner-only matches never enriched (filed 2026-10-14, from the first match census)

- [x] **VEX-RAISE-1 — an applicable vendor not_affected on the card never reaches a Finding born
  after it, so the proposal is missing (filed and closed 2026-10-14; the population it was filed
  on turned out to be something else — see the correction).** MED, correctness. Governance raises
  the vendor proposal only in `reactToApplicability`, on a FaultlineEnriched event; a Finding
  created after the statement arrived has no trigger. **Done:** the one-time re-judge pass
  (`THEMIS_GOVERNANCE_REJUDGE_RANGES=1`, KN-GO-2) also re-applies the vendor overlay per undecided
  Faultline (`FindingService.RejudgeApplicability`, same proposal id, idempotent) and logs
  `vendor_raised`; `scripts/vex-accept-applicable.sh` (dry-run default, `--apply` +
  `THEMIS_ACTOR_ID`) accepts the standing proposals whose statement the assessment projection
  marks `applicable` — the counterpart of the reject script, because vendor evidence is Asserted
  and one person signs each acceptance. **Measured on the VM:** the pass over 742 undecided cards
  raised 3 (rpm ×2, perl) — real gaps, closed; the accept dry run then listed 29 applicable
  proposals. **Correction:** this item was filed on "174 open compat-libtiff3 Findings without a
  vendor proposal", read off ONE CVE (CVE-2026-52490, whose RHEL 8 statement IS not_affected). The
  per-package census of what Red Hat says for RHEL 8 across each package's open CVEs shows the
  174 are not missing proposals — there is nothing to raise:

  | package | will_not_fix | fix_deferred | under_investigation | affected | fixed | not_affected |
  | --- | --- | --- | --- | --- | --- | --- |
  | compat-libtiff3 (59 CVEs) | 48 | 9 | – | 1 | – | 1 |
  | binutils (79) | 26 | 46 | 7 | – | – | – |
  | libtiff (41) | 31 | 7 | – | 2 | 1 | – |
  | curl (24) | 1 | 17 | – | 5 | 1 | – |

  So the scanner-reported packages the KN-SCAN-5 census flagged (0 cleared) are OPEN CORRECTLY:
  the vendor acknowledges the flaw and has not fixed it, and `fixed` rows mean the installed build
  is older than the fix (libtiff 4.0.9-38 vs 4.0.9-39.el8_10 — an upgrade, not a clearance). The
  GUI shows those statements since EDR-VEX-02 D13–D17; nothing in Knowledge or Governance is
  wrong here. **Open, LOW (VEX-WNF-1):** a `will_not_fix` / `fix_deferred` statement that applies
  to the release is today information only, so each such Finding waits in the queue for a human
  to record `accepted_risk` by hand (over 100 on this estate). A system proposal carrying the
  vendor's statement as premise — `accepted_risk`, never `not_affected`, decided by a human, never
  by policy, re-surfaced by the disposition watcher when the vendor's state changes — would make
  the queue reflect what is actually undecided. Design before code; it is a stance the enterprise
  takes, not a vendor fact. **VEX-WNF-1 DONE 2026-10-16** (EDR-VEX-02 amendment D18–D21,
  `openspec/changes/archive/2026-11-10-phase3-vendor-will-not-fix`): an applicable `will_not_fix` / `fix_deferred` /
  `out_of_support` raises a system `accepted_risk` proposal (`vexwnf:<finding>:<pkg>`, Asserted,
  never auto-accepted, the vendor's words as rationale); a later applicable `fixed` for the same
  package re-surfaces the acceptance (the RF-2 mark, reason naming build + advisory);
  `vex-accept-applicable.sh --include-will-not-fix` lists them apart from the not_affected ones.
  **Measured on the VM (2026-10-16):** the first pass raised **1008** accepted_risk proposals
  across the estate (one per open Finding whose package Red Hat marks will_not_fix / fix_deferred
  / out_of_support for RHEL 8); a second pass raised 0 (idempotent). Signing them is the user's
  decision, per Finding in the GUI or in one run with `--apply --include-will-not-fix`. The two
  dry runs read as designed: 29 not_affected listed with "1008 accepted_risk … not listed", and
  1037 with the flag, all `accept`, none left standing. The 29 were signed on 2026-10-16
  and the 1008 accepted_risk signed the same afternoon (`--apply --include-will-not-fix`: 1008
  accepted, 0 failed) — the user's decision after the end state was laid out (queue, exports,
  automatic re-surfacing on a vendor fix / KEV / exploit / EPSS). Vendor proposals on the
  estate: 1037 accepted · 138 rejected · 0 proposed.
  **Lesson, operational:** a restart during the one-time pass loses its "done" line — the pass
  takes 10–15 minutes on 773 cards; wait for the line before restarting again.
  **VEX-RAISE-2 DONE 2026-10-17:** a new release is judged against its cards as soon as its
  correlation completes — `app.ReleaseRejudge` on the release-evaluation worker (before
  roll-forward and publish-and-mark; a Knowledge read failure defers the row) re-applies the
  version-range rule and the vendor statements to the release's open Findings. The one-time
  pass stays for the catch-up after an upgrade that changed a rule. Needs
  `THEMIS_KNOWLEDGE_URL` and `THEMIS_REGISTRY_URL` (the worker). **Measured on the VM
  (2026-10-17):** a fresh release (bot-sbom2, 114 Findings) was judged by the worker a minute
  after correlation completed (~7 min for 306 matches); roll-forward raised 1; the vendor path
  evaluated 18 scope-applicable statements and correctly raised none — every one named a package
  the Finding does not carry (VEX-GUI-2, VEX-SRC-1 filed from that list). The positive case
  (a `vexwnf:` raise on a fresh release) awaits the next Rocky image upload.
- [x] **KN-SCAN-RACE-1 — a scanner report uploaded before its SBOM's correlation completes resolves
  against NO candidates, so every purl-less finding abstains as `no_candidate` and nothing is
  recorded (filed and closed 2026-10-27).** HIGH, correctness. Found on the first VM check of
  PR #216: a Nessus CSV uploaded one minute after the host's `.nessus` SBOM (1254 components)
  reported all 16 Tomcat findings unresolved, `no_candidate`, although the inventory carried
  `Apache Tomcat 10.1.59`. `ScannerReportService.releaseCandidates` resolved the release
  through the KN-RECOR-1 ledger (`correlated_releases`), which has a row only when the SBOM's
  correlation has COMPLETED — ~14 minutes for a full host — so for that whole window the
  candidate set was the report alone. **Measured after the fix (VM, 2026-10-27):** the STORED
  path had in fact been right — the bus reader delivers one envelope at a time, so the
  report's ingest ran only after the SBOM's correlation had completed (16 Tomcat rows
  written at 19:28, ledger row present) — and it was the on-demand unresolved query
  (recomputed, not stored, EDR-IDENTITY-01 D5) that answered `no_candidate` inside the
  window, disagreeing with what the ingest would later record. The direct `Ingest` entry
  point and any out-of-order delivery had the same gap for real. **Fix:** `releaseEvidence` asks the ledger first and, when it is silent, reads
  the release's newest filed SBOM from Evidence's own list read (`GET /evidence?release=`,
  new client method `SBOMForRelease`) — the authority on what the release contains, correlated
  or not. Only a release with NO filed SBOM is a scanner-only release and still abstains.
  Tests: app (fallback used, not used when the ledger answers, abstains with no SBOM or an
  unreachable Evidence) + client (newest SBOM by `filed_at`, not by list position). **Not
  done:** a report filed BEFORE its SBOM still abstains and is not re-ingested when the SBOM
  arrives; re-upload the report (changed bytes) after the SBOM — same operator rule as before.
- [x] **KN-SCAN-5 — a component that only a scanner report named gets no feed discovery, so its
  matches can never clear (filed and closed 2026-10-14).** HIGH, correctness/operability. The first
  `match-census.sh` run (4941 matches) showed a second class beside KN-GO-1: `binutils` 87
  open / 0 cleared, `compat-libtiff3` 59 / 0, `libtiff` 84, `curl` 98, `httpd` 174 — every one
  `detection_origin = scanner/cortex` on a purl with no `distro=` qualifier, on the releases
  that carry a scanner report and no SBOM twin. `ApplyIngest` folds the scanner's CVE claims and
  records the match (`knowledge/app/scanner.go`), but no discovery source is ever asked about
  that component: OSV needs the distro ecosystem the purl does not carry, and the re-discovery
  sweep re-runs `PlanCorrelation` over the SBOM inventory, which these components are not in.
  So the card never learns Rocky's fixed build, `judgeOccurrence` can never say
  `cleared_vendor_fix`, the range gate never runs, and the Finding stays open whatever the
  truth — a scanner's asserted "affected" at scan time becomes permanent. (The same census
  showed `rsync` 3.1.3-27 against fix 3.1.3-28 correctly OPEN on the discovery road, so the
  verdict path itself is fine.) **Do:** (1) stamp `distro=<os>-<version>` on scanner purls from
  the report's OS fields in the Cortex ACL (`evidence/adapters/report/cortex.go`), or from the
  release's SBOM twins when the report carries none, so the OSV distro query can form; (2) run
  discovery for scanner components on ingest and in the re-discovery sweep (the sweep should
  cover scanner-only releases, whose ledger row today points at no SBOM evidence); (3) measure
  before/after with `match-census.sh`. Red Hat's `Will not fix` for the remainder is the
  vendor-statement work (EDR-VEX-02 follow-up), not this item.
  **KN-SCAN-5b (2026-10-14, same day):** the first cut rowed a scanner-only release in the
  sweep ledger only on a NEW ingest, so the scanner-only releases an estate already held never
  joined the sweep; verified on the VM (two releases with matches and no ledger row). Every sweep
  now first backfills a row for each release that has matches and no ledger row
  (`Store.BackfillScannerReleases`, additive, idempotent), dated past the staleness bar, so no
  manual insert is needed. **Measured after deploy (VM, 2026-10-14 19:00):** the hourly sweep
  runs (16 that day) and discovery reached the scanner-only cards — every binutils /
  compat-libtiff3 / libtiff / curl card carries Red Hat's per-release statements — but the
  fan-out census is unchanged (binutils 87 open / 0 cleared, compat-libtiff3 59 / 0, libtiff
  42 / 0, curl 26 / 1) because those CVEs are `will_not_fix` / `fix_deferred` /
  `under_investigation` for RHEL 8 (see the VEX-RAISE-1 correction table). The "0 cleared" the
  census showed was not a discovery gap after all; it is the vendor's position, now visible in
  the GUI. The item's code change stands (a scanner-only component does get discovery now); its
  expected clearing did not exist to be found.
  **Done, with one deliberate difference from the Do-list:** no purl is stamped. The Cortex
  export carries no OS field at all (only the purl namespace and the `elN` marker), the
  converter's output is a byte-equality dedup contract, and `component_purl` is in the match
  primary key, so rewriting it would mint the KN-SCAN-4(b) twin pairs. Instead
  `app.DiscoveryHint` builds a QUERY-ONLY copy whose purl carries `distro=` — from the first SBOM
  sibling that states one, else from the purl's own namespace and build marker (`redhat` +
  `.el8` → `rhel-8`) — and the match is recorded under the original purl.
  `CorrelationService.DiscoverComponents` runs discovery for the scanner-only set (the report's
  usable purls no SBOM sibling names) through the same fold → range gate → record path an SBOM
  component takes; `ScannerReportService.ApplyIngest` calls it after the claims, and
  `RediscoverComponents` from the hourly sweep over the release's recorded occurrences. A
  scanner-only release gets a ledger row with no evidence id (`TouchScannerRelease`, never
  overwriting an SBOM's row) so the sweep revisits it, skips the SBOM step for it, and moves its
  stamp (`StampDiscovered`). Measure after deploy: `match-census.sh` before/after on binutils,
  compat-libtiff3, libtiff, curl, httpd.

- [x] **VEX-SCOPE-2 — only RHEL-family releases are placeable, so an Alpine release shows every Red
  Hat row as "release not placeable" (filed and closed 2026-10-14, user observation).** MED, operator trust.
  `ScopeFromRPMRelease` reads the `.elN` marker in rpm versions and nothing else; an apk or deb
  release yields a zero scope, every vendor statement on its findings reads `not_comparable`, and
  the drawer lists five Red Hat rows on an Alpine finding with a badge that blames the release.
  Nothing is ever acted on (a proposal needs a scope match), so this is noise, not risk. **Do:**
  (1) place apk/deb releases from the purl `distro=` qualifier (`alpine-3.20` → alpine/3.20,
  `debian-12` → debian/12; EDR-VEX-02 D12: the release's scope is a property of the release), so a
  Red Hat row on an Alpine finding reads `not_applicable` — a known different product; (2) carry the
  release's family + major on the assessment (API, additive) so the drawer folds statements whose
  family is not the release's under one closed line, "N statements about other products", and
  shows the "no statement covers this release" sentence only when some statement shares the
  release's family (RHEL rows on a Rocky release), never for Alpine. **Done:**
  `value.ScopeFromComponent` places a release from the rpm `.elN` marker or the apk/deb purl's
  `distro=` qualifier (alpine → major.minor, debian → major, ubuntu → year.month, the EL clones →
  enterprise-linux/major), used by `findingScope` and `Store.ReleaseScope`; the assessment carries
  `release_scope` (additive); the drawer folds statements of another family under one closed
  line and prints the no-statement sentence only when some statement shares the release's family.

#### Vendor statements kept whole (filed and closed 2026-10-14)

- [x] **VEX-STMT-1 — Red Hat's answer for the release's own family was dropped at the door
  (filed and closed 2026-10-14).** HIGH, operator trust. CVE-2022-30632 on a Rocky 8.10 release
  showed RHEL 9, OpenStack and Satellite statements (all correctly not applicable) and nothing
  for RHEL 8, while Red Hat's record says RHEL 8 is fixed in five packages and will-not-fix in
  two: `redhat_client.go` kept only `fix_state == "Not affected"` rows and turned fixed rows
  into scopeless fix versions. **Done (EDR-VEX-02 D13–D17, `phase3-vendor-statements`):** every
  package_state row is a statement with its real status from a closed set, every main-stream
  advisory row a `fixed` statement with advisory and build, each scoped; restatements compared
  against the set so N statements per poll do not bloat; Governance carries and exposes them
  and still raises only for an applicable `not_affected`; the drawer lists what applies first,
  folds the rest, and says in words when nothing covers the release. VM round (task 4.2) pending.

#### Go stdlib false positives (filed and closed 2026-10-14)

- [x] **KN-GO-4 — a fix-only contributor graded the range verdict, so 239 provable
  out-of-range proposals waited for a human (filed and closed 2026-10-14, from the KN-GO-3 repair
  run).** MED, trust model (EDR-TRUST-01 T3). The repair raised 313 version-range proposals: 74
  `observed` auto-accepted, 239 `asserted` left in `proposed`. The ranges on those cards were
  OSV's and NVD's (observed); Red Hat's go-toolset FIX (asserted) on the same card dragged
  `RangeTrust` down, because the fold took every source that contributed ranges OR fixes. The
  version-range rule never reads a fix. **Done:** `Reconcile` grades `RangeTrust` by the sources
  whose ranges stand in the reconciled view (the latest per source), not by fix-only
  contributors; a card with no ranges carries no range grade. The 239 already raised are never
  re-graded (append-only): `scripts/range-accept-provable.sh` lists them (dry run) and, with
  `--apply` and `THEMIS_ACTOR_ID`, accepts them as a human's decision through the API.
  **Measured 2026-10-14, end of the arc:** range repair 1155 cards / 598 repaired; 313
  version-range proposals raised (74 observed auto-accepted); accept script 311 accepted, 0
  failed; Go stdlib Findings 0 cleared / 330 open in the morning → **296 not_affected / 60 open**
  by 16:50. The 60 are the genuinely affected ones plus cards whose range set carries another
  product's bound (e.g. CVE-2019-17596's `<=4.23.1f`), which is the next thing to look at.

- [x] **KN-GO-3 — the OSV reader split one interval into two rules, so a lone `>=0` kept every
  Go card in range forever; and a card unioned ranges across time, so the bad rule could never be
  displaced (filed and closed 2026-10-14, from the KN-GO-2 pass on the estate).** HIGH,
  correctness. The pass checked 919 cards and raised 85 proposals — none of them stdlib: every
  Go card read `["<1.4.3", "<=1.4.2", ">=0"]`. OSV writes a range as an ordered event list
  (`{introduced: 0}, {fixed: 1.4.3}`); `osv.go` rendered each event alone, and `AffectedRange`
  ORs its groups, so `>=0` matched Go 1.27.1 and `ProvablyOutOfRange` was never true. Fixing the
  reader alone would not have helped: `Reconcile` unioned every range any proposal ever carried,
  and the log is append-only. **Done:** `pairedRanges` pairs each `introduced` with the bound that
  follows it (`fixed` or `last_affected`), an unclosed one stays open-ended; `Reconcile` takes
  ranges from each source's LATEST range-bearing statement (ties at one instant union, for order
  independence) and still unions across sources. After deploy the re-discovery sweep re-polls OSV
  per stale release, the corrected statement replaces the old one on each card, the
  FaultlineEnriched fan-out runs the version-range rule. **Measured after deploy (2026-10-14):
  still 330 open.** The sweep re-polls OSV with the release's CURRENT version, and OSV answers
  only with the CVEs that version is affected by — so a card whose only flaw is the old shape
  (a long-fixed CVE) never hears a corrected statement, and the append-only log keeps the old
  one forever. **Done, second half:** `app.RangeRepair`, a one-time pass behind
  `THEMIS_KNOWLEDGE_REPAIR_RANGES=1`: for every card, each source's latest range-bearing
  statement is re-paired (`domain.RepairSplitRanges` — a lone lower bound followed by a lone
  upper bound is one interval, recoverable because a proposal keeps its render order) and,
  where that changes anything, a NEW statement from the same source with the corrected ranges
  is folded now; Reconcile takes it over the old one, the view changes, and the ordinary fan-out
  clears the Findings. Nothing edited or deleted; a second pass repairs nothing. Record the
  cards / repaired counts and the stdlib stance count after it runs.

- [x] **KN-GO-2 — open Findings are never re-judged when the comparator changes; 330 stdlib
  matches stay open after KN-GO-1 (filed and closed 2026-10-14).** HIGH, operability. The version-range
  rule (`reactToVersionRange`) runs only on a FaultlineEnriched; a Finding whose verdict changed
  because Themis's own reading of the version changed has no trigger. **Do:** a one-time
  re-judge in Governance — for every open Finding, read the card's reconciled ranges over the
  Knowledge read seam and run the SAME rule (`ProvablyOutOfRange` → system `range:<fid>`
  proposal with the card's `RangeTrust`, policy decides as usual). Smallest shape: an opt-in
  startup pass behind `THEMIS_GOVERNANCE_REJUDGE_RANGES=1`, idempotent through the existing
  deterministic proposal id, no API or schema change. Measure: the 330 before, the count after.
  **Done:** `app.RangeRejudge` (`internal/governance/app/rejudge.go`) over a new store lister
  `UndecidedFaultlines` and the existing Knowledge read seam; `THEMIS_GOVERNANCE_REJUDGE_RANGES=1`
  runs it once at startup and logs faultlines / raised / skipped. Run on the estate after deploy
  and record the numbers here.

- [x] **KN-GO-1 — a Go stdlib component spelled `go1.27.1` opened long-fixed stdlib CVEs on every
  Go program (filed and closed 2026-10-14).** HIGH, correctness. Found on the estate as
  CVE-2022-30632 (fixed in Go 1.17.12 / 1.18.4) open on `pkg:golang/stdlib@1.27.1` in two
  releases. The SBOM copies the toolchain's spelling, `go1.27.1`, into the component version while
  the purl and every Go advisory say `1.27.1`. Two faults from one prefix: (a) `osvVersion` sent
  `go1.27.1` verbatim, and OSV answers an unparseable version with EVERY advisory for the
  package — 162 for stdlib on 2026-10-14 (checked live; `1.27.1` returns 10); (b) the generic
  comparator sorts letters below digits, so `go1.27.1` read as older than `1.17.12` and the
  reconciled-range gate said in range (reproduced with `AffectedRange.Applicability`). Every
  stdlib finding on a Go program was therefore a candidate false positive, and the version-range
  rule could never clear them. **Done:** `value.NormalizeVersion` drops a `go`/`v` prefix for the
  Go ecosystem only, applied once in `CompareVersions` and `AffectedRange.Matches` so every range,
  verdict and fix comparison agrees, and in the OSV query. **What it does NOT do:** clear the
  330 matches already recorded. Re-discovery only iterates what OSV returns, and the correct
  query no longer returns the 155 false CVEs, so their rows are never revisited; Governance's
  version-range rule fires only on a FaultlineEnriched, and those cards do not change. A
  one-time re-judge of open Findings against their card's ranges is needed — see KN-GO-2.

#### Harness-integration follow-ups (filed 2026-10-06 — surfaced verifying EDR-HARNESS-01)

Both were found by reading what the gate did NOT check, not by a failing test. Neither blocks the
arc; both are recorded so the shortfall is a decision rather than a silent exemption.

- [x] **HARNESS-COV-1 — close `governance/adapters/harness` to the 90% adapter tier.** LOW,
  quality. **Done 2026-10-19: 92.3%, and the package now sits at the adapter tier (its 80%
  exception removed from `scripts/check-coverage.sh`).** (a) got its tests two ways: eight more
  forge alterations through the runtime's own handle (audit decision / tool / registry, missing
  audit, malformed execution_ref, a second egress witness, another egress address, an egress
  manifest naming another task, no verification), and direct replay tests over hand-built event
  streams for the shapes the handle refuses to write (`replay_test.go`: every `replayProduction`
  and `replayL5` link, the verification-order and writer rules). Two findings: the reconstruction
  catches a forged audit tool or registry before the intake's own cross-check does, so that
  cross-check is a second line; and the runtime's durability constitution makes a wrong-writer
  record unwritable, so those refusals are reachable only through the direct tests. (b), the two
  dead branches in `anchorStateAtIntake`, stays as it was: a re-read of the registry between two
  calls is defensive, not dead, and is left with its comment. The package is now registered in `scripts/check-coverage.sh` at **80%** and sits at
  **83.9%** (was 81.0% and *unregistered*, so the gate skipped it entirely — full-repo mode
  iterates the registered lists only). Every admissibility refusal that DECIDES anything is
  covered: verify-A-egress-B, PASS over an invalid report, audit/raw mismatch, dropped egress
  witness, wrong seal reason, the tuple guards, the pre-replay record refusals. **The residue is
  two different populations and only one is worth tests:** (a) deep replay refusals inside
  `replayProduction` / `replayL5` / `reestablishVerification`, each needing its own forged runtime
  record through the existing `forge` harness — real work, real value, own scope; (b) two
  post-condition branches in `anchorStateAtIntake` that `Resolve`'s call order makes
  **unreachable** — `deployment.VerifyAnchorRecord` has already loaded and matched the registry
  before it is called, so a load error or a missing entry there cannot happen. (b) is dead
  defensive code, and the right answer for it is deletion or a comment, never a test that fakes
  the state. **Scope:** MED for (a), SMALL for (b). **Dep:** none.
- [ ] **HARNESS-SEAM-1 — the runtime's `verification/seam` drags the whole runtime into
  `themis-intake`.** LOW, supply surface. Measured 2026-10-06: `verification/seam` →
  `orchestration` → `skills` → `tools`, so the intake binary links fifteen runtime packages —
  `confine`, `context`, `decisions`, `execution`, `instructions`, `internal/llm`, `orchestration`,
  `runtime/model`, `skills`, `tools` beside the four read-only contracts — and **calls none of
  them**. This is why EDR-HARNESS-01 D8's wall is a *direct-import* wall, which the EDR's honest
  limits now say outright. It is not an authority leak — no other Themis binary links the runtime
  at all (`TestNoThemisBinaryButTheIntakeCLILinksTheRuntime`), the Governance service never reads
  the record plane, and the reach is pinned (`TestIntakeCLIRuntimeReachIsPinned`) so growth is a
  decision. Making it a true reachability wall needs the **runtime side** to split its evaluator
  CONTRACT from its evaluator IMPLEMENTATION; filed here rather than worked around in Themis,
  because a Themis-side shim would duplicate the contract and the duplicate would drift.
  **Scope:** runtime repo. **Dep:** a decision in `themis-ai-runtime`.

#### Intake / inventory follow-ups (filed 2026-10-12 — surfaced designing bot-friendly intake)

Surfaced writing EDR-INTAKE-01's 2026-10-12 amendment (`B6`): the amendment deliberately keeps "a
different SBOM for the same release is filed as NEW HISTORY", because EDR-DELIVERY-01 **M2-5**'s
baseline is "the immediately-previous SBOM of the SAME Release, by upload order" and a release that
accumulates its SBOMs is the precondition for the rebuild loop meaning anything. Keeping history is
right; what is missing is what the newest history *means* for the Findings the older history opened.

- [x] **Upload by `build_id` `project:image:tag`, with pipeline metadata** (id `EV-INTAKE-BUILDID-1`,
  owner ask 2026-12-15, answered 2026-12-16). **Built** (EDR-INTAKE-01 B8, B9): a `build_id` with
  `:` names the Project `project/image` and the Release `tag` under the request's `product`, both
  found or created (the Product never); `metadata` (one JSON object of strings) is saved in its own
  table `intake_metadata` per filed upload and echoed on the receipt. A `release_id` / `project` /
  `version` sent beside it wins and the build_id is then only a label (owner, 2026-12-21). New
  reason `metadata_invalid`. VM check: `phase3-pending-tests` section 3f.
- [ ] **Show the upload metadata in the GUI** (id `EV-INTAKE-META-GUI-1`, from
  `EV-INTAKE-BUILDID-1`). The labels are on the receipt only; the release page's documents list
  does not show them yet.
- [ ] **Read the upload metadata by release or document** (id `EV-INTAKE-META-READ-1`, from
  `EV-INTAKE-BUILDID-1`). Only `GET /intake/{id}` returns them today; a read by release or by
  evidence id needs an API route.
- [ ] **Withdraw a wrong SBOM upload: follow-ups** (id `EV-WITHDRAW-1`). The withdraw action
  landed 2026-12-09 (EDR-EVIDENCE-01 D11). Open: (1) withdraw a VEX or scanner report too;
  (2) Governance metrics and the upload-findings read do not hide withdrawn Findings yet;
  (3) an undo endpoint; (4) a note on Jira tickets already raised for withdrawn rows.
  VM check: `phase3-pending-tests` section 3b.
- [ ] **Current SBOM and finding cleanup** (id `EV-CURRENT-SBOM-1`). **DESIGN-GATED** (see the gate
  below). **Cluster: none of R1–R7 fits** — it is a design-blocked correctness item, not a defect
  with a known fix, so it is filed as its own entry per the filing rule at the top of Part 1.
  **Measured on the estate 2026-10-19** (read-only: newest SBOM per release via the inventory API
  against open Findings' active components): 5 releases carry more than one SBOM; on them **1**
  open Finding sits on components entirely absent from the newest SBOM, **4** have some
  components absent, **723** are fully present. The one fully-stale case is the smallbox test
  release after four version bumps of `requests` — the exact openssl 1.1 → 3.0 shape, at tiny
  volume today. The design stays worth doing (every rebuild loop produces this shape), the
  urgency is low.

  **Acceptance** (verbatim, one line — do not re-word or re-wrap it):

  > When a different SBOM is accepted for an existing release, historical component findings may remain open even when the newer inventory no longer contains those components. Design effective-SBOM selection and finding reconciliation without deleting historical evidence or treating absence alone as proof of not_affected.

  **The example that makes it concrete.** A release's first SBOM lists `openssl 1.1`, correlation
  opens Findings against it, and a human decides some of them. The next build upgrades to
  `openssl 3.0` and a second SBOM is filed against the **same** Release (which is correct and
  intended — B6). Nothing in the pipeline says the `openssl 1.1` Findings are no longer about
  anything shipped: the newer inventory does not contain `openssl 1.1`, both inventories are live
  evidence, and `faultline_matches` is keyed `(release_id, faultline_id, component_purl)` with **no
  evidence id**, so the 1.1 rows and the 3.0 rows sit side by side on one release. The posture then
  shows a release as carrying 1.1's CVEs and 3.0's CVEs at once — the 1.1 half unactionable, the
  3.0 half real, and nothing distinguishing them.

  **Why it cannot be fixed in passing, and the two traps that make it a design item:**
  - **Absence is not `not_affected`.** A component missing from the newest SBOM may be *removed*, or
    the SBOM may be *incomplete* — a partial scan, a failed parse upstream, a scanner that lost a
    layer. Treating absence as proof of non-affectedness would turn a bad upload into a silent
    suppression of real risk, which is the one failure mode the whole VEX stance exists to avoid
    ("gathering is not knowing").
  - **Nothing may be deleted.** Evidence is immutable with no production delete (CON-0007,
    EDR-EVIDENCE-01 D8), a Faultline is never deleted (only superseded), and Positions are
    append-only. So the mechanism is a **projection** change, in the shape
    `faultline_matches.retired_at` already has — asserted, never inferred — plus a decision about
    which SBOM is the release's **effective** inventory and what a decided Finding against a
    no-longer-present component *becomes* (retired? historical? re-opened for review?).

  **DESIGN GATE: no implementation until a new EDR records the decision** — effective-SBOM selection
  and finding reconciliation, with the 0/1/>1 cardinalities stated before code and the population
  measured on the estate first. It is **explicitly out of scope** for
  `openspec/changes/phase3-bot-intake`, which may not partially implement it: a half-built
  effective-inventory rule is worse than this known gap, because it would suppress Findings on a
  rule nobody wrote down. **Scope:** MED–LARGE (Knowledge projection + Governance posture + an EDR).
  **Dep:** the measurement, then the EDR.

#### GUI-session follow-ups (filed 2026-08-11 — surfaced by the first live dashboard days)

The dashboard spike (`gui/dashboard-spike`, `docs/engineering/DASHBOARD-SPIKE.md`) put a human in
front of the product for the first time. What it surfaced and what was FIXED the same days: the
missing CVE summary (delivered by every feed, parsed by nothing — closed on
`feat/knowledge-cve-summary`) and a set of pure GUI issues. What stays open is below. All are
**read from code / user observation on the VM**, not measured defects; none qualifies as P0/P1
under the 2026-08-07 re-derivation standard.

- [x] **GUI-1 — AI "explain this vulnerability in our context" capability.** ✅ **CLOSED 2026-08-13** (`explain_vulnerability@v1` shipped in PR #94; drawer auto-run shipped with the keeper dashboard, PR #96). Cluster **R1** (AI
  harness), **P2 — roadmap, deliberately NOT a defect.** An Information-class capability (T7, like
  `plan_remediation`): grounded ON the stored feed summary + the assessment projection, it says
  what no feed can — "…and your `python3-libs` sits in billing-api's request path." Ephemeral,
  clearly AI-labeled, never a substitute for the stored summary (that layering was decided
  2026-08-11 when the summary was made evidence; see the `VulnFacts.Summary` doc comment).
- [x] **GUI-2 — Alpine secdb enrichment feed.** ✅ **CLOSED (bounds half) 2026-08-13** — EDR-VEX-01
  **D7** written first, then shipped in PR #95 (`feat/knowledge-distro-feeds`, `b4ed088`): the
  `alpine` feed ACL + branch-DB client + sweep (trust=Observed, tier=2, opt-in
  `THEMIS_ALPINE_ENABLED`/`_BRANCHES`/`_URL`/`_POLL_INTERVAL`), fetch-the-branch-DB-whole /
  fold-only-carded per D5. Live-verified 2026-08-12: 5 branches fetched, **78 bounds folded in
  28s**. The apk fixed-VERDICT half was split out and continues as **GUI-2b** below. *(Checkbox
  ticked late, 2026-08-27 — the staleness that produced the tracking rule at the top of Part 1.)*
  _Original filing (2026-08-11):_ RHEL/Rocky/Alma get vendor severity, `not_affected` and fixed
  NEVRAs from the Red Hat feed, Ubuntu/Debian ride OSV, but Alpine had correlation only. Source:
  `security.alpinelinux.org` per-branch secdb; not per-CVE addressable. Mirrors B3's shape.
- [x] **GUI-2b — apk fixed-verdict (split from GUI-2 on 2026-08-12; unblocked by KN-FIX-3/D8 since
  2026-08-13).** ✅ **CLOSED 2026-08-27** — grilled and shipped same day (`feat/knowledge-apk-verdict`,
  EDR-VEX-01 **D9**): `value.APKFixedByBounds` (max-bound rule, rapid property invariants) +
  `EnterpriseView.StrictFixesFor` (verdict-grade selection — only positively-`apk`-stamped bounds) +
  the correlation gate beside the rpm verdict; kernel/domain/app at their 100% tiers, `make check`
  green. Along the way the pre-existing apk COMPARATOR defect was found and fixed (lexicographic
  fallback ordered `r5` above `r10` and `rc1` above its release — reached the range gate too).
  Live VM verification deliberately waits on an Alpine estate (none deployed; D9 records the smoke
  case). _Original filing:_ **MED for estates shipping Alpine.** D7 put fixed-apk BOUNDS on the card, but the
  correlation verdict is still rpm-only: `internal/knowledge/app/correlate.go` drops a match only
  via `value.RPMFixedByStream`, so an apk component installed at-or-above its vendor fix keeps its
  match — and Governance's display twin (`internal/governance/app/assessment.go`) renders no
  fixed-by-verdict for apk either. The kernel already orders apk versions
  (`value.VersionClassAPK`, `-rN` build revisions) and D8 gave fixes the `apk` ecosystem
  qualifier, so what remains is the verdict function plus its one design question: **branch
  scoping** (is a v3.20 secdb bound valid evidence for a v3.19 component? — the apk analogue of
  the rpm EL-stream rule). Design-first as an EDR-VEX-01 delta, mirroring the Red Hat PR2
  (bounds) / PR3 (verdict) split. Cluster: Distro-feed completeness (work order above).
  **Scope:** SMALL-MED. **Grilled 2026-08-27 → EDR-VEX-01 D9:** max-bound rule over
  strictly-`apk`-stamped bounds, match-time only, rpm parity; the precise branch model is GUI-2c.
  **LIVE-VERIFIED 2026-08-28 (A/B on the VM, real sidecar SBOM):** `musl-utils@1.2.5-r1` →
  CVE-2026-6042 finding present, card carrying SIX multi-branch apk bounds incl. the v3.20 fix
  `1.2.5-r2` (`alpine` proposal on the audit trail — the drawer's remediation line);
  `musl-utils@1.2.5-r2` → the CVE absent, with a below-fix zlib control on the same release
  proving the absence is meaningful (3 findings, zlib present). Honest attribution: on this
  multi-branch card the absence is delivered by OSV's branch-aware filter — the max-bound
  verdict correctly ABSTAINS (newer branches' bounds r10/r22/1.2.6-r1 sit above r2), the exact
  conservative trade D9 records; the verdict's unique wins (backports OSV admits) are carried by
  the kernel/domain/app tests, and sharpening the multi-branch case is GUI-2c. The same round
  also surfaced + fixed KN-DISTRO-1 (below).
- [ ] **GUI-2c — precise apk branch scoping (filed 2026-08-27 with EDR-VEX-01 D9; consciously
  deferred — R5 posture).** LOW. The exact rpm mirror the D9 verdict declined for now:
  `FixedVersion` gains a branch/stream field, the D7 Alpine client stops discarding branches, and
  the verdict scopes the component's PURL `distro=` qualifier to the bound's branch. A
  domain-model change with D8-class store-codec/decode-healing surface, bought against D9's
  stated residual (component's branch unswept AND its true bound above every collected one →
  false-"fixed"; max-bound's converse is a needless "affected"). **Revisit only on a measured
  hit in either direction** — read from code, nothing measured. Cluster: Distro-feed
  completeness. **Scope:** MED (domain change — Must-ask, design before code).
- [x] **GUI-3 — Red Hat `changes.csv` modified-since sweep.** ✅ **CLOSED 2026-08-27**
  (`feat/knowledge-apk-verdict`, EDR-VEX-01 **D10**). Step zero verified first: the VEXFEED path
  covers only `not_affected` applicability, not severity/fixes — so it complements, never
  replaces. The gate ships in the Red Hat sweep itself: the **per-CVE VEX** `changes.csv`
  (verified live — `"<year>/cve-<id>.json"` rows; the advisory-level CSV is NOT per-CVE) feeds an
  optional `RedHatChangeSignal`; after the first full sweep only changed-or-never-fetched carded
  CVEs are re-asked. Three fail-open rules (first-sweep-full/restart heals · signal failure →
  full sweep · fold error doesn't advance the watermark) keep it an efficiency gate, never a
  correctness gate. `THEMIS_REDHAT_CHANGES_URL` overrides the CSV; no switch of its own.
  **LIVE-SOAKED 2026-08-28:** ~60 sweeps at a 3-minute test cadence over 3 hours on the VM —
  **zero** `red hat enrichment failed` lines; the gate never degraded correctness.
  _Original filing:_ LOW-MED, efficiency — the feed re-asked Hydra per carded CVE per interval.
- [x] **GUI-4 — per-distro feed-health rows.** ✅ **CLOSED 2026-08-13** — shipped in PR #95
  (`b4ed088`): distro component queries record under `<source>/<distro>` (`osv/alpine`,
  `osv/rocky`, …) at the Tier-3 informational tier (`adapters/feed/health_source.go`), so a quiet
  distro reads as an old timestamp and never as degraded, while the aggregate `osv` row keeps the
  tier-2 verdict. Live-verified 2026-08-12 (`osv/rocky` row on the dashboard). *(Checkbox ticked
  late, 2026-08-27.)* _Original filing:_ `GET /feeds` showed one `osv` row, so Alpine data flowing
  and quietly absent looked identical; this was the visibility half of "add feeds for
  rhel/rocky/alpine" — the rhel/rocky DATA already flowed; only Alpine (GUI-2) was a real gap.
- [x] **GUI-5 — Rocky errata feed for RXSA-only advisories.** ✅ **CLOSED 2026-08-27**
  (`feat/knowledge-apk-verdict`, EDR-VEX-01 **D11**). Verified live first: the RXSA universe is
  **29 advisories** with structured `cves[]` + per-product NVRA lists, which settled the shape —
  a D7-pattern feed (walk the tiny whole set, intersect with carded CVEs in memory), not per-CVE
  queries. Ships as the `rocky` feed: RXSA-prefix only (RLSA clones stay with the Red Hat feed),
  fixes from **source** packages only (binary rpms are the rebuild SCOPE per EDR-CORRELATION-01),
  `SeverityUnknown` (never contends for the headline), trust=Observed, tier=2, opt-in
  `THEMIS_ROCKY_ENABLED`/`_URL`/`_POLL_INTERVAL`, health row `rocky`.
  **LIVE-VERIFIED both ways.** 2026-08-27: the failure path (VM egress firewalled → sweep error
  logged, `rocky` row degraded, `consecutive_failures` counting; timeout raised 30s→120s along
  the way). 2026-08-28, after the `errata.rockylinux.org` allowlist opened: the success path —
  first sweep `folded=1` (the SIG-Cloud-9 kernel fix `0:5.14.0-687.36.1.el9_8.cloud.1.0` onto
  the gathered CVE-2026-23415 card, 27s after startup), `rocky` row `healthy`/tier-2.
  **End-to-end evidence demo (2026-08-28, on the VM):** two one-component releases of a
  SIG-Cloud-9 kernel — `5.14.0-687.15.1.el9_7.cloud.1.0` (old) vs `…687.36.1.el9_8.cloud.1.0`
  (the RXSA build). Old: **113 findings, CVE-2026-23415 present**; card shows proposal source
  `rocky` and kernel fixes `[0:…el9_8, 0:…el9_8.cloud.1.0, 0:6.12…el10_2]` — the `.cloud` NEVRA
  exists in NO Red Hat data, so its presence (and the drawer's published-fix line) is
  attributable to the rocky feed alone. New: **45 findings, the CVE absent** (false positive
  suppressed). D16 compare: `{fixed:68, new:0, persisting:45}` with the CVE in `fixed` —
  113−45=68 exact. Off-VM OSV predictions (113/45) matched the live counts precisely.
  _Original filing:_ LOW-MED — RXSA advisories (Rocky-exclusive/SIG packages) exist in no Red Hat data.
- [x] **KN-DISTRO-1 — Trivy's bare-version `distro=` qualifier skipped every distro component
  (measured live 2026-08-28; FIXED same day, `e5bb11b`).** The first real Alpine SBOM ever driven
  through discovery (Trivy CycloneDX, 62 components) produced a **zero-finding release that read
  as a clean image**: `osvDistroEcosystem` required `name-version` in the qualifier
  (`distro=alpine-3.20.2`), but Trivy's apk dialect puts the name in the PURL namespace
  (`pkg:apk/alpine/…`) and only the bare version in the qualifier (`distro=3.20.2`) — the split
  found no name, returned "", and every component was silently skipped by the OSV distro query.
  Worst-direction failure: vulnerable reads as clean, with nothing logged. **Fix:** one shared
  `distroNameVersion` resolves both dialects (bare numeric qualifier → name from the PURL
  namespace) and feeds both `osvDistroEcosystem` and `healthDistro`, so the per-distro health
  rows (GUI-4) heal too. Found by the GUI-2b live round — the "first real SBOM of a kind finds
  the dialect gap" class, same family as KN-FIX-3.
- [ ] **FEED-CERT-1 — CERT advisory-membership signal (CERT-In / CERT/CC) + the filtered list
  (filed 2026-08-28, user ask; design-first).** LOW-MED — MED **if** the driver is CERT-In
  compliance (Indian-regulated estates track CIVN/CIAD advisories under the 2022 CERT-In
  directions). NOT a new vulnerability list: a CERT note is an authority flagging an existing
  CVE — the KEV shape — so the design is an **advisory-membership signal on carded CVEs**
  (D5-bounded, never a mirror), generic once for any national CERT. Three parts: (1) domain —
  `ExploitSignal` (or sibling) gains additive advisory memberships `(source → advisory id)`;
  a domain change, Must-ask, EDR-KNOWLEDGE-01 delta; memberships join KEV/EPSS as
  disposition-watcher premise drift and as deterministic AI-grounding facts. (2) sources —
  CERT/CC is per-CVE JSON (`kb.cert.org/vuls/api/`, perfect D5 fit, cheap, LOW value);
  CERT-In has NO structured feed (HTML/PDF, maybe RSS) — **step zero is a verification probe**
  of what is machine-readable; if scraping is the only path, the honest scope may be an
  operator-curated list upload (the scanner-report pattern), not a poller. (3) the read half —
  a findings/posture filter ("flagged by cert-in") + later a Communication compliance-report
  serializer, which wants R3's delivery channel anyway. Sequence: after the GUI/scanner track,
  beside R3.
- [x] **GUI-16 — "What's new" page: newest CVEs and their details (filed 2026-08-28, user ask;
  design settled at filing, D5-bounded; closed 2026-10-21).** LOW-MED, capability. **Layer 1 shipped 2026-10-19:**
  `GET /faultlines/recent?limit=` (newest cards by creation time, default 50, clamped 200, each
  card whole beside its `created_at`; `app.ReadService.Recent` over a `RecentLister` store port)
  and the dashboard's "What's new" rail page (entered · CVE · severity · KEV/exploit/EPSS ·
  summary · published fix · stage) with a card view per CVE (`#/cve/<id>`: ranges, fixes, the
  releases it touches). **Seen live on the VM 2026-10-21.** **Layer 2 shipped 2026-10-21:** `GET
  /faultlines/published-recently?days=` (NVD's published window, default 7, clamped 30; fetched
  live, never stored; each row flagged `carded`; a 5-minute adapter cache; 503 without a source,
  502 when NVD fails) and a second card on the page, loaded on a button press, with a **Gather**
  button per uncarded row onto the existing gather endpoint. Explicit like the gather, so no
  enable flag. **Measured on the VM 2026-10-21:** a 3-day window = 1,892 CVEs (2 carded), nothing
  stored, the cached repeat 0.4 s — but the first read took 187 s (ten 200-record pages at NVD's
  pace); PR #192 took the page from 2000 to 200 after a 3-day window at 2000 came back as an
  HTTP/2 reset. Open follow-up: measure 500 and 1000 per page and raise the size to the largest
  that NVD serves without resets. NOT a world-feed mirror — a page
  listing every CVE published this week would persist uncarded-CVE data, exactly what
  EDR-KNOWLEDGE-01 D5 forbids, and would be a worse copy of NVD/cve.org. Two doctrine-clean
  layers instead: **(1) the page** — newest **carded** Faultlines sorted by card-creation time
  (CVE · stored summary · severity band · exploit signals · published fix · which releases it
  touches), pure read over persisted estate-relevant data; the staying-current sweep, gather,
  and the autonomous analyst are what keep it fresh. Needs a small Knowledge read addition
  (list-faultlines-by-recency) + one GUI view. **(2) optional panel** — an ephemeral
  latest-published list fetched on view through the proxy (displayed, never persisted —
  "Gathering Is Not Knowing"), each row with a **Gather** button onto the existing
  `POST /faultlines/gather`, so entering the estate stays an explicit operator act. Related:
  [[FEED-CERT-1]] (a CERT-flagged filter would be a natural facet on this page). **Scope:**
  SMALL-MED (layer 1) + SMALL (layer 2).
- [ ] **REP-1 — Enterprise reports section (filed 2026-08-28, user ask; the R3 arc grown to its
  real size — grill as ONE design before any code).** MED-HIGH aggregate value; the named report
  set: PSM · SLA · **SVM-status (SVM = Software Vulnerability Manager, confirmed 2026-08-28 —
  possibly mirroring an incumbent tool's report; get a SAMPLE of the current report for the
  grill, reports are contracts with their readers)** · Fixed-Vulnerability · Fault · CVE-Status ·
  Customer-scan · Configuration/EOL. PSM expansion still unconfirmed.
- [ ] **REP-2 — assessment-workflow metrics page: the enterprise state vocabulary as a
  projection (filed 2026-08-28, user ask; design-first, grill WITH R2).** MED. The user's
  state set: Initial severity · Not Assessed · In Progress · In Analysis · Completely
  Assessed · Mitigate-with · Waiting-on-solution · No Release / Release / Mitigate-in-Future-
  Release · Accepted · No Solution · False Positive · Transferred. Mapping at filing: ~8 states
  are PROJECTIONS over existing data (no-position=Not-Assessed · under_investigation=In-
  Analysis · has-position=Assessed · accepted_risk=Accepted · not_affected+justification=False-
  Positive · affected+no-published-fix=Waiting-on-solution, flips automatically when a feed
  delivers a bound · proposals-trail=initial-vs-current severity). Three are GAPS needing
  structured Position fields: **mitigation link** (what mitigates), **target release** (fixed-in
  planning), **transfer/ownership** — the SAME structured-fields surface R2 has been waiting
  for; grill the two as one design. Architectural line: the enterprise vocabulary is a
  **configurable mapping** (stance+justification+card-facts → org state names), never a
  replacement state machine — VEX stays clean on the wire while the GUI page and the REP-1
  SLA/SVM reports consume the same bucket rollup. Likely from the incumbent process — a sample
  of the current metric page/report is grill input, same as REP-1.
- [ ] **LIC-1 — license visibility → policy flags → escalation manager (filed 2026-08-28, user
  ask; phased, design-first).** License risk is ADJACENT to security risk — same pipeline shape
  (evidence → policy → finding → human decision → report), different domain (no CVEs, no OSV,
  legal authorities, per-product policy matrices) — so full workflow would be a NEW bounded
  context, not a Knowledge bolt-on. The data already flows: CycloneDX/SPDX declared licenses sit
  byte-for-byte in every stored SBOM; the inventory parser currently discards them. Phases:
  **(0) visibility, SMALL-MED** — parse declared licenses into the inventory (additive field;
  API change, Must-ask) + show on component views; **(1) deterministic policy flags, MED** — a
  configured allow/deny/review license policy evaluated over the inventory, violations on the
  posture + a REP-1-family report (this alone answers "which has license issues"); **(2) the
  escalation manager, LARGE, own EDR** — routed escalations, legal-review positions; THE grill
  question is Governance-machinery-reuse vs own context. Constitutional line unchanged: a
  classifier's license verdict is Information — humans/policy decide. AI (optional, later):
  obligation summarization as a clearly-labeled Information capability. Related: [[REP-1]]
  (Configuration/EOL is the sibling "component compliance" report). **Home is Communication, not the GUI**: each report is a Publication
  (deterministic materialization, immutable content, supersede-not-edit, human-triggered) with
  its own serializer; the GUI "Reports" section is a thin trigger+list over the existing
  CreatePublication flow. Cost map at filing: **SMALL serializers over existing reads** —
  CVE-Status (posture), Fixed-Vulnerability (the D16 compare's `fixed` bucket — live-proven
  2026-08-28), Fault (the card), PSM (DASH-1 product rollup); **MED reads to add** — SVM-status
  (estate-wide aggregates), Customer-scan (C1 estate-graph join); **design-first sub-items** —
  **REP-1a SLA policy model** (fix-within-N-days per severity: the policy config does not exist;
  timestamps do) and **REP-1b component EOL data** (Themis holds none; endoflife.date is a clean
  JSON API and D5 fits — fetch EOL only for products/distros in the estate; feeds the
  Configuration/EOL report AND could flag EOL components on the posture). Pairs with **R3
  delivery** (SMTP/webhook) — a report nobody receives is a log line; build as one arc. AI:
  optional clearly-labeled executive-summary overlay (Information-class), never the figures. ✅ **CLOSED 2026-08-13** (EDR-GUI-01 grilled D1–D13; all four phases shipped + live-verified in PR #96; spike branch deleted; OpenSpec `phase3-gui-dashboard` archived). **P2 — roadmap.** The spike branch never merges; when
  the VM evaluation settles the style and feature set, the keeper is rebuilt properly (EDR +
  OpenSpec change): auth on its own inbound edge, the authority-line buttons (accept/reject/
  publish) designed rather than spiked, tests, coverage registration. Until then the spike doc is
  the running requirements capture.
- [x] **GUI-7 — dashboard cannot upload a scanner report (filed 2026-08-14).** LOW-MED, usability.
  ✅ **CLOSED 2026-08-14** — (a) shipped same day; (b) realized by multi-scanner Phase C below
  (raw Trivy JSON translated in-browser; further tools by demand per D16, which is a design
  posture, not an open defect).
  ✅ **(a) SHIPPED 2026-08-14** — `scanner-report` in the SBOM-manager kind selector, curated
  `{findings:[…]}` shape auto-detected with a finding count in the file note, and `format` sent
  only for the sbom kind (`cmd/dashboard/static/app.js`). **(b) remains open:** accept a **raw**
  Trivy JSON and translate it to the curated document — a design question (client-side JS mirror
  of the TESTING.md jq recipe vs a server-side translator ACL; a translator that lives
  server-side belongs to a context, not the dashboard — "Must ask" before building). Skip counts
  must surface in the UI when (b) lands: "ingested most of the report" and "ingested the report"
  must not look alike to an operator.
  ✅ **Multi-scanner Phase A SHIPPED 2026-08-14** (EDR-GUI-01 amendment D14, the labeling
  phase): `provenance_source` on `EvidenceSummary` (spec + regen, threaded
  store→wiring→app→handler — the column existed since Evidence migration 000001; the D14-flagged
  API change, additive/read-only), the upload form auto-fills it from the report's per-finding
  `scanner` field (scanner-report kind only), and the evidence table gained Source (tool chip) +
  Filed (relative time) columns.
  ✅ **Phase B SHIPPED 2026-08-14** (D15): the release posture's "Scans" card lists each
  scanner-report row (tool chip · filed · async asserted-count), click-through to
  `#/scan/<evidenceId>` — the stored document fetched through the proxy and joined to the
  posture by CVE in the browser; per claim the tool's assertion beside the enterprise state
  (band/stance/priority bar, drawer deep-link); asserted/matched/decided/no-Finding tiles; the
  honest remainder rendered dimmed with a filtered-at-ingestion label. No new backend truth.
  ✅ **Phase C SHIPPED 2026-08-14** (D16): raw Trivy JSON accepted by the upload form —
  `detectTranslator` + `translateTrivy` (a pure-function port of the TESTING.md jq recipe,
  including the ecosystem vocabulary map), Kind auto-set to scanner-report, skip count in the
  file note, curated document is what uploads. Phase D stays deferred as recorded.
- [x] **GUI-15 — second in-browser scanner translator: Grype first, Xray / Black Duck by demand
  (filed 2026-08-21 with the tier roadmap, EDR-ENHANCE-T3).** LOW-MED, capability. **Grype shipped
  2026-10-19** as `internal/evidence/adapters/report/grype.go`: D5a row 5b (`matches` + a descriptor
  naming grype), `converted_by: grype@1`, Trivy's rules exactly (no invented purl, `descriptor.timestamp`
  or the caller's time and never the clock, counted skips, shape refusals) plus Grype's own: a
  GHSA-keyed match takes its first related CVE; the 3.x CVSS entry is read. Golden frozen from day
  one (no prior implementation to equal). Xray / Black Duck stay by demand. EDR-GUI-01 D16
  fixed the shape — one pure translate function + a detector per tool, the curated `{findings:[…]}`
  document staying the only wire contract — and Trivy proved it live. Grype is the closest dialect
  and the most requested; each further tool registers only on demand. ~~**Dep:** GUI-10's test
  harness lands first, so the second translator is born tested (the first one's live-only testing
  is exactly the gap GUI-10 records).~~ **Re-shaped 2026-10-12:** the item stands, the location
  does not. EDR-INTAKE-01 D4 retired the in-browser translators, so "a second scanner dialect" is
  now a **Converter in `internal/evidence/adapters/report`** registered against a `Detect` row —
  born tested by construction (its tier is 90% coverage and the registry's detection table is a
  closed, tested enum), which is why GUI-10 closed by removal rather than by harness.
  **Scope:** SMALL per tool.
- [x] **SCAN-NESSUS-1 — Nessus `.nessus` reports through the intake door (filed and shipped
  2026-10-24, by owner ask).** `internal/evidence/adapters/report/nessus.go`: D5a row 1b (XML root
  `NessusClientData_v2`, after the CSV row and before the JSON rows), `converted_by: nessus@1`,
  decided in EDR-INTAKE-01's 2026-10-24 amendment (N1–N10). Only vendor advisory checks
  (`… Local Security Checks` with `Remote package installed` lines) become findings, one per CVE ×
  package; the component is name + version + `rpm` and **no purl is built**, so it resolves onto its
  SBOM twin or shows as unresolved. Upstream version checks are counted in `findings_skipped`: on a
  real RHEL 8 export they were ~250 of ~254 CVEs per host, mostly backport false positives. Every
  host in a file is filed under the one release named; nothing about the hosts is kept. Dashboard
  picker takes `.nessus` / `.xml`. Measured on the owner's real 4-host export: 56 kept of 1613
  considered. **Open follow-ups, each its own decision (amendment gates G1–G4):**
  - [ ] **G1 — version spelling.** The owner assumed Nessus `<version>-<release>` equals the SBOM
    inventory's version for the same RPM (epoch is the risk); to be confirmed with a matching SBOM +
    `.nessus` pair on the VM. If it differs, every finding shows as unresolved, and N4 needs a stated
    normalisation.
  - [ ] **G2 — upstream version checks as information**, below the finding line, if at all.
  - [x] **G3 — software no package manager owns** (a hand-installed Tomcat, vendored gems): a real
    blind spot of an RPM SBOM; needs a plugin → package-identity rule that never guesses.
    ✅ **CLOSED 2026-10-27** — EDR-INTAKE-01's 2026-10-27 amendment (H1–H6), see P-G3 below.
  - [ ] **G4 — a fix is an absence**: next week's scan omits a fixed issue and nothing closes the
    scanner Finding. Same design as "Current SBOM and finding cleanup" (`EV-CURRENT-SBOM-1`).
  - [ ] A host count on the receipt (small; receipt shape change).
- [x] **SCAN-NESSUS-2 — `.nessus` is the SBOM, the Nessus CSV is the scan report (filed and shipped
  2026-10-26, by owner ask).** EDR-INTAKE-01's 2026-10-26 amendment (P1–P9, C1–C6). The owner's
  teams have no SBOM; they keep two exports per scan. A `.nessus` upload is now `sbom / nessus` by
  default: `nessus-inventory@1` turns plugin 22869's package list into a CycloneDX 1.5 document
  (OS-vendor packages only, purl `pkg:rpm/<ns>/<name>@<ver>-<rel>?distro=<os>-<x.y>[&epoch=N]`),
  filed as `format=cyclonedx` with `converted_by` / `source_digest`; the rest is counted in the new
  receipt field `components_skipped` (migration 000005). `kind=vuln-report` (new declared-kind
  parameter) keeps the 2026-10-24 findings road. A Nessus CSV is `vuln-report / nessus-csv`
  (`nessus-csv@1`, same class-A rules, `observed_at` required); the dashboard asks for a scan date
  for a `.csv`. Measured on the owner's real export: 1249 packages kept, 42 skipped.
  **Open gates:**
  - [ ] **P-G1 — coverage against a real SBOM.** No source RPM and no arch in plugin 22869; compare
    CVEs found from this inventory with a syft/vendor SBOM of one host.
  - [ ] **P-G2 — other vendors' RPMs** (database vendor repo, EPEL): a vendor → namespace rule each.
  - [x] **P-G3 — hand-installed software** (= G3 above). ✅ **CLOSED 2026-10-27** (owner chose
    the full design). EDR-INTAKE-01 amendment H1–H6: a detection plugin's `Path` block is a
    hand-installed component only when it carries no package mark, lies outside the rpm trees
    and no RPM of that product is on the host (H1 — measured first: 181 of 193 unmarked paths on
    a real host were RPM-owned, so "unmarked = hand-installed" would have invented 180 phantom
    components); identity = the plugin's product + Nessus's CPE, purl from a closed CPE table
    (Maven JARs) else `pkg:generic/<vendor>/<product>` (H2); Nessus's class C results on those
    paths become findings on both report roads (H3, `nessus@2` / `nessus-csv@2`); the inventory
    files them with `cpe` and `themis:install-path` (H4, `nessus-inventory@2`); receipt
    `components_unmanaged` + migration 000006 (H5). Yield on the real host: +4 components,
    +9 real CVEs (Tomcat), 0 phantoms. **Open follow-up:**
    - [ ] **KN-CPE-1 — judge a `generic` component by Themis's own feeds.** A hand-installed
      Tomcat is `pkg:generic/apache/tomcat@<v>` with its CPE on the component; no feed discovers
      by CPE (NVD only enriches cards that exist), so it is judged by the scanner's findings
      alone. Either a CPE → Maven table line per product (a decision each) or a CPE-keyed NVD
      discovery seam. Decide when a second such product appears.
      **It has (measured 2026-12-30):** 15 stored SBOMs of three BusyBox-based monitoring images
      carry `pkg:generic/busybox@1.38.0`; no feed is asked about it, so a BusyBox CVE reaches
      those releases only through a scanner report. Waits for the owner's decision.
  - [ ] **Epoch spelling on the report road.** The inventory version has no epoch (the form every
    real advisory line seen so far used); if Nessus ever prints `1:` in `Remote package installed`,
    that finding will not resolve onto its inventory twin. Check on the VM round.
- [x] **KN-SAVE-TAIL-1 — a card save re-sent the card's whole proposal history (found and fixed
  2026-10-26, VM round of SCAN-NESSUS-2).** The first full RHEL host SBOM (1249 packages from a
  `.nessus` file) planned 51,641 (component, CVE) folds. `Store.Save` wrote every proposal of the
  card on every fold (`ON CONFLICT DO NOTHING`, one round trip each), and `FoldProposal` saved even
  a verbatim restatement that changed nothing. Cards on the VM averaged 87 proposals (max 2136),
  so the apply phase ran as ONE write transaction for well over 13 minutes — exactly the long
  transaction EDR-EVENTBUS-01 D7 keeps discovery out of. Now a save inserts only the proposals
  above the stored `MAX(seq)`, and a restatement (not recorded, not created, no note) is not
  saved at all. Pinned by `TestSaveWritesOnlyTheNewTail` and `TestFoldProposal_EnrichAndNoOp`.
- [x] **KN-RHEL-MAJOR-1 — OSV answers a RHEL 8 package with RHEL 9/10 advisories (found and fixed
  2026-10-26, VM round of SCAN-NESSUS-2).** Discovery queries OSV's single `Red Hat` ecosystem,
  which holds every product release. For a patched RHEL 8 host kernel (`4.18.0-553.177.1.el8_10`)
  OSV returned 415 records, ALL naming `enterprise_linux:9`, `rhel_eus:9.x` or
  `enterprise_linux:10.x`; their `<0:5.14.0-…el9` bounds read as "not yet fixed" next to an el8
  `4.18.0`, so each kernel package opened ~3,490 CVEs (28,551 open matches on one release, 4163
  informational Findings). Rocky and Alma were never affected: OSV keys them per major. Now the
  OSV client keeps a Red Hat record only when one of its affected entries names the component's
  major (`Red Hat:<product>:<N>[.x]`), or when none names a readable release at all — an
  unlabeled record is kept, so the filter can only remove what it can read. **Not done:** the wrong
  matches already stored for RHEL releases correlated before this fix stay until a cleanup is
  decided (a one-time re-judgement or retirement pass; owner decision).
- [x] **EV-DEDUP-EMPTY-1 — every clean converted report after the first was refused on another
  release (found and fixed 2026-10-26, VM round of SCAN-NESSUS-2).** A converted report that
  keeps no finding files `{"findings":[]}`, and Evidence deduped on the filed bytes alone, so a
  second fully patched scan for another release came back `409 duplicate_other_release`
  (measured: release B's `.nessus` report collided with release A's empty CSV report).
  EDR-INTAKE-01 amendment D3b: a converted document's identity also names its source digest;
  uploads that were not converted keep the plain fingerprint, pre-D3b rows still dedup on the
  same release, and nothing stored is rewritten.
- [x] **KN-EPOCH-1 — an rpm install whose epoch lives only on the purl read as below every
  bound of its own build (found and fixed 2026-10-27, first day of KN-OPEN-REASON-1 on the
  VM).** The new premise made it visible at once: 280 of 849 "behind" rows on a fully patched
  RHEL 8 host were `java-21-openjdk 21.0.12.1.1-1.1.el8 is below … 1:21.0.12.1.1-1.1.el8` — the
  same build. The Nessus inventory converter keeps the epoch on the purl (`epoch=1`, P3, so an
  advisory line resolves onto the component) and not in the version; Trivy and Syft spell it in
  both; every Red Hat/OSV bound carries it; rpm ordering compares the epoch first. OSV discovery
  already restored it from the purl for its query (`osvVersion`) — the fixed-verdict and the
  range gate did not, so two readers of one component disagreed. Fix: `value.RPMInstalledVersion`
  is THE rule (rpm only; version wins when it already carries `N:`; `epoch=0`/non-numeric
  ignored), used by discovery, `judgeOccurrence` (and both bridge hops) and the correlation
  range gate; `VerdictGeneration` 4 re-judges history. The other 569 "behind" rows were a second
  honest shape — RHEL 8's base-repository perl 5.26 against fixes that exist only as
  `perl:5.30`/`5.32` stream rebuilds — and the premise now names it ("fixes are module-stream
  builds and the installed package is not"). Nothing is cleared by the wording; the epoch fix
  clears exactly the rows whose build satisfies its bound.
- [x] **KN-OPEN-REASON-1 — an open occurrence never said why it was open (filed and fixed
  2026-10-26, by owner ask).** EDR-VERDICT-01 D10. Measured on the Nessus VM round: a fully
  patched RHEL 8 host kept ~1,300 open rpm rows with an empty `verdict_reason`; the inspected ones
  were real and unreachable by `dnf update` (mysql 8.0 / ruby 2.5 streams, fixes only as 8.4 / 3.x
  module builds), and nothing on the page distinguished that from "no fix exists". The open verdict
  of an rpm occurrence now states what it was compared against (no fix · no fix for this EL major ·
  below every same-major bound, naming up to three) and flags fixes that are module builds of
  another upstream series as *likely another module stream*. Audit text; nothing branches on it.
  `VerdictGeneration` 3 rewrites history through the catch-up sweep, and a premise-only change now
  reaches Governance as `ComponentVerdictChanged`. **Deferred:** a structured hint beside the text
  (needs migrations on both contexts and an API change; nothing reads it yet).
- [x] **KN-PROPOSAL-BLOAT-2 — cards still grow on every correlation (filed 2026-10-26).** ✅
  **CLOSED 2026-10-27** (option A, owner's choice). **Measured first** on the estate: 206,475
  proposal rows for 94,657 distinct facts, and the whole excess is ONE source — OSV vuln-facts,
  80,986 rows for 12,749 facts (6.4 copies each); every other source sits at ~1.0. The biggest
  card (a setuptools CVE, 2,155 rows) holds two distinct OSV facts written 679 times each on
  one day. **Cause:** discovery returns the same OSV record once per component it names, and
  `applyDiscovered` folded every copy; the CVE has two OSV records (a GHSA and a PYSEC) that
  alternate down the plan, so the domain's latest-only restatement rule never matched. **Fix:**
  `applyDiscovered` folds each distinct (CVE, source, kind, payload) ONCE per run and hands the
  later copies the card the run's latest fold returned, so every component is still judged
  against this run's reconciled card; `domain.Proposal.Restates` exports the comparison the
  rule already owned. **No domain rule changed:** a re-run still records a record the card does
  not hold LAST (the ~2-rows-per-record-per-run tail named below), and a reverted feed value is
  still recorded twice; the any-earlier rule (option B) stays an owner decision. Existing
  duplicate rows are NOT cleaned up — a separate decision. Original filing follows.
  One VM
  card holds 2136 proposals (average 87 over 1348 cards). KN-PROPOSAL-BLOAT-1 drops a proposal
  only when it equals the LATEST one from the same source and kind. Suspected cause, not yet
  measured: OSV discovery folds one `vulnFacts` per OSV record, and one CVE is named by several
  records (each RHSA/RLSA/ALSA that rebuilt it), so the latest `osv` proposal on a card is
  usually another record's and every re-correlation appends again. Measure first: distinct
  payloads vs rows per card, as BLOAT-1 did. `KindApplicability` already compares against ANY
  earlier statement from the source; extending that to `vulnFacts` changes what counts as a new
  observation (a domain rule) and needs the owner's OK. KN-SAVE-TAIL-1 removed the write cost;
  this is the remaining read/reconcile cost, which grows with every correlation.
- [x] **GUI-10 — D16 translators have no unit-test harness (filed 2026-08-14).** ✅ **CLOSED
  2026-10-12** — by removal, which is the better answer than the harness this item was asking
  for. EDR-INTAKE-01 D4 moved the one converter per dialect server-side
  (`internal/evidence/adapters/report`), and `phase3-report-intake` group 4 deleted the
  in-browser translators: there is no longer any JavaScript converter to test, and the Go one is
  covered at `domain`/`app`-tier coverage with a **byte-equality** gate against the
  implementation it replaced (`testdata/oracle/translate_trivy.js`, run under node where node
  exists, plus committed goldens where it does not) and named semantic invariants beside it. No
  JS test runner, no node dev dependency, no build change. The decision this item deferred —
  "harness vs porting translator tests to Go" — was answered by porting the translator itself.
  Original filing follows. LOW, quality.
  D16 says each translator is "a pure function with its own tests", but the repo has no JS
  test runner and `cmd/dashboard/static/app.js` is untested by design (the spike-ported GUI is
  tested at the Go proxy/handler seam). Adding a node-based dev dependency + Makefile hook is
  a build change ("Must ask") — decide harness vs porting translator tests to Go via a JS
  engine when a second translator lands. Until then the translator is exercised only live.
- [x] **AI-CMP-1b — the Information path never validates `subject_id`; the model can echo the wrong
  one (filed 2026-08-24, live; closed 2026-10-19).** LOW. **Done:** the Information branch compares
  the echoed `subject_id` (or `finding_id` when that is all the answer carries) with the Selection's
  subject and appends a "[SUBJECT ECHO …]" caveat to the text on a mismatch — warning, never a
  refusal, like the ungrounded-mentions scan; a correct or absent echo adds nothing. Live-witnessed twice on `compare_releases`: the prompt tells the
  model to echo the CANDIDATE release id in `subject_id`, and CyberPal returned the BASELINE id instead
  (`rel-old` on the e2e fixture; the baseline id on the P1 pair). Harmless today — `subject_id` is
  response metadata, the prose and cited CVEs were correct — but the Decision path validates its
  `finding_id` echo and the Information path validates nothing, so a capability cannot rely on the field.
  **Fix shape:** a cheap subject-echo check on the Information branch (the expected id is known — it is the
  Selection's subject), warning-not-fatal like the rationale scan (an echo mismatch is a labeling slip,
  not an ungrounded citation). **Scope:** SMALL.
- [ ] **AI-PROSE-1 — narration renders priority NUMBERS as severity WORDS / restates aggregates loosely
  (filed 2026-08-24, live).** LOW, expected-by-design note. `compare_releases` rendered "residual priority
  of critical" instead of "152", and once mis-restated a bucket count. Grounding Verification anchors to
  IDENTIFIERS, not to arithmetic in prose (T8), so this is not a gate failure — it is the documented limit
  of what the gate guarantees. **Not a bug to fix so much as a reading rule to socialize:** trust the named
  CVEs and the deterministic tiles; treat summary numbers in the prose as prose. Captured so the demo
  narration's "critical" wording is not mistaken for a defect. Revisit only if a stricter numeric-claim
  check is ever wanted (it would need the model to cite numbers as structured fields, not free text).
- [x] **AUTO-VOL-1 — the autonomous analyst proposes too much per sweep; one decision cascaded to
  110 advisory proposals (MEASURED LIVE 2026-08-26).** FIXED 2026-08-26 (`feat/auto-vol-1`). MED, usability. Δ4b's walking skeleton is
  SAFE (verified live: `decided_findings=0`, every ai proposal stays `proposed`, never
  auto-accepted — the constitutional bar held at volume) and IDEMPOTENT (`autonomous_proposals`=110,
  the count held at exactly 110 across ~6h of 2-minute ticks — dozens of sweeps re-proposed NOTHING). But one seeded `not_affected` cascaded — via semantic
  similarity — into **110 advisory proposals in a single 2m sweep** (examined 215, proposed 110).
  That is exactly the "operators distrust and disable the plane" noise D-Δ4b-5 worried about, made
  concrete: the guardrails contain the DANGER, not the VOLUME. Two levers are too loose:
  (1) **no per-sweep proposal cap** — the pool (500 tokens × cost 1) admitted all 110 without
  pausing; a first-run pool should be sized to pause, and/or a hard `max-proposals-per-sweep`;
  (2) **the precedent-match threshold is too permissive** — the analyst proposes on ANY decided
  precedent the semantic search returns, however weak; it should require a STRONG match (high cosine
  AND meaningful release_overlap, both already computed by the G-AI-3 delta ranking) before advising.
  **Fix shape:** add a min-similarity/overlap gate in `AutonomousSweep.gather` + a per-sweep cap;
  both are small, additive, and testable. A Δ4b follow-up refinement (the skeleton proved the seam +
  the guardrails, which was its job); this is the tuning the live run surfaced.
  **DONE (2026-08-26):** `bestQualifyingPrecedent` now gates on a min cosine (default **0.75**) AND
  a known min release-overlap (default **0.5**, the G-AI-3 delta) — the exact-CVE fallback (same CVE,
  Score 0 by lookup) is exempt from the cosine floor; plus a per-sweep `maxPerPass` cap (default
  **20**, worst-first, `SweepResult.Capped` flagged, the remainder held unproposed for the next
  window). All three are operator-tunable via `THEMIS_INTELLIGENCE_AUTO_MIN_SCORE` /
  `_AUTO_MIN_OVERLAP` / `_AUTO_MAX_PER_PASS` (the last `< 0` = explicitly uncapped); startup logs the
  effective values; the sweep log gains a `capped` field. app-ring coverage 100%.
  **LIVE-VERIFIED on the VM (2026-08-26):** clean-slate run (117 stale `ai` proposals + idempotence
  record cleared) against the SAME 215-Finding estate that produced 110 before. Four consecutive 2m
  sweeps each read `proposed=20 examined=215 capped=true`, with `skipped` climbing 107→127→147→167
  (+20/pass — the idempotence record advancing worst-first, never re-proposing). The gate rejected
  the weak precedents (skipped), the cap bounded each pass at exactly 20, `paused=false` (cap bit
  before budget). Guardrails held throughout: `ai_accepted=0`, `decided_findings=5` unchanged. 110→20.
  Box returned to default-OFF, test proposals cleared. **CLOSED.**
- [ ] **GUI-11 — the per-scan join is blind to aliases: a GHSA-keyed claim can never match
  (filed 2026-08-17, live test).** LOW → **re-scoped 2026-08-23 (T2 execution): DESIGN-FIRST,
  blocked on a Knowledge domain decision.** The T2 plan assumed the card's alias set existed to
  expose — it does not: every feed ACL normalizes GHSA/DSA/RHSA ids to the canonical CVE at
  ingestion and DISCARDS them (`osv.go` folds `rec.ID`+`rec.Aliases` to one CVE; nothing persists
  the aliases). The real fix is therefore a Faultline addition — an append-only union `aliases`
  set captured at ingestion, reconciled, stored, exposed on the card read (plus a per-release
  bulk read for the browser join) — a domain-model + migration + ACL change needing its own
  EDR-KNOWLEDGE-01 decision before code. Honest today (the chip's wording covers it); implement
  when the alias decision is taken.
  report's `GHSA-6v7p-g79w-8964` (msgpack) row renders "no Finding — filtered at ingestion"
  — correctly for that document, but the scan view's browser join (`viewScan`, join by literal
  `f.cve` against posture `p.cve`) would say the same even when the release DOES carry the
  corresponding CVE, because Knowledge normalizes aliases into the card while the client join
  never sees them. Honest today (the chip's wording covers it), silently pessimistic tomorrow:
  any tool that emits GHSA/DSA/RHSA ids inflates the "No Finding" tile. Fix shape: expose the
  card's alias set on the posture row (or a Knowledge alias-resolve read) and join through it.
- [x] **GUI-12 — raw-scanner re-upload dedup is defeated by the translation timestamp
  (filed 2026-08-17 from code, MEASURED live the same day).** ✅ **CLOSED 2026-08-28**
  (`fix/gui12-rescan-dedup`, per EDR-ENHANCE-T1 decision 1): `translateTrivy` now derives
  `observed_at` from the raw report's own `CreatedAt` (the time the tool actually observed;
  Trivy's 7-digit fractional seconds trimmed to milliseconds for `Date.parse`, offsets
  normalized to UTC, node-verified deterministic) — byte-identical raw re-uploads translate to
  byte-identical curated documents and Evidence's content addressing dedups them. The EDR's
  "omit and let the server stamp" fallback was verified NOT to exist on the wire (the scanner
  ACL's `parseObserved` rejects a blank `observed_at` — omitting would silently void every
  finding), so a report with no usable `CreatedAt` keeps the fresh stamp AND the file note says
  "stamped fresh, so a re-upload will NOT dedup" — silently losing dedup and visibly losing it
  must not look alike. Browser-side only; born untested by design — GUI-10's harness covers it
  when it lands. Live verification: re-upload the same raw Trivy file twice → one scan row +
  the 409/dedup toast.
  _Original filing:_ the SAME raw Trivy file uploaded twice yielded two curated documents and
  two scan rows (Round-2 live test 2026-08-17) — a double-click or re-run CI job inflated the
  Scans card and doubled every claim in the per-scan join.
- [x] **EV-DEDUP-1 — the same bytes filed against a DIFFERENT release were silently swallowed:
  `created=false` read as success while the new release received no evidence.** ✅ **CLOSED
  2026-08-19 (measured live: a fix-verification candidate stayed empty and only the compare's
  422 revealed it).** EDR-EVIDENCE-01 D3 (one observation, one record — dedup by bytes alone)
  holds; the defect was the SILENCE. Now: same bytes + same release ⇒ benign dedup (unchanged);
  same bytes + different release ⇒ **409** naming the release + evidence id the content already
  resolves to (`ContentFiledElsewhereError`, spec'd on POST /evidence, rendered verbatim by the
  GUI toast). Integration-tested (`TestSave_Idempotent` cross-release arm).
- [x] **COMM-VEX-1 — no RELEASE-scoped VEX document (filed + grilled 2026-09-02 →
  EDR-COMMUNICATION-01 D13).** ✅ **IMPLEMENTED 2026-09-02 (`feat/comm-vex-rollup`; live
  validation on the VM pending).** All three groups: ① `domain/rollup.go` (pure
  MaterializeRollup + recorded input set + ComputeRollupDrift) + the OpenVEX rollup
  serializer (multi-statement, `x_themis` vintage block, clearances as bracketed notes) +
  `RollupPublication` as its OWN record — the Publication aggregate is Position-anchored
  (single stance, hard-validated) and a rollup is a materialized POSTURE, so it gets its own
  table (`release_rollups`, migration comm 000005) rather than a weakened invariant;
  ② `app/RollupService` (create/preview/status/get/list, D5 supersede chain per
  (release, format, audience)), `release_id` subject union on POST /publications +
  /previews, the fail-closed Registry name-chain client (422 when unresolvable), and the
  upstream enablers the detail-check demanded: Governance posture gains `position_version` +
  `position_rationale` (both were designed-for but not on the wire) and Registry gains
  GET /projects/{id} + /products/{id} (the upward hops the DASH-1 traversal cannot answer);
  ③ GET /releases/{id}/rollup-status — exact drift from the recorded input set (changed
  decisions / new・removed findings / annotation-only). Deviations recorded honestly:
  **withdrawn-CVE exclusion (D13.3) deferred** — the posture carries no withdrawal signal,
  the field/preamble slot are plumbed, always 0 until Governance exposes it; **rollup
  delivery-channel integration + outbox events deferred** (the delivery worker keys on
  per-Finding publications; follow-up when a channel needs rollups). **LIVE-VALIDATED
  2026-09-02 (~17:57 IST, P1 estate):** preview rendered 120 statements with the product
  purl `pkg:generic/P1/project-alpha@20.1.0.0-118` on each; a decided finding SPOKE
  (CVE-2017-18342 `fixed`, subcomponent pyyaml@3.12) beside honest `under_investigation`
  rows with scope-sized annotations; publish 201 → status `found:true stale:false
  statements:120 "current"`. BONUS validation en route: the first attempt hit the D13.4
  fail-closed path for real (stale Registry binary → hop 404 → clear 422 naming the hop, no
  UUID-labeled document shipped) — the exact failure mode the grill most wanted never to
  ship, witnessed refusing correctly. Remaining optional demo: decide a finding → status
  flips to `STALE: 1 changed decision(s)` → republish supersedes (drift machinery unit- and
  HTTP-tested; the live flip just hasn't been photographed).
- [ ] **COMM-VEX-1b — CSAF rollup serializer (filed 2026-09-02 from the D13.5 format order).**
  LOW until a consumer asks (REP-1's incumbent world suggests one will). The CSAF product-tree
  work deserves its own focus; the OpenVEX rollup already answers the customer question. Same
  materializer, new registry entry; unsupported rollup format 400s until it lands.
- [ ] **GOV-VERDICT-1 — opt-in policy path: an all-cleared finding raises a system
  `not_affected` proposal (filed 2026-09-02 from the D13.1 grill).** LOW, design-first,
  Governance. Today a vendor-fix clearance updates occurrence rows and queue state but raises
  NO proposal — so there is nothing for a policy to accept, and a fully-cleared finding can
  never lawfully speak `not_affected` in a customer document (D13.1 keeps it
  `under_investigation` + annotation). The hook: when a finding's last open carrier clears,
  raise a system proposal citing the clearance premises; the EXISTING policy auto-accept and
  constitutional bar (never for AI proposals; system proposals per current rules) decide.
  Premise drift is already guarded — a re-opened verdict is exactly the disposition-watcher
  shape. Grill before code: proposal wording, whether Inferred-grade clearances qualify or
  Observed-only, and interaction with residual-priority (the finding is already off the
  queue when this fires).
- [ ] **EV-DEDUP-2 — should one observation be attachable to MANY releases?** LOW, design-first.
  **Design DELIVERED 2026-08-23 (T2's last item): EDR-EVIDENCE-01 D10 (PROPOSED)** — observation
  stays one record (D3 upheld); a new `evidence_filings` association table carries
  (evidence, release); same bytes + new release becomes a FILING with its own
  `EvidenceRegistered` event (correlation runs for the new release), replacing the 409.
  Implementation enters the queue only when D10 is confirmed.
  The D3 refusal (EV-DEDUP-1) is honest but leaves "the same document genuinely describes two
  releases" (a re-tagged image; two releases cut from one build) unsupported — today the second
  release needs byte-different content. Supporting it means an association model (document
  stored once, filings per release, events per filing) — a real D3 revision with correlation
  and read-API implications. Needs an EDR decision before code; rarely bites in practice
  because real SBOMs carry serialNumber/timestamp and differ per build.
- [x] **GUI-14 — every SBOM over 1 MiB uploaded via the GUI died as a fake 502 "node
  unreachable".** ✅ **CLOSED 2026-08-19 (measured live the same day, first real-size SBOM
  through the authed dashboard).** The write-gate's D13 identity check buffered a mutation
  body via `LimitReader(1 MiB)` and handed the proxy ONLY the truncated bytes while
  Content-Length still promised the full file — the outbound write died mid-stream and the
  proxy's ErrorHandler reported the healthy Evidence node as unreachable. Invisible until now
  because every prior GUI write (decisions, scanner reports) fit under the cap. Fix, both
  halves honest: `documentPosts` routes (the evidence upload — a pure document intake, no
  identity claims to check) skip the identity buffer and stream through INTACT at any size;
  every other mutation over the cap refuses with a real 413 ("body too large for a
  decision") instead of forwarding truncated — which also closes the padding bypass that
  merely skipping the check would have opened in D13. Scope/session/reverify still enforced
  on document routes. Test: `TestGate_LargeBodies`.
- [x] **GUI-13 — the SBOM manager could not file a NEW build: every selector was a dropdown of
  what already exists.** ✅ **CLOSED 2026-08-19 (filed same day, live VM finding).** The upload
  form offered only registered Product/Project/Release — but a fresh SBOM is BY DEFINITION a
  build that is not registered yet (the fix-verification loop's candidate), so the GUI could
  receive a scan against an old build and never a new build at all; first registration lived
  only in `scripts/gf-upload-sbom.sh` (which itself always creates a fresh chain unless `-r`,
  and predates auth). Fix: each selector gains “＋ New…” revealing a name/version field; upload
  registers the missing Product→Project→Release chain first (existing Registry write endpoints —
  no new API surface; the D11 gate already classifies them as writes), then files the document
  against the new release. Reuse-not-duplicate guard: typing a name that already exists in the
  loaded list is refused with "pick it from the list". After registration the entries solidify
  into the dropdowns, selected, so the follow-up scan upload needs no re-typing.
- [x] **KN-SCAN-2 — detection origin is invisible past the card.** ✅ **CLOSED 2026-08-14**
  (filed same day). `DetectionOrigin` now rides the whole path: both `RecordMatch` producers
  stamp it (`discovery` for correlation + the re-discovery sweep; `scanner/<name>` from the
  record's previously-dropped `scanner` field, bare `scanner` when unnamed) →
  `ComponentMatched` (additive/omitempty, schema declared — the contract schema was also
  trued-up to declare the already-shipping additive fields it silently omitted) → Governance
  `finding_components.detection_origin` (migration 000011, first-wins upsert) → the read API
  (`detection_origin` on Component) → a "found by scanner/…" chip on the drawer's matched
  components (discovery stays unmarked — it is the default, not a signal). **One deliberate
  deviation from the filed fix shape:** the engine name did NOT go into the proposal source —
  source stays the closed-vocabulary `scanner` so the trust/precedence tables remain enumerable
  (TRUST-2); the card's proposal history therefore still reads generic `scanner`, and the
  per-engine answer lives on the match/Finding, which is where the operator asks it. Provenance
  only, never authority. **Live-verified 2026-08-14 on a fresh-wiped estate:** Anchore/Syft SPDX
  SBOM → 100 cards / 343 discovery matches / 100 Findings; a real Trivy report uploaded through
  the new GUI selector produced two `scanner/trivy` components (setuptools@70.3.0 on
  CVE-2026-59890 + CVE-2025-47273) sitting beside discovery's setuptools@39.2.0 on the SAME
  Findings — the two-engines-one-decision shape, with provenance distinguishing the rows.
- [x] **KN-SCAN-3 — canonicalize scanner-report component ecosystems (filed 2026-08-14).**
  ✅ **CLOSED 2026-09-02** (KN-VERDICT-1 Group 4 — the canonical-world plan grouping NEEDED it:
  `CanonicalEcosystem("python-pkg")` returned it verbatim, so the measured mixed-world case
  split one pypi job into two actions, which is how the gap stopped being cosmetic). Fix as
  filed: `value.NormalizeEcosystem` gains the Trivy analyzer aliases (`python-pkg`→pypi,
  `node-pkg`→npm, `gobinary`/`gomod`→go, `jar`/`pom`→maven, `gemspec`→gem — mirroring the
  dashboard's `TRIVY_ECOSYSTEMS` map), and `adapters/evidence/scanner_source.go` canonicalizes
  at the parse seam, so every downstream consumer (verdicts, fix selection, plan grouping)
  reads one vocabulary; unknown analyzer names still pass through untouched (KN-FIX-3
  fail-safe). _Original filing:_ Trivy names ecosystems in its own vocabulary and the curated
  recipe used to pass it verbatim, so a scanner row read `python-pkg` beside discovery's
  `pypi` for the same package.
- [ ] **KN-VERDICT-1 — a vendor-backported fix cannot clear a live finding: the rpm fixed-verdict
  never reaches it across any of its three links (filed 2026-09-02, MEASURED live on
  P1/project-alpha/R20.1.0.0-118, CVE-2025-47273).** HIGH for the estate's trust in the queue;
  cluster EDR-VEX-01 / EDR-CORRELATION-01; link (a) is design-first. The estate flags setuptools
  vulnerable while Red Hat backported the fix into RHEL 8.10 (RHSA-2025:11044,
  `python-setuptools-0:39.2.0-9.el8_10`; Rocky's RLSA-2025:11044 is the 1:1 clone the `rocky`
  feed rightly skips — those bounds arrive via `redhat`). Every feed reads healthy because every
  feed IS healthy: the Hydra doc lists RHEL 8 as Affected-with-errata, NOT `not affected`, so the
  Phase-2 suppression overlay correctly never fires — the ONLY path that can clear this finding
  is the Phase-3 rpm fixed-verdict (`app/correlate.go` + `value.RPMFixedByStream`). Three links,
  each verified in code, keep that verdict away from it:
  **(a) No cross-ecosystem bridge — the big one, design-first.** The estate carries setuptools as
  a PYTHON package (`setuptools@39.2.0`, pypi/python-pkg — the very component KN-SCAN-2's
  2026-08-14 live verification recorded on this same CVE), while the vendor fix folds as Package
  `python-setuptools`, Ecosystem `rpm`. `FixesFor("setuptools", "pypi")` matches nothing and
  `RPMFixedByStream` refuses non-rpm ecosystems by construction — each fail-safe correct alone,
  jointly a PERMANENT false positive for every distro-owned site-packages component, patched or
  not. The relationship "this RPM provides that language package" does not exist in the model;
  bridging it (SBOM provenance/ownership relationship vs. a curated rpm↔upstream name map) is an
  EDR decision before code.
  **(b) Scanner-path matches take NO verdict at all.** `ScannerReportService.ApplyIngest` records
  as-is on the premise "the scanner already version-matched" — exactly false for backports, which
  scanners cannot see. The discovery-path gates (reconciled range + rpm/apk fixed-verdicts)
  should also run on scanner matches whose component is verdict-capable.
  **(c) Matches are append-only and the verdict fires only at correlation-apply time.** Vendor
  bounds fold on a later 12h sweep; nothing revisits an existing match when new bounds prove it
  fixed (the re-discovery sweep re-runs the gate, but `RecordMatch`'s dedup keeps the old row —
  the `continue` only avoids re-adding). Fix shape per "overlays, never deletes": folding new fix
  bounds re-evaluates existing matches and rides the system-proposal channel like the
  not_affected overlay — never a silent match delete.
  Recorded honestly: if the deployed image's RPM is OLDER than `-9.el8_10` the finding is REAL
  and Themis is right — the VM check (match row's component shape + installed NEVRA) decides
  which link is live for P1; (b) and (c) are code facts either way.
  **VM-VERIFIED 2026-09-02 — the feed side is FULLY working; link (a) is the live defect.** The
  card holds the exact bound `python-setuptools 0:39.2.0-9.el8_10 (rpm)` (plus el9/el10 and the
  python39-module rebuild set); the `redhat` vuln-facts proposal folded; feed health green,
  0 consecutive failures. The open matches are `setuptools@39.2.0 (pypi, source empty)` on both
  releases plus scanner `setuptools@70.3.0` (once `python-pkg`, once `pypi` — KN-SCAN-3 again)
  and module-scope `python3-ply`/`python3-pyyaml`. Notably there is NO rpm-shaped setuptools
  match — either the SBOM never carried the RPM, or the rpm road worked and was verdict-cleared
  at correlation, leaving only the pypi shadow of the same installed files flagged (`rpm -q
  python3-setuptools` on the image discriminates). Design consequence, measured not assumed: a
  name map (`setuptools`↔`python-setuptools`) alone CANNOT fix (a) — the pypi component's
  version is bare `39.2.0`, no release segment, so an rpm compare against `0:39.2.0-9.el8_10`
  is undecidable-at-best from that row; the verdict must find the OWNING RPM component (full
  EVR) in the same inventory, i.e. the bridge is a provenance relationship, not vocabulary.
  **FALSE POSITIVE CONFIRMED on the image (2026-09-02):** `rpm -q` shows
  `platform-python-setuptools-39.2.0-9.el8_10.noarch` installed and its changelog names the
  CVE-2025-47273 fix — the flagged `setuptools@39.2.0 (pypi)` rows are the .egg-info shadow of
  a PATCHED rpm. Two further measured details for the grill: (1) the owning BINARY rpm is
  `platform-python-setuptools` (not `python3-setuptools`) while the card's bound is attributed
  to the SOURCE package `python-setuptools` — the bridge therefore needs file→binary-rpm→srpm,
  two hops, exactly what `componentPackage`'s source-wins rule already does for rpm-shaped
  components; (2) the scanner's separate `setuptools@70.3.0` (carrier, scanner/trivy) is a
  pip-installed copy BELOW the 78.1.1 upstream fix that no distro backport covers — it likely
  stays open legitimately after the bridge lands, so fixing (a) must not be validated against
  "the whole Finding disappears".
  **GRILLED + DESIGNED 2026-09-02 (same session, eight decisions, no code yet):**
  **`docs/engineering/decisions/EDR-VERDICT-01.md`** (D1–D9) is the decision record;
  **`openspec/changes/archive/2026-11-10-phase3-occurrence-verdicts`** (proposal/design/tasks) is the change. Net shape:
  Finding stays one-per-(release,CVE), verdict state moves to the OCCURRENCE (component row) —
  every examined occurrence is RECORDED with a state ("checked and fine" becomes visible; the
  scanner-path gap closes by unifying intake, not by a parallel gate); the ownership bridge runs at
  two labeled evidence grades (Observed = SBOM ownership edge · Inferred = same-inventory
  source-pkg + exact-version match, switchable off); an Inferred clearance leaves the queue by
  default, clearly labeled; Knowledge computes/stores, Governance mirrors; re-verdict = immediate
  on real card news + a stamped catch-up sweep (the phase that heals THIS finding); priority =
  full urgency from open carriers only; remediation + plan grouping per (package, world); drawer
  shows per-occurrence state/grade/reason. Four phases in tasks.md; binding validation criterion:
  39.2.0 cleared-with-reason, 70.3.0 still open, Finding still queued. Case-file report:
  artifact b57b9622-c500-4a8e-9e10-6503bdb91210.
  **ALL FOUR PHASES IMPLEMENTED 2026-09-02 (branch `feat/occurrence-verdicts`, each `make check`
  green + committed): G1 record book · G2 ownership bridge · G3 re-verdict · G4 the face**
  (drawer per-occurrence view with state pills/grade labels/reasons/per-world fix advice +
  quiet cleared section; plan grouping by (package, canonical world) with cleared occurrences
  contributing nothing; `FixedVersion.ecosystem` on the wire; closed KN-SCAN-3 as a dependency).
  **✅ V.1 LIVE-VALIDATED 2026-09-02 — the arc is DONE end-to-end on the P1 estate.** All
  three binding legs measured: 39.2.0 cleared inferred-with-reason on both releases · 70.3.0
  still open · Finding queued at FULL urgency (posture: effective 80 / residual 80 /
  open_carriers 1). Drain: 1080 re-judgements to stale=0; estate-wide cleared=17 (6 inferred +
  11 observed-grade rpm clearances that were previously silent drops). The mid-validation
  "finding disappeared" scare was release-posture.sh 401'ing silently without a key — fixed
  same session (shares the cached admin key, names the trap). The measured false positive this
  item was filed on is healed in production.
- [x] **AI-REC-1 — the AI recommendation grounded `affected` on a CLEARED copy (user-reported
  2026-09-02 during V.1; MEASURED same day from the invocation log + the raised proposal).**
  ✅ **FIXED 2026-09-02 (code; live re-check pending).** The suspected arc-interaction was
  exactly it: the invocation `0a1d2544` context showed components as bare purls+claim classes —
  Governance sends full components WITH verdicts since KN-VERDICT-1 G1, but the Intelligence
  readapi client decoded only `{purl, claim_class}` and DISCARDED them — and the model
  faithfully recommended "affected (0.90): includes BOTH setuptools@39.2.0 and 70.3.0, below
  78.1.1", citing the cleared copy as live evidence. Not a model fault: grounding the estate
  had outgrown. Fix, one seam end-to-end: readapi decodes verdict state/grade/reason →
  `FindingView` carries them (parallel arrays, short/absent = open fail-safe) →
  `ComponentLines()` renders each occurrence labeled (CLEARED-with-grade-and-premise / OPEN /
  scope-class) in BOTH Finding prompts + an explicit reading rule ("a backport keeps the old
  version number; ground `affected` on OPEN components only") → `GroundingThinness` gains the
  all-carriers-cleared class so a Decision on a fully-cleared Finding is diagnosably thin.
  Prompt hashes change (prompt_versions is designed for it). **LIVE-VERIFIED 2026-09-02
  (same day, P1 finding re-asked):** "affected (0.90): The release includes setuptools
  version 70.3.0, which is an open component and falls within the affected range … does not
  include the fix introduced in version 78.1.1" — grounded on the open copy alone, the model
  even adopting the OPEN label vocabulary; the cleared 39.2.0 no longer appears as evidence.
  Same stance, honest grounds.
- [x] **AI-CAP-2 — invocation_log.output_json is EMPTY on reason=ok LLM rows (measured
  2026-09-02: `0a1d2544` recommend_position, model set, rationale delivered, output NULL/'').**
  ✅ **FIXED 2026-09-02.** Root cause simpler and older than suspected: NOT a path divergence —
  the column, the capture port's `OutputJSON` field, and its doc comment all existed since Δ4a
  shipped, and NOTHING ever populated the field, on ANY path, for ANY capability. Every row
  ever captured has an empty output. Invisible because the eval loop replays from
  `context_json` and scores deterministically — the output column was audit data no gate read
  (the vet-tags lesson in a new costume: what nothing exercises, rots silently). Fix:
  `Outcome.Output` carries the model's TERMINAL raw reply (last provider response — the
  accepted output on success, the failing reply on a schema-invalid exit, diagnostic gold the
  retry loop's Detail cannot carry whole), redacted at the capture boundary; nil (never "")
  when no LLM ran, so NULL keeps meaning "the model said nothing". Asserted by test now on
  ok, non-LLM, and schema-invalid paths, so it cannot rot unnoticed again. Historical rows
  stay empty (nothing to backfill from — the outputs were never recorded). **LIVE-VERIFIED
  2026-09-02:** first post-restart invocation captured its full output JSON, sitting directly
  above a pre-fix `<NULL>` row in the same query — the before and after in two lines.

> **✅ The Knowledge feed items below are IMPLEMENTED under `openspec/changes/phase3-knowledge-feeds`**
> (19/19 tasks, gated, 2026-07-23): real OSV query-by-package + NVD modified-since fetch clients, **CVSS 4.0**
> in the NVD extraction (go-forward D-NVD-2), the **source-tier taxonomy** + tier-aware feed-health policy
> (go-forward D-FEED-2), and **scanner reports as advisory source Proposals** (EDR-KNOWLEDGE-01 D5/D6). The
> only remaining piece is the concrete Evidence `scanner-report` read adapter (a documented prerequisite,
> fakeable today). The v0.3.x monolith defects D-NVD-2 / D-FEED-2 themselves stay open (this is the Phase-3
> realization, not the v0.3.x fix).

- [x] **(LOW) Δ3a — re-embed on `knowledge.faultline_enriched`.** ✅ **DONE 2026-08-07.** Intelligence now
  holds a **second** bus binding, `FaultlineSubscription` (stream `knowledge`, interest
  `knowledge.faultline_enriched`), with its own consumer name — the cursor is per (consumer, stream), so
  sharing the Position name would make the two streams fight over one position. On an enrichment the
  consumer asks its **own index** which Findings it already holds for that Faultline (`IndexedForFaultline`)
  and rebuilds each. Querying its own store rather than asking Governance is the point: the set needing
  refresh is by definition the set already indexed, so no new read dependency is introduced to answer a
  question the store already knows.
  It reuses `buildRecord` unchanged, which means it **inherits the embed cache below** — an enrichment that
  did not move the severity produces the same subject text, the hash matches, and no model call is made. So
  subscribing to every enrichment costs one index read per event, not one embed per Finding. `rebuildIndex`
  now clears **both** cursors; resetting only the Position cursor would replay Positions against an index the
  enrichment stream still believed it had refreshed. Original report follows. The population consumer
  (`internal/intelligence/adapters/inbound`) indexes on Governance **Position** events only; a later Faultline
  severity change (which feeds `embed.SubjectText`) does not re-embed the affected findings until their next
  Position event. A freshness optimization, not correctness — the vector still matches on components. **Fix:**
  a second subscription (stream `knowledge`, interest `knowledge.faultline_enriched`) that re-embeds the
  faultline's findings. Surfaced building A4 (2026-08-04).
- [x] **(LOW) Δ3a — use `text_hash` to skip unchanged re-embeds.** ✅ **DONE 2026-08-07.** `Store.TextHash`
  existed, was documented for exactly this, and was consulted by nothing but its own test. It is now
  `CachedEmbedding`, returning the hash **and the vector** — the missing half: knowing the text is unchanged
  only avoids an embed if the stored vector comes back with it, because the row still has to be rewritten
  with the new stance/rationale. A revise that moves only the labels (neither of which is embedded —
  `SubjectText` keys on component + severity) now costs no model call. A cache-lookup failure falls through
  to the embed rather than failing: the cache is an optimization, and refusing to progress because it could
  not be consulted would let a storage hiccup stall index population. Original report follows. `position_embeddings.text_hash` is
  populated but not yet consulted: a Position revise always re-embeds even when the subject text is unchanged
  (only the stance/rationale label moved). Gate the Ollama embed on a hash mismatch, updating the labels
  in place otherwise — saves an embed call per revise. Surfaced building A4 (2026-08-04).
- [ ] **(LOW, design) Delta-3a — component-level embedding conflates distinct CVEs on one component, so
  contradictory precedents cancel and the AI declines.** `embed.SubjectText` keys on component + severity
  (deliberately excludes the CVE, so it matches by "what it is" — what makes cross-CVE precedent work). Side
  effect: two different vulns on the same component embed near-identically and both retrieve as precedent. When
  their enterprise stances differ, the retrieved set is self-contradictory and `recommend_position` honestly
  returns `insufficient`. Verified 2026-08-05 (AI-P2): cold -> insufficient; one affected precedent -> affected;
  affected + not_affected -> insufficient (tokens 834 -> 996 -> 1081 confirm the precedents were injected). Honest
  under ambiguity, but retrieval PRECISION degrades as history diversifies -> more frequent declines at scale.
  **Refinement:** enrich the embed text with vuln-class / CWE (ties to the R5 "+description" signal) or
  filter/weight retrieved precedent by vuln-similarity, not just component (overlaps G-AI-3). Not a defect.

  **Re-weighted 2026-08-10, and partly answered by exposing retrieval directly.**
  `GET /findings/{id}/similar` (`app.PrecedentService`, the same seam the Gateway grounds on) serves this
  same retrieved set to a human with no model in the path. For that consumer the "defect" inverts: a
  self-contradictory set is not ambiguity to resolve but the single most useful thing to show — *we ruled
  this shape of problem two different ways, here are both*. So the scaling risk is narrower than filed:
  precision decay makes the AI **quieter** (more honest declines) while making the human view **richer**.
  It also finally gives the refinement an evaluation signal — until now retrieval quality was measured only
  against the synthetic labelled corpus in `make e2e-embed`; "was this precedent relevant?" is now an
  answerable question on live data, which is what Δ4's eval loop needs and had no source for.

- [x] **Knowledge consumer inbox (M5 EB-06) — DONE in Group 8.** Built alongside `cmd/knowledge`:
  `internal/knowledge/adapters/inbound` (decode `EvidenceRegistered` → correlation + Subscription),
  `000003_knowledge_inbox` `processed_events` migration + `InboxConsumer`, and `Save`/`RecordMatch` join the
  ctx-tx (both fan out over SBOM components). Proven by the Knowledge inbox integration tests + the
  `tests/pipeline` SBOM→Faultline e2e.
- [x] **(HIGH) Knowledge correlation halts on any SBOM where two components share a CVE. — FIXED 2026-07-30.**
  Fix: store reads join the ambient inbox tx (`querier(ctx)`) so a later component reuses the in-flight card,
  and the faultline INSERT is savepoint-guarded so a genuine cross-process duplicate rolls back and the
  `ErrConcurrent` retry converges; regression `TestInboxCorrelatesSharedCVEWithoutHalt`. Original report:
  `FaultlineService.FoldProposal` reuses an existing card via `GetByCVE`, but `store.GetByCVE` read through
  `s.pool` (committed data) while `Save` joins the inbox unit-of-work transaction. Within one SBOM's
  single-tx, sequential correlation, the first component creates the card for CVE-X (uncommitted); a later
  component's `GetByCVE` can't see it (separate connection) → it INSERTs CVE-X again → `23505` on
  `faultlines_cve_key`. `Save` maps 23505 → `ErrConcurrent` to force a reload, but the failed INSERT has
  already poisoned the shared inbox tx (`25P02`), so the retry's first statement dies and correlation fails
  → **D8 poison-halts the entire Evidence stream** (`cmd/knowledge` reader stops until restart). The
  1-component demo never hit this; a real 542-component SBOM (many Spring modules → shared CVEs) halts on the
  first collision (verified live 2026-07-30, CVE-2026-8384). **Fix:** make reads join the inbox tx so
  `GetByCVE` sees in-flight creates (within-SBOM duplicates then take the update path), AND wrap the faultline
  INSERT in a SAVEPOINT so a genuine cross-process duplicate can `ROLLBACK TO SAVEPOINT` and let the existing
  `ErrConcurrent` retry converge instead of poisoning the outer tx — or dedupe discovered CVEs per SBOM in
  `Correlate` before folding. Add a multi-component-same-CVE correlation test. Plugs into
  `internal/knowledge/adapters/store/store.go` (`GetByCVE`/`load` + `Save`) and/or
  `internal/knowledge/app/correlate.go`. Surfaced 2026-07-30 during the end-to-end deployment.
  See [[feedback-backlog-surfaced-followups]].
- [x] **(HIGH — FIXED 2026-08-05, code green/uncommitted) Governance poison-halts the `knowledge` stream on a
  shared-CVE `faultline_enriched` — `concurrent modification` never converges. — SURFACED 2026-08-05 (from-scratch
  VM bring-up, UC-6).**
  **FIX LANDED:** `querier(ctx)`/`exec(ctx)` seams in `internal/governance/adapters/store/inbox.go`; aggregate
  reads (`load`/`loadComponents`/`loadProposals`/`loadPositions`/`FindingsByFaultline`) + `SetBaseScore` now join
  the ambient inbox tx in `store.go`; regression `TestInboxTwoMutationsOnOneFindingConverge` (fails without the
  fix with `concurrent modification`, passes with it); convention **R3** added to `CONVENTIONS.md`. **VM re-test PASSED 2026-08-05** — the
  live repro (a shared, critical CVE-2021-44228 `not_affected` VEX) produced 0 halts, the governance/knowledge
  cursor advanced (51 -> 1363), and 2 system `not_affected` proposals landed on the R1+R2 findings; UC-6 now
  completes end-to-end. Branch `fix/governance-enrichment-poison-halt` (732f3eb), pushed, PR-ready.
- [x] **(HIGH — FIXED 2026-08-05, code green) Governance base_score not materialized onto findings born on an
  already-enriched Faultline — silent mis-prioritization. — FOUND 2026-08-05 (BUG-3, DN-2 exploration).** `SetBaseScore` runs only on a
  `knowledge.faultline_enriched` event (C6). A Finding opened by `component_matched` for a Faultline that was
  enriched earlier receives no fresh enrichment event, so it is stranded at `base_score = 0` even though the
  card carries a real score. **Evidence:** the CVE-2021-44228 card reads `score 90 / severity critical (OSV)`,
  yet across 4 releases the findings read `90, 90, 0, 0` — the two earliest (born while the card was enriching)
  scored, the two later ones (settled card) did not. `effective_priority = base x blast`, so these findings
  read priority 0 — a critical CVE shown as lowest priority. NOT OSV sparsity (OSV scored it 90) and NOT NVD
  (the score already exists) — a materialization-ordering gap. **Fix options:** (a) `component_matched` carries
  the card's current score so Governance stamps `base_score` in `OpenOrUpdateFinding`; (b) Governance reads the
  card score via the Knowledge read-API at finding-open; (c) Knowledge re-emits a lightweight score on every new
  match. The exact `faultline_enriched` re-emit trigger needs a code trace. Touches
  `internal/governance/app/service.go` (`OpenOrUpdateFinding`) and/or the Knowledge correlation emit path.
  Surfaced chasing DN-2 — the flat prioritization is this gap, not the feeds. **FIX LANDED 2026-08-05:** the
  card's composite score now rides the `knowledge.component_matched` event (Knowledge `domain/event.go` +
  `app/correlate.go` + `adapters/store/store.go` + the `.v1` schema gains an optional `Score`); Governance
  stamps `base_score` in `OpenOrUpdateFinding` (guarded `>0` so a pre-enrichment match never zeroes a live
  score; `SetBaseScore` joins the inbox tx per the BUG-1 fix, so it sees the just-saved Finding). Regressions:
  `TestInboxComponentMatchedStampsBaseScore` (integration) + `TestOpenOrUpdateFinding_StampsBaseScore` (unit),
  both fail without the stamp. `make check-ci` green. **VM re-test PASSED 2026-08-05** — a fresh log4j release's
  findings are born scored (44228=90, 45046=90, 45105=70, others=40) instead of 0; OSV scores, no NVD needed.
  On branch `fix/governance-enrichment-poison-halt` (0f05ff2) with BUG-1, PR #86. See
  [[feedback-backlog-surfaced-followups]].
  Deterministic: on restart the Governance `knowledge`-stream reader re-processes the same
  `knowledge.faultline_enriched` envelope, fails `governance: concurrent modification` 5× (max retries), and
  **D8 poison-halts the whole stream** (envelope `198a567c…`, faultline `42ac1521…` = CVE-2021-45105). Restart
  does **not** help (same cursor, same event); it blocks ALL further knowledge→governance flow (no new SBOM
  yields Findings/Positions) until the cursor is advanced past it or the bug is fixed. **Trigger:** a CVE shared
  across ≥2 releases (so `FindingsByFaultline` returns multiple Findings) **plus** a VEX-applicability enrichment,
  so `ReactToEnrichment` fans `SetBaseScore` (bulk, version-bumping) + a per-Finding optimistic `mutate`
  (enrichment proposal, then `reactToApplicability`'s system not_affected proposal) across several Findings — a
  self-conflict window a single-release faultline never exercises. **Same class as the FIXED Knowledge shared-CVE
  halt above (PR #59) but a different context** (Governance enrichment handler, not Knowledge correlation) — that
  2026-07-30 fix did not cover this path. **ROOT CAUSE CONFIRMED 2026-08-05 (code trace):** `mutate` reads via
  `repo.GetByID` -> `store.load` -> `s.pool` (committed, no tx) while `Save` does `beginOrJoin(ctx)` (joins the
  inbox tx). `ReactToEnrichment` mutates the same Finding twice in one inbox tx (enrichment-proposal path AND
  `reactToApplicability`): the 1st `mutate`'s `Save` bumps `version` V->V+1 uncommitted in the tx, the 2nd
  `mutate`'s `GetByID` reads the pool (still committed V), so `Save ... WHERE version=V` hits 0 rows ->
  `ErrConcurrent`, and every retry re-reads the pool at V -> never converges -> 5 fails -> D8 halt. **SCOPE
  CONFIRMED:** a 542-component `sample-sbom.json` correlation (211 shared-CVE findings, NO VEX) did NOT halt -> the
  trigger needs the applicability's 2nd same-tx write, not a plain shared-CVE flood. **Fix (mirror PR #59):**
  make aggregate reads join the ambient inbox tx (a ctx `querier(ctx)` seam behind
  `load`/`loadProposals`/`loadPositions`/`GetByID`) so the 2nd in-tx read sees the in-flight version and
  converges; alternatively fold the handler's per-Finding writes into one load-apply-save so each Finding mutates
  once. Add a shared-CVE-`faultline_enriched`-with-applicability regression test. Touches
  `internal/governance/app/service.go` (`ReactToEnrichment` / `reactToApplicability` / `SetBaseScore` + `mutate`)
  and the Governance inbound consumer. **Repro:** upload one log4j SBOM to two releases, decide a Position on one,
  upload a not_affected OpenVEX for a shared CVE → the Governance reader halts. See
  [[feedback-backlog-surfaced-followups]].
- [x] **(HIGH) Correlation ran its whole external-I/O fan-out inside the inbox transaction → cluster-wide
  bus stall. — FIXED 2026-08-01.** Root cause of "SBOM uploaded but no CVE entries captured": `InboxConsumer.
  Handle` opened one write transaction, then correlation made a per-component OSV/NVD HTTP call (`VulnsForPackage`)
  *inside* it. On a large SBOM / keyless-NVD-throttled call that transaction stayed open for minutes, pinning the
  **cluster-global** `pg_snapshot_xmin`; the bus reader's gap-free watermark (`insert_xid8 < pg_snapshot_xmin`,
  `reader.go:196`) then could not advance past any newer event and **every** reader on **every** stream starved.
  **Fix:** a `Preparer` seam on the inbox — the consumer runs the read/discovery phase OUTSIDE the transaction
  (`PlanCorrelation`/`PlanVEX` → `PrepareEvidenceRegistered` → `Consumer.Prepare`) and the inbox runs only the
  write closure (`ApplyCorrelation`/`ApplyVEX`) inside the claimed transaction, so it stays short. Honors EB-06
  (claim+writes atomic) and D7 (gap-free); EDR-EVENTBUS-01 D5 refined with the read/write-phase note. Integration
  regressions `TestInboxPreparerRunsReadOutsideTxAndDedups` / `...ReadErrorClaimsNothing` / `...RollsBackOnApplyError`.
  Surfaced 2026-07-31, fixed next session. See [[project-vm-fromscratch-test-20260731]].
  - **Fast-follow (LOW):** Governance's inbound consumer makes a Registry blast-radius HTTP call inside *its*
    inbox tx too (C2) — the same class, far smaller (one localhost call, not N throttled ones). Adopt the same
    `Preparer` seam there for symmetry before it ever matters at scale.
- [x] **(LOW) Feed-health omits the always-on OSV feed.** ✅ **FIXED 2026-08-07.**
  `feed.HealthRecordingSource` wraps the discovery source so every OSV query records success or
  failure under the shared tier taxonomy — so `GET /feeds` evaluates OSV against its tier's staleness
  rules rather than as a special case. It was omitted because health was recorded by the *scheduled*
  workers, which have a poll loop to hang it off; OSV has none, being queried per component at
  correlation time. The consequence: the one feed that runs on **every single upload** was the one feed
  with no health record, so an OSV outage read as "correlation found nothing", indistinguishable from
  "nothing to find". A health-write failure is deliberately swallowed — health is an observation *about*
  the pipeline and must never fail it. Original report follows. `RecordSuccess`/`RecordFailure` are called only by the
  opt-in schedulers (NVD watch, EPSS/KEV sweep), never by OSV correlation — so with only OSV running, the
  feed-health surface (B1) is empty even though the primary feed is healthy. Have correlation stamp OSV health on
  each discovery pass. `internal/knowledge/app` + `adapters/feed`. Surfaced 2026-07-31.
- [ ] **(LOW) Feed-health records only *after* a full poll.** **Premise corrected + partly mitigated
  2026-08-07.** The "~12 min" figure was never real: measured on the VM, a full-window poll completed in
  **under 60 seconds** — because it truncated at 20,000 records (NVD-WATCH-1). With slicing it is now
  genuinely multi-request, so a first poll does take minutes. **What changed:** `themis_feed_polls_total`
  now distinguishes *never polled* from *polled and failed* without waiting for a health row, so the
  "fresh node looks feed-dark" symptom is observable immediately. **What remains:** `GET /feeds` still has
  no row until the first success. **Further corrected 2026-08-07 (D5a):** the window walk this entry
  measured no longer exists — the NVD sweep is per-CVE over the carded set, so a first poll is
  proportional to the estate rather than to the feed's churn, and `folded: N` is logged on every
  sweep including zero. What remains is only the `GET /feeds` empty-until-first-success detail.
  Note that stamping health at poll *start*, as originally proposed, would
  make a broken feed report healthy **sooner** — the right shape is a distinct `pending` state, not an
  early success. Original report follows. The first NVD watch poll is a 120-day
  modified-since query (~12 min), so `nvd` health does not surface until it completes — a fresh node looks
  feed-dark for minutes. Stamp health at poll *start*, or use a smaller first window. `cmd/knowledge` `watchLoop`.
  Surfaced 2026-07-31.
- [x] **(MED) VEX round-trip mismatch — Themis cannot re-ingest its own published OpenVEX.**
  ✅ **FIXED 2026-08-07, together with the bare-UUID product item below — they were one defect seen from
  both ends.** The parser was right and the serializer was wrong: OpenVEX v0.2.0 defines `products` as
  **objects** with `@id`, optionally carrying `subcomponents`. The serializer emitted bare strings, so a
  published document fed back in yielded **zero** statements, silently.
  Fixing only the shape would have been worse than useless: the parser keys a statement's `Package` off the
  product id, so a document naming a release would have parsed cleanly and then matched no component —
  a round-trip that succeeds syntactically and suppresses nothing. The real fix is the semantic one:
  the **product** is the release (now a resolvable IRI, `…/release/<id>`, not a bare UUID) and the
  **subcomponents** are the affected package PURLs. The parser reads subcomponents when present and falls
  back to the product id otherwise, so third-party documents that put a PURL straight in `@id` — which the
  spec permits — still parse.
  Component PURLs now cross the Governance seam (`GET /findings/{id}` already returned them; no API change)
  and are **persisted** on the Publication (migration `000004`, JSONB — a PURL contains `:`, `/`, `@` and
  `%`, leaving no safe delimiter). Persisted rather than re-fetched because the payload must be
  **regenerable** (D1): re-rendering a stored Publication has to reproduce the bytes that were published,
  and the source Finding may have absorbed new components since. Existing rows default to `[]` and
  re-render exactly as they were published.
  **The contract is pinned by a test pair.** `TestParseOpenVEX_RoundTripsThemisOwnOutput` parses the
  serializer's golden bytes verbatim; the bytes are duplicated as a literal rather than imported, because
  Knowledge may not import Communication. Change the emitted shape and the serializer's golden test fails;
  stop reading that shape and the parser's does. Original report follows. The OpenVEX
  *serializer* emits `products` as bare id strings; the VEX-1 *parser* (`adapters/vex/parser.go`
  `openVEXProduct{ ID string json:"@id" }`) expects product **objects** `{"@id": …}`. So a Communication-published
  OpenVEX fed back into Knowledge yields zero applicability statements. Align the two shapes (parser accept both,
  or serializer emit objects). Surfaced 2026-07-31.
- [x] **(MED) VEX-applicability proposal ids embed a PURL (`/`), breaking the accept/reject REST path. — FIXED 2026-08-02 (code green, uncommitted).** A
  feed-/upload-derived suppression proposal is given the deterministic id `vex:<findingID>:<package-purl>`
  (observed: `vex:9da2…:pkg:pypi/setuptools@50.3.2`). The `/` inside the PURL makes
  `POST /findings/{id}/proposals/{proposalId}/accept` return **404 page not found** unless the caller
  percent-encodes the id (`/`→`%2F`) — so the documented §5a suppression-*accept* step fails as written. Real fix:
  keep the id deterministic but path-safe (e.g. `vex:<fid>:<sha1(purl)>`), or accept/reject by proposal id in the
  request **body** instead of the path. Client workaround meanwhile: `printf '%s' "$id" | jq -sRr @uri`.
  `internal/governance/app/service.go` (proposal-id construction) + `api/governance.openapi.yaml`. Surfaced
  2026-08-02 during the VM VEX-suppression test. **FIXED same day:** `reactToApplicability` now builds the id as
  `vex:<findingID>:<packageKey(purl)>` where `packageKey` is a short sha256 hex token — path-safe (colons only,
  no `/`), still deterministic (idempotent dedup), and the human-readable package stays in the proposal rationale.
  INSTALLATION.md §5a reverted to a direct accept (no URL-encode needed); governance app 100%. No API-contract
  change (proposalId is still an opaque path-param string). See [[feedback-backlog-surfaced-followups]].
- [x] **(MED) Release-posture `effective_priority` ignores the governed stance.** ✅ **FIXED 2026-08-06**
  (the `residual_priority` half of GOV-14; the D14 re-evaluation watcher is now tracked separately as
  **GOV-14b** below). `domain.StanceWeight` + `domain.ResidualPriority` implement D14's deterministic
  disposition policy, and `ReleasePosture` now emits **both** numbers: intrinsic `effective_priority`
  (unchanged, stance-independent) and `residual_priority` = effective × stanceWeight — `not_affected` and
  `accepted_risk` 0, `mitigated` 0.5 (`THEMIS_MITIGATED_WEIGHT`), `deferred` 0.9, everything open 1.0. Added
  additively to `PostureEntry` on the v1 spec (no v2). An unrecognized stance weighs **1.0**, failing loud —
  an unknown disposition must keep demanding attention rather than silently suppress a Finding — and an
  out-of-range weight override falls back to the default for the same reason. Tests assert the property that
  motivates keeping two numbers: suppressing a Finding zeroes its residual while leaving its
  `effective_priority` untouched, which is what lets GOV-14b re-surface it on the same evidence.
  Original report follows. `ReleasePosture`
  (`internal/governance/app/read.go:118`) computes `EffectivePriority = base_score × blast_multiplier` with no
  regard to the Finding's accepted Position — so a Finding dispositioned **not_affected** (or otherwise
  suppressed) still reports its full intrinsic priority (observed: CVE-2024-6345 accepted `not_affected`, yet
  `effective_priority: 70`). A human sorting the primary triage view by `effective_priority` sees suppressed
  Findings ranked as high as unaddressed ones — the suppression is visible only in the separate `stance` field.
  Decision needed (likely an EDR-GOVERNANCE point): zero/omit effective_priority for suppressing stances
  (not_affected / false_positive / resolved-fixed), add an explicit `residual_priority`/`suppressed` signal, or
  formally define effective_priority as *intrinsic* and require consumers to filter by stance. Surfaced
  2026-08-02 (VM suppression test). **DECIDED 2026-08-02 → EDR-GOVERNANCE-01 D14** (Option D): keep intrinsic
  `effective_priority` + add `residual_priority` = `effective_priority × stanceWeight(stance)` (not_affected 0,
  accepted_risk 0, mitigated 0.5, deferred 0.9, else 1.0), a read projection; plus a deterministic disposition
  **re-evaluation watcher** (KEV/EPSS-threshold/exploit/reversing-VEX → "disposition-stale" push event, never
  auto-decide) so `accepted_risk → 0` *expires* on signal drift; AI is the optional advisory upgrade. Ready to
  implement as **GOV-14**, **targeted for v0.4.x** (fits the AI-capability expansion; deliberately NOT blocking the
  v0.4.0 greenfield-baseline tag — the decision is durable in EDR-GOVERNANCE-01 D14). See
  [[feedback-backlog-surfaced-followups]] and [[feedback-ai-automation-lens]].
- [x] **(LOW) Intelligence provider HTTP timeout is hardcoded to 60s — too low for larger local models. — FIXED 2026-08-02 (code green, uncommitted).**
  `cmd/intelligence/main.go:75` builds the provider client as `&http.Client{Timeout: 60 * time.Second}` with no
  env override. A grounded `recommend_position` on a 20B local model (cyberpal20b via Ollama) exceeds 60s on
  modest hardware → the provider call aborts with `reason:"provider_error"` → 204 (no proposal); confirmed on the
  VM (two calls, each exactly 59.96s, while a tiny direct prompt answered in 9s). Advisory invariant holds (no
  bad proposal recorded), but the real-model path is unusable without a smaller/faster model. Fix: add a
  `THEMIS_LLM_TIMEOUT` (Go duration, default 60s). Surfaced 2026-08-02 (VM AI-recommend test). **FIXED same day:**
  added `THEMIS_LLM_TIMEOUT` (envDurationDefault, default 60s) threaded into the provider `http.Client` in
  `cmd/intelligence/main.go`; documented in `deploy/node.env.example`. See [[feedback-backlog-surfaced-followups]].
- [x] **(LOW) Wolfi distro unmapped in OSV discovery.** ✅ **FIXED 2026-08-07** — and it was not the
  one-line addition the entry assumed. Wolfi and Chainguard are **rolling** distros: no numbered release,
  so their OSV ecosystems carry no version and their PURLs may omit a version suffix entirely. The parser
  split on `-` and returned "" when it found no version, so adding a `case "wolfi":` to the switch would
  never have been reached. They are matched **before** the version split instead. Original report follows. `osvDistroEcosystem` (`adapters/feed/osv_client.go`) maps
  Rocky/Alma/Red Hat/Debian/Alpine but has no `wolfi` case; the legacy monolith had a `wolfi_osv_url` feed. Add the
  Wolfi ecosystem mapping. Surfaced 2026-08-01 during the legacy→greenfield feed-parity check.
- [x] **(HIGH) OSV distro correlation misses Red Hat/Rocky/Alma CVEs — the ACL ignores OSV's `upstream` field. — FIXED 2026-08-02 (code green, uncommitted).**
  OSV's Red Hat-ecosystem records are advisory-keyed (`id: "RHSA-2023:0835"`, `aliases: null`, `related: null`)
  and carry the addressed CVE(s) in the **`upstream`** field (verified live: `upstream: ["CVE-2022-40897"]`).
  The OSV ACL (`internal/knowledge/adapters/feed/osv.go:49`) resolves the canonical CVE from **only** `rec.ID` +
  `rec.Aliases`, so every Red Hat advisory record is dropped as "no canonical CVE" → an rpm component in a
  RHEL/Rocky/Alma SBOM gets **zero** OSV CVE matches. Confirmed on a from-scratch VM:
  `python-setuptools@39.2.0-5.el9?distro=rhel-9` → OSV returns 20 records, Themis correlates 0, posture empty.
  PyPI/npm/etc. are unaffected (they CVE-key `id`/`aliases`); Debian/Alpine may use a different shape (recheck).
  The Red Hat Hydra *enrichment* feed does NOT compensate — it only folds severity onto ALREADY-carded CVEs, and
  nothing cards them. **Fix:** add an `Upstream []string` (and likely `Related`) field to the OSV record struct
  (`osv.go`) and include them in the `firstCVE(...)` candidate list, with a translate test over a real
  RHSA/`upstream` record. Blocks the RPM fixed-verdict feature end-to-end (the gate never receives a match).
  Surfaced 2026-08-02 (VM fixed-verdict test). **FIXED same day:** `osvRecord` gained an `Upstream []string`
  field; `Translate` now gathers every CVE across id/aliases/upstream via a new `allCVEs` helper (`feed.go`) and
  emits one vuln-facts Proposal **per addressed CVE** (an RHSA fixing N CVEs cards all N, deduped). Regression
  test `TestOSVClient_RedHatAdvisoryUpstreamCVEs`; feed pkg 93.6%; `make check-ci` green. Live re-verify on the
  VM (redeploy + rpm SBOM → the fixed-verdict gate) still pending. See [[feedback-backlog-surfaced-followups]].
- [x] **(LOW) Red Hat vendor-VEX folds the entire product-catalog `not_affected` list per CVE. — FIXED 2026-08-02 (code green, uncommitted).**  One Red Hat
  per-CVE record carries a `not_affected` statement for every RHEL/OpenShift/Ansible product it ships (CVE-2024-6345
  → ~21 statements), so a single 68-card SBOM folded **3,418** applicability Proposals in one sweep. Correct and
  idempotent, and **no over-suppression** — package-precise `Finding.CoversPackage` means none of the RHEL-package
  statements (`python-setuptools`, …) suppress a non-RHEL component (PyPI `setuptools@50.3.2` correctly stayed
  `affected`) — but the stored applicability set is mostly irrelevant intel for a non-RHEL SBOM (volume + noise).
  Consider scoping folded Red Hat applicabilities to ecosystems present in the estate (or cap/summarize) vs.
  accepting them as raw gathered VEX. `internal/knowledge/adapters/feed/redhat_client.go` + `app/enrich_redhat.go`.
  Surfaced 2026-08-02 during the from-scratch VM enrichment test. **FIXED same day:** new `redhatIsPackageLevel`
  filter drops `not_affected` statements for container-image / layered-product package names (a `/` or `:`
  namespace, or a `-container` suffix) — they can never match a package-level SBOM component (proven no
  over-suppression this morning), so folding only the plain-package statements is lossless and cuts the volume.
  feed 93.6%. See [[feedback-backlog-surfaced-followups]].
- [x] **(LOW) `blast_radius_cap` is hardcoded, not configurable. — FIXED 2026-08-01.** `BlastMultiplier` now
  takes the cap as a parameter (`domain.DefaultBlastRadiusCap = 10`), threaded via `THEMIS_BLAST_RADIUS_CAP`
  through `cmd/governance` → `Wire` → `NewReadService` (which normalizes < 2 to the default); a fixed +0.1/customer
  slope clamped to 2.0×. Closes the feed-parity PARTIAL for `intelligence.blast_radius_cap`. Surfaced + fixed
  2026-08-01 (feed-parity check).
- [x] **(MED) Risk score — add the release-scoped blast multiplier per-Finding in Governance.**
  ✅ **CLOSED — shipped as C2 and re-verified 2026-08-07.** `ReadService.ReleasePosture` fetches the
  blast radius ONCE per release and stamps `Multiplier` + `EffectivePriority = BaseScore × mult`
  on every entry (`internal/governance/app/read.go`); the estate graph (C1, PR #75) supplies the
  unique-customer count and the multiplier saturates at `THEMIS_BLAST_RADIUS_CAP`. Fail-safe to
  1.0× when Registry is unreachable. `residual_priority` (D14) then scales by what was decided.
  Original text follows for the reasoning trail. The
  Knowledge Faultline now carries a CVE-intrinsic `priority`/`score` (Layer-1 level + severity+EPSS+KEV
  base, `internal/knowledge/domain/priority.go`). The monolith's composite also multiplied by a blast
  factor (1.0–2.0× off the unique-customer/affected-release count) — a *release-scoped* input that belongs
  on the Governance Finding, not the Faultline. Wire a per-Finding priority = Faultline base × blast, reading
  the Faultline score via the Knowledge read API and the release count via Governance's blast-radius
  projection. Depends on the org asset graph (Product→…→Customer) for the true customer-count multiplier;
  the affected-release count is a usable proxy meanwhile. Surfaced 2026-07-30. See [[feedback-backlog-surfaced-followups]].
- [x] **(LOW) OpenVEX output identifies the product by bare release UUID, with no vulnerable subcomponent.**
  ✅ **FIXED 2026-08-07** — see the VEX round-trip item above; the two were the same defect. `products[].@id`
  is now a resolvable IRI and the correlated component PURLs are emitted as OpenVEX `subcomponents`.
  Original report follows.
  The Communication OpenVEX serializer renders `statements[].products` as the raw `release_id`
  (e.g. `2859e949-…`) and emits no `subcomponents`. A downstream OpenVEX consumer can't resolve a bare UUID,
  and the affected package (e.g. `pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1`) is not named. Prefer
  a resolvable product identifier and add the correlated component PURL as an OpenVEX `subcomponent`. Plugs
  into the Communication serializer registry (`internal/communication/adapters/.../openvex`). Surfaced
  2026-07-30 verifying the end-to-end deployment. See [[feedback-backlog-surfaced-followups]].
- [x] **(LOW) `cmd/knowledge` default listen port collides with Registry.** ✅ **FIXED 2026-08-07** — the
  default is now `:8085`, matching the `THEMIS_KNOWLEDGE_URL` default every other node already used. Swept
  the three places that documented the workaround (`CLAUDE.md`, `INSTALLATION.md`, `node.env.example`).
  Deployments that set `THEMIS_KNOWLEDGE_ADDR=:8085` explicitly are unaffected. Original report follows. `THEMIS_KNOWLEDGE_ADDR`
  defaults to `:8082` — the same as `cmd/registry` — but the rest of the system addresses Knowledge at
  `:8085` (Intelligence's `THEMIS_KNOWLEDGE_URL` default; `deploy/node.env.example`). Running Registry +
  Knowledge on defaults fails to bind the second one. Fix: change the `cmd/knowledge` default to `:8085`.
  Until then the INSTALLATION.md runbook sets `THEMIS_KNOWLEDGE_ADDR=:8085` explicitly. Plugs into
  `cmd/knowledge/main.go` `loadConfig`. Surfaced 2026-07-30 wiring the end-to-end deployment.
  See [[feedback-backlog-surfaced-followups]].
- [x] **(MED) `cmd/registry` cannot self-migrate into the `evidence` DB it shares with Evidence.**
  ✅ **FIXED 2026-08-07** by the first of the two options the entry named — separating the migration DSN
  from the pool DSN. `migrationDSN()` attaches `x-migrations-table=registry_schema_migrations` to a
  **copy**, so golang-migrate sees it and pgx never does. That separation is the whole fix: the entry
  recorded that the obvious one-DSN approach makes migration succeed and then kills the service
  (`FATAL: unrecognized configuration parameter`), which is exactly the trap a future reader would fall
  into, so a test now asserts the caller's DSN is returned unmutated. `THEMIS_REGISTRY_MIGRATE=1` is safe;
  the manual `psql` load still works and remains the right choice when the service role should not hold DDL
  rights. `INSTALLATION.md` and `CLAUDE.md` updated — both described the limitation as permanent.
  Original report follows.
  The registry-backed SubjectRef reads registry tables in-process over Evidence's pool, so `cmd/registry`
  and `cmd/evidence` must share the `evidence` database. Both `applyMigrations` call `migrate.New` with the
  default `schema_migrations` table, so whichever migrates second reads the other's version and silently
  skips its own `CREATE TABLE`. **The obvious `x-migrations-table` DSN param does NOT fix it** — `cmd/registry`
  reuses the *same* DSN for `pgxpool.New`, and pgx forwards the unknown parameter to Postgres as a startup
  option → `FATAL: unrecognized configuration parameter "x-migrations-table"` on every runtime connection
  (migration succeeds, but the service can't serve; verified live 2026-07-30). The `make e2e-pipeline` proof
  hides all of this by using the **stub** SubjectRef (no registry). **Operational workaround** (now in the
  INSTALLATION.md runbook): load the registry schema directly — `psql -f
  internal/registry/adapters/store/migrations/000001_registry.up.sql` (idempotent) — and run `cmd/registry`
  with a plain DSN and no migrate flag. **Real fix:** separate the migration DSN from the pool DSN (so
  `x-migrations-table` rides only on migrate), or give registry its own DB behind a read-API SubjectRef
  instead of the in-process read. Plugs into `cmd/registry/main.go` (+ `cmd/evidence/main.go`).
  Surfaced 2026-07-30 wiring the end-to-end deployment. See [[feedback-backlog-surfaced-followups]].
- [x] **(LOW) Consolidate the inbox ctx-tx unit-of-work into a shared `platform/uow` helper.** The
  `txCtxKey` / `withTx` / `txFromCtx` + `InboxConsumer` are duplicated per consuming context (Governance,
  Communication, later Knowledge). It is business-agnostic infra and could collapse into one platform package
  (a third after `observability` + `eventbus`), trading a little context independence for less duplication.
  **✅ DECIDED 2026-08-07: NOT extracting it, and closing the entry.** The revisit trigger fired —
  three consumers now exist (Governance, Communication, Knowledge) — so the question was actually
  asked rather than deferred again. The answer did not change, and the reason is worth recording so
  a fourth consumer does not reopen it by reflex.
  **What is duplicated is ~8–10 lines per context:** a context key, `withTx`, `txFromCtx`. It is
  plumbing, not policy — there is no rule in it that could drift between copies, which is the usual
  reason duplication becomes dangerous.
  **What extraction would cost:** a fourth platform package that three bounded contexts must agree
  on forever. Platform packages are deliberately restricted (only adapters + the composition root
  may import them) precisely because they are the one place contexts couple, and a transaction
  abstraction is a poor thing to couple on — the moment one context needs a savepoint, a different
  isolation level, or a nested unit of work, the shared helper either grows options for everyone or
  gets forked back.
  **Trivial duplication is cheaper than coupling.** Revisit only if the copies start to DIVERGE in
  behaviour rather than merely to exist.
- [~] **Knowledge — real feed-fetch HTTP clients (PARTIALLY DONE).** OSV query-by-package (incl. distro
  ecosystems — separate PR) and the **NVD modified-since watch** are now wired: `cmd/knowledge` builds
  `feed.NewNVDClient` behind a `feed.RelevanceFilteredSource` (D5 relevance bound — only CVEs that already
  have a card are enriched, never a full feed mirror) into the `WatchService`, scheduled off
  `THEMIS_NVD_ENABLED`/`THEMIS_NVD_POLL_INTERVAL`. **EPSS/KEV/ExploitDB** are now wired too: a bulk
  `feed.ExploitSignalClient` (EPSS gzip-CSV + CISA KEV JSON + ExploitDB CSV) feeds an
  `app.SignalEnrichmentService` that folds exploit-signal Proposals onto already-carded CVEs (same D5
  relevance bound), scheduled off `THEMIS_EPSSKEV_ENABLED`/`THEMIS_EPSSKEV_POLL_INTERVAL` (default 24h). The
  bulk client bypasses the pre-existing per-record `epsskev.go`/`exploitdb.go` ACLs (a tidy-up follow-up: fold
  them out or align shapes). **Still open:** the **vendor-VEX / Red Hat CSAF** ACLs remain unwired (applicability
  overlay); and the NVD by-CVE backfill (below).
- [x] **Knowledge — NVD by-CVE backfill (targeted enrichment).** ✅ **DONE 2026-08-07** as
  **EDR-KNOWLEDGE-01 D5a** — and it did not merely *add* a by-CVE path, it **replaced** the
  modified-since watch entirely (see NVD-WATCH-1). Original report follows. The modified-since watch only covers CVEs
  changed within NVD's 120-day window; a card whose CVE fell out of that window (or was created after the
  last relevant modification) never gets NVD's authoritative CVSS/severity. Add a `FetchByCVEID` path and a
  targeted per-card enrichment trigger (e.g. on `FaultlineCreated`, or a backfill pass over cards missing an
  NVD proposal). Plugs into `internal/knowledge/adapters/feed` + a new backfill worker. Surfaced 2026-07-30.

- [x] **Knowledge — CVSS v4.0 in feed ACLs + Reconcile.** ✅ **CLOSED 2026-08-07 for OSV; NVD was
  already done.** NVD parses `cvssMetricV40` (the v0.3.x D-NVD-2 fix, carried forward). The real gap
  was OSV, and it was TWO defects in one line:
  1. `Severity[0]` let whichever vector the feed ordered FIRST decide the enterprise's severity. OSV
     lists CVSS_V2, CVSS_V3 and CVSS_V4 side by side, so a **v2 vector could silently outrank a
     v3.1 one** — a downgrade of the evidence with no trace. `value.PreferredCVSSVector` now ranks
     them by what this system can DO with them (v3.1 → v3.0 → v4.0 → v2).
  2. The numeric score came only from OSV's database-specific extension, so a record with a vector
     and no extension landed `severity=unknown` / `score=0` — and unknown scores zero, which sorts a
     real vulnerability to the BOTTOM of a triage queue. `value.BaseScoreFromVector` derives the
     **v3.x** base score from the vector per the published formula; a source's own published score
     still wins, because deriving over it would replace a source's verdict with our arithmetic.
  **A third defect fell out of it:** `CVSSVectorVersion` treated ANY prefix-less non-empty string as
  a v2 vector, so `"garbage"` was selected as a vector. Same shape as RANGE-PARSE-1 — a recogniser
  loose enough to accept anything turns unparseable input into a value the system acts on. It now
  requires v2's `Au:` discriminator.
  **Still open:** v4.0 SCORING. A v4.0-only record keeps its vector and scores 0 rather than having
  a number invented for it; the v4 formula is materially more complex than v3's and deserves its own
  change. Ranking v4 below v3 in `PreferredCVSSVector` is a CAPABILITY ordering that should be
  revisited when it lands. The feed ACLs and `Reconcile` headline-severity
  selection must parse **CVSS 4.0** (NVD `cvssMetricV40`; OSV v4.0 vectors), else recent CVEs land
  `severity=unknown` / `risk=0` — the go-forward equivalent of the v0.3.x **D-NVD-2** gap (root cause + fix in
  **Part 2 — D-NVD-2** below). Fold v4.0 into the source precedence when the real feed clients
  (above) land; prefer `v3.1 → v3.0 → v4.0 → v2`, Primary over Secondary.

- [ ] **Governance — structured AI-proposal fields.** Δ1 records an AI recommendation via existing fields
  (actor `{ai, "recommend_position@v1"}` = provenance; confidence + reasoning in the rationale). The additive
  follow-up gives `GovernanceProposal` first-class **confidence / evidence-refs / source (capability+version)**
  columns (nullable for non-AI proposals) — it ripples through domain + store schema + read API, hence
  deferred. Needed before the confidence-threshold auto-accept policy (EDR-INTELLIGENCE-01 D8).

- [x] **Governance — accepted-risk expiry/timer worker.** ✅ **CLOSED 2026-08-07, folded into the
  disposition sweep rather than built as a second worker.**
  The "accepted-risk-until field" this entry asked for is `PositionInputs.ReviewBy` (migration
  `000009`), settable on accept via `review_by` on the decision request. `domain.Expired` is the
  TIME-based sibling of `DetectDispositionDrift`, and `watchDispositions` now fires on either.
  **Why not a separate timer worker:** the two triggers answer different questions — drift asks
  "has the world changed?", expiry asks "has anyone looked at this lately?" — but they produce the
  SAME outcome, a `disposition_stale` fact that re-opens the question without touching the
  Position. Two workers emitting one event type would have meant two places to keep that guarantee.
  **Zero means no date was AGREED, not "never expires" and not "expired in year 1".** Inventing a
  deadline the decider did not set would re-surface every suppression on the next enrichment and
  train people to ignore the signal.
  **Drift wins the wording when both fire:** "the CVE entered KEV" is a stronger call to action than
  "your review date passed", and a re-surfacing gets read once.

- [ ] **Communication — concrete delivery channels.** Real **SMTP / Slack / webhook** push adapters + the
  **routing rules / digest / redaction** machinery (reuse the PoC `notify`: `routing.go`, `digest.go`,
  `retry.go`, `redact.go`, `smtp.go`, `teams.go`). Today a **logging deliverer + pass-through redactor** ship
  behind the `Deliverer` / `Redactor` ports; the exactly-once/idempotent/outcome-recorded mechanics are done.
  Plugs into `internal/communication/adapters/delivery`.

- [x] **Communication — delegated auto-publish policy.**
  ✅ **DECIDED 2026-08-07: NOT NOW, and the reason is worth keeping.** Publishing is the one action
  in Themis that is **outward-facing and irreversible** — a CycloneDX-VEX or CSAF document sent to a
  customer cannot be recalled, and a wrong `not_affected` published under the enterprise's name is a
  materially different mistake from a wrong one held internally. Every other automatic step here
  (auto-accept, correlation, enrichment) is internal and revisable.
  Adding a delegated trigger is genuinely a small change — an alternate trigger source beside the
  human one, no model change (D4). What is missing is not the code but a **reason**: no use case has
  asked for it, so the policy would be designed against an imagined operator. The stricter-than-
  CON-0015 initial scope stands until a real workflow needs it, at which point the trigger, its
  conditions and its audit trail can be designed together instead of guessed.
  **Revisit when:** an operator asks to stop hand-triggering a class of publication, or a
  contractual SLA requires publication within a window a human cannot guarantee. Currently **all** artifact creation is
  human-triggered (a deliberate stricter-than-CON-0015 initial scope). A Governance-defined delegated
  auto-publish policy becomes an alternate **trigger source** alongside the human trigger — no model change.
  (EDR-COMMUNICATION-01 D4 "for the time being".)

- [ ] **All contexts — store fault-injection coverage.** _(Consciously DEFERRED 2026-08-07, with the
  trade stated.)_ The work is a mechanical refactor across five contexts — replace each `Store`'s
  concrete `*pgxpool.Pool` field with an interface satisfying the existing `rowQuerier` + `execer`
  plus `Begin`, then inject a wrapper that fails the Nth call. The abstraction is already half
  present (`querier()` / `exec()` route through interfaces today), so the change is small per store
  and repeated five times.
  **Why deferred rather than done:** the uncovered lines are `if err != nil { return err }` branches
  whose happy path the embedded-Postgres integration tests already prove. Nothing about them is
  believed-but-unverified in the way TRUST-9 was — and TRUST-9's demonstration, written in the same
  session, uncovered a **P1 silent-suppression defect** (RANGE-PARSE-1). Effort spent demonstrating
  BEHAVIOUR found a real bug; effort spent covering error returns would not have.
  **When to do it:** when a store gains logic in an error path (a retry, a fallback, a
  compensating write) — at that point the branch stops being a passthrough and starts being a
  decision. **The 80% tier stays until then, deliberately, not by neglect.** Lift the aggregate stores
  (evidence/knowledge/governance/communication ~80–83%, registry 89%) toward 90%+ by covering the DB-error
  branches via an **injectable `pgxpool` interface** (fault injection). Behavior is already proven by the
  embedded-Postgres integration tests; only error-path lines remain. The store tier is intentionally set to
  80% until this lands.

- [x] **KN-SCAN-1 — scanner-report ingestion is UNWIRED: Evidence accepts the upload (201) and
  Knowledge silently no-ops it.** ✅ **CLOSED 2026-08-13, same day** (phase3-knowledge-staying-current):
  `evidence.ScannerSource` (document read + ACL per finding, skip-and-count), the curated report
  schema finally carries the component each finding names, `ScannerReportService` gained the D7
  plan/apply split, the coordinator dispatches the kind, and wiring connects it. Scanner matches
  now stamp Score/Priority/Fixes/ClaimClass like the discovery path (the old Ingest omitted them). _(Found 2026-08-13, same Q&A as KN-RECOR-1 — checking whether
  the "SBOM once + periodic scan reports" operating model works today.)_ The pieces exist:
  `domain.KindScannerReport` (Evidence accepts the kind), `app.ScannerReportService` (built,
  tested — folds proposals AND records matches so Findings open), and the scanner feed ACL
  (`adapters/feed/scanner.go`). What is missing is the seam between them: no adapter implements
  `app.ScannerReportSource` (an Evidence read-API client for the `scanner-report` kind — named a
  "documented prerequisite" in scanner.go's own comment), the coordinator dispatches the kind to
  a nil apply ("handled elsewhere" — there is no elsewhere), and nothing wires the service.
  **Why it matters:** the upload SUCCEEDS — an operator on a static estate who re-scans an image
  and uploads the report reasonably believes the new CVEs are in; nothing surfaces that they are
  not. The "wiring is no gate" class (parity audit, A1's shape) in the go-forward tree.
  **Fix shape:** an Evidence document-read client for the kind (the `…/document` endpoint
  exists — EDR-VEX-01 D1 built it for VEX) + the scanner ACL behind `ScannerReportSource` + a
  `scanner-report` branch in `Coordinator.PrepareEvidenceRegistered` (read/plan outside the tx,
  apply inside — the D7 split, same as sbom/vex) + wiring. Scanner trust stays Asserted — a
  scanner never sets truth. **Dep:** none. **Scope:** MEDIUM. **Priority: MED-HIGH** (silent
  acceptance; and with [[KN-RECOR-1]] open it is the ONLY intended discovery path for static
  estates — both halves of the static-estate story are currently missing).

- [x] **KN-RECOR-1 — no post-upload re-discovery: a CVE published AFTER a release's last upload is
  invisible until the next upload.** ✅ **CLOSED 2026-08-13, same day** (phase3-knowledge-staying-current):
  the `correlated_releases` ledger (migration 000006, stamped inside ApplyCorrelation's unit of
  work — latest evidence wins, zero-item plans still stamp) + `RediscoveryService` re-running the
  EXISTING idempotent correlation for the stalest releases + a default-ON loop
  (`THEMIS_REDISCOVERY_ENABLED=0` to disable, `_INTERVAL` 1h / `_STALE_AFTER` 24h / `_LIMIT` 3).
  The cross-release consequence closes with it: a CVE carded by one release's upload reaches its
  sibling releases on their next sweep. _(Surfaced in a Q&A walkthrough, 2026-08-13.)_ Discovery
  (OSV always-on + NVD A2 when enabled) runs only at CORRELATION time — an upload-driven
  snapshot. The enrichment sweeps are deliberately card-bounded (D5: enrich existing cards,
  never mirror a feed), so they keep KNOWN CVEs fresh forever but can never card a new one.
  Verified: every scheduled loop in `cmd/knowledge` (relay, reattribute, nvd-backfill, signals,
  redhat, alpine, vexfeed, reader) is enrichment-shaped, and the reattribute sweep explicitly
  refuses to become "an undeclared discovery pass". Consequence: a CI-driven estate (frequent
  uploads) is fine; a static/appliance estate is blind to new CVEs between uploads — for a
  monthly release cadence, up to a month.
  **Mitigations that exist today:** the next SBOM upload (content-addressed — needs changed
  bytes, which a new build has) or a scanner-report upload, both of which record matches.
  **Fix shape (design-first — an EDR-KNOWLEDGE-01 addendum):** a bounded RE-DISCOVERY sweep in
  the BackfillService mold — per distinct inventoried component, staleness-queued, capped per
  run, reusing the existing `PackageVulnSource` fan-out and the correlation apply path so new
  cards get MATCHES (a card without a match opens no Finding and is invisible in posture).
  D5-compliant by construction: per-component queries against the estate, never a feed mirror.
  Distinct from [[G-AI-1]] (on-demand gathering for CVEs the feeds have not ingested, AI-asked,
  Δ4-gated) — this is scheduled, feed-known, and needs no AI. **Dep:** none. **Scope:** MEDIUM.
  **Priority: MED** (HIGH for static estates; the current VM estate uploads rarely, so it is
  live there).

- [ ] **G-AI-1 — On-demand "fresh-CVE" gathering: the AI asks, the feeds gather.**
  **✅ HALF (a) LANDED 2026-08-23 (T5 chain): the on-demand gather exists.**
  `POST /faultlines/gather {cve}` on Knowledge consults the wired per-CVE sources (NVD, and since EDR-INCIDENT-01 D4 Red Hat,
  via the same `VulnsForCVE` + fold path as the backfill sweep) and folds ordinary source
  Proposals — same ACL, same precedence, "Gathering Is Not Knowing" intact. Needs no enable
  flag: the scheduled watch's opt-in guards SILENT outbound calls, and an authenticated
  write-scoped POST is never silent. Withdrawn CVEs retire the card; found-nothing is an honest
  200. **Half (b) — the AI automatically emitting "need more data on CVE-X" and pushing here —
  remains the Δ4-class push seam** **✅ THE PUSH SEAM NOW EXISTS (Δ4b, 2026-08-25): `readapi.ProposalWriter` raises advisory `ai` proposals to Governance; the AI-emits-need-more-data path can reuse the same outbound-write seam to POST a gather request to Knowledge as a follow-on.**; until then the loop is a human/script reading an
  `insufficient` whose `decline_class=thin_grounding` detail says what is missing, and POSTing. _(Gap surfaced in the
  M4 Δ2 grill, 2026-07-24.)_ When `recommend_position` runs against a CVE our feeds have **not yet ingested**,
  there is no _Information_ to reason over — and without an affected range even the version-range step can't
  run — so the capability returns a safe **"insufficient data — no recommendation"** (the Δ2 decision, Option
  A). The interesting gap: **today there is no on-demand path to go fetch a brand-new CVE's facts.** Go-forward
  design (from the grill): the AI may emit a structured **"need more data on CVE-X"** flag — itself
  _Information_, never a write — that the **Knowledge/feeds side** consumes to gather (a web-intel **crawler =
  a new feed source**, producing source Proposals like any other feed). This keeps the **Information vs
  Enterprise Knowledge** boundary intact (**Domain Invariant 3 — "Gathering Is Not Knowing"**,
  `Book-II-Domain-Chapter-02`): the AI only _asks_; only Knowledge reconciliation (or a feed) turns gathered
  Information into the CVE card. **Why open:** needs (a) a crawler / on-demand feed source on the Knowledge
  side (feeds are scheduled OSV/NVD _pull_ today — no on-demand or web-intel source) and (b) the Intelligence
  "need-more-data" capability output + its push seam (Δ4-class). **Where it plugs in:** `internal/knowledge/
  adapters/feed` (new on-demand/crawler source behind the existing Proposal machinery) + an Intelligence
  capability output + a Knowledge proposal-intake push. **Dep:** builds on the Δ2 two-step `recommend_position`
  together with the M7 feed ACL/Proposal machinery; the AI push seam is the same one deferred to Δ4. **Scope:** design in
  the Δ2 EDR addendum, build Δ3+.

- [ ] **G-AI-2 — "Can't determine" is a first-class improvement signal, not just a safe answer.** _(Gap
  surfaced in the M4 Δ2 grill, 2026-07-24.)_ Per the **deterministic-first + honest** principle, when neither
  the rules nor the LLM can settle a question the capability returns an explicit **"can't determine — no
  recommendation"** (a valid outcome, never an error). Δ2 only _returns_ it. The gap: this honest non-answer
  is a **high-value signal** that later stages should act on — (a) **track it as a metric** (can't-determine
  rate per capability / model / CVE class), (b) **escalate** (retry with a larger or different model, or a
  stronger engine — the _upgrade_ counterpart to D4's degrade-not-fail model routing), and (c) **feed the
  evaluation loop** (INT-0065 / D9) so a capability that says "can't tell" too often gets its model/prompt
  version tuned. None of that machinery exists yet (Δ1/Δ2 are stateless — no metrics store, no eval loop, no
  multi-model escalation). **Why open:** needs OTel metrics (§D), the Δ4 evaluation / LLMOps plane, and
  model-escalation routing (D6 / INT-0062). **Where it plugs in:** Intelligence telemetry (OTel metrics) + the
  eval loop + the model router. **Dep:** builds on the Δ2 "can't determine" outcome; needs §D observability
  metrics together with the Δ4 eval/LLMOps plane. **Scope:** define the outcome in Δ2; build the
  metric/escalation/feedback in Δ3–Δ4.
  **✅ (a) LANDED 2026-08-07 — the can't-determine RATE is now observable.**
  `themis_ai_invocations_total{capability,reason,produced}` is recorded on every invocation, so
  `reason="insufficient"` over total is a live query with no new machinery.
  **✅ (b) ESCALATION LANDED 2026-08-13 (phase3-intelligence-router):** an honest `insufficient`
  on a Decision capability retries ONCE on `THEMIS_INTELLIGENCE_MODEL_ESCALATION` (when set and
  distinct and the budget still admits); the escalated answer stands, and an escalated decline
  carries `Tier=escalation` in telemetry — "the bigger model could not tell either" versus "we
  never tried" is now observable. Deliberately narrow: never fires on schema/business failures
  (contract problems — escalating would mask which lever to pull, the distinction this very
  entry's (c) needs), never on timeouts, never while degraded, never for Information
  capabilities. **✅ (c)'s CLASSIFICATION half LANDED 2026-08-23 (T5 chain):** every honest
  insufficient now carries a `DeclineClass` — `thin_grounding` (the backend knew: AI-204-2's
  taxonomy) vs `model_undetermined` (grounding fine, model couldn't) — in the journal
  (`decline_class`) and as `themis_ai_declines_total{capability,class,tier}`. "The model can't
  reason" and "there was nothing to reason about" are now separable rates with separate owners.
  **(c)'s TUNING half** (the loop that acts on those rates — prompt/model versioning) remains
  open and is Δ4's eval-harness work. **✅ THE HARNESS LANDED 2026-08-24 (Δ4a): `make eval-llm` / `cmd/intelligence-eval` replays a curated golden set and scores by (capability, prompt_version, model). The ACTING half — a loop that auto-tunes — stays deferred (promotion is human-gated by decision, D-Δ4a-4); the harness gives a human the numbers to tune by.**

- [x] **AI-TEL-1 — `Outcome.TokensUsed` reports only the LAST attempt's tokens; a multi-attempt
  invocation under-reports its cost in telemetry.** ✅ **CLOSED 2026-08-23 (T4 delivery).**
  Accumulates across attempts AND tiers; the proposal metadata's figure becomes the invocation
  TOTAL (the honest number for both, as filed). Regression: `TestInvokeTokensAccumulateAcrossAttempts`. **LIVE-VERIFIED 2026-08-24 (VM):** journal `tokens:3212` = invocation total on a real CyberPal compare. _(Surfaced 2026-08-13 during the router's live
  escalation test.)_ The Gateway overwrites `oc.TokensUsed` per attempt, so an invocation with a
  schema retry or an escalation logs only the final call's tokens (measured: an escalated
  invocation whose two calls cost ~1900 + 2116 tokens logged `tokens:2116`). The BUDGET is
  unaffected — it debits every attempt — so this is a telemetry/provenance imprecision, not a
  spend leak. **Fix shape:** accumulate (`oc.TokensUsed += res.TokensUsed`); note the proposal
  metadata's `TokensUsed` inherits the same field, so its meaning changes from "final call" to
  "invocation total" — the total is the honest number for both. **Dep:** none. **Scope:** SMALL.
  **Priority: LOW.**

- [x] **AI-204-2 — an honest decline could state its DETERMINISTIC sub-cause when the backend already
  knows it.** ✅ **CLOSED 2026-08-23 (T4 delivery, exactly the filed shape).**
  `domain.GroundingThinness` names the deterministic why (all-scope components — zero carriers —
  or zero version evidence) computed BEFORE the LLM step and stamped into `Outcome.Detail` on the
  insufficient exits only; the 204 header stays opaque (AI-204-1's invariant). The readapi client
  now decodes `claim_class` (it was on the wire and dropped). Feeds G-AI-2c's decline taxonomy. _(Observed live 2026-08-12 diagnosing CVE-2026-42496; filed 2026-08-13.)_ That decline
  was fully explainable BEFORE the model ran: all 37 matched components were `claim_class=scope`
  (zero carriers), so the grounding could not support a stance — a fact the deterministic backend
  holds, no model needed. Today the 204's `X-Themis-AI-Reason: insufficient` and the journal's
  `llm:insufficient` say only that the model declined; an operator re-derives the why by hand (the
  2026-08-12 session took a three-part diagnostic to get there). **Fix shape:** when the projection
  is deterministically thin — zero carrier components, or no attributed fixes and no ranges — stamp
  that fact into `Outcome.Detail` (telemetry only; the 204 stays opaque per AI-204-1's invariant)
  BEFORE the LLM step, so a decline's journal line carries "grounding: 37 components all
  scope-class" alongside `llm:insufficient`. Composes with G-AI-2c: the eval loop needs exactly
  this signal to tell "model can't reason" from "grounding had nothing to reason about".
  **Dep:** none. **Scope:** SMALL-MEDIUM. **Priority: LOW-MED.**

- [x] **AI-CMP-1 — `compare_releases@v1`: an Information capability narrating the comparison read
  (filed 2026-08-21 with the tier roadmap, EDR-ENHANCE-T5).** MED as the T5 entry point. ✅ **CLOSED 2026-08-23 (first T5/R1 delivery; EDR-INTELLIGENCE-01 realization note).** Shipped exactly as filed: ordered two-release Selection, `NeedReleaseComparison` grounding received verbatim, buckets capped 15/bucket with counted omissions, guard refusals → `no_grounding`, empty diff → `rule:empty-comparison` (zero tokens), Grounding Verification the only gate; GUI "Ask the advisor" on the Compare tab (read-scope, statelessPosts). **LIVE-VERIFIED 2026-08-24 (VM):** grounded 200 vs CyberPal via curl + GUI; e2e-llm compare_releases PASS on a real-delta fixture (fixed/new/persisting all read correctly); truncation-honesty disclosed ("worst 15 shown, 95 omitted"). IDEA-1's
  consumer 3, unblocked by EDR-GOVERNANCE-01 D16: the deterministic
  `GET /releases/{id}/compare/{candidate}` now exists, so the capability is an overlay — the model
  is handed the `{fixed,new,persisting}` buckets verbatim and narrates what the fix achieved,
  missed, and what to do next, citing only rows it was given (the Grounding Verification gate
  applies unchanged). Information class (T7): ephemeral, proposes no stance, nothing reaches
  Governance — the worst outcome is a human disagreeing with prose. 204 semantics per
  AI-204-1/AI-204-2. **Dep:** none (D16 shipped in v0.4.2); composes with [[G-AI-3]], which reuses
  the same delta machinery for precedent ranking. **Scope:** MEDIUM.
- [x] **G-AI-3 — Rank precedent decisions by release-to-release delta.** ✅ **CLOSED 2026-08-23
  (EDR-INTELLIGENCE-01 realization note; second T5/R1 delivery).** **LIVE-VERIFIED 2026-08-24 (VM):** /similar returned 4 baseline precedents at release_overlap 1.0 — correct, the two releases share 100% of their open surface (0 fixed/0 new/110 persisting). The remainder shipped on the
  D16 comparison read: posture-overlap delta (`persisting/(fixed+new+persisting)`), weight
  `0.5+0.5×overlap`, ranked inside the ONE PrecedentService seam (Gateway grounding and
  `/findings/{id}/similar` re-rank identically), overlap exposed in the prompt and as additive
  `release_overlap` on the wire; unknown/failed comparisons leave precedent unweighted.
  Original filing kept below. _(Gap surfaced in the M4 Δ2 grill,
  2026-07-24.)_ Δ2 grounds `recommend_position` with our own past Enterprise Positions on the **same CVE** from
  other releases, handed to the AI **clearly labeled** (which release, component version, decision + rationale)
  so the AI and the human weigh relevance themselves — a cheap on-demand read-API pull, done only when
  reasoning reaches the LLM step. The gap: **automatically rank or filter that precedent by how close each past
  release is to the one under judgment** (the release-to-release _delta_) — a decision on a near-identical
  release (same component version + usage) should carry weight; one on a very different release should be
  down-weighted or dropped, not blindly trusted. This needs real **release-comparison machinery** (component /
  usage deltas across Releases) that does not exist yet, and it overlaps the semantic "similar findings"
  retrieval (RAG, Δ3). **✅ Δ3a delivered the semantic-retrieval half** (RC-1, 2026-08-04): `recommend_position`
  now embeds the Finding and retrieves cosine-similar past Positions — possibly a *different* CVE on the same
  component — cosine-ranked into the grounding (`internal/intelligence/adapters/{index,engine}`; plan is
  `[Rule → Knowledge → LLM]`). **What remains:** rank/weight that precedent by the **release-to-release delta**
  (down-weight a decision on a very different release), which still needs a Registry/Evidence
  release-comparison read-API that does not exist. **Where it plugs in:** the Knowledge engine's ranking, given
  a release-diff signal. **Scope:** cosine-similarity ranking is done; delta-aware ranking is the open remainder.
  *(The missing machinery is captured as **IDEA-1** in [`backlog-ideas/ideas.md`](backlog-ideas/ideas.md),
  2026-08-14 — the operator fix-verification use case joined this AI one as its second consumer.)*

- [ ] **G-AI-4 — Budget enforcement policy deferred; Δ2 measures only.**
  **PARTIALLY CLOSED 2026-08-09 — the per-capability window ceiling is enforced.** `app.Budget`
  (fixed window, anchored to first use), pre-checked immediately before the provider call and
  debited with the provider's ACTUAL token count. Every attempt debits, including one whose output
  fails schema validation — a retry consumes the model exactly as a success does, and a ledger that
  counted only successes would let a schema-thrashing capability spend without limit.
  Config: `THEMIS_INTELLIGENCE_BUDGET_TOKENS` / `_WINDOW`; unset = unlimited, and that default is
  load-bearing (a budget switched on by accident is indistinguishable downstream from an AI outage).
  Exhaustion is its own reason, `budget_exhausted`, never `insufficient`.
  **✅ DEGRADE-NOT-FAIL LANDED 2026-08-13 (phase3-intelligence-router):** the downgrade has
  somewhere to go — `THEMIS_INTELLIGENCE_MODEL_ECONOMY`. Below the low-water mark
  (`THEMIS_INTELLIGENCE_BUDGET_DEGRADE_PCT`, default 0.20 of the window ceiling) invocations
  route to the smaller model instead of refusing; full exhaustion still answers
  `budget_exhausted`, because the economy model's tokens are real tokens too. A degraded
  invocation never escalates.
  **✅ PER-RUN CEILING LANDED 2026-08-23 (T5 chain):** `THEMIS_INTELLIGENCE_MAX_RUN_TOKENS` —
  once ONE invocation's accumulated spend (retries + escalation, honest since AI-TEL-1) reaches
  it, no further attempt runs (`budget_exhausted`, `guard:run-budget`); escalation respects it
  too. Unset = unlimited, same load-bearing default as the window.
  **Still open, both blocked on planes that do not exist yet:** the autonomous pool (needs Δ4
  autonomy — there is nothing to pool for) and the global enterprise ceiling (with ONE
  Intelligence node the window ceiling IS the global ceiling; the scope becomes real when a
  second AI node exists).
 _(Gap surfaced in the M4 Δ2 grill,
  2026-07-24.)_ Δ2 builds the **meter** (per-call time / input-size / token count recorded via telemetry) plus
  one **runaway guard** (a per-request timeout + a cap on prompt input size) — nothing more. The actual
  **budget-enforcement logic** — the four EDR scopes (per-run / per-context / autonomous-pool / global,
  D4/INT-0064), the _degrade-not-fail_ model-downgrade behavior (D4/INT-0062), and where the thresholds sit —
  is **postponed as a later decision**, because Δ2 runs a **free local model** where hard caps are not yet
  meaningful. The point of Δ2 is that the **metrics are ready** so the enforcement decision has real data the
  moment paid/cloud models arrive. **Why open:** enforcement only bites with paid providers (Δ3+); needs the
  operational store + Governance-owned budget policy config (D4) that the stateless Δ2 gateway does not have.
  **Where it plugs in:** the Intelligence pre-invocation admission step (the "gate") together with telemetry
  (§D metrics) and config (R2). **Dep:** builds on the Δ2 meter + runaway guard; needs paid-provider routing
  together with the operational store and budget-policy config. **Scope:** meter + runaway guard in Δ2; full
  budget enforcement/policy Δ3+.

- [ ] **G-AI-5 — Data-classification / provider-clearance admission deferred; Δ2 is a minimal local-only
  gate.** **RE-EVALUATED 2026-08-23 (T5 chain): the deferral is CONFIRMED CORRECT and now
  GUARDED.** No non-local provider exists, so classification still has no routing effect —
  building the machinery now would be dead code misrepresenting a live control. What changed:
  `TestEveryShippedCapabilityIsLocalOnly` is the R4-style tripwire — the moment any capability
  declares a non-local/non-internal route, the build fails and forces this decision BEFORE the
  route exists. This item graduates to real work when a cloud/paid provider is proposed.** _(Gap surfaced in the M4 Δ2 grill, 2026-07-24.)_ Δ2's pre-invocation gate is deliberately minimal
  because the model is **local / on-prem — nothing leaves the building**, so INT-0069's strongest rule ("the
  most sensitive data stays local-only") is satisfied by default. Δ2 does: (1) **authorize** the
  caller/capability request (authn/authz), (2) **scrub secrets / PII** from both the prompt and the telemetry
  (the same redaction discipline as Communication), and (3) **hard-mark the path "local-only"** so nothing can
  accidentally reach a cloud provider. The gap: the **full data-classification → provider-clearance machinery**
  (D10 / INT-0069) — classify each assembled context by sensitivity, route each class only to providers cleared
  for it, honor regulatory / residency limits, and output-filter provider responses before validation — is
  **deferred to when cloud/paid providers exist** (Δ3+), because classification only changes routing once there
  is a non-local destination. **Why open:** no cloud provider in Δ2 → classification has no routing effect yet;
  needs provider-clearance policy config (Governance-owned) together with multiple providers. **Where it plugs
  in:** the Intelligence pre-invocation admission step (the same "gate" as G-AI-4 budget) together with
  provider-clearance config (R2) and the model router (D6). **Dep:** builds on the Δ2 minimal gate; needs
  multiple providers together with clearance policy. **Scope:** minimal local-only gate in Δ2; full
  classification / clearance Δ3+.

- [x] **G-AI-6 — `NeedFinding` is declared but never consulted; the grounding root is hardcoded.** ✅ **CLOSED 2026-08-06** (phase3-trust-model group 9): `app.AssembleContext` is deleted outright — the runtime receives a Domain Projection and gathers nothing (T10), so the half-wired `ContextNeed` mechanism it lived in is gone with it. _(Found in
  the capability-surface audit, 2026-08-06.)_ `domain.NeedFinding` is defined (`domain/capability.go`), listed
  in `RecommendPositionV1().Needs`, and asserted in tests — but `app.AssembleContext` fetches the subject
  Finding **unconditionally** and only branches on `NeedFaultline`. The `ContextNeed` mechanism therefore
  governs the *expansion* but not the *root*, so a capability cannot truthfully declare its grounding. Harmless
  today (every capability needs the Finding), but it is dead code that misrepresents the contract and it is
  precisely what blocks a non-Finding subject. **Where it plugs in:** `internal/intelligence/app/context.go` +
  `domain/capability.go`. **Dep:** overtaken by **`EDR-TRUST-01` T10** — the owning context produces
  authoritative **Domain Projections** and the runtime gathers nothing, which deletes `AssembleContext` and
  this defect with it. (It was first filed against `EDR-INTELLIGENCE-01` Revision 5 / S3, now superseded.) Filed here so
  the defect is not lost if the trust-model line is deferred. **Scope:** LOW on its own; free under T10.

- [ ] **TRUST-1 — Applicability statements carry no per-statement trust class.** _(Surfaced implementing
  `phase3-trust-model` group 2, 2026-08-06.)_ `EnterpriseView` now tracks trust per field-group (headline /
  ranges / signals), but **applicabilities are excluded**: `domain.Applicability{Package, Status,
  Justification}` is used as the **dedup map key** in `Reconcile`, so adding a source field would change
  dedup semantics (two vendors stating the same thing would stop collapsing) and would ripple into the frozen
  `knowledge.faultline_enriched.v1` schema. **Why it is not urgent:** every applicability today originates
  from vendor VEX or an uploaded VEX document, so all of them are uniformly **Asserted** — a per-statement
  class would carry no information yet. **It becomes load-bearing** when a *derivable* applicability source
  appears (e.g. a signed build manifest), because then two statements on one card would deserve different
  classes. **Where it plugs in:** `internal/knowledge/domain/reconcile.go` + a `.v2` payload schema.
  **Scope:** MEDIUM when a mixed-trust applicability source lands; LOW until then.
  **✅ THE DEFERRAL NOW HAS AN EXPIRY (2026-08-07).** `TestApplicabilitySourcesAreUniformlyAsserted`
  fails the build the moment any applicability-producing source (`redhat`, `vexfeed`, `vex`) is
  classified as anything but Asserted — which is precisely when the deferral stops being correct. A
  second test keeps that source list honest against `shippedSources()`, since the guard is only
  sound while the list is complete.
  **Why a guard rather than the fix:** implementing it today would change `Reconcile`'s dedup key
  and require a `.v2` payload schema, to represent a distinction that does not yet exist. What
  needed fixing was not the model but the RISK that the deferral rots silently — and it would have
  failed silently: the dedup key would collapse a derivable statement into an asserted one, and the
  survivor's provenance would be whichever the map happened to keep.

- [x] **TRUST-2 — The shipped-source list for the classification guard is manual.**
  ✅ **CLOSED 2026-08-07.** `shippedSources()` now **derives** the enumeration instead of restating it:
  registering a feed ACL is how a source becomes reachable at all, so `feed.NewRegistry().Sources()` already
  knows every one of them, plus the single non-ACL source — the operator-uploaded VEX path, now named
  `app.VEXDocumentSource` at its definition rather than as a bare literal. Adding a feed therefore cannot
  skip classification: the guard fails the build before the source can fail closed in production.
  **The guard now runs in BOTH directions.** `TestTrustTableClassifiesOnlyShippedSources` catches the
  opposite drift — a table entry for a source nothing produces. That is not cosmetic: a stale entry reads as
  a considered decision about a live source, so the next reviewer answers a question about something that is
  not there, and a genuinely missing classification is easier to miss in a table padded with fiction. Three
  such entries had already accumulated (`epss`, `kev`, `scanner-report` — none is a real source id; the
  sweep records under `epsskev`) and were removed. A calibration test was asserting against one of them.
  Original report follows.
  _(Surfaced implementing `phase3-trust-model` group 2, 2026-08-06.)_
  `TestEveryKnownSourceIsClassified` asserts that every source Knowledge can record a Proposal under is
  present in `trustBySource`, but the "every source" list is **hand-maintained** in the test. Adding a feed
  and forgetting both the table *and* the list would still compile, and the new source would fail closed to
  Asserted silently — safe, but wrong for a feed republishing a public record, whose conclusions would be
  needlessly kept out of policy auto-acceptance. **Fix:** derive the list from a single shipped-source
  registry (source ids as constants, or the feed registry enumerating itself) so classification cannot be
  skipped. **Where it plugs in:** `internal/knowledge/adapters/{feed,wiring}`. **Scope:** LOW.

- [ ] **TRUST-3 — The AI→Knowledge proposal source is unclassified, and the fail-closed default is wrong for
  it.** _(Surfaced implementing `phase3-trust-model` group 2, 2026-08-06.)_ `EDR-INTELLIGENCE-01` D2 allows an
  Intelligence capability to propose **into Knowledge** as a source Proposal; only the Governance path is
  wired today, so no AI source id exists in `trustBySource`. An unregistered source fails closed to
  **Asserted** — deliberately, because labelling an unknown feed `Inferred` would claim a model produced
  something no model touched. But for a genuinely AI-sourced proposal that default **under-classifies** it,
  and `Inferred` is the one class with a constitutional consequence (T4: never auto-acceptable). **This is
  the single case where the fail-closed default is not conservative enough.** **Fix:** when the AI→Knowledge
  path lands, classify its source id as `value.TrustInferred` and delete
  `TestNoShippedSourceIsInferredYet`, which exists to make this impossible to forget. **Where it plugs in:**
  `internal/knowledge/adapters/wiring/trust_sources.go`. **Dep:** the AI→Knowledge proposal-intake path
  (Δ4-class). **Scope:** MEDIUM — a correctness gap the moment that path ships.

- [x] **TRUST-5 — `cmd/intelligence` still reads `THEMIS_KNOWLEDGE_URL` into dead config.**
  ✅ **CLOSED 2026-08-06.** `knowledgeURL` removed from `cmd/intelligence`'s config and `KnowledgeURL` from
  `wiring.Config`, so the knob cannot be set at all rather than being set and ignored. Also swept the places
  that still handed it to the Intelligence node — `deploy/systemd/install-systemd.sh`, `INSTALLATION.md`'s
  run block, and `deploy/node.env.example` (which now states positively that the node reads no Knowledge
  address, and why). Corrected the `cmd/intelligence` package doc, which still described grounding "via the
  Governance + Knowledge read APIs" and a "Rule → Knowledge → LLM plan" — both untrue since T10 and the
  Rule-engine deletion. **Found alongside:** `wiring.KnowledgeReadAPI` in the *Knowledge* context was
  likewise unreachable ("kept for callers that need only the query surface" — there are none); deleted, which
  clears the one `make deadcode` report in the greenfield tree.
  _(Surfaced during the VM verification run, 2026-08-06.)_ `main.go:69` reads the env var into
  `Config.KnowledgeURL` and passes it to `wiring.Config` (`wiring.go:35`), but **nothing consumes it** — the
  runtime stopped reading Knowledge in `phase3-trust-model` group 9 (T10), and Governance composes the
  enrichment into the `FindingAssessment` projection instead. The field is set, threaded, and never used.
  **Why it matters:** `make deadcode` cannot see it (a struct field, not a function), so it will sit there
  looking load-bearing. An operator reading `node.env.example` or the process env reasonably concludes the
  Intelligence node still needs a Knowledge address, and would "fix" a working deployment by adding it back.
  **Fix:** drop `knowledgeURL` from `cmd/intelligence`'s config and `KnowledgeURL` from `wiring.Config`.
  **Where it plugs in:** `cmd/intelligence/main.go` + `internal/intelligence/adapters/wiring/wiring.go`.
  **Scope:** LOW — cosmetic, but it is exactly the kind of stale knob that outlives the code that used it.

- [x] **TRUST-4 — The CVE-withdrawal path carries no trust class, and unset is not safe for it.**
  _(Surfaced implementing `phase3-trust-model` group 3, 2026-08-06.)_ `knowledge.faultline_superseded.v1`
  has no trust field, so `Coordinator.OnFaultlineSuperseded` builds an `EnrichmentSignal` with the classes
  **unset**. A withdrawal is genuinely **Observed** — re-fetch and the CVE is still rejected upstream, which
  is reproducible — but unset reads as `Inferred` under `value.MaxTrust`, and the group-4 constitutional bar
  (T4) would then **block a policy auto-accept that works today**. That is a live regression waiting for
  group 4, not a theoretical one. **Fix (in group 4):** classify the withdrawal path explicitly — either add
  the field to the superseded event additively (as the enriched event just did) or set it at the coordinator
  with a comment. Prefer the event: it keeps the class where the evidence is. **Where it plugs in:**
  `internal/governance/app/coordinator.go` + optionally `knowledge.faultline_superseded.v1`.
  **✅ MITIGATED in group 4 (2026-08-06):** `evidenceTrustFor` now states `value.TrustObserved` for the
  withdrawal path, with `TestReactToEnrichment_WithdrawnPathStillAutoAccepts` guarding the regression — the
  auto-accept that works today keeps working. **What remains:** the class is a **stated assumption in
  Governance** rather than a fact carried from the source. Move it onto
  `knowledge.faultline_superseded.v1` (additively, as `faultline_enriched` did in group 3) so it reflects
  what actually drove the supersession. **Scope:** LOW now the regression is closed.
  **⏸ DEFERRED WITH CAUSE 2026-08-07 — the field would go on an event nobody emits.** Investigating the fix
  found that `Faultline.Supersede()` has **no production caller at all** (`grep '\.Supersede('` returns only
  tests and the unrelated Communication aggregate). The event type is registered in the store's topic map
  and Governance's coordinator handles it, but Knowledge never publishes it — so the whole withdrawal path
  is **consumer-only** and the `Withdrawn` branch in `evidenceTrustFor` is unreachable in production. Adding
  a trust field to an unpublished event is speculative design against an unbuilt producer, which is likely
  to be wrong by the time the producer exists. **The requirement stands and moves to the producer's
  ticket:** whoever wires supersession carries the class on the event rather than restating it in
  Governance. See **KN-WITHDRAW-1** below for the producer gap itself.
  **✅ CLOSED 2026-08-07 — the producer exists, so the deferral expired the same day.** KN-WITHDRAW-1
  built it (`BackfillService` → `SupersedeFaultline` → `Faultline.Supersede()`), and it was watched
  running live on the VM: NVD reports CVE-2021-20095 `vulnStatus: Rejected` → the card is superseded →
  Governance raises a system `not_affected` → policy auto-accepts.
  `knowledge.faultline_superseded.v1` now carries `Trust` (additive + `omitempty`, EVENTBUS D9), set
  from `TrustPolicy.ClassOf(source)` at the point of supersession — so the class states who reported
  the withdrawal instead of Governance assuming. `SupersedeFaultline` takes the source; the DTO,
  `InboundFaultlineSuperseded`, and `EnrichmentSignal.WithdrawnTrust` thread it through.
  **Behaviour change:** a withdrawal from an **Asserted** source no longer clears the shipped D15
  `observed` floor — it raises the proposal and waits for a human, instead of auto-suppressing on a
  vendor's unverifiable word. NVD is Observed, so the live path is unchanged.
  An **absent** class still reads as Observed (the value this code stated unconditionally before), so
  replaying pre-change bus rows behaves identically — deliberately not fail-closed, because failing
  closed here would convert a wire-compatibility gap into a behaviour regression.
  Guarded by `TestSupersedeFaultline_CarriesTheReportingSourcesTrustClass` (Observed + fail-closed
  Asserted), `TestConsumer_FaultlineSupersededCarriesTrustToTheProposal` (all three wire shapes), and
  `TestReactToEnrichment_WithdrawalFromAn{Asserted,Observed}SourceIs…` — the Asserted one verified to
  FAIL against the previous stated-Observed code.

- [x] **TRUST-6 — `business_invalid` discards *which* Grounding Verification check failed.**
  ✅ **CLOSED 2026-08-07.** `app.Outcome` gained a `Detail` field carrying the check's own message, set on
  **both** collapsing branches: `ReasonBusinessInvalid` (from `verr`) and `ReasonSchemaInvalid` (a new
  `lastSchemaErr` kept across the retry loop, so an exhausted budget can say *what* was malformed instead of
  only that something was). Redacted through the same path as the prompt, since the messages quote model
  output verbatim. Surfaced as a `detail` log field, omitted on a clean run. **Deliberately NOT in the HTTP
  response:** the 204 stays opaque, because "AI disabled", "AI unreachable" and "AI declined" are one
  outcome by design and leaking which occurred would put the Gateway's operational state into a business
  API that treats AI as optional. **Found while testing:** only **two** of the four `ValidateBusiness`
  checks are reachable — the per-capability output schema bounds `confidence` and constrains
  `recommended_stance`, so those two surface as `schema_invalid` first. They stay in the validator as
  defence-in-depth (the schema is configuration; the invariants are not), and the test records why.
  Original report follows.
  _(Surfaced during the `phase3-trust-model` VM verification run, 2026-08-06.)_
  `domain.Validator.ValidateBusiness` returns a fully-formed error naming the failure — wrong `finding_id`
  echo, confidence outside `[0,1]`, disallowed stance, or ungrounded evidence ref — but
  `app.Gateway` maps every one of them to the single constant `ReasonBusinessInvalid` and drops `verr`
  (`gateway.go:294-297`). The outcome telemetry therefore records *that* the AI output was refused and never
  *why*. On a live VM this made a real 204 undiagnosable from logs: `recommend_position` reached
  `cyberpal20b:latest`, returned 1182 tokens in 40s, and was refused — with no way to tell a hallucinated
  UUID from a hallucinated evidence ref without re-running against different subjects to infer it.
  **Why it matters beyond convenience:** these four checks fail for opposite reasons. A wrong `finding_id`
  is a *model-capability* problem (fix: smaller ids in the prompt, or a stricter response schema); an
  ungrounded ref is a *grounding* problem (fix: the projection is too thin); a disallowed stance is a
  *prompt/capability-contract* problem. Collapsing them hides which lever to pull, and G-AI-2 ("can't
  determine is an improvement signal") depends on exactly this signal being legible.
  **Fix:** carry the validator's error into the outcome as a `detail` field alongside `Reason` — telemetry
  only, never the API response (the 204 must stay opaque, see the advisory-AI invariant). Redact before
  emitting, per R1. **Where it plugs in:** `internal/intelligence/app/gateway.go` (`Outcome`),
  `internal/intelligence/domain/validate.go` (already produces the text). **Dep:** none.
  **Scope:** LOW-MEDIUM — small change, disproportionate diagnostic value.

- [x] **TRUST-7 — No auto-accept policy is wired in any composition root, so the constitutional bar is
  end-to-end unobservable.** ✅ **CLOSED 2026-08-06.** The missing piece was a decision, so the decision was
  written first: **EDR-GOVERNANCE-01 D15** (+ GOV-15), which settles that Themis ships **exactly one**
  auto-accept rule, `auto-not-affected-observed` — open **and** `ActorSystem`-raised **and** stance
  `not_affected` **and** evidence class `observed`. Implemented as
  `domain.AutoAcceptObservedNotAffectedPolicy()`, wired in `cmd/governance` behind
  `THEMIS_GOVERNANCE_AUTOACCEPT` (`observed_not_affected` default | `off`), and **logged either way** —
  the silent-empty-policy state is exactly what made the bar unobservable, so `off` now announces itself.
  **The substance is the `observed` floor, which is stricter than T4 requires.** T4 bars only `Inferred`,
  which would have left `Asserted` — a vendor's word — auto-suppressing Findings, contradicting EDR-VEX-01's
  "Gathering Is Not Knowing". The floor lives on `PolicyRule` itself (`RequiringEvidence`), so a rule that
  omits one is permissive-by-accident rather than strict-by-accident: the failure mode that is loud in
  review instead of invisible at runtime. The comparison reuses `value.MaxTrust` rather than exporting a
  rank — `MaxTrust(actual, required) == required` is exactly "at least as strong as", and an unset class
  folds to `Inferred` so it clears no floor. Tests cover all seven shapes, the case that carries the
  decision being an `Asserted` vendor `not_affected` that **passes** the constitutional bar and is still
  refused. Original report follows. _(Surfaced during the `phase3-trust-model` VM verification run, 2026-08-06.)_
  `cmd/governance/main.go` calls `app.Wire(...)` with **no `policies...`**, so `FindingService.policies` is
  empty on every deployed node. Consequences: stage 2 of `raiseAndMaybeAutoAccept` never fires, so nothing is
  ever auto-accepted; and the T4 constitutional bar in stage 1 — the headline decision of EDR-TRUST-01 —
  produces an outcome **indistinguishable** from "no policy matched" (both leave the proposal open). The bar
  is proven by unit tests and cannot be demonstrated on a running system.
  **Why open rather than a defect:** which stances a policy may auto-accept, and under whose authority, is a
  Governance-owned business decision that no EDR has taken yet — shipping a default would be inventing
  enterprise policy in a composition root. `PolicyRule` already restricts auto-accept to open,
  system-raised proposals (the authority axis, T12), so the mechanism is ready; only the configuration is
  absent. **Fix:** decide the default policy set (candidate: auto-accept `system`-raised `not_affected`
  resting on non-Inferred evidence, matching the EDR-VEX-01 Phase 2 suppression overlay), express it as R2
  self-documented config rather than a hardcoded literal, and wire it in `cmd/governance`.
  **Where it plugs in:** `cmd/governance/main.go` + `deploy/node.env.example`.
  **Dep:** needs a policy decision before code. **Scope:** MEDIUM — blocks demonstrating T4/T6 on a
  live system and leaves the VEX auto-suppression path dormant.

- [x] **TRUST-8 — The AI rationale a human reads is the least-verified field in the proposal.**
  ✅ **CLOSED 2026-08-07** via candidate **(b)**, the deterministic option — chosen over prompt-engineering
  because it is verifiable rather than hopeful, and cannot itself hallucinate.
  `domain.UngroundedMentions(text, ac)` scans free text for identifier-shaped tokens (UUID / CVE id / PURL)
  that the authoritative grounding does not contain, deduped, sorted for stable telemetry, and capped at 5.
  It flags **false precision, not bad writing**: prose, version numbers and package names never trip it.
  Carried as `Proposal.RationaleWarnings` → `rationale_warnings` on the v1 API (additive, omitted when
  empty) → the Governance seam → **embedded in the recorded proposal rationale** as an `UNVERIFIED MENTIONS`
  caveat. Embedded rather than stored beside it on purpose: the rationale is what the deciding human reads,
  so a caveat kept anywhere else is one a reviewer can miss, and it is preserved verbatim in the immutable
  Position inputs if the proposal is ever accepted. The original narrative is never edited — annotating
  preserves the audit trail that model output *is*.
  **It warns, never blocks.** The structured evidence already passed Grounding Verification, so the proposal
  is well-formed; prose is not verifiable and refusing on it would reject correct recommendations for style.
  An empty result does **not** certify the narrative — it only means no ids were invented, and that
  asymmetry is stated in the code.
  **Found by its own test:** `FindingAssessment.Grounds` did not accept `Finding.ReleaseID`, though the
  projection carries it and hands it to the model — so Grounding Verification would have **refused an
  evidence ref naming the very release the Finding is scoped to**, and the scan reported a correctly-cited
  release as invented. Fixed. Original report follows.
  _(Observed on a live model during the `phase3-trust-model` VM verification run, 2026-08-06.)_
  T8 Grounding Verification checks the **structured** `evidence[].ref` array by set membership against the
  `AssembledContext` (`ac.Grounds(ev.Ref)`), and Governance's Business Verification checks the same refs with
  `f.Vouches(ref)`. Neither examines the free-text `reasoning` field — correctly, since prose cannot be
  set-membership-checked. **Observed instance:** `cyberpal20b:latest` produced a valid proposal for
  `CVE-2026-41842` on finding `3c4c08b3…` whose two evidence refs both correctly cited faultline
  `a38d9c32…` and passed every stage — while its `reasoning` stated the component was "included in the
  release ee006ff7-f278-496e-8b31-ff0aba181db3". The Finding's actual release is `007de00e…`; `ee006ff7…` is
  an unrelated release from a prior day that the model was never given. **Why it matters:** the rationale is
  what a human reads when exercising the T4 decision the constitution reserves for them, so the most
  persuasive part of the output carries the weakest guarantee, and nothing distinguishes it from the
  verified refs at the point of decision. **This is not a trust-model defect** — the proposal is `Inferred`,
  barred from auto-acceptance, and a human decided; the safety net held. It is a *presentation* gap.
  **Candidate fixes (not yet chosen):** (a) render `evidence[].ref` as the primary UI/report artifact and the
  narrative as clearly-secondary; (b) post-hoc scan the rationale for identifier-shaped tokens
  (UUIDs, CVE ids, PURLs) not present in the grounding set and attach a warning to the proposal —
  cheap, deterministic, and catches exactly this class; (c) prompt the model to reference only ids it cites
  in `evidence[]`. Option (b) is preferred: it is verifiable rather than hopeful. **Where it plugs in:**
  `internal/intelligence/domain/validate.go` (a rationale-scan alongside `ValidateBusiness`) +
  the Communication serializers that render a rationale. **Dep:** none. **Scope:** MEDIUM — no correctness
  impact today, direct impact on human decision quality.

- [x] **TRUST-9 — The version-range verdict (T5) fires on exactly one transition — "no usable range at
  correlation, usable range later" — and nothing demonstrates it end-to-end.** _(Established during the
  `phase3-trust-model` VM verification run, 2026-08-06.)_ Two independent gates evaluate the same predicate
  at different times, and the first one starves the second:
  1. `knowledge/app/correlate.go:143` — `ApplyCorrelation` **skips `RecordMatch`** when
     `affected.Applicability(version) == RangeOutOfRange`, so no Match, and therefore **no Finding**, is
     ever created for a provably out-of-range component.
  2. `governance/app/service.go` — `reactToVersionRange` raises its system `not_affected` proposal only when
     `domain.ProvablyOutOfRange(f.Components(), sig.AffectedRanges)` holds for **every** matched component
     of an existing Finding.
  Since (1) guarantees each Finding's components were *not* provably out of range at correlation time, (2)
  can only become true via one specific transition. `value.AffectedRange.Applicability` returns
  `RangeUndecidable` when `hasUsableConstraint()` is false, and correlation skips **only** on
  `RangeOutOfRange` — so a card with no usable range still produces a Match and a Finding. When a usable
  range arrives later and excludes the component, the verdict flips `Undecidable → OutOfRange` and the
  proposal is raised. That is precisely the case `ProvablyOutOfRange`'s own doc comment names: "a Finding
  created BEFORE the range was known, which correlation's own gate (which only runs at match time) will
  never revisit."
  **What cannot trigger it — and this is the part that is easy to get wrong:** a range *narrowing*.
  `Reconcile` builds `AffectedRanges` as the **sorted union** across contributing sources, and
  `AffectedRange.Matches` is satisfied by any group. A union only ever widens, so once a usable range
  admitted a component, no later evidence can exclude it. Writing the e2e test around "a higher-precedence
  feed refines an over-broad range" would therefore test a transition the reconciliation model makes
  impossible. **Confirmed on the VM:** across 237
  faultlines, 196 Findings, and successful OSV + EPSS/KEV + NVD enrichment,
  `select count(*) from finding_proposals where proposal_id like 'range:%'` returned **0**. Every system
  `not_affected` came from `vex-applicability` instead.
  **Why this is not simply a defect:** the two gates are complementary by design — Knowledge's is
  *pre-Finding noise suppression*, Governance's is *post-Finding governed retraction* that must travel the
  proposal road rather than silently deleting a Finding a human may already have decided on. Both are
  correct. **What is genuinely open:** (a) there is **no test or demo path** that exercises the Governance
  gate end-to-end, so a regression there would be silent — the unit tests cover `ProvablyOutOfRange` but
  nothing covers the wave that triggers it; (b) it is unverified how often ranges actually narrow in
  practice, so the path's real-world reachability is unmeasured; (c) if narrowing is rare, T5's
  "Deterministic Inference precedes AI" claim rests on a path that seldom runs.
  **Fix:** add an integration/e2e scenario that correlates a Finding while its card carries **no usable
  affected range** (so correlation's gate defers on `RangeUndecidable`), then folds a proposal that supplies
  a usable range excluding the installed version, and asserts a `range:` proposal appears carrying the range
  group's trust class. Land it in `tests/pipeline` (it needs two waves, so it is not a unit test). Then
  instrument how many `range:` proposals real deployments raise — on a deployment where discovery always
  arrives with ranges attached (OSV), the answer may legitimately be zero.
  **Where it plugs in:** `tests/pipeline/`, `internal/governance/app/service.go` (telemetry counter).
  **Dep:** none. **Scope:** MEDIUM — the code is believed correct, the assurance is missing.
  **✅ CORRECTED + PARTLY COVERED 2026-08-07.** The "nothing covers it" claim was **wrong**, and filing it
  without checking was the error: `internal/governance/app/service_trust_test.go` already had six
  `reactToVersionRange` tests (raises, AI-disabled, defers-when-in-range, idempotent, and two error paths).
  Added `service_shipped_policy_test.go`, which closes the part that genuinely was missing — every existing
  policy test built a **floor-less** `NewPolicyRule`, so nothing exercised the rule a real deployment runs.
  It drives `domain.AutoAcceptObservedNotAffectedPolicy()` (D15) through the two system paths side by side:
  the version-range verdict (Observed) auto-accepts to a Position whose **actor is the policy**, while a
  vendor `not_affected` (Asserted) — same stance, same system proposer — is refused and left open for a
  human. Same stance, same proposer, different evidence, opposite outcomes: the sharpest demonstration
  available that trust decides, not the producing component (T1/T2). Also asserts `affected` never
  auto-accepts. **What is still genuinely open:** the *production reachability* question — no deployment has
  yet produced a `range:` proposal, because correlation's own gate means a Finding exists only for a
  component that was in range at match time. The unit tests prove the code; they cannot prove the wave
  occurs in the field. Instrumenting how many `range:` proposals real deployments raise remains the open
  work, and the answer may legitimately be zero for OSV-only estates.

- [x] **NVD-WATCH-1 — The modified-since watch silently examines ~5% of its window and reports success.**
  ✅ **CLOSED 2026-08-07 — the walk it describes was DELETED, not repaired.** EDR-KNOWLEDGE-01 **D5a**
  replaced it with a per-CVE sweep over the carded set, which makes the relevance bound structural:
  only CVEs the enterprise holds are ever requested, so there is no window to truncate and nothing
  fetched to discard. The reporting half is closed too — `backfillLoop` logs on EVERY sweep
  including a zero fold, so "nothing left to enrich" and "the feed stopped working" no longer look
  alike. VM-verified: eight consecutive `folded: 0` sweeps after the estate caught up, and the count
  moves the moment real facts change.
  _(Found on a live VM during the `phase3-trust-model` verification run, 2026-08-06 — a pre-existing feed
  defect, unrelated to the trust model.)_ `NVDClient.ChangedSince` pages with `nvdPageSize = 2000` and
  `nvdMaxPages = 10`, so **one poll reads at most 20,000 records**. Measured against the live NVD API, a
  120-day window currently holds **356,223** modified CVEs — the watch therefore covers **5.6%** of it, takes
  whatever NVD happens to return first, and exits the loop with **no error, no warning, and no log line**
  (`for page := 0; page < nvdMaxPages; page++` simply ends). `watchLoop` then calls `recordFeed(health,
  "nvd", nil, …)`, so `GET /feeds` reports `status: healthy`, and because `watchLoop` logs only `if n > 0`,
  a truncated poll that folded nothing is **completely silent**.
  **Observed consequence:** with 237 carded CVEs and NVD + EPSS/KEV both enabled, the watch folded **0**
  cards across three successful polls (including a full 120-day window after a deliberate watermark reset).
  `CVE-2021-44228` is carded and was modified `2026-06-17` — inside the window — and was still never
  enriched. Every card's headline stayed `severity_source: osv`, so **no card in the deployment has
  authoritative NVD CVSS**, which is the entire purpose of the watch. This is very likely the real mechanism
  behind the older "A2 NVD returns 0" observation (2026-07-31), which was diagnosed as a discovery problem.
  **Worse, the watermark advances anyway:** `WatchService` reads `since` from `feed_health.last_success_at`,
  which is written on any non-error poll. So a truncated poll **advances the watermark past records it never
  read**, and those records are never revisited — the gap is permanent, not eventually-consistent.
  **Fix (in order):** (1) detect the cap — when the loop exits with `startIndex < resp.TotalResults`, that is
  a truncated poll; (2) **do not advance the watermark** on a truncated poll, or advance it only to the
  last-modified timestamp actually consumed, so the next poll resumes rather than skips; (3) log
  `discovered` alongside `folded` and surface truncation in feed health as a distinct state (`healthy` is a
  lie here); (4) reconsider the bound itself — 20,000 is not a meaningful fraction of a 120-day NVD window,
  so either raise it substantially, narrow the default window, or drive the watch from the carded CVE set
  (a per-CVE `cveId` fetch for the ~237 cards is bounded by the estate rather than by NVD's churn, which is
  what D5's relevance bound actually implies).
  Option (4)-by-carded-set is the strongest: it makes the cost proportional to the enterprise, not to the
  internet — and it is already filed independently as **"Knowledge — NVD by-CVE backfill (targeted
  enrichment)"** (§C, surfaced 2026-07-30), which proposed `FetchByCVEID` as an *addition* to the watch.
  This finding upgrades that item from a nice-to-have to the **primary** fix: the watch is not merely
  missing cards outside the window, it is missing 94% of the cards *inside* it.
  **Corrects a neighbouring item:** "(LOW) Feed-health records only *after* a full poll" (§C, 2026-07-31)
  states the first 120-day poll takes "~12 min". Measured 2026-08-06, a full-window poll completed in
  **under 60 seconds** — precisely *because* it truncates at 20,000 records. The slowness that item
  describes was never the real behaviour; the speed is the symptom.
  **Where it plugs in:** `internal/knowledge/adapters/feed/nvd_client.go` (`ChangedSince`),
  `internal/knowledge/app/watch.go` (watermark advance), `cmd/knowledge/main.go` (`watchLoop` logging).
  **Dep:** none. **Scope:** HIGH — the NVD watch is currently non-functional in any deployment whose CVEs
  are not in the first 20,000 records of the window, and it fails silently while reporting healthy.
  **⚠️ TWO CORRECTIONS TO THIS ENTRY, both found on the VM 2026-08-07 — read them before acting on it.**
  **(1) The watermark is `knowledge_watch_state.last_success`, NOT `feed_health.last_success_at`.** This
  entry and its commit message both named the wrong table. I grepped `LastSuccess`, saw feed-health code
  nearby, and did not follow the port to `Store.LastSuccess`. The load-bearing claim survives — a truncated
  poll DID advance the watermark past records it never read, and the fix (truncation → error →
  `SetLastSuccess` never called) works whichever table holds it — but the mechanism narrative pointed at the
  wrong one. It also invalidated a test I thought I had run: the 2026-08-06 `update feed_health …` reset
  never touched the watch, so "a full-window poll completed in under 60 seconds" was measuring a window of
  minutes, not 120 days. That inference is withdrawn.
  **(2) The slicing walk needed request PACING, which the fix omitted — and the bug it replaced was hiding
  the need.** Resetting the real watermark to 120 days and polling produced
  `context deadline exceeded … while reading body`: the walk issues a few hundred requests back to back,
  NVD throttles per rolling 30 seconds (5 unauthenticated, 50 with a key), and a throttled request
  eventually exceeds the client timeout and fails the whole poll. The OLD code was capped at
  `nvdMaxPages`, so it made at most 10 requests per poll — **the truncation that made it wrong was also,
  accidentally, keeping it inside the rate limit.** Fixed by deriving a minimum inter-request gap from the
  API key (700ms keyed, 6.5s unkeyed), applied only to the public endpoint so a mirror or a test server is
  unpaced. A 120-day first poll therefore takes roughly three minutes; subsequent polls are one slice.
  **(3) MEASURED 2026-08-07 — walking the window is not viable at all, and this settles the open
  strategy question below.** One NVD request for a 24-hour slice returned **5.2 MB in 83.6 seconds**; the
  next nine requests answered in ~1.2s each, so this is NVD's server-side generation time, not throttling
  and not our rate limiting. A 120-day cold start is therefore **~2.8 hours** of walking, and no timeout or
  **✅ DECIDED + IMPLEMENTED 2026-08-07 — EDR-KNOWLEDGE-01 D5a: NVD enrichment is per-CVE over the carded
  set.** The measurement settled the open strategy question: 3,207 records fetched to apply 18 (**0.56%**),
  at ~84s per day of window, making a 120-day cold start ~2.8 hours. `NVDClient.VulnsForCVE` fetches one
  CVE by id; `app.BackfillService` sweeps the cards still missing an NVD Proposal, oldest first, capped per
  run (`THEMIS_NVD_BACKFILL_LIMIT`, default 200). The relevance bound is now **structural** — only carded
  CVEs are ever requested, so nothing is fetched that could be discarded — and coverage strictly improves:
  a CVE whose last modification predates the window was unreachable by the walk at any budget.
  **The walk is deleted**, with `WatchService`, `RelevanceFilteredSource`, the `ChangedVulnSource` port and
  the watermark accessors. There is no watermark now, which is the structural point: the **queue is the
  state**, so there is nothing to advance past unread work — the failure mode this entry was about. It also
  aligns NVD with every other feed: OSV is queried by package, Red Hat and CSAF-VEX by CVE; NVD was the
  last window walker.

  pacing constant changes that — the cost is proportional to NVD's record volume. **The per-CVE strategy
  (option 4) is no longer merely preferable; it is the only viable design**, and needs the
  EDR-KNOWLEDGE-01 D5 note.
  **Interim, so the watch works at all:** the client timeout went 60s → 180s (one real page exceeds 60s on
  its own); a cold start reaches back **7 days** rather than 120; and one poll covers at most **3 days**,
  with `ChangedSince` now reporting the instant it actually covered so `WatchService` advances the
  watermark only that far. A long backlog therefore drains over successive polls **losslessly** — advancing
  to "now" after a partial walk would be the original NVD-WATCH-1 defect in a new costume.
  **✅ PARTIALLY FIXED 2026-08-06 — the silence and the skip are gone; the strategy question remains.**
  `NVDClient.ChangedSince` no longer requests the window whole. It **walks it in contiguous slices**
  (`nvdSliceWindow`, 24h), and a slice holding more than the page budget is **halved and retried** — the
  cursor does not advance, so nothing is skipped. Only when narrowing bottoms out at `nvdMinSlice` (1h) does
  it return the new `feed.ErrWindowTruncated` **with** the partial results. Because `WatchService.Poll`
  advances the watermark only on a nil error, an unreadable slice is now retried next poll instead of being
  stepped over permanently, and `recordFeed` degrades feed health — so the feed can no longer report
  `healthy` while blind. `watchLoop` also logs **every** successful poll including a zero fold, since
  suppressing the zero case is what made a 5%-coverage feed look like a quiet one.
  Two regression tests pin the properties that matter rather than the mechanism:
  `TestNVDClient_ChangedSince_WalksTheWindowInContiguousSlices` (starts at the watermark, reaches now, and
  **no gap** between consecutive slices) and
  `TestNVDClient_ChangedSince_OverfullSliceNarrowsThenErrorsNeverTruncates`.
  **What remains open (needs a decision, not code):** whether the watch should keep walking the window at
  all. Covering 120 days now means fetching on the order of 356k records to fold a few hundred — correct, but
  it reads the internet to learn about the estate. The alternative is fix (4): drive enrichment from the
  **carded CVE set** via per-CVE `cveId` fetches, making cost proportional to the enterprise, which is what
  D5's relevance bound actually implies. That is a change to how the feed works and is the same choice as
  the "NVD by-CVE backfill" item; it wants an EDR-KNOWLEDGE-01 D5 note before implementation. Also still
  open: logging `discovered` alongside `folded`, so "the feed returned nothing" and "nothing it returned was
  about us" stop being the same signal — the relevance filter drops records inside
  `RelevanceFilteredSource`, before `Poll` can count them.

- [x] **TRUST-10 — A correct evidence ref was refused because the model LABELLED it.**
  _(Found on the VM 2026-08-07, by TRUST-6's new `detail` field, minutes after deploying it.)_ A live
  `recommend_position` returned `business_invalid`, and the detail read
  `ungrounded evidence "faultline b1be6f86-2ecd-451f-9411-95f1f32fd501"`. That id **is** the Finding's
  faultline — the model cited the right reference and prefixed it with the word "faultline". Grounding
  Verification is exact set membership, so it refused on formatting.
  **Why this matters more than it looks:** a false refusal is not a safe failure. It inflates the AI seam's
  apparent failure rate, and it hides the *real* refusals — a hallucinated id and a correctly-labelled one
  produced the identical outcome, which is precisely the ambiguity TRUST-6 was filed to remove one level up.
  **Fix:** `value.IdentifierTokens` in the kernel extracts identifier-shaped tokens (UUID / CVE / PURL) from
  free text; `groundsRef` (Intelligence) and `vouchesRef` (Governance) try an exact match first and only
  then require **every extracted token** to clear the same exact check. Both sides changed together on
  purpose — had only the runtime been relaxed, the refusal would merely have MOVED to Business
  Verification and become harder to diagnose.
  **The tolerance is deliberately narrow, and substring matching was rejected:** `"CVE-2024-1000"` is a
  substring of `"CVE-2024-10000"`, so a grounded id would vouch for a different one. Whole anchored tokens
  plus exact membership keeps the guarantee — the model still has to name something it was given; it just
  stops being punished for saying so in a sentence. A ref carrying no identifier grounds nothing.
  Also de-duplicates the regexes TRUST-8's rationale scan had defined separately, so the two checks now
  agree by construction on what counts as an identifier.

- [x] **NVD-REFRESH-1 — The per-CVE sweep enriches a card once and never revisits it.**
  ✅ **FIXED 2026-08-07, together with KN-WITHDRAW-1 — they are the same mechanism.**
  `Store.CVEsMissingSource` became `CVEsNeedingRefresh(source, staleAfter, limit)`: never-enriched cards
  first, then any whose newest Proposal from that source is older than `THEMIS_NVD_STALE_AFTER` (default
  7 days). Superseded cards are excluded — the lifecycle is terminal there, so re-fetching them would spend
  requests to learn nothing and keep a retired card in rotation forever. Cost and cap are unchanged; only
  the ordering is. Original report follows.
  _(Surfaced verifying D5a on the VM, 2026-08-07 — a limitation of the change made that day, recorded the
  same day.)_ `Store.CVEsMissingSource` selects cards with **no** Proposal from the source, so once a card
  carries an NVD Proposal it is never fetched again. First enrichment is now complete and fast (236 of 239
  cards, 2m45s); **updates are not covered at all**.
  **This is a real trade, not an oversight to hide.** The modified-since walk it replaced was *designed* to
  catch changes — badly, seeing ~5% of its window, but it was the mechanism. The sweep covers
  first-enrichment completely and change-detection not at all. NVD data does change: scores get revised,
  severities corrected, and CVEs **rejected** (see KN-WITHDRAW-1, with a live instance).
  **Fix:** sweep by **staleness** rather than by absence — order by "never enriched first, then
  oldest-enriched", and include a card whose newest Proposal from that source is older than a configurable
  interval. `faultline_proposals.observed_at` already carries what is needed, so it is a query change plus
  one knob, not new state. Cost stays bounded and estate-proportional: the same cap per sweep, just a
  different ordering. It also makes withdrawal detection reachable for every card rather than only for
  never-enriched ones.
  **Where it plugs in:** `internal/knowledge/adapters/store/store.go` (`CVEsMissingSource` becomes
  `CVEsNeedingRefresh`), `internal/knowledge/app/backfill.go`, one env knob.
  **Dep:** none. **Scope:** MEDIUM — first enrichment works today, so this is about staying correct over
  time rather than getting correct now.

- [x] **DASH-1 — There is no way to reach a release's posture without already knowing its UUID.**
  ✅ **CLOSED 2026-08-07.** Registry gains `GET /products[?name=]`, `GET /products/{id}/projects[?name=]`
  and `GET /projects/{id}/releases[?version=]` — the product → project → release traversal a human
  actually has. Lookups are EXACT, not prefix: the caller knows the product they mean, and a fuzzy
  match returns a set they then have to disambiguate, which is the problem this removes rather than
  a smaller version of it.
  **A missing parent is a 404, not an empty 200.** "This product has no projects" and "there is no
  such product" are different answers, and collapsing them sends a caller hunting for a typo that is
  not there. `GET /releases?project=` was fixed to match — it used to return an empty list for a
  project that does not exist.
  _(Surfaced answering "how do I get a release dashboard?", 2026-08-07.)_ Governance's
  `GET /releases/{id}/posture` is a good rollup and is sorted-by-`residual_priority` away from being a
  triage dashboard. What is missing is everything *before* it: Registry exposes only `POST /products`,
  `POST /projects`, `POST /releases` and `GET /releases/{id}` — **no list, no lookup by name, no
  product→projects→releases traversal**. So an operator who knows "product p1, release 20.1.0" cannot get
  to the posture at all without querying Postgres directly, which is exactly the coupling the read APIs
  exist to avoid. Every runbook in the repo works around it by capturing the id `gf-upload-sbom.sh` prints.
  **Fix:** read endpoints on Registry — `GET /products`, `GET /products/{id}/projects`,
  `GET /projects/{id}/releases`, and lookup-by-name query params. Spec-first, so the handlers are
  generated. **Where it plugs in:** `api/registry.openapi.yaml` + `internal/registry/adapters/http`.
  **Dep:** none. **Scope:** MEDIUM — small surface, and it is the difference between an API a human can
  navigate and one only a script that just created the objects can use.

- [x] **DASH-2 — Posture exists per release only; there is no product or project rollup.**
  ✅ **THE ENTRY-ROW HALF CLOSED 2026-08-07.** `PostureEntry` now carries `band` (Knowledge's
  exploitability band), `components` (with the source package) and `fixes` (the per-component
  selection), all materialized at enrichment like `base_score` before them.
  **Measured effect:** rendering one posture table cost **~460 API calls** — one Knowledge read per
  Faultline for the band, one Governance assessment per Finding for the component. It is now ONE
  read plus one Knowledge call per displayed row for KEV/EPSS. A rollup whose cost is linear in its
  own length cannot serve a dashboard.
  **Still open:** the product/project ROLLUP itself. DASH-1 now makes the traversal possible, so a
  caller can enumerate releases and merge client-side; a server-side rollup is a separate endpoint.
  _(Same conversation.)_ "Show me everything critical across product `p1`" has no answer: `posture` is
  keyed by a single release id, so a caller must enumerate releases (which DASH-1 makes impossible over
  the API) and merge client-side. The estate graph for the *blast* direction already exists (C1:
  Product→Microservice→Deployment→Customer), so the model supports the traversal — the read surface does
  not.
  **Also missing from the entry rows themselves:** `PostureEntry` carries `base_score` but **no severity
  band**, so "which are critical?" needs one Knowledge call per faultline. Knowledge already computes
  `view.priority` (critical | high+ | high | elevated | informational) and it is exploitability-aware
  rather than raw CVSS — carrying it onto the posture entry (additively, as `residual_priority` was)
  would make the rollup self-sufficient.

- [x] **DASH-3 — "What do I upgrade this to?" cannot be answered from the Governance read surface.**
  ✅ **CLOSED 2026-08-07 by AI-GROUND-1.** `component.source` now rides end-to-end (event → store →
  API), and `GET /findings/{id}/assessment` returns `fixes` (package-attributed) +
  `unattributed_fixes`. `GET /releases/{id}/posture` carries components with `source` too, so the
  join no longer has to be re-implemented per caller. Verified on the VM: 6 attributed fixes
  returned where the flat union previously returned 94.
  _(Measured on the VM 2026-08-07, after KN-FIX-1 landed.)_ A Finding's components carry only the PURL,
  which holds the **binary** package name (`pkg:rpm/rocky/python3-pyyaml@…`). Fix versions on the
  Faultline are keyed by the **source** package name (`PyYAML`), because that is what distro
  vulnerability feeds publish. The two are not derivable from each other — `python3-pyyaml → PyYAML`
  and `python3-ply → python-ply` follow no shared rule. Only Evidence's inventory holds the mapping
  (`component.source`).
  Consequence: every client that wants to show a fix must fetch the release's evidence documents, pull
  each inventory, and build a purl→source map before it can call `FixesFor`. `scripts/release-posture.sh`
  now does exactly that (measured: without it, 16 of the top 20 rows read "N unattributed" for cards
  that held the right answer). A GUI would have to re-implement the same join.
  **Fix:** either carry `source` onto the Governance Finding component (it is already on the Knowledge
  `FaultlineMatched` event's inventory view, so no new truth — but it is a domain + event + store +
  API change), or expose the resolved fix directly on the finding assessment. The second is smaller and
  answers the question the caller actually has.
  **Dep:** none — KN-FIX-1 is the enabler and has landed. **Scope:** MEDIUM.

- [x] **KN-FIX-3 — fix attribution is ecosystem- and stream-blind, and version normalization is
  inconsistent.** ✅ **CLOSED 2026-08-13 (design: EDR-VEX-01 D8).** `FixedVersion` gained the
  canonical `Ecosystem` (`value.CanonicalEcosystem` — feeds state it: redhat→rpm, alpine→apk,
  OSV per record); a known ecosystem filters, an unknown one never does (fail-open, the
  ClaimUnknown→carrier direction). ONE rpm normalization path: reconciliation runs every
  rpm-class fix through `value.RPMEVR` before folding, so the Red Hat and OSV spellings collapse
  — and because the view is recomputed from all Proposals on every fold, this heals persisted
  cards. The append-only history heals via decode-time SOURCE stamping in the store codec
  (redhat/alpine are single-ecosystem — provenance is evidence; osv/nvd deliberately not
  stamped). Governance's `selectFixesFor` gained the same ecosystem check plus rpm EL-stream
  display scoping (`RPMReleaseMajor`, fail-open) — excluded fixes join `UnattributedFixes`, so
  "held but not yours" stays distinct from "no fix published". The fixed-VERDICT
  (`RPMFixedByStream`) was never at risk and is untouched. The measured perl drawer is the
  regression test at both layers (`TestReconcile_OneNEVRANormalizationAndEcosystemScoping`,
  `TestGetFindingAssessment_ExcludesWrongEcosystemAndWrongStreamFixes`). GUI-2b is now unblocked.
  _Original filing (measured on the VM 2026-08-12):_ — the first live estate carrying
  BOTH ecosystems' bounds on shared cards (the Alpine secdb feed, EDR-VEX-01 D7, landed 78
  proposals via shared CVEs). One Rocky EL8 finding's drawer (CVE-2020-10543, component `perl`)
  then attributed **four** fixes to the one package, three of them wrong for it:
  `4:5.26.3-419.el8` (correct EL8 NEVRA) · **`5.30.3-r0` (an Alpine apk version on an rpm
  component — the cross-ecosystem leak)** · `perl-4:5.16.3-299.el7_9` (an EL7 fix on an EL8
  finding) · `perl-4:5.26.3-419.el8` (the SAME EL8 fix again, name-prefixed — two code paths
  normalize NEVRA versions differently, so one fix renders twice).
  **Root cause:** `FixesFor(package)` keys on the bare package name; `domain.FixedVersion`
  carries no ecosystem and no stream, and nothing dedups across normalization variants.
  **Why it matters beyond the drawer:** the same per-component selection populates
  `FaultlineView.FixedVersions` — the AI grounding — so an apk version can ride into a Rocky
  recommendation or plan as "the published fix": the AI-GROUND-1 failure class returning through
  a new door.
  **Fix shape (a domain-model change — design before code):** `FixedVersion` gains the source
  ecosystem (the feed knows it: redhat=rpm, alpine=apk, NVD/OSV per record); `FixesFor` filters
  by the asking component's ecosystem; NEVRA versions normalize through ONE path (name always
  stripped); stream-scoping for display can reuse `RPMReleaseMajor`. Store codec + event schema
  are additive-optional on v1.
  **Interim operational note:** on an estate with no Alpine SBOMs the Alpine feed currently adds
  only mis-attributable bounds — `THEMIS_ALPINE_ENABLED=0` is the honest setting there until
  this lands or Alpine evidence exists. **Dep:** none. **Scope:** MEDIUM.

- [x] **AI-TIMEOUT-1 — `THEMIS_LLM_TIMEOUT` was inert above 60s, so every slow model reported
  `provider_error`.** _(**Measured** on the VM 2026-08-07; **fixed** the same session.)_
  Three `recommend_position` calls aborted at **59.995s / 59.991s / 59.989s** with
  `reason: "provider_error"` while the Intelligence process had `THEMIS_LLM_TIMEOUT=300s` set. An
  earlier call the same day had *succeeded* in 48.9s, so the model worked — it had simply grown past
  60s.
  **Cause:** two independent deadlines on one invocation. `cmd/intelligence/main.go` applied
  `THEMIS_LLM_TIMEOUT` to the provider **HTTP client**, but `wiring.Wire` built `GatewayConfig`
  **without** `ProviderTimeout`, so the Gateway fell back to the hard-coded `defaultProviderTimeout
  = 60s`. The shorter deadline always wins, so the documented knob could only ever be *lowered*.
  CLAUDE.md's stated remedy ("raise it for a slower/larger local model") therefore did nothing.
  **Fix:** `wiring.Config` gains `ProviderTimeout`, threaded from the same `cfg.llmTimeout` that
  builds the HTTP client. Guarded by `TestWireHonoursTheConfiguredProviderTimeout` — verified to FAIL
  (2.00s elapsed vs a 150ms configured deadline) with the field unwired.
  **Surfaced by:** the `--ai` path of `scripts/release-posture.sh` returning 204 for every Finding.
  **INSUFFICIENT — a THIRD deadline was found on re-test (same session).** With both the HTTP client
  and the Gateway deadline at 300s, calls STILL died at 59.994s / 59.992s. `cmd/governance/main.go`
  built the Intelligence client with a **hard-coded `60 * time.Second` and no env var at all**. When
  it fires, Governance cancels the request, the Gateway sees its context cancelled mid-provider-call,
  and logs `provider_error` — so the Intelligence log line was Intelligence *observing Governance
  hang up*, not an Intelligence fault. Added `THEMIS_INTELLIGENCE_TIMEOUT` (default 60s, unchanged
  behaviour) and documented in `deploy/node.env.example` that **three** deadlines govern one
  recommendation and the shortest decides — raising one alone changes nothing.
  **Left open (see AI-204-1):** the 204 collapses *disabled*, *unreachable* and *declined* into one
  status, which is why this looked like the AI declining rather than a timeout.

- [x] **AI-GROUND-1 — the AI is grounded on the cross-package fix union KN-FIX-1 removed from the
  display, and reasons from another package's version.** ✅ **CLOSED 2026-08-07.** _(**Measured** on the VM 2026-08-07 — a real
  `recommend_position` on `CVE-2007-4559` / `python3-ply 3.9-9.el8`.)_
  The model returned `affected` at **confidence 0.99** with this reasoning: *"The fixed versions for
  this vulnerability are `0:0.1.7-16.module+el8.9.0+1418+f0d66789` and `0:0.10.1-2.module+…`… Since
  the component version (3.9-9.el8) falls within the affected range (<`0:0.1.7-16…`), it is confirmed
  to be vulnerable."* Neither version belongs to `python-ply`. They come from the **flat
  `fixed_versions` union** across every package the CVE touches — precisely the hazard KN-FIX-1
  fixed for the posture view and did **not** fix here.
  **Cause:** `readapi`'s assessment DTO carries `fixed_versions []string` and has no `fixes` field, so
  Governance's `FindingAssessment` projection — the Gateway's ONLY business read (T10) — ships the
  union. The attributed data exists on the card and never reaches the model.
  **Second consequence, same root: prompt bloat.** The assessment measured **9,788 bytes** carrying
  **95 affected ranges + 94 fix versions**, nearly all irrelevant to this component. Inference for one
  Finding went from **48.9s → ~100s** the same day, which is what pushed it past the 60s ceiling in
  AI-TIMEOUT-1. Improving the knowledge base **degraded** the AI seam, because the projection hands
  the Knowledge view over wholesale and nothing makes card size visible as an Intelligence cost.
  **Fix:** carry `fixes` (package-attributed) into the projection and **select** only the entries
  matching the Finding's component before rendering — 94 entries become ~3. That is EDR-TRUST-01 **T9
  (Selection)** applied to grounding: choosing what evidence to put in front of the model is a design
  decision, and "pass everything we hold" is a default that stops working as the data improves.
  It fixes the correctness bug and the latency together.
  **Note the constitutional layer held:** the output was recorded as `evidence=inferred`, barred from
  auto-accept by T4, and TRUST-8 flagged `[UNVERIFIED MENTIONS]` for a release UUID the model invented.
  A wrong answer stayed advisory — but a human reading a 0.99-confidence rationale citing a real-looking
  version string is being actively misled. **Dep:** KN-FIX-1 (landed). **Scope:** MEDIUM. **P1** — this
  is the AI seam producing confidently wrong security advice.
  **✅ FIX (2026-08-07):** `source` now rides end-to-end — `knowledge.component_matched.v1` carries it
  (additive/omitempty; it was already on the inventory component and was being dropped at the event
  boundary), Governance persists it (`000006_component_source`), and `GetFindingAssessment` **selects**
  the card's fixes down to the ones published for the Finding's own components before the projection
  leaves Governance. Matching runs over `MatchedComponent.FixKeys()` — source package, then
  `namespace:name` (Maven's groupId:artifactId), then bare name — because one component has several
  names across naming authorities.
  **Honest-absence contract:** when nothing matches, the fix list is left EMPTY and
  `unattributed_fixes` reports the count. The prompt states it explicitly ("the record lists N fix
  version(s), but for OTHER packages … do NOT compare this component's version against them"), so an
  empty list cannot be read as "no fix exists" and the model is steered to `insufficient` rather than
  to a confident wrong answer. Saying less beats saying something wrong when the output is a security
  decision.
  Guarded by `TestGetFindingAssessment_{SelectsOnlyThisComponentsFixes,MatchesMavenByNamespace,
  ReportsRatherThanGuessesWhenNothingMatches}` + `TestMatchedComponentFixKeys` — all verified to FAIL
  against the pass-the-union behaviour, reproducing the VM defect in the failure message.
  **Also closes DASH-3** (the resolved fix is now on the Governance read surface: `fixes` +
  `unattributed_fixes` on the assessment), and cuts the prompt from 94 fix versions to the handful
  that apply, which is the latency half of AI-TIMEOUT-1.
  **✅ VM-VERIFIED 2026-08-07** on the same Finding that produced the defect. The assessment now
  returns **6** fix versions — 3 attributed to `python-ply`, 3 to `PyYAML`, the two source packages
  of this Finding's `python3-ply` + `python3-pyyaml` components — with **177 withheld** as
  `unattributed_fixes`. 6 + 177 = 183, exactly the card's attributed total measured independently,
  so the selection drops nothing and invents nothing. The re-run recommendation cites
  `0:3.11-10.module+el8…` and `0:5.4.1-1.module+el8…` instead of Cython's `0:0.1.7-16`: same
  `affected` verdict, now reached from the right evidence rather than by coincidence.
  **Still open, unrelated to this fix:** TRUST-8 flagged `[UNVERIFIED MENTIONS]` on both runs — this
  model reliably fabricates a UUID-shaped token when narrating, even with the real release id in the
  prompt. The guardrail catches it every time; the observation belongs to G-AI-2 (narrative quality),
  and it argues that a UI must render the stance and cited versions as DATA and the reasoning as
  commentary — never let an operator copy an identifier out of the prose.
  Note the division of labour: TRUST-8 could **not** have caught the original defect, because the
  versions cited were real strings present in the grounding — just from other packages. Grounding
  verification asks "were you given this identifier", not "does it mean what you think". Only the
  selection fix could close that gap; guardrail and data quality are complementary.

- [x] **PLAN-1 — a merged plan step can list 33 packages inline, and the step becomes unreadable.**
  ✅ **CLOSED 2026-08-07.** The prompt renders the first three package names plus `+N more`, and the
  step states how many packages it really covers. The collapse was right; only the rendering needed
  bounding — the same lesson as the FIX column.
  _(**Measured** on the VM 2026-08-07, first working `plan_remediation@v1` run, step 8.)_
  The sibling merge (KN-MODULE-1 / same-CVE-set collapse) worked — arguably too well. One step read:
  `upgrade perl-Carp, perl-Data-Dumper, perl-Digest, … perl-threads-shared – closes 165 findings`,
  wrapping over five terminal lines with 33 package names. The COLLAPSE is right (it is one
  `dnf module update`); the RENDERING is not. It is also the largest step in the plan by a factor of
  two and the hardest to read, which is the wrong way round.
  **Fix:** cap the rendered list (`perl-Carp, perl-Data-Dumper, perl-Digest +30 more`) in the prompt
  template AND in the CLI, and say what the step actually is — "one perl module-stream update".
  The data is fine; only the presentation needs bounding, exactly as the FIX column did.
  **Dep:** none. **Scope:** SMALL.

- [x] **PLAN-2 — plan ordering is triage-ordering, and a remediation plan may want impact-ordering.**
  ✅ **DECIDED 2026-08-07: order by RISK REMOVED** — the SUM of residual priorities an action
  closes — with the single worst item, findings-closed and package name as tiebreaks.
  Neither obvious answer was right. `TopPriority` is triage order ("what is most dangerous?") and
  put a step closing 6 findings above one closing 165; count alone ignores severity and promotes a
  pile of trivia. The sum answers what a PLAN is actually asked — "what does this buy me?" — by
  weighting each finding by how much of a problem it still is, and it degenerates to triage order
  when every action closes exactly one finding. Merging now happens BEFORE ordering, since a merged
  step's risk is the sum of its members'.
  _(**Measured** on the same run; **design question**, not a defect.)_ `PlanActions` sorts by
  `TopPriority` desc, then by findings-closed. The result: step 8 closes **165** findings, step 14
  (`openssh`) closes **40**, while step 3 (`samba`) closes **6** and sits near the top. Every number
  is correct and the order follows the stated rule — but for someone SCHEDULING work, "one update
  closes 165" is a stronger argument than "this one is 2 points more severe".
  Triage order (what is most dangerous?) and plan order (what buys the most?) are genuinely
  different questions, and `residual_priority` answers the first. Options: (a) leave it and document
  that a plan inherits triage order; (b) sort the plan by an impact score such as
  `TopPriority × log(findings)`; (c) offer both and let the caller pick. **Do not** change it
  silently — the ordering is currently reproducible and explainable, which is worth more than being
  marginally better ordered.
  **Dep:** none. **Scope:** SMALL for (b); the DECISION is the work, and it belongs in an EDR.

- [x] **PLAN-3 — the plan says what to upgrade but not what to upgrade TO.**
  ✅ **CLOSED 2026-08-07 together with DASH-2.** `knowledge.faultline_enriched.v1` now carries the
  package-attributed `Fixes`; Governance selects the ones matching each Finding's own components and
  stamps them (migration `000008`), and they ride the posture row. The selection logic is SHARED
  with the read-time projection (`selectFixesFor`), because two implementations of "which fix is
  mine?" would eventually disagree — and the disagreement would show up as a dashboard and a plan
  recommending different versions for the same component.
  _(Known and accepted at build time; recorded so it is not mistaken for an oversight.)_
  `PostureEntry` carries components but not their selected fix versions, so a step reads
  `upgrade PyYAML` rather than `upgrade PyYAML to 0:5.4.1-1.module+el8.10.0+1582`. The per-Finding
  assessment HAS the answer (AI-GROUND-1 selected it); the release-scoped projection does not.
  Deliberate: carrying it needs a new field on `knowledge.faultline_enriched.v1`, a Governance
  migration, and a stamping path — the same shape as `base_score` (C6/BUG-3). Until then the exact
  version is one drill-down away.
  **Fix:** stamp the selected fixes onto the Finding at enrichment, exactly as `base_score` is, then
  surface them on `PostureEntry`. **Dep:** AI-GROUND-1 (landed). **Scope:** MEDIUM.

- [x] **🔴 RANGE-PARSE-1 (P1) — an UNPARSEABLE affected range read as "provably not affected", and
  the shipped policy auto-accepted it.** _(Found 2026-08-07 writing the TRUST-9 demonstration; fixed
  the same hour.)_
  `AffectedRange.hasUsableConstraint` accepted any non-empty token that was not the `none` sentinel,
  so a malformed range — `"garbage"`, `"affected"`, a stray prose fragment from a feed — counted as
  a usable constraint. `matchConstraint` then returned false for it (no grammar rule matched),
  `Matches` returned false, and `Applicability` read a failed match as **`RangeOutOfRange`**.
  **The full chain:** malformed range → `ProvablyOutOfRange` true → Governance raises a system
  `not_affected` proposal on `observed` evidence → the shipped **D15 `auto-not-affected-observed`
  policy AUTO-ACCEPTS it** → `residual_priority` drops to 0 → the Finding leaves the queue. A feed
  emitting one bad range would have silently suppressed a live vulnerability, with a governed
  Position recording it as decided.
  **What makes it the worst class:** every layer behaved as written. The range rule is documented as
  "certain in one direction only… a parse gap must never drop a real vulnerability", and
  `ProvablyOutOfRange` implements that correctly — it defers unless the verdict is `OutOfRange`. The
  defect was one layer below, in what COUNTS as a verdict.
  **Fix:** `parsableConstraint` mirrors `matchConstraint`'s cases, so the two agree on what the
  grammar accepts — a token one accepts and the other rejects is precisely how a parse gap becomes a
  verdict. A bare token must additionally LOOK like a version (starts with a digit, no whitespace);
  the cost of rejecting an odd-but-real version is a deferred verdict, the cost of accepting a
  non-version is a silent suppression.
  Guarded by `TestApplicability_UnparseableRangeIsUndecidable` (7 malformed shapes),
  `..._RealRangesStayDecidable` (the narrowing must not trade a silent suppression for a silent
  deferral) and `..._MixedGroupUsesTheParsableComparator`.
  **How it was found is the point:** by writing the test TRUST-9 asked for. The assertion was
  "an undecidable range must suppress nothing" — and it suppressed.

- [x] **PLAN-4 — `plan_remediation` has no real-model e2e; three live refusals were found by hand.**
  ✅ **CLOSED 2026-08-07 — and it was worse than filed.** The repository's ONLY real-model test
  (`llm_e2e_test.go`) had **not compiled since the T10 refactor** renamed the read seam
  (`readapi.NewFindingClient` → `NewAssessmentClient`). `make e2e-llm` was dead code, silently, for
  days — because no gate ever set `-tags=llm`, so nothing type-checked it.
  **Fix, in two parts:** (1) the test is rewritten against the current seam and now covers BOTH
  capabilities, with `plan_remediation` fixtured on a MERGED step whose heading renders as a package
  list — the exact citation form refused live. A 204 whose reason is `business_invalid` now FAILS
  the test: a declined recommendation is the seam working, but an ungrounded citation means our
  prompt and our gate disagree. (2) `make vet-tags` type-checks `integration`, `e2e`, `llm` and
  `postgres`, and is wired into `check` and `check-ci`, so no tagged file can rot unnoticed again.
  _(Surfaced 2026-08-07 building the capability.)_ Every test uses a fake provider, and all of them
  passed while the live capability was refused **three times running** — `PyYAML (rpm)`, then the
  bare heading, then `httpd, mod_http2`. Each was a disagreement between the PROMPT and the
  GROUNDING GATE, which have no compiler between them and cannot be reconciled by a fake that
  returns whatever the test author already believes.
  `make e2e-llm` exists for exactly this (`//go:build llm`, opt-in, skips when unreachable) and does
  not cover the release path. **Fix:** add a `plan_remediation` case to it that asserts the outcome
  is OK rather than `business_invalid` — a regression here is invisible to `make check-ci` by
  construction. **Dep:** none. **Scope:** SMALL. **Priority: this is the only class of defect in the
  AI seam that the normal gate cannot see.**

- [x] **AI-204-1 — a 204 from `/recommend` cannot be told apart from a correct refusal.** ✅ **CLOSED 2026-08-07.**
  **Fix:** the reason rides the 204 as `X-Themis-AI-Reason` (headers, not a body — 204 means no content, and a payload would be non-conforming; an older caller that ignores it behaves exactly as before). Intelligence sets its `Outcome.Reason`/`Detail`; Governance's client reads it and its own `/recommend` re-emits one of `disabled` · `unreachable` · `declined` · `business_verification_failed` · the Gateway's own reason. `release-posture.sh` now prints what to DO about each instead of one guess covering all three.
  _(Surfaced 2026-08-07 diagnosing AI-TIMEOUT-1.)_ `recommend` returns a bare 204 for at least three
  causes with opposite responses: AI disabled (config gap), provider unreachable/timed out (outage),
  and the model correctly declining for want of grounding (`insufficient` — the Δ2 fourth outcome,
  and the seam working as designed). The script's own message admits it: *"AI disabled, unreachable,
  or it declined"*. Diagnosing the timeout above required reading the Intelligence node's log.
  TRUST-6 already closed the producer half — `app.Outcome.Detail` carries the reason inside the
  Gateway (the log line shows `reason: "provider_error"`) — but Governance's `/recommend` discards it
  at the last hop. **Fix:** carry the reason outward, additively (a response body on the 204, or a
  distinct status for the config/outage cases). A correct refusal is the AI's most valuable
  behaviour and currently looks identical to an outage. **Dep:** none. **Scope:** SMALL.

- [x] **KN-FIX-2 — existing cards never gain package attribution; they heal only on re-upload.** ✅ **CLOSED 2026-08-07 (option a).**
  _(**Measured** on the VM 2026-08-07: `CVE-2021-44228`'s card reports `with_pkg: 0` of 80 fixes,
  while `CVE-2007-4559` — whose release was re-uploaded after KN-FIX-1 — reports 89.)_
  Only **OSV** and **Red Hat** attribute a fix to a package; **NVD** (CPE-keyed) and the scanner ACL
  genuinely cannot, and correctly record `unattributedFixes`. OSV is queried during **correlation**,
  which runs on **upload** — so a card whose releases are not re-uploaded keeps its pre-KN-FIX-1 flat
  list indefinitely, and its FIX column stays `N unattributed` forever. Meanwhile the per-CVE NVD
  backfill keeps appending *unattributed* fixes to it, so the ratio gets worse, not better.
  Consequence: on a real deployment the feature appears not to work for most of the estate, because
  most releases are uploaded once. Content-addressing makes it worse — a re-upload of identical bytes
  **dedups** and does not re-correlate, so "just upload it again" is not a workaround without changing
  the SBOM.
  **Options:** (a) a one-off re-attribution sweep that re-queries OSV per carded component and folds
  the attributed proposals (append-only, so it is additive and safe to re-run); (b) accept and document
  that attribution arrives with the next genuinely-new SBOM. **(a) is preferable** — it is the same
  shape as the existing `BackfillService` and needs no new concepts. **Dep:** KN-FIX-1 (landed).
  **Scope:** MEDIUM.
  **Fix (a):** `app.ReattributeService` + `THEMIS_REATTRIBUTE_INTERVAL` (default 6h), riding the
  same always-on OSV discovery fan-out correlation uses — one path to the feeds, not two. Migration
  `000005_match_component_detail` persists the full matched component (name/version/ecosystem/source)
  on `faultline_matches`, because a PURL alone cannot be re-queried: a feed lookup needs the
  ecosystem and, for distro packages, the source name. Rows predating it are SKIPPED rather than
  guessed at. The sweep folds only proposals for the CVE it asked about — folding everything a
  component query returns would turn re-attribution into an undeclared discovery pass. Bounded per
  run, per-card failures skipped, self-terminating (once everything is attributed it finds nothing
  and writes nothing), and idempotent for free now that the aggregate drops verbatim restatements.
  **⚠ CAVEAT, VM-observed 2026-08-07:** the first sweep reported `folded: 0`, correctly — every
  EXISTING `faultline_matches` row predates migration 000005 and carries a PURL alone, which cannot
  be re-queried, so all of them are skipped. The sweep therefore does nothing for the current estate
  and only starts acting on matches recorded from now on. That is the intended safe behaviour (a
  component we cannot re-query is one we must not guess about), but it means **KN-FIX-2 is not yet
  delivering value on this deployment** — it will as releases are re-correlated. A backfill that
  reconstructs the missing component detail from Evidence's inventory would close the gap sooner;
  not attempted, because it is a second, different sweep.

- [x] **KN-EPSS-BAND-1 — a CVE with 99% exploitation probability is labelled `informational`.** ✅ **CLOSED 2026-08-07.**
  **✅ VM-VERIFIED 2026-08-07:** `CVE-2021-45105` (CVSS 5.9, EPSS 99.999%) and `CVE-2021-44832`
  (CVSS 6.6, EPSS 97.9%) now band **`high`**; `CVE-2021-44228` (CVSS 10) and `CVE-2021-45046`
  (CVSS 9) stay **`critical`**, untouched — exactly the scope intended. Note the RANKING is
  unchanged: `residual_priority` comes from `Score()`, whose EPSS lift is still capped at 30% of the
  severity baseline, so 45105 remains at 52. That is option (b), deliberately still open.
  **Fix (option a, the minimum):** EPSS gets its own band arm mirroring KEV's — `EPSS >= 0.9 && CVSS < 7 → high`. Scoped tightly to what was MISLABELLED: the 0.9 floor is far above `elevated`'s 0.5 (this arm is for "already being exploited", not elevated probability), and `< 7` leaves every CVE the `elevated` rule already handles exactly where it was. A first attempt used `< 9` and silently re-banded high-CVSS cases that already had a sensible label — caught by its own test, then narrowed. KEV still wins: it is a CONFIRMED exploitation record where EPSS is a prediction. **Option (b) — raising the score's 30% lift cap so likelihood can overtake severity — remains open and needs an EDR decision.**
  _(**Measured** on the VM 2026-08-07 — release `ee006ff7`, posture rows 2 and 3 — with the formula
  **read from code** in `internal/knowledge/domain/priority.go`.)_
  Observed: `CVE-2021-45105` (log4j, CVSS 5.9, **EPSS 99%**) scores **52**, band `informational`, and
  ranks **below** `CVE-2026-34480` (**EPSS 0%**) at **70**. The arithmetic checks out — `40 + 40×0.99×0.3
  = 52` vs `70 + 70×0×0.3 = 70` — so this is the design working as written, not a computation bug.
  Two distinct consequences, and only the first is clearly wrong:
  1. **The label is a false statement.** `Priority()` admits EPSS only through the `elevated` rule,
     which also demands `effectiveCVSS() >= 7`. A medium-CVSS CVE therefore falls to the `default`
     arm and is reported as `informational` **however certain its exploitation is**. "Informational"
     is a claim, not a neutral fallback: it tells an operator this needs no action, about a
     vulnerability EPSS rates near-certain to be attacked. Compare KEV, which *does* get its own arm
     (`v.KEV && c < 9 → high`) precisely so a low-CVSS KEV entry cannot be buried.
  2. **EPSS can never promote across a severity tier.** The lift is `base × EPSS × 0.3`, so medium
     (40) caps at 52 and can never reach high (70). Severity strictly dominates likelihood. That is a
     defensible position — impact over probability — but it is currently implicit, and it means the
     ranking answers "how bad if exploited" rather than the "what do I fix first" the posture view
     claims to answer.
  **Options:** (a) give EPSS its own band arm mirroring KEV's (`EPSS >= 0.9 → high`, say), which fixes
  the false label without touching the score; (b) raise the lift cap so a near-certain medium can
  overtake a dormant high; (c) keep both and document severity-dominance explicitly in the EDR so the
  band is read correctly. **(a) is the minimum** — the label is wrong today regardless of the ranking
  philosophy. **Dep:** none. **Scope:** SMALL for (a); (b) needs an EDR decision (D-series, Knowledge).

- [x] **KN-PROPOSAL-BLOAT-1 — the EPSS/KEV sweep re-folds byte-identical signals, so 99.2% of the
  proposal log records no new information.** ✅ **CLOSED 2026-08-07.** _(**Measured** on the VM 2026-08-07.)_
  `faultline_proposals` holds **28,128** rows from source `epsskev` across **239** cards — ~118 per
  card — of which only **221 payloads are distinct**. Every sweep appends a fresh Proposal per card
  whether or not EPSS moved, so a card typically carries one real observation and ~117 copies of it.
  Cross-check: `nvd` (2,636) and `osv` (3,609) are ~11–15 per card, so this is specific to the
  exploit-signal path, not to folding in general.
  **This is not an argument against append-only** (Domain Invariant 1 — the audit trail is why the
  reconciled view is defensible). It is the difference between recording *history* and recording the
  same fact 118 times: an EPSS move 0.27→0.29 is a new observation and belongs in the log; ten polls
  reporting 0.27 are one observation and nine timestamps.
  **Why it matters beyond disk:** reconciliation walks every Proposal on a card to recompute the view,
  so per-card proposal count is on the hot path of every fold, and it grows monotonically forever. A
  118× multiplier is invisible at 239 cards and decides p99 at 50,000.
  **Fix:** fold only when the signal differs from the card's latest Proposal from that source (an
  observed-at refresh on the existing row, or simply no-op). Keep the first observation of every
  distinct value — that is the audit trail. **Dep:** none. **Scope:** MEDIUM, Knowledge-local.
  **Fix:** `Faultline.FoldProposal` drops a Proposal whose (source, kind, payload) matches the card's
  LATEST from that source. Comparing against the latest — not against any historical proposal — is
  what preserves a value that changes and changes back (0.27 → 0.29 → 0.27 is three observations);
  observed-at is deliberately excluded from the comparison, since it is the field that differs on
  every poll. Corroboration from a *different* source, and a different *kind* from the same source,
  are never collapsed. Anything that cannot be proven identical compares as different — a dropped
  observation is unrecoverable, a duplicate is merely waste.
  **Two tests asserted the old behaviour** ("duplicate not recorded", "both proposals are recorded
  (append-only)") and were rewritten; that reading is what produced the 118× multiplier.
  **Cost, taken deliberately:** a card no longer records "we re-confirmed this at T2".
  `feed_health.last_success_at` answers it per source, and since feeds are relevance-bounded (D5 — a
  sweep visits every carded CVE together) per-source is a faithful proxy for per-card.
  **✅ VM-VERIFIED 2026-08-07:** the 18:12 sweep ran on the new binary and `faultline_proposals`
  stayed at **31,196** where the old behaviour would have added ~236. The 28k existing rows remain —
  append-only means never deleting — so what is fixed is the *growth*, not the history.
  **A follow-on defect, found by that same check and fixed in the same commit:** the sweep still
  logged `folded: 236` while writing zero rows, because it counted cards VISITED. A stalled feed and
  a fully-caught-up one reported the same number — the precise failure mode NVD-WATCH-1 exists to
  prevent. `FoldResult` gained `Recorded`, `FaultlineService.FoldProposal` now returns it, and the
  three sweeps (signals, NVD backfill, re-attribution) count only what was actually appended.
  **✅ BOTH VM-VERIFIED 2026-08-07 19:15.** Over ~45 minutes on the new binary: the NVD backfill
  logged `folded: 0` on **eight consecutive** sweeps (it reported `198` every run before), and the
  exploit-signal sweep logged `folded: 5`. `faultline_proposals` moved **31,196 → 31,201** — the row
  count matches the reported folds exactly, where the old behaviour would have written 236 rows to
  carry those same 5 facts (a 47× reduction on this estate).
  The `0` is the point: that line was previously a constant, which reads as health and carries no
  signal — a broken parser, a dead feed and a settled estate all printed `198`. It now makes a real
  claim ("nothing upstream changed") and will move the moment that stops being true.

- [x] **KN-MODULE-1 — RHEL/Rocky *module stream* advisories inflate the affected set, and the posture
  view now makes it visible.** ✅ **CLOSED 2026-08-07 (option b).** _(Measured on the VM 2026-08-07, top-15 posture for release 20.3.0.)_
  Five of the top fifteen rows pin **Python interpreter** CVEs onto unrelated packages:
  `CVE-2019-9636` (urlsplit) and `CVE-2007-4559` (tarfile) appear against `python3-pyyaml` and
  `python3-ply`, with fixes of `PyYAML 3.12-16` / `python-ply 3.11-10`. Those fix versions are **not**
  a correlation error on our side — OSV genuinely attributes them, because a RHSA for a module stream
  (`python38`, `python39`) lists *every* RPM rebuilt in that stream as affected-and-fixed, not only the
  package carrying the flaw. Our ACL records what the feed published; the feed publishes the module.
  Consequence: an operator reading the top of the list is told to upgrade `python3-ply` for a tarfile
  bug. The instruction is not wrong (upgrading the module does resolve it) but the attribution is
  misleading, and it pushes genuinely package-specific findings down the ranking.
  **Options:** (a) detect the `module+elX` marker in the fixed version and label the row as a
  stream-level rebuild rather than a package fix; (b) prefer a non-module fix when the card holds both
  (rows 11/13 show `5.3.1-1` — the real PyYAML fix — alongside stream rebuilds); (c) leave as-is and
  document. **Do not** drop module entries: they are the correct remediation on a modular system.
  **Dep:** none. **Scope:** MEDIUM — display/precedence, no new truth. Revisit with DASH-3.
  **Fix (b):** `value.IsRPMModuleStream` detects the `.module+el` marker, and `EnterpriseView.FixesFor`
  returns package-specific fixes BEFORE module-stream rebuilds. Nothing is dropped — upgrading the
  module IS correct remediation on a modular system, and the fixed-verdict engine needs the full set
  to reason about backports — only the ORDER changes, which is what a consumer showing the first N
  reads. Option (a), labelling the row as a stream rebuild in the UI, is now one call away.
  **Fix:** `GET /products/{id}/posture` and/or `GET /projects/{id}/posture` aggregating across releases,
  plus `priority` on `PostureEntry`. **Dep:** DASH-1 for the traversal. **Scope:** MEDIUM.

- [x] **🔴 KN-FIX-1 (HIGH) — Fixed versions carry no package, so a card's fix list is a cross-package
  union — and `RPMFixedByStream` can silently DROP a real match because of it.**
  ✅ **THE DANGEROUS HALF FIXED 2026-08-07 — and by one line, not the domain change this entry proposed.**
  `ApplyCorrelation` already holds `item.Proposal`: the Proposal that discovered *this* component. It now
  passes that Proposal's own `FixedVersions` to the verdict instead of the card's reconciled union. OSV is
  queried **by package**, so its record is about this component and nothing else — the association the
  domain model lacks is already present at the call site, and reading it there is *more* correct than
  filtering a union would be.
  It also narrows the verdict: a fix known only to another source is no longer applied at correlation time.
  That is the safe direction — keeping a match costs triage time, dropping one costs a breach.
  **Reproduced before fixing, which mattered.** The first regression test PASSED against the broken code:
  the card accumulates the union *as items fold*, so the trap only springs for a component processed AFTER
  another package's fix has landed. With the order corrected the old behaviour records **1 match where 2
  are due** — the glibc finding genuinely disappears. That ordering dependence is also why it was never
  seen in production: it needs a multi-package RPM card whose lower-versioned fix folds first.
  **🔬 MEASURED ON THE VM, 2026-08-07 — the bug WAS firing.** A/B on identical SBOM content: the release
  correlated by the old code recorded **537** matches, the one correlated by the fixed code **568** —
  **+31 restored, 0 lost** (both diffs run). The restored set names the mechanism exactly: 29 of 31 are
  `python3-ply@3.9-9.el8` and `python3-pyyaml@3.12-12.el8`, whose version numbers sit ABOVE the CPython
  fix versions (`0:3.6.8-…el8`) sharing their cards — so `3.9 >= 3.6.8` satisfied the verdict using a
  different package's fix and the occurrence vanished. `libtiff@4.0.9-36.el8_10` accounts for the other 2.
  **Exposure across the estate:** **165 of 239 cards** carry more than one fix version, the worst holding
  **303**; at least 10 carry 4 fixes with a parseable `.elN` marker, which is the comparable — and
  therefore dangerous — subset.
  The +31 is a **lower bound**: the fixed run also had a more NVD-enriched card set, and richer cards carry
  more fix versions, which under the old code would have dropped *more*.
  **✅ FULLY CLOSED 2026-08-07 — the model now carries the package.** The dashboard made the case: **16 of
  the top 20 rows** could not say what to upgrade to, showing "94 candidates", "302 candidates". A tool that
  ranks problems and cannot answer *what do I do about it* is half a tool, so the remaining half was not
  cosmetic after all.
  `domain.FixedVersion{Package, Version}` replaces the bare string; `VulnFacts.Fixes` and
  `EnterpriseView.Fixes` carry it, with `FixedVersions` retained as the derived flat union for
  "is a fix published?". **`EnterpriseView.FixesFor(pkg)` is the only way to decide about a component** —
  exact match, and an unattributed fix (Package "") is deliberately NOT a wildcard, because "the source did
  not say which package" is not evidence about any of them.
  **The loss began at the ACL, not the model.** `osvAffected` decoded `ranges` and threw away
  `package.name` — OSV states the association and Themis discarded it at parse time. OSV now pairs each fix
  with its package; Red Hat extracts it from the NEVRA (`value.RPMPackageName`); NVD's CPE data and scanner
  reports state fixes without a package and are recorded **unattributed** rather than guessed.
  Correlation's fixed-verdict now reads `FixesFor(componentPackage(...))`, which is *better* than the
  interim fix: it aggregates every source's fix for that package instead of only the discovering one.
  Migration-free — the codec decodes a pre-KN-FIX-1 card's flat list as unattributed fixes, so old rows
  load and degrade to "published, package unknown" rather than to a wrong decision. `fixes` is additive on
  the v1 API, omitted when empty. `EnterpriseView.FixedVersions` is still a
  package-less union, so `GET /faultlines/{id}`, the FindingAssessment projection and any dashboard cannot
  say "the fix for YOUR component" — `scripts/release-posture.sh` now prints a candidate count rather than
  a confident wrong version. Fixing that properly still wants `VulnFacts` to carry
  `[]FixedVersion{Package, Version}` plus an additive `knowledge.faultline_enriched.v1` field, which is a
  domain model change and a decision. **No longer a correctness risk** — only a presentation gap.
  Original report follows.
  _(Found 2026-08-07 building the release-posture view, from wrong output on live data.)_
  `domain.VulnFacts.FixedVersions` is a bare `[]string`. `Reconcile` unions them across every Proposal on
  the card (`fixSet`, reconcile.go), and OSV emits one Proposal per (CVE, package) — so a CVE affecting N
  packages produces ONE list of N unrelated fix versions with nothing saying which belongs to which.
  **Visible symptom (live, release 47cc2043):** the posture rendered `python3-ply@3.9-9.el8 → fix
  0:0.1.7-16.module+el8.9.0`, `python3-pyyaml@3.12 → 0:0.29.14-4.module`, `perl-Carp@1.42-396 → 0:0.001-10`,
  and `jetty-http@12.0.27 → 10.0.28` (a downgrade). Every one is another package's fix.
  **The dangerous consequence is not display.** `correlate.go:150` calls
  `value.RPMFixedByStream(ecosystem, installedVersion, f.View().FixedVersions)` and **drops the match** when
  it returns true. That function walks the flat list and returns true if the installed version is `>=` ANY
  fix sharing its EL major — with no check that the fix is for the same package. Worked example: a card
  affecting both `glibc` and `perl-Carp` carries `["0:2.28-251.el8_10.38", "0:1.42-397.el8"]`; the installed
  `glibc 2.28-251.el8_10.31` compares against perl-Carp's `1.42-397.el8`, `2.28 >= 1.42`, and the **glibc
  finding is silently dropped** although the installed build is vulnerable.
  That is a **false negative in vulnerability detection** — the defect class the codebase elsewhere calls
  "the most dangerous". `RPMFixedByStream`'s own doc claims it is "conservative (any uncertainty stays
  affected), so it never hides a live vulnerability"; that claim holds for a single-package fix list and is
  **untrue** for a cross-package union.
  **Not yet observed firing** — the live cards that would show it happen not to carry a lower-versioned
  same-stream fix from another package. The mechanism is present regardless, and it fails silently: a
  dropped match produces no Finding, no log line and no metric.
  **Fix:** associate the package with the fix. `VulnFacts` gains per-package fixed versions (e.g.
  `[]FixedVersion{Package, Version}`), the OSV/NVD/Red Hat ACLs populate it (OSV already knows the package —
  it is queried by package), `Reconcile` keys the set by package, and `RPMFixedByStream` filters to the
  component's own package before comparing. This is a **domain model change** plus an additive change to
  `knowledge.faultline_enriched.v1`, so it needs a decision before code.
  **Interim mitigation to consider:** gate the RPM fixed-verdict on the card having exactly one distinct
  fixed version, or disable it (`correlate.go:150`) until the association exists. Dropping a true match is
  strictly worse than keeping a false one — a redundant Finding costs triage time, a missing one costs a
  breach. **Where it plugs in:** `internal/knowledge/domain/{proposal,reconcile}.go`,
  `internal/knowledge/adapters/feed/*`, `internal/kernel/value/rpmstream.go`,
  `internal/knowledge/app/correlate.go`. **Scope:** HIGH.

- [x] **GOV-14b — Disposition re-evaluation watcher: "decided for now, watched for change".**
  ✅ **CLOSED 2026-08-07 — the safety net under a live suppression mechanism now exists.**
  `residual_priority` zeroed a not_affected / accepted_risk Finding from 2026-08-06, removing it
  from the queue with nothing to bring it back. `domain.DetectDispositionDrift` compares the
  exploitability picture a decision was TAKEN WITH against the picture now, and
  `FindingService.watchDispositions` emits `governance.disposition_stale.v1` on material drift.
  **It never changes the Position** (D6/D11) — it re-opens the QUESTION, so an acceptance does not
  vanish, it EXPIRES when its premise changes.
  **Deterministic rules:** a CVE entering KEV · a newly public exploit · EPSS rising by
  `THEMIS_EPSS_DRIFT_THRESHOLD` (default 0.20, ABSOLUTE — a relative threshold fires constantly in
  the noise near zero, where EPSS is least stable and a re-surfaced Finding least likely to be real).
  **One-directional:** signals getting BETTER never re-open a suppression; re-surfacing a Finding
  for getting safer trains people to ignore the signal.
  **The premise had to be recorded to be compared.** `Finding.signals` is refreshed on every
  enrichment (beside `base_score`, same denormalization and the same reason) and `AcceptProposal`
  snapshots it into `PositionInputs.DecidedWith` — so the human triage path records it exactly as
  the policy path does. Migration `000007_position_signals`. A pre-existing row reads as "decided
  knowing nothing", which is CONSERVATIVE: any positive signal now looks like drift, and a redundant
  review costs attention where a missed one costs a breach.
  _(The second half of GOV-14 / EDR-GOVERNANCE-01 D14; split out 2026-08-06 when the `residual_priority`
  half landed.)_ `residual_priority` zeroes a `not_affected` or `accepted_risk` Finding's triage number —
  which is only **safe** because D14 pairs it with a watcher that re-surfaces the Finding when the premise
  of the decision drifts. Without it, an acceptance is permanent in practice: the Finding leaves the queue
  and nothing brings it back. **That is the live risk today** — the zeroing shipped, the watcher did not.
  **What D14 specifies:** on each `FaultlineEnriched` signal change (or a scheduled sweep), re-test terminal
  dispositions with a **deterministic rule** — a **KEV listing**, **EPSS crossing a configurable threshold**,
  a **newly-public exploit**, or a **reversing vendor VEX**. On material drift, emit a **"disposition-stale"
  completed-fact event** (push, not pull). It **never** auto-changes the Position (D6/D11): it re-opens the
  decision for a human or a governed policy. So an acceptance does not vanish — it **expires** when its
  premise changes. AI is the optional upgrade on the deterministic core: reasoning whether a drift actually
  invalidates the original justification before re-surfacing, and rendering the "why re-surfaced"
  explanation. **Why it was not done with the first half:** it needs a new event type on the Governance
  outbox and a worker, where `residual_priority` was a pure read projection with no new state — different
  size, different risk. **Where it plugs in:** `internal/governance/app` (rule + worker),
  `internal/governance/adapters/store` (the new event), the Knowledge `FaultlineEnriched` consumer that
  already carries the drift signals. **Dep:** none — the EPSS/KEV/exploit signals it needs are already on
  the Faultline and already reach Governance. **Scope:** MEDIUM-HIGH — it is the safety net under a
  suppression mechanism that is already live.

- [x] **KN-WITHDRAW-1 — The CVE-withdrawal path is consumer-only: Knowledge never supersedes a Faultline.**
  ✅ **FIXED 2026-08-07.** `app.CVEFacts` gives the per-CVE port a **third outcome** — facts, absence, or
  **withdrawn** — because collapsing withdrawal into absence is what left rejected CVEs alive: "we have no
  data" leaves the card alone, "this was rejected upstream" retires it. `NVDClient.VulnsForCVE` now reads
  `vulnStatus` (matched on a contained `rejected` token, since NVD has used both "Rejected" and "Rejected
  by CNA"), and `FaultlineService.SupersedeFaultline` closes the producer half of a path whose consumer
  half was already complete.
  **Withdrawal is checked BEFORE facts and short-circuits:** a rejected record may still carry old metrics,
  and folding them would refresh a card that should be retired. Idempotent, since the lifecycle is
  forward-only — a repeated sweep changes nothing and announces nothing.
  **It only works because of NVD-REFRESH-1.** An enrich-once queue would have caught `CVE-2021-20095` (which
  has no NVD Proposal) and missed every card rejected *after* it was enriched. Withdrawal detection is
  exactly as good as the refresh policy, which is why the two shipped together. Original report follows.
  **🔴 LIVE INSTANCE FOUND 2026-08-07.** `CVE-2021-20095` is carded in the VM deployment; NVD reports
  `vulnStatus: "Rejected"`. Nothing reads that field, so the card is alive, its Finding is open, and it will
  demand triage forever. This is no longer hypothetical.
  **The per-CVE sweep (D5a) makes the fix nearly free** — it already fetches each carded CVE's full NVD
  record, `vulnStatus` is in the response, and `Faultline.Supersede()`, the event, its frozen v1 schema and
  Governance's consumer all exist. What is missing is a handful of lines to read the status and call the
  aggregate, plus the trust class TRUST-4 wants on the event (a withdrawal is genuinely Observed).
  **But see NVD-REFRESH-1 below:** the sweep only visits cards with NO NVD proposal, so it would catch this
  one (which has none) and miss any card rejected *after* it was enriched. Withdrawal detection is only as
  good as the refresh policy.

  _(Found 2026-08-07 while investigating TRUST-4.)_ The forward-only lifecycle ends at **Superseded** — "a
  card is never deleted, only superseded" is a stated key invariant — and the *consuming* half is fully
  built: `app.EventFaultlineSuperseded` is registered in the store's topic map as
  `knowledge.faultline_superseded.v1`, the payload has a frozen v1 schema, and Governance's coordinator
  turns it into an `EnrichmentSignal{Withdrawn: true}` that raises a re-evaluation proposal. But
  **`Faultline.Supersede()` is never called outside tests**, so the event is never emitted and none of that
  runs.
  **What is missing is the trigger, not the machinery.** A CVE gets **REJECTED** or **withdrawn** upstream
  (NVD publishes `vulnStatus: "Rejected"`; OSV marks a record withdrawn), and nothing in the feed ACLs reads
  either signal. So a withdrawn CVE keeps its card, keeps its Findings, and keeps demanding triage
  attention forever — the exact case D11 cites as the motivating example for governed auto-accept ("CVE
  withdrawn upstream → auto-accept Not-Affected"), which therefore cannot fire today.
  **Fix:** read the withdrawal signal in the NVD and OSV ACLs, carry it to a `SupersedeFaultline` use case
  that calls `Supersede()` and emits the event, and — per TRUST-4 — put the **evidence trust class on the
  event** at that point, since a withdrawal is genuinely Observed (re-fetch and the CVE is still rejected)
  and Governance currently has to assume it. **Where it plugs in:**
  `internal/knowledge/adapters/feed/{nvd,osv}.go` (detect), `internal/knowledge/app` (a supersede use case),
  `knowledge.faultline_superseded.v1` (additive trust field). **Dep:** none. **Scope:** MEDIUM — a stated
  key invariant with no code path to reach it, and it strands the one auto-accept case the EDRs name.

---

### D. Observability (R1) — remaining signals

- [x] **CI-FLAKE-1 — the mail test's fake SMTP server was read before it had recorded the session
  (filed and FIXED 2026-10-09).** ✅ **CLOSED same day.** `testSMTP.record()` runs in the server's
  own connection goroutine on `QUIT`, while `DeliverIntent` returns as soon as the **client** is
  done — so `only(t)` and the retry test's direct `len(srv.sessions)` read could observe **zero**.
  **Measured:** `TestRealMailDelivererFoldsNewlinesOutOfHeaders` failed on PR #136 (a docs-only
  change) with `sessions = 0, want exactly 1`, and passed on a re-run of the **same commit**. The
  failing run took **1m37s**, the passing one **3m15s** — the FAST run is the one that lost the
  race, which is why it also passed 30/30 locally and reached `main` in #127.
  **Fixed** by waiting for the condition (`waitFor(n, 5s)`) rather than assuming it:
  `only()` and `TestRealMailDelivererRetrySendsTheSameBytes` both go through it. A `time.Sleep`
  was rejected — it moves a race rather than closing it.
  **Verified by a controlled experiment, not by a green re-run:** with a 300 ms delay injected
  before `record()`, the ORIGINAL code fails **three** tests (`SendsPlainText`, `Authenticates`,
  `RetrySendsTheSameBytes`) and the fixed code passes all of them; with the delay removed, 20
  consecutive runs under `-race` are clean. The injected delay also found the second racy
  assertion, which reading the first failure alone had not.
  **Carry forward:** a new test that passes locally and fails only on a fast CI machine will block
  an unrelated PR, exactly as this blocked a one-file docs change. The two `srv.count() != 0`
  assertions are **not** affected — the deliverer refuses before connecting, so no goroutine exists
  to race.

- [ ] **OBS-HALT-1 — a D8 stream halt is the QUIETEST failure on the box, and D8 promised it would be
  the loudest (filed 2026-10-06, measured).** MED, observability. EDR-EVENTBUS-01 D8's M5 commitment
  is "stream-level halt **with loud alerting**". What exists is three ERROR log lines. **Measured:
  Knowledge's evidence stream halted on a poison event at 2026-10-05 11:29:44 and nothing surfaced it
  for 31 hours** — the operator found it only because an unrelated read of the bus cursors looked odd.
  Three independent misses, each worth fixing on its own:
  - **`/readyz` does not cover reader liveness.** Knowledge registers `PoolCheck("db")` and a
    migrations `ExecCheck` (`cmd/knowledge/main.go:379`) — nothing asserts the bus reader is running.
    A node whose entire inbound path is permanently stopped reports **ready**, and the unit stays
    `active` with `NRestarts=0`. A halted stream is precisely "not ready to do my job".
  - **No metric.** `themis_ai_*` and `themis_feed_*` exist; a halt has no counter and no gauge, so
    "is any stream halted" is not a dashboard question. It should be, because the answer is binary
    and the state is permanent until a human acts.
  - **`vm-verify.sh` renders it as `✓`.** The reader check flags only `pending > 100`
    (`scripts/vm-verify.sh:159`), so ONE poison event is invisible — and a halt is exactly the case
    that never grows past one, because nothing after it is attempted. The script's own comment
    records that the previous global-head metric was a false positive; the fix traded that for a
    **false negative on the one state that requires intervention**. Needs an age test:
    `pending > 0 AND stream_cursor.updated_at` older than an interval.
  **Do:** a reader-liveness readiness check and a halt metric in `internal/platform/eventbus` +
  `platform/health` (one owner, all six nodes), and the age test in `vm-verify.sh`. **Dep:** none.
  **Scope:** SMALL-MED. Root cause of the 31 hours was GUI-16b/E1; this item is only about **why
  nobody noticed**, which is the half that will repeat with a different poison event.

- [ ] **OBS-HALT-2 — the curated-scanner-report shape is validated only by a RENDERER
  (filed 2026-10-06, measured).** LOW-MED, operability. The only thing that told the operator their
  Cortex upload was wrong was the dashboard's **join view** —
  *"This document is not a curated scanner report ({findings:[…]}) — nothing to join"*
  (`cmd/dashboard/static/app.js:982`) — on a different screen, **after** the upload had succeeded,
  been content-addressed, and poisoned Knowledge's reader. The operator reasonably read it as "the
  upload failed" when the upload had worked and the pipeline was already down. A check that runs
  after the immutable write, on a page the operator may never open, is not validation. Fixing this
  properly **is E1** (schema validation at the Evidence border); until then, at minimum the
  **in-browser upload** should refuse a `kind=scanner-report` document that is not
  `{"findings":[…]}` and name the conversion road, the way GUI-16 taught it to for CSV. **Dep:** E1
  for the real fix. **Scope:** SMALL for the browser guard.
  **Update 2026-10-12 — the real fix landed, so do NOT build the browser guard.** E1's intake half
  shipped (`phase3-report-intake`): `POST /api/v1/intake` validates the document it is about to
  file and refuses by name **before** the immutable write, and group 2.4 put the same
  curated-shape check on `POST /evidence`. A guard in the browser would now be a third opinion
  about document shape in a place that cannot enforce it — the dashboard displays the border's
  `reason` + `detail` instead. What is still open here is this item's actual subject: the
  dashboard's **join view** is a renderer, and a validation message arriving on a screen the
  operator may never open is not validation.

- [x] **Metrics (the second R1 signal).** ✅ **DONE 2026-08-07.** `internal/platform/observability` now owns
  a service-scoped Prometheus registry alongside the logger, initialized in `Setup` and served at
  **`/metrics` on all six nodes** — mounted OUTSIDE the authenticated `/api/v1` group, because it is data
  for the platform's own scraper, carries no business content, and gating it would mean handing scrape
  credentials to monitoring.
  **The counters are the ones this session's defects needed**, not a generic starter set. Every gap found
  on 2026-08-06 was a question about a RATE or a TOTAL that logs answer badly — "is this feed enriching
  anything?", "how often is the AI refused, and by which check?" — and you cannot alert on the absence of a
  log line. `themis_feed_polls_total{source,outcome}` makes `truncated` its own series so "healthy" can
  never again mean "saw 5% of the window" (NVD-WATCH-1); `themis_feed_records_total{source,stage}` splits
  **discovered** from **folded**, disambiguating "the feed returned nothing" from "it returned plenty, none
  of it about us"; `themis_ai_invocations_total{capability,reason,produced}` turns TRUST-6 into a dashboard
  question. Plus request rate and latency by **route template** — never the concrete path, since a per-id
  label is unbounded cardinality.
  Every recorder is **nil-safe**, so a unit test that never called `Setup` records nothing rather than
  panicking: instrumentation must never be able to break the code it observes.
  Uses `prometheus/client_golang`, already a chosen dependency (STACK.md) and previously used only in the
  frozen legacy tree — the greenfield had **no metrics at all**. Metric names are exporter-agnostic, so
  moving onto an OTel pipeline later is wiring, not a rename.

- [x] **OTel traces (the third R1 signal), and the OTLP metric/trace exporters.**
  ✅ **CLOSED 2026-08-07.** **Egress decision: Prometheus-SCRAPE for metrics, OTLP for traces** —
  one new dependency (`otlptracehttp`) instead of two, and metrics keep working on a node with no
  collector at all, which is the deployment `INSTALLATION.md` actually documents. A trace has no
  pull model, so it needs egress; a counter does not.
  `Setup` now builds a `TracerProvider` gated on the SAME `THEMIS_OTLP_ENDPOINT` as logs — a
  deployment with somewhere to send logs has somewhere to send traces, and two knobs for one
  collector is a configuration people get wrong in exactly one direction. Both providers are
  flushed on shutdown (chained, not replaced: dropping the log shutdown would have silently lost
  the last batch of logs on every clean exit).
  `RequestLogger` starts a server span per request, **unconditionally** — with no endpoint the
  global provider is a no-op costing nanoseconds, and instrumentation added later never gets added.
  The span carries the **correlation id**, which is what makes traces and logs joinable: a trace
  nobody can line up against a log answers "where did the time go" but not "what happened to MY
  request", and today's debugging needed the second.
  **One subtlety worth keeping:** the span is named provisionally and RENAMED after the handler
  returns, because chi fills its RouteContext as the request descends the tree. Naming it up front
  produced `GET other` for every request — every endpoint collapsed into one span name, which is
  exactly the cardinality mistake the metric labels avoid, inverted.
  **Still open (split out 2026-08-07, LOW):** OTLP **metric** export (`otlpmetrichttp`), and **DB spans**
  on the pgx pool. Neither is needed by the egress decision above — metrics are scraped, and the server
  span already attributes latency to a route. Revisit if a deployment asks for push-model metrics, or when
  a slow request needs the query broken out from the handler. **Where:** `observability.Setup` + the pgx
  pool constructor.

- [x] **BUG-3b — a Finding opened after its card's last enrichment never gets a band or a fix
  list.** ✅ **CLOSED 2026-08-08.** Found on a clean-slate VM run: of 120 Findings, exactly one
  (`CVE-2026-59949`) showed a blank `band` on the posture while its Faultline card carried
  `informational`. The bus made it unambiguous — `knowledge.faultline_enriched` at **seq 12**,
  `governance.finding_opened` at **seq 205**. Governance handled the enrichment when the Finding
  did not yet exist, `materializeBandAndFixes` found no Findings for that card, and stamped
  nothing.

  **Why nothing repaired it.** The obvious answer — "the next enrichment stamps it" — does not
  hold, and the reason is a fix that is itself correct: enrichment is **relevance-bounded**
  (D5), and **KN-PROPOSAL-BLOAT-1** now drops a source's verbatim restatement, so a card that
  no feed says anything new about emits **no further event**. The 119 Findings that were fine
  were fine only because later Red Hat/NVD sweeps happened to touch their cards. A 2026 CVE that
  no vendor feed carries yet gets exactly one enrichment, and it fires before the Finding exists.

  **This is BUG-3 one field later.** `ComponentMatched.Score` already carries the card's score to
  the birth path for exactly this reason — its comment says so verbatim: *"otherwise a Finding
  born on an already-enriched card is stranded at 0 until the next enrichment event"*. DASH-2
  then added `band` and `fixes` on the **enrichment event alone** and reintroduced the same
  defect. **Fix:** `Priority` + `Fixes` now ride `ComponentMatched` (additive/omitempty, EVENTBUS
  D9) and are stamped at finding-open, with the per-Finding fix selection running there too so
  the union never reaches a Finding (AI-GROUND-1).

  **The lesson worth keeping is about the shape, not the field:** a value delivered only by an
  event is invisible to anything created after that event. Every derived field on a Finding needs
  an answer to "what if the Finding is born late?" — and the answer cannot be "another event will
  come".

- [x] **PLAN-4 — a remediation plan claimed to close more Findings than the release has.**
  ✅ **CLOSED 2026-08-08.** On a live release of **120** Findings, `plan_remediation` reported a
  merged perl step closing **160**, and its fifteen steps claimed **367** between them. Two
  compounding double counts, both specific to Findings — `CVEs` and `InstalledVersions` were
  deduped in the very same loop, which is why it went unseen: every *other* number in the action
  was right.

  1. `PlanActions` appended `FindingIDs` and added `RiskRemoved` **once per component**. A CVE
     hitting 37 perl subpackages that share a source package counted its Finding 37 times.
  2. `mergeSiblings` concatenated id lists and **summed** `RiskRemoved` across merged packages —
     and siblings are merged precisely because they close the SAME CVE set, so they close largely
     the same Findings.

  **Fix:** a per-action `findSeen` set, and a merge that dedupes ids and RECOMPUTES risk from the
  deduped set via a `findingID → residual_priority` map. Regression tests verified against the
  unfixed source (they report `[f1 f1 f1]`/210 and `[f1 f2 f1 f2]`/200 without it).

  **Why it mattered more than the arithmetic:** `RiskRemoved` is what `sortPlan` ORDERS by
  (PLAN-2), so an inflated sum did not merely misreport a step — it could place the wrong step
  first. And a plan whose numbers exceed the thing it plans over does not read to a human as an
  off-by-N; it reads as a reason to disbelieve the plan, including the parts that were correct.

- [x] **PLAN-6 — the plan prompt invited a citation the grounding gate refuses.**
  ✅ **CLOSED 2026-08-08.** Live: `plan_remediation` returned `204` /
  `business_invalid — ungrounded evidence "perl-Carp, perl-constant, perl-Data-Dumper +29 more"`.
  That string is not a package — it is the merged action's DISPLAY heading, capped at three names
  by PLAN-1 for readability. The citation rule still read *"a package name copied verbatim from an
  `upgrade ...` heading"*, so the model copied the heading verbatim, exactly as instructed, and
  `Grounds()` correctly refused it (it anchors to the PROJECTION, never to the shaped
  `UpgradeAction` view — T10 rule 4). **The model obeyed; the prompt was wrong.**

  **Fix:** a `packages (citable)` line carrying the FULL list, with the citation rule pointing at
  it and explicitly warning off the truncated heading. Readability of the human-facing line and
  completeness of the machine-facing citation list are separate requirements; PLAN-1 satisfied the
  first by breaking the second.

  **The first attempt was wrong, and the way it was wrong is the lesson.** I tightened the PROMPT.
  It failed byte-identically on the next live run — because `groundsRef`'s own comment already
  recorded that this citation behaviour had survived *two* earlier rounds of prompt-tightening and
  concluded it should be "accommodated rather than fought". I did a third round without reading
  the note that said the first two had not worked. Two live runs producing an IDENTICAL ungrounded
  ref should also have been the tell: a model varies, generated text does not.

  **The actual fix is a normalisation in the gate:** strip the `+N more` suffix before judging the
  citation, because the RENDERER wrote that suffix, not the model. This is not leniency — every
  remaining name is still matched against the projection, so a list containing one invented package
  fails exactly as before (asserted). A gate that rejects a string its own renderer produced is a
  defect on our side of the interface, not the model's.

  **THIRD occurrence 2026-08-09, and it closes the class.** The response-format example read
  `{"subject_id":"…","evidence":[{"kind":"...","ref":"..."}],…}` and a live model cited the literal
  string `"..."` — ungrounded, whole plan discarded. Three refusals now, each for something the
  PROMPT displayed: the truncated `upgrade` heading, the `<--` annotations, and this placeholder.
  **A placeholder is indistinguishable from content to a model filling in a shape.**

  Fixed by making the example **self-grounding**: it is built from this request's own plan
  (`sampleCVE`), so a model copying it verbatim still emits a ref that passes. An empty plan omits
  the example entirely rather than falling back to a placeholder by another name.
  `TestPlanPromptShowsNoUngroundableRef` generalises the guard from "what the prompt LISTS as
  citable" to "what the prompt SHOWS" — which is the surface a model actually copies from.

  **The durable part is the test, not the fix.** `TestPlanPromptOnlyOffersGroundableCitations`
  asserts that every identifier the prompt OFFERS as citable satisfies `Grounds()`. The prompt and
  the gate are an interface with no compiler between them, and a fake provider returns whatever the
  test author already believed — so nothing else in the suite could catch a disagreement. It
  asserts the INSTRUCTIONS are satisfiable, not that the model behaves: a rule no compliant answer
  can obey is a defect in the rule. This is the third time this capability has been refused for an
  invited citation form (see CLAUDE.md on `make e2e-llm`); it is the first time something guards it.

- [x] **AI-REDACT-1 — the PII redactor masked package names out of the middle of their own PURLs,
  silently disabling `recommend_position`.** ✅ **CLOSED 2026-08-09. P1.**

  First live invocation of the Decision capability, and it was refused:
  `business_invalid — ungrounded evidence "pkg:rpm/rocky/[REDACTED]%2Bel8.3.0%2B125%2B5da1ae29?…"`.

  **Mechanism.** A purl is `pkg:type/namespace/name@version`, and the email pattern
  `[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}` reads
  `javapackages-filesystem@5.3.0-2.module` as local-part + domain `5.3.0-2` + TLD `module`. Any
  purl whose version ends in `.<letters>` is destroyed — the RPM **module-stream** form that
  dominates this estate, and Maven's `5.3.0.RELEASE` too (verified against the unfixed code).

  **Two harms, and the second is the serious one.** (1) The model cites the mangled purl and
  Grounding Verification correctly rejects it, discarding the recommendation. (2) The redaction
  runs on the OUTBOUND prompt, so **the model never learns which package it is assessing** — a
  control meant to stop data leaving instead removed the subject of the question. And the whole
  thing surfaced as `X-Themis-AI-Reason: business_invalid`, i.e. as "the AI declined".

  **Fix:** purls are protected from the PII patterns and restored afterwards. Recorded trade: a
  secret embedded inside a purl is no longer masked — a purl is a package coordinate, credentials
  do not live there, so the exposure is theoretical while the breakage was total.

  **Worth keeping:** this is the fourth defect this week where a recogniser was looser than the
  thing it recognises (RANGE-PARSE-1, the CVSS v2 vector, the module `name:stream` regex, this).
  A pattern that "looks like" an email, a version, or a stream will eventually meet a string that
  looks like one and is not.

- [x] **AI-CTX-1 — an unbounded projection field exhausted the model's budget, and the failure read
  as a bad model.** ✅ **CLOSED 2026-08-09. P1 for the Decision capability.**

  First `recommend_position` run after Δ3a was enabled returned `204` /
  `schema_invalid: unexpected end of JSON input`, after **164 seconds** and **8192 tokens**. The
  recommendation was not wrong — it was never finished.

  **Cause:** the prompt printed `affected_ranges` as the card's FULL union. A module-stream card
  carries one range per rebuilt package per EL minor: measured live, ~100 ranges plus 266
  unattributed fixes on one card. The context filled and the model stopped mid-JSON.

  It fails on exactly the cards this estate is made of, so the Decision capability was effectively
  unusable — and the symptom (`schema_invalid`) points at the model, not at the prompt that caused
  it.

  **Fix:** `capList` bounds the sample at 12 and states `+N more (not shown)`. Silent truncation
  would be WORSE than the overflow — the model would reason from a subset believing it had the
  whole set — so the honest tail is the load-bearing part, and the test asserts both halves.

  The prompt now also says the deterministic range engine has already evaluated the full set and
  did not settle it. That is T5 stated to the model: ranges are the RULE step's input, and asking
  the LLM to redo a comparison the rule engine already lost is spending context on nothing.

  **Second fix in the same file:** `recommend_position` still showed `"ref":"..."` — the exact
  placeholder that caused three `plan_remediation` refusals (PLAN-6). It was fixed in one template
  and not the other. Now a real CVE from the Finding, plus an explicit prohibition.

- [x] **GOV-15 — at a large estate the blast multiplier destroys the triage order it exists to
  improve.** ✅ **CLOSED 2026-08-23 (EDR-GOVERNANCE-01 D17, the first T2 delivery).** **LIVE-VERIFIED 2026-08-24 (VM):** 12-customer estate → mult 2.0×, CVE-2019-10086 at eff 152 leading the queue (the very CVE the clamp dropped from the top three on 2026-08-08); order preserved AND amplified. The decision
  went to option (a)+: **remove the output clamp** — `effective_priority`/`residual_priority` are
  unclamped ranking numbers, range 0–200 (the bound moved to the input: `BlastMultiplier` already
  saturates at 2.0×). Option (c) (blast as secondary key) was REJECTED with reasons in D17: it
  would silently delete C2's cross-release amplification intent. Regression test
  `TestEffectivePriority_SaturatedEstatePreservesOrder`; the GUI's priority bar now spans the full
  0–200 track. Original filing kept below for the record.
  **MED.** Measured on the VM 2026-08-08 with a 12-customer estate: multiplier 2.0x,
  and **every one of the release's 120 Findings reported `effective_priority` 100**. The worst item
  on the release (`CVE-2019-10086`, base 76) dropped out of the top three, because with every value
  equal the order among them is arbitrary.

  **Why it is structural, not a tuning problem.** The multiplier is per-release CONSTANT — the same
  2.0x applies to every Finding on the release. Multiplying a set by a constant cannot change its
  relative order, so within a release the multiplier is by construction a no-op for ranking; its
  only legitimate job is comparison ACROSS releases. But `EffectivePriority` CLAMPS to 100, and a
  clamp is not order-preserving: at 2.0x everything with base >= 50 pins there. Net effect inside a
  release is therefore strictly negative — no ordering gained, all ordering lost — and it degrades
  exactly when the estate is largest, which is when triage matters most.

  **It is not only display.** `--ai N` selects "the top N undecided" through the same sort, so on a
  saturated release the Gateway is handed an ARBITRARY N Findings rather than the worst N.

  **Done 2026-08-08:** `release-posture.sh` now sorts `residual_priority` then `base_score`, at both
  sort sites, which restores the ranking the clamp erased for CLI users.

  **Still open — needs a decision, not a patch.** The API has the same defect and a GUI would hit it
  unchanged. Options: (a) stop clamping, letting `effective_priority` exceed 100 — it is "effective",
  not a percentage; (b) keep the clamp for display but return an unclamped ordering value; (c) make
  the multiplier a secondary sort key rather than a factor, which matches what it actually means.
  **(c) is probably right** — a release-scoped amplifier expressed as a per-Finding multiplier is a
  category error, and it is the clamp that exposed it. **Where:** `domain.EffectivePriority`,
  `app.ReleasePosture`, `api/governance.openapi.yaml`.

- [x] **CORR-1 — a distro advisory's package list is recorded as a per-package vulnerability claim,
  so a CPython flaw is attributed to PyYAML.** **✅ CLOSED — both steps implemented and verified live
  2026-08-09** ([`EDR-CORRELATION-01`](engineering/decisions/EDR-CORRELATION-01.md), design decided
  2026-08-08). Step 1 (module-stream grouping, D8.1) landed 2026-08-08; step 2 (carrier attribution —
  `claim_class` ∈ `carrier` / `scope` / `unknown`, with **unknown treated as `carrier` everywhere**, plus
  D5a re-classification when attribution arrives late) landed 2026-08-09. **The narrative below is kept
  verbatim as the reasoning of record** — the measurement that started it, the two candidate readings, and
  the recommendation — because it is why the fix took the shape it did. Read the STEP 1 / STEP 2 markers
  inside it for what actually shipped; the "Recommendation" and "Blast radius if left" passages are
  historical, not open work.

  **Title corrected.** This entry first said "becomes one Finding PER PACKAGE". That was wrong. The
  Finding count is RIGHT — 120 Faultlines, 120 Findings, one per CVE, and a release running the
  superseded `python38` stream genuinely IS exposed to every CVE that stream's advisory fixes. What
  is wrong is narrower: **each Finding names every package in the advisory as its matched
  components**, so 78 of 120 Findings list `PyYAML` for CVEs in CPython, urllib3 and lxml.

  Found on a clean-slate VM run 2026-08-08.

  **What was observed.** Of 120 outstanding Findings on one release, **78** named `PyYAML` as a
  component source and **51** named `python-ply` — and MOST of the CVEs attributed to PyYAML are not
  PyYAML CVEs: `CVE-2023-24329` (CPython `urllib.parse`), `CVE-2020-26137` (urllib3),
  `CVE-2024-4032` (CPython `ipaddress`), `CVE-2021-43818` (lxml), `CVE-2019-16935`
  (CPython `DocXMLRPCServer`). 50 Findings carry exactly 2 components; 4 carry 37.

  **The mechanism.** Rocky/RHEL ship these as MODULE STREAMS. One advisory rebuilds every RPM in
  the stream, so the advisory (via OSV's Rocky feed — 11 of this card's proposals — and via Red Hat
  CSAF) lists `python3-pyyaml`, `python3-ply`, `python3-libs` … as affected. Correlation records a
  match on each. The card's own fix list says it outright: the fix version is
  `python38:3.8-8080020230531142020.a822e92f` — a stream id, not a package version.

  **Everything above it is working correctly, which is why it hid.** Correlation faithfully
  recorded what the feed said; reconciliation, the band, fix attribution, plan grouping and the
  grounding gate all did their jobs on the data handed to them. PLAN-4 and PLAN-6 were real, and
  fixing them only made the plan state its wrong premise more clearly.

  **It is the half of A1 that stayed open.** A1 wired the version-range gate into correlation so a
  match is dropped when a component is *provably out of range*, failing open on
  `RangeUndecidable`. For a module-stream advisory the range is decidable and SATISFIED for every
  RPM in the stream, so A1 passes them all. The gate answers "is this version affected?" when the
  missing question is "is this package the one that carries the flaw?"

  **MEASURED 2026-08-08 — and it refuted the obvious discriminator.** The first hypothesis was
  "genuine CVEs name one package, artifacts name many". The data says otherwise:

  | CVE | osv packages named | nvd | note |
  | --- | --- | --- | --- |
  | CVE-2023-24329 (CPython urllib) | **62** | 0 | artifact |
  | CVE-2020-26137 (urllib3) | **42** | 0 | artifact |
  | CVE-2020-1747 (**a real PyYAML CVE**) | **23** | 0 | genuine — and STILL names 23 |
  | CVE-2017-18342 (real PyYAML CVE) | 1 | 0 | upstream PyPI entry, not a distro advisory |

  A genuine PyYAML CVE pulls in babel, Cython, mod_wsgi, numpy, scipy and 18 more, because the
  advisory rebuilds the stream. **Breadth does not separate genuine from artifact**, so no
  threshold on package count can work.

  **NVD names ZERO packages in every case** — as `VulnFacts.Fixes` already documents ("NVD reports
  fixes without naming the package"). So there is no upstream package identity stored ANYWHERE, and
  the discrimination cannot be made from data Themis currently holds. That is the finding that
  decides the EDR's shape: this is a GATHERING question before it is a filtering one.

  **Scale — it is not a pyyaml problem.** Cards by how many packages their fixes name: 27 cards name
  1; ~85 name 23–66; 5 name 112–113; **3 name 183**. Only 27 of 120 cards carry a single-package
  advisory, so nearly every distro card on this release is a whole-stream advisory recorded as N
  package claims.

  **Two defensible readings, and the decision is which one Themis makes:**
  * *Distro-faithful* — the old `python3-pyyaml` build IS part of a superseded stream and does need
    updating, so 78 Findings is correct and the package name is merely poor labelling.
  * *Flaw-faithful* — the flaw is in CPython; only `python3-libs` is affected and the other 77 are
    packaging scope recorded as vulnerability claims.

  **STEP 1 REFINED 2026-08-09 after the first live run.** Keying on the module BUILD marker alone
  was too conservative and produced the defect it was meant to avoid: `PyYAML` labelled FOUR
  separate plan steps and `python-ply` a fifth, because one stream is rebuilt many times over its
  life and every advisory leaves a different marker (`+el8.4.0+570+c2eaf144`,
  `+el8.5.0+672+ab6eb015`, …). To an operator that reads as "upgrade PyYAML" five times with
  nothing to tell the steps apart. The original reasoning — "merging el8.4 with el8.5 would claim
  one command covers work it does not" — is BACKWARDS for a stream: from an old build, one
  `dnf module update` moves you past all of them. Sibling builds now fold on the PACKAGE SET (an
  identical rebuild scope is the same stream), still exact-match, so {PyYAML} and
  {PyYAML, python-ply} stay separate.

  **STEP 1 IMPLEMENTED 2026-08-08** (`EDR-CORRELATION-01` D8.1): the plan now groups a module-stream
  rebuild into ONE action. The Intelligence read seam did not decode `fixes` at all — so the planner
  had never seen a fix version — and that was the whole gap: the build marker
  (`.module+el8.4.0+570+c2eaf144`) rides on the fix, and every RPM from one rebuild carries the same
  one. Grouping is keyed per (Finding, COMPONENT) rather than per package, because a package can be
  fixed by a module rebuild for one CVE and an ordinary upgrade for another (PyYAML: the python38
  stream for CVE-2020-1747, plain 5.1 for CVE-2017-18342) — keying on the package would claim one
  command closes both. No new gathering, no wire change. **Step 2 (carrier attribution) remains
  open.**

  **Recommendation — both, in this order.**
  1. **Scope-faithful, needs no new data.** Model a module advisory as ONE claim with a package
     SCOPE rather than N claims. The stream id is already on the fix version
     (`python38:3.8-8030020200818121840.4190259b`, `.module+el8.4.0+570+c2eaf144`), so the signal
     is in hand today. This is the direct reading of EDR-VEX-01's "gathering is not knowing": a
     vendor statement is evidence about a shipping unit, and treating its package list as N
     independent assertions is obeying it in a shape it never made. It fixes the plan headline
     immediately ("update the python38 stream", not "upgrade PyYAML").
  **STEP 2 IMPLEMENTED 2026-08-09.** Carrier attribution end to end:
  * **Gather** — `nvdVulnerableProducts` keeps the CPE products the client already parsed for the
    A2 gate and threw away; a NON-distro OSV record's package name is a carrier, a distro one is
    not (that is what `isDistroEcosystem` decides, and it is the whole discrimination — breadth
    could not do it).
  * **Reconcile** — `EnterpriseView.CarrierProducts`, a union across sources, blank-free and sorted.
  * **Classify** — `domain.ClassifyClaim` at correlation, riding `ComponentMatched.ClaimClass`.
  * **Carry** — governance migration `000010`, `claim_class` on `finding_components`, exposed on
    the posture's components.
  * **Consume** — `PlanActions` names only carriers (D6). The AI is no longer handed a component
    the flaw does not live in.

  **The comparison errs toward CARRIER on purpose.** The first implementation demanded exact
  normalized equality and classified `apache-commons-beanutils` as `scope` for its own CVE, because
  NVD names it `commons-beanutils`. Under-matching would mark a genuinely vulnerable package as
  scope, which a consumer could then drop; over-matching only costs precision. Only one of those
  hides a vulnerability, so equality-or-containment it is.

  **Migration is a no-op by construction:** `claim_class DEFAULT ''` is unknown, every consumer
  treats unknown as carrier, so existing rows keep exactly their present behaviour and nothing
  needs backfilling.

  2. **Flaw-faithful, needs new gathering.** Capture which package actually CARRIES the flaw —
     NVD's CPE product is the obvious source and is currently discarded. Only this can say
     "python3-libs is vulnerable, the other 22 are along for the rebuild", and only this reduces
     the Finding count rather than merely relabelling it.

  **Blast radius if left:** the plan's headline step is not actionable ("upgrade PyYAML" fixes
  almost none of its 78); the posture over-counts; and `recommend_position` reasons about a Finding
  whose component list says PyYAML for a urllib3 CVE — which the grounding gate will VERIFY, because
  grounding checks consistency with our record, not whether our record is right. **That is the
  sharpest lesson here: Grounding Verification cannot catch a well-formed wrong premise.**

  **Where it plugs in:** `internal/knowledge/app/correlate.go` (the A1 gate), the feed ACLs that
  flatten an advisory's package list, and `mergeSiblings`. **Note the premise has changed for the
  latter:** its comment says detecting `.module+el` "lives on the FIX VERSION, which the posture
  deliberately does not carry yet" — PLAN-3/DASH-2 means it carries it now, so stream-aware
  grouping is available without new data. **Dep:** an EDR settling the two readings above.

- [ ] **PLAN-5 — one Finding can be claimed by several upgrade steps, and it is unclear whether
  that is right.** LOW — **largely ANSWERED by CORR-1, and not the way this entry guessed.** After PLAN-4 no single step double counts, but a Finding
  whose components span several packages still appears in each of their steps, so the plan's
  steps can still sum to more than the release's outstanding count. That may be correct — a
  CVE-2024-6345 Finding matching `setuptools`, `python3-ply` and `python3-pyyaml` probably IS
  closed by the setuptools upgrade alone, and the other two are co-listed packages rather than
  independent requirements. But "probably" is doing real work in that sentence, and the plan
  currently states it as fact in three places. Deciding this needs the correlation question
  answered first: when a card lists ranges for several packages, is a match on each of them a
  separate claim or one claim seen three times? Until then the numbers are per-step honest and
  the total is not meaningful — which is worth saying in the rendered output.

- [x] **F5 — a node that cannot start is indistinguishable from a healthy one.** ✅ **CLOSED
  2026-08-23 (EDR-ENHANCE-T2, second T2 delivery — both missing halves).** **LIVE-VERIFIED 2026-08-24 (VM):** /readyz ready on all six nodes; vm-verify Readiness section green. (a) Every node now
  serves `/healthz` (liveness) + `/readyz` (readiness: DB ping, migrations-table probe,
  credential freshness) from the new business-agnostic `internal/platform/health` package
  (depguard `platform-health-infra-only` + `TestPlatformHealthIsBusinessAgnostic` fence it like
  eventbus/auth), mounted outside `/api/v1` like `/metrics`; `vm-verify.sh` gained a Readiness
  section probing all six. (b) The outside-the-node signal: the systemd template now sets
  `StartLimitIntervalSec=300` + `StartLimitBurst=5`, so a crash loop becomes a **failed unit**
  visible to `systemctl --failed` and vm-verify's unit-state check instead of 81 silent restarts.
  Migration failure stays fatal, as required — the failure is now loud, not soft. Filing below
  kept for the record.
  **MED.** Found on the VM
  2026-08-08: `themis@governance` had been crash-looping for **81 restarts** — it could not authenticate to
  run its migrations, so it exited, and `Restart=always` restarted it forever. Nothing surfaced that. The
  only reason it was caught is that someone read `schema_migrations.version` by hand and noticed it was 6
  where it should have been 9. The exit itself is CORRECT — a node must refuse to serve on a schema it
  could not verify — so the gap is not the behaviour but the silence around it.
  **Two things are missing and they are different.** (a) `/healthz` + `/readyz` (already tracked as **F5**
  in `PARITY-GAP.md`), so an orchestrator or a check script can see "never became ready". (b) A **startup
  failure counter or log-once-at-error that a scrape can catch** — note that `/metrics` cannot help here,
  because a node that exits before binding its port serves no metrics at all. Whatever watches for this
  must live outside the node.
  **Do not fix by making migration failure non-fatal.** Serving on an unverified schema is the worse
  outcome; the fix is making the failure loud, not soft.

- [x] **Rotating the DB password silently arms a fleet-wide outage — DETECTION half.** ✅ **CLOSED
  2026-08-23 (EDR-ENHANCE-T2: detection first, orchestration later).** Every DB-owning node now
  runs a `health.CredentialWatch`: every 60s it opens a **fresh** connection (the only operation
  that exercises the stored credential — pooled connections survive a rotation) and a failure
  flips `/readyz` to 503 naming `db-credentials`, plus one ERROR log at the transition. The armed
  fleet-wide outage is now visible within a minute of rotation instead of at the next restart.
  **Residual (open below): the orchestration half** — a fleet env-rewrite + restart verb.
- [ ] **DB-password rotation orchestration — rewrite the fleet's env files as one operation.**
  **LOW-MED, operability** (was the "still open" tail of the entry above).
  **Not to be confused with the live operator action:** rotating the CURRENTLY exposed credential is
  tracked in [`docs/OPERATIONAL-ACTIONS.md`](OPERATIONAL-ACTIONS.md), deliberately outside this file —
  an operational action buried among architecture entries reads as "someday". This entry is the
  ENGINEERING half (make step 2 atomic); that file is the action. A `themisctl`-style
  verb or an `install-systemd.sh` flag that rewrites `/etc/themis/*.env` and restarts the fleet
  atomically, plus the friendlier startup error ("DSN in /etc/themis/<svc>.env is not accepted by
  the server"). Original filing kept below for the record.
  **MED, operability.** Same VM
  incident. `install-systemd.sh` bakes `THEMIS_PGPW` into six `/etc/themis/*.env` files and nothing
  reconciles them afterwards, so the `themis` role's password and the DSNs had drifted apart (the role held
  the literal example password from `INSTALLATION.md`, the env files held a different one).
  **Why it stayed hidden for so long is the interesting part:** `pgx` pools keep serving on connections
  opened BEFORE the password changed. Every node reports healthy — not because the credential works, but
  because nothing has asked it to prove it since. They then all fail together at the next restart, at a
  moment nobody chose. Governance failed first and loudest only because it is the one that must
  authenticate at startup to migrate.
  **Done so far (2026-08-08):** `INSTALLATION.md` now GENERATES the password instead of naming one (a
  literal credential in a runbook becomes a real one the first time somebody follows it), and documents the
  rotation procedure beside the installer.
  **Still open:** a `themisctl`-style verb, or a flag on `install-systemd.sh`, that rewrites the env files
  and restarts the fleet as one operation — plus a startup-time credential check that fails with
  "DSN in /etc/themis/<svc>.env is not accepted by the server" rather than a bare driver error.

- [x] **KN-SCAN-OBS-1 — the scanner-report `skipped` counter is computed and never logged
  (filed 2026-09-09).** MED, observability. `ScannerSource.ScannerProposals`
  (`internal/knowledge/adapters/evidence/scanner_source.go`) counts every finding the translation
  could not use and threads it through `ScannerPlan.Skipped` (`internal/knowledge/app/scanner.go`).
  Its own comment says the count "keeps the gap visible in the caller's log line" — **but no caller
  logs it.** `Coordinator.PrepareEvidenceRegistered` discards it, and `ApplyIngest`'s match count is
  never logged either, so a scanner upload produces **no log line at all** on the success path.
  **Measured live 2026-09-09:** a 554-finding Cortex report ingested as 542 new proposals. Twelve
  findings were dropped and nothing in the system said so or named them — identifying them required
  re-reading the uploaded document offline. An under-reported scan reads as a cleaner image than it is.
  **Where it plugs in:** one structured log at the ingest seam — evidence id, release, findings seen,
  proposals folded, matches recorded, skipped — plus a `themis_scanner_findings_total{outcome}` counter
  in the section-D metric family, so "how many findings did we drop this month" is a dashboard question
  rather than an archaeology exercise. **Dep:** none. **Scope:** SMALL.

  **CLOSED 2026-09-17** with `phase3-component-identity` Groups 1+2 (EDR-IDENTITY-01 D6). The app
  ring never logs (CONVENTIONS R1), so the counts leave through a new `app.IngestReporter` port
  and land in the composition root's `ingestLogger`: one line per ingest carrying `release_id` /
  `evidence_id` / `recorded` / `items` / `skipped` / `unresolved`, emitted on EVERY ingest
  including a clean one — "nothing skipped" and "the ingest stopped running" must not look alike.
  Reported from the WRITE phase, not the read phase, so the counts describe an ingest that
  actually happened rather than one that was merely planned.
  **The metric counter is NOT included** — it was part of this entry's proposed shape and wants
  the section-D metric family, which is a separate surface; the log line is what D6 required.

- [ ] **KN-SCAN-OBS-2 — a zero-finding scanner report is indistinguishable from a successful one
  (filed 2026-09-09).** MED, correctness-of-signal. A `scanner-report` whose document does not carry the
  curated `{"findings":[…]}` envelope unmarshals into `scannerReportDoc{Findings: nil}`: the loop body
  never runs, `ApplyIngest` returns `(0, nil)`, the inbox marks the event applied, and Evidence has
  already returned **201**. Operator-visible result: a successful upload that changes nothing, with no
  error anywhere. This is the same class `internal/knowledge/adapters/wiring/wiring.go` records as
  previously fixed ("accepted by Evidence and silently no-op'd here — the 'wiring is no gate' class");
  the **envelope-mismatch variant is still open**. Note the trust gate cannot catch it: it validates
  well-formed JSON, not shape, and by design does not know the scanner-report envelope (D2 leaves
  per-format structure to the consumer).
  **Options, not yet decided:** (a) log+count a zero-finding ingest as a distinct outcome — cheapest,
  closes with KN-SCAN-OBS-1; (b) surface a per-scan "0 findings ingested" badge on the release posture's
  Scans card (D15), where an operator would actually look; (c) reject a scanner-report whose envelope
  carries no `findings` key at the Evidence border — **rejected for now**: it would put shape knowledge
  in a context that deliberately has none. Prefer (a)+(b). **Dep:** KN-SCAN-OBS-1. **Scope:** SMALL.

- [x] **KN-MODULE-2 — Red Hat module-stream fixes lose their package attribution, so a patched
  modular build can never clear (filed 2026-09-09).** ✅ **FIXED 2026-09-09** — `RPMPackageName`
  and `IsRPMModuleStream` now read the `name:stream-context` module NEVRA
  (`internal/kernel/value/rpmstream.go`, via `moduleNEVRAName`). Two forms must not be mistaken
  for it, and the EXISTING tests caught both on the first attempt: a plain NEVRA whose epoch colon
  follows a hyphen (`openssl-1:1.0.2k-16.el8`), and — the one a position rule alone misses — a
  BARE EVR whose epoch colon LEADS (`1:1.0.2k-16.el8`). The discriminator is that an rpm epoch is
  an integer while a module name is a name, so an all-digit prefix is an epoch and never a module.
  Tests: live fixtures from Red Hat's CVE-2021-40438 record (httpd/python38/nodejs module NEVRAs)
  plus el7/SCL/bare-EVR regressions, and a domain test proving `StrictFixesFor` — the fail-closed
  verdict path — now sees the el8 module fix while KN-MODULE-1 ordering still puts the direct fix
  first. **Mutation-verified:** reverting the recognition makes the new tests fail.
  **Still required to clear the live estate:** a Knowledge restart, so the full Red Hat sweep
  re-attributes cards already folded (stored proposals are not re-parsed in place). Original
  filing follows.
  **HIGH, correctness.** Red Hat states el8
  modular fixes in module-NEVRA form (`httpd:2.4-8040020211008164252.522a0ee4`).
  `value.RPMPackageName` splits on `-` and needs ≥3 parts, so that form yields **`""`** — the fix
  is stored **unattributed**, and by the KN-FIX-1 rule an unattributed fix can never satisfy a
  per-component verdict. `value.IsRPMModuleStream` also misses it (it keys on `.module+el`, which
  marks the *installed build*, not Red Hat's module NEVRA).
  **Measured live 2026-09-09**, release `7bc21a1b`: `CVE-2021-40438` (critical, **KEV**, EPSS
  0.99999) sits `open` against `httpd@2.4.37-65.module+el8.10.0+40257+286895ef.9` while the
  posture offers `0:2.4.6-97.el7_9.1` — a **RHEL 7** build against a **RHEL 8** install. The
  el8 fix IS on the card, just unreadable. The build is patched: **a false positive, ranked top
  of estate.** Sixteen further httpd CVEs on that release show the same shape — one defect, 17
  rows. Same family as KN-FIX-1's "upgrade python3-ply 3.9 to 0.1.7".
  **Excluded as causes** (checked): stale feed (the Red Hat proposal is present, observed
  2021-09-16, and re-folding is idempotent — a sweep changes nothing); `redhatIsMainStream`
  over-filtering (it admits `cpe:/a:redhat:enterprise_linux:8`, confirmed against the vendor API).
  **Where it plugs in:** `value.RPMPackageName` + `value.IsRPMModuleStream` learn the
  `name:stream-context` form — the one shared vocabulary, so every modular package (python38,
  nodejs, postgresql, …) is fixed at once. No migration, no API change; a Knowledge restart
  forces the full Red Hat sweep that re-attributes existing cards. `redhat_client.go:138` already
  records this as deferred **PR3**. **Dep:** none. **Scope:** SMALL.
  **Follow-up (separate, larger):** per-EL-stream fix scoping so an el7 fix is never *displayed*
  against an el8 install — the misleading half. Deferred deliberately; needs a rule for
  stream-less versions and must not regress non-distro ecosystems.

- [x] **KN-MODULE-3 — a modular build could never be cleared: its EL marker is `+elN`, not `.elN`
  (filed 2026-09-09).** ✅ **FIXED 2026-09-09.** **HIGH, correctness.** `RPMReleaseMajor` matched
  only `.el`, so an installed modular build (`2.4.37-65.module+el8.10.0+40257+286895ef.9`) placed
  as EL major `""` — and `RPMFixedByStream` returns false at its `instMajor == ""` guard *before
  considering any fix*. **No modular RHEL/Rocky package could EVER be cleared by the vendor-fix
  verdict** — httpd, python38, nodejs, postgresql alike — however good its evidence.
  Found only after KN-MODULE-2 and KN-SCAN-3b were both resolved and CVE-2021-40438 *still* read
  `open` with a correct purl, a correct `rpm` ecosystem, and Red Hat data folded: three defects
  stacked on one row, each hiding the next.
  Fixed by also accepting `+el`. Safety is tested explicitly, because a false "fixed" hides a live
  vulnerability and is the only unsafe direction: el7 never clears el8, el9 never clears el8, a
  build below the fix stays affected, and a module NEVRA never decides. **Mutation-verified.**
  **Honest residual — NOT fixed, deliberately:** Red Hat's `affected_release` for RHEL 8 often
  states only a MODULE NEVRA (`httpd:2.4-8040020211008164252.522a0ee4`), whose version field is
  the stream name `2.4` — not a build. There is no sound comparison between `2.4` and an installed
  `2.4.37-65`, so such a fix still cannot clear, and forcing one would fabricate the conclusion
  the design forbids. A card whose el8 entry is a real modular NEVRA
  (`httpd-0:2.4.37-43.module+el8.4.0+571+fd70afb1`) clears correctly today. Closing the rest likely
  needs the Red Hat **errata/RHSA** stream rather than the CVE record — filed as the follow-up
  below. Until then the designed path for "the vendor data cannot prove it but we verified the
  backport" is a **VEX `not_affected` or a Governance decision**, which is also what preserves the
  audit trail.

- [x] **KN-MODULE-4 — module-NEVRA vendor fixes carry no comparable version (filed 2026-09-09).**
  ✅ **FIXED 2026-09-09** — option (b), the vendor's own package-level statement. `RockyClient`
  gains `VulnsForCVE` (implements `app.CVEVulnSource`), driven by the EXISTING `BackfillService`:
  per-CVE, staleness-bounded, capped per sweep — the same D5a shape NVD uses. Wired on the
  existing `THEMIS_ROCKY_ENABLED` flag and `rockyPollInterval`, so this is one Rocky knowledge
  source in two shapes, not a second configuration surface.
  **Why per-CVE and not a wider sweep:** RXSA is 29 advisories, RLSA is **4103** (measured
  2026-09-09) — a whole-universe walk would be 42 pages per sweep, growing, and would breach the
  existing 50-page cap within a year. One CVE returns **3**. Recording the dead end too: merely
  flipping the `RXSA-` prefix check does nothing, because `fetchPage` asks the server for
  `filters.keyword=RXSA` and RLSA never arrives.
  **Architectural boundary (owner review):** RLSA is an additional evidence source for fix
  BOUNDS, never a second authority. Proposals carry `SeverityUnknown` so `rocky` cannot take the
  headline (D11), and no second applicability path is created — fold, precedence and
  `RPMFixedByStream` are the existing machinery untouched. `VulnsForCVE` is deliberately thin
  (query → select advisory class → extract `.src.rpm` NVRAs → `FixedVersion`); it holds no
  version comparison, stream reasoning, applicability, severity or dedup policy, so it stays an
  adapter rather than a second verdict engine.
  **Safety, tested explicitly** — a false "fixed" hides a live vulnerability and is the only
  unsafe direction: the live regression proves `2.4.37-65 + RLSA -39 → CLEAR`,
  `2.4.37-30 + RLSA -39 → NOT CLEAR`, el7↛el8 and el9↛el8; and a malformed-bound guard proves
  no bound that names no build (`httpd:2.4`, the module NEVRA, bare `2.4`, `2.4.47`, `httpd`,
  `""`) can ever clear. Fuzzy keyword hits are excluded twice — advisory class (RLBA bugfix
  rebuilds the same packages without a security fix) and whether the advisory names the CVE at
  all. **Both filters mutation-verified.**
  **Live defect found and fixed after first deploy (2026-09-09):** the sweep was queued on
  `"rocky-errata"` while its Proposals carry `"rocky"`. `CVEsNeedingRefresh` asks which cards lack
  a Proposal from source X, so keying the queue on a name nothing writes means no card is ever
  recorded as visited: the same front-of-queue CVEs return forever and the rest of the estate is
  never reached. It looked healthy — folds of 187 then 18, every unit test green — while the CVE
  the feature was built for was never fetched. A silent non-advancing queue is indistinguishable
  from a drained one. Fixed by keying the queue on `rocky`; guarded by a regression test
  asserting the queue key equals the folded Proposal source, mutation-verified.
  **Follow-up:** the same gap exists for RHEL-proper estates, which have no RLSA — Red Hat's own
  errata/RHSA endpoint states real NEVRAs per module stream. Same shape, different base URL;
  filed below, deliberately not built. Original filing follows.
  MED, correctness. Follow-up to KN-MODULE-3. Red Hat's CVE record states an el8 modular fix as
  `name:stream-context`; the stream (`2.4`) is not a build, so the stream-scoped compare cannot
  use it and the occurrence stays `open` even when the installed build demonstrably carries the
  fix (CVE-2021-40438 on a patched el8.10 httpd is the live case — a KEV CVE ranking top of estate
  while not applicable). **Options:** (a) read the module CONTEXT (`8040020211008164252` decomposes
  to major 8, minor 4, build timestamp) and compare stream-context ordering — needs care, the
  context orders builds of a stream, not package versions; (b) resolve the fix through the Red Hat
  **errata/RHSA** data, which states real NEVRAs per module stream; (c) treat a same-stream module
  fix as clearing only when the installed module context is at/above the fix's — narrower than (a)
  and defensible. Prefer (b): it uses the vendor's own package-level statement instead of deriving
  one. **Dep:** none. **Scope:** MED.

- [x] **KN-MODULE-5 — RHEL-proper estates have no RLSA, so modular fixes stay unbounded there
  (filed 2026-09-09).** ✅ **FIXED 2026-09-10** (`fix/kn-module-5-redhat-errata-bounds`) — the
  two-hop CSAF resolution, INSIDE the existing `redhat` per-CVE path (`RedHatClient.FetchCVE`):
  when an `affected_release` fix is a module identifier, the advisory it names is fetched at
  `/csaf/<RHSA>.json` (same public Hydra host — the existing base URL covers it) and its
  `.src` product-version NEVRAs fold beside the module entry. Same source, same queue, same
  Proposal — deliberately NOT a second BackfillService, which would re-create the KN-MODULE-4
  queue-keying defect (a sweep keyed on a name nothing folds never advances). Hop two fires
  only on module-shaped fixes (plain NEVRAs cost no extra request), RHSA-only, source packages
  only (the binary list is rebuild SCOPE — EDR-CORRELATION-01), every failure falls open to
  hop one's entry so a resolution problem never costs the severity facts on the same Proposal.
  Safety tests mirror KN-MODULE-4: the live pair (installed `-65` clears against resolved
  `-11`; pre-fix `-9` does not; the bare module identifier clears NOTHING), fail-open on
  csaf 500/invalid-json, no fetch for RHBA, one fetch per advisory. CSAF document types reused
  from the csaf.go ACL. **Live verification pending on the P1 estate (87 httpd CVEs).**
  Original re-scope note follows.
  ~~RE-SCOPED + PROMOTED 2026-09-10~~ — see the case file
  [`engineering/FALSE-POSITIVE-CASE-P1-20260910.md`](engineering/FALSE-POSITIVE-CASE-P1-20260910.md).**
  MED→**HIGH** (87 live false positives on P1/project-alpha/20.1.0.0-125, incl. a KEV CVE topping the
  queue). **The "same shape, different base URL" assumption below is WRONG, measured 2026-09-10:**
  Red Hat's Hydra CVE endpoint restates the SAME module stream
  (`httpd:2.4-8000020190405071959.55190bc5`), so swapping the base URL buys nothing. The real NEVRA
  lives **one hop further**, in the CSAF document of the advisory the CVE record already names
  (`RHSA-2019:0980` → `httpd-0:2.4.37-11.module+el8.0.0+2969+90015743`). Both endpoints verified
  **public, no subscription**. Also measured: the trigger is NOT "a RHEL-proper estate" as assumed —
  this is a **Rocky** estate whose pre-2021 modular fixes only exist in Red Hat's errata, because
  Rocky 8 did not exist when they shipped (Rocky's RLSA API returns nothing for CVE-2019-0211).
  Existing comparator needs NO change: installed `-65` vs bound `-11` on the same el8 stream clears
  immediately. Original filing follows.
  MED, correctness. KN-MODULE-4 closed the modular fix-bound gap for Rocky
  by reading RLSA. A true Red Hat subscriber has no RLSA: their equivalent is Red Hat's own
  **errata/RHSA** data, which states real NEVRAs per module stream where the CVE record states
  only the stream name. Same defect, same shape of fix — a per-CVE `CVEVulnSource` over the
  errata endpoint, driven by the same `BackfillService`, riding `THEMIS_REDHAT_ENABLED`.
  Deliberately not built with KN-MODULE-4: no RHEL-proper estate is in play yet, and building a
  second vendor path speculatively would be scope creep. Same for AlmaLinux (ALSA) and Oracle
  (ELSA) if those estates appear. **Dep:** none. **Scope:** MED (the pattern is now proven).

- [x] **ATTR-GAP-1 — surface the carrier attribution gap (filed + SHIPPED 2026-09-17, specified in
  [`EDR-ATTRIBUTION-01`](engineering/decisions/EDR-ATTRIBUTION-01.md) D1/D3/D6).** MED,
  correctness-of-presentation. `carrier attribution gap = carriers exist + zero deterministic
  component matches`. It states only that *Themis has insufficient identity evidence to attribute
  this carrier to an installed component* — **it is not a verdict** and says nothing about whether
  anything is affected, which the CVE-2023-32681 case proves is the only honest reading.
  **DERIVED, not stored (D3).** `ClassifyClaim` returns `scope` only when carriers are non-empty
  and the component matched none, so *every active component is `scope`* ⟺ *carriers exist + zero
  matches*. **No column, no event, no migration** — a read-model derivation over data both
  contexts already hold. Its one precondition is classification currency, which the
  re-classification sweep now provides.
  **Measured cost it recovers:** of the 87 `httpd` components, **74 are `cleared_vendor_fix`** and
  invisible to the GUI's cleared tile, which requires `carriers.length > 0`. Surfacing lets the
  tile show them WITHOUT asserting any component carries the flaw.
  **MUST NOT be expressed as `unknown`** (D2): that value already means "affected, attribution
  missing, acts as carrier". Two statements, two places.
  **Population:** 227 all-scope findings measured post-retirement.
  **THE QUESTION THIS ITEM ANSWERS**, stated as a constraint so it is not started as "add a
  column": *how do we expose the absence of sufficient attribution evidence **without** turning it
  into a verdict, and **without** introducing another persistence model?*
  The identity boundary is already settled (EDR-ATTRIBUTION-01 D9 — terminal). This is no longer
  "how do we resolve the identity"; it is purely how to make an absence visible and countable
  while it stays an absence. D3's equivalence is what makes the second constraint satisfiable:
  the gap is derivable from classification state that already exists.
  ---
  **SHIPPED 2026-09-17, and it needed NO API change, NO migration and NO event.** Both constraints
  held: the gap turns into no verdict and no new persistence model.
  **Why it came out that cheap:** both carrier gates in the GUI were already client-side, computed
  from `p.components`, which the posture response already serves. So the gap is derived AT THE
  CONSUMER — `isAttributionGap(cs)` = *components exist and every one is `scope`*. An API field
  would have duplicated a derivation; a column would have turned an observability question into
  another domain object, which is exactly what D3 exists to avoid.
  **Counted SEPARATELY from the Cleared tile, deliberately.** Folding gap findings into
  `clearedAll` would assert their components are carriers — the one thing the gap explicitly does
  not claim. The new tile reads `<gaps> · <n> cleared` with the label "carrier named, none
  matched — not a verdict", so an operator sees *verified clearances on cards whose carrier we
  could not attribute*, never *carriers*.
  **Two chips in the component column**, because a gap finding has no carrier copy and therefore
  could never fire the existing `✓ all cleared` chip — which is precisely how its verified
  clearances were invisible: `attribution gap` (worded to assert nothing about affectedness) and
  `✓ cleared · unattributed` (stated as NOT an identified false positive).
  **`scripts/vm-verify.sh` reports it too**, so the count is operator-visible without the GUI,
  using the same SQL derivation plus a line stating that a gap is not a verdict.
  **Found while implementing:** a backtick inside a template literal in `app.js` broke the parse —
  caught by `make js-check`, which is the third time in one session that a backtick in a quoted
  context bit (SQL string, `git merge -m`, now JS).
  **NOT live-verified.** Expected on the VM: the tile reads **227** gaps with the cleared half
  non-zero, `python3-pyyaml`/`python3-ply` still `scope` with no class changed anywhere, and no
  component anywhere classified `unknown` by a gap.
  **Dep:** none. **Scope:** was SMALL-MEDIUM; came in smaller — GUI + one script, no Go change.

- [ ] **KN-STREAM-1 — OPEN QUESTION: can Themis establish that same-major rpm fix bounds are a
  PROGRESSION and not parallel module contexts? (filed 2026-09-17)** LOW-MED, correctness of a
  clearance path; EDR-VEX-01 Phase 3. **Not a defect** — a question whose answer decides whether
  one is present.
  **The contract.** `RPMFixedByStream` answers *"did a published same-major fix ship at or below
  this install?"* — ANY-match, returning true on the first qualifying bound. Measured on
  CVE-2026-29167: the card holds 13 el8 bounds and the install
  `2.4.37-65.module+el8.10.0+40257+286895ef.9` sits ABOVE the base `+1830+22f0c9e0` and BELOW
  `+40312+2c72bb9b.10`. It clears, at `observed` grade.
  **"Highest-match" is NOT the safer alternative — DISPROVED, do not propose it again.** A
  property asserting `any-match == highest-match` over monotonic bounds was proposed as the fix
  and rapid produced a counterexample in under a second: install
  `2.4.37-1.module+el8.0.0+9999+def` against bounds `2.4.37-1…+1000` (satisfied) and
  `2.4.37-80…+1100` (not). The install carries the fix that shipped in `2.4.37-1…+1000`; a later
  release also carrying it does not make the install vulnerable. Highest-match would UNDER-clear.
  Pinned by `TestRPMFixedByStreamHighestMatchWouldUnderClear`.
  **2026-12-15: a real over-clear was measured, in a shape this entry did not list** — two
  VENDORS' builds of one fix on one card (`KN-VENDOR-BUILD-1`, EDR-VERDICT-01 D12, built). The
  question below, parallel contexts within one vendor, stays open.
  **The actual open question.** Any-match over-clears in exactly one shape: two same-major bounds
  representing PARALLEL module contexts, where the estate sits on a branch that never received the
  lower-numbered fix. That cannot be detected by comparing bounds to each other — it needs module
  CONTEXT, which `RPMReleaseMajor` deliberately discards (it resolves only the EL major).
  **Evidence so far: no counterexample exists on this estate.** Every multi-bound card inspected
  2026-09-17 was a progression, including CVE-2021-44790's el8.2/el8.4/el8.5 spread, where release
  numbers are monotonic across minor streams (`2.4.37-21.module+el8.2.0` <
  `2.4.37-65.module+el8.10.0`). So the invariant HOLDS here; what is unknown is whether Red Hat
  GUARANTEES it.
  **Guarded by `TestRPMFixedByStreamClearsOnAnySameMajorBoundProperty`** — a CHARACTERIZATION
  property, not a correctness one. Its generator deliberately does NOT impose monotonicity, so
  parallel-context shapes appear; it asserts the current answer (clears on the lower bound) so
  that a change to the selection rule fails deliberately instead of silently altering which
  findings clear. **If module-context awareness is added, that expectation must be revisited, not
  patched** — which is the signal it exists to send.
  **To resolve:** determine from Red Hat's own documentation or data whether two `+NNNNN+hash`
  module builds of the same NEVRA release can be parallel contexts rather than successive
  rebuilds. If they can, the comparator needs context awareness and this becomes a real defect on
  a clearance path. If they cannot, the invariant is guaranteed and the contract is provably
  correct rather than merely working.
  **Dep:** none. **Scope:** investigation first; SMALL-MEDIUM if context awareness is needed.

- [x] **DEV-PROP-1 — `make test-property` has been BROKEN since 2026-08-07, so the deep
  1000-check runs never ran (found + fixed 2026-09-17).** MED, gate integrity. The `property-run`
  target selected packages by `grep -rlE 'pgregory\.net/rapid' --include='*_test.go'`. That also
  matches files which merely MENTION the string — and one does:
  `tests/architecture/property_naming_test.go` greps source for it to enforce the `Property`
  suffix. So `./tests/architecture` entered the package list, its test binary rejected
  `-rapid.checks` as an unknown flag, and the whole target died with a usage dump.
  **The architecture test that enforces property naming had broken the target it exists to
  protect** — added in the same commit, `4faa9be` (2026-08-07).
  **Invisible for six weeks because `check` and `check-ci` do not run `test-property`.** Every
  rapid property in the repo has been running at rapid's default 100 examples via `make test`,
  never the 1000 the deep target exists for. Confirmed by bisect: green at `4faa9be~1`, red at
  `4faa9be`, red on main until today.
  **Fixed** by selecting packages whose tests ACTUALLY IMPORT rapid, via
  `go list -f '{{.ImportPath}} {{join .TestImports}} {{join .XTestImports}}'` — a fact about
  imports rather than a string match over source. 15 packages now selected, `tests/architecture`
  correctly excluded, exit 0.
  **Found by accident**, which is the uncomfortable part: it surfaced only because a new property
  was added and `make test-property` was run to check it. A gate nothing runs cannot report its
  own absence — the same shape as KN-SCAN-OBS-1 (a counter computed and never logged) and the
  `vet-tags` rationale (a tagged file invisible to every gate that does not set its tag).
  **Follow-up worth considering:** `check-ci` does not run `test-property`, by design (the deep
  run is slow). That is defensible, but it means this target's health is nobody's gate. A cheap
  smoke — assert the selected package list is non-empty and contains the known property packages —
  would have caught this on the day.

- [x] **DEF_GOV_DECIDER_UNVERIFIED — the audit trail's "who decided" was free text, unrelated to
  the authenticated caller (found 2026-09-21, the hard way: 138 rejections landed attributed to a
  literal placeholder; FIXED same day, decided by the user).** **MED-HIGH for audit integrity**;
  now **EDR-SECURITY-01 D10**.
  **Worse than filed, and the guard test proved it.** Against the pre-fix code a caller sending
  `actor_id: "key:key-7"` was recorded as exactly `key:key-7` — so the provenance was not merely
  unverified, it was **forgeable to look verified** the moment any prefix convention existed.
  **Fixed** by binding the recorded actor to the authenticated principal:
  `key:<KeyID>` when a principal is present (and `actor_id` is then ignored — a value the server
  cannot verify must not overwrite one it can), `dev:<actor_id>` when auth is disabled, 400 when
  neither identifies anyone. The `dev:` marker is applied to WHATEVER arrives, so `key:…` becomes
  `dev:key:…` and the authenticated prefix is not claimable.
  **Production needs no new switch:** `THEMIS_AUTH_REQUIRED=1` already hard-fails startup on an
  empty auth DSN, so a production node cannot boot open and every decision is authenticated.
  **The proposer path was bound too, and was worse** — it defaulted the id to the literal `"api"`,
  fabricating provenance from no input at all. Fixing only the decider would have left the
  identical defect in the adjacent function, which is what DEF_VEX_COVERING_FIRST_MATCH was made
  of.
  **Nothing asserted provenance before**, which is why the defect could exist: every decision test
  checked only the HTTP status. Five guards added, all five verified to fail against the pre-fix
  code.
  **The cleanup script now refuses a placeholder actor id** (`example.com`, `your.name`,
  `changeme`, `api`, angle brackets…) with the reason stated, because the failure mode is a value
  the shell accepts happily.
  **History is NOT rewritten** — the 138 keep their attribution, recorded in
  `docs/OPERATIONAL-ACTIONS.md`. Per the user: an UPDATE *"would make the database look cleaner
  while making the audit trail less honest"*.
  **How it surfaced.** A cleanup command was pasted with its placeholder intact
  (`THEMIS_ACTOR_ID=your.name@example.com`), and 138 proposal rejections were written with that
  string as `decided_id`. The decisions themselves are correct and reproducible; the *decider* is
  fiction. Proposals are append-only, so there is no edit path and no clean redo — a rejected
  proposal cannot be re-raised under the same `(finding, package)` id.
  **The mechanism.** `DecisionRequest.actor_id` is a required free-text string, and
  `deciderActorFrom` takes it verbatim. The API key authenticates the CALLER; the recorded decider
  is self-declared; **nothing ties the two together.** So any string at all lands in the audit
  trail as the person who authorized a governed change.
  **The uncomfortable part: the identity is already there and is already called auditable.**
  `internal/platform/auth` carries a `Principal`, and its own comment names `ColID` as *"opaque
  key id (also the auditable principal id)"*, reachable from the request via
  `auth.PrincipalFrom(ctx)`. The governance HTTP layer does not reference `auth` at all. The
  auditable identity was built, documented as auditable, and then not used by the one surface that
  needed it.
  **Why it is not merely cosmetic.** This codebase's whole stance is *AI proposes, humans decide*,
  enforced by refusing a system or AI decider at the edge — and that enforcement rests entirely on
  a claim the caller makes about itself. An unverified decider makes "a human decided this" a
  statement the system cannot support, which is exactly the property a security platform's audit
  trail exists to provide.
  **Shape of a fix, if taken:** bind the recorded decider to the authenticated principal — either
  derive it (ignore `actor_id` when auth is on) or cross-check it and refuse a mismatch. Both
  interact with auth being OPTIONAL (`THEMIS_AUTH_DATABASE_DSN` unset = disabled for dev), so the
  rule has to say what happens with no principal: almost certainly keep `actor_id` in dev and
  require agreement in production, which is the same shape as `THEMIS_AUTH_REQUIRED=1`.
  **Not a code defect on its own path:** nothing was suppressed, no Position was established, and
  all 138 Findings stayed open. The damage is confined to the provenance of a decision.

- [ ] **DEF_AI_DECLINE_METRIC_BLIND_TO_ESCALATION — an escalated invocation loses the primary's
  decline class, so the G-AI-2c eval signal is dark for exactly the population that would answer
  "is escalation worth running?" (found 2026-09-21).** **MED, observability**; G-AI-2c + the model
  router. **NOT FIXED.**
  **Observed:** `themis_ai_declines_total` is EMPTY on the deployment, while the journal proves
  the primary declined at least twice — escalation only fires on `insufficient`.
  **Mechanism:** an invocation is recorded once, by its TERMINAL reason, and the decline counter
  is gated on `oc.DeclineClass != ""`, which is set only where the stance is `insufficient`. When
  the primary declines and escalation then fails, the terminal reason becomes `business_invalid`,
  the class is never set for the run, and the primary's honest decline is **overwritten and never
  counted**.
  **Why it is worse than a missing number.** The counter's `class` label (`thin_grounding` vs
  `model_undetermined`) is the whole basis for judging escalation: the escalation site's own
  comment says *"the larger model may extract more from the SAME grounding"*, which holds only for
  `model_undetermined`. On `thin_grounding`, escalating is pointless by construction — nothing can
  extract what the grounding never contained. **The counter is blind to precisely the runs that
  would settle it.**
  Same form as two prior findings: a gate nobody runs cannot report its own absence (DEV-PROP-1,
  `make test-property` broken six weeks) and a counter computed but never emitted (KN-SCAN-OBS-1).
  Here it IS emitted — only on the branch that makes it uninformative.
  **Fix:** record the primary's decline at the point of escalation, with `tier="primary"`, and let
  the terminal outcome be counted separately. An escalated run produced two outcomes; the metric
  currently describes one.
  **Adjacent:** `themis_ai_invocations_total` carries no `tier` label either, so two escalated runs
  appear only as `reason="business_invalid"`, indistinguishable from a primary-only business
  failure — and the operator response differs completely (swap the escalation model vs fix the
  prompt contract).
  **Operational finding from the same investigation (NOT a code defect):** this deployment's
  escalation tier is a **7B Q4** model behind a **20B** primary
  (`THEMIS_INTELLIGENCE_MODEL=cyberpal20b:latest`,
  `THEMIS_INTELLIGENCE_MODEL_ESCALATION=WhiteRabbitNeo-V3-7B ... Q4_K_M`), which **inverts** the
  escalation mechanism. Two escalated runs, 21:59 and 22:00, both produced the **identical**
  hallucinated NEVRA (`app:…+el8.10.0+40257+286895ef.9`) and both were refused by Grounding
  Verification — the gate working, for the second recorded time (first: 2026-08-13). Recommended:
  unset the escalation model, so cyberpal's honest `insufficient` stands. **Neither of these two
  metrics could show any of that**, which is the point of this entry.

- [ ] **ATTR-GAP-3 — "the card names no package-level carrier at all" is the ONE reason string the
  measurement supports (filed 2026-09-22 from D13's result).** **LOW-MED, explainability**;
  EDR-ATTRIBUTION-01 D13.
  **What D13 measured.** The commonest "carriers" on gap cards are not packages: `fedora` 105,
  `debian_linux` 85, `ubuntu_linux` 36, `leap` 35, `enterprise_linux` 26, plus NetApp and Oracle
  appliances. No component can ever match those — not because the names disagree but because they
  are different KINDS of thing. That is not an identity failure, and today it renders identically
  to one (`http_server` ⇄ `httpd`, which IS one).
  **Why this member and no other.** D13 rejected the proposed four-value taxonomy because the
  useful distinction — a derivable name mapping vs a genuine bystander — is not derivable from the
  data the classes would be computed from. This one IS: "does the carrier list contain any
  package-shaped name at all" is a property of the list itself. It is the only member the
  evidence justifies, and it should be filed, designed and measured on its own merits rather than
  smuggled in as a taxonomy.
  **Open question to settle first:** what makes a name "package-shaped" without re-inventing the
  identity guess D7a refused? A distro/product allow-list is evidence-free; NVD's CPE `part`
  (`/a`, `/o`) may be the honest discriminator and is already in the data. **Measure before
  encoding (CONVENTIONS R4).**

- [x] **ATTR-GAP-2 — explain and gate the attribution gap: 5 decisions + 2 measurements, spec'd
  2026-09-21, reviewed, implemented, LIVE-VERIFIED and MEASURED 2026-09-22. COMPLETE.** Landed on
  `main` as `95a780a`. D10/D11/D14 (explain) and D12 (gate) shipped and verified on the estate;
  D13 and D15 measured and closed. **Live evidence:** the drawer names `http_server` ⇄ `httpd`
  with its three reasons; *Recommend a position* returns `204 no_subject` in **3 ms with 0
  tokens** (the same card previously burned 72 s and 35 s on two invocations both discarded by
  Grounding Verification); `explain_vulnerability` still answers, which is the Decision-only
  scoping working.
  **What shipped 2026-09-22.** `carrier_products` now crosses BOTH API contracts (Knowledge
  `EnterpriseView` → Governance `FaultlineKnowledge`), and the derived answer rides beside it as
  `attribution` — status (`attributed` | `unresolved` | `no_components`) · carriers · components ·
  `unresolved_because`. A read-time projection: no column, no event, no migration (D3/D14). The
  drawer names both sides — *carrier `http_server` ⇄ installed `httpd`* — where it showed one chip.
  Additive everywhere, and both fields are OMITTED when Knowledge did not answer, so an outage
  still reads as an outage rather than as a settled carrier question.
  **A side effect worth having:** "no source named a carrier" and "carriers named, none matched"
  now produce different text on the Finding, so half of D13's measurement comes free — `vm-verify`
  counts the whole 227 as the latter, which cannot be true of a card that named none.
  **D12 shipped the same day, in its own change** (after the visibility half, which its own
  sequencing constraint required): a Decision capability whose grounding names no carrier is now
  **not invoked at all** — outcome `no_subject`, `decided_by = gate:no-subject`, no model call.
  Scoped to Decision capabilities; `explain_vulnerability` still answers, because an explanation is
  the one useful answer left when attribution is unresolved. A partially-classified Finding never
  gates (missing classes are missing classification, not zero carriers), and `no_subject` scores as
  a PASS in the eval loop. Two existing tests were **re-derived, not re-run** (R5): both drove the
  all-scope grounding, which can no longer reach a model on a Decision capability.
  **D13/D15 — MEASURED 2026-09-22, both CLOSED.** Full numbers in `EDR-ATTRIBUTION-01`'s RESULT
  blocks. **D13:** 809 Findings with components — attributed 463, gap **227** (matching the tile
  exactly, derived independently from the other side of the seam), **no-carrier card 119**, stale
  classes 0. 68% of gaps carry ONE component, so module-rebuild fan-out is the loudest shape and
  not the dominant one. Three names hold the population (`python3-pyyaml` 116, `httpd` 87,
  `python3-ply` 66) and the top "carriers" are not packages at all (`fedora` 105, `debian_linux`
  85, `leap` 35, NetApp/Oracle appliances). Root cause is ONE mismatch — CPE product vocabulary vs
  distro package vocabulary — with three relationships, and the useful distinction (a derivable
  name mapping vs a genuine bystander) is **not derivable from the data**, which is why the
  taxonomy stays deferred. **D15: NO.** `package_state` names the installed `httpd` on 12/12, but
  ASSERTS on only 2 — 6 DENY (VEX, already ingested and verified correct end to end) and 4 make no
  claim (`Out of support scope`). ~17% of one cluster, nothing elsewhere; not worth a second
  attribution authority.
  **The measurement mistakes are part of the record.** The probe's default sample ordered by
  fan-out descending and never reached a single-component gap, so its first run returned 25/25
  NEITHER and would have answered D15 from the population least able to answer it; and its
  fix_state vocabulary was read as two-valued when `Out of support scope` — the commonest state on
  the cluster — is neither an assertion nor a denial. Both are fixed, both are recorded, and both
  are R4 committed by the instrument built to enforce R4.
  Originally, both were to be read-only and run in the same VM round as the verification:
  `PGBASE=… ./scripts/attribution-gap-census.sh` splits the population three ways (attributed ·
  gap · **no-carrier card**), buckets the gaps by fan-out, and applies a lexical-proximity LENS
  (a ≥4-char shared token between a carrier and a component — explicitly not a classifier;
  nothing consumes it). `./scripts/redhat-package-state-probe.sh [CVE…]` compares Red Hat's
  flaw-specific `package_state` against `affected_release`, the rebuild set, per CVE.
  **Two things the census settled by reading the code before it ran.** `carrier_missing` can
  never BE a gap — `ClassifyClaim` returns `unknown` on an empty carrier list and unknown acts as
  carrier, so those Findings count as attributed everywhere on evidence nobody supplied; it is a
  real population, just not that one. And a no-carrier card whose components are all scope-class
  is *impossible to create and possible to observe* — it means the re-classification sweep is
  behind, which is the EDR's own stated honest limit, now given a number. **Successor to ATTR-GAP-1 (surfacing, shipped 2026-09-17)**;
  specified as **PROPOSED D10–D15 in EDR-ATTRIBUTION-01**. No code until the decisions are taken.
  **Raised from a live walkthrough of CVE-2026-33006** — carrier `http_server`, installed `httpd`,
  both components `scope`, zero proposals, AI "no answer". A textbook D5/D9 httpd case, and one of
  the 227 gaps the tile already counts.
  **The governing principle (user's words), which sets the order:** *improve the system's ability
  to EXPLAIN and RESOLVE uncertainty before improving its willingness to ELIMINATE it.* Sibling of
  R4/R4c; **recommended for promotion to a convention**. Explicit non-goal: nothing here makes the
  AI more aggressive.
  **Decisions needed (all on CLAUDE.md's "Must ask" list):**
  1. **D10 — ACCEPTED + IMPLEMENTED 2026-09-22. Carry `carrier_products` across the
     Knowledge→Governance seam.** API change, additive.
     **Blocking finding: it does not cross today** — absent from the Knowledge read API, the
     Governance Knowledge client, and the assessment. The drawer literally cannot name the carrier;
     `isAttributionGap` works only because D3's equivalence needs nothing but claim classes.
  2. **D11 — ACCEPTED + IMPLEMENTED 2026-09-22. "Why unresolved" is data, "evidence required" is
     prose written once.** The second list is
     identical on all 227 rows; a field whose value never varies carries no information.
  3. **D12 — ACCEPTED + IMPLEMENTED 2026-09-22. Promote
     `GroundingThinness` from a label to a GATE**, on the zero-carriers reason
     ONLY. The predicate already exists, already runs before any model call, and AI-204-2
     deliberately uses it only to explain. Needs a distinct outcome reason (`budget_exhausted` is
     the precedent) — **and must ship with or after #116**, or it renders as "stated no reason".
     **That constraint is now satisfied: #116 shipped 2026-09-22.**
  4. **D14 — ACCEPTED + IMPLEMENTED 2026-09-22. Attribution is a PROJECTION, not Finding state.** D3 already decided this; the
     user's proposed first-class structure would copy facts that exist elsewhere, which is the
     generation-stamp trap hit twice in September. `VendorStatements` is the precedent shape.
  5. **D13/D15 — no `claim_reason` taxonomy and no identity bridge until measured.** Instruments
     written and exercised 2026-09-22; the measurements themselves are still outstanding.
  **Measurements to run first (no decision needed):** (a) the gap's shape split — carriers named
  but unmatched vs **no carriers at all**; `vm-verify` counts the 227 as "carrier named, none
  matched", so `carrier_missing` may be separate and uncounted. (b) Does Red Hat's `package_state`
  flaw-specific state discriminate carriers from module-rebuild members? If yes, an authoritative
  bridge is **already ingested**; if it enumerates the whole stream, it is the same rebuild artifact
  in other clothing.

- [x] **DEF_GOV_AI_REASON_COMPOSITE_BREAKS_TAXONOMY — the advisor client appends the Gateway's
  DETAIL to the reason word, so a `business_invalid` safety refusal renders as "the Gateway stated
  no reason" (found 2026-09-21; **this is the ACTUAL cause** of the CVE-2026-33006 message).**
  **MED — a safety refusal displayed as "no answer"**; AI-204-1. **FIXED + LIVE-VERIFIED
  2026-09-22** — the wire shows `X-Themis-Ai-Reason: no_subject` and `X-Themis-Ai-Detail: …` as
  TWO separate headers.
  **Fixed as filed:** the two facts are two fields end to end. `app.NoProposal{Reason, Detail}`
  replaces the flattened string on the `PositionAdvisor` port, the client stops concatenating, and
  Governance re-emits the Gateway's OWN two headers (`X-Themis-AI-Reason` + `X-Themis-AI-Detail`)
  unflattened. `business_verification_failed` now carries the ref that failed as its detail — it
  had no elaboration at all before. The page splits on a leading `"<reason>: "` anyway, so a node
  still running the old shape renders correctly. Guards: the client keeps the two apart, and the
  endpoint states them on two headers.
  **All four steps verified in code.** The Gateway returns 204 with TWO headers
  (`X-Themis-AI-Reason: business_invalid` + `X-Themis-AI-Detail: <detail>`);
  `governance/adapters/intelligence/client.go` merges them into `reason += ": " + d`;
  `RecommendPosition` sets that composite on Governance's own reason header; the dashboard looks
  it up by EXACT MATCH and misses, because the key is `business_invalid`, not
  `business_invalid: <detail>`. Confirmed by the deployment's metric:
  `recommend_position produced=false reason=business_invalid` ×2.
  **The worst of the three to get wrong.** `business_invalid` is the ONE reason meaning the safety
  gate fired — the model answered, cited something absent from its grounding, and Themis refused
  to show it. Rendering that as "no answer, no reason given" tells the operator the AI plane is
  idle or broken when it just protected them. The chip class is `chip-crit`: the page is trying to
  shout and the lookup silences it.
  **Two correct halves again.** The detail is appended for a good reason, stated in the code:
  *"`provider_error` alone does not say the provider timed out at 60s."* Exact-match rendering of a
  closed taxonomy is also right. They are incompatible — the enrichment changed the value's SHAPE
  from a closed enum to a free-form composite and no consumer was re-derived. **A generalisation of
  R5: a change to a value's SHAPE needs its consumers re-derived, not only a change to
  cardinality.**
  **Fix:** keep the two facts in two fields — the Gateway already sends them separately and it is
  Governance that flattens them. That is EDR-VEX-02 D1's "three concepts, three fields" discipline
  applied here. Splitting on the first `": "` at the render boundary is the one-line alternative
  and would also harden the page against a detail appearing anywhere.

- [ ] **DEF_AI_EMPTY_INFORMATION_REPORTED_OK — a BLANK Information answer would be recorded as
  `reason=ok`, counting a decline as a success (found 2026-09-21).** **LOW — LATENT, code-reading
  only, NO measured instances**; EDR-INTELLIGENCE-01 T7/T8. **NOT FIXED, and not to be worked
  before the two above.**
  **CORRECTED 2026-09-21: this was filed as the cause of the CVE-2026-33006 message and it was
  NOT.** The cause is DEF_GOV_AI_REASON_COMPOSITE_BREAKS_TAXONOMY. I inferred `204 + reason=ok`
  for that CVE from an AGGREGATE metric that cannot attribute per-CVE — and for an Information
  capability `produced=false, reason=ok` is the SUCCESS path, so all 14 of those are successful
  explanations. Two further checks contradicted the story: the card carries a 207-character NVD
  summary, and my journal grep found nothing because I had omitted `business_invalid` from my own
  pattern. **R4c, second instance in one day** (see DEF_VEX_NONRPM_RELEASE_UNPLACEABLE).
  **The chain, read from the code.** For an Information capability the SUCCESS path is
  `produced=false` + `reason=ok` — deliberate, and the code says so: *"produced stays FALSE: there
  is no proposal to record."* The HTTP layer returns the prose only when there IS prose
  (`oc.Information != ""`), so **`204` + `reason=ok` means the explanation came back EMPTY**, and
  the Gateway calls that success.
  **Nothing catches it, and that is the interesting part.** A blank answer passes both gates on
  this path: the JSON schema accepts an empty string, and Grounding Verification — the ONLY gate
  on the Information path (T8) — cannot fault an answer that names no identifiers. **R4b for the
  third time:** presence of a schema-valid field is not presence of useful content (prior
  instances: the Syft-derived CPEs in ATTR-CPE-1, and the `cpe` the Red Hat DTO dropped).
  **Why it matters past the label.** `insufficient` exists for exactly this — the honest decline,
  already rendered as "declined honestly". Routing an empty answer into `ok` means
  `themis_ai_invocations_total{reason="ok"}` OVERCOUNTS working explanations (14 invocations on
  the deployment are `produced=false, reason=ok`, an unknown number of them blanks), and an
  evaluation loop reading those counters would score empties as successes.
  **Shape of a fix:** treat empty/whitespace-only `Information` as `ReasonInsufficient` where it
  is set, beside the existing `UngroundedMentions` scan. That makes the existing 204 correct and
  needs no UI change — the dashboard already renders `insufficient` properly.
  **Likely trigger for the observed CVE:** thin grounding, typically a card with no stored
  summary, so the model had nothing to write. Unconfirmed — the `summary_len` check is the test.

- [x] **DEF_GUI_AI_REASON_MAP_INCOMPLETE — the dashboard knows 6 of the Gateway's 12 outcome
  reasons, so the other six render as "the Gateway stated no reason" (found 2026-09-21, same
  trace).** **LOW-MED, misleading diagnostics**; AI-204-1. **FIXED + LIVE-VERIFIED 2026-09-22.**
  The guard test earned itself within the hour: adding D12's `no_subject` made it fail
  immediately, which is this defect's own shape caught before it could ship again.
  **Fixed, and the count was understated: 6 of FIFTEEN.** Governance states four reasons of its
  own, two of which (`declined`, `business_verification_failed`) were also unmapped — the second
  being the one that says Governance itself refused to record an AI claim. All fifteen are mapped
  now, the detail is displayed beneath the explanation, and an unrecognised reason is NAMED rather
  than denied, so the next reason either server grows degrades to something actionable.
  **The guard matters more than the list.** `TestAIReasonTaxonomyIsCoveredByTheDashboard` reads the
  `Reason*` constants out of both servers' source and fails when one has no entry on the page —
  R5's re-derivation made automatic, because a hand-copied list going stale is exactly this defect.
  Mapped: `insufficient` · `disabled` · `unreachable` · `provider_error` · `budget_exhausted` ·
  `business_invalid`. **Missing:** `ok` · `no_grounding` · `prompt_error` · `schema_invalid` ·
  `unauthorized` · `selection_mismatch` · `unknown_capability`.
  **The message does not merely fail to help — it ASSERTS** that the Gateway stated no reason,
  when in every one of those cases it stated a precise one. And they are operationally unlike
  each other: `unauthorized` and `selection_mismatch` are caller bugs, `prompt_error` and
  `schema_invalid` are contract problems, `no_grounding` is a data gap, `ok` is success.
  **This is the exact condition AI-204-1 was created to remove** — *"Before that, all of them read
  as 'the AI declined'."* The server implements AI-204-1 correctly; the dashboard's list was never
  extended to match, so the ambiguity returned on the other side of the wire. A gate nobody
  re-derived after the vocabulary grew — **R5's shape applied to an enum rather than to
  cardinality**.
  **Fix:** add the seven, and make the fallback honest — name the unrecognised reason rather than
  denying one exists, so the NEXT server-side reason degrades to something actionable. Keep the
  deliberate `disabled`/`unreachable` special-case in `explainRequest` (enabled-only rendering).

- [x] **DEF_GOV_RETIRED_COMPONENTS_IN_READ_PROJECTIONS — a WITHDRAWN match still appeared in the
  assessment, the drawer and the AI's grounding, because the aggregate loads retired rows on
  purpose and every read projection was built from that list (found + FIXED on the VM 2026-09-22,
  minutes after the Attribution projection shipped).**
  **MED — inflated lists measured, a hidden attribution gap latent**; KN-SCAN-4(b),
  EDR-ATTRIBUTION-01 D14.
  **How it surfaced.** The first live read of the new projection returned
  `components: ["httpd", "httpd"]` for a Finding whose estate has ONE active `httpd`. The second
  row is the retired `app:httpd@2.4.37-65...` twin superseded by
  `pkg:rpm/rocky/httpd@2.4.37-65...` — KN-SCAN-4(b) working exactly as designed. The AI's own
  grounding string said `2 component(s)` for the same reason.
  **Two correct halves, again.** `Store.loadComponents` keeps retired rows deliberately and says
  so: *"This is the AGGREGATE, not a query: retirement removes a component from the ACTIVE
  PROJECTION, never from the write model"* — dropping them would let a re-delivered
  ComponentMatched resurrect the twin. And a projection must show what is installed. The two were
  never reconciled because the aggregate carried no way to TELL them apart: `retired_at` was not
  loaded at all, so `f.Components()` was the only list on offer.
  **Measured blast radius before fixing** (the interesting part): 87 Findings carry retired rows,
  **0** would change Attribution status, **0** have only retired rows. So the harm today is
  inflated lists. The DANGEROUS direction — a retired CARRIER making an attribution gap read as
  `attributed`, a withdrawn match silencing the statement the gap exists to make — is a zero
  population, and nothing but this fix stops the first instance. **R4c in the other direction:**
  a zero measurement is a reason to fix cheaply now, not a reason to defer.
  **Fix:** `MatchedComponent.Retired` loaded from `retired_at IS NOT NULL`, plus
  `Finding.ActiveComponents()` — the one place that knows which list a consumer wants.
  `Components()` stays the write model (persistence + dedup); the assessment (Attribution AND fix
  selection) and the wire `FindingView` use the active list, which also fixes the drawer and, via
  the assessment, the AI's grounding.
  **Deliberately NOT changed, and why.** `ProvablyOutOfRange` (the auto-suppression guard) and the
  signal-driven fix selection also read `f.Components()`. Including a retired row there is
  CONSERVATIVE — an extra row can only make "every component is out of range" harder to satisfy,
  so it can refuse a suppression, never grant one. Loosening a suppression guard is its own
  decision and does not belong in a mid-test-round fix. **Follow-up filed below.**

- [x] **DEF_GOV_FIX_EL_STREAM_GUARD_NEEDS_A_LABEL — the EL-stream check sat behind the fix
  DECLARING an ecosystem, so an unlabelled fix skipped it entirely (hardened 2026-09-22).**
  **LOW — latent; no measured instance**; KN-FIX-3, AI-GROUND-1.
  **CORRECTED 2026-09-22, an hour after filing: this was filed as the CAUSE of the el9/el10 fix
  advice seen in the drawer, and it was NOT.** The stamped rows carry `"Ecosystem": "rpm"`, and
  `RPMReleaseMajor` parses every string involved correctly (`0:2.4.62-13.el9_8.5` → 9,
  `0:2.4.63-13.el10_2.4` → 10, `2.4.37-65.module+el8.10.0+40257+286895ef.9` → 8). With the label
  present the OLD code would have excluded both. The real cause is
  `DEF_GOV_STAMPED_FIXES_NEVER_REDERIVE` below — a row written before the rule existed.
  I inferred the cause from reading the code path and did not check the stored row until the
  query came back. **The observation was real and the explanation was invented** — now
  **CONVENTIONS R6**, elevated by the user from this exact mistake: a plausible mechanism is not a
  root cause until persisted state rules out its rivals.
  **What the change is worth on its own merits:** a guard that depends on an ADDITIVE field stops
  guarding for every record written before that field existed, and the enrichment signal's
  `Ecosystem` is exactly such a field (absent on any payload predating KN-FIX-3). An `.el9` in the
  version string IS the positive evidence that this is an RPM release; requiring a second, weaker
  label before believing the first discards evidence already in hand. Kept as hardening, with no
  instance to its name.
  **How the symptom surfaced.** The drawer showed `fix: 0:2.4.62-13.el9_8.5  0:2.4.63-13.el10_2.4`
  on a `2.4.37-65.module+el8.10.0` httpd occurrence — while the panel directly above it said
  *"Fixes (attributed): none for these components"*. Two paths, one page, two claims: the panel
  computes live from Knowledge, the occurrence line reads the stamped column.
  **Fix:** the EL-stream check no longer depends on the label. An `.el9` in the version string IS
  the positive evidence that this is an RPM release, and requiring a second, weaker label before
  believing the first discards evidence already in hand. A DECLARED non-rpm ecosystem still opts
  out — an npm version is not an EL stream — so the rule stays "exclude only on positive evidence
  of mismatch".
  **The lesson, which is the reusable half:** a guard that depends on an ADDITIVE field is a guard
  that silently stops guarding for every record written before the field existed. The same shape
  as `vet-tags` (a tagged file nobody compiles) and as R5's cardinality cases.

- [ ] **DEF_GOV_STAMPED_FIXES_NEVER_REDERIVE — `findings.selected_fixes` is written once by
  whatever rule was current at stamp time, and NOTHING re-derives it when the rule changes
  (found + measured on the VM 2026-09-22).** **MED — wrong remediation advice that cannot heal**;
  DASH-2 / PLAN-3, and the generation-stamp class this repo has now hit three times.
  **Measured:** the httpd Finding's stamped column holds `0:2.4.62-13.el9_8.5` and
  `0:2.4.63-13.el10_2.4` for an `el8` install, while the same Finding's live assessment computes
  `fixes: []` with `unattributed: 4`. **470 Findings estate-wide carry a stamped fix.**
  **Why it cannot heal.** `SetBandAndFixes` runs only on an enrichment event. Restarting
  Governance replays nothing, and Knowledge re-emits only when a card CHANGES — so a Finding whose
  card is stable keeps advice computed by a rule that has since been corrected, indefinitely. The
  EL-stream rule (KN-FIX-4/D12) landed 2026-09-10; every row stamped before it is still wrong.
  **Not to be repaired with an UPDATE.** The same objection that kept the 138 attributions and the
  8 miscited proposals untouched: a direct write is a second, un-audited history. The repair path
  is a Knowledge-side re-emit for affected cards, which is a change to design, not a query to run.
  **The general defect, and the reason this keeps happening:** a materialized value carries the
  GENERATION of the rule that wrote it and nothing records which generation that was. Sibling of
  `DEF_GOV_RELEASE_SCOPE_FROM_FINDING` (which rejected stamping scope onto the Finding at open)
  and of the retired-twin projection defect found the same morning.
  **MEASURED 2026-09-22, and state the denominator precisely:** *25 of 349 Findings carrying
  stamped upgrade advice name a fix whose EL stream matches no active component* — ≈7.2%. The
  denominator matters: 809 Findings total, 688 holding an array and 121 holding `null`, of which
  ~349 carry actual advice and the rest are empty selections. "25 Findings are wrong" is the weak
  form; the precise statement defines the failure condition and gives the repair a bounded
  regression target.

  **THE PROOF OBLIGATION FOR THE NEXT CHANGE, and it is not "recalculate the 25".** The question
  to answer first is:

      what event or state transition tells Knowledge that an existing stamped
      `selected_fixes` has become invalid?

  Without that, the 25 get repaired and the defect survives for the next 25. The repair must run
  the same way truth already flows — **Knowledge re-establishes truth, Governance converges on
  it** — never as a Governance-side recompute and never as an `UPDATE`:

      component/finding source state changes
                    ↓
      Knowledge detects the affected Finding
                    ↓
      re-derive selected_fixes
                    ↓
      emit a Knowledge event
                    ↓
      Governance projection consumes it
                    ↓
      new generation stamped

  **The three cardinalities must be DEFINED before any code, especially zero.** For a re-derivation
  over a changed component set:

      0 matching components  → selected_fixes = ?   ← the dangerous one
      1 matching component   → selected_fixes = ?
      >1 matching components → selected_fixes = ?

  The unsafe implementation is *"no match ⇒ retain the previous value"*, which recreates precisely
  the defect measured here — stale advice surviving a change in the population it was derived
  from. Zero matches must be able to CLEAR a stamp, and clearing it must be distinguishable from
  never having computed one (see the `null` vs `[]` note below, which is exactly that distinction
  already in the storage).

  **Cheap mitigation shipped meanwhile:** the drawer prefers the LIVE assessment fixes over the
  stamped ones when an assessment is loaded, so the two halves of one screen agree. The posture
  table, which loads no assessment, still shows the stamped value — a display preference, not a
  repair, and the 25 remain visible there.

  **`null` vs `[]` — a REAL distinction, deliberately preserved (corrected 2026-09-22).** It was
  briefly normalized to `[]` so one SQL query would stop failing; the user rejected that, and
  inspection showed the semantics were already load-bearing:

      null  the card carried no fix versions at all      — NOT COMPUTED
      []    fixes existed and none applies here          — COMPUTED, NOTHING APPLICABLE

  `selectFixesFor` produces exactly that (nil on empty input, non-nil empty on an empty result),
  and it is the same distinction `unattributed_fixes` reports on the other side: "no fix has been
  published" and "fixes exist and none is yours" are different answers to an operator. The cost is
  paid by the QUERY, not the writer — every `jsonb_array_elements` over this column needs
  `jsonb_typeof(selected_fixes) = 'array'`. Now pinned by test, because the behaviour was
  accidental and nothing asserted it.

- [x] **DEF_AI_DETAIL_HEADER_MANGLES_UTF8 — the AI detail rendered as `zero carriers) â no
  evidence...` in the browser, because a UTF-8 em dash was carried in an HTTP header (found on
  the VM 2026-09-22 in the drawer; FIXED same day).** **LOW — cosmetic, but it lands on the
  operator's screen at exactly the moment the system is explaining itself**; AI-204-1.
  Header values are effectively latin-1 at the browser boundary, so the domain's perfectly good
  UTF-8 arrives mangled — while the SAME sentence, delivered as JSON elsewhere on the page, was
  correct. The transport is the problem, not the text.
  **Fix:** fold to printable ASCII at each HTTP boundary (em/en dashes, smart quotes and ellipsis
  mapped; anything else dropped rather than mangled, since a header is a diagnostic pointer and
  the telemetry keeps the original). Applied in BOTH the Intelligence and Governance adapters —
  duplicated deliberately, because the two are different bounded contexts and may not import each
  other. The reason header needs no folding: it is a closed ASCII taxonomy by construction.

- [ ] **DEF_GOV_RETIRED_ROWS_IN_DECISION_INPUTS — the suppression guard and the signal-driven fix
  selection still read retired components (filed 2026-09-22, spun out of the fix above).**
  **LOW — fail-safe direction, no measured instance.**
  `ProvablyOutOfRange(f.Components(), ...)` decides whether a vendor range can auto-suppress, and
  `selectFixesFor(in.Fixes, f.Components())` picks the fix versions a signal attaches to a
  Finding. Both should read the ACTIVE list for the same reason the projections now do.
  **Why it is LOW and was not bundled:** the current direction is safe. For the guard, an extra
  row makes the all-out-of-range conclusion HARDER, so a stale twin can only block a suppression.
  For fix selection the cost is a fix version advertised for a withdrawn twin — noise in advice,
  never a missed vulnerability. Changing the guard alters when auto-suppression fires, which is a
  governed behaviour and needs its own review, not a drive-by.

- [ ] **DEF_GOV_PROPOSAL_IDENTITY_TOO_COARSE — a vendor proposal id is `(finding, package)`, which
  cannot represent N product-scoped statements for one package (filed 2026-09-21 by user decision;
  blocks the 8 miscited proposals).** **MED, and it is the SAME CARDINALITY SHAPE as
  DEF_VEX_COVERING_FIRST_MATCH** (see CONVENTIONS **R5**); EDR-VEX-02 D7 + EDR-GOVERNANCE-01.
  **The blocked case, measured.** Eight standing proposals have the right conclusion and cite the
  wrong statement: Red Hat said `compat-libtiff3` is not affected in RHEL 7 **and** in RHEL 8, the
  old first-match code cited RHEL 7, and the proposal's words still say so even though the EL 8
  statement is what covers the `3.9.4-16.el8_10` build. The fixed selection cannot repair them —
  the id is already taken, so a re-raise is `ErrDuplicateProposal` and a no-op.
  **The design question, and it is not "how do we reword eight rows".** Per the user: *is the
  proposal an assertion about a package, or about a package + vendor statement + applicability
  scope?* Given everything EDR-VEX-02 established, it should be the latter **if** vendor VEX is
  allowed to produce separate scope-aware proposals. That is the decision to take first.
  **Consequences either way, so the choice is real:**

      id = (finding, package)                     ← today
          └── one vendor proposal per package, whichever statement won
                └── cannot reword; cannot represent two scopes; dedup is accidental

      id = (finding, package, scope)
          └── one proposal per product-scoped statement
                └── rewordable; N proposals where N products speak
                      └── but: does a reviewer want 6 rows for one package?

  The second shape is more truthful and noisier, and the noise is the thing to measure before
  committing — the estate has packages with statements for RHEL 5/6/7/8/9/10 at once.
  **Explicitly NOT to be worked around:** do not mutate the eight proposals in place to make the
  UI text correct. The user's instruction is to settle proposal identity first, then reject and
  recreate the affected eight **through the proper event path**. Rewriting them would be a second
  un-audited history, the same objection that kept the 138 attributions untouched.
  **Mitigated meanwhile:** the drawer shows every vendor statement with its own scope and Themis's
  determination (D2), so a reviewer opening one of the eight sees the applicable EL 8 statement
  marked `applies here` beside the proposal's stale wording. Misleading, not dangerous.

- [x] **DEF_GOV_RELEASE_SCOPE_FROM_FINDING — the release's product scope was derived from ONE
  FINDING'S components instead of from the release, so a placeable release reported as unplaceable
  (found + MEASURED 2026-09-21 on the deployment, immediately after D11 shipped; FIXED same day as
  EDR-VEX-02 D12).**
  **HIGH, FALSE-NEGATIVE path — severity CORRECTED upward during implementation.** It was filed as
  "MED, a lost distinction, not a false negative". That was wrong: running the guard test against
  the pre-fix code shows the `enterprise-linux 8` statement ALSO reported `not_comparable`, so a
  vendor clearance that genuinely covered the release could never raise a proposal. Same class as
  DEF_VEX_COVERING_FIRST_MATCH, reached by a different route, and bounded by the 49 Findings below.
  **Measured, not inferred.** On release `7bc21a1b`, **688 of 721** components carry an `elN`
  marker — the release is unambiguously `enterprise-linux 8`. A Java Finding on that same release
  reports:

      xbean     | enterprise-linux | 9 | not_comparable   ← should be not_applicable (9 != 8)
      resteasy  | enterprise-linux | 9 | not_comparable   ← should be not_applicable
      jenkins   | (none stated)    |   | unknown          ← correct
      spring-web| camel_quarkus    | 3 | not_comparable   ← correct, a genuinely other product

  **Estate-wide population: 49 Findings** are unplaceable from their own components while their
  release IS placeable (one query, both numbers below).
  **The mechanism.** `applicabilityOf` iterates `f.Components()` — **the Finding's** matched
  components — and calls `ScopeFromRPMRelease` on the first one. A Finding whose matched components
  are all Maven/PyPI/npm therefore places nothing, even when the release around it is 95% rpm. The
  release's OS identity is a property of the RELEASE, Themis already holds it, and this lookup
  never sees it.
  **Why it is not DEF_VEX_NONRPM_RELEASE_UNPLACEABLE.** That one is a real gap: a release with no
  distribution packages at all genuinely cannot be placed. This is the opposite — the information
  EXISTS and is not being asked for. Fixing this does not need a scope model for language
  ecosystems; it needs the right query.
  **Not a false negative, which is why it is MED and not HIGH.** Both verdicts are non-clearing, so
  nothing is wrongly suppressed and no proposal changes. What is lost is exactly the distinction
  D11 was created to make: a reviewer sees "cannot compare" where the truth is "Red Hat spoke about
  RHEL 9 and you run RHEL 8" — a statement they could act on. D11 separated two meanings of
  `unknown` and this quietly pushes a third case into the wrong one of them.
  **The design question (do not skip to the fix).** Where should the release scope come from?

      (a) an in-context query across the release's OTHER Findings
            └── no cross-context call; Governance already owns every Finding
                  └── but: makes a pure function I/O-dependent, and it is a
                      majority vote over a sample, not an authoritative fact

      (b) the release's inventory, over Evidence's or Registry's read API
            └── authoritative
                  └── but: a cross-context read on a hot path, and it must
                      fail-safe to today's behaviour when unreachable

      (c) stamp the release scope onto the Finding when it is opened
            └── cheap at read time
                  └── but: a Finding is opened before the release is fully
                      correlated, so the stamp can be wrong and go stale —
                      the exact shape of the generation-stamp problems already
                      fixed twice this month

  **Measured before choosing (R4), and the measurement shaped the rule.** The release resolves
  cleanly — 688 at `el8`, 33 with no marker, **zero conflicts** — but a release CAN legitimately
  straddle majors (a container built FROM one base with packages from another), so the resolver
  returns a scope only when the release yields **exactly one** major. Several is not a tie to
  break: choosing the most common would assert a fact nobody established. That removed the need to
  measure every release before shipping, because the code is correct either way.
  **Chosen: option (a)**, the in-context query, with narrow evidence first — the Finding's own
  components are consulted before the release, so a Finding that already placed its release keeps
  exactly the scope it had. **Additive by construction:** this can fill in a verdict that was
  `not_comparable` and can never move one that was `applicable` or `not_applicable`.
  Option (c) was rejected on the spot: a Finding is opened before its release is fully correlated,
  so a stamp would be wrong and then stale — the generation-stamp shape already fixed twice this
  month. Option (b) stays available if an authoritative answer is ever needed; (a) needs no
  cross-context call because Governance already owns every Finding.
  **One resolution rule, shared by the raise path and the assessment projection** — a drawer and a
  decision that disagreed about one statement would be worse than either answer alone. Derived in
  Go by `ScopeFromRPMRelease`, never by an SQL regex: a second implementation of "what major is
  this build" would be a second thing to keep correct. A repository error degrades to today's
  behaviour rather than failing the fold.
  **Does NOT close DEF_VEX_NONRPM_RELEASE_UNPLACEABLE** — a release with no distribution packages
  at all still cannot be placed, and should not be.

- [ ] **DEF_VEX_NONRPM_RELEASE_UNPLACEABLE — a non-rpm release cannot be placed against a vendor
  product scope AT ALL, so every vendor statement about a PyPI/npm/Maven component resolves
  `not_comparable` however clear the vendor was (filed 2026-09-21 by user decision; kept SEPARATE
  from DEF_VEX_UNKNOWN_CONFLATES_TWO_UNCERTAINTIES).** **MED, product-scope model gap**;
  EDR-VEX-02 D11 makes it legible, and deliberately does not close it.
  **Why it is its own problem.** D11 fixed the *semantic conflation* — `unknown` no longer means
  two things. It did nothing about the underlying inability:

      unknown  ≠  not_comparable              ← D11 fixed this
      PyPI component  ↕  Red Hat product scope ← this is untouched

  **MEASURED POPULATION: ZERO. Corrected 2026-09-21 — the evidence originally filed here was
  MISATTRIBUTED.** This entry cited 3 of 138 rejections (`spring-web` against "Apache Camel 4 for
  Quarkus 3", `setuptools` against "Quarkus Native builder", one `python3.12`). Those rows were
  produced by `DEF_GOV_RELEASE_SCOPE_FROM_FINDING`, not by this gap: the release scope was read
  from one Finding's components, so a Java Finding on a 688/721-rpm release placed nothing. With
  that fixed all three resolve to `not_applicable`, and a census of the estate returns **3
  releases, all resolving to a single major, 0 with no distribution packages, 0 straddling**.
  **So the same three rows were used to justify two issues and only one of them was real** (R4c).
  **The condition that would make this real**, and it is a matter of what gets uploaded rather
  than of Themis: a release whose SBOM contains **no distribution packages at all** — a pure-Java
  or pure-Python container image, a language-only application manifest. The release side places
  from an rpm `elN` build (`ScopeFromRPMRelease`), and a Maven artifact has no such thing, so no
  amount of vendor clarity would help. Nothing on this estate looks like that today.
  **Status therefore: a known MODEL LIMITATION with no measured instances, kept open deliberately
  and NOT to be designed against until one appears** — "don't solve an unmeasured problem". The
  first pure-language release uploaded is the trigger to revisit.
  **The real question** is what a release's product scope even IS when its components are not
  distribution packages. A release is not one product: a Rocky 8.10 host running a Python app has
  an OS scope AND a language-ecosystem context, and Red Hat's statements about Quarkus or Camel
  images are about a third thing again. Modelling that is a scope-model design question, not a
  resolver fix, and **R4 applies**: measure the population before designing the rule.
  **Do not close this by loosening `not_comparable`** into a mismatch. A component Themis cannot
  place is not a component the vendor spoke about — asserting otherwise would be the same class of
  error D4 exists to prevent.

- [x] **DEF_VEX_UNKNOWN_CONFLATES_TWO_UNCERTAINTIES — `MatchScope` returned `unknown` when EITHER
  side was unplaceable, so "the vendor named no product" and "our release carries no rpm marker"
  reached a reviewer looking identical (found 2026-09-21 in the `vex-reject-inapplicable` dry run;
  FIXED same day, decided by the user: fix it, and do NOT loosen `unknown`).**
  **MED, decision-surface precision**; now **EDR-VEX-02 D11**.
  **Fixed** with a fourth state, `not_comparable`: the vendor side is tested FIRST, so `unknown`
  always means "the statement could not be placed" and `not_comparable` always means "the
  statement was placed, the release was not". Both-unplaceable resolves to `unknown` — unreadable
  evidence is the deeper gap. `applicabilityOf` now delegates the whole determination to
  `MatchScope` (passing a zero release scope) instead of short-circuiting to `unknown` itself,
  which is what had erased the distinction on the governance side.
  **Four surfaces updated, and the dashboard one was a trap:** `applicabilityChip` falls through
  to "scope unknown" for any unrecognised value, so a new state without its own branch would have
  rendered as the very word the fix exists to stop using. Also the API enum (spec-first,
  regenerated), and the reject script's summary, which now reports three groups instead of two.
  **Non-clearing by construction:** every governance check compares against `ScopeApplicable`, so
  a fourth state cannot become a suppression — asserted directly rather than left as a reading of
  the code. A new word is not a new escape hatch.
  **Name chosen after inspecting all usages, as the user required.** `not_comparable` describes the
  RELATION, keeping Governance's word for an operand ("release") out of a kernel value object, and
  it survives if the comparison ever becomes genuinely two-sided. The human-facing text carries the
  cause instead: the chip reads "release not placeable".
  **Still open, deliberately separate (the user's instruction):** Themis cannot place a non-rpm
  release against a vendor product scope AT ALL. This makes that gap legible; it does not close it.
  **The measured case.** Three of 138 rejections came back `unknown` rather than
  `not_applicable`, and one of them is:

      spring-web → "Red Hat build of Apache Camel 4 for Quarkus 3"  [unknown × 6]

  Red Hat's side of that comparison is **perfectly clear** — an unambiguous, readable product. It
  is *Themis's* side that could not be placed: a Maven `spring-web` carries no `.elN` build, so
  nothing on the Finding says which distro major the release is. The same `unknown` is returned
  when the vendor supplies no CPE at all, which is a feed gap and permits no conclusion whatever.
  **Why that matters, in the EDR's own terms.** D4 exists because *"I know this does not apply"*
  and *"I cannot determine whether this applies"* are different statements and collapsing them
  hides a broken resolver behind reasonable-looking numbers. This is the identical mistake one
  level down: `unknown` now carries two states a reviewer would act on differently.

      vendor scope readable, release unplaceable
          └── "Red Hat spoke about a Quarkus builder image; our component is a Java library"
                → a human rejects this instantly; it is INFORMATION, not uncertainty

      vendor scope unreadable
          └── "Red Hat named no product"
                → nothing can be concluded; this is the real epistemic gap

  **Shape of a fix, if taken:** `ScopeMatch` gains a state distinguishing which SIDE failed (the
  release side, the vendor side, or both) — or `MatchScope` returns the failing side alongside the
  verdict. Both are API changes to a kernel value object, and the enum is already load-bearing in
  the read API, the dashboard chip and the reject script, so the naming deserves the same care D3
  got. **Do not "fix" this by loosening `unknown`** — that is the temptation D4 already warned
  about.
  **Scope note:** this is a precision gap in a decision surface, not a false negative. Nothing is
  suppressed wrongly: every non-`applicable` verdict blocks a raise, and a blocked raise keeps the
  Finding open. The cost is a reviewer unable to tell an obviously-irrelevant vendor statement
  from an unreadable one.
  **Related:** the underlying inability to place a non-rpm release against a vendor product scope
  at all — a pypi/npm/maven component has no distro major — is the larger gap this sits on, and it
  is not addressed anywhere yet.

- [x] **DEF_VEX_SCOPE_STALE_TWIN — a statement observed before the scope existed stays in the
  view forever beside its scoped re-observation, and renders as `unknown` (found 2026-09-21 in the
  VM output for the two defects above, FIXED same day).** **MED, MISLEADING-DISPLAY + it hid the
  validation metric**; EDR-VEX-02 D4/D8/D10.
  **The symptom.** After deploying the codec fix and letting the Red Hat sweep heal every card,
  the scope distribution was a real spread (enterprise-linux 5–10, plus ~30 non-OS Red Hat
  products) — **but `(none)` was still the largest bucket at 1594 of ~3100 statements.** That is
  precisely the number EDR-VEX-02's validation order says to STOP on, because a large `unknown`
  population is supposed to mean the resolver is not placing scopes.
  **It was not the resolver.** The reconciled view is the UNION of every applicability Proposal
  ever appended (`appSet[*p.applicability]`), and a Proposal is immutable. So every statement
  observed before the scope was readable stays in the union permanently, sitting beside the same
  assertion re-observed with its scope. The estate's history holds three generations — the
  original one-per-package statements, the multi-product statements from the sweep that ran while
  the codec was still dropping the field, and the scoped ones — and the first two collapse into
  each other but never into the third.
  **Why it is a defect and not just noise.** A scope-less row reads as applicability `unknown`,
  which per D4 means *"Themis cannot determine whether this applies."* That is false when the
  twin beside it determines exactly that. The row asserts an uncertainty that no longer exists —
  and it made the operator's own validation query unreadable, history masquerading as a broken
  resolver.
  **Fixed** as a reconciliation rule on the derived view: a statement with an EXACTLY empty scope
  is dropped when an otherwise identical statement (same package, status, justification, to the
  character) carries a known scope. **No record is discarded** — D8 governs the append-only
  Proposal, which is untouched; this is the view deciding which evidence wins, which is what
  reconciliation is for, and it is the same shape as the legacy fixed-version fallback:
  strictly-less-informative legacy data degrades rather than competing. A statement Red Hat
  genuinely publishes with no readable CPE has no scoped twin, survives, and still reads
  `unknown` — the distinction D4 exists to protect, asserted by its own test.
  **Open, and deliberately NOT folded in:** how many of the **146** standing vendor proposals rest
  on a statement that is `not_applicable` to this estate. They were raised before EDR-VEX-02 with
  no scope check at all, and this change blocks new ones without withdrawing old ones. Retiring
  them is KN-SCAN-4(b)'s problem shape and needs a decision, not a guess.

- [x] **DEF_VEX_COVERING_FIRST_MATCH — an inapplicable vendor statement blocks an APPLICABLE one
  for the same package, because selection is still by array position (found 2026-09-21 while
  verifying EDR-VEX-02 D7, FIXED same day).** **HIGH, FALSE-NEGATIVE path** — this one suppresses
  a legitimate vendor clearance, where DEF_VEX_SCOPE_CODEC_DROP only lost information.
  **The case.** Red Hat states `httpd` `not_affected` for **RHEL 7** and for **RHEL 8**. Before D7
  the dedup key was the package name alone, so exactly one survived; now both are kept — and the
  reconciled view sorts by package → status → justification → scope, so **major 7 comes first**.
  `coveringStatement` returned the first statement whose package the Finding covered,
  `applicabilityOf` correctly found it `not_applicable` for a Rocky **8.10** release, and the
  raise was blocked — **discarding the RHEL 8 statement directly behind it, which applies
  exactly.** No proposal at all: measured as 0 raised where 1 was owed.
  **This is two correct halves composing into a defect.** Keeping every product (D7) is right.
  Blocking what does not apply (D2) is right. First-match selection was harmless only while
  exactly one statement per package existed — the very property D7 removed. D7's own text names
  the requirement (*"`coveringStatement` must then select among the statements covering a
  Finding's package by APPLICABILITY, not by array position"*) and the first half shipped without
  the second.
  **Fixed** by selecting the first covering statement whose scope is `applicable`, falling back to
  the first covering statement only so the block is reported against a statement really present
  (D2's visible half stays truthful). Guarded both directions: an applicable statement behind an
  inapplicable one now raises, and a package with three inapplicable statements still raises
  nothing. Verified by stashing the fix — the test reports 0 proposals.
  **Worth noting about the detection:** no test failed. The existing suite covered "one applicable
  statement raises" and "one inapplicable statement blocks", and both stayed green — the defect
  lives only in the interaction of two statements for one package, which is a case that could not
  exist before D7. A change that alters CARDINALITY needs its tests re-derived, not just re-run.

- [x] **DEF_VEX_SCOPE_CODEC_DROP — the store codec dropped `Applicability.Scope`, so every vendor
  statement reloaded scope-less (found live 2026-09-21 on the VM, FIXED same day).** **HIGH,
  self-inflicted regression in VEX-SCOPE-1**; EDR-VEX-02 D5.
  **The symptom, measured on the VM after deploying `0fb8784`:** the scope-distribution query
  returned one row — `(none)||1844` — i.e. the statement count had nearly doubled from 947
  (correct, see below) while **every single statement still reported an empty scope**. Every
  other half of the chain was present and correct: the feed ACL parsed the CPE, the domain
  carried the field, the read API emitted `scope_family`/`scope_major`, the event payload carried
  it, and Governance decoded it. Only persistence dropped it.
  **The mechanism.** `internal/knowledge/adapters/store/codec.go` has TWO applicability DTOs —
  the materialized `viewDTO` and the append-only `proposalPayloadDTO` — and neither gained a
  scope field. So the scope was computed on every fold and discarded on every save.
  **Why it is worse than a missing display field.** The comment immediately above `viewDTO`'s
  trust fields states the rule this violated: *"These MUST round-trip: the view is reloaded
  before every fold, so a dropped field decodes as empty, gets recomputed, and the aggregate
  reports a spurious view change on every single fold — firing a duplicate FaultlineEnriched each
  time."* The warning was written for the trust fields and applies verbatim to any view field;
  writing a new one without reading it is the actual lesson.
  **Fixed** by adding flat `scope_family`/`scope_major` to both DTOs (flat, not nested, for the
  reason the read API is flat: a half-populated object must not read as an established scope).
  Guarded by three tests, and the integration one asserts **convergence**, not presence:
  re-folding an identical statement three times must produce NO new `FaultlineEnriched`, which is
  the property that was actually broken. Verified by reverting the encode line — the test fails.
  A statement stored before the field decodes with an empty scope, which reads downstream as
  applicability `unknown` and therefore cannot suppress: the fail-safe direction.
  **On the 947 → 1844 doubling: that is EXPECTED and is EDR-VEX-02 D7 working.** The old dedup
  key was the package name alone, so exactly one product's statement survived per (CVE, package)
  and which one was decided by array order in Red Hat's JSON — the arbitrariness VEX-SCOPE-1 was
  filed for. The key is now `(package, CPE)`, so a CVE where Red Hat states `httpd` for RHEL 7, 8
  and 9 keeps all three. Roughly two products per package across the estate is the doubling.

- [x] **VEX-SCOPE-1 — a vendor `not_affected` statement is stored with NO product scope, and the
  surviving statement is chosen by DOCUMENT ORDER (filed 2026-09-17, MEASURED on P1; found by the
  user reading a drawer).** **MED-HIGH, false-negative path**; EDR-VEX-01 Phase 2/3.
  **The symptom:** the drawer on a **Rocky 8.10** estate shows the vendor proposal
  *"not_affected for httpd (Red Hat: not affected in Red Hat Enterprise Linux 7)"*. RHEL 7 is not
  what this estate runs.
  **The mechanism, read from the code.** `domain.Applicability` is `{Package, Status,
  Justification}` — **there is no product or stream field.** Red Hat's Hydra document lists
  `PackageState` PER PRODUCT (RHEL 5/6/7/8/9/10, plus Hardened Images, Software Collections,
  JBoss, Ansible, OpenShift, Satellite, RHV, OpenJDK…), and `redhat_client.go` dedups them with
  `seen := map[string]struct{}{}` keyed on **the package name alone**. So exactly one product's
  statement survives per (CVE, package) and **which one is decided by array order in someone
  else's JSON**. The product name is preserved only as display prose, via
  `productSuffix` → `" in Red Hat Enterprise Linux 7"`.
  The code documents the gap itself: *"The per-EL-stream verdict precision (rhel-8 vs rhel-9) is
  PR3; here the statement keys on the package name"*. Dedup-by-package makes it worse than
  imprecise — it makes it **arbitrary**, and it discards every other product silently.
  **Measured distribution of surviving statements (≈907 total):**

  | product | statements | relevant to a Rocky 8.10 estate |
  | --- | --- | --- |
  | RHEL 6 | **207** | no — EOL |
  | RHEL 7 | **193** | no — EOL |
  | RHEL 10 | 130 | no |
  | **RHEL 8** | **90** | **yes** |
  | RHEL 9 | 87 | no |
  | Hardened Images · Software Collections · JBoss · Ansible · OpenShift · Satellite · RHV · OpenJDK | ~170 | no |
  | RHEL 5 | 30 | no — EOL |

  **So ~90% of the surviving statements are scoped to products this estate does not run.**
  **CORRECTED 2026-09-18:** an earlier note here inferred that "Hydra evidently lists
  oldest-first" to explain RHEL 6 winning 207 times against RHEL 8's 90. **That inference is
  wrong** — a sampled document's first `package_state` entry is `OpenShift Pipelines`, not an old
  RHEL. The array order is arbitrary product order. The defect is unchanged (dedup by package name
  keeps one entry and which one is decided by array position), but the distribution above is a
  measurement while the explanation for it was speculation.
  **Why it is a false-negative path and not cosmetic:** a reconciled `not_affected` raises a
  system suppression Proposal on the Findings whose component it covers (EDR-VEX-01 — "gathered,
  not obeyed"). It never auto-suppresses by itself, but a policy MAY auto-accept it, and the match
  is on package name only — so an EOL-major statement can retire a live el8 finding.
  **IMPACT MEASURED 2026-09-17 — ARMED, NOT FIRED. Severity confirmed MED-HIGH, not HIGH.**

  | | |
  | --- | --- |
  | accepted `not_affected` | **26** — of which EOL-scoped: **0** |
  | proposed `not_affected` | 171 — of which EOL-scoped: **60** |
  | `system` `not_affected` accepted | **24** |

  **No finding has been wrongly suppressed.** But that is not the same as safe, and the reason it
  has not fired is UNKNOWN, which is the part that matters: **24 `system` `not_affected` proposals
  WERE auto-accepted**, so the auto-accept path demonstrably works on this estate. Why it accepted
  those 24 and none of the 60 EOL-scoped ones is undetermined — candidate explanations include an
  additional policy condition, a trust-class bar (EDR-TRUST-01 T4), or simple arrival timing.
  **Until that is established, "it has not fired" is not evidence that it will not.** 60 live
  suppression proposals scoped to RHEL 5/6/7 are sitting in the queue against an el8 estate, and
  each is one policy change or one human click away from retiring a real finding.
  **SUB-QUESTION RESOLVED 2026-09-17 from the code — it is a GUARD, not luck, and it is named.**
  The wired policy is `AutoAcceptObservedNotAffectedPolicy`, which `RequiringEvidence(TrustObserved)`.
  A vendor VEX applicability proposal is hard-coded `value.TrustAsserted` (*"not reproducible: a
  declaration or judgment Themis cannot re-derive"*), and `evidenceMeetsFloor` tests
  `MaxTrust(actual, required) == required` where `MaxTrust` returns the WORST class
  (Observed < Asserted < Inferred). `MaxTrust(Asserted, Observed) = Asserted ≠ Observed`, so the
  floor is **not met** and the proposal is never auto-accepted. The composition root announces it
  at startup: *"auto-accept policy enabled: system-raised not_affected on observed evidence only
  (vendor VEX is Asserted and still waits for a human)"*.
  **CONFIRMED from the accepted rationales 2026-09-17 — not one accepted proposal came from the
  vendor VEX path:**

  | rationale | count | path |
  | --- | --- | --- |
  | "every matched component version is outside the reconciled affected range" | **23** | version-range (Observed) — `reactToVersionRange`, EDR-TRUST-01 T5 |
  | "CVE withdrawn or rejected upstream (Faultline superseded)" | 1 | supersede |
  | "seed precedent for autonomy test" | 1 | test seed |
  | "Test: Not reached in our build" | 1 | human / test |

  So the guard holds in code AND in data: the Observed floor has never admitted an Asserted
  vendor statement on this estate. The code reading and the measurement agree, which is the
  standard this entry should be held to before anyone changes the policy.

  **THE DEFECT IS THEREFORE A HUMAN-DECEPTION RISK, NOT AN AUTOMATION ONE — severity stays
  MED-HIGH but the mechanism is different from what was first filed.** Nothing auto-suppresses
  on these. The exposure is:
  (1) **a human reads *"Red Hat: not affected in Red Hat Enterprise Linux 7"* on an el8 estate and
  accepts it** — and vendor statements are exactly the kind of evidence a reviewer trusts; and
  (2) **one policy change** (`THEMIS_GOVERNANCE_AUTOACCEPT` lowered to accept Asserted, or a new
  rule without an Observed floor) would suppress all 60 at once.
  **There is no cheap display-only win.** The product IS already rendered — that is how the defect
  was spotted — so the gap is not visibility but the absence of a *comparison*: nothing checks the
  statement's product against the release's own distro major, and nothing can, because the product
  is not a field. Extracting it from the justification string is explicitly forbidden (it would be
  deriving scope from a display string, the same error class as deriving identity from a name).
  **So the domain change IS the fix**, and it stays design-first / Must-ask.

  ---
  **SPECIFICATION CONSTRAINT (agreed 2026-09-18) — THREE CONCEPTS, KEPT SEPARATE.** Whatever is
  decided about the two open choices below, the shape must preserve:

      Statement
         ├── what the vendor ASSERTED      (evidence — immutable, theirs)
         ├── product SCOPE                 (what the vendor said it covers)
         └── APPLICABILITY to this release (Themis's determination)
                   ├── applicable
                   ├── not applicable
                   └── unknown

  **Applicability SHALL NOT be encoded by modifying or interpreting the vendor's original
  statement.** That keeps two different sentences distinguishable forever:

  - *"Red Hat said httpd is not affected in Red Hat Enterprise Linux 7."*
  - *"Themis determined that statement does not apply to this Rocky 8.10 release."*

  **What this forbids concretely**, because each is a tempting shortcut: rewriting the
  justification text to append "(does not apply here)"; dropping the statement so only Themis's
  conclusion survives; reusing the vendor's `Status` field to carry Themis's determination; or
  inferring the scope by parsing the justification prose (already forbidden above — it is
  deriving scope from a display string).
  **The third applicability value is load-bearing.** `unknown` must exist alongside applicable /
  not-applicable, for the same reason the Attribution Gap is not a verdict
  (EDR-ATTRIBUTION-01 D1/D2): a product string Themis cannot place — "Red Hat Software
  Collections", "JBoss Core Services" — yields *no determination*, which is a different statement
  from "does not apply" and must not be collapsed into it.
  **It is the same invariant the codebase already holds, one level down:** Domain Invariant 3
  ("Gathering Is Not Knowing") keeps gathered Information from becoming Knowledge by arrival;
  EDR-VEX-01 keeps vendor VEX *gathered, not obeyed*. This extends both to the statement's SCOPE:
  external evidence stays evidence, and Themis determines its applicability rather than rewriting
  it.

  ---
  **SPECIFIED 2026-09-18 as [`EDR-VEX-02`](engineering/decisions/EDR-VEX-02.md) (D1–D8) — that
  document is now the reason of record; the evidence below is what it rests on.**
  Refinement settled the same day: with the CPE available, a positively-read different product
  (`cpe:/a:redhat:openshift_pipelines:1`) is **`not_applicable`**, not `unknown`. `unknown` means
  epistemic uncertainty — malformed, absent or unclassifiable scope — never product mismatch.

  **BOTH DECISIONS SETTLED 2026-09-18. This entry moves from decision stage to specification.**

  | question | decision |
  | --- | --- |
  | Mismatched vendor VEX | **Show it, mark `not_applicable`, BLOCK its use for Finding disposition** |
  | RHEL 8 → Rocky 8.10 | **Applicable**, through established RHEL-family major-version equivalence |
  | Unknown product scope | **`unknown`** — never silently converted to `not_applicable` |
  | Vendor `Status` | Immutable vendor assertion; **never** reused to carry Themis's applicability |
  | Justification | **Never** mutated to encode Themis's conclusion |
  | Original statement | **Never** discarded merely because its scope does not apply |
  | Scope recovery | **Structured data only; never parse prose** |

  **D1 — show and block.** A vendor statement stays part of the evidence record even when its
  product scope does not apply. The reviewer sees three separable facts:

      Vendor said:        not_affected on Red Hat Enterprise Linux 7
      Themis determined:  that statement does not apply to this release (Rocky Linux 8.10)
      Finding:            unaffected status NOT established

  and cannot use it to clear the Finding. **"Show and block" must not render like an active,
  applicable statement** — the applicability state is visually AND semantically explicit. The
  mismatched statement is **not "ignored"**: it is *a valid vendor assertion with
  `not_applicable` scope*, which keeps "no vendor statement exists" distinguishable from "a
  statement exists and Themis determined its scope does not apply".

  **D2 — major-level equivalence within the RHEL-compatible family, NOT string matching.**
  Explicitly not `contains("RHEL") && contains("8")`. Applicability is evaluated on a structured
  scope — conceptually a distribution FAMILY plus a MAJOR version — so `Red Hat Enterprise
  Linux 8` and `Rocky 8.10` both reduce to *(enterprise-linux family, 8)* and match, while RHEL 7
  and RHEL 9 do not. Exact domain names are an implementation choice; the semantic rule is that
  applicability is evaluated at family + major-release level, never by product-string equality.
  This is the equivalence Themis already relies on twice: the rocky feed skipping RLSA as a 1:1
  RHSA clone (EDR-VEX-01 D11), and `RPMReleaseMajor` reducing `el8.10.0` to major `8`.
  **Consequence for unplaceable products** — `Red Hat Software Collections`, `JBoss Core
  Services`, `Hardened Images` carry no major version Themis can establish from structured scope,
  so they are `unknown`, and `unknown` is **not** `not_applicable`.

  **THE ONE OPEN IMPLEMENTATION INPUT — is a structured scope even available?** D2 requires
  structured data, and the current DTO does not read any: `PackageState` is
  `{product_name, fix_state, package_name}`. The CPE **is** read on `AffectedRelease`
  (`redhatIsMainStream` already parses it for EUS/AUS/E4S/TUS), but not on the `not_affected`
  entries. So before writing the domain change, establish whether Hydra's `package_state` entries
  carry a `cpe` (e.g. `cpe:/o:redhat:enterprise_linux:8`):

      curl -s https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2023-31122.json \
        | jq '.package_state[0]'

  **ANSWERED 2026-09-18 — the CPE IS present and simply unread.** A sampled entry:

      {"product_name": "OpenShift Pipelines", "fix_state": "Affected",
       "package_name": "httpd", "cpe": "cpe:/a:redhat:openshift_pipelines:1"}

  So **D2 is directly implementable from structured data — no prose parsing is needed**, and the
  DTO gains one field. The CPE is the 2.2 URI form (`cpe:/<part>:<vendor>:<product>:<version>`),
  and Themis already parses this exact shape: `redhatIsMainStream` reads the `AffectedRelease`
  CPE to exclude EUS/AUS/E4S/TUS.
  Extraction is then structural: product `enterprise_linux` identifies the RHEL family, and the
  version field carries the major (`cpe:/o:redhat:enterprise_linux:8` → family enterprise-linux,
  major 8), which reduces to the same pair as the release's own `el8` from `RPMReleaseMajor`.
  **This was the THIRD instance in one session of structured evidence being present-but-unread**
  — after `ps.ProductName` (read, then flattened into prose) and the SBOM's 6384 `cpe23Type`
  refs (dropped by the parser's PACKAGE-MANAGER-only filter). The pattern is consistent enough
  that "the field is not there" should be treated as a claim needing evidence.

  The measured facts above (the Observed floor holding in code and data; 23 of 26 accepted
  proposals coming from the version-range path) are settled and are not to be re-derived.

  ---
  **IMPLEMENTED 2026-09-21 — all six steps, in the decided order.**
  1. `PackageState` reads the `cpe` (present all along, simply unread).
  2. The vendor's `Status`/`Justification` are untouched; a test asserts a blocked statement is
     neither mutated nor discarded.
  3/4. `value.ProductScope` + `ScopeFromCPE` + `ScopeFromRPMRelease` + `MatchScope` — product
     classified BEFORE any version is interpreted (D5), with `openshift_pipelines:1` as an
     explicit test that a non-OS version is never read as an OS major.
  5. Governance blocks a non-applicable statement **structurally**: a Proposal is the only thing
     that can clear a Finding, so declining to raise one makes the statement unusable by policy
     AND by a human, with no new "blocked" state to get wrong. `unknown` is blocked too.
  6. The drawer gains a **Vendor statements** section showing the vendor's words, the scope the
     VENDOR stated, and Themis's determination in three separate columns — reached through the
     existing assessment endpoint, which composes Finding + card. Without it a blocked statement
     would have DISAPPEARED (it raises no proposal), making "Red Hat said nothing" and "Red Hat
     spoke about another product" look identical.

  Also landed: D7's dedup key gains the product, so array position no longer picks the survivor;
  the reconciled view's sort gains a scope tiebreak with a determinism test (two statements for
  one package can now differ only by scope, and the view is compared for equality).
  **Four existing tests needed their PRECONDITIONS fixed, not their expectations** — they used
  components with no `elN` marker and statements with no scope, so the release was unplaceable and
  the new rule correctly blocked them. The BUG-1 convergence test and the Asserted-trust test are
  about other things entirely; each now carries a placeable release with a comment saying so.
  **NOT live-verified.** Validate in the order EDR-VEX-02 sets: the `unknown` population FIRST,
  and if it is unexpectedly large, STOP — that means the resolver is broken, not that `unknown`
  should be loosened.
  **Fix shape to decide (design-first — a domain model change):** give `Applicability` a product/
  stream scope and keep one statement PER (package, product) instead of collapsing to one per
  package; then match a statement to a Finding only when its scope matches the release's own
  distro major. The scope is already in the source document — `ps.ProductName` is read and then
  thrown into prose. **Do NOT fix it by parsing the justification string**; that is the same
  mistake as deriving identity from a name.
  **Related but distinct:** this is about the vendor statement's SCOPE, whereas EDR-VEX-01
  Phase 3's same-EL-stream rule already scopes the *fixed-version verdict* correctly (measured
  working today on the pip cards: el9/el10 bounds correctly declined against an el8 install). The
  fix bounds carry their stream in the NEVRA; the applicability statement does not carry its
  product at all. **Dep:** none. **Scope:** MEDIUM (domain + ACL + matching).

- [x] **ATTR-CPE-1 — the CPE acquisition experiment: RUN 2026-09-17, NEGATIVE RESULT (filed and
  closed the same day,
  [`EDR-ATTRIBUTION-01`](engineering/decisions/EDR-ATTRIBUTION-01.md) D7/D8).** MED, evidence
  acquisition — **an experiment, not a fix.** The estate's SBOM carries no `cpe23Type` external
  ref, but that is a property of how the artifact was GENERATED, not proof CPE cannot exist. Syft
  can emit them. If it does, `cpe:2.3:a:apache:http_server` beside `pkg:rpm/rocky/httpd` makes the
  `http_server`↔`httpd` synonym **deterministic**, with no Themis-maintained synonym dictionary —
  the line every reviewer of this arc has refused to cross.
  **Phase B is read-only:** regenerate ONE SBOM with CPE refs and measure whether httpd carries
  its Apache CPE. Changes nothing.
  **Six preconditions must ALL hold before CPE becomes an identity mechanism** (D7): (1) Syft
  emits the expected CPE for httpd · (2) it survives the SBOM parser · (3) Themis retains it
  through the identity path · (4) NVD's CPE representation normalizes to the same identity ·
  (5) it holds for more than httpd · (6) a missing or wrong CPE fails SAFE rather than creating a
  false match.
  **Do NOT declare `PURL → CPE → metadata → name` a normative hierarchy before then** (D8) —
  that would repeat the mistake EDR-ATTRIBUTION-01 exists to correct.
  **The single question phase B answers, and nothing more:** *when CPE is actually present in the
  SBOM, does it provide sufficient deterministic identity evidence to bridge the carrier and the
  installed component?* Smallest useful controlled case — one SBOM, one component:
  `httpd` carrying BOTH `pkg:rpm/rocky/httpd@…` and `cpe:2.3:a:apache:http_server:…`.
  **Do NOT infer success from Syft emitting the CPE.** The trace must run end to end —
  SBOM → parser → stored component identity → Knowledge → carrier → correlation → verdict — and
  each of the six preconditions demonstrated, not assumed.

  **PRE-ASSESSED FROM THE CODE 2026-09-17 (no VM needed), and two preconditions already FAIL:**

  | # | precondition | status today |
  | --- | --- | --- |
  | 1 | Syft emits the expected CPE for httpd | **unknown** — this is what phase B measures |
  | 2 | the CPE survives the SBOM parser | **NO.** `purlFromExternalRefs` (`spdx.go`) filters to `referenceCategory: PACKAGE-MANAGER`; a `SECURITY`/`cpe23Type` ref is never read at all |
  | 3 | Themis retains it through the identity path | **NO.** `componentJSON` (evidence store) and `app.InventoryComponent` (Knowledge) carry purl/name/version/ecosystem/source — there is no CPE field anywhere in either |
  | 4 | NVD's CPE normalizes to the same identity | **partly available.** `splitCPE` already parses the criteria string and `cpePart`/`cpeProduct` read indices 2 and 4 — but index **3, the VENDOR, is discarded**, and `apache:http_server` is what makes a CPE↔CPE comparison meaningful rather than a bare-token one |
  | 5 | holds for more than httpd | unknown |
  | 6 | a missing or wrong CPE fails SAFE | unknown — and the one to design for, not discover |

  **What that means for sequencing:** phase B is still the right first step because it is cheap,
  read-only, and gates everything — but a SUCCESS at B implies code work on 2 and 3 before 4 can
  even be tested. Nobody should read "Syft emits it" as "Themis can use it".
  **If any precondition fails, that is a VALID result**, not a setback: CPE insufficient ⇒ no
  deterministic attribution ⇒ the Attribution Gap remains the honest terminal state, and it must
  not prompt another invented synonym mechanism.
  ---
  **RESULT 2026-09-17 — CPE is PRESENT and INSUFFICIENT. Phase B needed no regeneration: the
  evidence was already in the database.**

  | precondition | result |
  | --- | --- |
  | 1 · Syft emits the expected CPE for httpd | **NO.** 6384 `cpe23Type` refs vs 548 purls (Syft 1.42.1) — but httpd gets `cpe:2.3:a:httpd:httpd:…` and `cpe:2.3:a:rocky:httpd:…`, **never `apache:http_server`** |
  | 4 · NVD's CPE normalizes to the same identity | **NO.** NVD's carrier is `apache:http_server`; the SBOM's are product `httpd`, vendors `httpd`/`rocky` |
  | 2, 3, 5, 6 | not reached — 1 and 4 settle it |

  **A GENERATED CPE carries no more identity information than the name it was generated from.**
  Syft derives these heuristically from the package name, so they sit on the SAME side of the
  vocabulary gap as the name: `httpd:httpd` cannot bridge `httpd` → `http_server` because it IS
  `httpd`, re-encoded. CPE moves the synonym problem rather than solving it.
  **Any CPE that could bridge would need an authoritative source not derived from the package
  name** — NVD's CPE dictionary, or a vendor-authored SBOM. That is the alias table with extra
  steps, rejected three times in this arc on the same grounds. **So the Attribution Gap is the
  PRINCIPLED terminal state, not merely the current one.**
  **Scope of the finding, so it is not over-read:** it tests *Syft-generated* CPEs, which is what
  this estate has. It does not prove no CPE could ever bridge — only that one derived from the
  package name cannot, which is a property of the derivation, not of this estate.
  **It also corrected EDR-IDENTITY-01**, which had generalized "no CPE on either httpd twin" into
  "no CPE on this estate / a CPE bridge is unavailable". 6384 refs say otherwise. Same error class
  as the 174-vs-87 count: a narrow observation widened into a structural claim.
  **Dep:** ATTR-GAP-1 was independent of this and is now the only live track. **Scope:** was SMALL
  (phase B); closed.

- [ ] **KN-IDENT-1 — two ENCODINGS of one purl are two identities, so identity comparison is
  string equality over a non-canonical form (filed 2026-09-17, measured on P1).** LOW,
  precision; EDR-IDENTITY-01 follow-up. The same rpm is present in the estate under two
  spellings: `pkg:rpm/rocky/httpd@2.4.37-65.module%2Bel8.10.0%2B40257%2B286895ef.9?arch=x86_64&distro=rocky-8.10&upstream=…`
  (percent-encoded `+`, with qualifiers) and
  `pkg:rpm/rocky/httpd@2.4.37-65.module+el8.10.0+40257+286895ef.9` (literal `+`, no qualifiers).
  Per the purl spec the first is canonical. `value.NewPURL` validates the SCHEME; it does not
  canonicalize, and every identity comparison downstream is string equality — including
  `component_purl`, which is **in the primary key** of `faultline_matches` and of
  `finding_components`.
  **Consequences, in the order they matter:** (1) `ResolveIdentity` collects DISTINCT purl
  strings and abstains above one, so two encodings of one component inside ONE release read as
  ambiguity and the observation stays unresolved; (2) within one release the same component
  could occupy two rows under two spellings.
  **Measured severity: does NOT fire on this estate.** Each of the three releases holding httpd
  carries exactly ONE distinct purl for it (the spellings are in different releases, where
  distinct rows are correct). And the failure direction is ABSTENTION — no wrong resolution,
  just no resolution, surfaced as unresolved — so this is a precision limitation, not a
  correctness defect.
  **HARD CONSTRAINT on any normalization work here, recorded 2026-09-17:** **fix bounds stay
  ECOSYSTEM-SCOPED.** Do not normalize two packaging identities into one merely because they carry
  the same upstream software — Alpine ships Apache httpd as `apache2`, Red Hat/Rocky as `httpd`
  (measured: apk bounds `apache2 2.4.68-r0` beside rpm bounds
  `httpd 0:2.4.37-65.module+el8.10.0+…`). Same PROJECT, different PACKAGES, different version
  lines. **The concrete danger chain:** two independent guards currently stop an apk bound from
  clearing an rpm component — the name rule (`apache2` and `httpd` share no root) and `FixesFor`'s
  ecosystem check. Normalizing names removes the first, and the second abstains when EITHER side's
  ecosystem is unknown, so a component with an empty ecosystem would become clearable by an Alpine
  bound. This estate had exactly such components (the `app:httpd` rows carried an empty ecosystem).
  Documented at the guard in `reconcile.go`.
  **Fix shape to decide:** canonicalize at the seam that already validates (`value.NewPURL`),
  so there is one spelling of an identity everywhere — percent-encoding normalized, qualifier
  order canonical. **Do not "fix" it by comparing loosely**: dropping qualifiers to make two
  strings match would merge genuinely different builds (`arch`, `distro`), which is the one
  error identity comparison must never make. A canonical form narrows; a loose comparison
  widens. **Dep:** none, but it touches the kernel value object every context shares.
  **Scope:** SMALL (canonicalize) + a data question for existing rows, which is KN-SCAN-4(b)'s
  problem shape again.

- [x] **KN-SCAN-3b — a component with an unusable purl is matched and persisted with a blank
  ecosystem, silently closing its verdict path (filed 2026-09-09).** MED, correctness-of-signal.
  Scanners identify binaries they fingerprint on disk with application-scoped identifiers
  (Cortex: `app:httpd@2.4.37-65.module+el8.10.0…`, `component_source: /usr/sbin/httpd`).
  `ecosystemFromPURL` requires a `pkg:` prefix, so the component lands with
  `component_ecosystem = ''` — and `StrictFixesFor` returns `nil` on an empty ecosystem, so **no
  vendor-fix verdict can ever fire** for it. **Measured live 2026-09-09:** 87 of 1633 matches
  (all one component, httpd) in exactly this state.
  Note the asymmetry worth deciding on: the **SPDX parser skips** a package whose purl type is
  unreadable (`spdx.go:78`), while the scanner path **admits** it. Two doors, two rules, and the
  permissive one produces occurrences that look ordinary but are structurally undecidable.
  **ROOT CAUSE FOUND 2026-09-16 (read from the stored SBOM itself, release
  `20.1.0.0-125`).** `app:` was never an ecosystem: it is SPDX **`primaryPackagePurpose`**,
  a PURPOSE dimension, collapsed into the identity dimension by the CSV converter making it a
  purl scheme. The producing scanner (PANW) emits httpd **TWICE in one document** — once
  `primaryPackagePurpose: LIBRARY`, `supplier: Organization: infrastructure@rockylinux.org`,
  with a proper `pkg:rpm/rocky/httpd@…` external ref; and once `primaryPackagePurpose:
  APPLICATION`, `supplier: NOASSERTION`, **no `externalRefs` at all**. Same name, same
  `versionInfo`. The duplicate originates UPSTREAM; Themis did not invent it.
  **The two doors, measured on that one document:** the SPDX parser dropped the purl-less twin
  (`canonical_inventory` = 489 components, **exactly 1** httpd); the scanner path admitted its
  analogue, which then became a security subject on 60+ cards. Same input, one door rejecting
  and one admitting.
  **Also measured: the document carries NO CPE** — no `SECURITY`/`cpe23Type` external ref on
  either twin — so a CPE-based identity bridge is unavailable on this estate (bears on
  KN-CLAIM-1's fix options). Two identity signals ARE present and discarded by the parser:
  `primaryPackagePurpose` and `supplier`.
  **These are the same rows as GOV-MIRROR-1's 60**: the `app:` occurrences an out-of-band
  repair healed in Knowledge without emitting.
  **Options:** (a) mark such occurrences and surface the count — cheapest, composes with
  KN-SCAN-OBS-1; (b) canonicalize recognizable non-purl identifiers at the scanner ACL seam
  (an rpm-shaped version implies an rpm component); (c) skip them as SPDX does — **rejected**:
  it would hide real findings on a scanner-ONLY release, and fail-open is the right direction
  there. **(d) NEW, and the evidence now favours it — converge onto the usable twin.** When a
  purl-less observation matches a component already on the same release by name+version, it is
  a second representation of that component, not a new subject: record the observation against
  the usable identity and keep the raw string as provenance. On the measured case that is
  exact (same name, same version, the good twin one entry away in the same file), and it loses
  nothing — unlike (c), which is only safe when a twin exists. (d) is the concrete first step
  of the component-identity seam; see KN-CLAIM-1 and GOV-MIRROR-1(b) for the ownership
  question it belongs to.
  **SHARP EDGE on the same line — an EMPTY purl can HALT the stream (found 2026-09-16 while
  speccing (d); not yet fired on any estate).** `scanner_source.go` skips a finding only when
  **both** purl and name are empty (`PURL == "" && Name == ""`), so a component with a NAME and
  NO purl is accepted, recorded with `component_purl = ''` — and since the purl is in the
  PRIMARY KEY, every purl-less component on one (release, card) **collapses onto a single row,
  merged by the ABSENCE of identity rather than a shared one**. Downstream is worse:
  `governance/domain/component.go:101` rejects an empty PURL, `AbsorbComponent` returns
  `errEmptyComponentURL`, and `governance/app/service.go:207` returns it OUT of the
  ComponentMatched handler — the inbox transaction rolls back and the D8 poison-halt stops the
  **whole** Knowledge→Governance stream (no dead-letter, no per-subject isolation; PARITY-GAP
  F7). Cortex supplies a non-empty-but-unusable string so this has not fired here; a scanner
  that simply OMITS the purl would stop the pipeline. **This makes (d) an availability fix as
  well as a correctness one.**
  **Implementation constraints for (d), established 2026-09-16 before any code:**
  (i) **Abstain on ambiguity** — resolve only when EXACTLY ONE candidate twin matches by
  name+version on that release; more than one stays unresolved (same shape as the D9 apk
  multi-bound abstention).
  (ii) **Dedup is structural, not new machinery** — resolved observations land on the twin's
  purl and collapse under the existing PK; the KN-SCAN-4a overlay already treats a repeat as a
  new observation of the same occurrence.
  (iii) **Immutable evidence is untouched** — (d) is a Knowledge-side ingest decision; the
  report's bytes stay in `evidence.raw_document` (scanner reports retain bytes even though they
  produce no inventory), so the raw identifier is ALWAYS recoverable. But `faultline_matches`
  has **no column for an observed identifier** — the purl column IS the identity — so rewriting
  it drops the raw string from the row. Either add a column (schema change, Must-ask) or read
  it back from Evidence on demand; the latter preserves the ownership boundary.
  (iv) **(d) fixes only NEW observations.** Converging the EXISTING `app:` rows means changing
  a value that is part of the primary key — that is exactly **KN-SCAN-4(b)**. The two are one
  piece of work from opposite ends; shipping (d) alone leaves current rows as they are.
  ---
  **CLOSED 2026-09-17** by `phase3-component-identity` (21/21 tasks, all three groups), against
  [`EDR-IDENTITY-01`](engineering/decisions/EDR-IDENTITY-01.md). One rule, **three doors** —
  scanner intake, SPDX and CycloneDX — resolving a purl-less observation onto an unambiguous twin
  and abstaining otherwise. No row is written for an unresolved observation, so no
  `component_purl = ''` row can exist: the primary-key collapse AND the Knowledge→Governance
  stream halt both close as consequences of the correctness fix (consumer resilience stays F7).
  The unresolved population is counted on every ingest and queryable at
  `GET /api/v1/scanner-reports/{evidenceId}/unresolved`, recomputed from immutable evidence
  through the same `PlanIngest` path the ingest uses so the answer cannot drift.
  **Two things the work found that no document predicted:** the parser was never the silent part
  (it warned; `register.go` discarded the warnings with `_`), and an unidentified entry took its
  whole relationship graph with it — **including the ownership edges carrying Observed-grade
  bridge evidence**, the strongest clearance signal a document holds. Existing rows are still
  untouched: that is KN-SCAN-4(b).

  **SPEC AGREED 2026-09-16 — recorded as
  [`EDR-IDENTITY-01`](engineering/decisions/EDR-IDENTITY-01.md) on 2026-09-17 (D1–D9). That EDR is
  now the reason of record; implement to it and do not re-derive it.** The rules below are kept
  here because the measured evidence they rest on lives in this entry.

  **Design principle (the one sentence the rest follows from):** *an unknown ECOSYSTEM is a
  valid state of incomplete knowledge; an empty PURL is not an identity. Manufacture neither.*
  The two are routinely conflated and they are not the same defect: `FixesFor` already models
  the first correctly (an unknown ecosystem filters nothing, so the drawer shows every fix with
  the confirm-install-method caveat, while `StrictFixesFor` stays fail-CLOSED so no verdict
  fires). Only the empty purl is broken.

  **Normative rules:**
  1. **Exactly one valid twin** (same release, same name+version) → resolve the observation to
     that component's canonical PURL and proceed normally.
  2. **More than one candidate** → ABSTAIN. Retain and surface as unresolved.
  3. **Zero candidates** → ABSTAIN. Retain and surface as unresolved.
  4. **Never synthesize a PURL** merely to satisfy the identity invariant.
  5. **Never discard the underlying scanner evidence.**
  6. Historical identity repair is **KN-SCAN-4(b)**, not this item.
  7. Consumer poison-message resilience is **PARITY-GAP F7**, not this item.

  **An unresolved observation SHALL remain discoverable and countable as unresolved; it SHALL
  NOT be silently discarded nor treated as a bystander.** Surfacing is part of THIS change, not
  a follow-up (KN-SCAN-OBS-1 / OBS-2) — the lesson of the 2026-09-16 session is that a correct
  answer nobody can see is indistinguishable from a wrong one.

  **Why rule 4 — `pkg:generic/<name>@<version>` was considered and REJECTED on measured
  evidence.** It is a structurally valid purl (`NewPURL` accepts it; `CanonicalEcosystem`
  yields `generic`), but a purl TYPE *is* an ecosystem claim. `FixesFor` skips a fix whose
  ecosystem is known and different from the component's, so a `generic` component would filter
  out every rpm-stamped fix — stripping the operator of the fix advice an EMPTY ecosystem
  currently shows them. Synthesizing turns "we do not know the world" into "the world is
  generic", which is strictly worse than the blank.

  **Accepted cost, stated so nobody re-litigates it:** on a scanner-ONLY release (no SBOM,
  therefore never a twin) an unresolved observation does **not** reach the Governance posture.
  That is materially different from losing it — the evidence is immutable in Evidence and the
  unresolved population is exposed by count — but it IS a gap, and it is the price of not
  making an ecosystem claim Themis cannot substantiate. The alternative (let Governance accept
  a marked unresolved identity) preserves visibility but weakens the canonical-component
  invariant, which is a larger domain change than this item should carry.

  **Dep:** surfacing (KN-SCAN-OBS-1/OBS-2) ships WITH this; pairs with KN-SCAN-4(b) for
  existing rows. **Scope:** MEDIUM.
  **Note:** in the observed case the producer was an external CSV→JSON converter that passed
  `app:` through unchanged; that converter now rewrites rpm-shaped rows and reports the rest.
  The Themis-side asymmetry above is filed on its own merits, independent of that.

- [ ] **EV-TOOL-1 — detect the producing tool from the document and route normalization by it;
  never ask the user first (filed 2026-09-10).** MED, ingestion quality; extends GUI-15's
  translator-harness seam; sibling of KN-SCAN-4 (both born from the 2026-09-10 case). Three
  parts, one seam:
  **(a) Fingerprint → per-tool normalization registry.** SPDX `creationInfo.creators`,
  CycloneDX `metadata.tools`, Trivy/Grype JSON structure, a Cortex CSV's 21-column header — the
  documents self-identify. Detect and route to the tool's translator (the in-browser Trivy
  translator and `cortex-csv-to-scan-report.sh` become two entries of one registry); ask the
  operator ONLY as the fallback when detection fails. Rationale measured 2026-09-10: the 579
  permanently-unclearable occurrences came from an ad-hoc converter variant — fingerprint
  routing removes the ad-hoc road entirely.
  **(b) Populate `Provenance.Source` from the document, not the uploader.** The field exists on
  every Evidence record ("producing tool, e.g. trivy") but is caller-supplied hearsay; the
  parsers never read the generator metadata sitting in the file. Observed beats Asserted here
  exactly as everywhere else (EDR-TRUST-01 vocabulary).
  **(c) Door-side attribution lint (informational, never a rejection).** The `-125` SBOM
  carried 489 rpm components with ZERO source-package attributions — every distro fix lookup
  for sub-packages (kernel-core→kernel, perl-Errno→perl) was doomed at upload time, and nothing
  said so. An upload-time note ("N rpm components, 0 source attributions — vendor fix bounds
  will not attribute; regenerate with source metadata") turns a multi-day investigation into a
  visible warning. Fail-open: the upload always proceeds.
  **Dep:** GUI-15 (harness) for (a); none for (b)/(c). **Scope:** MED ((b) and (c) are SMALL
  each and can land first).

- [x] **KN-FIX-4 — fix lookup missed the vendor's name for the installed package: exact-equality
  only (filed + FIXED 2026-09-10, `feat/kn-fix-4-normalized-fix-lookup`).** ✅ **EDR-VEX-01
  D12**: `FixesFor`/`StrictFixesFor` now match by exact equality first, then
  `NormalizeProduct`-EQUALITY under a wrapper-family guard — never `relatedProduct` containment
  (a `-wheel` bound must not clear pip; wrong clearance = false negative). Measured driver
  (P1 case §6–§7): the card held `python-setuptools 0:39.2.0-9.el8_10` while the SBOM says
  `python3-setuptools` — `FixesFor` returned empty beside the exact bound, blocking both the
  direct verdict and the D3 ownership bridge for every pypi shadow (~100 occurrences), plus the
  `libcurl`→`curl`/`libnghttp2`/`libattr` class (3 CVEs, all correctly below-bound). The
  collision guard (`python3-json` vs `ruby-json`, both → `json`) is what makes normalization
  safe on shared cards: same bare root + cross-language wrappers never match; bare-vs-wrapped
  (`PyYAML`, `curl`) is the measured true-positive shape and does. `MatchesFixPackage` +
  table test; domain 100.0%. **Live verification pending** (expect pypi shadows to clear via
  the bridge on the next re-verdict pass). NOT covered (unchanged, needs source attribution):
  the sub-package split `kernel-core`→`kernel`, `openssl-libs`→`openssl` — that is data, not
  vocabulary.

- [ ] **REG-MERGE-1 — follow-ups of the project merge (EDR-KERNEL-01 D6, filed 2026-12-07).**
  LOW, Registry. The merge (`POST /projects/{id}/merge`) shipped with a dry run, an admin-only
  gate and an audit table (`registry_project_merges`). Left out on purpose, add on demand:
  (a) an undo endpoint — today undo is by hand from the audit row (re-create the source with
  its id and name, move the listed release ids back); (b) a read API / GUI list of past merges
  — today SQL only; (c) folding two releases of the same version — not built; since
  2026-12-21 the moved one is kept as `<version>-merged` instead (D6 rule 2, C1b);
  (d) the old name as an alias for find-or-create — not built (D6 rule 4), so the CI job must
  be changed with the merge. VM round: `phase3-pending-tests` M.1–M.4.
- [ ] **REG-DUP-1 — nothing stops a duplicate Product/Project/Release hierarchy, and every
  read collapses it by NAME so the duplicates are invisible (filed 2026-09-16, measured live
  during a test-data cleanup).** MED, data integrity + operability; Registry context.
  `registry/adapters/store/migrations/000001_registry.up.sql` declares `products(id PK, name)`,
  `projects(id PK, product_id FK, name)` and `releases(id PK, project_id FK, version)` with **no
  uniqueness constraint** beyond the surrogate id — not on `products.name`, not on
  `(product_id, projects.name)`, not on `(project_id, releases.version)`. `RegisterProduct` /
  `RegisterProject` / `RegisterRelease` are unconditional inserts (no find-or-create), so
  `scripts/gf-upload-sbom.sh` mints a fresh hierarchy on every run that does not pass `-r`.
  **Measured:** one estate carried **three** Products named `P1` — one real (`project-alpha`,
  3 releases, 1 microservice), one holding an empty duplicate `project-gamma` project, one
  holding nothing at all — plus **two** Projects named `project-gamma` under different parents,
  each with its own release (`20.0` and `20.0-refix`). Nothing in the GUI or the read APIs
  distinguished them.
  **Why it bites twice.** (1) The DASH-1 name traversal (`GET /products` →
  `/products/{id}/projects` → `/projects/{id}/releases`) is ambiguous by construction: two
  Products share a name and only an id tells them apart, so "the posture for P1" has no single
  answer. (2) Diagnostic reads that `GROUP BY name` — the obvious shape, and the one used during
  this cleanup — **sum across duplicates and report them as one row**, which is how the duplicate
  hierarchy stayed hidden through several passes. A delete scoped `WHERE name = …` would then hit
  every namesake, including the real one.
  **Fix shape to decide (design-first, Must-ask — domain model + migration).** Either (a) a
  uniqueness constraint per level plus find-or-create registration, which makes a name an
  identity and needs a decision about whether two teams may ever ship a Product of the same name;
  or (b) keep names non-unique but make every read surface the id and add a
  `GET /products?name=` that returns ALL matches rather than one. (a) is the smaller API change
  and the bigger domain claim. Either way the migration has to cope with duplicates that already
  exist. **Dep:** none. **Scope:** SMALL (b) / MEDIUM (a).

- [ ] **KN-CLAIM-1 — an upstream project name that is not a substring of the distro package
  name classifies the REAL carrier as `scope`, and a scope-only Finding silently leaves the
  triage queue (filed 2026-09-16, MEASURED live on P1/project-alpha/20.1.0.0-125).** **HIGH,
  false-negative generator**; EDR-CORRELATION-01 D3/D4. `relatedProduct` accepts equality OR
  substring containment, which cannot bridge NVD's registered PROJECT name and the distro's
  BINARY package name when neither contains the other.
  **Reproduced in the domain package, not inferred:** card `CVE-2023-31122` carries
  `carrier_products = ["debian_linux","fedora","http_server"]`; `NormalizeProduct("http_server")`
  = `http-server`; `relatedProduct("http-server","httpd")` = **false** (the chars after `http`
  are `-server`, so `httpd` is not contained). `ClassifyClaim` therefore returns **`scope`** for
  `httpd`, `mod_http2` and `mod_md` — every one of which genuinely carries this Apache
  mod_macro flaw. This is exactly the direction `claimclass.go` says must never happen
  ("under-matching would mark a genuinely vulnerable package as `scope`, and a consumer acting
  on that could drop it from a plan").
  **Why it is not merely a wrong label — three consumers all exclude it:**
  (1) **The queue drops it.** `openCarriers` counts `ActsAsCarrier() && VerdictIsOpen()`, and
  scope rows act as neither; `ReleasePosture` then forces `effective_priority` and
  `residual_priority` to **0** for any Finding with components and no open carrier. A
  scope-only Finding leaves the ranked queue whether or not anything verified a fix.
  (2) **Remediation plans and the AI's grounding use carriers only** (by design) — the flaw is
  invisible to both.
  (3) **It can never read "cleared".** The GUI's cleared tile and the `✓ all cleared` chip both
  require `carriers.length > 0`, so a scope-only Finding is excluded from the
  identified-false-positive count no matter how many copies clear.
  **THREE variants, all reproduced in-package (2026-09-16). Only the first is correct:**

  | carrier (NVD) | component | normalized | class | verdict |
  | --- | --- | --- | --- | --- |
  | `python` | `python3-pyyaml` | `pyyaml` | scope | ✅ correct — a genuine module-stream bystander |
  | `python` | `python3` | `python3` | carrier | ✅ correct |
  | `http_server` | `httpd` | `httpd` | scope | ❌ **A — SYNONYM; the only one left, now EDR-1's** |
  | `spring_framework` | `spring-core` | `spring-core` | **carrier** | ✅ **FIXED 2026-09-17** (was ❌ A — shared stem, divergent tails) |
  | `perl` | `perl-interpreter` | `perl-interpreter` | **carrier** | ✅ **FIXED 2026-09-16** (was ❌ B — the strip removed the token that would have matched) |
  | `perl` | `perl-libs` | `perl-libs` | **carrier** | ✅ **FIXED 2026-09-16** (same shape as the `openssl-libs`→`openssl` note under KN-FIX-4) |

  **Variant B is the subtle one, and it forbids the obvious fix.** Comparing the UNSTRIPPED names
  would repair `perl`↔`perl-interpreter` — and would simultaneously make `python`↔`python3-pyyaml`
  a CARRIER, re-creating precisely the defect EDR-CORRELATION-01 exists to prevent. The strip is
  load-bearing; it just also destroys the project identity when the wrapped package IS the project.
  **Measured blast radius (3 releases, 797 Findings):** **238 scope-only Findings, 158 of them
  with NO occurrence ever cleared** — priority 0, absent from plans and from grounding, nothing
  having verified them as fixed. Per-component counts OVERLAP (one Finding carries several
  components, so they do not sum): `python3-pyyaml` 116 · `python3-ply` 66 · `httpd` 13 ·
  `spring-core` 10 · `spring-web` 10 · a ~7-each `perl-*` cluster. The python cluster is the
  feature WORKING; `httpd`/`spring-*` are confirmed variant A; the `perl-*` cluster is a mix of
  genuine bystanders and variant B. Exact attribution needs a per-card carrier-vs-component
  comparison (they live in different databases, so it is two reads, not a join).
  **Fix shape to decide (design-first, Must-ask — domain model).** (a) A curated project→package
  alias table beside `distroPrefixes`: precise, but grows forever and covers only what someone
  remembered. (b) **Preferred — change the failure direction at CARD level:** if carriers are
  known but not one of them `relatedProduct`s ANY component on the card, return `ClaimUnknown`
  rather than `ClaimScope`. Unknown already acts as carrier everywhere, so it fails safe.
  **Validated against all four cards above:** the python card keeps `pyyaml` as scope, because
  `python3` on that same card DOES match — so it is not a whole-card miss; the httpd, spring and
  perl cards have no matching carrier at all and flip wholesale. The cost is losing scope
  precision on the perl card (`perl-Encode` becomes a carrier), which is the trade this codebase
  has already committed to in writing: absence of evidence must never hide a live vulnerability. Needs the carrier/scope
  property tests re-run — `NormalizeProduct` is shared with KN-FIX-5.
  **SECOND, INDEPENDENT CARRIER DEFECT — the carrier set is not carriers (measured
  2026-09-16, estate-wide).** `nvdVulnerableProducts` harvests the product token of EVERY
  vulnerable CPE match node, so `CarrierProducts` is "every product NVD marked vulnerable",
  not "which product carries the flaw" (the D4 intent). Measured on the httpd cards, carrier
  lists routinely contain `debian_linux` · `ubuntu_linux` · `fedora` · `leap` ·
  `enterprise_linux` · `macos` · `rocky_linux` · `zfs_storage_appliance_kit` ·
  `clustered_data_ontap` · `tenable.sc` · `peoplesoft_enterprise_peopletools` — **downstream
  products that BUNDLE httpd, none of which carries an httpd flaw.** CVE-2019-0211 lists 27
  such products; CVE-2021-40438 lists 37.
  **This is the SAME class of error the claim-class mechanism exists to prevent, in the other
  vocabulary.** A module advisory read as N vulnerability claims and a CPE configuration read
  as N carrier claims are one mistake in two dialects. EDR-CORRELATION-01 caught it on the
  distro side and made it an invariant; nobody applied the same reading to NVD.
  **The correction is in data already fetched and discarded.** A criteria string is
  `cpe:2.3:<part>:<vendor>:<product>:…` and `cpeProduct` splits on `:` and takes index **4**.
  Index **2** is the PART (`a` = application, `o` = operating system, `h` = hardware) and index
  **3** is the VENDOR — both stepped over. Filtering to part `a` drops the OS/appliance noise
  outright; keeping the vendor yields `apache:http_server` instead of a bare token.
  **It does NOT close the vocabulary gap** (`http_server` still never becomes `httpd`) — it
  cleans the set. Both halves are needed and they are separable: the pollution fix is SMALL and
  mechanical, the vocabulary gap is the design question above.
  **Estate-wide carrier sourcing, measured the same day — only `nvd` and `osv` EVER supply a
  carrier** (`nvd` 718/855 proposals, `osv` 3208/16253; `redhat` 0/17110, `rocky` 0/615,
  `alpine` 0/294, `scanner` 0/811 — all zero BY DESIGN, since a distro record cannot attribute
  a carrier). OSV contributes only from NON-distro entries. **Consequence:** for
  distro-packaged native software with no language-ecosystem presence (httpd, openssl, curl,
  glibc, the perl interpreter — the whole base OS) NVD's CPE product is the ONLY possible
  carrier source, so the vocabulary gap is STRUCTURAL for that entire class, not an edge case.
  That is the argument for EDR-3's UNKNOWN rule being the ANSWER for distro-packaged software
  rather than a fallback.

  **CLASS BOUNDARY MEASURED 2026-09-16 — it is NOT distro-vs-ecosystem.** Four carrier
  defects, separable, only ONE structural:

  | component | carriers on the card | why it fails | fixable today? |
  | --- | --- | --- | --- |
  | `httpd` | `http_server` + 26–37 bundler products | vocabulary gap + pollution | no — structural |
  | `spring-core` | `spring_framework` (CLEAN, single, no pollution) | vocabulary gap ONLY | no — structural |
  | `perl-interpreter` / `perl-libs` | **`perl`** — correct, present, sometimes the ONLY entry | **Themis's own wrapper strip** turns `perl-interpreter` into `interpreter`, then compares it to `perl` | **YES — self-inflicted** |
  | 2 perl cards | `["\\"]` — a lone backslash | `cpeProduct` naive `:` split vs CPE 2.3 escaping | yes — parser fix |

  **Spring is the load-bearing row.** It is maven, i.e. ecosystem-packaged, and its carrier set
  is exactly what the D4 design wants: one entry, the real project, zero bundlers. It STILL
  fails, because `spring_framework` and `spring-core` share no substring. So the vocabulary gap
  is NOT a distro problem — ecosystem packaging buys a clean carrier set, not a matching one,
  and EDR-3's UNKNOWN rule is the answer for BOTH halves.
  **Perl is the highest-value fix in this cluster** and needs no new evidence: the carrier is
  correct and available, and the normalization intended to help destroys it (variant B, now
  confirmed on real card data, not a synthetic case).
  **Garbage tokens are SMALL but the mechanism is not.** Measured estate-wide, only **2** cards
  carry `["\\"]`. The risk is not the count: we noticed those because the artifact was
  VISIBLY broken. A mis-split landing on a plausible fragment yields a wrong-but-normal-looking
  carrier that nothing would surface. Fix `cpeProduct` to respect CPE 2.3 escaping rather than
  splitting naively on `:`.
  **Side effect of `minProductOverlap = 3`, measured — ✅ FIXED 2026-09-17.** Legitimately short
  project names exist (`jq` 16 cards, `xz` 1). They matched by EQUALITY (checked before the
  length guard) but could never match by containment, so `jq` classified a component `jq` as
  carrier and `jq-libs` as scope. The floor still guards containment (`jq` inside `jquery` is the
  shape it forbids) and no longer gates token overlap, where a whole token standing alone is
  evidence a bare substring is not.

  ---
  **THREE OF THE FOUR SHIPPED 2026-09-16** (`fix/carrier-correlation-defects`). The deterministic
  half is done; only the vocabulary gap remains, and it is EDR-3's, not EDR-2's.

  - ✅ **Variant B — the wrapper strip (the highest-value fix).** `NormalizeProduct` now keeps a
    name WHOLE when the strip would leave a packaging ROLE word rather than a project:
    `perl-interpreter` and `perl-libs` stay intact and match the carrier `perl`, while
    `python3-pyyaml` still strips to `pyyaml` and stays scope. `strippedWrapper` follows the same
    rule so `MatchesFixPackage` never compares a stripped root against an unstripped one.
    **`roleSuffixes` is VOCABULARY, not data** — packaging roles are a small closed set, which is
    the line an alias table crosses and this does not. Keeping a name whole is the FAIL-SAFE
    direction in all three consumers: classification errs toward carrier, while fix lookup and
    the inferred bridge demand equality and therefore under-match. domain 100%.
  - ✅ **Garbage tokens.** `splitCPE` honours CPE 2.3 backslash escaping, so a Perl module product
    (`SSH::Parallel` encodes as `ssh\:\:parallel`) yields the real name instead of a lone `\`.
    That escaping is almost certainly why both garbage cards were perl CVEs.
  - ✅ **Bundler pollution.** `nvdVulnerableProducts` keeps CPE part `a` only, via the new
    `cpePart`. The OS and appliance entries that BUNDLE a flaw are no longer read as carriers of
    it. Filtering can only SHRINK the set and an empty set is `ClaimUnknown`, which acts as
    carrier — so the fail-safe direction survives by construction. **Deliberately NOT applied to
    `nvdConfigsMatchProduct`**: that gate decides DISCOVERY, where narrowing risks a false
    negative, and it was not the measured defect. feed 92.1%.
  - ✅ **Variant A, the SIBLING half — shipped 2026-09-17** (`fix/kn-claim-token-overlap`).
    `relatedProduct` now also relates two names that share a DISTINGUISHING token, which closes
    the two shapes containment structurally cannot reach: a shared stem with divergent tails
    (`spring_framework` ↔ `spring-core`/`spring-web`, 20 findings) and a project name below the
    containment floor (`xz` ↔ `xz-libs`). The rule is purely ADDITIVE — equality and containment
    are retained — so it can only move `scope`→`carrier`, never the reverse, and every
    previously-correct carrier verdict survives by construction.
    **The generic-token filter is what keeps it from over-matching into uselessness.** A shared
    token is evidence only when the token distinguishes something: `spring-core`/`openssl-core`
    share `core` and `http-server`/`nginx-server` share `server`, and without the filter every
    `-core`/`-server`/`-libs` package would carry every other one's flaws — `claim_class` would
    stop discriminating at all, which is the one way this predicate can fail broadly AND
    silently. `roleSuffixes` is generic by construction; `extraGenericTokens` adds the structure
    words that are not wrapper-strip candidates. **Language names are deliberately absent** — a
    language token survives normalization only in the role-protected case (`perl-libs`,
    `python3-devel`), which is exactly a true positive.
    `minTokenLen = 2` admits the real two-character projects while still rejecting the
    single-character CPE debris. Both bystander guards re-measured and holding:
    `python`↔`python3-pyyaml` and `commons-beanutils`↔`javapackages-filesystem` stay `scope`.
    domain 100%.
  - ⬜ **Vocabulary gap — SYNONYMS ONLY, and the ownership is now settled explicitly.**
    `http_server` ↔ `httpd` shares no token and no substring, because it is a SYNONYM rather
    than a name variation. No string comparison can bridge it, and forcing it would be the alias
    table both reviewers rejected, arriving by a different door. The boundary is asserted as a
    TEST in `claimclass_test.go` — if that case ever starts passing there, an alias table has
    grown inside the correlation vocabulary.
    **CORRECTION 2026-09-17.** This entry carried TWO readings of who owns it — an older one
    assigning the unbridgeable mismatch to "EDR-3's UNKNOWN rule", and a note I added the same
    day assigning the synonym class to "the intake identity model (EDR-1)". Both are in the text
    and they are not the same claim. Resolved in
    [`EDR-IDENTITY-01` D9](engineering/decisions/EDR-IDENTITY-01.md):
    **EDR-IDENTITY-01 owns whether an identity can be ESTABLISHED** (for this class it
    establishes nothing — the measured SBOM carries no CPE, the one signal that could relate the
    two vocabularies deterministically), and **EDR-3 owns what a failure to establish it MEANS**
    — the UNKNOWN rule. An alias table belongs to neither.
    **Measured cost of leaving it to EDR-3 — CORRECTED 2026-09-17:** **87 distinct `httpd`
    components** are `scope`, **74 of them ALSO `cleared_vendor_fix`**, so 74 verified clearances
    are invisible to the GUI's cleared tile (it requires `carriers.length > 0`).
    The first figure recorded here (174 rows / 148 cleared) counted ROWS. Every affected Finding
    carries httpd **twice** — once under `pkg:rpm/rocky/httpd@…`, once under the raw
    `app:httpd@…` — and the halves are verdict-identical (74 cleared / 13 open each). **Half of
    what was attributed to the synonym class is really the identity defect**, KN-SCAN-4(b), whose
    dedup shrinks this before EDR-3 starts. A row count is not a component count when identity is
    the question.

  **NOT yet live-verified — and the MECHANISM is narrower than first recorded (corrected
  2026-09-17).** The earlier note said claim class "is computed once at match time and never
  re-derived". The conclusion holds, the reason does not: a re-derivation path already exists.
  `FaultlineService.FoldProposal` (`service.go:163`) calls `reannounceMatches`, which recomputes
  `ClassifyClaim` from the CURRENT card and replays every recorded occurrence — so the new rules
  WOULD be applied by it.
  It is scoped to the **empty→non-empty carrier transition**, deliberately, so it fires exactly
  ONCE per card. Every card behind the measured 158 findings already has carriers, so that
  trigger is **already spent and can never fire again**.
  **Why this matters: going live is now cheap.** The propagation machinery exists and is already
  idempotent downstream — `finding_components.claim_class` accepts any non-empty incoming value
  (`store.go:293`), so a re-announce carries a re-classification through to Governance without
  the GOV-MIRROR-1 gap applying. The only open question is what RE-ARMS the trigger: a card-level
  re-classification sweep, modelled on `reverdict.go`'s `Sweep`, is the obvious shape.
  **One risk to design for:** because any non-empty class wins, a re-announce propagates
  `carrier`→`scope` as readily as the reverse. A sweep must therefore be run against the
  carrier/scope property tests, not just spot-checked.

  ---
  **EDR-2 STOPPING POINT (2026-09-16) — INVESTIGATED, deliberately NOT designed.** Three of
  the four defects are deterministic fixes with the evidence already in hand (perl wrapper,
  CPE parse, bundler pollution). The fourth is a structural limitation and **must not be turned
  into another mapping system** — that is the alias table both reviewers rejected, arriving by
  a different door.
  **Consequence, and the most durable conclusion of the session:** EDR-3's UNKNOWN rule is no
  longer the fallback for distro packages. **It is the safety boundary for EVERY
  carrier/component vocabulary mismatch Themis cannot deterministically bridge** — `http_server`
  ↔ `httpd` and `spring_framework` ↔ `spring-core` alike, despite completely different feed
  provenance.
  **Invariant for whatever replaces `relatedProduct`:** *it may establish a DETERMINISTIC name
  correspondence; it must not manufacture one where the available evidence says only that two
  names are different.*
  **AGENDA ITEMS 1–3 COMPLETED 2026-09-17.** The contract was established from the code and
  its tests (one caller, `ClassifyClaim`; the operator was equality OR bidirectional full-string
  containment gated at ≥3 chars on the shorter side, both sides pre-normalized), all four cases
  were measured in-package BEFORE and AFTER, and the minimal replacement shipped.
  **What `true` MEANS, now decided:** `relatedProduct` is a *deterministic name-correspondence*
  predicate. It answers "do these two names demonstrably denote one project?" — it is NOT a
  same-project oracle, and it never asserts difference. That is why `false` yields `scope` only
  when SOME carrier on the card matched something, and why the unbridgeable case must land in
  identity, not here.
  ---
  **RE-CLASSIFICATION SWEEP — SHIPPED 2026-09-17** (`fix/kn-claim-reclassify-sweep`), Option 1+3
  as scoped, with Q1 folded in. Five parts, and three of them were defects found while building
  it that would each have made the sweep inert.

  - ✅ **Card-level stamps** (migration 000008): `faultlines.reclassified_version` and
    `reclassified_generation`, both defaulting to 0 so every existing card reads as stale and
    the first sweeps drain history. Stamps live on the CARD because Knowledge persists no claim
    class at all — `faultline_matches` has no `claim_class` column, the class is computed when
    an event is built, and only Governance stores it — so the input that goes stale is the
    card's carrier set, not anything about the occurrence.
  - ✅ **`domain.ClassifierGeneration`** — the half that matters. A rules change advances no card
    version, so a version-only stamp cannot see one, which is exactly why BOTH 2026-09 carrier
    fixes shipped invisible. Bump the constant in the same change as any rule edit and the
    estate re-classifies once. This is the prototype for closing KN-VERDICT-2 the same way.
  - ✅ **`ReclassifyService.Sweep`** + `StampReclassified`: notes and stamps commit in ONE
    transaction (a card stamped current with nothing emitted would be skipped forever — the
    safety net becoming a false negative), the stamp records the version actually CLASSIFIED
    rather than the one the listing reported, and a card with no occurrences is still stamped so
    the sweep converges. `full` drives an immediate re-sweep, so a generation bump drains in
    consecutive sweeps rather than over days of interval ticks. app 100%.
  - ✅ **Option 3 — the inline trigger widened** from the empty→non-empty carrier transition to
    ANY carrier-set change. The narrow form fired once per card, enough to populate a class but
    never to correct one.
  - ✅ **Q1 — unknown now lifts a stale `scope`** and never disturbs a recorded `carrier`. The
    empty-value rule INVERTS for `claim_class`: everywhere else empty means "a poorer
    observation" and must not blank a recorded value, but here empty means UNKNOWN, unknown ACTS
    AS CARRIER, so empty is the SAFE value. A card can legitimately name no carriers (all
    bundlers filtered, or distro-only sources, which cannot attribute), and a row that once
    recorded `scope` would otherwise keep it — out of the queue, out of plans, out of grounding,
    on evidence that no longer supports the exclusion.

  **THREE DEFECTS FOUND WHILE BUILDING IT, each of which alone would have made the sweep inert:**

  1. **`VulnFacts.sameAs` ignored `CarrierProducts`** — so a source re-reporting a CVE with a
     CORRECTED carrier set was dropped as a verbatim restatement (severity, CVSS, ranges and
     fixes are all unchanged on an NVD re-poll). The inline trigger watches for a carrier change
     it could never have seen, and the shipped CPE-escaping repair — whose whole effect is a
     product parsing to its real name instead of `\` — was silently discarded. Fixed; carriers
     are now part of the comparison.
  2. **`AbsorbComponent` filtered an empty class at the DOMAIN level**, before any SQL. Q1 in the
     store alone was unreachable: the domain returned `changed=false` and the caller skipped the
     save entirely. This is the same trap the D5a comment in that function already documents for
     `source` — fixed once, in the same place, for a second field.
  3. **`ComponentVerdictChanged` asserted `claim_class=""`** on every re-judgement, for
     components whose card names carriers, because the D6 sweep was the only `RecordMatch` caller
     not computing a class. Nothing was corrupted (Governance mirrors a verdict through
     `SetComponentVerdict`, which writes three verdict columns and never `claim_class`), so this
     is a truthfulness fix, not a bug fix — but it establishes the invariant that every recorded
     match carries a COMPUTED class, which is what makes "empty means unknown" safe to act on
     anywhere.

  **MEASURED LIMITATION, recorded not fixed:** `view.CarrierProducts` is a UNION across every
  proposal ever appended, so a carrier can be added and never REMOVED. That is deliberate and
  fail-safe (a carrier named by any source keeps its components classified as carriers), and it
  means the shipped CPE application-part filter can only clean cards enriched AFTER it —
  re-polling an existing card cannot shrink what the union already holds. Cleaning historical
  bundler pollution would need a card-level rebuild, which is a separate decision from this one.

  **LIVE-VERIFIED 2026-09-17** on P1/project-alpha (859 cards · 1569 matches · 797 findings).
  The re-classification sweep drained **626 cards / 1571 occurrences in 7 batches** (6×100 + 26)
  and converged, no errors, in about four seconds — the `full`-batch re-sweep doing exactly what
  it was added for, instead of waiting out six hourly ticks.

  | | before | after |
  | --- | --- | --- |
  | claim classes | scope 728 · carrier 534 · unknown 307 | **scope 705 · carrier 557 · unknown 307** |
  | spring-core | scope 10 | **carrier 10** |
  | spring-web | scope 10 | **carrier 10** |
  | perl-interpreter / perl-libs / perl-macros | carrier 4 each | **carrier 5 each** |

  **−23 scope / +23 carrier reconciles exactly** — 20 spring + 3 perl, and nothing else moved.
  **All four guards held with ZERO movement:** `python3-pyyaml` 122 scope · `python3-ply` 74
  scope · `perl-Encode` 11 scope · `httpd` 174 scope. The pyyaml guard is the load-bearing one:
  it is EDR-CORRELATION-01's module-stream bystander rule surviving a change to the very
  predicate it depends on. `httpd` staying scope is the EDR-1 boundary holding on purpose.
  **Why only 3 of ~19 stale perl rows moved:** the rest sit on cards whose carrier set never
  names `perl` at all (NVD listed only OS products), so there is nothing to relate them to.
  Correct, and it is the synonym/vocabulary gap again rather than a normalization miss.
  **`classification: stale cards` does NOT settle at 0 on an active estate** (observed 37, then
  97, after a clean drain): feed loops restart with the node and fold proposals, which bumps card
  versions after those cards were stamped. The metric means "cards whose version moved since last
  classification", so small-and-draining is the healthy shape, not zero. The earlier note implying
  convergence-to-zero was wrong about this line.

  **WHAT REMAINS (do not re-derive the above):**
  1. **The 238/158 relabel** — re-measure `scope_only_findings` / `never_cleared` now that 23 rows
     moved, and expect the httpd share (174 component rows) to dominate what is left, because it
     is the synonym class and nothing shipped here touches it.
  2. **[`EDR-IDENTITY-01`](engineering/decisions/EDR-IDENTITY-01.md) — WRITTEN 2026-09-17**, D1–D9,
     recording the agreed spec and drawing the EDR-3 boundary (D9). OpenSpec change
     **`phase3-component-identity`** scaffolded the same day (proposal/design/tasks, 21 tasks, no
     `specs/` deltas as `phase3-*` requires). Implementation NOT started.
     **Two constraints found while reading the seam, both recorded in design.md:** (i) the candidate
     twins are NOT in the scanner report — `PlanIngest` builds its sibling set from the report's own
     components, while the measured good twin lives in the SBOM's canonical inventory, so resolution
     needs the release→evidence→inventory read (the same two ports `ReverdictService.bridgeFor`
     already uses); (ii) **Knowledge does not validate purls at all today** — `value.NewPURL` is
     Evidence-only — so it cannot currently tell `pkg:rpm/rocky/httpd@2.4.57` from `app:httpd`, which
     is precisely the distinction D1 demands. Groups 1+2 ship together per D6, and Group 2 closes
     KN-SCAN-OBS-1 in the same change.
  3. **Relabel the 238/158** once 1 lands, and re-measure per-component counts — the python
     cluster should be unchanged (it is the feature working), spring should go to zero.

  **Sibling defect, same root, file together:** the claim class is computed ONCE at match time
  (`app/{correlate,scanner,service}.go` all call `ClassifyClaim(f.View().CarrierProducts, …)`)
  and shipped on the match event; Knowledge stores no `claim_class` column at all and
  Governance never re-derives it. So unlike a VERDICT — re-judged whenever the card version
  moves — a class computed against an older carrier set is frozen forever. Any fix to the rule
  above therefore needs a re-classification path, or it ships invisible exactly as KN-VERDICT-2
  describes. **Dep:** none. **Scope:** MEDIUM (rule) + SMALL (re-classification sweep).

- [ ] **GOV-MIRROR-1 — Governance's occurrence-verdict mirror has no reconciliation, and no
  path at all for corrected component identity (filed 2026-09-16, MEASURED live on
  P1/project-alpha/20.1.0.0-125; found by opening ONE drawer and asking why a badge was
  missing).** **MED-HIGH, silent divergence**; EDR-VERDICT-01 D5/D6. Two parts, one seam.

  **(a) Nothing ever checks that the mirror agrees with its source.** Governance holds a
  verdict it never re-derives (D5, correctly), fed by `knowledge.component_verdict_changed`.
  The invariant "a verdict transition emits an event" **already holds in code**: the only
  `UPDATE` of `verdict_state` in Knowledge (`adapters/store/store.go:327`) sits inside the
  branch that queues the event, in the same transaction, and the insert path emits
  `component_matched` carrying the verdict. So no change to the EMISSION fixes this — the gap
  is that a write which bypasses the aggregate (the 2026-09-10 operator repair, a dropped
  event, a future bug) diverges the mirror **permanently and invisibly**, and nothing compares
  the two sides.
  **Measured 2026-09-16 on one release:** Knowledge **192** occurrences cleared, Governance
  **132** — **60 diverged**, undetected for **six days**. Invisible to `/healthz`, `/readyz`,
  feed health, the relay (194 queued / 194 sent / 0 unsent) and every reader cursor (all at
  head). The only way the number was obtained was dumping both databases and diffing by hand;
  no join is possible, they are different databases by design.
  **It cannot self-heal, and the reason is counter-intuitive.** The sweep re-judges only rows
  whose stamp is behind the card version. Resetting the stamp re-judges the row, arrives at
  cleared, compares cleared against cleared, finds **no transition** and emits nothing. Only
  forcing the row back to `open` produces the open→cleared transition that re-emits.
  **Repair executed live (proves the convergence path is sound):** 74 httpd `app:` rows
  reopened (`verdict_state='open'`, stamp 0) → sweep `rejudged:97 changed:74` → 74 events →
  both sides **192/721**. Repair, not fix.
  **Negative control — the mechanism is NOT broken (measured same day, both directions, on the
  two releases no repair ever touched):** `20.1.0.0-109` and `20.1.0.0-118` each returned
  **K-cleared/G-open = 0 AND G-cleared/K-open = 0**. Two consequences. (i) Governance holds no
  independent verdict state — it is a PURE lagging projection, so a reconciler is a ONE-WAY
  repair that may safely overwrite. (ii) The drift is not spontaneous; the trigger is a write
  that bypasses the aggregate. **This project does that deliberately** — the 2026-09-10 repair
  of 579 rows is recorded under KN-SCAN-4 — and any relabelling pass writing into Knowledge
  would reproduce it at scale. So the severity is about **detection, not frequency**: rare
  trigger, permanent and invisible consequence.
  **Implementation constraint for the replay design:** the consumer inbox is keyed on the
  kernel `envelope_id` and a duplicate short-circuits to a no-op
  (`governance/.../migrations/000003`, `InboxConsumer.Handle`). A reconciler therefore cannot
  republish a stored envelope verbatim — it must mint a FRESH envelope id carrying the same
  payload, or it will appear to run and change nothing.
  **Fix shape to decide:** a periodic reconciler comparing Knowledge's occurrence verdicts to
  Governance's mirror and re-emitting on disagreement. It cannot be a SQL join (separate
  databases — the isolation is structural and worth keeping), so it goes over the read API or
  by bounded event replay. Cheapest honest version: a counter per release on both sides, so a
  disagreement is at least VISIBLE even before it is healed.

  **(b) Corrected component identity has no path to Governance at all.**
  `Store.SetComponentVerdict` (`governance/adapters/store/store.go`) updates exactly three
  columns — `verdict_state`, `verdict_grade`, `verdict_reason`. Ecosystem and source are never
  refreshed, and only a fresh `component_matched` carries detail. **Measured, still true after
  (a) converged:** Governance renders `source = /usr/sbin/httpd` and an EMPTY ecosystem beside
  a clearance reason that names `httpd` — the drawer's provenance contradicts the evidence the
  verdict rested on, permanently.
  **Do NOT reflexively add ecosystem/source to the verdict event — settle ownership first.**
  Knowledge does not own component identity: migration `000005_match_component_detail` says in
  its own comment that those columns exist so a row can "ASK A FEED ABOUT IT AGAIN", i.e. a
  re-query working set, not an identity of record. Evidence owns identity for SBOM components
  (validated `value.NewPURL` at the parser). **For scanner-report components NO context owns
  it** — they never pass through Evidence's parser, so three contexts hold three copies and
  none is authoritative. That is the strongest argument for siting the component-identity seam
  at INTAKE in Evidence rather than in Knowledge; see KN-CLAIM-1 and KN-SCAN-4(b).
  **(b) DESIGN SETTLED BY MEASUREMENT 2026-09-17 — and it is a DEDUPLICATION, not an identity
  repair.** The ownership blocker this entry named is lifted:
  [`EDR-IDENTITY-01`](engineering/decisions/EDR-IDENTITY-01.md) sites identity with Evidence
  (validated at its parser), has Knowledge resolve onto it, and D5 forbids Knowledge duplicating
  evidence it does not own. What replaced it is a harder constraint the entry did not name, plus
  a measurement that dissolves most of the difficulty.

  **Measured on P1, 2026-09-17:**

  | | |
  | --- | --- |
  | match rows with an unusable purl | **87** of 1569 (5.5%), all ONE component |
  | the raw identifier | `app:httpd@2.4.37-65.module+el8.10.0+40257+286895ef.9` |
  | rows with an EMPTY purl | **0** — the stream-halt hazard was never live here |
  | affected pairs that ALREADY hold the good purl | **87 of 87 — every one** |
  | Governance rows for httpd | **87 raw + 87 usable**, verdict-identical (74 cleared / 13 open each) |

  **So there is nothing to rename onto.** Every `(release, faultline)` already carries the
  correct `pkg:rpm/rocky/httpd@…` row, recorded independently by the SBOM correlation path. The
  87 raw rows are **pure duplicate subjects** — same component, same CVE, same release, counted
  twice on both sides. The repair is dedup: retire 87 redundant rows, keep the ones that exist.
  **Two earlier designs, both discarded on this evidence, recorded so they are not re-proposed:**
  (i) a *supersede* lifecycle in Governance — far too much machinery for retiring duplicates, and
  it would encode "this truth was retracted" when the fact is "this row never denoted a distinct
  thing"; (ii) a *rename in place* (the purl is a PK column, but Postgres will UPDATE it, which
  would have preserved verdict and stamps) — elegant, and **dead on arrival at 87/87 collisions**.
  **The remaining hard constraint:** Governance's components are append-only content —
  `AbsorbComponent` is the only mutation and it is additive and fill-in-only, with no remove, no
  replace, no retire. So an in-band event is required; an operator SQL pass on both databases is
  precedent-rejected (it is exactly what produced GOV-MIRROR-1's 60-row divergence, undetected
  for six days). Positions are per-Finding, not per-component, so retiring a duplicate component
  destroys no decision, and queue state re-derives from the remaining components — which makes
  the counts MORE correct, since httpd is currently counted twice per Finding.
  **DECIDED + SHIPPED 2026-09-17 — MARKED retirement, in-band, idempotent.** The architectural
  decision of record: *KN-SCAN-4(b) retires duplicate scanner-derived component rows in-band
  rather than renaming or physically deleting them. Retirement preserves historical evidence and
  component identity while removing the duplicate from the active Governance projection. The
  retirement event must be idempotent and must not mutate Findings or Positions.*
  **Naming came from the EXISTING vocabulary, not a new taxonomy.** `knowledge.component_retired`
  sits beside `component_matched` and `component_verdict_changed`; `retired` is the word this
  codebase already uses in prose for a terminal, relationship-free exit (see `Finding.Archive`),
  as distinct from `superseded`, which names a replacement. **No `superseded_by` field** — that
  would assert a relationship the evidence does not need, since the canonical row already exists
  independently.
  **Stored vs active, the distinction that makes it safe:** Knowledge marks
  `faultline_matches.retired_at`, Governance marks `finding_components.retired_at` +
  `retired_reason`. Retired rows leave every ACTIVE projection — the reverdict queue, the
  re-announce set, the bridge sibling set, and Governance's `ReleasePosture` (which is what
  `openCarriers` and the cleared tile read). They deliberately REMAIN in Governance's aggregate:
  that is what makes a re-delivered `ComponentMatched` a no-op instead of resurrecting the
  duplicate.
  **Idempotent at every layer**, as the contract requires: both UPDATEs are guarded on
  `retired_at IS NULL`, the listing excludes retired rows so the sweep converges, a miss is a
  no-op rather than an error (events can arrive out of order), and the event asserts a STATE
  rather than a transition.
  **`RetireComponent` needed no domain change** — it is denormalized read-data Knowledge owns,
  exactly like `SetComponentVerdict`: no aggregate load, no Finding mutation, no Position touched.
  **The twinless row is NOT retired.** `DuplicateIdentityRows` lists a raw row only when the same
  name+version demonstrably already has an identified row beside it. A raw row with no twin may
  be the only record of something real, and retiring it would delete evidence rather than a
  duplicate — guarded by an integration-test case.
  **The repair loop runs ONCE at startup, not on a ticker**: this is a bounded measured
  population, and the forward fix (EDR-IDENTITY-01) means no new duplicates of this shape are
  created, so a recurring sweep would query for work that cannot appear.
  **LIVE-VERIFIED 2026-09-17 on P1 — every predicted number, first run, no repair needed.**

  | check | result |
  | --- | --- |
  | migrations | knowledge **10**, governance **13**, neither dirty |
  | repair log | `duplicate-identity repair complete retired=87`, ONE pass, loop stopped |
  | Knowledge rows | **87 retired / 0 still raw** — every one had its twin; the guard never abstained |
  | Governance httpd | **raw retired 87 · usable active 87** (was 87 + 87 both active) |
  | Positions | **29 → 29**, untouched |
  | `matches` total | **1569 → 1569** — marked, not deleted |
  | vm-verify | `✓ no issues found`, all readers at head, 0 pending |

  **`matches` staying at 1569 is the load-bearing number**, not a cosmetic one: had it fallen to
  1482 the change would have been an erasure rather than a retirement, and the audit trail would
  have lost 87 occurrences Themis really did record.
  **Honest scope of the win on THIS estate:** both halves of every duplicate were `scope`, so
  neither counted as an open carrier and **no queue state or priority changed**. The gain here is
  representational — httpd is counted once per Finding instead of twice, and the 2× inflation is
  out of every figure derived from these rows. The queue benefit would appear on a
  carrier-classified duplicate, which this estate happens not to have.
  **Unrelated churn seen in the same run, recorded so it is not misread as fallout:**
  `verdicts stale=56` and `classification stale cards=24` are feed activity across the restart
  (`redhat` 17125→19454 proposals, `nvd` 855→997), which bumps card versions and re-stales rows
  by design. Both sweeps drain them on their intervals.
  **Dep:** (a) unaffected. **(b)** should land BEFORE EDR-3: it removes half the httpd rows, so
  EDR-3 inherits a smaller, better-understood problem. **Scope:** SMALL-MEDIUM (b), now that the
  measurement has removed the general cases. See also KN-IDENT-1 for purl canonicalization, which
  is the same problem shape one level down.

- [x] **KN-FIX-5 — versioned interpreter wrappers (`python3.12-`) never normalize, so the pip
  shadows stay unbridgeable (filed 2026-09-10, measured on the KN-FIX-4 live verification;
  SHIPPED 2026-09-17).**
  LOW-MED, correctness; EDR-VEX-01 D12 follow-up. `distroPrefixes` holds the literal `python3-`
  and `python3x-` but NOT the versioned form: `python3.12-pip` fails `HasPrefix("python3-")`
  (dot vs hyphen at position 7), so `NormalizeProduct` returns it unstripped, the D3 bridge's
  name affinity fails, and `MatchesFixPackage("pip","python3.12-pip")` compares bare roots
  `pip` vs `python3.12-pip` → false. Measured: on the P1 release the KN-FIX-4 pass cleared
  the `setuptools@39.2.0` shadow (sibling `python3-setuptools`) but left every
  `pip@23.2.1` shadow open beside its at-version sibling `python3.12-pip@23.2.1-4.el8`.
  **SHIPPED 2026-09-17** as the pattern rule the entry recommended. `versionedInterpreterPrefix`
  matches a known interpreter stem followed by a digits-and-dots version and a hyphen with a
  payload after it — so `python3.12-pip` strips to `pip` while `python3` (no hyphen),
  `python3.12-` (no payload) and `pythonista-foo` (not a version segment) are all left alone.
  `wrapperFamily` now matches by STEM, so every versioned wrapper joins the python family
  instead of becoming its own; the `ruby-json` / `python3.12-json` collision guard still holds.
  **The refactor that came with it is the durable part:** `NormalizeProduct` and
  `strippedWrapper` each carried the wrapper rule, and `strippedWrapper`'s own comment warned
  that a divergence would compare a stripped root against an unstripped one. Both now delegate
  to one `wrapperPrefixOf`, so that hazard cannot recur.
  Classification was re-measured rather than assumed free (the entry's warning): the
  module-stream bystander guard holds — `python3.12-pyyaml` against carrier `python` is still
  `scope` — and `python3.12-devel` is still the interpreter via the role rule.
  `ClassifierGeneration` → 4 and `VerdictGeneration` → 2, so the re-classification and
  re-verdict sweeps both drain the estate for it. domain 100%.
  **LIVE 2026-09-17 — the name bridge works; the clearance is correctly DECLINED downstream.**
  The predicted outcome (the `pip@23.2.1` shadows clear) did not happen, and that prediction was
  **unsound rather than unlucky**: six of the seven pip cards hold only pypi bounds at 23.3+, so
  nothing could ever clear them, and the seventh (CVE-2026-8643) holds rpm bounds for
  `python3.14-pip` at `0:25.2-3.el10_2.5` / `0:25.2-3.el9_8.5` — el9/el10 streams against an
  **el8** estate. The same-EL-stream rule (EDR-VEX-01 Phase 3) declines that, correctly: a fix in
  a different major stream says nothing about whether this build carries the patch.
  **What the round did establish is worth more than a clearance.** The lookup now REACHES the
  vendor bound — verified against the real string, `MatchesFixPackage("python3.14-pip","pip")` is
  true, note `python3.14-` and not the `python3.12-` the original entry described. Before this
  fix the lookup never found the bound at all, so the same `open` came out **for the wrong
  reason**. Right answer, wrong reason is the failure mode that hides until the data changes.
  **Not a Themis defect, recorded for completeness:** Red Hat publishes no el8 bound for these
  pip CVEs. That is feed/vendor coverage, not logic.

- [x] **KN-VERDICT-2 — a verdict-logic change ships invisible: stamps claim currency the new
  code never produced (filed 2026-09-10; SHIPPED 2026-09-17).** LOW-MED, operability. The D6 stamp records "judged
  against card version N" — but not against WHICH judgement logic. Deploying a binary that
  changes `judgeOccurrence`/`FixesFor` (KN-FIX-4 was the live case) re-judges NOTHING: every row
  is stamp-current, the sweep honestly reports `rejudged:0`, and the new rule's effect waits on
  unrelated feed drift. The operator workaround is a manual stamp reset (`verdict_card_version=0`
  for open rows), used twice on 2026-09-10.
  **SHIPPED 2026-09-17** as the entry recommended — `domain.VerdictGeneration` folded into the
  staleness predicate, so a logic change IS staleness. Migration 000009 adds
  `faultline_matches.verdict_generation` (default 0, so every existing row drains once);
  `StaleVerdictOccurrences` selects `verdict_card_version < f.version OR verdict_generation < $1`;
  `RecordMatch` stamps it on all three write paths and RESETS it with the card version on a
  detail correction, because a current generation stamp keeps the sweep away just as effectively.
  **The stamp is written by the adapter, not carried on `app.Match`**, deliberately: one
  `judgeOccurrence` produces every verdict in a running binary, so the constant is always the
  truth about what judged the row, while a field on Match would make three callers repeat the
  same value and let one forgotten assignment mark a fresh row permanently stale.
  The sweep now logs `generation` beside `rejudged`/`changed`, so "the rule shipped and drained"
  is visible rather than inferred.
  **Same mechanism as `ClassifierGeneration` (000008), and that is the point:** two stamps, one
  idea — a code change advances no data version, so only a constant the query compares against
  can make new logic count as staleness. This entry is the second instance; treat a third as a
  signal to generalize rather than to copy.
  **DEFECT IN THE FIRST CUT, caught on the first VM run (2026-09-17) — the sweep re-judged
  correctly and never CONVERGED.** `RecordMatch`'s stamp-refresh branch was gated on
  `CardVersion > oldStamp || detailChanged`. A row that is version-current and generation-stale
  — which is what EVERY row looks like the moment a changed verdict rule is deployed — satisfied
  neither, so no UPDATE ran and `verdict_generation` stayed behind. Measured live:
  `rejudged:200 changed:0` every two minutes while `stale` sat at **1558 of 1569**. Every verdict
  was correct; progress was zero and there was no path to convergence.
  Fixed by adding the generation term to the gate. **The test that now guards it asserts
  CONVERGENCE, not correctness** — re-judge to the same conclusion, then require the stale query
  to come back empty. The original integration test checked that a generation bump makes a row
  stale, which was true and insufficient: nothing asked whether the row could ever become
  current again. Verified by reverting the gate and watching the new test fail on both
  assertions.
  **Lesson worth keeping:** for any self-targeting sweep, "does it find the work?" and "does the
  work stop being found?" are two different tests, and only the second one catches a spin.
  **CONVERGENCE CONFIRMED LIVE 2026-09-17** after the fix: `stale` 1558 → 780 → **0**, then
  `rejudged:0` steady on every subsequent sweep (batches of 200×5 then 51, at this node's 2m
  interval). `changed:0` across the entire drain, which is the correct result on this estate —
  every re-judgement confirmed its existing conclusion, and the only candidate for a flip (pip)
  is correctly declined by the same-EL-stream rule. A confirming re-judgement now advances the
  stamp, which is the whole point.

- [x] **KN-REVERDICT-1 — the re-verdict loop has no drain-while-full, so a logic-generation
  bump takes DAYS on the shipped default (filed 2026-09-17, measured on the VM run of
  KN-VERDICT-2; SHIPPED 2026-09-17).** LOW-MED, operability. The generation stamp exists so a shipped verdict-rule
  change re-judges promptly. But `reverdictLoop` sweeps only on its ticker or a feed nudge, 200
  rows at a time, and the shipped default is `THEMIS_REVERDICT_INTERVAL=12h` — so a generation
  bump drains 400 rows a day. The 1569-row P1 estate would take **~4 days**; a real estate far
  longer, and the whole point of the stamp is lost in the interval.
  **Measured 2026-09-17:** the VM runs a 2m interval, which masked it entirely — the full drain
  took ~14 minutes there. On the default it would not have been visibly draining at all.
  **Fix shape, already written once:** the same `full`-batch re-sweep the re-classification loop
  uses (`reclassifyLoop` drains while a batch comes back full, which is why 626 cards finished in
  four seconds instead of six hourly ticks). `ReverdictService.Sweep` would need to report
  whether the batch filled, exactly as `ReclassifyService.Sweep` does. Terminates for the same
  reason: each batch stamps the rows it read, so the stale set strictly shrinks.
  **SHIPPED 2026-09-17.** `ReverdictService.Sweep` now reports whether the batch filled and
  `reverdictLoop` drains on one wake-up, so a generation bump lands in minutes rather than days.
  **The loop condition is NOT the one the re-classification loop uses, and copying it would have
  been a bug.** Reverdict SKIPS a release whose Evidence inventory is unreadable (correctly — D6
  fail-safety: judging with a poorer context than the evidence offers, then stamping the result
  current, would silently downgrade the verdict), and those rows stay stale AND unstamped. So a
  release that sorts early with a batch's worth of rows would refill the same batch forever: a
  hot spin during an Evidence outage, precisely when not to hammer it. The loop therefore
  requires PROGRESS — `full && rejudged > 0` — which guarantees the stale set strictly shrinks.
  Reclassify needs no such guard because it stamps every card it reads.
  Guarded by two tests: one pinning the full/partial signal, one pinning the
  full-batch-no-progress combination the guard exists for. app 100%.
  **Dep:** none. **Scope:** SMALL.

- [x] **KN-SCAN-4 — a re-scan with corrected attribution cannot heal a mis-recorded occurrence
  (filed 2026-09-10; (a) SHIPPED 2026-09-10, (b) SHIPPED + LIVE-VERIFIED 2026-09-17).** **Part (a) SHIPPED 2026-09-10** (`fix/kn-scan-4-overlay-on-dedup`):
  RecordMatch's dedup hit now treats the incoming observation as a NEW observation of the same
  occurrence — component detail is overlaid where it differs (last observation wins; a non-empty
  recorded field is never blanked by an empty incoming one), and a detail-only correction resets
  the verdict stamp to 0 so the catch-up sweep re-judges under the corrected identity. Guarded by
  `TestRecordMatch_OverlaysCorrectedDetail`. The 579 already-poisoned rows predate the fix and
  were healed by a one-time operator UPDATE (source := component_name, stamp := 0) — DELETE was
  rejected because Governance's event-fed mirror would have kept the orphaned occurrences open
  forever, which is "overlays, never deletes" earning its keep. **Part (b) remains open,
  design-first:** the purl-changed twin pair (same release+faultline+name+version, different
  purl — the 87 httpd `app:` vs old rows) needs a dedup/supersede rule so a converter identity
  drift cannot mint eternal duplicates; cosmetic after (a) + the repair, so LOW-MED now.
  Original filing follows.
  MED-HIGH for queue truth, **design-first** (touches "overlays, never
  deletes" and the RecordMatch dedup). **Measured live on P1/project-alpha/20.1.0.0-125, minutes
  after KN-MODULE-5 cleared 96 occurrences:** the earlier converter defect had recorded scanner
  occurrences with a poisoned `component_source` (the CSV's file_path — the literal "Managed by
  the Package Manager" on 492 rpm rows, `/usr/sbin/httpd` on 87). `componentPackage()` prefers
  source, the recorded identity is immutable on the row, so every re-judgement asks
  `FixesFor("Managed by the Package Manager")` forever — those rows are PERMANENTLY unclearable,
  whatever bounds arrive. Re-uploading the corrected report healed nothing structurally: rows
  whose purl changed (httpd, `app:` → same `app:` but distinct from the old row) were filed as
  NEW occurrences — so each httpd CVE now carries a cleared row AND a stale-open sibling, and a
  Finding leaves triage only when EVERY carrier occurrence clears, so the 87 stale siblings hold
  every cleared httpd Finding in the queue — while rows whose purl matched were deduped and KEPT
  their poisoned source. Net: 579 rpm occurrences on one release that no feed, sweep, or
  re-upload can ever fix. (The 20 `/opt/...jar` maven sources are the same field usage but no
  maven verdict machinery exists to block — noted, not counted.)
  **Shape of the fix (to grill, not decided):** on a dedup hit, RecordMatch should OVERLAY the
  recorded component detail when the incoming observation differs (better attribution is a new
  observation of the SAME occurrence — an update honors append-only spirit via the verdict
  restamp, not a delete); and the (release, faultline) sibling pair whose purls differ but whose
  (name, version, ecosystem) coincide needs a dedup/supersede rule so a re-scan cannot mint
  eternal stale twins (GUI-12's rescan-dedup solved the evidence layer; this is the match layer).
  **Dep:** none. **Scope:** MED.

- [x] **DEV-COV-1 — the merge gate is DEAD: `main` CI has failed every run for 14 days (filed
  2026-09-10 as a local-only issue; **PREMISE CORRECTED + SEVERITY RAISED 2026-09-16**;
  **FIXED 2026-09-16**).** **MED-HIGH, process.**
  **FIXED by raising the two packages rather than lowering the thresholds** — the shortfall was
  real on both platforms, so re-deriving the numbers would have hidden it. Both gaps were
  genuinely untested behaviour, not accounting:
  - `registry/adapters/store` **73.5% → 87.8%.** Four functions sat at ZERO: `GetProduct` and
    `GetProject` (the two reads the DASH-1 name traversal rests on, including their ErrNotFound
    branches — a caller that cannot tell "no such product" from "a product with an empty name"
    renders a blank page instead of a 404), plus `MicroserviceExists` and `CustomerExists` (the
    C1 estate checks `RegisterDeployment` validates against before inserting).
  - `governance/adapters/http` **87.4% → 97.6%.** Every posture row in the tests was the minimal
    one, so the serializer's optional branches were unreachable: position version and rationale,
    components with their mirrored verdicts, the band, the per-occurrence fix selection and the
    evidence reservation — i.e. most of what DASH-2 / PLAN-3 / EDR-VERDICT-01 D8 exist to put on
    the wire. The new test also pins that an UNSTAMPED fix serializes with no ecosystem rather
    than a guessed one.
  `make check-ci` now passes locally with zero threshold failures. Narrative below kept for
  provenance — the 14-day blind window is the part worth remembering, not the two numbers.
  **The original filing said "CI (`make check-ci`, coverage-greenfield) stays green, so this is
  a local-profile divergence (macOS vs Linux)". That is FALSE, and it was the load-bearing
  claim.** Measured 2026-09-16 against the GitHub Actions history: Linux CI fails on the SAME
  two packages at the IDENTICAL percentages as macOS — `governance/adapters/http` 87.4%
  (threshold 90%) and `registry/adapters/store` 73.5% (threshold 80%). Not a platform
  divergence. A real shortfall on both.
  **First red: 2026-09-02**, run on `Merge feat/occurrence-verdicts: the KN-VERDICT-1 arc`.
  **Last green: 2026-08-26.** EVERY `main.yml` run since has failed — including docs-only
  commits, which is how it stayed invisible — and roughly a dozen merges have landed through a
  gate that could not have stopped any of them.
  **That is the real cost, and it is not "a contributor cannot tell their regression from this
  floor".** It is that `main` has had NO merge signal for two weeks. Every defect filed on
  2026-09-16 (KN-CLAIM-1, GOV-MIRROR-1, KN-SCAN-3b, REG-DUP-1) entered a repository whose gate
  was already failing, and a genuine coverage regression landing today would be
  indistinguishable from the standing red.
  **Fix: make `main` green before anything else is judged by it** — either raise the two
  packages' coverage or re-derive the thresholds with the reason recorded. Bisect start is the
  2026-09-02 merge. Then keep it green, since a permanently-red gate is worth less than no gate:
  it trains everyone to ignore the one signal that would have caught this.
  Original filing text follows for provenance. Measured on macOS, deterministic across runs,
  identical on a
  clean-`main` worktree — so NOT introduced by any current branch: `governance/adapters/http`
  87.4% (threshold 90%) and `registry/adapters/store` 73.5% (threshold 80%); the frozen legacy
  `adapter/notify` intermittently reports 99.7% (threshold 100%) on some runs only, confirming
  profile nondeterminism from the integration-test contribution. CI (`make check-ci`,
  coverage-greenfield) stays green, so this is a local-profile divergence (macOS vs Linux branch
  coverage in the merged integration profile), but it makes the documented pre-commit gate
  unreliable as a signal: a contributor cannot tell their regression from this floor. Decide:
  re-derive the two thresholds from a Linux profile, or make check-coverage.sh print a
  known-divergence note. **Dep:** none. **Scope:** SMALL.

- [x] **GUI-16 — non-JSON scanner exports have no documented road (filed 2026-09-09).** ✅ **CLOSED 2026-09-10** — the Cortex CSV road is documented in TESTING.md (§ scanner reports): the committed `scripts/cortex-csv-to-scan-report.sh` (single sanctioned converter after the 2026-09-10 false-positive case), the SBOM-first upload order, the deterministic `observed_at`, and the KN-SCAN-4 caveat. Original filing follows. LOW-MED,
  operability/docs. **Context:** a user uploaded a Cortex export pair — the SBOM as SPDX JSON (accepted)
  and the scan results as **CSV** (refused in-browser by `JSON.parse`, so no request ever reached
  Evidence). The refusal was correct at every layer: Themis is JSON-only by contract — Evidence's
  `document` is a JSON string, the trust gate runs `json.Valid`, and Knowledge reads a curated envelope.
  **Not a defect**; the gap is that nothing tells an operator what to do next. The file note says the file
  is not valid JSON but not that a conversion road exists, and `TESTING.md`'s jq recipe covers only
  JSON-in/JSON-out (Trivy).
  **Verified live 2026-09-09:** a 556-row Cortex CSV converted offline to the curated envelope ingested
  cleanly through the unmodified pipeline — 554 findings, 542 proposals, 556 matches on the target release.
  So the pipeline needs nothing; only the road needs writing down.
  **Options:** (a) document the CSV→curated-envelope conversion in `TESTING.md` beside the jq recipe, and
  ship the converter under `scripts/` — smallest, keeps the JSON-only contract intact; (b) extend the
  in-browser D16 translator registry — **does not apply**: a translator runs on already-parsed JSON, so it
  is never reached for a CSV; (c) admit non-JSON at the Evidence border — **stop-and-ask**, this changes
  the evidence contract and the domain model, and should not be done to serve one vendor's export format.
  Prefer (a). **Dep:** none. **Scope:** SMALL. **Open question for the filer:** whether Cortex can export
  scan results as JSON at all — if it can, (a) is a stopgap and this closes as docs-only.
  **ANSWERED 2026-10-06: yes, Cortex exports JSON.** The CSV converter is therefore the stopgap this
  filing predicted, and the JSON road is **GUI-16b** below.

- [x] **GUI-16b — the one sanctioned Cortex converter takes CSV only; Cortex also exports JSON
  (filed 2026-10-06, user ask).** ✅ **CLOSED 2026-10-12** — `openspec/changes/archive/2026-11-10-phase3-report-intake`
  groups 1–4. **Both containers of a Cortex export are now accepted inputs** to one converter, and
  the converter moved to where a converter belongs: `internal/evidence/adapters/report` behind
  `POST /api/v1/intake` (EDR-INTAKE-01 D1/D4). The CSV and the JSON array are two **request
  encodings** of one export and produce a **byte-identical** curated document, so the same scan
  dedups to one evidence id whichever road it arrives by — `TestCortexJSONEqualsCSVProjection`,
  plus byte-equality against the retired Python on a committed fixture corpus including the
  2026-10-05 array body. The `jq @csv` shim this item recorded is gone, and with it the
  serialise-a-list-so-the-script-can-split-it-again round trip: `fix_versions` arrives as a JSON
  list and is taken as one. `observed_at` is derived from the export's own data
  (`max(last_observed)`, epoch ms) and is **never** an mtime or the upload time (D3).
  `scripts/cortex-csv-to-scan-report.sh` keeps its name and CLI and is now a thin wrapper that
  POSTs to intake (group 4.2); the rename this item proposed was unnecessary once the script
  stopped converting. **No second converter was written** — the Python is frozen as a test oracle
  under `internal/evidence/adapters/report/testdata/oracle/`, on no operator road.
  **The adjacent defects this item named are resolved with it:** **E1** (PARITY-GAP) is closed
  **for the intake path** — the border now validates the document it is about to file and refuses
  the "well-formed but unreadable by any consumer" class by name (`schema_invalid` /
  `source_invalid` / `unrecognised_format`), before anything is written; group 2.4 put the same
  curated-shape check on the old `POST /evidence` door for `kind=scanner-report`, so the poison
  class is unreachable there too. Full embedded-schema validation of SBOM/VEX standards is a
  different and still-open half of E1 — see PARITY-GAP. **E11** closes too: a `scanner-report` is
  no longer "accepted but not parsed" (it is converted, counted and shape-validated, with
  `findings_total`/`findings_skipped` on the receipt). Knowledge's ACL was correctly left
  unchanged: a vendor dialect still never reaches the domain. Original filing follows.
  LOW-MED, operability. **Goal: CSV *and* JSON are both acceptable
  inputs to `scripts/cortex-csv-to-scan-report.sh`**, so an operator with either export has one road
  and the estate keeps exactly one converter.
  **Measured today**, debugging a live stall: a 427-element Cortex **JSON** export was uploaded, and
  because no JSON road existed it went up as the raw vendor array. The curated contract is
  `{"findings":[…]}`, so Knowledge's ACL refused it (`cannot unmarshal array into
  evidence.scannerReportDoc`), retried 5×, and **halted the evidence stream for 31 hours** under
  EDR-EVENTBUS-01 D8. Converting the same export through the maintained script produced **427 of 427
  findings**, so nothing in the pipeline needed changing — only the road, exactly as GUI-16 said.
  **The shim that unblocked it** (verified against a fixture before use, then on the real 427-row
  export): project the seven fields the script reads to CSV with `jq @csv`, joining array-valued
  fields on `;` and nulling absent ones, then feed the script unchanged. It works and is recorded in
  this item, but it is **serialising a list to text so the script can split it again** —
  `fix_versions` is a JSON array upstream and `re.split(r"[;,]")` downstream — which is the argument
  for doing it properly.
  **Do:** teach the one script to detect a leading `[`, `json.load` it, and feed the same row dicts
  to the existing logic; `fix_versions` then arrives as a list and skips the join/split round-trip.
  Rename it (`cortex-to-scan-report.sh`) with the old name kept as a symlink or a `$0` check.
  **Do NOT:** write a second converter. TESTING.md is explicit that a second Cortex converter is "a
  defect, not a convenience" — the 2026-09-10 case traced 579 permanently-unclearable occurrences to
  an ad-hoc variant. All the judgement that case paid for (ecosystem from the purl, the `.el8`
  RPM-build inference behind KN-SCAN-3b, deterministic `observed_at`) must keep living in one place.
  **Also do NOT** make Knowledge's ACL accept a bare array: a vendor dialect must not reach the
  domain, and the real defect on that side is **E1** (PARITY-GAP) — Evidence validates `json.Valid`
  only, so it accepted a document no consumer could read and the failure surfaced 38 minutes later
  as a halted context. **`observed_at` note:** derive it from the export's own data
  (`max(last_observed)`, epoch **milliseconds** in this export → RFC3339), never a file mtime, or a
  re-conversion produces different bytes and Evidence files a second scan instead of deduping.
  **Dep:** none. **Scope:** SMALL. Related: GUI-16 (CSV road), E1 (ingest validation), KN-SCAN-3b.
  **Superseded in approach (2026-10-11): folded into `openspec/changes/archive/2026-11-10-phase3-report-intake`.**
  EDR-INTAKE-01 D4 moves the one Cortex converter server-side into
  `internal/evidence/adapters/report`; task **1.3** ports the script for **both** the CSV and the JSON
  array, and task **4.2** turns `scripts/cortex-csv-to-scan-report.sh` into a thin wrapper that POSTs
  to intake. So the "Do" above is not built in the Python script — that would be the second
  converter this item forbids. Closes when task 1.3 lands. **(1.3 and 4.2 both landed
  2026-10-12 — see the closure note at the head of this item.)**

---

### E. Process / optional refinements

- [x] **REG-AUTH-1 — a product key could register under ANY product in Registry (filed and closed
  2026-10-13).** HIGH, security. EDR-SECURITY-01 D4 confines a `product:<id>` key to its product, but
  Registry checked only the method floor (`RequireWriteScope`), so a CI key for one product could create
  projects, releases and microservices under every other product, create new products, and register
  customers and deployments. Found while working out how a Jenkins job creates a project under its own
  product. **Done:** Registry's write handlers confine the key, with one byte-identical `403` for a foreign,
  missing or unreadable parent; `POST /products` only returns the key's own product (`200`); customers and
  deployments are admin-only. See EDR-SECURITY-01's 2026-10-13 Registry note and INSTALLATION.md §5b.

- [x] **VM-NET-1 — the VM serves every node on the network with no host firewall and no TLS (filed
  2026-10-13, VM round; closed 2026-10-19).** MED, operability/security. **Repo half done 2026-10-17:**
  `deploy/edge/Caddyfile.example` (443 → 127.0.0.1:8090, `X-Forwarded-Proto` ⇒ Secure cookie),
  `deploy/edge/firewall.sh` (firewalld, ssh + https only, dry-run by default), INSTALLATION.md §7a
  (bind every node to 127.0.0.1 first). **VM apply 2026-10-19, all three steps:** `ss -ltnp` shows all seven
  nodes on 127.0.0.1; Caddy 2.11.7 answers the dashboard (303 to login) and the two CI routes
  (`/evidence/` → intake reached, `/communication/` → callback reached) on 443 with its local CA;
  ufw active, deny incoming, OpenSSH + 443 only. The VM is Ubuntu 24.04, so the firewall script
  gained a ufw branch and the guide names apt beside dnf. `ss -ltnp` shows the dashboard on `*:8090` and the
  six nodes on their ports; neither firewalld nor ufw is active, so 8081–8086 are reachable from the
  office network. Since #156 every node requires `X-API-Key`, so this is no longer an open write surface,
  but the GUI login and every key still cross the network in clear text. **Do:** put Caddy (or nginx) on
  443 with a certificate in front of `localhost:8090` (EDR-GUI-01 D3), and a host firewall that allows only
  443 and SSH; document both in INSTALLATION.md §8. Evidence: `docs/engineering/vm-test-2026-10-12.md`
  (2026-10-13 addendum).

- [x] **OBS-CORR-1 — a long SBOM correlation is silent, so it looks like a stall (filed 2026-10-12,
  VM round; closed 2026-10-17).** LOW, operability. **Done:** the correlation service reports every
  component through a `ProgressReporter` port (the app ring still never logs); the Knowledge
  composition root turns that into a `correlation progress` line per 50 components or 30 s and
  always the last one, with release, evidence, done/total and matches so far. **Measure on the
  VM:** upload a large SBOM and read the lines between the upload and the completion event. A 555-component SBOM took ~4.5 min to correlate; for that whole
  time Knowledge's `stream_cursor` sat still (it advances only after Handle returns) and the log
  showed only the periodic sweeps, so an operator reading the cursor against `max(seq)` saw an
  apparent 5,600-event backlog that was really other streams' events. **Do:** log one progress
  line per N components (or every 30 s) while correlating, with the evidence id and the count
  done/total; and have `scripts/vm-verify.sh` compare the cursor against `max(seq)` for the
  reader's own `source_context` (it already does — say so in INSTALLATION.md §8, done).
  Evidence: `docs/engineering/vm-test-2026-10-12.md` Test 2/3.

- [x] **Record the GUI's vanilla-JS-no-framework choice as an explicit decision (LOW, docs-only).**
  ✅ **CLOSED 2026-11-22**: recorded, with alternatives, and reversed by the owner in EDR-GUI-02.
  Surfaced 2026-08-17: EDR-GUI-01 fixes D1 (a view, one static binary), D7 (a `node --check` JS
  syntax gate — meaningful only because there is no build step), and D8 (`go:embed` assets), and
  STACK.md rejects heavy frameworks on the Go side — but nowhere is "hand-written vanilla JS, no
  React/Vue/htmx, no npm/bundler" stated as a decision with named alternatives, per the
  component-grounding practice. The rationale exists (single-binary deliverable, zero JS
  supply-chain surface, no Node toolchain in a `go build`-only repo, app is stateless
  render-functions-of-JSON); it just lives implicitly across D1/D7/D8. One paragraph in
  EDR-GUI-01 (or a STACK.md row) closes it — worth writing before the GUI grows enough that a
  framework question gets re-litigated from scratch.

- [x] **Tracer-bullet reslice for Evidence** (optional). ✅ **CLOSED 2026-08-07 as MOOT.** The slices
  were a re-scaffolding aid for `phase3-evidence/tasks.md`; that change shipped (M6, 7/7, with a
  5-scenario e2e) and is archived. Re-slicing delivered work would produce a plan for something that
  already exists. Kept below only as the reasoning trail for how the vertical was sequenced.
  **Original (optional) note follows.** Fold these demoable vertical slices into
  `phase3-evidence/tasks.md` if it is re-scaffolded (pre-scaffold draft archived at
  `openspec/changes/archive/2026-07-15-phase3-evidence-prescaffold/`):
  1. Kernel registry vertical (register/lookup Release) — root.
  2. Walking skeleton: `POST` CycloneDX SBOM → Evidence ID (blocked by 1).
  3. Idempotent re-upload → same ID (2).
  4. Read back facts + inventory by ID (2).
  5. SPDX upload (2, 4).
  6. Helpful rejections — unknown release / non-standard format (1, 2).
  7. `EvidenceRegistered` via outbox + relay (2).
  8. List by release (2, 4); dev-only purge (2).

- [x] **Domain glossary upkeep.** ✅ **CLOSED 2026-08-07 — recorded as a PRACTICE, not a task.**
  It has no completion state: a glossary is maintained or it is not, and an open checkbox for
  "keep doing a thing" is a checkbox that stays open forever and dilutes the list around it.
  **The practice:** an EDR that introduces a term defines it in its own Glossary section
  (`EDR-INTELLIGENCE-01` has one; it is the model). Terms that cross contexts belong in the
  architecture book's ubiquitous-language chapter, not in a per-EDR glossary — a term with two
  definitions in two EDRs is exactly the drift a glossary exists to prevent.
  **Re-open only** if a concrete term is found carrying two meanings, which is a defect with a
  name rather than a standing chore.

- [x] **Extend CI with the pipeline e2e (post-M5).** ✅ **DONE** (verified 2026-08-07): `make e2e-pipeline`
  runs on **both** `pr.yml` (pre-merge gate) and `main.yml`, alongside `make check-ci`. It remains outside
  `make check-ci` deliberately, as planned. Original note follows. CI is **live on `main`** (PR #53):
  `.github/workflows/{pr,main}.yml` run a greenfield-scoped **`make check-ci`** (+ `make e2e-evidence` on
  `main`). When M5 lands `make e2e-pipeline` (`phase3-event-infrastructure` tasks 9.1 / 10.4), add an
  `e2e-pipeline` step to `main.yml` (mirroring `e2e-evidence`), and to `pr.yml` if pre-merge pipeline proof is
  wanted. Kept **out of `make check-ci`** deliberately (e2e is slow; consistent with `e2e-evidence`). Optional:
  a `make e2e` / `make ci` aggregate target.

- [x] **Close the PR-gate e2e blind spot (LOW).** ✅ **CLOSED 2026-08-07.** Both halves are done:
  `make e2e-evidence` is now a `pr.yml` step beside `make e2e-pipeline`, so neither e2e suite can
  merge green and redden `main` afterwards; and the "cheap guard" this entry asked for shipped as
  **`make vet-tags`**, wired into `check` and `check-ci`, which type-checks `integration`, `e2e`,
  `llm` and `postgres` in seconds. That guard immediately earned itself twice: it caught two tagged
  callers of `wiring.Wire` the untagged build cannot see, and it revealed that `llm_e2e_test.go` had
  not compiled since the T10 refactor (PLAN-4). **Update:** `pr.yml` now runs
  `make e2e-pipeline`, so the *pipeline* e2e is a pre-merge gate and the original failure mode (a change
  that breaks e2e merging green) is largely closed. Confirmed live the same day: the D14/D15 `Wire`
  signature changes broke `tests/pipeline` compilation, which `make check-ci` **cannot** see because the
  file carries `//go:build e2e` — `go build ./...` skips tagged files entirely. The PR gate would have
  caught it. **What remains:** `make e2e-evidence` still runs only on `main.yml`, so the Evidence-specific
  e2e keeps the old blind spot. Also worth a cheap guard: a `go vet -tags=e2e ./tests/...` step (or folding
  the tag into the lint pass) would surface a *compilation* break in seconds instead of after a full
  embedded-Postgres e2e run. Original note follows. `make e2e-evidence` runs only on the
  post-merge `main.yml`, not on `pr.yml` (it carries the `e2e` build tag, excluded from `check`/`check-ci`), so
  a change that breaks e2e merges **green** and only reddens `main` afterward. This bit us: PR #55 renamed
  `evidence_outbox.evidence_id` → `subject` (M5 migration `000002`) without updating the e2e `outboxCount`
  helper; the PR passed, `main`'s Main run went red, fixed in PR #56 (`8c6a7c3`). **Decision:** stays
  backlogged at low priority — revisit **after M5**; implement only if it recurs or a green gate ends up with a
  straight dependency on pre-merge e2e proof. Natural fix is to run e2e on `pr.yml` too (folds into the
  pipeline-e2e item above once `make e2e-pipeline` exists).

- [x] **CI-PROP-1 — CI fails intermittently on a FROZEN-tree defect.** ✅ **FIXED 2026-08-07 via option
  (a).** **Severity was understated when filed:** it is not nightly-only. `make check-ci` — the *pre-merge*
  gate — ran `go test ./...` across the whole repo, so the flaky property could redden the main gate at
  rapid's default check count, and did, roughly ten minutes after the entry claimed otherwise. The earlier
  green runs were luck.
  **Fix, mirroring the `coverage` / `coverage-greenfield` pair that already existed:** `test-greenfield` and
  `test-property-greenfield`, with `check-ci` and the property workflow switched to them. `make check` and
  `make test-property` still run the whole repo. The exclusion is expressed as a regex over
  `go list ./...` rather than an allow-list, so a newly scaffolded greenfield package is gated the moment it
  exists — an allow-list silently omits whatever nobody remembered to add. `GREENFIELD_DIRS` is *derived*
  from `COVERAGE_PKGS_GREENFIELD` for the same reason. Verified with three consecutive green `check-ci`
  runs.
  **Found while fixing it — a second, worse hole.** `make test-property` selects with
  `-run 'Property|Prop_'`, and `TestReconcile_OrderIndependent` — the **D2 determinism guarantee, the
  single most important invariant in Knowledge** — did not match. It had therefore run only at rapid's
  built-in 100 examples under `make test`, and had been excluded from **every** 1000-, 5000- and
  20000-example sweep the project has ever done, while appearing to be covered by the property gate.
  Renamed, swept at 20000 (passes), and the convention is now **enforced** by
  `TestRapidPropertiesAreNamedForTheDeepRun` in `tests/architecture`, which parses each greenfield test
  file and fails on any rapid test whose name the filter would skip. A convention enforced by nothing is
  one that has already been broken somewhere nobody has looked.
  **What is NOT fixed:** the redactor itself. `internal/adapter/notify` is reference-only under the freeze,
  the mechanism is recorded below, and the defect is now simply out of the gate's scope rather than
  suppressed. Original report follows.
- [x] **CI-PROP-1 (original report) — The scheduled Property Tests job fails intermittently on a FROZEN-tree defect.**
  ✅ **CLOSED 2026-08-07 via option (a).** `property-tests.yml` runs `make test-property-greenfield`,
  scoping the gate to the go-forward tree exactly as `check-ci` already scopes coverage. The UNDERLYING
  non-idempotence in `internal/adapter/notify` is unfixed and stays that way — the tree is frozen and
  this is not the one sanctioned exception. What mattered was the SIGNAL: a scheduled job red a
  quarter of the time trains everyone to ignore it, and would then hide a real greenfield property
  failure. `make test-property` still runs the whole repo for anyone who wants it. Original report follows.
  _(Found 2026-08-07 while verifying the post-merge CI on `main`.)_ The nightly `Property Tests` workflow
  runs `make test-property RAPID_CHECKS=20000`; the same tests run at the default 1000 checks in `make
  check`, which is why this is invisible pre-merge. `TestRedactLogMessageIdempotentProperty` in
  **`internal/adapter/notify`** — the frozen v0.3.x tree — fails roughly **1 run in 4** at 20k checks.
  **Mechanism (isolated, not inferred):** `redactLogMessage` rewrites `password <secret>` to
  `password=****`, INSERTING an `=`. Its own output then matches its own keyword-with-`=` pattern, so a
  second pass yields `password==****`, a third `password===****`:

      in    = "authpassword !!!!!! https://h.example/webhook/!!!!!!"
      once  = "authpassword=**** https://****/webhook/****"
      twice = "authpassword==**** https://****/webhook/****"

  **Not a leak** — the secret is gone after the first pass, and `TestRedactLogMessageNoLeakProperty`
  passes. It is a non-idempotence bug that only bites when a message is redacted twice (two layers both
  scrubbing, or a re-log of an already-scrubbed line).
  **The fix is BARRED:** `internal/adapter/notify` is the frozen v0.3.x tree, reference-only, and the one
  sanctioned exception on record is the NVD CVSS-4.0 maintenance fix. This is not that.
  **The real cost is the CI signal, not the bug.** A scheduled job that is red a quarter of the time trains
  everyone to ignore it, and it will then hide a *greenfield* property failure when one appears. Options,
  none taken here because each is a process decision: (a) scope `test-property` to the greenfield tree the
  way `check-ci` already scopes coverage — the cleanest, and consistent with the frozen-tree policy;
  (b) skip this one test under a build tag with a pointer to this entry; (c) take the fix as a second
  sanctioned exception. **Where it plugs in:** `Makefile` (`test-property` package selection) or
  `.github/workflows/property-tests.yml`. **Scope:** LOW to fix, MEDIUM if left — a permanently-noisy gate
  is a gate nobody reads.

- [x] **Bump GitHub Actions off Node 20 (LOW).** ✅ **CLOSED 2026-08-07** — done while the workflows
  were open anyway for the e2e-evidence gate, which is exactly the "next time they are touched" this
  entry was waiting for. `actions/checkout@v4 → v5`, `actions/setup-go@v5 → v6` across all four
  workflows, clearing the runner deprecation warning on every run.

---

### Not in scope (recorded so they are not mistaken for pending)

- The legacy `internal/` PoC tree is **reference only** and frozen at v0.3.x — not modified, not part of this
  backlog.
- `themis-ai-1` / `themis-phase-2` are archived as superseded (fold into M4 / reference).

---

## Part 2 — Legacy PoC history (frozen — reference only)

All deferred proposals and unimplemented items, organised by phase. Each entry records:
what it is, why it was deferred, which Phase 1 hooks or interfaces are already in place,
and the target phase.

---

### Phase decision log

The original `proposal-initial.md` defined:

- Phase 2 = Native React SPA (Web UI)
- Phase 3 = Full-Featured Platform (Docker, RBAC, HA)

**These boundaries were changed during Phase 1 design, then refined further before Phase 2
started.** The current plan:

- Phase 2 = AI enrichment, EPSS/KEV, upstream VEX feeds, VEX export — split into three
  sub-phases (2a, 2b, 2c) because the full scope is too large to implement reliably as one
  change and the AI layer depends on signals being healthy before meaningful testing is possible
- Phase 3 = Rate limiting + runtime observability + cosign/sigstore + CI/CD ingestion +
  deployment + UI + enterprise features

Rationale for sub-phase split: Phase 2a (signals + graph + VEX export) delivers standalone
value and validates the data foundation. Phase 2b (AI workers + RAG + pgvector) can only be
meaningfully tested after EPSS/KEV/ExploitDB are healthy. Phase 2c (auto-apply thresholds)
requires the KB to be seeded with real analyst decisions before confidence thresholds are
tunable. Splitting also lets each sub-phase be tagged as a release (v0.2.0, v0.3.0, v0.4.0).

---

### Intelligence Source Tiers — Reference

**Canonical classification of all Themis intelligence sources by importance tier.**
Reference document: `openspec/intel-source-tiers.md`.
All feed adapters and schedulers must emit errors at the tier level defined there.

| Tier | Name | Failure behaviour |
| ---- | ---- | ----------------- |
| 1 | Critical — Mandatory | `ERROR` + `signals_stale=true` + operator notification |
| 2 | Strongly Recommended | `WARN` + `degraded_feeds[]` in status API |
| 3 | AI Enrichment Gold | `INFO` + metric counter, no status API impact |
| 4 | Future / Planned | `DEBUG` only — not yet implemented |

See `openspec/intel-source-tiers.md` for the complete source list, Prometheus metric
convention, status API response shape, and Go code conventions per tier.

---

### HIGHEST PRIORITY (schema work) — Core Data Model Restructure (`themis-core-model`)

**Decided: 2026-06-16. All decisions confirmed. This is the next breaking change and ships as
`v0.3.0` together with Phase 2b.**

It gates everything that depends on the schema: the artifact/version registration endpoints
(Group 16.4 / 16.10), the G3 "VEX export without SQL" fix, and Phase 2b planning. It does
**not** gate the `v0.2.1` maintenance release — Group 31 feed fixes and the Group 16 hardening
remainder (16.1–16.3, 16.5–16.8) touch no schema and ship first, ahead of this restructure.
See "Release versioning — reconciliation" below.

#### Why now

The current model conflates two distinct concerns inside `sbom_documents`:

- **Composition** — what is in the artifact (stable; determined by the image digest)
- **Vulnerability scan** — what was found at a point in time by a specific scanner
  (temporal; evolves as CVE databases are updated)

This conflation causes three concrete problems that compound with each phase built on top:

1. **Silent triage loss on rescan.** `risk_context` keys off
   `component_vulnerability_id`, which is tied to a specific scan document row. Every
   rescan creates new `component_vulnerabilities` rows → new `risk_context` rows →
   all previous `accepted_risk` / `false_positive` decisions are silently orphaned.
2. **`is_latest` / `supersedes_id` anti-pattern.** The linked-list chain on
   `sbom_documents` makes it impossible to cleanly answer "how many scans exist for
   this artifact?" and is not used consistently across the codebase.
3. **Phase 2b lock-in.** AI workers in Phase 2b will reference
   `component_vulnerability_id → sbom_document_id`. After Phase 2b ships, fixing
   `risk_context` means migrating all AI enrichment output tables too.

#### Confirmed decisions (no open questions)

| # | Question | Decision |
| - | -------- | -------- |
| Q1 | Does `version` always require a `project` parent? | **Yes — mandatory.** A default project is auto-created on product registration. `version.project_id NOT NULL` always. No optional FK. |
| Q2 | Is `artifact.image_digest` globally UNIQUE? | **Yes — globally.** Same digest = same physical content = same artifact. One artifact can only belong to one version. No join table needed. |

#### New entity hierarchy

> **Refined in the `themis-core-model` design (2026-06-18):** `sbom` is keyed
> `(artifact_id, sbom_checksum)`, not strictly 1-per-artifact — see design decision D9
> (handles multi-tool/corrected SBOMs without orphaning findings). Other refinements there:
> D10 latest-scan invariant, D11 denormalized version-qualified purl+cve, D12 ingest
> idempotency, D13 squashed migration baseline + schema-skew guard.

```text
product
  └── project  (product_id)               ← unchanged
        └── version  (project_id)          ← was: version.product_id
              └── artifact  (version_id,   ← merges current artifact + images tables
                              image_digest TEXT UNIQUE)
                    │
                    ├── sbom         (artifact_id)            1 per artifact
                    │     └── component_versions  (sbom_id)
                    │     └── dependency_relationships (sbom_id)
                    │
                    └── scan_report  (artifact_id, scanner)   N per artifact
                          └── component_vulnerabilities (scan_report_id)
                                └── risk_context  ← PK moves to (artifact_id, purl, cve_id)
```

`sbom` = the bill of materials (what is installed — stable for a given digest; Layer 0
immutable inventory). `scan_report` = one scanner's findings at one point in time
(temporal; ordered by `scanned_at DESC`). "Latest scan" = `ORDER BY scanned_at DESC
LIMIT 1` — no `is_latest` flag needed.

#### Tables replaced / merged

| Old table | New table | Change |
| --------- | --------- | ------ |
| `product_versions` | `versions` | `project_id FK` replaces `product_id FK` |
| `artifacts` + `images` | `artifacts` | Merged into one table; `image_digest` moves here; `images` table dropped |
| `sbom_documents` | `sboms` + `scan_reports` | Split: composition → `sboms`; temporal scan → `scan_reports` |

#### FK column renames (same logic, different target table)

| Column | Was | Now |
| ------ | --- | --- |
| `component_versions.sbom_document_id` | `sbom_documents` | `sboms` |
| `dependency_relationships.sbom_document_id` | `sbom_documents` | `sboms` |
| `component_vulnerabilities.sbom_document_id` | `sbom_documents` | `scan_reports` |
| `vex_documents.sbom_document_id` | `sbom_documents` (nullable since mig 000019) | `artifacts` |

#### `risk_context` key change — the triage persistence fix

```text
Before: UNIQUE component_vulnerability_id   ← tied to one scan document row; lost on rescan
After:  PRIMARY KEY (artifact_id, component_purl, cve_id)   ← identity-based; survives rescans
```

A triage decision means "for CVE-X in component pkg:apk/busybox@1.36 running in this
artifact, we accept the risk." That identity does not change when the artifact is
rescanned. The new PK makes this explicit.

#### Eliminated anti-patterns

- `sbom_documents.is_latest` — **removed.** Latest scan = `ORDER BY scanned_at DESC LIMIT 1`.
- `sbom_documents.supersedes_id` — **removed.** No more linked-list chain.

#### What does NOT change (entire Phase 2a intelligence layer preserved)

All Phase 2a business logic — EPSS/KEV sync, ExploitDB, Layer 1 deterministic rules,
Layer 2 blast-radius, VEX matching algorithms, VEX export — is unchanged. Only the FK
traversal is updated (different column names pointing to new tables).

Tables that survive without structural change: `vulnerabilities`, `epss_kev_signals`,
`exploit_records`, `vex_assertions`, `triage_history`, `audit_log`, `api_keys`,
`notification_rules`, `ingestion_jobs`, `system_state`, `microservices`, `deployments`,
`customers`, `asset_graph_nodes`, `asset_graph_edges`, `intelligence_signals`,
`runtime_exposures`, `remediation_actions`.

#### Implementation scope

- Replace migrations 000001–000004 with new migrations for `versions`, `artifacts`,
  `sboms`, `scan_reports`; adjust FK references in migrations 000005–000019 (additive
  ALTER TABLE changes per affected table — no data mutations)
- ~24 non-test `.go` files updated: domain types, store layer, use cases, adapters,
  API handlers (FK column rename propagation only — no algorithm changes)
- ~30 test files updated: SQL fixture references to `sbom_document_id`, `image_id`
- `risk_context` store queries updated for new PK shape
- Ingestion use case: one ingest call produces one `sboms` row + one `scan_reports` row
  (split from current single `sbom_documents` insert)

#### Impact on Group 16 items

- **16.4** (`POST /api/v1/products/{id}/images`) — replaces with `POST /api/v1/products/{id}/artifacts`
  under the new merged table; same intent, updated path and payload.
- **16.10** (`POST /api/v1/products/{id}/versions`) — `product_versions` becomes `versions`
  with `project_id` FK; endpoint becomes `POST /api/v1/projects/{id}/versions`. The auto-create
  default project on product registration satisfies the single-project case without SQL workarounds.

---

### Release versioning — reconciliation (2026-06-17)

Phase 2a was tagged `v0.2.0` before Phase 1's Group 16 hardening finished, which
stranded the planned `v0.1.0` milestone _below_ an already-published release. This was
reconciled as follows:

- **`v0.1.0`** — created retroactively on the Phase 1 completion commit (`a94f3ba`,
  PR #10), replacing the old `themis-phase-1` tag. Tag history now reads
  `v0.1.0 → v0.2.0`. `v0.1.0` is **done** — it is no longer a future gate.
- **`v0.2.0`** — Phase 2a Signal Foundation (released).
- **`v0.2.1`** — maintenance release: Group 31 feed-reliability fixes + the Group 16
  hardening remainder. No breaking changes. (Released.)
- **`v0.3.0`** — **released 2026-06-24:** `themis-core-model` (breaking schema restructure) **+
  the Layer-0 Correctness & Observability refactor (CR-1…CR-10)**. _(Re-scoped: Phase 2b was
  originally bundled here but moved to `v0.4.0` so the Layer-0 hardening could ship first.)_
- **`v0.3.2`** — correlation correctness (canonical CVE-ID keying + el8/el9 release-stream
  scoping) + post-v0.3.0 feeder resilience. (Released.)
- **`v0.3.3`** — distro-authoritative correlation identity (`PackageIdentityMatch` tightened, fixes
  the empty-ecosystem NVD over-match) + NVD by-CVE backfill robustness (throttle → transient) +
  remediation (`fixed_version`/`installed_version`) surfaced on the findings API. (Released.)
- **`v0.3.4`** — preserve backfilled CVSS in the catalog upsert (conditional `ON CONFLICT`; no
  clobber to `unknown`/0 on re-correlation). (Released.)
- **`v0.3.5`** — Red Hat VEX overlay via on-demand Security Data API (Option B);
  `adapter/redhat` + `usecase/enrichment.RedHatVEXService`. (Released.)
- **`v0.3.6`** — Red Hat VEX minor-stream false-resolution fix: scope verdicts to the main
  `enterprise_linux:N` stream + read the `epoch=` PURL qualifier (stops false `resolved` on
  vulnerable RPMs). (Released; PR #39.)
- **`v0.3.7`** — OSV GIT-range over-match fix: skip `GIT`-type OSV ranges so commit hashes never
  become version bounds or `fixed_version` (Jinja2 CVE-2016-10745 false positive). (Released; PR #41.)
- **`v0.3.8`** — scoped vulnerability-listing endpoints (`GET /products|projects/{id}/vulnerabilities`,
  `.../versions/{v}/vulnerabilities`) reusing the scan-findings shape via `v_latest_findings`.
  (Released; PR #42.)
- **`v0.3.9`** — feed registry: user-defined `vexfeed.feeds` delta list (add / override / disable
  feeds by name) merged over built-in defaults. (Released; PR #44.)
- **`v0.4.0`** — Phase 2b (AI Intelligence).
- **`v0.5.0`** — Phase 2c (AI-Assisted VEX).

Nothing below `v0.2.0` will ever be tagged again.

> The v0.3.x maintenance line (v0.3.2–v0.3.9) is **complete and released** — non-breaking
> correctness/feature patches shipped from `main` on the v0.3.0 schema (no migrations); each has a
> `docs/release-notes/release-notes-v0.3.x.md` and a `CHANGELOG.md` section. `openspec/STATUS.md` and
> `PROJECT_CONTEXT.md` were refreshed to v0.3.9 on 2026-07-02.

---

### Group 16 — Phase 1 hardening remainder (now targets v0.2.1)

These post-completion tasks close gaps found after the main Phase 1 build. The original
"gate before tagging `v0.1.0`" framing is retired (`v0.1.0` is tagged). The hardening
tasks now ship in the **v0.2.1** maintenance release; the two new registration endpoints
moved under `themis-core-model` because that change redefines both.

| # | Task | Status |
| - | ---- | ------ |
| 16.1 | OSV query: normalise Alpine package names before lookup (strip `so:` prefix, map `py3-foo` → `python3-foo`) | **Done** (v0.2.1) |
| 16.2 | Integration test: Alpine SBOM ingest with OSV-matched CVEs | **Done** (`TestV021AlpineSBOMOSVCorrelation`) |
| 16.3 | Integration test: rpm-based SBOM ingest with unsupported ecosystem skipped cleanly | **Done** (`TestV021RPMSBOMIngestSkipsUnsupportedOSV`) |
| 16.4 | REST endpoint to register an artifact before SBOM upload | **Moved → `themis-core-model`** (`POST /api/v1/products/{id}/artifacts`) |
| 16.5 | Upload helper script (curl-based) for local testing and CI pipelines | **Done** (`scripts/upload-sbom.sh`, `scripts/alpine-e2e-gate.sh`) |
| 16.6 | `make check` run clean after all hardening items | **Done** (v0.2.1) |
| 16.7 | Coverage: `adapter/store/` reaches ≥90% | **Done** (91.6%) |
| 16.8 | Coverage: `adapter/osv/` reaches ≥90% | **Done** (93.6%) |
| 16.9 | Git tag `v0.1.0` and Phase 1 release notes | **Done** (retroactive tag, 2026-06-17) |
| 16.10 | REST endpoint to register a version | **Moved → `themis-core-model`** (`POST /api/v1/projects/{id}/versions`) |

---

### Phase 2 backlog

Phase 2 is split into three sub-phases. Master architecture reference:
`openspec/changes/themis-phase-2/proposal.md` and `design.md`.
Current implementation status: `openspec/STATUS.md`.

---

#### KNOWN GAP — Red Hat CSAF VEX overlay never ingests (confirmed 2026-06-28)

**Status:** ✅ RESOLVED via **Option B** (v0.3.5) — on-demand Red Hat Security Data API
(`adapter/redhat` + `usecase/enrichment.RedHatVEXService`), the backlog-recommended approach
below. For each open RPM-family CVE, Themis fetches
`access.redhat.com/hydra/rest/securitydata/cve/{CVE}.json`, resolves the verdict for the
component's exact EL stream (CPE→major), and writes a VEX-overlay assertion keyed to the
finding's PURL so the existing matcher applies it: `fix_state: "Not affected"` →
`effective_state=not_affected` (a visible, human-overridable signal — the ncurses
CVE-2022-29458 case), `affected_release` → the back-ported fix NEVRA, and `threat_severity` +
statement → the justification. Severity is context only (no auto-rescore; the analyst decides).
The exact-PURL approach made the `namespaceAliases` `rocky/alma→redhat` change unnecessary (no
over-suppression risk). The broken `CSAFDirectoryFeedSource` crawler analysis below is retained
for history.

**Severity:** value-add accuracy gap (not a correctness bug). Distinct from, and a
follow-on to, the release-stream fix (PR #30, which removes the el8↔el9 cross-stream
false positives — the actual correctness bug).

**Symptom:** `vex_assertions` is empty (0 rows) on a fully-correlated deployment;
`upstream_vex_coverage` is `not_covered` on every finding; no finding ever carries
`source = rhsa`. So Red Hat's authoritative vendor verdicts never reach findings —
e.g. CVE-2022-29458 / ncurses shows NVD **High** instead of Red Hat **Low /
"Not affected"** (vulnerable code is the build-time `tic`, not `libncurses`).

**Root cause:** `vexfeed.CSAFDirectoryFeedSource.Fetch` (`adapter/vexfeed/csaf_directory.go`)
is a **one-level** crawler: it GETs the index URL and regex-scrapes `href="*.json"`
(`csafAdvisoryLinkRE`). But Red Hat's CSAF repos serve a _fancy-index_ HTML listing of
**year subdirectories** (`1999/` … `2026/`) with **zero** top-level `.json` links, so
`extractCSAFLinks` returns nothing → 0 docs parsed → 0 assertions. Confirmed empirically:
`curl .../data/csaf/v2/vex/ | grep -c 'href="[^"]*\.json"'` → `0`; links are all `YYYY/`.
The **same crawler backs both** `rhel_vex_url` (the VEX overlay) **and** `rhel_csaf_url`
(the RHEL-advisory rpm correlation source in `api_wiring.go`), so **both have always been
empty**. (Recursing per-file is infeasible: the tree is hundreds of thousands of docs.)

**Related (downstream, do second):** even once data lands, the `namespaceAliases` table
(`adapter/vexfeed/normalize.go`) only maps `rhel→redhat`, `alma→almalinux`; a Rocky
component (`pkg:rpm/rocky/…`) is `namespacesEquivalent("rocky","redhat") = false`, so
Red Hat verdicts still won't match. Add `rocky→redhat` and `alma→redhat` (RHEL clones are
1:1 rebuilds; same NEVRA = same build) **scoped to the overlay**, after ingestion works.

**Fix options:**

- **Option B — on-demand Red Hat Security Data API (recommended).** Mirror the existing
  CVSS-backfill pattern (`usecase/enrichment/cvss_backfill.go`): for each distinct
  RPM-family CVE in open findings, query `access.redhat.com/hydra/rest/securitydata/cve/{CVE}.json`,
  then apply per EL stream — vendor `threat_severity` (often lower than NVD), `package_state.fix_state`
  (`Not affected` → suppress; `Will not fix`/`Affected` → keep + contextualise), and the
  `affected_release` fixed NEVRA. Bounded by distinct-CVE count (≈363 on the test SBOM),
  rate-limitable, cacheable. Solves the ncurses case directly.
- **Option A — bulk CSAF archive ingestion.** Replace the crawler: download
  `archive_latest.tar.zst`, zstd-decompress + untar, `ParseCSAF` each doc into `vex_assertions`.
  Complete offline overlay but heavy (new zstd+tar dependency, gigabytes, hundreds of
  thousands of docs; needs year/product scoping).

**Hooks already in place:** `ParseCSAF` (single-doc parser), `vexfeed.Service` + `Store`
(`PostgresAssertionStore` → `vex_assertions`/`vex_documents`), `EnrichmentAssertionReader`,
`StartVEXFeedScheduler`. For Option B: the per-CVE enrichment/backfill scheduler pattern.

**Supersedes** the thin "Red Hat CSAF directory crawl" row in the _Post-2a follow-on —
Vendor VEX feed operations_ table below. **Target:** v0.3.x correlation-accuracy follow-on.

---

#### KNOWN GAP — OSV.dev app-ecosystem version-range quirks (found 2026-06-29, during v0.3.3 E2E)

**Status:** GIT-range over-match ✅ **RESOLVED in v0.3.7**; major-line crossing **reclassified**
(not a Themis bug — see Resolution). The OSV `ranges[].type` is now read: `GIT` ranges are
skipped so a commit SHA never becomes a version bound or a `fixed_version`, and a GIT-only entry
fails closed via the existing `none` sentinel (an explicit `versions` list is still honoured).
Verified against the real OSV `/v1/query` records for Jinja2 (`PYSEC-2019-220`) and urllib3.

**Severity:** correctness (over-match) for application ecosystems (pypi/npm/…), **distinct
from** the distro (apk/rpm) work in v0.3.3. Surfaced when the new findings API exposed
`fixed_version` (v0.3.3 item 3): two OSV.dev-correlated pypi findings on the Rocky-8 test
SBOM are wrong, both from version-range handling the unified engine does not cover for the
`OSV.dev live` (`source = osv`) path.

**Symptoms (verified on the fresh v0.3.3 scan):**

- **GIT-range over-match.** `CVE-2016-10745` (Jinja2, fixed upstream in **2.8.1**, 2016) is
  flagged on installed **Jinja2 3.1.6** (2025) — a clear false positive — and its
  `fixed_version` surfaces as a **git commit SHA** (`9b53045c…`), not a semver. The OSV
  record expresses the affected range as a `GIT` range (commit introduced/fixed) rather than
  a `SEMVER`/`ECOSYSTEM` range; the live OSV path does not resolve GIT ranges to versions, so
  the range is mishandled and the commit hash leaks through as the "fix".
- **Major-line crossing.** `CVE-2026-21441` flags urllib3 **1.26.20** with `fixed_version`
  **2.6.3** — the 1.26.x maintenance line is independent of 2.x (same shape as the el8/el9
  stream problem, but for a Python package), so a 2.x fix should not mark a 1.26.x install
  affected unless the OSV record lists a 1.26.x range too.

**Root cause (to verify in code):** the OSV.dev live path (`adapter/osv/client.go` /
`component_fetcher.go`) maps OSV `ranges` to the canonical constraint set assuming
`SEMVER`/`ECOSYSTEM` events; `GIT`-type ranges (and multi-line packages where a fix exists per
major line) are not handled — there is no commit→version resolution and no per-line scoping.
The distro feeds avoid this (NEVRA + the `RPMReleaseMajor` stream guard from v0.3.2); app
ecosystems have no equivalent.

**Resolution (v0.3.7):**

- **GIT-range over-match — fixed.** `osvRange` now carries `type`; `isUnusableRangeType` skips
  `GIT` ranges in both `extractAffectedVersions` and `extractFixVersions` (`adapter/osv/client.go`).
  OSV always attaches a `SEMVER`/`ECOSYSTEM` range or an explicit `versions` list when an
  ecosystem fix exists (Jinja2 `PYSEC-2019-220` carries both a `GIT` range and `ECOSYSTEM < 2.8.1`),
  so this is safe; a GIT-only entry with no versions list fails closed (`none`).
- **Major-line crossing — reclassified as OSV data-faithfulness, not a Themis bug.** Verified on
  the real OSV `/v1/query` records: multi-line packages (urllib3 `CVE-2024-37891`) are published as
  **separate `affected` entries** (`< 1.26.19` and `>= 2.0.0, < 2.2.2`), which the existing code
  already turns into correct OR-groups — `1.26.20` matches neither. A residual over-match only
  arises when OSV itself gives an unbounded `introduced:0 → fixed:X.Y.Z`, i.e. Themis is faithfully
  applying OSV's own range. Adding a "major-line suppression" heuristic was **declined**: it would
  hide real findings, contradicting this file's deliberate recall-first stance ("a false positive
  is safer than hiding a real finding"). If OSV's range is wrong, the fix belongs upstream in OSV.

**Hooks:** the OSV range parse in `adapter/osv/client.go` (`osvRange.Type`, `isUnusableRangeType`,
`extractAffectedVersions`, `extractFixVersions`); `domain.VersionMatches` for the constraint match.

---

#### KNOWN CHARACTERISTIC — RPM module fan-out vs Red Hat per-subpackage VEX (confirmed 2026-06-30, v0.3.5 E2E)

**Status:** expected behavior, **not a bug.** Documented so the `not_covered` state on module
subpackages is not re-investigated as a Red Hat VEX overlay failure. Decision (2026-06-30): keep
`not_covered` as the honest state — do **not** fabricate a vendor verdict from Red Hat's silence.

**Symptom (verified on the live Rocky-8 deployment):** for a module-scoped CVE, every binary
subpackage built from the module shows `upstream_vex_coverage: not_covered`, e.g. CVE-2026-48962
appears on 9 `perl-*` findings (perl-File-Path, perl-HTTP-Tiny, perl-Scalar-List-Utils,
perl-Term-ANSIColor, perl-MIME-Base64, perl-Data-Dumper, perl-Pod-Usage, perl-Pod-Escapes,
perl-constant) all `not_covered`, while `perl-IO-Compress` is `covered`.

**Why (two feeds, two granularities):**

- **Rocky OSV** records the CVE against the perl **module/SRPM**, so the Correlator fans it out to
  _every_ binary subpackage built from that module → findings on all siblings.
- **Red Hat Security Data API** tracks the CVE only under the genuinely-vulnerable subpackage
  (`affected_release` el8: `perl-IO-Compress-0:2.081-2.el8_10`) plus the module stream
  (`perl:5.32-8100020260616084412…`). It publishes **no** `package_state`/`affected_release` for
  the other subpackages.
- `domain.RedHatCVEReport.VerdictForStream` does an **exact** package-name match
  (`internal/domain/redhat_vex.go`), so the fanned-out siblings get `Covered=false` → no overlay
  assertion → `not_covered`. The exact-match path is correct; `perl-IO-Compress` is `covered`.

**Why we don't "fix" it by inferring a verdict:** Red Hat's _silence_ on a subpackage is not a
"Not affected" statement — inferring one would be a fabricated suppression, exactly the false-positive
risk the overlay design avoids (Themis surfaces vendor signals; it never auto-rescopes severity).
`not_covered` is the truthful state: the vendor made no per-subpackage statement.

**Verify the cycle ran (discriminating check):** `perl-IO-Compress` must be `covered` with a
`Red Hat: … on RHEL-8 …` justification:

```sh
psql "$THEMIS_DATABASE_DSN" -c "
SELECT rc.component_purl, rc.upstream_vex_coverage, va.status
FROM risk_context rc
LEFT JOIN vex_assertions va ON va.component_purl = rc.component_purl AND va.cve_id = rc.cve_id
WHERE rc.cve_id = 'CVE-2026-48962' AND rc.component_purl LIKE '%perl-IO-Compress%';"
```

**Deferred enhancements (not scheduled; both were considered and declined on 2026-06-30):**

- _Module-aware overlay_ — when Red Hat's CVE doc carries a _module_ `affected_release` for the
  stream (e.g. `perl:5.32`), attach an informational, context-only overlay to module-member
  siblings pointing at the module RHSA. Flips `not_covered → covered` as a breadcrumb but cannot
  reliably prove "fixed" (the component NEVRA's `.module+elN.M.0+<build>+<hash>` token is not
  directly comparable to the module context build `8100020260616084412`), so it adds little over
  honest `not_covered`. Hooks: `VerdictForStream` + `RedHatVEXService.buildAssertion`.
- _Distro-layer fix_ — stop the Correlator propagating a module-scoped CVE to siblings that don't
  contain the vulnerable code. Most correct but highest regression risk (touches the Correlator and
  distro-OSV mapping across all RPM modules: perl, httpd, …).

---

#### DEFECT (RESOLVED v0.3.6) — Red Hat VEX overlay falsely "resolved" RPM findings via minor-stream backports

**Status:** ✅ RESOLVED in v0.3.6 (PR #39). Security-critical correctness bug in the v0.3.5 Red Hat
VEX overlay: genuinely-vulnerable RPM findings were marked `fixed` → `effective_state=resolved`
(risk 0), **hiding live vulnerabilities** — the dangerous (under-reporting) failure direction.

**Symptom (live Rocky-8 deployment, 2026-06-30):** **25 findings** falsely resolved — 11 `python3`,
6 `openssh`, `libtiff`/`compat-libtiff3`, `glib2`, `libxml2`, … — each an `el8_10` install exactly
one release below the correct main-stream fix (e.g. libtiff `4.0.9-36.el8_10` vs fix
`4.0.9-37.el8_10`). Metric read `themis_redhat_vex_total{status="fixed"}=25, affected=7,
not_affected=0`; every `resolved` row had `installed < source_fixed_version`.

**Root cause:** `RedHatCVEReport.VerdictForStream` collapsed every `el8.*` CPE to major `"8"` (the
old `redHatCPEMajor` matched `enterprise_linux:` and `rhel_aus/eus/e4s/tus:` alike) and kept the
**last** `affected_release` it iterated — almost always an older minor-version-locked backport (e.g.
`4.0.9-29.el8_8.2`, the 8.8 E4S line). Comparing a rolling `el8_10` install (release 36) against
that backport (release 29) gave `installed >= fixed` → false `fixed`. A latent second bug masked it
for epoch-bearing packages: the `epoch=` PURL qualifier was dropped by `rpmInstalledVersion`, so an
epoch-2 install read as epoch 0 (libpng accidentally read "affected" for the wrong reason). The
minor-locked AUS/EUS/E4S/TUS streams are independent maintenance lines whose release numbers are not
comparable to a rolling install — the same class as the el8↔el9 cross-stream guard, one level deeper.

**Fix (v0.3.6):** `VerdictForStream` resolves against the **main `enterprise_linux:N` stream only**
(new `redHatMainStreamMajor`, excluding AUS/EUS/E4S/TUS and `enterprise_linux_eus`) and keeps the
**highest** main-stream fix EVR (order-independent, conservative — an install must clear every
published main-stream fix). `rpmInstalledVersion` folds the `epoch=` qualifier back into the EVR.
After the fix the main-stream fix EVR equals the distro feed's `source_fixed_version` (Rocky/Alma
rebuild RHEL 1:1), so the 25 resolve to `affected` → `confirmed`. Tests use real Red Hat fixtures
(libtiff false-resolution, el9 multi-z-stream max-fix, libpng epoch path). **Deploy:** rebuild +
restart; `UpsertAssertions` deletes-and-replaces the Red Hat feed's assertions on the next cycle, so
the stale `fixed` auto-correct (no manual SQL). See `docs/release-notes/release-notes-v0.3.6.md`. **Hooks:**
`domain/redhat_vex.go` (`VerdictForStream`, `redHatMainStreamMajor`),
`usecase/enrichment/redhat_vex.go` (`rpmInstalledVersion`).

---

#### ENHANCEMENT — Scoped vulnerability-listing endpoints (product / project / version) (v0.3.8)

**Status:** ✅ **DONE in v0.3.8.** Added `GET /api/v1/products/{id}/vulnerabilities`,
`GET /api/v1/projects/{id}/vulnerabilities`, and `GET /api/v1/products/{id}/versions/{v}/vulnerabilities`
(manual routes in `internal/adapter/api/mount.go`, alongside the vex/blast-radius endpoints),
returning the existing `ScanVulnerabilityList` shape with the same `severity`/`effective_state`/`cve_id`
filters + cursor pagination. Store: `PostgresScanQueryRepository.ListScopedVulnerabilities` drives off
`v_latest_findings` (latest scan per artifact) with a one-line scope predicate
(`proj.product_id` / `ver.project_id` / `proj.product_id + ver.version`); the SELECT/joins/row-scan are
shared with `ListScanVulnerabilities` (`scanVulnerabilitySelect`/`scanVulnerabilityJoins`/
`collectScanVulnerabilities`/`appendVulnerabilityFilters`). Per-artifact rows (the risk_context
identity); an optional `?dedupe=true` to collapse to unique CVEs is a deferred follow-on. Original
proposal below.

**Status (original):** proposed (2026-06-30). Today the only raw per-finding list is **scan-scoped**
(`GET /api/v1/scans/{id}/vulnerabilities`). There is no endpoint returning the rich findings list
for a product, project, or version — callers must resolve the latest scan first (via
`GET /projects/{id}/scans` → `.items[0]`), or use the VEX-format export
(`GET /products/{id}/versions/{v}/vex`, different shape).

**Proposed:** add `GET /products/{id}/vulnerabilities`, `GET /projects/{id}/vulnerabilities`, and
`GET /products/{id}/versions/{v}/vulnerabilities`, all returning the existing
`ScanVulnerabilityList` shape with the same `severity` / `effective_state` / `cve_id` filters +
cursor pagination.

**Why it is small:** `PostgresScanQueryRepository.ListScanVulnerabilities` (`adapter/store/catalog.go`)
already joins `component_vulnerabilities → scan_reports → vulnerabilities → risk_context →
component_versions → components → artifacts → versions → projects` and already maps the rich DTO.
The only scope restriction is one line — `WHERE cv.scan_report_id = $1`. Scoping by level is a
one-line WHERE swap (`a.version_id` / `ver.project_id` / `proj.product_id`) plus a
latest-scan-per-artifact filter, which the `v_latest_findings` view already encodes. Work: generalize
the store query to a scope param, 3 thin handlers + routes (`mount.go`), OpenAPI + `make
generate-api`, handler/store tests. **Non-breaking, no schema change** (~half-day with gates).

**Decision:** product/project span multiple artifacts, so the same `(component_purl, cve_id)` can
appear per-artifact (each a distinct deployment). Default to per-artifact rows (truthful — that is
the `risk_context` identity); optional `?dedupe=true` collapses to unique CVEs. For a version
(usually one artifact) it is moot. **Hooks:**
`PostgresScanQueryRepository.ListScanVulnerabilities`, `v_latest_findings`, `api.Handler`,
`internal/adapter/api/mount.go`, `api/openapi.yaml`.

---

#### Phase 2a — Signal Foundation (`themis-phase-2a`) — Complete (Archived 2026-06-17)

**Gate:** none outstanding (shipped ahead of the Group 16 hardening; see Release
versioning reconciliation above).
**Released as:** v0.2.0 (merged to `main` 2026-06-17; PR #16)
**OpenSpec change:** `openspec/changes/archive/2026-06-17-themis-phase-2a/`
**Progress:** 140/140 tasks complete (Groups 17–30). Archived.

**Implemented (Groups 17–29):**

- Domain types, migrations 000014–000019, Phase 2a config structs + env overrides
- **EPSS/KEV sync** — daily FIRST.org EPSS + CISA KEV fetch; `epss_kev_signals` table;
  retroactive `ReEnrichJob`; stale flag after 25h; `signals_stale` on status API
- **ExploitDB CSV** — `files_exploits.csv`; `exploit_records`; Layer 1 `ExploitPublic` rule
- **Layer 1 deterministic rules** — CVSS/KEV/EPSS/ExploitPublic → `deterministic_level`
- **Asset graph** — Microservice / Deployment / Customer entities + registration APIs
- **Layer 2 blast-radius** — graph traversal, score multiplier, team notifications,
  `GET /api/v1/products/{id}/blast-radius`
- **Composite risk score V2** — EPSS +30%, KEV +15, blast-radius multiplier, Critical override
  (**BREAKING** vs Phase 1 score thresholds)
- **Upstream VEX feeds** — Red Hat (CSAF), Alpine / Rocky / Wolfi (OSV); four-phase PURL
  matcher (apk + RPM); `upstream_vex_coverage` on `risk_context`; daily poll scheduler
- **VEX export** — `GET .../versions/{v}/vex` (CycloneDX 1.5+ / OpenVEX 0.2+);
  `GET .../vex-coverage`; precedence human > user > AI > upstream vendor
- **System status API** — `GET /api/v1/status?top=N` (live counts, top-N, `signals_stale`)
- **SBOM management** — `GET /api/v1/sboms`, `GET /api/v1/products/{id}/sboms`,
  `DELETE /api/v1/sboms/{id}?force=true` (soft-delete + audit log)
- **Error UX** — `{error: {code, message, hint}}` envelope on all endpoints; 12 catalogue codes
- **Acceptance gates** — AC-16..AC-24 integration tests; feed resilience FR1–FR8 mapped
- **Group 30 complete** — coverage gates, Prometheus metrics wiring, `verification.md` sync,
  `AGENTS.md` update, release notes, merge to `main`, `v0.2.0` tag

**Deferred from Phase 2a scope (see follow-ons below):**

- **GHSA integration** — config key `THEMIS_GITHUB_TOKEN` wired; adapter ships in Phase 2b
- **Debian/Ubuntu VEX feed matching** — separate matchers; apk/RPM path first

**What (original scope reference):**

- **EPSS/KEV sync** — daily CISA KEV + FIRST.org EPSS fetch; updates
  `intelligence_signals` with TTL; incorporates into risk score formula
- **ExploitDB CSV** — ingests `files_exploits.csv` from public GitHub mirror;
  CVE-to-EDB-ID lookup; feeds Layer 1 `ExploitPublic` rule
- **GHSA integration** — GitHub Security Advisories for ecosystem-precise fix
  versions (npm, Go, PyPI, Maven, etc.); extends the Phase 1 correlator
- **Upstream VEX feeds** — scheduled fetch from Red Hat, Alpine, Rocky Linux, Wolfi;
  applied as `vex_documents` with `source=upstream_vendor`; four-phase PURL normalisation
  for apk + RPM ecosystems (see Decision 15); Debian/Ubuntu deferred to follow-on (see below)
- **Layer 1 deterministic rules** — CVSS ≥ 9 ∧ KEV → Critical; CVSS ≥ 9 ∧
  ExploitPublic → High+; EPSS ≥ 0.5 ∧ CVSS ≥ 7 → Elevated; etc.
- **Microservice / Deployment / Customer entities** — new domain entities; registration
  APIs; resolves OQ-9 (registration workflow)
- **Layer 2 graph reasoning** — SQL traversal CVE → Package → Product → Microservice
  → Deployment → Customer; blast-radius scoring; team-level notifications
- **VEX export** — `GET /api/v1/products/{id}/versions/{v}/vex` CycloneDX or OpenVEX
- **System status API** — `GET /api/v1/status?top=N`: total components, CVE counts by
  severity/state, top-N components with most open vulnerabilities (name, product, CVE
  count, highest CVSS); answers "what is in Themis and what's most urgent?" in one call
- **SBOM management APIs** — `GET /api/v1/sboms`, `GET /api/v1/products/{id}/sboms`
  (paginated listings); `DELETE /api/v1/sboms/{id}` (soft-delete with force flag for
  latest SBOM; `deleted_at` tombstone; audit log entry)
- **Layman-friendly error responses** — three-field error envelope (`code`, `message`,
  `hint`) across all API endpoints; no raw DB errors or Go strings in responses
- **Cold-start fixes** — G2 (EPSS/KEV retroactive score update), G6 (NVD warmup)

**Why deferred from Phase 1:** risk score formula change and graph entity additions
are breaking changes that require the Phase 1 pipeline to be stable first.

**Phase 1 hooks:**

- `intelligence_signals` table has `signal_type`, `score`, `expires_at` columns
- `vex_documents.source` column distinguishes source tiers
- `watch/` scheduler pattern cloneable for EPSS/KEV + vendor VEX sync
- `JobQueue` interface for async tasks already in place
- `risk_context` has `epss_score`, `kev_listed` columns (populated NULL today)

**Database migrations:** 000014–000019 (graph entities, `epss_kev_signals`, Phase 2a
`risk_context` columns, indexes, SBOM soft-delete, vendor VEX feed tables)

**Post-2a follow-on — Vendor VEX feed operations:**

| Item | Why deferred | Phase 1 / 2a hooks |
| ---- | ------------ | -------------------- |
| Per-feed enable/disable (`vexfeed.rhel_enabled`, etc.) — **now folded into `themis-feed-registry`** (see Candidate change below) | Phase 2a wires all four feeds; operators may want to disable Wolfi/Rocky in non-RHEL shops | `VEXFeedConfig` URLs already per-feed; add bool flags in config + skip in `api_wiring.go` |
| Red Hat CSAF directory crawl | Default `rhel_url` points at the CSAF advisories _directory_; production may need a manifest/bundle URL or crawler over individual `.json` files | `URLFeedSource` + `ParseCSAF` accept single-document bodies today |
| Alpine vendor OSV feed URL returns 302 | Default `alpine_osv_url` (`gitlab.alpinelinux.org/.../v1/`) redirects to GitLab sign-in (HTTP 302), not public JSON. Observed: `themis_vexfeed_sync_total{feed="alpine",status="error"}` while Wolfi succeeds. `vex-coverage` stays `{covered:0, not_covered:N}` for Alpine SBOMs. | `URLFeedSource` in `api_wiring.go`; `themis.yaml.example` `alpine_osv_url` |
| Rocky vendor OSV feed URL 404 | Default `rocky_osv_url` (`apollo.build.resf.org/vulns/rocky-linux-osv.json`) returns HTTP 404. Working sources exist elsewhere (see fix below). | `rocky_osv_url` default in `config.go` / `themis.yaml.example` |
| `ParseOSVFeed` skips `ALPINE-CVE-*` advisory IDs | `firstCVE()` only accepts `aliases` or `id` starting with `CVE-`. Alpine OSV records use `id: ALPINE-CVE-YYYY-NNNN` with empty `aliases` — assertions are dropped even when feed body parses. Companion to OSV ingestion CVE normalization. | `adapter/vexfeed/osv.go` `firstCVE()` |
| Cron-style `sync_schedule` (vs poll interval) | Schedulers use `time.NewTicker` + `poll_interval` (same as EPSS/ExploitDB); cron strings not implemented | `StartVEXFeedScheduler`, `StartEPSSKevScheduler` |
| README + `themis.yaml.example` Phase 2a config docs | Operator discoverability | **Done** — see README Configuration and `themis.yaml.example` |

**How to fix vendor VEX feed fetch (Alpine / Rocky / RHEL):**

Themis `URLFeedSource` does one `GET` and expects a single JSON/CSAF document. Default URLs are
directories, login redirects, or dead links — not documents.

| Feed | Broken default | Working source (verified) | Code / config fix |
| ---- | -------------- | ------------------------- | ----------------- |
| **Alpine** | GitLab `.../v1/` → 302 | `https://storage.googleapis.com/osv-vulnerabilities/Alpine/all.zip` (200, zip of OSV JSON) or per-advisory `https://storage.googleapis.com/cve-osv-conversion/alpine/ALPINE-CVE-*.json` | Add `ZipOSVFeedSource` (download + unzip + `ParseOSVFeed` each file) **or** periodic sync from GCS; update default `alpine_osv_url` / env `THEMIS_VEXFEED_ALPINE_OSV_URL`. GitLab raw tree is not a public unauthenticated feed. |
| **Rocky** | `apollo.../rocky-linux-osv.json` → 404 | `https://storage.googleapis.com/osv-vulnerabilities/Rocky%20Linux/all.zip` (200) or `https://storage.googleapis.com/resf-osv-data/{RLSA-id}.json` | Same zip/crawl pattern; update default `rocky_osv_url`. Optional: Apollo `GET /api/v3/osv/` list + per-id fetch (needs new `ListFeedSource`). |
| **RHEL** | Directory URL → 301 + HTML index | `https://security.access.redhat.com/data/csaf/v2/advisories/` returns HTML listing of `*.json` files | Add `CSAFDirectoryFeedSource`: fetch index, parse advisory links, fetch each CSAF JSON, merge via existing `ParseCSAF`. Cannot fix with URL override alone. |
| **Wolfi** | — | `https://packages.wolfi.dev/os/security.json` (200) | No change — already works. |

**Operator workaround (until code ships):** none for Alpine/RHEL/Rocky — all require fetch-model
changes. Wolfi-only sync does not cover `apk` SBOMs.

**After feeds load — still required for Alpine SBOM end-to-end:**

1. **`ParseOSVFeed.firstCVE()`** — extract `CVE-*` from `ALPINE-CVE-*` (and use `aliases` when present).
2. **`mapOSVVuln` CVE normalization** — store canonical `CVE-*` in `vulnerabilities.cve_id` (see follow-on below).
3. **OSV CVSS vector parsing** — populate severity + `cvss_score` (see follow-on below).
4. **Re-sync / re-enrich** — restart server or wait for poll; optional backfill SQL for existing rows.

**Verify after fix:**

```sh
curl -s "$BASE_URL/metrics" | grep themis_vexfeed_sync_total
# expect: alpine/rhel/rocky status="success"

curl -s "$BASE_URL/api/v1/products/$PRODUCT_ID/versions/1.0.0/vex-coverage" -H "X-API-Key: $API_KEY" | jq .
# expect: covered + purl_mismatch > 0 (not all not_covered)
```

**Post-2a follow-on — Debian/Ubuntu VEX feed matching:**

Debian (DSA format, dpkg version ordering with tilde rules and epochs) and Ubuntu
(USN format, per-series version ranges per `jammy`/`focal`/`noble`) are excluded from
Phase 2a scope because they use formats and version comparators that differ from
apk/RPM. The four-phase `Matcher` interface defined in Phase 2a supports adding
Debian/Ubuntu as new `Matcher` implementations with no changes to the shared matching
logic or VEX assertion storage. Implement after Phase 2a ships and the apk/RPM path
is validated in production.

**Post-2a follow-on — OSV CVSS vector parsing:**

| Item | Why deferred / impact | Phase 1 / 2a hooks |
| ---- | --------------------- | -------------------- |
| Parse CVSS vector strings from OSV `severity[].score` | OSV (Alpine, npm, GHSA, etc.) returns `CVSS:3.1/AV:N/...` vectors, not numeric scores. `mapOSVVuln` in `adapter/osv/client.go` uses `fmt.Sscanf("%f")` and only accepts plain floats — real feed data leaves `vulnerabilities.cvss_score = 0` and `severity = unknown`. `GET /api/v1/status?top=N` then reports `highest_cvss_score: 0` in `top_components` even when `vulnerability_count` is correct (status reads raw catalog CVSS, not composite `risk_score`). Layer 1 rules and enrichment fallbacks also miss CVSS-derived severity until fixed. | `ComponentFetcher` + `mapOSVVuln`; `vulnerabilities.cvss_score` / `cvss_vector` columns; status query `MAX(v.cvss_score)` in `adapter/store/status.go`; unit test uses simplified numeric `"7.5"` score only |

**Fix:** In `internal/adapter/osv/client.go`, detect vector-form scores (prefix `CVSS:`), compute or
look up the base score (CVSS v3/v4 parser or NVD backfill), store numeric score and vector on
upsert. Optionally accept `CVSS_V4` severity type. Re-upsert or migration backfill for existing
catalog rows.

**Post-2a follow-on — OSV Alpine CVE ID normalization:**

| Item | Why deferred / impact | Phase 1 / 2a hooks |
| ---- | --------------------- | -------------------- |
| Normalize OSV Alpine IDs (`ALPINE-CVE-YYYY-NNNN`) to canonical `CVE-YYYY-NNNN` | Alpine OSV returns vulnerability IDs with an `ALPINE-` prefix. `mapOSVVuln` stores them as-is in `vulnerabilities.cve_id`. EPSS, KEV, and ExploitDB feeds key on standard `CVE-*` IDs — `GetEPSSForCVE` / `IsKEVListed` / `HasPublicExploit` in `ReEnrichSignalsBatch` do exact-match lookup and miss every Alpine finding. Observed on real Alpine SBOM bring-up: 592/592 export IDs prefixed `ALPINE`, `with_epss: 0` and `with_kev: 0` in VEX export despite successful sync metrics (`themis_epsskev_sync_total{status="success"}`, `themis_reenrichjob_batches_total ≥ 1`). Vendor VEX and CVE watch correlation may also fail to join on the same CVE across sources. | `mapOSVVuln` in `adapter/osv/client.go`; `vulnerabilities.cve_id` (unique constraint); `ReEnrichSignalsBatch` + `CombinedSignalReader`; `epss_kev_signals.cve_id`; VEX export `x-themis-epss-score` / `x-themis-kev-listed` via `risk_context` |

**Fix:** In `mapOSVVuln` (or a shared `NormalizeCVEID` helper in `domain/`), strip known OSV
ecosystem prefixes (`ALPINE-`, and similar) when the remainder is a valid `CVE-*` ID; store
canonical `cve_id` on upsert. Optionally retain the OSV-native ID in `description` or a future
alias column. Add lookup fallback in signal readers (`GetEPSSForCVE`) for defence in depth.
Backfill existing `ALPINE-CVE-*` rows via one-off migration or re-ingest. **Companion fix:** CVSS
vector parsing (above) — both gaps must land for Alpine SBOMs to show non-zero risk and EPSS in
VEX export.

**Post-2a follow-on — Operator onboarding (product / image model):**

| Item | Why deferred / impact | Phase 1 / 2a hooks |
| ---- | --------------------- | -------------------- |
| Product version not created on SBOM upload | README walkthrough creates product → project → image → upload but never `product_versions`. `GET /api/v1/products/{id}/versions` returns empty; `GET .../versions/{v}/vex` 404 until operator runs SQL to insert a version and set `artifacts.product_version_id`. SBOM list shows `product_version: ""` until wired. Blocks VEX export and `vex-coverage` without manual DB steps. | `product_versions` table (migration 000001); VEX export join in `adapter/store/vexexport.go`; `ListProductSBOMs` reads `pv.version`; OpenAPI has `listProductVersions` only — no create. **Fix:** Group 16.10 — `POST /products/{id}/versions` plus optional auto-version on upload (e.g. from CI tag or default `1.0.0`) and link `artifacts.product_version_id` from `image_id`. |
| Image registration still SQL-only | Same README path; no REST until Group 16.4. Operators must `INSERT INTO images` before upload or trust gate rejects. | Group 16.4; `images` + `artifacts` tables |

**Post-2a follow-on — Scan findings API (Phase 2a enrichment fields):**

| Item | Why deferred / impact | Phase 1 / 2a hooks |
| ---- | --------------------- | -------------------- |
| `GET /api/v1/scans/{id}/vulnerabilities` omits Phase 2a fields | Response includes only `id`, `cve_id`, `severity`, `effective_state`, `component_purl`, `product_id`. Operators verifying Step 4 (EPSS/KEV/Layer 1) must use SQL on `risk_context`, VEX export (`x-themis-*`), or `/metrics` — not the primary findings API. README testing path ends at scan vulnerabilities list, so Phase 2a value is invisible there. | `domain.ScanVulnerability`; `PostgresScanQueryRepository.ListScanVulnerabilities`; `handlers_catalog.go` + OpenAPI `ScanVulnerability` schema. **Fix:** join `risk_context` in list query; expose `risk_score`, `epss_score`, `kev_listed`, `exploit_public`, `deterministic_level`, `blast_radius_score`, `upstream_vex_coverage` (or a nested `enrichment` object). Update OpenAPI + mapper tests. |

**Post-2a follow-on — ExploitDB signal observability:**

| Item | Why deferred / impact | Phase 1 / 2a hooks |
| ---- | --------------------- | -------------------- |
| ExploitDB sync not visible on JSON APIs; no dedicated metric | ExploitDB CSV sync populates `exploit_records` and drives `exploit_public` + Layer 1 via `ReEnrichSignalsBatch`, but unlike EPSS/KEV there is no `signals_stale`-style flag, no `themis_exploitdb_*` Prometheus counter in Group 30 wiring, and no field on scan or VEX export responses. Operators cannot confirm ExploitDB impact with curl-only Step 4 checks. | `adapter/exploitdb/`; `CombinedSignalReader.HasPublicExploit`; `risk_context.exploit_public`. **Fix:** add `themis_exploitdb_sync_total` metric; optionally include `x-themis-exploit-public` on VEX export and/or scan list field `exploit_public`. |

**Post-2a — Alpine SBOM bring-up release gate (manual E2E checklist):**

Validates the README upload path on real Alpine images before claiming `v0.2.0` is operator-ready.
Integration tests (AC-16..24) use synthetic CVE IDs and stub feeds — they do not catch these gaps.

| # | Check | Pass criteria | Known failure today (Jun 2026 bring-up) |
| - | ----- | ------------- | ---------------------------------------- |
| G1 | EPSS/KEV sync | `themis_epsskev_sync_total` success for `epss` and `kev` feeds; `signals_stale: false` | **Pass** |
| G2 | Vendor VEX sync | `themis_vexfeed_sync_total{feed="alpine",status="success"} ≥ 1` | **Fail** — alpine/rhel/rocky `error`; wolfi only |
| G3 | VEX export reachable | `GET .../versions/{v}/vex` returns `total > 0` without manual SQL | **Fail** until Group 16.10 / SQL wiring |
| G4 | EPSS on findings | VEX export `with_epss > 0` OR scan API shows `epss_score` | **Fail** — `with_epss: 0` (592 × `ALPINE-CVE-*`) |
| G5 | Risk scores | VEX export `with_risk > 0` OR scan API shows `risk_score > 0` | **Fail** — CVSS vectors not parsed |
| G6 | Vendor VEX coverage | `vex-coverage` has `covered > 0` or export states include `not_affected` | **Fail** — `{covered:0, not_covered:592}` |
| G7 | Status CVSS | `top_components[].highest_cvss_score > 0` when findings exist | **Fail** — same CVSS gap |
| G8 | Layer 1 visible | Scan or export shows non-`informational` `deterministic_level` where KEV/EPSS/CVSS warrant | **Fail** — blocked by G4/G5 |

**Code fixes required to clear G2–G8 on Alpine:** vendor feed fetch (zip/crawl — see above),
`ParseOSVFeed.firstCVE()`, `mapOSVVuln` CVE normalization, OSV CVSS vector parsing; optional
Group 16.1 (package names) for higher vendor match rate.

**Operator-only workarounds until code ships:** SQL for product version (G3); no workaround for
G2/G4/G5/G6/G7/G8 on Alpine OSV findings.

---

#### Pre-Phase 2b Gate — Feed Reliability and Signal Quality (Group 31 — 8 tasks BLOCKING)

Identified during the intel-source-tiers cross-check after Phase 2a was declared complete.
All 8 tasks must close before Phase 2b implementation begins. Tracked in
`openspec/changes/archive/2026-06-17-themis-phase-2a/tasks.md` §31.
Reference: `openspec/intel-source-tiers.md`.

##### 31a — OSV / Alpine CVE normalization

| # | Task | Root cause |
| - | ---- | ---------- |
| 31.1 | Normalize `ALPINE-CVE-*` IDs to `CVE-*` in `mapOSVVuln` (`internal/adapter/osv/`) | 592/592 Alpine findings show `with_epss: 0` — EPSS/KEV join never matches `ALPINE-CVE-*` form |
| 31.2 | Fix `ParseOSVFeed.firstCVE()` to strip `ALPINE-CVE-` prefix | Alpine advisories silently dropped because `firstCVE()` only accepts `CVE-*` prefix |
| 31.3 | Fix OSV CVSS vector parsing — replace `fmt.Sscanf("%f")` with proper vector parser | `CVSS:3.1/AV:N/...` strings not parsed; all CVSS scores = 0; Layer 1/G5/G7 blocked |

##### 31b — Vendor feed URL fixes

| # | Task | Root cause |
| - | ---- | ---------- |
| 31.4 | Alpine OSV: update default URL to GCS zip; wire `ZipOSVFeedSource` | Default URL returns HTTP 302 (GitLab login redirect) |
| 31.5 | Rocky Linux OSV: update default URL to GCS zip | Default URL returns HTTP 404 |
| 31.6 | Red Hat CSAF: implement `CSAFDirectoryFeedSource` to crawl advisory index | Default URL returns HTML directory listing; cannot fix with URL override alone |

##### 31c — ExploitDB signal wiring

| # | Task | Root cause |
| - | ---- | ---------- |
| 31.7 | Expose `exploit_public` in scan findings API response | Adapter exists; `exploit_public` invisible to operators via primary API |
| 31.8 | Wire `themis_exploitdb_sync_total` Prometheus counter in ExploitDB scheduler | Listed in Group 30.2 but counter not emitted; sync success unverifiable via `/metrics` |

##### Alpine E2E bring-up gate (G1–G8)

**v0.2.1 code landed** (OpenSpec `themis-v0-2-1`); verified 2026-06-17 via integration tests
(`TestV021*`) + local `./scripts/run-alpine-e2e-local.sh` (G2 metrics) + `./scripts/alpine-e2e-gate.sh`:

| Check | Pre-v0.2.1 | v0.2.1 (expected after deploy + backfill) | Verified 2026-06-17 |
| ----- | ---------- | ------------------------------------------- | ------------------- |
| G1 EPSS/KEV sync | PASS | PASS | **PASS** (metrics; local run may need ≥120s warm-up) |
| G2 Vendor VEX sync (Alpine/Rocky/RHEL) | **FAIL** | **PASS** (zip + CSAF directory sources) | **PASS** (`themis_vexfeed_sync_total{feed="alpine",status="success"}`) |
| G3 VEX export without manual SQL | **FAIL** | **FAIL** — still requires `themis-core-model` | **FAIL** (404 without product-version wiring) |
| G4 EPSS on Alpine findings | **FAIL** | **PASS** (CVE normalize + backfill + re-enrich) | **PASS** (`TestV021AlpineEPSSAfterReEnrich`) |
| G5 Risk scores > 0 | **FAIL** | **PASS** (CVSS vector parsing) | **PASS** (integration + OSV CVSS unit tests) |
| G6 Vendor VEX coverage > 0 | **FAIL** | **PASS** (after G2 + PURL match) | **PASS** (`TestV021ZipVendorVEXFeedLoadsAssertions`) |
| G7 Status `highest_cvss_score > 0` | **FAIL** | **PASS** | **PASS** (CVSS vector parsing in `mapOSVVuln`) |
| G8 Layer 1 `deterministic_level` non-informational | **FAIL** | **PASS** (after G4 + G5) | **PASS** (integration re-enrich with KEV/EPSS stubs) |

**Operator checklist:** `./scripts/run-alpine-e2e-local.sh` (embedded Postgres + server) or
`./scripts/alpine-e2e-gate.sh` against an existing deployment after Alpine SBOM upload.

---

#### DEFECT D-CVSS-1 — CVSS/severity never enriched for OSV-origin (apk/rpm) findings (BLOCKING Phase 2b)

**Status:** ✅ RESOLVED (2026-06-24) — implemented as **CR-5** (NVD `FetchByCVEID` CVSS
backfill + ReEnrich propagation + interim risk floor) and **CR-4** (distro feeds now carry
severity into correlation findings). All gates green on branch `themis-phase-2`. Phase 2b is
unblocked. _Remaining: G1–G8 verification on a real Alpine/RPM deployment (operational E2E)._
The original analysis below is retained for history.
**Severity:** High (functional — blocks prioritisation for the primary Alpine/apk use case).
**Found:** 2026-06-21, during the v0.3.0 Layer 0 audit (the same audit that fixed the
correlation over-match, the double-versioned `component_purl`, and risk-score saturation —
see PR #23). This defect is **separate** from those three and was surfaced by them: once
correlation and vendor-VEX matching were correct, every remaining apk finding still showed
`severity=unknown`, `cvss_score=0`, `risk_score=0`.

**Symptom (verified on a real Alpine SBOM, server running 5h):**

- `GET /api/v1/status` → `by_severity: { unknown: 34 }`; all `top_components` have
  `highest_severity: "unknown"`, `highest_cvss_score: 0`.
- `vulnerabilities` catalog rows confirm it at source — even long-established CVEs that NVD
  scored years ago are empty:

  ```text
  cve_id          | severity | cvss_score | cvss_vector
  CVE-2025-31498  | unknown  |    0.0     | (empty)
  CVE-2016-9594   | unknown  |    0.0     | (empty)
  CVE-2023-*      | unknown  |    0.0     | (empty)
  ```

- Finding-year spread is mostly 2015–2024 (45 of ~50), so this is **not** upstream NVD lag
  ("awaiting analysis" only plausibly explains the 2 × 2025 + 3 × 2026 entries).
- Net effect: 34 vendor-VEX-**confirmed** (still-vulnerable) findings all score `0` →
  prioritisation is impossible; `risk_score` carries no signal for apk SBOMs.

**Root cause (verified in code):**

1. apk/rpm findings are correlated via **OSV**, and Alpine OSV carries no CVSS, so
   `mapOSVVuln` stores `severity=unknown`, `cvss_score=0` (`adapter/osv/client.go`). The
   v0.2.1 OSV CVSS-vector parser only helps when the OSV record _has_ a vector; Alpine
   usually does not.
2. NVD enrichment is a **time-windowed, CPE-based watch**: the client exposes only
   `FetchModifiedSince` and matches by CPE (`adapter/nvd/client.go` — `FetchModifiedSince`,
   `parseCPEPackage`/`cpeVendorToEcosystem`). There is **no fetch-by-CVE-ID path**, so it
   never backfills CVSS for historical CVEs, and apk packages don't align with NVD CPE names
   anyway. The catalog rows therefore stay `unknown`/`0` indefinitely.
3. Scoring is correct given the input: `ComputeRiskScoreV2` returns `0` when base severity is
   unknown (`base == 0`) — so unknown severity propagates straight to `risk_score = 0`.

**Why it blocks Phase 2b:** the AI knowledge layer (RAG, exploitability/triage workers,
KB-first reuse, AI-assisted VEX thresholds) consumes `severity`/`cvss_score`/`risk_score` as
input signals and as the basis for confidence/ordering. Seeding and tuning AI workers against
an all-`unknown`/all-`0` corpus makes it impossible to tell AI error from missing-data error
— the same reason Phase 2a had to land before 2b. Garbage-in here means garbage KB.

**Proposed fix (new capability — NVD CVSS backfill by CVE ID):**

1. Add an NVD client method for the by-ID endpoint (`/cves/2.0?cveId=CVE-…`) returning
   `severity`/`cvss_score`/`cvss_vector`.
2. Add a backfill enrichment job: select `vulnerabilities` where
   `cvss_score = 0 OR severity = 'unknown'`, fetch each from NVD, update the row; then
   `ReEnrichJob` recomputes `risk_score`. Rate-limited; `THEMIS_NVD_API_KEY` strongly
   recommended. Record "checked, still none" with a retry-after so genuinely un-scored
   (very recent) CVEs don't loop.
3. On-demand trigger + scheduler wiring; metric (`themis_cvss_backfill_*`).

**Interim mitigation (optional, decouples operator value from the backfill):** apply a
non-zero risk-score floor for findings that are vendor-VEX **confirmed** or **KEV-listed** so
a confirmed-vulnerable finding never scores `0` while severity is unknown (today
`base == 0 → score 0` hides them). Small change in `ComputeRiskScoreV2` / its caller.

**Acceptance:** after backfill on the Alpine test SBOM — `by_severity` is no longer
all-`unknown`; `cvss_score > 0` for CVEs NVD has scored; `risk_score` spreads across the 34
confirmed findings; `GET /api/v1/status` `top_components[].highest_cvss_score > 0`. Clears the
old Alpine E2E gate checks G5/G7/G8 for OSV-origin findings.

**Sequencing:** fix **before** opening `themis-phase-2b`. Candidate change name:
`themis-nvd-cvss-backfill`. Related: the original "OSV CVSS vector parsing" and "OSV Alpine
CVE ID normalization" follow-ons above (those landed in v0.2.1 but only cover OSV-supplied
vectors, not NVD backfill).

> **Consolidated → CR-5** (with CR-4 distro severity + CR-2 correlation) in the
> "Layer-0 Correctness & Observability Refactor (CR-1 … CR-10)" section below — the single
> source of truth for execution; the `themis-nvd-cvss-backfill` name is retained here for history.

---

#### DEFECT D-FEED-1 — Vendor "VEX" feeders conflate three feed classes; OSV/RHSA correlation data is miscategorised as VEX overlay (architectural)

**Status:** ✅ RESOLVED (2026-06-24) — implemented as **CR-4** (feed taxonomy split
`rhel_vex_url`/`rhel_csaf_url`; Alpine/Rocky/Wolfi OSV + RHSA advisories re-layered as
correlation sources carrying severity + fixed version; overlay now carries only true Red Hat
CSAF VEX; `csaf.go` "known affected" typo fixed; RHSA NEVRA range extraction). All gates green
on branch `themis-phase-2`. The original analysis below is retained for history.
**Severity:** High (architectural / correctness) — Themis currently consumes **zero true
vendor VEX**, runs a second hidden correlation engine inside the VEX overlay, and discards the
distro-authoritative data that would resolve [D-CVSS-1]. Not a crash; a wrong-by-design data flow.
**Found:** 2026-06-21, during the v0.3.0 Layer-0 "feeders correct in all aspects" audit (same
audit that raised D-CVSS-1 and the NVD over-match findings, see Companion defects below).
**Surfaced by:** review of the `vexfeed:` config block — the operator-proposed config that
splits Red Hat VEX from Red Hat advisories and labels the OSV URLs "not VEX" is, in fact, the
correct taxonomy; the current code does not honour it.

##### The core problem (one line)

The `vexfeed` config bucket lumps together **three fundamentally different feed classes** and
treats all of them as "vendor VEX," when only one of them is VEX. Two of the three are
**vulnerability-correlation** sources that belong in Layer 0 (finding creation/enrichment),
not in the VEX overlay (Layer 2/3 exploitability context).

| Feed (config key) | Default endpoint | What it actually is | Correct layer | What Themis does today |
| ----------------- | ---------------- | ------------------- | ------------- | ---------------------- |
| `rhel_url` | `…/csaf/v2/`**`advisories`**`/` ([config.go:182]) | RHSA **advisory** (which fix lands in which RPM NEVR) — _correlation_ | L0 correlation (rpm) | parsed as VEX ([csaf.go]) |
| _(missing)_ `rhel_vex_url` | `…/csaf/v2/`**`vex`**`/` | Red Hat's **actual VEX** (affected / not_affected / fixed + justification) — _exploitability context_ | **VEX overlay** | **not consumed at all** |
| `alpine_osv_url` | Alpine OSV `all.zip` | OSV **vulnerability DB** (affected ranges + fixed version) — _correlation_ | L0 correlation (apk) | parsed → `VEXStatusAffected`, applied as overlay |
| `rocky_osv_url` | Rocky OSV `all.zip` | OSV vulnerability DB (rpm) — _correlation_ | L0 correlation (rpm) | same |
| `wolfi_osv_url` | Wolfi `security.json` | OSV vulnerability DB (apk) — _correlation_ | L0 correlation (apk) | same |

##### Root cause (verified in code)

1. **Only one config field for Red Hat, pointed at the wrong endpoint.** `VEXFeedConfig`
   ([config.go:113-117]) has a single `RHELURL`, defaulting to the **advisories** directory
   ([config.go:182]). Red Hat's true VEX lives at the sibling `…/csaf/v2/vex/` and has **no
   config key and no adapter wiring** — so Themis ingests RHSA advisories _as if_ they were
   VEX and never sees the real VEX stream.
2. **The OSV distro feeds are forced into the VEX model.** [osv.go:41] emits every parsed OSV
   range as `domain.VEXStatusAffected`; the matcher's [matchAlpineOSV] →
   [alpineRangeStatus] then recomputes affected/not_affected purely from
   `installed` vs `introduced`/`fixed`. That is **version-range correlation** — the identical
   question the L0 OSV.dev live query already answers in [component_fetcher.go]. Result: two
   parallel correlation engines, two sources of truth for the same finding, with the distro one
   masquerading as a vendor exploitability verdict.
3. **The carrier type has nowhere to put severity, and the parser never reads it.**
   `VendorVEXAssertion` ([risk_phase2a.go:34-45]) carries `Status/Introduced/Fixed` but **no
   `Severity`/`CVSSScore`/`CVSSVector`**; `osvEntry` ([osv.go:51-55]) only unmarshals
   `id/aliases/affected` and **drops the OSV `severity` / `database_specific` blocks**. So even
   where a distro feed carries CVSS, it is fetched and thrown away.
4. **`vex-coverage` semantics are overstated.** Because (2) routes range math through the VEX
   path, `upstream_vex_coverage` (`covered`/`not_covered`/`purl_mismatch`) reads as "vendor
   analysed this CVE" when it actually means only "installed version ≥ the fixed version."

##### Why it matters / impact (live today)

- **No real vendor VEX.** The single source of genuine, non-derivable exploitability context
  (Red Hat CSAF VEX) is unused. Everything labelled "vendor VEX" is version-range correlation
  wearing a VEX label — misleading to operators and to anyone tuning Phase 2b/2c off VEX
  precedence.
- **Directly half of [D-CVSS-1].** The Alpine/Rocky/Wolfi feeds are the _authoritative_ apk/rpm
  source for affected ranges and fixed versions (and sometimes severity). Themis already
  downloads them, then discards everything except the range verdict. D-CVSS-1 is therefore not
  only "NVD has no by-CVE backfill" — the apk/rpm data is **in hand and discarded at the wrong
  layer**.
- **rpm correlation gap persists.** OSV.dev live queries skip `rpm` (see "SBOM correlation, OSV,
  and Linux distros" in the README); RHSA advisories + Rocky OSV are exactly the rpm correlation
  source — but they're trapped in the overlay, so rpm SBOMs still get few/no findings from them.
- **Two-source-of-truth fragility.** When the distro OSV feed and OSV.dev disagree on ranges, an
  L0 finding from one can be silently flipped not_affected by the other — non-obvious, with no
  provenance trail of _which_ source decided.

##### Companion / latent bug found in the same path

- **`csaf.go` status typo (dangerous direction).** [csaf.go:54] groups `"known affected"`
  (space variant) with the **not_affected** cases, so it would flip a real finding to
  suppressed. CSAF uses the underscore form `known_affected` (handled correctly at
  [csaf.go:56]), so it does not fire on real data today — but it is the unsafe direction and
  should be corrected when this area is touched.

##### Proposed fix (staged)

1. **Config taxonomy split (cheap, unambiguously correct).** Replace single `rhel_url` with
   `rhel_vex_url` (true VEX, overlay) **and** `rhel_csaf_url` (advisories, correlation); keep
   `alpine_osv_url` / `rocky_osv_url` / `wolfi_osv_url` but **reclassify them as OSV correlation
   feeds, not VEX**. Document each line's class. This is the operator-proposed YAML shape.
   Reconcile with the `themis-feed-registry` candidate (a feed's _class_ — `vex` vs `osv` vs
   `csaf-advisory` — becomes a first-class field, like `tier`).
2. **Re-layer the feeders (the real fix).** Route distro OSV + RHSA advisories into the
   **correlation / enrichment** path (create/enrich `component_vulnerabilities`, capturing
   severity + authoritative fixed version → resolves D-CVSS-1 for apk/rpm and fills the rpm
   gap). Keep **only** Red Hat CSAF VEX (`/vex/`) — and later Debian/Ubuntu VEX — on the VEX
   overlay. Add a `Severity`/`CVSSScore`/`CVSSVector` carrier (or feed directly into the catalog
   upsert) and parse the OSV `severity` block.
3. **Provenance.** When two correlation sources (OSV.dev, distro OSV, RHSA) can produce the same
   `(component_purl, cve_id)` finding, record `source` / `found_by` so verdicts are traceable and
   merge precedence is explicit (ties to the aggregator/provenance reframe noted below).

##### Acceptance criteria

- A real Red Hat CSAF **VEX** document (`…/csaf/v2/vex/`) is ingested and visible as an overlay
  with `source=upstream_vendor` and a real justification — distinct from advisory-derived data.
- Alpine/Rocky/Wolfi OSV + RHSA advisories produce **findings/enrichment** (with severity + fixed
  version), not overlay assertions; `cvss_score > 0` for apk/rpm CVEs the distro feed scores.
- `upstream_vex_coverage` reflects only _actual VEX_ coverage, not version≥fix range math.
- rpm SBOMs gain findings from RHSA/Rocky correlation.
- `csaf.go` `"known affected"` mapping corrected to `affected`.

##### Sequencing & relationships

- **Next change cycle** — after v0.2.1 testing closes. Candidate change name: `themis-feed-layering`.
  **Consolidated → CR-4** (with CR-2 correlation core + CR-3 provenance) in the Layer-0 Refactor
  section below (single source of truth for execution).
- **Strongly consider folding the distro-OSV-as-correlation work into [D-CVSS-1]'s
  `themis-nvd-cvss-backfill`** — they fix the same apk/rpm severity gap from two angles (NVD
  by-CVE backfill vs distro feed as authoritative correlation). Decide whether one change or two.
- Related candidates above: **`themis-feed-registry`** (feed class becomes a config field) and
  **`themis-feed-observability`** (per-feed health) — this defect changes the _shape_ of the feed
  set both of those build on; sequence accordingly.
- Cross-refs: the deferred SBOM-vs-image-scan / correlator-vs-aggregator reframe (provenance
  `source` column) is the same provenance need as fix step 3.

[D-CVSS-1]: #defect-d-cvss-1--cvssseverity-never-enriched-for-osv-origin-apkrpm-findings-blocking-phase-2b
[config.go:113-117]: internal/infrastructure/config/config.go#L113-L117
[config.go:182]: internal/infrastructure/config/config.go#L182
[csaf.go]: internal/adapter/vexfeed/csaf.go
[csaf.go:54]: internal/adapter/vexfeed/csaf.go#L54
[csaf.go:56]: internal/adapter/vexfeed/csaf.go#L56
[osv.go:41]: internal/adapter/vexfeed/osv.go#L41
[osv.go:51-55]: internal/adapter/vexfeed/osv.go#L51-L55
[matchAlpineOSV]: internal/adapter/vexfeed/matcher.go#L118
[alpineRangeStatus]: internal/adapter/vexfeed/matcher.go#L153
[component_fetcher.go]: internal/adapter/osv/component_fetcher.go
[risk_phase2a.go:34-45]: internal/domain/risk_phase2a.go#L34-L45

---

#### DEFECT D-FEED-2 — Intel source-tier taxonomy is docs-only; feed failure behaviour is not tier-differentiated

**Status:** 🔶 OPEN (found 2026-07-23, during the feed end-to-end verification —
`docs/current-changes/FEED-E2E-VERIFICATION.md`).

**Severity:** Low (operability) — not currently biting (all feeds healthy), but a **tier-3** "gold" feed
failing (e.g. ExploitDB) surfaces identically to a **tier-1** critical feed failing, so operators cannot triage
a degraded signal by importance.

**Symptom:** `openspec/intel-source-tiers.md` defines a 4-tier feed classification with differentiated failure
behaviour (tier 1 → `signals_stale` + notify; tier 2 → `WARN` + `degraded_feeds[]`; tier 3 → `INFO` only), but
the taxonomy is **never applied in code** — every feed is treated identically.

**Root cause:** the `feed_health` table has `class`/`tier` columns, but [RecordFeedSuccess] / [RecordFeedFailure]
never write them, and both [DegradedFeeds] (`WHERE consecutive_failures > 0`) and `SignalsStale` are
**tier-agnostic**. No Go code references a feed tier (grep for `tier`: zero matches).

**Fix:** record each feed's tier (config- or ACL-driven) on `feed_health`, then make `DegradedFeeds` and the
`signals_stale` computation tier-aware — a tier-1 failure escalates (stale + notify), a tier-3 failure stays
informational. Cheap; no schema change (the columns already exist).

**Phase-3 note:** in the go-forward this belongs on the Knowledge feed-ACL registry (feeds already carry a
`class` = overlay/correlation; add `tier`), driving feed health/staleness. Cross-ref **Part 1 §C** above.

**Go-forward status:** ✅ **realized in `phase3-knowledge-feeds`** (2026-07-23) — `Registry.Tier(source)`
classifies every feed, and `domain.FeedObservation.Evaluate` gives a tier-differentiated verdict
(Tier-1 → stale + escalate, Tier-2 → degraded, Tier-3 → informational). The **v0.3.x monolith** wiring of
this policy into `feed_health` / `signals_stale` here remains open.

**Cross-refs:** [D-FEED-1] (the feed-taxonomy split / CR-4), and the source-tier reference table in
`openspec/intel-source-tiers.md`.

[RecordFeedSuccess]: internal/adapter/store/feed_health.go#L28
[RecordFeedFailure]: internal/adapter/store/feed_health.go#L46
[DegradedFeeds]: internal/adapter/store/feed_health.go#L66

---

#### DEFECT D-NVD-1 — NVD CPE feeder over-matches version ranges and misclassifies ecosystem (Layer-0 correctness)

**Status:** ✅ RESOLVED (2026-06-24) — implemented as **CR-1** (unified version engine:
`BuildConstraintGroup` keeps the lower bound as one AND group; `versionStartExcluding` honored)
and **CR-6** (NVD CPE rebuilt on that engine; `vendor==product → npm` guess removed). Finding 3
(multi-version CVSS parse v3.1→v3.0→v2.0) landed in **CR-5/CR-6**. All gates green on branch
`themis-phase-2`. The original analysis below is retained for history.
**Severity:** High for the over-match (#1); Medium for the ecosystem and CVSS-coverage issues
(#2, #3). #1 is the **same over-match class already fixed in the OSV feeder** during the v0.3.0
Layer-0 audit (see commit `f6b4d97`, "fix Layer 0 vulnerability correlation and identity") — but
that fix only touched OSV; the NVD feeder was never given the same treatment.
**Found:** 2026-06-21, during the v0.3.0 Layer-0 "feeders correct in all aspects" audit (same
audit that raised [D-CVSS-1] and [D-FEED-1]).
**Scope:** `internal/adapter/nvd/client.go` (CVE-watch correlation path). NVD findings reach
operators via the background watch (`FetchModifiedSince` → catalog → correlation against
registered components), so these bugs inflate / misroute findings for any ecosystem whose CPE
product names align with NVD (npm, maven, pypi, go, etc.).

##### Finding 1 (High) — `cpeAffectedVersions` drops the lower bound → over-match

[cpeAffectedVersions] builds the affected-version constraints from a CPE match. For the
extremely common shape "from 2.0 up to but not including 2.5"
(`versionStartIncluding=2.0`, `versionEndExcluding=2.5`):

```go
if match.VersionEndExcluding != "" { affected = append(affected, "< "+...) }   // ["< 2.5"]
if match.VersionEndIncluding != "" { ... }
if match.VersionStartIncluding != "" && len(affected) == 0 { ... }             // SKIPPED (len==1)
```

- The `>= 2.0` lower bound is **dropped whenever an upper bound exists** (guarded by
  `len(affected) == 0`), so the constraint collapses to `< 2.5` and matches **1.x, 0.x —
  every version below 2.5**. A component on 1.0 is flagged for a CVE that only affects [2.0, 2.5).
- Even if both bounds were kept, they are appended as **separate slice elements**, and
  `domain.VersionMatches` treats slice elements as **OR across groups** (comma-within-group =
  AND, post-audit semantics) — so `["< 2.5", ">= 2.0"]` would match `< 2.5` **OR** `>= 2.0` =
  _all versions_. The bounds must be **one AND group**, not two OR elements.
- `versionStartExcluding` is **not in the `cpeMatch` struct at all** ([cpeMatch struct]), so
  `> x` (exclusive lower) ranges are silently ignored.

**Fix:** mirror the OSV feeder's [rangeConstraintGroup] — emit a single comma-joined AND group
(e.g. `">= 2.0, < 2.5"`), and add `VersionStartExcluding` (`> x`). This is the direct analogue
of the OSV Finding A fix and is a clear must-fix under the zero-Layer-0-bug rule.

##### Finding 2 (Medium) — `cpeVendorToEcosystem` defaults unknown `vendor==product` to `"npm"`

[cpeVendorToEcosystem] ends with:

```go
default:
    if vendor == product {
        return "npm"
    }
    return vendor
}
```

For `cpe:2.3:a:openssl:openssl:…` (vendor == product == `openssl`) this returns **`npm`**. The
ecosystem is then wrong on the resulting `FeedVulnerability`, so downstream
`domain.PackageIdentityMatch` either **drops the finding** (ecosystem mismatch vs the real
component) or **misroutes** it to a coincidental npm package. The `vendor==product → npm`
heuristic is an arbitrary hack with no basis.

**Fix:** remove the `→ npm` guess; for unmapped vendors, either fall through to an "unknown"
ecosystem that matches on name only (explicit, logged) or skip with a correlation-logger entry,
rather than fabricating an ecosystem.

##### Finding 3 (Medium) — NVD parser reads only `cvssMetricV31`

[mapNVDCVE] reads severity/score/vector **only** from `metrics.cvssMetricV31[0]`
([nvdCVE metrics]). CVEs scored solely under **CVSS v3.0, v4.0, or v2.0** come back
`severity=unknown`, `score=0`, `vector=""` even though NVD scored them — feeding the same
`unknown`/`0` problem as [D-CVSS-1], and it will undercut the planned NVD-by-CVE backfill
(`themis-nvd-cvss-backfill`) unless fixed in the same pass.

**Fix:** read metrics in precedence order `cvssMetricV31 → cvssMetricV30 → cvssMetricV2`
(optionally `cvssMetricV40`), taking the first present. Reuse / share the CVSS-vector parser
already in `internal/adapter/osv/cvss.go` where a vector is present but a base score is not.

##### Minor / latent (same file)

- **Dead match-all fallback record.** When a CVE has no usable CPE node, [mapNVDCVE] appends a
  `FeedVulnerability{AffectedVersions: ["unknown"]}` with **empty `PackageName`/`Ecosystem`**.
  `"unknown"` is match-all post-audit, but the empty package name makes
  `PackageIdentityMatch` reject it — so it never matches a component. Harmless today but dead;
  drop it or make the intent explicit.
- **`QueryByEcosystem` index assumption (OSV, not NVD, noted for completeness).**
  `internal/adapter/osv/client.go` ranges `payload.Results` while indexing `packages[i]`;
  panics only if OSV returns _more_ results than queries (it won't). Defensive nit, logged here
  so the feeder audit is complete.

##### Acceptance criteria

- A CPE range `[2.0, 2.5)` flags **only** versions in `[2.0, 2.5)` — 1.x/0.x no longer match
  (property test mirroring the OSV range tests).
- `versionStartExcluding` produces a `> x` lower bound.
- `cpe:…:openssl:openssl:…` no longer classifies as `npm`; unmapped vendors are handled
  explicitly (logged), not guessed.
- A CVE with only v3.0 / v2.0 metrics yields non-zero `cvss_score` and a real `severity`.
- NVD-correlated finding counts on a known component set drop to the true affected set (no
  long-fixed CVEs on modern versions) — the same sanity check used after the OSV over-match fix.

##### Sequencing & relationships

- **Next change cycle.** Smallest, most self-contained of the three feeder defects (~30 lines +
  tests, all in `nvd/client.go`). Candidate change name: `themis-nvd-feeder-fix`, or fold into
  `themis-nvd-cvss-backfill` (Finding 3 is literally the same NVD-CVSS work; #1/#2 are cheap to
  carry along).
- **Consolidated → CR-6** (Findings 1 & 2, on the CR-1 unified version engine) and **CR-5**
  (Finding 3, CVSS multi-version parse) in the Layer-0 Refactor section below (single source of truth).
- Cross-refs: [D-CVSS-1] (NVD CVSS), [D-FEED-1] (distro feeds as the _other_ apk/rpm severity
  source), and the OSV over-match fix in commit `f6b4d97` (the template for Finding 1).

[D-FEED-1]: #defect-d-feed-1--vendor-vex-feeders-conflate-three-feed-classes-osvrhsa-correlation-data-is-miscategorised-as-vex-overlay-architectural
[cpeAffectedVersions]: internal/adapter/nvd/client.go#L239
[cpeMatch struct]: internal/adapter/nvd/client.go#L153-L159
[cpeVendorToEcosystem]: internal/adapter/nvd/client.go#L221
[mapNVDCVE]: internal/adapter/nvd/client.go#L161
[nvdCVE metrics]: internal/adapter/nvd/client.go#L142-L151
[rangeConstraintGroup]: internal/adapter/osv/client.go#L239

---

#### DEFECT D-NVD-2 — CVSS v4.0 not parsed (NVD + OSV) → recent CVEs land severity=unknown / risk=0 (Layer-0 signal quality)

**Status:** 🔶 OPEN (found 2026-07-23). Direct successor to **[D-NVD-1] Finding 3 / CR-5**, which extended the
NVD CVSS parse to `v3.1 → v3.0 → v2.0` but **never added v4.0**. NVD/CNAs are now scoring recent CVEs with
**CVSS 4.0**, so the same `unknown`/`0` symptom D-NVD-1 Finding 3 fixed for v3.0/v2 has returned for v4.0.

**Severity:** Medium (signal quality) — affected CVEs show `severity=unknown`, `cvss_score=0`, and therefore
`risk_score=0`, even though NVD/OSV **do** carry a valid CVSS 4.0 base score. They do **not** self-heal via the
NVD-by-CVE backfill (see "Why it won't self-heal").

**Found:** 2026-07-23, ingesting a real Trivy CycloneDX 1.6 SBOM (the `alpha` container). Of the 228 findings,
the only remaining `unknown`-severity ones were **5 distinct CVEs / 7 findings**, all PyPI (pip, aiosmtplib):
`CVE-2025-8869`, `CVE-2026-1703`, `CVE-2026-3219`, `CVE-2026-6357`, `CVE-2026-53533`. A bucket query confirmed
**100%** of the unknowns carry a `CVSS:4.0/...` vector (no "missing data" cases).

**Symptom:** `vulnerabilities` row has `severity=unknown`, `cvss_score=0.0`, but `cvss_vector` is present and
begins `CVSS:4.0/...`; `epss_score` is populated (EPSS is a separate FIRST.org feed keyed by CVE, independent
of CVSS), so the finding shows an EPSS but no severity and `risk=0`.

**Root cause (two code paths):**

1. **NVD-by-CVE backfill** — [extractNVDCVSS] reads `cvssMetricV31 → cvssMetricV30 → cvssMetricV2` and has no
   `cvssMetricV40` branch; the response metrics struct ([nvdCVE metrics v3-only]) has no `CVSSMetricV40`
   field. A CVE NVD scored **solely** under v4.0 returns `("unknown", 0, "")`.
2. **OSV correlation** (how PyPI/apk/rpm findings get CVSS) — [osv cvssV3BaseScore] implements the **v3.1
   base-score formula only**. `parseCVSSScore` passes a `CVSS:4.0/...` vector to it, `parseCVSSMetrics` fails,
   and it returns `(0, vector)`: the vector is stored but the score is 0.

**Evidence:** the live NVD API for `CVE-2025-8869` returns `metrics: { cvssMetricV40 (baseScore 5.9, MEDIUM,
type=Secondary), ssvcV203 }` with `vulnStatus=Deferred` — **no v3.1 at all**. NVD has the severity; Themis
just never reads that key.

**Why it won't self-heal:** the CVSS backfill records `cvss_checked_at=NOW()` after a check that found no v3
metric, then backs off (the D-CVSS-1/CR-5 retry guard). The CVE stays `unknown` until the code reads v4.0 (or
NVD adds a v3.1 _primary_ score — unlikely for new CVEs). This is a **code gap, not a timing/back-off issue**;
the ~200 severities that filled in post-ingest were genuine v3.1 backfills.

**Fix:**

- **NVD client (cheap, high value):** add an `nvdCVSSMetricV40` type (`cvssData.baseScore` + `baseSeverity` +
  `vectorString`) to the metrics struct and a branch in `extractNVDCVSS`. NVD supplies the **computed** score,
  so the existing backfill fills these directly. Suggested precedence **`v3.1 → v3.0 → v4.0 → v2`** (v3.1-first
  for cross-fleet comparability; v4.0 as the fallback when it is the only score), preferring **Primary** over
  **Secondary** within a version. Add a test on `CVE-2025-8869`'s shape (v4.0-only, Secondary).
- **OSV path (harder):** OSV provides only the vector, not a score; a true v4.0 base score needs the v4.0
  **MacroVector** lookup table. Largely mitigated once (1) lands — the NVD backfill supplies the score. If a
  standalone OSV scorer is wanted, vendor a v4.0 base-score calculator.
- **Residual (by design):** a CVE in NVD status `Received`/`Awaiting Analysis` has **no** CVSS from anyone yet
  → legitimately `unknown`. Fall back to distro/vendor severity (OSV / Red Hat) + EPSS/KEV as risk inputs.

**Phase-3 note:** the same v4.0 gap will affect Phase-3 **Knowledge** (feed ACLs + `Reconcile` headline
severity by source precedence). Tracked as a cross-ref in **Part 1 §C** above.

**Go-forward status:** ✅ **realized in `phase3-knowledge-feeds`** (2026-07-23) — the Knowledge NVD client
reads `cvssMetricV40` in the precedence `v3.1 → v3.0 → v4.0 → v2` (Primary > Secondary), so a v4.0-only CVE
resolves to a real severity.

**v0.3.x monolith:** ✅ the **NVD side is now fixed too** (2026-07-23) — `internal/adapter/nvd/client.go`
`extractNVDCVSS` reads `cvssMetricV40` in precedence `v3.1 → v3.0 → v4.0 → v2` (test `TestClientFetchCVSSv40`).
Verified live: 4/5 v4.0-only CVEs in the alpha scan resolved (`unknown → medium/low`); findings `unknown` 7 → 1
(the 1 residual is a CVE NVD has not scored, not a code gap). Only the harder OSV vector-computation path
(`internal/adapter/osv/cvss.go`) is left, and it is **not needed for NVD-scored CVEs** — the backfill supplies
the score.

**Cross-refs:** [D-NVD-1] (Finding 3 = the v3.1→v3.0→v2 parse this extends), [D-CVSS-1] (OSV-origin CVSS
enrichment / CR-5 backfill + back-off), [D-FEED-1] (distro feeds as the _other_ apk/rpm severity source).

[extractNVDCVSS]: internal/adapter/nvd/client.go#L346
[nvdCVE metrics v3-only]: internal/adapter/nvd/client.go#L273-L275
[osv cvssV3BaseScore]: internal/adapter/osv/cvss.go#L27

---

#### DEFECT D-LOG-1 — Logging architecture is configured but barely propagated; most modules are silent at runtime (observability)

**Status:** ✅ RESOLVED (2026-06-24) — implemented as **CR-7**: a `domain.Logger` port over zap,
DI-injected into the schedulers, feed services, correlator, and feed clients; all four feed
schedulers now log per-cycle success/failure; the vexfeed `SyncLogger` is wired; `slog.Default()`
is retired from osv/vexfeed (clean-arch preserved — no zap/slog in domain/usecase). All gates
green on branch `themis-phase-2`. _Note: `adapter/notify` still uses an injected `*slog.Logger`
(discard default) — not a `slog.Default()` leak; full unification onto the port is optional._
The original analysis below is retained for history.
**Severity:** High (operability) — operators cannot tell what Themis is doing. The system
surfaces _composition_ data (what is in the SBOM) but there is no runtime log of whether feeds
fetched, whether correlation/enrichment ran, whether jobs failed, or what config is live. This
is the umbrella defect under which the feeder-logging request (NVD/OSV/EPSS/KEV/ExploitDB/vendor
VEX success+failure) sits.
**Found:** 2026-06-21, during the v0.3.0 Layer-0 audit while adding feeder fetch logging — the
attempt surfaced that the logging _architecture_ itself is the problem, not just the feeders.

##### What works today (be fair)

- A proper **zap** logger is built at startup and **honours `THEMIS_LOG_LEVEL`** /
  `log.level` (`internal/infrastructure/http/startup.go:230` → `NewLoggerWithLevel("themis",
  level)`; `internal/infrastructure/http/logger.go`). JSON output, `component` field.
- It logs the **HTTP server start** (`server.go:58`), **request middleware**, and the
  **shutdown signal** (`startup.go:271`).

That is essentially the entire runtime log surface.

##### The core problem (one line)

The logger is **created but almost never propagated**, and a **second, unconfigured logging
system runs in parallel** — so the configured level/format applies to a thin HTTP/startup slice
while the rest of the system logs in a different format, at a fixed level, or not at all.

##### Findings (verified in code)

1. **Logger reaches almost nothing.** No scheduler, feed service, use case, store, or feed
   client takes a `*zap.Logger` (grep: zero `logger *zap.Logger` params outside `http`/`server`).
   The zap logger is confined to the HTTP request path + startup/shutdown. Correlation, risk
   scoring, VEX overlay, triage, blast-radius, DB access, and every outbound feed fetch run
   **without the application logger**.
2. **Two disjoint logging systems.** Besides zap, two adapters log via `slog.Default()`
   (`internal/adapter/osv/correlation_logger.go:36`,
   `internal/adapter/vexfeed/logger.go:15`). `slog.Default()` is **not** configured by
   `THEMIS_LOG_LEVEL`, emits **text** (not zap's JSON), and writes independently. Setting
   `THEMIS_LOG_LEVEL=debug` does nothing for these; their output can't be parsed alongside zap.
3. **Feed schedulers swallow all results and errors.** All four discard the return:
   `_ = svc.RunCycle(ctx)` (`watch_scheduler.go:23,29`) and `_, _ = svc.RunSync(ctx)`
   (`epsskev_scheduler.go`, `exploitdb_scheduler.go`, `vexfeed_scheduler.go`, lines 23/29). A
   feed that fails to fetch produces **no log line** — the operator's exact complaint.
4. **vexfeed `SyncLogger` is never wired.** `api_wiring.go:101` constructs `vexFeedSvc` with no
   `Logger:` field → it defaults to `NoOpSyncLogger` (`vexfeed/service.go`), so even the existing
   `logger.Warn("vendor vex feed fetch failed", …)` is **dropped**. Dead logging code today.
5. **Startup failures are unstructured stderr prints, not logs.** DB connect / migration /
   schema-skew failures (`startup.go:111/116/119`) return wrapped errors that `cmd/themis/main.go`
   prints with `fmt.Fprintf(os.Stderr, "error: %v")` — not via the JSON logger, not queryable.
6. **Queue job failures are not logged.** `internal/infrastructure/queue/inprocess.go:200/207/222`
   persist `MarkFailed` to the DB and discard its error (`_ =`); a failing ingestion/enrichment
   job emits no log. (`cmd/themis/main.go` configures no logger at all.)
7. **Config load is silent.** `internal/infrastructure/config/` logs nothing — no record of which
   config file was loaded, which env overrides applied, or which optional feeds are
   unconfigured/disabled. Operators cannot confirm what configuration is actually live.

##### Per-module logging coverage (call-site sweep, non-test files)

| Module | Files with any logging | Note |
| ------ | ---------------------- | ---- |
| `infrastructure/config` | 0/2 | no load/override/validation logs |
| `infrastructure/db` | 0/1 | no connect / migration / pool logs |
| `infrastructure/queue` | 1/7 | job failures discarded |
| `usecase/ingestion` | 1/4 | pipeline stages largely silent |
| `usecase/enrichment` | 0/9 | risk score / VEX overlay / state machine silent |
| `usecase/triage` | 0/3 | human triage decisions unlogged |
| `usecase/watch` | 0/3 | NVD/OSV CVE watch silent |
| `adapter/store` | 0/17 | no DB error/slow-query context |
| `adapter/nvd` | 0/2 | no fetch / rate-limit / key logs |
| `adapter/epsskev` | 0/4 | no EPSS/KEV fetch logs |
| `adapter/exploitdb` | 1/3 | partial |
| `adapter/osv` | 1/7 | via `slog.Default()` (system #2) |
| `adapter/vexfeed` | 2/15 | via `slog.Default()`; SyncLogger unwired |
| `adapter/assetgraph` | 0/3 | blast-radius traversal silent |
| `adapter/api` | 4/19 | mostly request middleware |

##### Impact

- **No feed visibility** (the trigger): success/failure of every feeder line is invisible —
  directly blocks the v0.2.1 feed-reliability testing this defect was found during.
- **Undebuggable correlation/enrichment:** when findings look wrong (see D-CVSS-1, D-FEED-1,
  D-NVD-1), there is no log trail of what matched, what was skipped, or why.
- **Silent failures:** job failures, startup failures, and feed failures don't reach a log.
- **Inconsistent, partly-unconfigurable output:** two formats, two level controls; log
  aggregation/alerting cannot rely on one schema.

##### Proposed fix (architecture, then coverage)

1. **One logger, one config.** Pick a single backend (zap is already configured and level-aware)
   and **retire `slog.Default()` ad-hoc use** — or bridge slog→zap — so all logs share format +
   level + `THEMIS_LOG_LEVEL`.
2. **Define a domain logging port and propagate it.** Add a small `domain.Logger` interface
   (Debug/Info/Warn/Error with structured fields), implemented in `infrastructure` over zap, and
   **inject it** into schedulers, feed services, use cases (ingestion/enrichment/triage/watch),
   and feed clients via DI in `api_wiring.go`. Keeps `domain`/`usecase` free of zap/slog imports
   (Clean-Architecture-correct; `make clean-arch` stays green).
3. **Feeders first (the immediate ask):** log success (with row/assertion counts) and failure
   (with feed name + error) for every feeder cycle — NVD/OSV watch, EPSS/KEV, ExploitDB, vendor
   VEX — and **wire vexfeed's `SyncLogger`** so per-feed-line status surfaces. (This is the work
   started and reverted during discovery of this defect.)
4. **Fill the silent modules:** correlation match/skip (already has `CorrelationLogger` —
   fold into the unified logger), risk-score/enrichment decisions, triage decisions,
   queue job start/success/failure, DB connect + migration applied, config loaded + overrides +
   disabled feeds.
5. **Startup failures via the logger** (DB/migration/schema-skew) before returning, so they are
   structured + queryable.

##### Acceptance criteria

- A single log format/level controlled by `THEMIS_LOG_LEVEL`; no `slog.Default()` path that
  ignores it.
- Every feeder cycle emits one structured success or failure line (per feed line for vendor VEX).
- A failed feed, a failed job, and a failed startup each produce a structured ERROR log.
- Config load logs the active config source + applied env overrides + any disabled/unconfigured
  feeds at startup.
- `domain`/`usecase` import neither `zap` nor `slog` (clean-arch preserved); coverage gates green.

##### Sequencing & relationships

- **Next change cycle.** Candidate change name: `themis-logging-architecture` (or `themis-observability`).
  **Consolidated → CR-7** in the Layer-0 Refactor section below (single source of truth for execution).
- **Foundation for `themis-feed-observability`** (persisted `feed_health` + notifications) — that
  candidate assumes logs/metrics exist to build on; land the logging port first or together.
- Cross-refs: this is the diagnosis layer for **D-CVSS-1 / D-FEED-1 / D-NVD-1** (without logs,
  those feeder bugs are hard to confirm in the field); complements the existing Prometheus
  `themis_*_sync_total` metrics (metrics say _how many_, logs say _what/why_).

---

### Layer-0 Correctness & Observability Refactor (CR-1 … CR-10)

**Status:** ✅ IMPLEMENTED (2026-06-24) — all of CR-1 … CR-10 are coded on branch
`themis-phase-2`; every gate is green (build → unit → coverage [all per-package thresholds] →
deadcode → integration → clean-arch → verify-build). **Merged to `themis-phase-2` (PR #24) and
released as part of `v0.3.0` (2026-06-24).** See "Implementation status & unfinished tasks"
immediately below for the per-CR result and the short list of what genuinely remains.
**Created:** 2026-06-21 (v0.3.0 Layer-0 audit).
**Scope:** the correlation/feeder/observability core that determines whether Themis tells the
truth and whether operators can see it. Excludes Phase 2b AI work (separate track).
**Relationship to the DEFECT entries above:** this section is the structural **parent** of
D-CVSS-1, D-FEED-1, D-NVD-1, D-LOG-1 and of the feeder candidate changes below. Those are the
symptoms; the CRs here fix the causes. This is the single source of truth for execution.

#### Implementation status & unfinished tasks (2026-06-24)

All ten CRs are implemented on branch `themis-phase-2`; all gates green; **not yet committed or
tagged**. The four root causes (R1 forked version logic, R2 multiple correlation engines, R3
observability afterthought) are eliminated.

| CR | Result |
| -- | ------ |
| CR-1 unify version semantics | ✅ Done. `domain` engine: `CompareVersionsEco` (generic/apk/rpm incl. rpmvercmp `~`), `VersionConstraintSet`, `BuildConstraintGroup`. osv/nvd/vexfeed/watch all call it; 3 forked vexfeed comparators deleted. 100% domain coverage + property tests. |
| CR-2 single correlator + source port | ✅ Done. `domain.CorrelationSource` + `usecase/correlation.Correlator` (multi-source, provenance tagging, precedence merge, deterministic order). Wired into ingest **and** watch (watch re-correlates catalog components through the shared distro index). 100% covered + order-independence property test. |
| CR-3 finding provenance | ✅ Done. `source`/`source_severity`/`source_cvss_score`/`source_cvss_vector`/`source_fixed_version` columns folded into the v0.3.0 baseline; distro-authoritative precedence (strict total order); tagged at both feeds; populated at ingest + watch; persisted; unit + integration tests. |
| CR-4 feed taxonomy + re-layering | ✅ Done. Config split `rhel_vex_url` (overlay) + `rhel_csaf_url` (correlation), `rhel_url` deprecated alias; Alpine/Rocky/Wolfi OSV + RHSA advisories are correlation sources (severity + fixed); overlay = true VEX only; `csaf.go` typo fixed; **RHSA NEVRA range extraction** done. |
| CR-5 CVSS/severity enrichment | ✅ Done. NVD `FetchByCVEID` + `CVSSBackfillService` (back-off via `cvss_checked_at` column) + catalog→risk_context propagation + re-enrich trigger + `themis_cvss_backfill_total` metric + interim risk floor. _Operational E2E (G1–G8 on real SBOMs) still to confirm on a deployment._ |
| CR-6 NVD CPE correctness | ✅ Done (with CR-1). Lower bound preserved, `versionStartExcluding`, no `vendor==product→npm`, multi-version CVSS. |
| CR-7 observability / logging | ✅ Done. `domain.Logger` port over zap, DI-injected; schedulers/feeders log success/failure; `slog.Default()` retired in osv/vexfeed; feed-health surface (CR-8). |
| CR-8 operator feed-health surface | ✅ Done. `feed_health` table (baseline up/down) + recorder wired into all schedulers + `degraded_feeds[]` on `GET /api/v1/status`. |
| CR-9 parser integrity | ✅ Done. Trivy one-component-per-package, CycloneDX bom-ref→purl edges, shared PURL-qualifier helper, dead `CanonicalSBOM.Vulnerabilities` parsing removed (decision: pure re-correlator). |
| CR-10 regression corpus + property tests | ✅ Done (core). `internal/testutil/findingset` diff harness + golden distro corpus; property tests for CR-1 (comparator laws, range over-match) and CR-2 (merge order-independence); parser robustness already covered. _Corpus may be expanded with real sanitised feed slices over time._ |

**Open product decisions — RESOLVED (signed off 2026-06-24):**

1. CR-9 scanner findings → **remove the dead parsing** (Themis stays a pure re-correlator).
2. CR-3 precedence → **distro-authoritative** (distro feed > OSV.dev > NVD for apk/rpm; OSV.dev/NVD for app ecosystems).
3. CR-3 timing → **fold the new columns into the v0.3.0 baseline** migration.

**Unfinished tasks (what genuinely remains):**

1. ✅ **Commit + tag — DONE (2026-06-24).** Merged to `themis-phase-2` (PR #24) and tagged
   `v0.3.0` (core-model + this refactor). Phase 2b/2c re-numbered to `v0.4.0`/`v0.5.0`.
2. **Real-SBOM E2E (G1–G8)** — verify on a deployment with live Alpine **and** RPM SBOMs +
   reachable feeds + NVD key. Unit/integration prove the logic; the live bring-up is unverified
   in-repo (it is the refactor's one operational Definition-of-done item).
3. **User-defined feed registry** (`themis-feed-registry`, below) — CR-4 delivered the feed
   _class_ taxonomy but **not** the `vexfeed.feeds:` delta list to add/remove/disable arbitrary
   feeds. Feeds are still fixed in DI (no per-feed on/off). Tracked as a follow-on candidate.
4. **Corpus expansion (CR-10)** — seed the golden corpus with real sanitised Alpine/RPM/npm
   SBOMs, OSV zip slices, NVD CPE samples, and CSAF/RHSA fixtures (the synthetic boundary matrix
   is in; real feed slices are the enrichment).
5. **`adapter/notify` logger unification (CR-7, optional)** — notify uses an injected
   `*slog.Logger` (discard default); migrating it onto `domain.Logger` would make logging fully
   uniform. Not a `slog.Default()` leak.
6. **OpenSpec formalization (docs)** — this refactor was executed as CRs in this backlog, not as
   an `openspec/changes/` change. Optional follow-up: create `themis-layer0-refactor` (or fold
   into `themis-core-model`), sync spec deltas for `upstream-vex-feeds` / `intelligence-enrichment`
   / `cve-watch` / `sbom-parser`, and archive. README / `themis.yaml.example` / `PROJECT_CONTEXT.md`
   / `openspec/STATUS.md` are already updated (2026-06-24).

Pre-existing, out of refactor scope: 3 `deadcode` findings on `enrichment/metrics.go`
`NoOpMetricsRecorder` (present on `HEAD` before this work).

#### Why this refactor exists

The audit found a cluster of "rudimentary" bugs that defeat the product's purpose (tell users
what is vulnerable, accurately, and let them see the system working):

- **Over-matching** — NVD CPE ranges drop the lower bound; everything below the upper bound is
  flagged (D-NVD-1). The identical bug was fixed in OSV but not NVD.
- **Miscategorised feeds** — OSV distro feeds and RHSA advisories (correlation data) are ingested
  as "vendor VEX," and their severity/fixed data is discarded (D-FEED-1).
- **All-zero risk** — apk/rpm findings have `severity=unknown`, `cvss_score=0`, `risk_score=0`
  (D-CVSS-1).
- **Silent runtime** — feed fetches, correlation, jobs, and startup failures emit no logs; the
  configured logger reaches almost nothing (D-LOG-1).

These are not independent. They share **three structural root causes**:

| Root cause | Evidence | Consequence |
| ---------- | -------- | ----------- |
| **R1. Version logic is forked** — 3 comparators + 3 range builders, no shared code | `domain.CompareVersions`; `vexfeed.compareAlpineVersion`; `vexfeed.compareRPMEVR`; `osv.rangeConstraintGroup`; `nvd.cpeAffectedVersions`; `vexfeed.alpineRangeStatus` | A fix in one path (OSV) never reaches the others (NVD); the same apk/rpm version is compared by different rules depending on code path |
| **R2. Multiple correlation engines** — ingest vs watch vs vexfeed-overlay each match independently | `ingestion.correlateComponents`→`FetchForComponent`; `watch.MatchCatalog` over NVD+OSV; `vexfeed.matchAlpineOSV` | Two+ sources of truth, no provenance, no merge; feeds land in the wrong layer |
| **R3. Observability is an afterthought** — logger configured but not propagated; second `slog.Default()` system; feeders swallow errors | `startup.go` builds zap; nothing downstream takes it; `osv`/`vexfeed` use `slog.Default()`; schedulers `_,_ = svc.RunSync` | Operators cannot see or debug any of the above |

Fixing symptoms without R1/R2/R3 guarantees the next divergent bug.

#### Guiding principles

1. **One way to do each thing.** One version engine, one correlation core, one logger.
2. **Provenance over guessing.** Every finding records who found it; conflicts resolve by explicit
   precedence, not by whichever code path ran last.
3. **Right data in the right layer.** Correlation creates findings; VEX only adjusts
   `effective_state`. Never blur them.
4. **Visible by default.** Every external fetch and state transition is observable.
5. **Extend, don't rewrite.** Keep the v0.3.0 schema/identity contract and Clean Architecture; add
   columns and ports, do not restructure.
6. **Property-tested invariants.** Anything that compares versions or merges sources gets property
   tests, not just examples.

#### What is KEPT AS-IS (explicitly not changing)

- **Clean Architecture + dependency rule** and the `make clean-arch` / `depguard` gates.
- **v0.3.0 core schema**: `sboms` + `scan_reports` split; the Durable-Enrichment Identity Contract
  `(artifact_id, component_purl, cve_id)` (D15); `v_latest_findings`. CRs add columns, never
  restructure these.
- **VEX overlay invariant** — raw `component_vulnerabilities` are never deleted; VEX changes only
  `risk_context.effective_state`.
- **CanonicalSBOM normalization + parser registry** pattern.
- **Idempotency** (D12), the trust gate, the async ingestion lifecycle.
- **Composite risk score V2** formula (corrected this cycle) and EPSS/KEV/ExploitDB enrichment.
- **API surface + error envelope** — changes additive (new fields), no breaking renames.
- **Property-based testing harness** and per-package coverage thresholds.

#### Target architecture (the deep change)

Today (simplified):

```text
ingest ──> correlateComponents ──> OSV.dev live ─┐
                                                 ├─> component_vulnerabilities  (no source)
watch  ──> MatchCatalog ──> NVD + OSV ───────────┘
vexfeed ─> matchAlpineOSV/RPM/CSAF ──> vex_assertions ──(range math as "VEX")──> risk_context
                                  (3 comparators, 3 range builders, slog.Default, errors dropped)
```

Target:

```text
                         ┌──────────────────── domain ────────────────────┐
                         │  VersionConstraintSet + CompareVersions(eco,a,b) │  (CR-1: one engine)
                         │  Logger port                                     │  (CR-7)
                         │  Finding{...,Source,SourceSeverity,SourceFixed}  │  (CR-3: provenance)
                         └──────────────────────────────────────────────────┘
        CorrelationSource port (CR-2)                 VEX overlay (unchanged invariant)
        ├─ OSV.dev live (apk/npm/...)                 └─ Red Hat CSAF VEX only (CR-4)
        ├─ NVD (CPE, by-CVE backfill)  (CR-5/6)            (true exploitability context)
        ├─ distro OSV (Alpine/Rocky/Wolfi)  (CR-4)
        └─ RHSA advisories (rpm)  (CR-4)
                    │  (all emit canonical constraints + severity + fixed, with Source)
                    ▼
        Correlator use case (CR-2) ── merge by precedence ──> component_vulnerabilities (Source)
                    │                                                   │
                    ▼                                                   ▼
        enrichment (risk score, EPSS/KEV)                       risk_context (effective_state)
                    │
        observability: every fetch/merge/transition logged (CR-7) + feed_health surface (CR-8)
```

Key moves: **(a)** one version engine in `domain`; **(b)** one `Correlator` over a
`CorrelationSource` port with provenance + precedence; **(c)** distro/RHSA become _correlation
sources_, not VEX; **(d)** a `domain.Logger` port propagated everywhere; **(e)** feed health
surfaced to operators.

#### Change Requests

Each CR: **Root cause → Keep/Change → Behavior on inputs → Architecture impact → Testing →
Risk/Deps → Maps to**.

##### CR-1 — Unify version semantics (one constraint model + ecosystem-aware comparator)

- **Root cause:** R1. Three comparators and three range builders diverge.
- **Change:** Introduce in `domain`: a `VersionConstraintSet` value object (AND-within-group,
  OR-across-groups — the semantics already in `VersionMatches`) and
  `CompareVersions(ecosystem, a, b)` dispatching to generic / **apk** (`-rN` revisions) / **rpm**
  (epoch:version-release, `~` pre-release) rules. All range producers
  (`osv.rangeConstraintGroup`, `nvd.cpeAffectedVersions`, `vexfeed.alpineRangeStatus`,
  `vexfeed.compareRPMEVR`) become thin adapters that build the canonical model; all matchers call
  the one engine.
- **Keep:** the existing `VersionMatches` public behavior/semantics; the rpmvercmp-style numeric
  handling already added.
- **Behavior on inputs:** CPE `[2.0,2.5)` + installed `1.0` → was match (lower bound dropped) →
  now no match. apk `1.36.1-r2` vs introduced `1.36.1-r5` → compared by apk rules on every path.
  rpm `0:1.2-3.el8` with `~`/epoch → consistent ordering everywhere.
- **Architecture impact:** new `domain/version/` (or extend `version_match.go`); ecosystem passed
  into comparison. No schema change.
- **Testing:** _unit/property_ — comparator laws per ecosystem; constraint-set truth table;
  round-trip of OSV/NVD/CPE inputs → canonical set; port the real bug counterexamples (CPE
  `[2.0,2.5)`+1.0; apk `-rN`) as regression cases. _Integration_ — exercised via CR-2/6.
- **Risk/Deps:** foundational, no deps. Risk: changing comparison could shift existing matches —
  mitigated by keeping `VersionMatches` semantics + golden corpus diff (CR-10).
- **Maps to:** root of D-NVD-1; substrate for D-FEED-1/D-CVSS-1.

##### CR-2 — Single correlation core with a source port + provenance

- **Root cause:** R2. Ingest and watch correlate via separate code with separate matching.
- **Change:** Define `domain.CorrelationSource` (`LiveQuery(component)` and `BulkFeed()` shapes)
  implemented by OSV.dev, NVD, distro-OSV, RHSA. A `usecase/correlation` `Correlator` runs all
  applicable sources, matches via **CR-1**, and **merges** per **CR-3** precedence into
  `component_vulnerabilities`. Ingest and watch both call the Correlator — one match path.
- **Keep:** ingest lifecycle, watch cadence, the catalog table, `CreateFinding` (extended with
  `source`).
- **Behavior on inputs:** Alpine apk matched by OSV.dev + distro-OSV → one merged finding with the
  higher-confidence source's severity/fixed, `source` recorded. npm → OSV.dev + NVD merge
  deterministically. Same bytes re-uploaded → idempotent.
- **Architecture impact:** new `usecase/correlation`; adapters expose `CorrelationSource`; both
  ingest and watch depend on the Correlator.
- **Testing:** _unit_ — merge/precedence (table + property: order-independent); per-source mapping.
  _integration_ — Alpine SBOM with stub OSV.dev + stub distro-OSV → one merged set with
  provenance; watch produces same shape; conflicts resolve by precedence; idempotent re-run.
- **Risk/Deps:** depends on CR-1, CR-3. Largest CR. Risk: finding-set change — mitigated by golden
  corpus (CR-10) + shadow-run/compare before cutover.
- **Maps to:** R2; enables D-FEED-1, D-NVD-1, D-CVSS-1.

##### CR-3 — Finding provenance + multi-source merge model

- **Root cause:** R2. No `source` on findings; conflicts silent.
- **Change:** Add to `component_vulnerabilities` (and the canonical finding): `source`
  (`osv` | `nvd` | `distro_osv:<feed>` | `rhsa` | `scanner:<tool>`), `source_severity`,
  `source_cvss_score`, `source_cvss_vector`, `source_fixed_version`. Define precedence (distro-
  authoritative > OSV.dev > NVD for distro packages; OSV.dev/NVD for app ecosystems). Keep the
  identity PK; `source` is descriptive (one finding per identity, attributed to the winning source,
  with a record of others via an optional `finding_sources` side table).
- **Keep:** identity contract (D15); VEX overlay invariant.
- **Behavior on inputs:** a finding answers "who says so and what did they say"; disagreements are
  visible, not silently overwritten.
- **Architecture impact:** additive migration; domain `Finding` gains fields; store upsert
  extended.
- **Testing:** _unit_ — precedence resolution; source-field serialization. _integration_ —
  migration up/down; two sources for one identity → winning source persisted, others recorded;
  API exposes `source`.
- **Risk/Deps:** additive schema. Fold into v0.3.0 baseline before tag if timing allows, else new
  migration. Risk: low.
- **Maps to:** foundation for CR-2/CR-4; the provenance need from the correlator-vs-aggregator
  discussion.

##### CR-4 — Feed taxonomy + re-layering (VEX vs correlation)  (= D-FEED-1)

- **Root cause:** R2 + miscategorisation. OSV distro + RHSA treated as VEX.
- **Change:** Config: split `rhel_url` → `rhel_vex_url` (overlay) + `rhel_csaf_url` (correlation);
  reclassify `*_osv_url` as **correlation** feeds. Route distro-OSV + RHSA through the **Correlator**
  (CR-2) as sources carrying severity + fixed. Keep **only** Red Hat CSAF VEX on the overlay. Fix
  the `csaf.go` `"known affected"` → not_affected typo.
- **Keep:** the VEX overlay machinery (now fed only by true VEX); `upstream_vex_coverage` (now
  meaning real VEX coverage).
- **Behavior on inputs:** Alpine apk → distro-OSV findings with severity/fixed (was overlay-only,
  severity discarded). rpm → RHSA findings (was: OSV.dev skips rpm). Red Hat CSAF VEX
  `not_affected` → suppresses via overlay (was never ingested).
- **Architecture impact:** config shape change (folds in `themis-feed-registry`: feed _class_
  becomes a field); feeds become correlation sources.
- **Testing:** _unit_ — feed→finding mapping per source; CSAF status mapping incl. typo fix;
  config parse. _integration_ — RHSA fixture → rpm findings; distro-OSV → apk findings w/ severity;
  CSAF VEX → overlay not_affected; `vex-coverage` reflects only VEX.
- **Risk/Deps:** depends on CR-2/CR-3. Config migration (keep old key as deprecated alias one
  release). Risk: medium.
- **Maps to:** D-FEED-1 (absorbs `themis-feed-layering` + `themis-feed-registry`).

##### CR-5 — CVSS/severity enrichment pipeline  (= D-CVSS-1)

- **Root cause:** apk/rpm findings have no CVSS; NVD has no by-CVE backfill; distro severity
  discarded.
- **Change:** (a) NVD client `FetchByCVEID` + rate-limited backfill job for
  `cvss_score=0 OR severity='unknown'`; (b) consume distro-feed severity via CR-4; (c) parse all
  CVSS metric versions (v3.1→v3.0→v2.0, optional v4.0); (d) interim non-zero **risk floor** for
  vendor-VEX-confirmed / KEV-listed findings.
- **Keep:** the risk score V2 formula; ReEnrichJob.
- **Behavior on inputs:** Alpine SBOM after backfill → `cvss_score>0`, severity populated,
  `risk_score` spreads; `top_components[].highest_cvss_score>0`.
- **Architecture impact:** new NVD method + backfill scheduler + metric; no schema change beyond
  CR-3.
- **Testing:** _unit_ — CVSS multi-version parse; backfill selection; floor logic. _integration_ —
  zero-CVSS catalog → backfill → ReEnrich spreads risk; G5/G7/G8 pass for OSV-origin findings.
- **Risk/Deps:** depends on CR-1/2/3/4; `THEMIS_NVD_API_KEY` recommended.
- **Maps to:** D-CVSS-1 (absorbs `themis-nvd-cvss-backfill`).

##### CR-6 — NVD CPE feeder correctness  (= D-NVD-1)

- **Root cause:** R1 (range over-match) + ecosystem misclassification.
- **Change:** Rebuild NVD range extraction on the **CR-1** constraint model (one AND group,
  `versionStartExcluding` supported, lower bound preserved); remove the `vendor==product → "npm"`
  guess (unmapped vendors handled explicitly + logged); expose NVD as a `CorrelationSource` (CR-2).
- **Keep:** the NVD client transport/rate limiter.
- **Behavior on inputs:** CPE `[2.0,2.5)` matches only `[2.0,2.5)`; `openssl:openssl` no longer
  npm.
- **Testing:** _unit/property_ — CPE→constraint mapping (reuse CR-1 corpus); ecosystem table.
  _integration_ — watch finding counts drop to the true set on a known catalog.
- **Risk/Deps:** depends on CR-1; reachable via CR-2.
- **Maps to:** D-NVD-1 (absorbs `themis-nvd-feeder-fix`; Finding 3 → CR-5).

##### CR-7 — Observability: logging architecture  (= D-LOG-1)

- **Root cause:** R3.
- **Change:** Add a `domain.Logger` port (Debug/Info/Warn/Error + structured fields), implement
  over zap in `infrastructure`, **inject via DI** into schedulers, feed services, the Correlator,
  use cases, and feed clients. Retire ad-hoc `slog.Default()` (or bridge slog→zap) so one
  format/level honors `THEMIS_LOG_LEVEL`. Log: every feeder cycle success/failure (with counts),
  correlation match/skip, job start/success/failure, DB connect + migration applied, config
  loaded + overrides + disabled feeds, startup failures (structured, before returning).
- **Keep:** zap backend; `THEMIS_LOG_LEVEL` semantics.
- **Behavior on inputs:** a failed feed, failed job, or failed startup each emit a structured
  ERROR; `THEMIS_LOG_LEVEL=debug` affects all logs uniformly.
- **Architecture impact:** `domain.Logger` interface (no zap/slog import in domain/usecase —
  clean-arch preserved); DI wiring in `api_wiring.go`.
- **Testing:** _unit_ — capture logger asserts per-feeder success/failure; level filtering.
  _integration_ — failing stub scheduler → ERROR emitted; clean-arch gate green.
- **Risk/Deps:** independent foundation; can land first. Risk: low.
- **Maps to:** D-LOG-1 (absorbs `themis-logging-architecture`).

##### CR-8 — Operator-facing feed health surface  (= `themis-feed-observability`)

- **Root cause:** R3 — even with logs, there is no API/state view of feed health.
- **Change:** `feed_health` table (`feed`, `class`, `tier`, `last_success_at`,
  `consecutive_failures`, `last_error`, `last_attempt_at`), upserted each cycle; `degraded_feeds[]`
  on `GET /api/v1/status`; per-tier signal on `/readyz`; optional `FEED_DEGRADED` notification.
- **Keep:** existing `themis_*_sync_total` metrics; `signals_stale`.
- **Behavior on inputs:** one API call shows every feed line's health, not just EPSS/KEV.
- **Architecture impact:** additive table + status/readyz wiring; reuses `NotificationSender`.
- **Testing:** _unit_ — health upsert + degraded computation. _integration_ — failing feed →
  `degraded_feeds[]` populated; migration up/down.
- **Risk/Deps:** depends on CR-7 (shared logging) and the feed-class field from CR-4.
- **Maps to:** `themis-feed-observability` (reconciles `themis-feed-registry`).

##### CR-9 — Parser integrity + scanner-findings decision

- **Root cause:** parser correctness bugs + dead data paths.
- **Change:** Fix Trivy **one-component-per-result** bug (iterate packages, not first vuln);
  handle CycloneDX/SPDX **bom-ref ≠ purl** for dependency edges; unify **PURL qualifier/subpath
  normalization** (one helper, parser + matcher). **Decide** the parsed-`Vulnerabilities`
  question: either _import_ scanner findings as a `CorrelationSource` (`scanner:<tool>` via CR-3)
  or _remove_ the dead parsing — no silent middle.
- **Keep:** CanonicalSBOM + registry; component-by-PURL identity.
- **Behavior on inputs:** Trivy scan of an N-package image → N components (was 1); CycloneDX with
  non-purl bom-refs → correct or explicitly-skipped edges; decided, documented embedded-vuln
  behavior.
- **Architecture impact:** parser fixes; optional new `scanner` CorrelationSource if import chosen.
- **Testing:** _unit/fuzz_ — parsers never panic, idempotent, correct component counts; qualifier
  round-trip. _integration_ — Trivy/CycloneDX/SPDX fixtures → expected inventory + (if imported)
  findings with `source=scanner:*`.
- **Risk/Deps:** depends on CR-3 if importing. Risk: low–medium (import decision is a product
  call — see Open decisions).
- **Maps to:** the SBOM-vs-image-scan / correlator-vs-aggregator discussion.

##### CR-10 — Quality gates: regression corpus + acceptance oracle expansion

- **Root cause:** the bugs shipped because tests used synthetic data and per-path logic was
  untested against real feeds.
- **Change:** Build a **golden corpus** of real (sanitised) inputs — Alpine/RPM/npm SBOMs, OSV zip
  slices, NVD CPE samples, CSAF VEX + RHSA advisories — and a **before/after finding-set diff**
  harness so any correlation change is reviewed as an explicit delta. Expand the acceptance oracle
  (G1–G8) to OSV-origin severity, provenance, feed re-layering. Add property tests for CR-1/CR-2;
  fuzz for parsers (CR-9).
- **Keep:** the `rapid` harness, coverage thresholds, the 6-gate sequence.
- **Testing:** this IS testing; the corpus diff is a required review artifact for CR-2/CR-4/CR-6.
- **Risk/Deps:** spans all CRs; start early so CR-1/CR-2 land against it.
- **Maps to:** quality assurance for the whole plan.

#### Behavior-on-inputs matrix (end-state, after all CRs)

| Input | Today | After refactor |
| ----- | ----- | -------------- |
| Alpine apk SBOM | findings from OSV.dev only; severity/risk all 0; distro data in overlay | merged OSV.dev + distro-OSV findings with severity + fixed; risk spreads; `source` recorded |
| RPM SBOM | OSV skipped → near-zero findings | RHSA + Rocky-OSV correlation → real findings |
| npm SBOM | OSV.dev + NVD (NVD over-matches) | OSV.dev + NVD merged, correct ranges, provenance |
| Trivy image scan | 1 component per result; vulns parsed then dropped | N components; decided import (provenance) or removed |
| CPE `[2.0,2.5)` + v1.0 | false match | no match |
| Duplicate re-upload | idempotent | idempotent (unchanged) |
| Red Hat CSAF VEX `not_affected` | never ingested | overlay suppresses finding |
| Feed outage | silent; cached data; no signal | ERROR log + `degraded_feeds[]` + metric |
| `THEMIS_LOG_LEVEL=debug` | affects zap slice only | affects all logs uniformly |

#### Testing strategy (cross-cutting)

1. **Unit (per-package thresholds):** pure logic — version engine, constraint sets,
   merge/precedence, CVSS parse, feed mappers, parsers. Property tests for all comparison/merge
   invariants.
2. **Integration (`//go:build integration`, embedded Postgres):** each `CorrelationSource` end to
   end; multi-source merge + provenance; feed re-layering; migrations up/down; logging assertions;
   `degraded_feeds[]`.
3. **Acceptance (oracle):** extend G1–G8 to OSV-origin severity, provenance, correlator-vs-overlay
   separation; score oracle stays green.
4. **Regression corpus (CR-10):** golden real-world inputs + finding-set diff; required review
   artifact for any correlation-affecting CR; seeded with the exact counterexamples behind D-NVD-1.
5. **Gate sequence (unchanged):** build → unit → coverage → deadcode → integration → clean-arch →
   verify-build, per CR.

#### Sequencing & release mapping

| Phase | CRs | Theme | Gate to next phase |
| ----- | --- | ----- | ------------------ |
| **A — Foundations** | CR-1, CR-3, CR-7, CR-10 (seed) | version engine, provenance schema, logging, corpus | foundations green; corpus baseline captured |
| **B — Correlation core** | CR-2, CR-6, CR-4 | one correlator, NVD fix, feed re-layering | corpus diff reviewed; no unexpected finding-set drift |
| **C — Enrichment & visibility** | CR-5, CR-8, CR-9 | CVSS backfill, feed health surface, parser integrity | G1–G8 pass on real Alpine/RPM SBOMs |

- **v0.3.0 (current line):** fold CR-3's additive columns in before tag if timing allows (else a
  new migration). CR-1/CR-7 safe to land early.
- **Next minor (post-v0.2.1):** Phase A + B. **Following minor:** Phase C; clears the Phase 2b
  feed-health/signal-quality gate.
- Each CR maps to an `openspec/changes/<name>/` change for execution.

#### Backward compatibility & data migration

- **Schema:** all changes additive; existing rows valid; `source` backfilled as `legacy` then
  recomputed on next scan/backfill.
- **Config:** `rhel_url` kept as a deprecated alias for `rhel_csaf_url` for one release with a
  startup WARN (now that logging exists — CR-7).
- **API:** new fields additive; `vex-coverage` semantics tighten (document in release notes).
- **No in-place pre-v0.3.0 upgrade** assumption unchanged.

#### Risks & mitigations

| Risk | Mitigation |
| ---- | ---------- |
| Correlation changes shift finding sets unexpectedly | CR-10 golden-corpus diff as required review; shadow-run new Correlator and compare before cutover |
| Version-engine change alters existing correct matches | keep `VersionMatches` semantics; property + corpus regression |
| Scope creep across 10 CRs | strict phase gates; each CR independently shippable behind the foundations |
| Schema change late in v0.3.0 | additive only; can defer to a follow-on migration |
| Mid-cycle disruption to v0.2.1 testing | plan only now; no code until v0.2.1 testing closes |

#### Open product decisions — RESOLVED (2026-06-24)

1. **CR-9 — scanner findings:** ✅ **remove the dead parsing** (Themis stays a pure re-correlator).
2. **CR-3 — provenance precedence:** ✅ **distro-authoritative** (distro feed > OSV.dev > NVD for
   distro packages; OSV.dev/NVD for app ecosystems) — implemented as a strict total order.
3. **CR-3 timing:** ✅ **fold columns into the v0.3.0 baseline** migration.

#### Definition of done

- ✅ R1/R2/R3 eliminated: one version engine, one correlator with provenance, one observable logger.
- ✅ D-CVSS-1, D-FEED-1, D-NVD-1, D-LOG-1 closed with tests.
- ✅ Golden corpus + finding-set diff harness in the test suite; property tests for CR-1/CR-2.
  ⏳ **G1–G8 on real Alpine + RPM SBOMs** is the one outstanding (operational E2E) item.
- ✅ All six gates green for every CR; clean-arch preserved (no zap/slog in domain/usecase).
- ✅ Operators can answer "is my feeder working and what did it find" from `/status`
  (`degraded_feeds[]`), `/metrics` (`themis_cvss_backfill_total` etc.), and structured logs.

---

#### v0.2.1 — Maintenance release (feed reliability + Phase 1 hardening) — Planned

**Type:** patch release on the v0.2.x line. No breaking changes, no schema changes.
**Releases as:** v0.2.1
**Contents:**

- **Group 31 (8 tasks)** — feed-reliability and signal-quality fixes (Alpine CVE ID
  normalization, OSV CVSS vector parsing, vendor feed URLs, ExploitDB API/metric wiring).
  Clears Alpine E2E gate checks G2, G4–G8.
- **Group 16 hardening remainder** — 16.1 Alpine package-name normalization, 16.2/16.3
  integration tests, 16.5 upload helper, 16.6 `make check`, 16.7/16.8 coverage gates.

**Excluded (require breaking change):** 16.4 / 16.10 registration endpoints and the G3
VEX-export-without-SQL fix — these land with `themis-core-model` in v0.3.0.

**Why a separate patch:** ships the Alpine/feed correctness fixes to operators sooner,
without waiting for the breaking `themis-core-model` restructure and Phase 2b. `v0.2.1`
can be cut as soon as Group 31 + the Group 16 hardening remainder are green.

---

#### Candidate change — Feed observability (`themis-feed-observability`) — ✅ DONE (CR-8, 2026-06-24)

> **Implemented as CR-8** (2026-06-24): `feed_health` table (folded into the v0.3.0 baseline,
> up + down), a recorder wired into every feed scheduler (success resets / failure increments the
> streak), and `degraded_feeds[]` on `GET /api/v1/status`. The detailed problem analysis below is
> retained for history. _Optional remaining polish: a `FEED_DEGRADED` push notification and a
> `/readyz` per-tier signal (the table + status surface are in)._

**Type:** additive new capability (schema change — new table). Targets v0.3.0-era.
**Problem:** feed failures are easily missed. Today the only user-visible feed health is
`signals_stale` for EPSS/KEV, and it is **pull-only** (`GET /api/v1/status`). Vendor VEX and
ExploitDB sync failures persist nothing — they produce a single `WARN`/`ERROR` log line per
8–24h cycle plus a Prometheus counter that only helps if the operator scrapes it and wrote an
alert rule. The `degraded_feeds[]` design in `openspec/intel-source-tiers.md` was specced but
never implemented.

**Current state (verified in code):**

| Feed (tier) | Persisted status | In `/status` API | Metric | Notification |
| ----------- | ---------------- | ---------------- | ------ | ------------ |
| EPSS / KEV (T1) | `epss_kev_signals.stale` + 25 h TTL on `fetched_at` | `signals_stale` | `themis_epsskev_sync_total`, `themis_epsskev_stale` | none |
| Vendor VEX RHEL/Alpine/Rocky/Wolfi (T2) | none | none | `themis_vexfeed_sync_total` | none |
| ExploitDB (T2) | none | none | none (wired in v0.2.1, Group 31.8) | none |

**Proposed scope:**

- **Persist per-feed health** — new `feed_health` table (`feed`, `tier`, `last_success_at`,
  `consecutive_failures`, `last_error`, `last_attempt_at`). Each scheduler upserts on every
  cycle. Replaces the derived-only EPSS/KEV staleness with real, queryable history.
- **Surface in status API** — implement `degraded_feeds[]` on `GET /api/v1/status` per the
  tier doc, so one call shows every feed's health (not just EPSS/KEV).
- **Push, don't just store** — reuse the existing `NotificationSender` (SMTP/Teams) to send a
  `FEED_STALE` / `FEED_DEGRADED` alert when a Tier-1 feed goes stale or any feed fails N
  consecutive cycles. Turns a buried 24 h log into an actual notification (the "won't miss
  it" fix). Threshold + routing configurable.
- Optional: degraded signal on `/readyz` when a Tier-1 feed is stale.

**Hooks:** `NotificationSender` already exists (SMTP + Teams); per-tier error behavior is
defined in `openspec/intel-source-tiers.md`; metric names already registered.
**Why deferred from v0.2.1:** v0.2.1 is a non-breaking patch; the `feed_health` table is a
schema change and the notification path is new behaviour.

---

#### Candidate change — Feed registry / user-defined feeds (`themis-feed-registry`) — ✅ DONE (v0.3.9)

> **Complete (v0.3.9).** CR-4 delivered the feed _class_ taxonomy (`rhel_vex_url` vs
> `rhel_csaf_url`; OSV feeds reclassified as correlation sources); v0.3.9 adds the user-facing
> `vexfeed.feeds:` delta list. `config.FeedConfig` + `httpserver.ResolveVEXFeeds` merge built-in
> defaults (derived from the legacy `*_url` fields, so existing configs are unchanged) with the
> delta list **by name** — add a custom feed, override a built-in's fields, or disable one
> (`enabled: false`). `type` (`url`/`zip-osv`/`csaf-dir`) selects the source constructor; `class`
> (`correlation` default, or `overlay`) routes it to the correlation loader vs the VEX overlay
> service; unknown-type / missing-URL enabled feeds are skipped with a logged warning.
> `api_wiring.go` consumes the resolved lists. Built-in names: `rhel-vex` (overlay); `rhel-csaf`,
> `alpine`, `rocky`, `wolfi` (correlation). See `docs/release-notes/release-notes-v0.3.9.md`. Original proposal
> retained below.
>
> **Prior status — Partially done (2026-06-24).** CR-4 delivered the feed _class_ taxonomy; the
> user-defined `vexfeed.feeds:` delta list (add/remove/disable) was still pending — feeds were
> hardcoded in DI. Now shipped in v0.3.9.

**Type:** additive capability + config-shape change. Targets v0.3.0-era.
**Problem:** the feed set is fixed. `VEXFeedConfig` is hardcoded struct fields
(`RHELURL`, `AlpineOSVURL`, `RockyOSVURL`, `WolfiOSVURL`). Operators can **override** each
URL and poll interval (`themis.yaml` / env) but **cannot add, remove, or disable** a feed.

**Proposed scope:**

- Refactor vendor feed config from fixed fields to a **feed registry**: built-in defaults
  plus a user **delta list** in `themis.yaml`, merged by `name` (add custom feed, override a
  default, or disable one). Example:

  ```yaml
  vexfeed:
    feeds:
      - name: my-distro-osv
        type: zip-osv          # url | zip-osv | csaf-dir
        url: https://.../all.zip
        ecosystem: mydistro
        tier: 2
        enabled: true
        poll_interval: 12h
      - name: rocky-osv         # override/disable a default by name
        enabled: false
  ```

- Each entry carries its **tier**, so the error/observability behaviour from
  `themis-feed-observability` applies automatically to custom feeds.
- Subsumes the existing "Per-feed enable/disable" follow-on (see Vendor VEX feed operations
  table above) — that item folds into this registry model.
- Builds on the `ZipOSVFeedSource` / `CSAFDirectoryFeedSource` source abstraction introduced
  in v0.2.1 (the `type` field selects the fetch model).

**Why deferred from v0.2.1:** changes the config contract (`vexfeed` shape) and is broader
than the bug-fix scope; sequence it after v0.2.1 lands the source abstractions it builds on.

---

#### Phase 2b — AI Intelligence (`themis-phase-2b`) — Planned

**Gate:** Phase 2a archived, Group 31 complete, signal feeds confirmed healthy (G1–G8 pass),
and **DEFECT D-CVSS-1 fixed** — ✅ **D-CVSS-1 is now fixed (CR-5, 2026-06-24)** and the whole
Layer-0 refactor (CR-1…CR-10) has landed, so the AI workers will be seeded against real
severity/CVSS rather than an all-`unknown`/all-`0` corpus. The remaining gate item is the
operational G1–G8 confirmation on a real deployment. **Phase 2b is effectively unblocked.**
**Releases as:** v0.4.0
**OpenSpec change:** `openspec/changes/themis-phase-2b/` (to be created)

**Hardware prerequisites (operator must verify before deploying Phase 2b):**

- RAM: 16 GB minimum (Ollama model ~4.5 GB + PostgreSQL ~4 GB + pgvector + OS)
- GPU: strongly recommended — CPU-only inference is 60–180 s per model call
  (vs 1–8 s with GPU); CPU-only deployments set `ai.worker_concurrency=1`
- Disk: NVMe SSD; model weights ~4.5 GB; grow with pgvector KB size
- CyberPal-2.0 may not be in Ollama's public registry — most deployments will
  use the automatic Qwen2.5-7B fallback (see design.md Decision 3)
- PostgreSQL must have the `pgvector` extension installed before migration 000015

**What:**

- **Ollama integration** — HTTP client for CyberPal-2.0 / Qwen2.5-7B; model health check
- **pgvector + L1c Semantic Memory** — embedding table; HNSW index; nomic-embed-text model
- **KB-first optimisation** — pgvector similarity ≥ 0.92 → apply past decision, skip model
- **7 AI skill workers** — CWE Mapper, CVE Summarizer, Exploitability Analyzer, Context
  Analyzer, VEX Recommender, Remediation Advisor, False Positive Analyzer
- **Async JobQueue wiring** — AI enrichment jobs triggered for CVSS ≥ 7.0 OR KEV OR ExploitPublic
- **RAG context assembly** — per-finding context built from L0/L1/external sources + KB
- **Risk Explanation synthesis** — headline + narrative from all worker outputs
- **AI enrichment status in API** — `enrichment_status: pending|complete` in findings response
- **Cold-start fixes** — G1 (VEX overlay re-trigger), G7 (batch throttle), G9 (enrichment_status)

**Why deferred from 2a:** AI workers are only meaningfully testable when EPSS/KEV/ExploitDB
signals are present. Building 2b on an empty signal foundation makes it impossible to
distinguish AI errors from missing data errors.

**Phase 2a hooks:**

- Layer 1 + Layer 2 provide the deterministic signals AI workers consume
- Microservice/Deployment entities provide service descriptions for Context Analyzer
- `risk_context` and the durable enrichment family key on the stable identity
  `(artifact_id, component_purl, cve_id)` after `themis-core-model` (D15), so AI enrichment
  attaches additively — Phase 2b adds the `ai_exploitability` / `ai_reachability_confidence`
  columns (they do **not** exist yet; no core-model table needs ALTER to add them)

**Database migrations:** 000015 (pgvector extension + embeddings table),
000016 (ai_summaries, ai_cwe_mappings, ai_exploitability, ai_vex_recommendations,
ai_remediation_advice, ai_fp_analysis)

---

#### Phase 2c — AI-Assisted VEX (`themis-phase-2c`) — Planned

**Gate:** Phase 2b running; KB has ≥ 50 seeded analyst decisions (threshold tunable).
**Releases as:** v0.5.0
**OpenSpec change:** `openspec/changes/themis-phase-2c/` (to be created)

**What:**

- **VEX auto-apply** — VEX Recommender confidence ≥ threshold auto-creates
  `vex_document(source=ai_generated)`; resolves OQ-5 (default 0.85)
- **FP auto-apply** — FP Analyzer confidence ≥ threshold auto-sets
  `effective_state=FALSE_POSITIVE`; resolves OQ-6 (default 0.90)
- **Four-eyes rule** — `trust_policy=strict` requires human confirmation before
  auto-apply fires; resolves OQ-10
- **FINDING_AUTO_SUPPRESSED notification** — new event type when AI suppresses a
  finding; fixes G4 (silent suppression)
- **Confidence threshold config** — `config.ai.vex_auto_apply_threshold`,
  `config.ai.fp_auto_apply_threshold` configurable per deployment
- **AI justification in VEX export** — enriches the 2a vex-export with AI-generated
  justification text and confidence scores

**Why after 2b:** Confidence thresholds (0.85, 0.90) are only meaningful when the KB
has real analyst decisions to retrieve. Tuning auto-apply against an empty KB
would result in under- or over-suppression — either missing real issues or drowning
analysts in false positives.

**Phase 2b hooks:**

- VEX Recommender + FP Analyzer workers already produce `auto_apply` bool and
  `confidence` float in their JSON output
- `vex_documents.source` enum already includes `ai_generated`
- `trust_policy` enum in domain already has `strict`, `standard`, `permissive`

---

### Architecture — deep-module deepening opportunities

> Tracked from the `/improve-codebase-architecture` review (2026-07-02). These are **deepening**
> refactors — turn a shallow, scattered concept into a **deep module** (a lot of behaviour behind a
> small **interface**, at a clean **seam**, tested through that interface). Vocabulary: module,
> interface, depth, seam, adapter, leverage, locality, deletion test. None are blocking; revisit as
> the surrounding code is touched. **This list will grow during Phase 2b** (the AI workers + KB add
> new seams — record deepening candidates here as they surface).

Ranked by real friction (correctness first, then boilerplate). IDs `AD-n` for cross-referencing.

#### AD-1 — PURL identity smeared across ~6 parsers (Strong; correctness)

**Friction:** there is no single _parsed PURL_ concept; six modules each re-parse `pkg:` strings and
they **disagree**, so a parsing fix lands in one and the others drift (this is how the `epoch=`
qualifier fix in v0.3.6 touched only `rpmInstalledVersion`).

- `internal/adapter/parser/purl.go` — `ecosystemFromPURL`, `nameVersionFromPURL`, `decodePURLSegment`
  (the only one that percent-decodes, `libstdc%2B%2B` → `libstdc++`).
- `internal/adapter/vexfeed/purl.go` — `parsePURL` (only one modelling `{Type,Namespace,Name,Version}`;
  no percent-decode, no epoch fold).
- `internal/usecase/enrichment/redhat_vex.go` — `rpmPackageName`, `rpmInstalledVersion`,
  `rpmEpochQualifier` (only place that folds the `epoch=` qualifier into the version).
- `internal/domain/version_match.go` (`StripPURLVersionQualifiers`, `VersionedPURL`),
  `internal/domain/version_engine.go` (`RPMReleaseMajor`) — pure/tested, but _which field feeds
  `RPMReleaseMajor` is decided divergently at the call sites_ (`vexfeed/correlation_source.go` uses a
  5-way fallback; `redhat_vex.go` feeds only the PURL).

**Deletion test:** concentrates — a genuine normalized-identity concept exists and is scattered.
**Deepening:** one `domain.PURL` (`ParsePURL(s) → {Ecosystem, Namespace, Name, Epoch, Version,
Release, StreamMajor, Qualifiers}`); every parser becomes one call. Mirrors the CR-1
`version_engine` unification. **Leverage:** one interface, 6 call sites. **Locality:** epoch/decode/
stream bugs concentrate.

#### AD-2 — VEX-overlay effective-state policy spread across 4 modules (Strong; correctness)

**Friction:** deciding a finding's `effective_state` (suppressed/resolved/confirmed) crosses four
seams, so a policy change ("not_affected requires a justification", "fixed must clear the stream
check") touches three at once. The libtiff false-resolution (v0.3.6) required tracing all four.

- `internal/adapter/vexfeed/matcher.go` — `matchRPM`/`matchAlpineOSV`/`alpineRangeStatus` compute a
  status into `MatchOutcome.ResolvedStatus`.
- `internal/domain/redhat_vex.go` — `VerdictForStream` (Covered/NotAffected/FixedEVR).
- `internal/usecase/enrichment/redhat_vex.go` — `buildAssertion` re-decides Fixed/Affected with its
  own version compare.
- `internal/usecase/enrichment/service.go` — `SourceRank` (precedence), `PickWinningAssertion`,
  `ResolveEffectiveState` (status → state, source-conditional).

**Leaky seam:** `MatchOutcome` carries the rich result, but `vendorAssertionMatch` discards it and
rebuilds a flattened `VEXAssertionMatch` — the matcher's answer doesn't survive its own interface.
**Deletion test:** concentrates. **Deepening:** one policy module `Resolve(finding, assertions) →
(effective_state, reason)`; the interface becomes the test surface for VEX policy.

#### AD-3 — Eight near-identical feed schedulers → one deep scheduler (Worth exploring; boilerplate)

**Friction:** `internal/infrastructure/http/{correlation_feed, cvss_backfill, epsskev, exploitdb,
redhat_vex, vexfeed, watch}_scheduler.go` are 45–52 lines and structurally byte-identical (nil-guard,
`LoggerOrNop`, `FeedHealthRecorderOrNop`, interval default, run-once-then-tick, error→`RecordFeedFailure`
/ info→`RecordFeedSuccess`). Only four things vary: service type, method name
(`RunSync`/`RunCycle`/`RunBackfill`/`Refresh`), feed-name literal, logged fields. `triage_scheduler.go`
is the lone genuine variant (no health/logging) and stays.

**Deletion test:** moves (pure boilerplate — per-feed logic already lives in the services).
**Deepening:** `StartFeedScheduler(ctx, name, interval, log, health, cycle func(ctx)(result, error))`;
each feed becomes a one-line cycle func. Highest-confidence, most mechanical win. **Locality:** fix the
ticker/health loop once; delete ~7 shallow modules; one scheduler test instead of seven.

#### AD-4 — Store finding projection: positional SELECT↔Scan contract (Worth exploring; silent-corruption risk)

**Friction:** `internal/adapter/store/catalog.go` — `scanVulnerabilitySelect` lists 15 columns that
must line up **positionally** with 15 `rows.Scan` targets in `collectScanVulnerabilities` and the
`domain.ScanVulnerability` field order (the comment "order matches … Scan" admits the compiler can't
enforce it). Adjacent same-typed pointers (`*bool` exploit/kev; `*float64` risk/epss/blast) mean a
reorder or inserted column compiles clean and silently mis-populates. (The `select`/`joins` consts are
already shared across both query methods — good; only the string-list ↔ scan-slice coupling remains.)

**Deletion test:** concentrates (mildly). **Deepening:** scan into a `findingRow` struct by column
name (`pgx.RowToStructByName`) so the column name is the contract, not argument order. **Wins:**
removes a silent-corruption seam; column set defined once, by name.

---

### Phase 3 backlog

Phase 3 scope: Rate limiting, runtime observability, cosign/sigstore SBOM verification,
CI/CD ingestion (GitHub, GitLab, Bitbucket), deployment packaging, Redis queue, Web UI,
enterprise access control (RBAC/OIDC), high-availability deployment, admin CLI.

#### Rate limiting

**What:** Per-API-key rate limiter on all ingestion endpoints. Configurable burst and
steady-state limits. Return `429 Too Many Requests` with a `Retry-After` header.

**Why deferred from Phase 2:** A single-tenant Phase 2 deployment has no rate-limiting
need. Rate limiting becomes important when multiple teams or CI pipelines share an
instance — a Phase 3 concern once CI/CD integration lands.

**Phase 1 hooks:**

- chi middleware stack in `infrastructure/http/` is the right injection point
- API key model already scopes keys to products; rate limits can be per-key or per-product

---

#### Runtime observability

**What:** Structured log level configurable at runtime (no restart needed). Export OTel
traces to a configurable OTLP endpoint (Jaeger, Honeycomb, etc.). Add trace IDs to all
HTTP error responses.

**Why deferred from Phase 2:** `go.opentelemetry.io/otel` is already in `go.mod` and span
keys are defined in `domain/tracing.go`. The OTel exporter wiring is straightforward but
adds config surface area. Deferred to Phase 3 to keep Phase 2 config minimal.

**Phase 1 hooks:**

- OTel SDK and `domain/tracing.go` span key types already present
- `infrastructure/metrics/` has the OTel setup stub ready for the exporter wiring
- Zap logger already structured; adding `level` to config YAML is a 3-line change

---

#### Real signature verification (CosignVerifier)

**What:** Replace `StubVerifier` in `adapter/trust/` with a real cosign/sigstore verifier.
Verify SBOM artifact signatures against the Rekor transparency log. Strict trust policy
enforcement gains real cryptographic teeth — unsigned or tampered SBOMs are rejected.

**Why deferred from Phase 2:** Cosign adds a significant external dependency
(`github.com/sigstore/cosign/v2` pulls in the sigstore ecosystem). Phase 2 already
introduces AI model integrations and a new risk score formula. Deferring cosign keeps Phase
2 self-contained and gives the trust gate logic another phase of real-world use before
cryptographic enforcement is turned on.

**Phase 1 hooks:**

- `SignatureVerifier` interface is defined in `internal/domain/`
- `StubVerifier` implements it and records `trust_status` correctly — no API or pipeline
  changes needed, only the implementation at the DI root changes
- Trust policies (`strict`, `standard`, `permissive`) already enforced by the gate

---

#### CI/CD integration (GitHub, GitLab, Bitbucket)

**What:** SCM webhook receivers for GitHub (`push` / `release`), GitLab (`pipeline`), and
Bitbucket Cloud/Server (`repo:push`). Each webhook extracts or receives the committed SBOM
and submits it to the same `IngestionService.IngestSBOM` use case as manual upload. A new
`scm_webhook_configs` table stores per-product SCM configuration (provider, repo, SBOM path,
branch pattern). Git ref is recorded in `ingestion_jobs` metadata.

**Why deferred from Phase 2:** Phase 2 focuses on pure signal quality (AI enrichment,
EPSS/KEV, upstream VEX). CI/CD ingestion requires its own new infrastructure (SCM webhook
config table, branch-to-version mapping, SBOM discovery strategy) that is cleaner as a
focused Phase 3 workstream once the enriched risk signals are stable and the API contract
is settled.

**Phase 1 hooks:**

- `IngestionService.IngestSBOM` is format-agnostic — all ingestion sources call the same use case
- Webhook HMAC verification (`X-Themis-Signature`) middleware in `adapter/api/` is the pattern
- `ingestion_jobs` table can record the git ref as job metadata

---

#### Docker Compose deployment

**What:** `docker-compose.yml` that starts `themis` + PostgreSQL in one command. Multi-stage
Dockerfile that produces a minimal image (~15 MB via Alpine or distroless).

**Why deferred:** Phase 1 and 2 target the binary-on-bare-metal deployment model. Docker
packaging is a packaging concern, not a functionality concern. Adding it before the feature
set is stable means the image will change frequently.

**Phase 1 hooks:**

- Config loading (`infrastructure/config/`) uses env vars — Docker-native
- Database URL, API port, and all config are already env-var driven

---

#### Redis-backed job queue

**What:** Replace `InProcessQueue` with a Redis-backed queue. Workers can run in separate
processes. Supports horizontal scaling.

**Why deferred:** In-process queue with a goroutine pool handles Phase 1 and Phase 2 load.
Redis adds operational complexity (another service to deploy, monitor, and back up) that is
not justified until multi-instance deployment is needed (Phase 3).

**Phase 1 hooks:**

- `JobQueue` interface in `internal/domain/` is the swap point
- `InProcessQueue` in `internal/infrastructure/queue/` is one implementation
- Swap requires only a new struct implementing `JobQueue` + a DI root change in `cmd/themis/main.go`

---

#### Web UI (React SPA)

**What:** Native React SPA providing: product / version / image inventory views, SBOM upload
drag-and-drop, vulnerability dashboard with filters (severity, state, component), triage
workflow (accept, dismiss, escalate), notification rule editor.

**Why deferred:** Originally Phase 2 in `proposal-initial.md`. Moved to Phase 3 so that
Phase 2 can focus on AI enrichment and threat intelligence — the signal quality that makes a
dashboard useful. A dashboard of unscored noise is not worth building.

**Phase 1 hooks:**

- REST API is the only data source the UI will need
- OpenAPI spec (`api/openapi.yaml`) can generate a typed TypeScript client
- All list endpoints are already paginated (cursor-based)

---

#### RBAC + OIDC

**What:** Replace the Phase 1 `X-API-Key` auth with OIDC (OpenID Connect) tokens.
Role-based access control with roles: `reader`, `analyst`, `admin`. Integrate with
corporate identity providers (Okta, Azure AD, Google Workspace).

**Why deferred:** Single-tenant Phase 1/2 deployments don't need OIDC. Multi-tenant or
enterprise deployments do. Adding OIDC before the feature set is stable creates auth churn.

**Phase 1 hooks:**

- Auth middleware in `adapter/api/` is a single injection point
- API key auth and OIDC token auth can coexist via a middleware chain
- Product-scoped keys already establish the authorization model foundation

---

#### High-availability deployment

**What:** Kubernetes Helm chart. Horizontal pod autoscaling on ingestion workers.
Leader election for scheduled watch/EPSS jobs (only one pod runs the scheduler at a time).
Health endpoints already exist (`/health`, `/ready`).

**Why deferred:** Requires Redis queue (Phase 3) and Docker packaging (Phase 3). Phase 1/2
are single-instance deployments.

**Phase 1 hooks:**

- `/health` and `/ready` HTTP endpoints are already implemented
- All config is env-var driven — K8s ConfigMap/Secret compatible

---

#### Enhanced `themis-cli`

**What:** Expand the admin CLI (`infrastructure/cli/`) beyond `create-key` / `revoke-key`
to include: `list-products`, `trigger-rescan`, `export-vex`, `purge-stale-signals`. Package
as a standalone binary (`themis-cli`) distributed alongside the server.

**Why deferred:** Phase 1 admin CLI exists for key management only. Richer CLI operations
depend on Phase 2 features (EPSS, AI enrichment, VEX export) being available.

**Phase 1 hooks:**

- `infrastructure/cli/` package exists with the cobra/urfave command structure already in place
- DI root can expose the same use-case interfaces to CLI commands as to HTTP handlers

---

### Items from `proposal-initial.md` not yet assigned

These items appear in `proposal-initial.md` but were not included in Phase 1–3 planning.
They are captured here as unscheduled proposals.

| Item | Original location | Notes |
| ---- | ----------------- | ----- |
| Dependency graph visualisation | proposal ADR §7 | Requires UI (Phase 3 minimum) |
| Scan comparison (two `scan_reports` for same artifact) | proposal ADR §8 | Becomes `GET /api/v1/artifacts/{id}/scan-reports/{a}/diff?compare_to={b}` once `themis-core-model` lands; natural with the `scan_reports` table — no schema change required |
| Policy-as-code (OPA integration) | proposal ADR §9 | Replaces or extends trust policies in Phase 3+ |
| Notification webhook outbound (POST to 3rd party) | proposal feature | Currently SMTP + Teams only |
| CSV/Excel vulnerability export | proposal feature | Low priority; VEX export (Phase 2) covers the main case |
| CVE comment / annotation by analyst | proposal feature | Triage note field exists; no dedicated annotation endpoint |
