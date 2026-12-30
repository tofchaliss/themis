# EDR-AITRIAGE-01 — AI first look at a Finding that breached its SLA

Status: **PROPOSED — 2026-12-30 (design agreed with the owner in discussion; no code until the owner's go)**
Date: 2026-12-30
Author: the design discussion of 2026-12-29/30 (thread "Design AI auto-triage after SLA breach")

## Purpose

Engineering Decision Record for **what Themis does, by itself, when a Critical or High Finding
passes its SLA due date and nobody has decided it**. The owner's ask: such a Finding should be
triaged automatically, and it must be plain to everyone that the triage came from the AI.

The answer chosen is the smallest one that helps: **at breach, Themis asks the AI once and stores
its answer as an AI proposal on the Finding. A person still decides.** The reviewer opens a
breached Finding and the first look is already there.

## What Themis does today (code at main, 2026-12-30)

1. **A breach is a reading.** `SLAService.SweepBreaches` runs on `THEMIS_REVIEW_BY_INTERVAL`,
   writes one `sla_breaches` row per (Finding, period) and one outbox note
   `governance.sla_breached.v1`. Only Communication consumes the event (mail, Teams, webhook).
2. **EDR-REMEDIATION-01 S1** holds that the breach path changes no governance state: no
   Position, no stage, no proposal. Named tests enforce it.
3. **The AI runs only when a person asks** (`POST /findings/{id}/recommend`, the "Ask the AI"
   button). The result is a Governance proposal with actor `{ai, recommend_position@v1}` on
   **Inferred** evidence.
4. **EDR-TRUST-01 T4** (`ConstitutionallyAutoAcceptable`) bars a proposal on Inferred evidence
   from automatic acceptance under any policy. There is no configuration surface.
5. **AI confidence is prose** inside the rationale, and the model's own number is not calibrated
   (it answers 0.95 almost always; backlog R2, AI-ANSWER-3).

## Measured on the beta estate (2026-12-30, read-only)

| Bucket | Breached and undecided | Already hold an AI proposal | Hold an open vendor or rule proposal |
| --- | --- | --- | --- |
| critical | 520 | 5 | 389 |
| high | 1,101 | 1 | 950 |

New breach records per day over 14 days (all buckets): mostly 5 to 78, one day of 645.

Reading: of 1,621 breached undecided Findings, 1,339 already carry a waiting proposal that rests
on stronger evidence than the AI's. About 280 have nothing. That is the population this record
serves.

## Decisions

**D1 — Level: the AI proposes, a person decides (owner, 2026-12-30).** The AI's answer at breach
is an ordinary AI proposal. It is never accepted by a policy, never becomes a Position by itself.
S1 and T4 stand unchanged. Considered and not adopted: an AI answer that takes effect at once with
a review date (for all Findings, or for a narrow class). Both need S1 and T4 rewritten, and the
confidence number that would have to gate them is not trustworthy yet.

**D2 — Scope: Critical and High only (owner).** The bucket is the one the SLA clock reads (the
owner-set bucket when present, else the frozen one). Medium and Low are never auto-asked.

**D3 — Trigger: the breach, not the warning (owner).** Only a recorded breach starts an ask.
`due_soon` does not.

**D4 — A separate worker, not the sweep.** A Governance worker reads breach records that have no
triage outcome yet and performs the ask. The sweep itself keeps writing the breach log and the
outbox only, so S1's named tests hold as written. The worker calls the same use case a person's
click calls (`RecommendPosition`), so grounding, Business Verification and the rationale caveat
apply unchanged. No new capability, no new prompt.

**D5 — Skip a Finding that already holds an open system proposal (owner).** A vendor statement or
a version-range rule has already said something on stronger evidence; an AI opinion beside it adds
reading, not knowledge. The worker also skips a Finding that: has a Position, has left the queue
(resolved, archived, withdrawn, machine-cleared), or already holds an AI proposal raised in the
current SLA period.

**D6 — One try per Finding per SLA period.** Every outcome is recorded once: `proposed`,
`skipped` (with the D5 reason) or `no_answer` (with the Gateway's reason: `insufficient`,
`no_subject`, `provider_error`, …). An outage (`unreachable`, `provider_error`, `budget_exhausted`,
`disabled`) is **not** an outcome: the Finding stays in the queue for the next run.

**D7 — Order and limit (owner: 50 a day).** Critical before High, then the oldest breach first.
At most `THEMIS_GOVERNANCE_AI_TRIAGE_DAILY_LIMIT` asks per day (default 50), one at a time. A
large day waits in the queue. The Gateway's own token budget still applies on top.

**D8 — The AI may not propose `accepted_risk` on this path.** An accepted risk needs a named
owner (EDR-REMEDIATION-01 Q3) and is the one stance that hides a Finding from the queue on
judgement alone. Such an answer is recorded as `no_answer` with reason `stance_not_allowed`.

**D9 — The clock and the breach are untouched.** An AI proposal is not a Position, so the SLA
clock keeps running, the breach row stays, and metrics count the Finding as breached until a
person decides. Automatic triage can never make a breach disappear.

**D10 — Marked as AI everywhere.**
- *Record:* the proposal keeps actor `ai` and gains a stored origin `sla_breach` (who asked: a
  person or the breach worker), with model, prompt version and time already in the invocation log.
- *GUI:* an "AI triaged" badge on the Finding row, a filter for it, and the proposal card says
  "asked automatically after SLA breach". A decision a person later takes on it shows the person
  as the decider, as today.
- *Mail:* one summary per day to the **operations** audience only (owner): how many were asked,
  proposed, skipped and left without an answer, with a link to the filtered list. No per-Finding
  mail, and nothing new on the breach mail other audiences already get.

**D11 — Off by default, one switch.** `THEMIS_GOVERNANCE_AI_TRIAGE_ENABLED=1` turns the worker
on. Off, or with the AI not wired, nothing happens and nothing is recorded.

## Safeguards (each gets a named test)

- **A1** — the breach sweep still writes only the breach log and the outbox (S1 unchanged).
- **A2** — a proposal raised by the worker is never auto-accepted (T4 unchanged) and establishes
  no Position.
- **A3** — a Finding is asked at most once per SLA period, also across restarts.
- **A4** — an outage records no outcome and never blocks the worker's next Finding.
- **A5** — `accepted_risk` from this path is refused (D8).
- **A6** — with the switch off, the worker performs no read of the AI and no write.

## Order of work, once the owner says go

1. **T1 — Governance:** migration (triage outcome per Finding and period; proposal origin), the
   worker, the switch and the limit, `GET` read of outcomes. Tests A1–A6.
2. **T2 — GUI:** badge, filter, proposal card line.
3. **T3 — Communication:** the daily operations summary.
4. **T4 — VM check:** switch on, watch one day, compare counts with the table above.

Each step is its own PR. T1 changes the Governance API and data model and adds a worker, so it
needs the owner's go on its own.

## Open

- **AT-1** — the 1,339 waiting system proposals are outside this record. The existing
  `vex-accept-applicable.sh` and `range-accept-provable.sh` let a named person sign what
  qualifies; how many qualify is not measured yet.
- **AT-2** — a real confidence signal (structured field, calibration) is backlog R2. Until it
  exists no level above D1 should be considered.
- **AT-3** — whether a second ask is useful when the card changes after the first one (new fix,
  new vendor statement). Not built; one try per period stands.
