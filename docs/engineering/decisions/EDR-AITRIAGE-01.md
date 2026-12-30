# EDR-AITRIAGE-01 — AI first look at a Finding that breached its SLA

Status: **ACCEPTED — 2026-12-30 (owner: "all agreed"; steps T1-T3 built the same day on the owner's word, "finish all the tasks together, we will test at the end"; T4 is the one VM check)**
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

## Realization notes

### T1 — the Governance worker (2026-12-30)

Built as decided, with these points fixed in code:

- **The worker** is `app.AITriageService` (`RunOnce`, `RunEvery` on a fixed 15 minutes). It asks
  through `FindingService.RecommendPositionExcept`, which is `RecommendPosition` with a list of
  stances the caller may not take, so the breach road and a person's click are one code path (D4).
- **Storage** is Governance migration 38, one table `ai_triage_outcomes` keyed by
  (Finding, period start). The SLA sweep and the breach log are untouched.
- **D10, the stored origin.** A `proposed` outcome row names the proposal the worker asked for.
  That row is the origin record; the proposal itself gets no new field, so the Finding aggregate
  and its events are unchanged. T2 reads it to draw the badge.
- **D5, what is recorded as skipped.** Only the two cases that can happen to an undecided
  Finding still in the queue: `system_proposal_open` and `ai_proposal_exists`. A Finding that has
  a Position or left the queue is simply never a candidate and gets no row. A skip is recorded
  once per period: if a person later rejects the vendor or rule proposal, the worker does not
  come back by itself, and the person can still ask the AI with one click.
- **D6, outages.** `unreachable` and `provider_error` leave the Finding alone for 6 hours (held in
  memory, so a restart simply tries again) and end the pass after three in a row. `disabled`,
  `budget_exhausted`, `unauthorized` and `unknown_capability` end the pass at once. None records
  an outcome. Every other reason is a recorded `no_answer`.
- **D7, the limit** counts `proposed` and `no_answer` rows of the last rolling 24 hours, read
  from the table on every pass, so a restart neither loses nor doubles it. A skip is not an ask.
- **D2, the period.** Only the Finding's newest breached period is looked at, and the bucket is
  the owner-set one when present, else the frozen one, as the SLA clock reads it.
- **Read:** `GET /ai-triage?since=&limit=` (read scope) gives the switch, the limit and its use,
  the waiting count and the outcomes. It answers with the worker off.
- **Settings:** `THEMIS_GOVERNANCE_AI_TRIAGE_ENABLED` (off by default) and
  `THEMIS_GOVERNANCE_AI_TRIAGE_DAILY_LIMIT` (default 50). The node warns at startup when the
  switch is on while the AI seam or the breach sweep is off.
- **Named tests:** A1 is held by the existing `TestSLAService_BreachWritesOnlyTheBreachLogS1`
  and the S1 half of `TestSLAStore`, plus the A1 line of `TestAITriageStore` (recording breaches
  writes no outcome). `TestAITriageProposalIsNeverAutoAcceptedA2`,
  `TestAITriageOneTryPerPeriodAcrossRestartsA3`,
  `TestAITriageOutageRecordsNothingAndDoesNotBlockA4`, `TestAITriageRefusesAcceptedRiskA5`,
  `TestAITriageOffDoesNothingA6`. Migration down and up: `TestMigration_AITriage`.
- **Not in T1:** no GUI mark (T2), no mail (T3), and the VM check (T4) is listed in
  `phase3-pending-tests` section 3h.

## Open

- **AT-1** — the 1,339 waiting system proposals are outside this record. The existing
  `vex-accept-applicable.sh` and `range-accept-provable.sh` let a named person sign what
  qualifies; how many qualify is not measured yet.
- **AT-2** — a real confidence signal (structured field, calibration) is backlog R2. Until it
  exists no level above D1 should be considered.
- **AT-3** — whether a second ask is useful when the card changes after the first one (new fix,
  new vendor statement). Not built; one try per period stands.

### T2 — the mark in the GUI (2026-12-30)

- **Release list.** A posture row carries `ai_triage` (`outcome`, `reason`, `proposal_id`,
  `recorded_at`): the newest outcome the worker recorded for the Finding. The list draws
  "AI triaged" for `proposed` and "AI: no answer" for `no_answer`; a skip draws nothing, because
  the vendor or rule proposal that caused it is already shown. The filter "AI triaged (n)" keeps
  the `proposed` rows. The read is best-effort: when it fails the list comes without marks.
- **Decision page.** A proposal the worker asked for carries `origin: sla_breach` on
  `GET /findings/{id}` and on the Finding inside `GET /findings/{id}/assessment`. The page says
  "after SLA breach" beside it and adds one line that Themis asked by itself and that a person
  still decides. The origin is read from the outcome table (D10); the proposal has no new field.
- **Reason list.** `stance_not_allowed` (A5) has its sentence in both GUIs.
- **Not built:** a mark in the estate-wide CVE list. That list has one row per CVE, not per
  Finding, so one badge would speak for several releases at once.

### T3 — the daily mail to operations (2026-12-30)

- **Who.** The operations audience only (`THEMIS_COMMUNICATION_DEADLETTER_AUDIENCE`, default
  `operations`), the same readers as a failed delivery. No mail per Finding.
- **What.** One mail a day: AI proposals stored, asked with no usable answer, not asked because
  a proposal already waits, how many still wait, the limit, and a line when the worker is off
  now. It names no Finding and says the AI only proposes.
- **When.** `THEMIS_COMMUNICATION_AI_TRIAGE_MAIL_AT` (HH:MM, default 08:00, `off` = no mail) in
  `THEMIS_COMMUNICATION_AI_TRIAGE_MAIL_TZ` (default UTC). The window is the 24 hours before the
  mail time. A day with no ask and no skip sends no mail, so with the Governance switch off
  nothing is ever sent.
- **How.** Communication reads Governance's `GET /ai-triage?since=` (read scope) through its
  existing client. The mail is keyed on the day, so a restart or a second node cannot send it
  twice. A failed read is tried again after an hour and logged once per try.
- **Honest limits.** The counts are "since the window start", read a few minutes after the mail
  time, so an outcome recorded in those minutes is counted today and again tomorrow. The mail
  has no link: the GUI has no estate-wide list of AI-triaged Findings yet (per release only).

