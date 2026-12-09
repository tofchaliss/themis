# Tasks — phase3-psirt-intelligence

No `specs/` deltas — archive with `openspec archive phase3-psirt-intelligence --skip-specs -y`.
Every step waits for the owner's go and lands as its own PR, with its VM check.

**Acceptance of the conditional design baseline authorises none of this.** The owner accepted
EDR-PSIRT-02 **revision 16** as the accepted conditional design baseline (O11, 2026-12-02): I1,
I3, I4, I5 and I9 each add tables or change a domain model and an API, so each is asked again —
why, alternatives, impact, files —
before it is built (CLAUDE.md "must ask"), and **F1–F4 are gates on the steps named below**, not
advice. The order of the sequence is not what makes an approval unnecessary: agreement at I0 is
agreement about shape, never about a table.

**Owner, 2026-12-04: I3 to I9 are taken up in one go.** No step waits for a separate go. The
paragraph above is unchanged by it: the ask before I3, I4, I5 and I9 is still made, F1–F4 are
still gates, and each step is still its own PR with its VM check. **The open choices O3, O7
(all six dimensions), O8, O9 and O10 were answered the same day, each as proposed** (EDR section
5); a task below that says a choice "is asked" is answered by that, and is ticked with its step.

## Group 0 — I0 the record, and the condition on it

- [x] 0.1 EDR-PSIRT-02 is the record this change is built from: section 4 (D1–D15) is the
  contract, section 5 the owner choices, section 6 the sequence. Backlog `PSIRT-INTEL-1`, and
  `PSIRT-WINDOW-1` is the reported fault I1 closes.
- [x] 0.2 **The accepted conditional design baseline is revision 16**, and the owner's acceptance
  of it is recorded, not assumed: O11, answered 2026-12-02 — "I accept revision 16 as the
  conditional design baseline". It authorises no implementation, approves no domain model, and
  answers none of O1–O10.
- [x] 0.2a **Revisions 17 and 18 are corrections inside that accepted conditional design
  baseline, not a new one.** 17 made the fence advance a compare-and-advance under the row lock;
  18 specified the pinned administrative lowering. Both land **within F4's existing gate**, add no
  owner choice, replace no accepted part of revision 16, and **authorise nothing on their own** —
  the current text of the record is read as the contract, and the decision of record is still
  revision 16's acceptance. The same holds for the further F4 correction that task 4.0 makes a
  prerequisite to I4.
- [x] 0.3 The **F1–F4** gates are identified with the step each is settled at: F1 (the
  Case-lifecycle event contract), F2 (the workstream `disposition_code` vocabulary) and F3 (the
  completion audit for an incomplete report exposure) at **I9**'s domain-model approval; F4 (the
  write set, the locks, the fence and the input-writer contract) at **I4**, and at **I8** for the
  notification side.
- [x] 0.4 **O1–O10 stay open**, each confirmed, changed or refused at its step — I1: O1, O2, O4,
  O5, O6 · I4: O3, O8 · I6: O9 · I8: O7 · I9: O10 and O1 again for correlation-referenced
  records. A proposal in the record is what an implementation assumes if nothing is said, and
  never a decision.

## Group 1 — I1 the source records, the world index and the ingest worker (**owner approval required** — new tables + API)

> **Built 2026-12-03** on the owner's go ("go for all 5": I1 with O1, O2, O4, O5 and O6 as
> proposed). 1.1 to 1.12 are done; what was built and every reading made while building it are in
> EDR-PSIRT-02 section 7. **1.13, the VM check, passed 2026-12-03** (section 7.6). Two notes on the boxes below: 1.7's
> answer is that the NVD modified-since watch no longer runs, so there was no walk to share; and
> 1.10's "triggers no source call" is true of the world list — the CVE.org gap lookup on the read
> stays until I2, as section 6 of the record gives that to I2.

- [x] 1.1 Ask the owner for I1 with its why, alternatives, impact and files. Nothing below starts
  before the go.
- [x] 1.2 Domain + app: the **slim source record** of D2 — the source, the source's own id and the
  CVE id it names when it names one; `published` and `modified` as the source states them;
  `first_seen_at` / `last_seen_at`; the source status (a rejected or withdrawn record keeps its
  row and says so); a short summary; **that source's own score**, never merged with another's;
  the CWE ids; the affected vendor, product and package names; the enrichment state. No
  Proposals, no reconciliation, no ranges, no lifecycle — a source record is not a card and
  nothing in Governance reads it.
- [x] 1.3 The statement **version** is the SHA-256 digest of the class-1 source-stated content and
  of nothing else (D3.3): observation metadata excluded, canonical serialization (keys and
  list values sorted bytewise, absent fields omitted, no insignificant whitespace), timestamps
  normalized in **zone and never in precision** (RFC 3339 in, nanosecond ceiling, finer or
  unparseable kept verbatim and digested as given, a leap second kept as written). Pinned by a
  canonicalization test over stored fixtures **from the first row**, with the vectors D3.3 names:
  several fractional precisions, trailing-zero variants of one instant, and two offsets naming
  one instant.
- [x] 1.4 Current vs history (D3.3): append-only history; **one current row** per
  `(source, source_id)` as a partial unique index where `superseded_at IS NULL` — the shape of
  `idx_finding_owner_severities_current`
  (`internal/governance/adapters/store/migrations/000027_owner_severity.up.sql`). Current is the
  newest statement by `modified`, else `published`, else its own `first_seen_at`, first present
  decides and `first_seen_at` breaks the tie; an older `modified` is stored as history and does
  not become current; an absent `modified` never displaces a current row that has one. Digest
  equal to the current row ⇒ `last_seen_at` moves and nothing else; different ⇒ a new statement,
  the old row superseded, the index line rebuilt; a digest matching an older history row is a
  revert and is a new statement.
- [x] 1.5 Store + migrations under `internal/knowledge/adapters/store/migrations/` (up and down,
  reversible): the source records and their history, the **world-index line** keyed by the CVE id
  over the records that name it (a listing, never a join — D2), the per-source checkpoint, and
  per-source health. Integration test on embedded Postgres.
- [x] 1.6 The worker (D3.1–D3.5): NVD by **one-day slices**, paging until the source says the
  slice is done, **no page budget that drops rows**; the checkpoint moves only after a slice is
  stored and a failed slice is retried with backoff, never skipped; writes idempotent on
  `(source, source id)` + digest and never touching another source's record; the publish-date and
  modified-date walks; backfill on first start and a daily reconcile of the last few days.
- [x] 1.7 Check here whether the existing NVD modified-since watch can feed the index from the
  pages it already fetches (D3.4). If it can, **one** NVD walk and not two.
- [x] 1.8 Per-source **health is stated** (D3.6): own checkpoint, own status, own "covered up to";
  every read says when a source is behind and names it; "not covered" is never shown as "no
  match". **Absence from a feed is not withdrawal**: only an explicit source status or a defined
  source-specific reconciliation rule may change a record's status, a missing record keeps its
  statement and simply stops advancing `last_seen_at`, and a gap moves source *health* only.
- [x] 1.9 Opt-in like every outbound feed: `THEMIS_PSIRT_INGEST_ENABLED`, off by default; without
  it the PSIRT view says it is not fed. `THEMIS_PSIRT_BACKFILL_DAYS` (30, O2),
  `THEMIS_PSIRT_RECONCILE_LOOKBACK_DAYS` (3) and `THEMIS_PSIRT_POLL_INTERVAL` (12h) read in
  `cmd/knowledge/main.go` as the other feeds are, each documented inline in
  `deploy/node.env.example` (CONVENTIONS.md R2).
- [x] 1.10 `GET /psirt/alerts` reads the **index** and triggers no source call: new fields
  spec-first in `api/knowledge.openapi.yaml`, handlers via `make generate-api-knowledge`, served
  from `internal/knowledge/adapters/http/psirt.go`; the live walk's page budget leaves
  `internal/knowledge/app/psirt.go`.
- [x] 1.11 **O1, O2, O4, O5 and O6 asked and the answers recorded** — index-row retention (and
  what may never be pruned), the 30-day backfill, an NVD API key, the retention of change history
  and audit evidence, and whether a historical backfill beyond the first 30 days happens as a
  separate operator-started run.
- [x] 1.12 Any new package registered in `scripts/check-coverage.sh` at its tier; `make check` and
  `make vet-tags` green.
- [x] 1.13 VM check: the 11-day-old High CVE of §1 is in the index, **no row lost to a read
  limit**, per-source "covered up to" stated, and the worker's checkpoint survives a restart.
  Closes `PSIRT-WINDOW-1`. Result recorded in the EDR as "Step I1 as built".

## Group 2 — I2 the CVE.org enrichment queue

Built 2026-12-03 on the owner's go (EDR-PSIRT-02 section 8). The queue is columns on the statement
row (migration 000016), not a new table; `lookups_skipped` left the API and `enrichment` joined
it. 2.5, the VM check, passed 2026-12-03 (EDR-PSIRT-02 section 8.6).

- [x] 2.1 The queue replaces the page-view lookup (D3.7): rows with no score or no names wait in
  it, paced to the source's limit, retried on error, and **the queue length is visible**. The cap
  of 200 per read and the 20-second budget go away — `PSIRTMaxCVEOrgLookups` and
  `PSIRTLookupBudget` in `internal/knowledge/app/psirt.go`. `THEMIS_PSIRT_ENRICH_LIMIT` bounds a
  pass, documented in `deploy/node.env.example`.
- [x] 2.2 The order is **total**, as D3.7 states it top to bottom: scored rows before unscored;
  then the score the index already selected as this row's original **with its source named**,
  descending, never a fresh maximum across sources; then `published` descending; then `modified`
  descending; then the CVE id ascending. So two workers and two reads agree, a re-run is
  reproducible, and the unscored bucket is ordered newest-published first instead of falling off
  the end as it does today in `fillFromCVEOrg`. Known-exploited is **not** in this key.
- [x] 2.3 Section 6 records no separate owner approval for I2; it waits for the owner's go like
  every step, and CLAUDE.md's "must ask" still governs the queue's table and any API field.
- [x] 2.4 `make check` and `make vet-tags` green.
- [x] 2.5 VM check: no lookup happens on a page view, skipped lookups are gone, and the queue
  drains at the source's pace with its length visible. Result recorded in the EDR as "Step I2 as
  built".

## Group 3 — I3 the alias list, stored candidates and the ladder (**owner approval required** — new tables + API)

- [x] 3.1 Ask the owner for I3 with its why, alternatives, impact and files. (Asked and answered
  "ok" 2026-12-04.)
- [x] 3.2 The **alias list** (D6): a source's name (vendor and product, or package) against our
  component identity, with a state `proposed` · `confirmed` · `rejected`; `confirmed` raises every
  present and later match of that pair to rung 3; `rejected` removes the pair from the name rung
  for good; who, when and why recorded, with a history. The list is about names, not about one
  CVE, so it is reused across releases and products.
- [x] 3.3 Alias **writes are admin-only**: `RequireScope(ScopeAdmin)` from
  `internal/platform/auth/middleware.go`.
- [x] 3.4 **A component alias is not an issue correlation** (D6, D12): two records, two approvals,
  two histories, and confirming one never does the other. Nothing here joins source records into
  a Security Issue — that is I9.
- [x] 3.5 Stored **candidates** and the **ladder** of D4: rung 1 the engine match, rung 2 package
  identity, rung 3 a person-confirmed alias, rung 4 normalized name only. A lower rung never
  becomes a higher one by itself; rungs 2–4 say "may be present" and never "affected"; the ladder
  never compares version strings — the comparison is the engine's
  (`value.SelectRanges`, `internal/kernel/value/versionrange.go`). Fuzzy and AI matching are not
  in this design.
- [x] 3.6 **No match is not proof of absence**: a release with no SBOM, or an inventory that could
  not be read, reads "not checked" and never "not affected".
- [x] 3.7 Store migrations (up and down) + integration test; coverage registration; `make check`
  and `make vet-tags` green.
- [x] 3.8 VM check: every row says which rung it is and what it matched on, a confirmed alias
  raises the existing matches of that pair, and a rejected one stops coming back. Result recorded
  in the EDR as "Step I3 as built". (Passed 2026-12-04, EDR section 9.6.)

## Group 4 — I4 candidate → card → engine (**owner approval required** — a domain-model change; **gate F4**; the record correction of 4.0–4.0b is a prerequisite)

- [x] 4.0 **Prerequisite, and nothing in this group starts before it: correct the record.**
  *(Done 2026-12-04 as **revision 19** of EDR-PSIRT-02: D9's lock-order rule, commit-time fencing,
  the lowering, and the regression table. The text below is kept as the statement of what had to
  be corrected.)* From
  the owner's reviews of this change (2026-12-03, P1, and the round before it), D9's concurrency
  text asserts outcomes its own locking protocol forbids: an in-flight assessment is said to
  discard when an administrative lowering, an input-stamp advance or a fence advance *wants* the
  row — but a transaction that is **waiting** for a lock cannot change a row the assessment is
  already holding `FOR SHARE`, so that assessment revalidates successfully and **commits**. Update
  **D9's locking description and its concurrency test table** so the record says what 4.7 and 4.11
  say, as a revision of EDR-PSIRT-02. **This change does not perform that update** — it is a
  prerequisite to I4, and F4's gate is precisely the incorporation of the clarification into the
  implementation contract, so the record and the test have to agree before the step is approved.
  Like revisions 17 and 18, the correction is to a *contract inside F4*: it approves nothing,
  authorises nothing and answers no open choice.
- [x] 4.0a **What the corrected record must state, once, for all three races.** *(Done in
  revision 19: D9, "Which transaction decides a contested row".)* The rule is one
  rule and it is about lock order, not about which actor is more important:
  **whichever transaction takes the contested row first decides the outcome, and a waiting
  transaction is invisible to the one holding the lock.** It applies identically to (i) an
  **input writer** advancing a card version or `inventory_version`, (ii) a **fence advance** by a
  newer generation at startup, and (iii) an **administrative lowering**. Two consequences the
  record must state in each case: an assessment that held the lock **commits, and its commit is
  not retroactively stale** — the input or generation change applies from its own commit onward
  and triggers the next assessment; an assessment that takes the lock **after** the change reads
  it, fails revalidation and **discards**. The previous round corrected only (iii); correcting one
  race does not complete the clarification.
- [x] 4.0b *(Done in revision 19: D9's isolation and failure paths, the bounds table, the pinned
  startup order, and scenario S9.)* **The corrected record also states what the outcomes above
  silently depend on** —
  each of these belongs in D9's implementation contract rather than in a driver default, a word
  like "bounded", or an implementer's reading:
  - the **isolation level** and what every failure path does (PSIRT-R7) — 4.7a;
  - the **two bounds as named parameters with defaults**, including the input writer's own wait
    policy (PSIRT-R11) — 4.7b;
  - the **order in which startup evaluates a pinned fence**, pin first (PSIRT-R10) — 4.9;
  - that the regression **asserts the isolation level at runtime** rather than asserting that it
    is documented (PSIRT-R12) — scenario S9 of 4.11.
- [x] 4.1 Ask the owner for I4 with its why, alternatives, impact and files, including that **O8
  is a domain-model change**. *(Shown 2026-12-04, on the owner's go of that day for I4 to I7.
  I4 lands as two PRs: part 1 is 4.5 to 4.13a — EDR section 10 — and part 2 is 4.2 to 4.4.
  The VM check of part 1 passed 2026-12-04, EDR section 10.6; 4.15 is the VM check of part 2.)*
- [x] 4.2 Candidates become cards (D5.1–D5.2): the stored candidate carries the CVE, the release,
  the component, the rung, what matched on what, the evidence and `first_associated_at` — which is
  **not** `published`, because a CVE from last month can become ours today. For a candidate,
  Knowledge **gathers** the CVE through the existing on-demand gather, the same sources and fold
  path as the sweeps (inside EDR-KNOWLEDGE-01 D5: the card is created because a component we hold
  named it). **Gathering says nothing about applicability** — it only puts the card where the
  engine can judge it.
  *(Done in part 2, EDR section 11: the fetch runs through the existing gather, for a match on
  rung 2 or 3 by itself and for rung 4 after a person's "Check" (`POST /psirt/checks`, admin
  only); what was asked of the sources is on record per CVE in `psirt_card_gathers`, with a wait
  before a CVE no source has is asked again; bounded by `THEMIS_PSIRT_GATHER_LIMIT`.)*
- [x] 4.3 The releases carrying the component are correlated against the new card and **the engine
  gives the version verdict** (D5.3): affected ⇒ a Finding in Governance as for any CVE; not
  affected by the stated range ⇒ the evidence and the association kept in the history, no active
  Finding, not in the queue; **cannot tell ⇒ an open Finding labelled "cannot tell"**, undecided,
  with priority and a deadline like any open Finding, never shown or counted as affected
  (`internal/knowledge/domain/verdict.go`; EDR-KNOWLEDGE-01 D13–D14, EDR-CORRELATION-01 D3).
  *(Done in part 2, EDR section 11: affected and cannot tell are recorded as an occurrence under
  the assessment contract and open the Finding over `knowledge.component_matched`; not affected
  is kept on the association with its code and stamps and opens nothing. **The label "cannot
  tell" on the Finding itself is I5's**, which mirrors the reason code into Governance; the
  PSIRT alert states it now.)*
- [x] 4.4 **A new SBOM re-opens the question** (D5.4): when a release's correlation completes its
  inventory is checked against the index, so an old CVE that only now meets a component becomes a
  candidate with today's association date — the "newly associated" the Overview filters on.
  *(Done in part 2, EDR section 11: the inbox wakes the matching loop after an applied envelope
  committed, and the loop runs one matching pass and one judging pass.)*
- [x] 4.5 **F4, the write set.** All six commit in one Knowledge transaction or none does: the
  occurrence verdict (`verdict_state`, `verdict_grade`, `verdict_reason`); the staleness stamps it
  was judged against (`verdict_card_version`, `verdict_generation`); the newly minted
  `assessment_generation`; the `assessment_input_digest` it was minted for; the state-entry row
  `(association_id, verdict:<status>@<generation>)`; and the outbox notes
  `knowledge.component_verdict_changed` and `knowledge.psirt_associated`. The generation is
  **minted, never derived from content** — a digest is an identity, never a currency — and an
  unchanged recalculation mints nothing, writes nothing and announces nothing. *(Part 1: four
  of the six. The state-entry row and the `knowledge.psirt_associated` note join this same
  transaction at I8, task 8.5 — EDR section 10.4.)*
- [x] 4.6 **F4, the stamps.** The card's optimistic `version` (`000001_knowledge`), the occurrence's
  `verdict_generation` (`000009_match_verdict_generation`) and the one new stamp, a per-release
  **`inventory_version`** — the ordinal of the SBOM Knowledge judges from, not the newest bytes
  Evidence holds. Evidence being ahead is **lag, not inconsistency**.
- [x] 4.7 **F4, the commit protocol** (D9, in order): capture the three stamps and the component
  identity and the SBOM id they were read from; **compute the verdict outside any transaction**
  (the EDR-EVENTBUS-01 D5 phase separation — a write transaction held across the reads pins the
  cluster's `pg_snapshot_xmin` and stalls every bus reader); open the transaction and take the
  occurrence row `FOR UPDATE`; take **shared** locks on card → inventory-version → fence in that
  fixed order, with a bounded wait that **discards rather than commits**; revalidate currency
  under those locks; only then compare the input digest for materiality; then commit the write
  set. An input writer takes **only** its own row, exclusively, and never reaches for an
  occurrence — so there is no cycle and no deadlock. **Revalidation can only fail against a change
  that committed *before* this transaction took its shared locks** (4.0a): once the locks are held
  the snapshot cannot move, so a writer that is merely waiting does not make a held snapshot
  stale, and the assessment commits.
- [x] 4.7a **F4, the isolation level and the failure paths — stated, not inherited** (PSIRT-R7).
  The assessment transaction and every input-writer transaction run at **`READ COMMITTED`**, and
  the contract says so instead of leaving it to the driver: no `pgx.TxOptions` or `IsoLevel`
  appears anywhere under `internal/`, so every store in this repository already runs at the
  PostgreSQL default, and D9's own analysis is written against that level ("under `READ COMMITTED`
  nothing stands between the two … the guarantee has to be taken, not inferred from an isolation
  level"). **The level is load-bearing even though the locks do the work:** at `READ COMMITTED` a
  locking read that waited on a concurrent update proceeds against the **newly committed row
  version**, which is exactly what lets cases 2b, 5b and 6e-ii *read the new value and discard*.
  At `REPEATABLE READ` the same wait raises a **serialization failure (`40001`)** instead, so the
  designed discard-and-recompute path would become an error path and would never be exercised.
  The failure paths, each defined and each ending the same way:
  - **the bounded wait** is enforced explicitly — a `SET LOCAL lock_timeout` on the transaction
    that takes the locks (the repository's one precedent deliberately sets none, where waiting
    *was* the designed outcome:
    `internal/registry/adapters/store/uniqueness_migration_integration_test.go`) — and a timeout
    (`55P03`) **discards**: nothing committed, retried under the bounded count below;
  - **a deadlock (`40P01`) must be impossible** by the fixed lock order of 4.7 plus the rule that
    an input writer never takes an occurrence row; if one is ever observed it is a defect, is
    logged with the order observed, and is still **never** a commit;
  - **a serialization failure (`40001`) cannot arise** for this protocol at `READ COMMITTED`; if
    the level is ever changed the regression must **fail** rather than the behaviour quietly
    changing, which is what pins the level in practice;
  - every failure path ends identically: **nothing committed, no generation minted, no state entry
    and no outbox note** — the write set is all-or-nothing (4.5), so there is no partial outcome
    to reason about.
- [x] 4.7b **F4, the two bounds, as named parameters with defaults** (PSIRT-R11) — "bounded" is
  not a value, and an undefined bound is an implementer's choice made silently. Named in the
  convention the other knobs use, documented inline in `deploy/node.env.example` (CONVENTIONS.md
  R2), and **agreed with the owner at I4 before implementation**, like O3 and O8:

  | Parameter | Proposal | Why that way round, and its limits |
  | --- | --- | --- |
  | `THEMIS_KNOWLEDGE_ASSESSMENT_LOCK_TIMEOUT` | **2s** | The assessment holds its locks only across the short write phase, so a wait of seconds means something else is already slow; discarding costs only a recomputation, because the verdict is computed outside the transaction (4.7). **`0` (wait forever) is refused**: the fail-safe is to discard, not to queue |
  | `THEMIS_KNOWLEDGE_ASSESSMENT_MAX_DISCARDS` | **3** consecutive discards per occurrence | D9's "a small number of discards", after which the occurrence falls through to the re-judge sweep (S8) and is judged against whatever is current then. **Minimum 1**: `0` would mean a single contended attempt never retries |
  | `THEMIS_KNOWLEDGE_INPUT_LOCK_TIMEOUT` | **5s**, then retry with backoff | The input writer's own wait policy (the gap this finding names). It is **deliberately the larger of the two**: an assessment that gives up loses only a recomputation, while a writer that gives up defers the truth, so the writer waits longer and **retries** rather than discarding. It never commits content without its stamp — the whole transaction aborts (4.8) — and a writer that keeps timing out is **surfaced** on worker health with the stamp it could not advance, never silently dropped |

  Neither side waits indefinitely, so neither can be blocked forever by the other, and both
  outcomes are failures with a defined shape rather than a hang.
- [x] 4.8 **F4, the input writer's own contract**: content and stamp advance in **one**
  transaction, with the exclusive lock held for the whole of it, so no assessment can read new
  content under an old stamp. For the inventory that transaction is Knowledge's own record that
  this SBOM is the release's current assessment inventory **plus** the `inventory_version`
  advance — within Knowledge, because there are no cross-database transactions (EDR-EVENTBUS-01
  D3). A writer whose exclusive request **waits** behind an assessment's shared lock invalidates
  nothing: its advance lands after that assessment commits, and the advanced stamp is what makes
  the **next** assessment necessary (4.0a). The writer is never expected to cancel an assessment
  that was current when it committed. Its own wait is bounded too, with its own timeout and a
  retry rather than a discard — 4.7b.
- [x] 4.9 **F4, the fence.** `active_verdict_generation` as a single-row table (migration up and
  down) plus `verdict_fence_audit`; the binary's implemented generation becomes a *claim*, not the
  authority. Seeding by the first process to reach it (`ON CONFLICT (id) DO NOTHING`, then the row
  under `FOR UPDATE` and the **same** three-way comparison, so the seed path has no separate
  logic). **Compare-and-advance under the row lock**, the comparison reading the value *after* the
  lock and never the startup read. **Startup has one order of evaluation and `pinned` is checked
  first** (PSIRT-R10), because the normal rule is the wrong rule after a deliberate rollback:

  | Under the lock | The process |
  | --- | --- |
  | **pinned**, implemented **equal** to `generation` | **assesses normally**, advances nothing — this is the rollback target, and it must not be locked out by its own fence |
  | **pinned**, implemented **greater** | **refuses to assess and does not advance** — the estate is deliberately held below this binary |
  | **pinned**, implemented **less** | **refuses, as always** — below the fence is below the fence, pinned or not. Bringing the estate down to it is a *second* audited lowering, never a startup's decision |
  | **not pinned** | the three-way comparison: less ⇒ advance then assess · equal ⇒ assess · greater ⇒ refuse to assess loudly (start, serve reads, run no assessment worker) |

  The three pinned rows are the record's own table, not new policy. The startup path contains no
  branch that can lower the fence, and none that can advance a **pinned** one.
- [x] 4.10 **F4, the administrative lowering.** The fence records whether its value was chosen
  deliberately — `pinned`, `pinned_by`, `pinned_at`, `pinned_reason`, a reason required
  (`actorProvenance`, D6). While pinned, only an exact match assesses and **nothing advances** (the
  evaluation order is in 4.9), so a deploy of a higher generation refuses rather than undoing the
  operator's rollback — while the binary the operator rolled **back to** assesses normally, which
  is the point of the exercise and is what case 6d-ii proves. An in-flight assessment at exactly
  the pinned generation also commits: its revalidation finds the fence still equal to its
  implemented generation, so the lowering fences out the generations above it and not the one it
  selected. The lowering is `admin`-scoped: lock the row, check the operator's **expected** current
  value, refuse a stale expectation and refuse a raise, and commit the fence change **and its audit
  row in one transaction**. Clearing the pin to resume roll-forward is a second, separate audited act.
  **Against an in-flight assessment the outcome follows the lock order and nothing else** (4.0a):
  the lowering's `FOR UPDATE` and the assessment's `FOR SHARE` on the fence row serialize, and
  whichever transaction takes the row first decides — a lowering that is still *waiting* changes
  nothing an assessment can observe, and a lowering that has *committed* is seen by every
  assessment that takes the lock after it. The rollback therefore binds from its commit onward,
  which is what 4.13a asks the owner about.
- [x] 4.11 **F4's acceptance evidence — the PostgreSQL concurrency regression.** One
  **integration-level** test. Two words are used strictly, because an ambiguous count cannot be an
  acceptance gate: a **scenario** is one logical concurrency property, and a **test case** is one
  concrete transaction ordering with its asserted result. D9's table has thirteen rows — twelve
  scenarios plus row 7, which is a property asserted in every case — and they expand to
  **13 scenarios / 24 test cases**: a row that says "both orders" or "and, as a control" is more
  than one execution, the seed race has three comparisons rather than two (6c-iii, PSIRT-R8), a
  pinned fence has three (6d-i to 6d-iii, PSIRT-R10), and the isolation contract is a scenario of
  its own (S9, PSIRT-R12). The enumeration **is** the gate:

  | Scenario | Case | The ordering driven | Asserted |
  | --- | --- | --- | --- |
  | S1 lost update between assessment writers | 1 | B, holding newer inputs, commits before A takes the occurrence lock | A's revalidation fails and it **discards**; B's verdict stands |
  | S2 input-stamp currency (card `version`, `inventory_version`) | 2a | the **assessment** takes the shared input lock first; the writer's `FOR UPDATE` then waits | the writer **blocks**, revalidation passes, and the assessment **commits** — a waiting writer makes nothing stale; the writer commits content + stamp afterwards |
  | | 2b | the **writer** commits content + stamp first; the assessment then asks for the shared lock | the assessment waits, reads the advanced stamp, revalidation fails, and it **discards and recomputes**; the pre-advance verdict never becomes authoritative |
  | S3 input-writer atomicity | 3 | a writer changing content and stamp | the **exclusive lock is taken before** authoritative content is touched, content and stamp **commit together**, and a concurrent assessment reads the whole old or the whole new input — never a partial one |
  | S4 convergence on the input the estate now has | 4a | writer first (as 2b) | the retry's commit is the verdict the **new** input implies |
  | | 4b | assessment first (as 2a), then the writer commits, then the stamp advance triggers the next assessment | the first commit **stands as valid** — not retracted, not counted as a failed assessment — the second commits the verdict the new input implies, and **only a genuine status transition notifies** (an unchanged re-judgement announces nothing) |
  | S5 fence advance vs an in-flight assessment | 5a | the **assessment** holds the fence shared first; the newer generation's `FOR UPDATE` waits | the advance **blocks**, revalidation finds the fence equal to the implemented generation, and the assessment **commits — verdict written and notification emitted**; the advance commits after it |
  | | 5b | the **advance** commits first; the assessment then asks for the shared fence lock | the assessment waits, reads the advanced fence and **discards**: no verdict stamped at the superseded generation is committed and **no notification is emitted** for it |
  | S6 a process below the fence | 6 | start a binary whose implemented generation is lower | it starts, serves reads and runs **no** assessment worker |
  | S6b compare-and-advance never regresses | 6b-i | generations 11 and 12 race to advance, **12 first** | 11 blocks at `FOR UPDATE`, reads 12 and refuses to assess; its startup read never enters the decision |
  | | 6b-ii | control: **11 first** | 12 blocks, reads 11, advances to 12 and assesses; in neither run does the fence go backwards |
  | S6c seeding an empty fence, all three comparisons | 6c-i | two processes race to seed; the loser's implemented generation is **below** the seeded value | one wins on the key; the loser re-reads under the lock and **refuses to assess** |
  | | 6c-ii | the loser's implemented generation is **above** it | the loser re-reads under the lock and **advances**, then assesses; the winning row is never overwritten — the unique key guarantees **one fence row**, which is not the same as one assessing process |
  | | 6c-iii | both processes implement the **same** generation (PSIRT-R8) | the loser re-reads under the lock, recognises **equality**, **advances nothing and lowers nothing**, and **assesses**; the single fence row is unchanged, `advanced_at` included. Several replicas at the fence's generation all assess, and that is correct — D9's "replicas on one generation never contend" |
  | S6d a **pinned** fence at **startup**, all three comparisons (PSIRT-R10) | 6d-i | the lowering to 11 commits, then a process implementing **12** starts | it finds the fence **pinned** and **neither advances nor assesses**, so the rollback stands |
  | | 6d-ii | the same fence, then a process implementing **11** — the generation the operator rolled back to — starts | it **assesses normally and advances nothing**: the rollback target is not locked out by its own fence, which is what makes the rollback usable |
  | | 6d-iii | the same fence, then a process implementing **10** starts | it **refuses**, as below the fence always does; nothing is advanced, nothing lowered, and bringing the estate to 10 would be a second audited lowering |
  | S6e lowering vs an **in-flight** assessment of a **higher** generation | 6e-i | an assessment at **12** holds the fence shared first; the operator's lowering to 11 waits | the assessment **commits — verdict and notification**; the lowering then applies and pins, and from there generation 12 neither advances nor assesses (the committed verdict stands — 4.13a) |
  | | 6e-ii | the **lowering to 11** commits first; the in-flight assessment is at **12**, above the newly pinned value | the assessment waits, reads the lowered and pinned row, finds the fence no longer equal to its implemented 12, and **discards**: nothing committed, no notification, no generation minted — and it does not recompute, because this binary is superseded. An in-flight assessment at **11** would instead revalidate equal and commit (4.10) |
  | S6f a refused lowering leaves no trace | 6f-i | `expected` no longer matches the current value | refused, the fence unchanged, **no audit row written** |
  | | 6f-ii | the operation would **raise** the generation | refused, the fence unchanged, no audit row written |
  | S8 churn is bounded | 8 | an input advancing repeatedly under a retrying assessment | the discard count stops at `THEMIS_KNOWLEDGE_ASSESSMENT_MAX_DISCARDS` (4.7b) and the occurrence falls through to the re-judge sweep rather than spinning; the bound is read from the parameter, so a changed default cannot silently unbound it |
  | S9 the isolation contract is pinned **at runtime**, not in a comment (PSIRT-R12) | 9-i | the assessment transaction, mid-transaction, on its own connection | `SHOW transaction_isolation` / `current_setting('transaction_isolation')` inside that live transaction reads **`read committed`** — the actual session setting in force, not a Go constant |
  | | 9-ii | an input-writer transaction, the same way | the same, and if the configured level is ever changed these two cases **fail** — which is what makes "the regression must fail rather than the behaviour quietly changing" true in practice rather than asserted |

  **P7, asserted in every case above and not a case of its own:** no stale generation is minted — a
  discarded assessment leaves the counter where it was — and no stale notification reaches the
  outbox, where **stale means an assessment whose input snapshot had already moved at its own
  commit**. A commit that held its locks through revalidation is by definition not stale, which is
  why 2a, 4b, 5a and 6e-i assert a commit rather than a discard.
- [x] 4.12 The regression drives **real database locking, not stubbed lock calls**: two concurrent
  transactions on one database, against the embedded PostgreSQL the repository already uses
  (`-tags=integration`, `make test-integration`), because the property under test is a property of
  the database. **The gate is this test, not a reading of the paragraph.**
- [x] 4.12a **The ordering in each case is established deterministically, never by a sleep**
  (PSIRT-R9) — otherwise a case passes while exercising the opposite order, or neither. Two
  dedicated connections and a goroutine, as
  `internal/registry/adapters/store/uniqueness_migration_integration_test.go` already does, whose
  `waitForLockWait` states the principle: polling the catalog "is what makes 'it has not completed
  yet' a statement about the lock and not about scheduling". That test is the **pattern, not the
  assertion** — it waits on relation locks taken by a migration, while these cases wait on row
  locks, and **an ungranted lock is not by itself proof of waiting for the intended row**
  (PSIRT-R13): a row-lock wait usually appears as a wait on the holder's `transactionid`, not on
  the tuple. So each ordered case establishes the specific relationship itself, in four parts:
  1. **who holds** — capture the holder's backend pid and its `backend_xid` from
     `pg_stat_activity` after it has taken the row lock, so the holder is identified by
     transaction, not by assumption;
  2. **who waits** — the waiter's own pid, with `pg_blocking_pids(waiter_pid)` containing
     **exactly** that holder pid;
  3. **that the wait is the intended one** — the waiter's ungranted `pg_locks` row is on the
     holder's `transactionid` (or a `tuple` lock on the intended relation), and the waiter's
     statement in `pg_stat_activity` is the scenario's own statement against the **target row's
     key**, which is captured before the race starts;
  4. **release only afterwards** — the holder commits only once 1–3 have been observed, and the
     case then asserts the waiter saw the holder's committed value, which is the behavioural proof
     that it was waiting for *that* row and not merely for something.

  A case that cannot establish 1–3 within its deadline **fails** rather than passing. No case
  concludes anything from elapsed time; the catalog poll loop is the only place a sleep appears.
- [x] 4.13 **O3 and O8 asked and recorded** — which candidate rungs gather a card by themselves,
  and whether a closed reason code is stored beside the occurrence verdict so "cannot tell" can be
  labelled and filtered. *(Both answered 2026-12-04 as proposed. The reason code of O8 is built
  in part 1; O3 is used by part 2.)*
- [x] 4.13a **An open point for the owner, raised by 4.0a and not answered here** (revision 19
  of the record raises it as **O12**, and the defaults of 4.7b as **O13**): because the lock order decides, a change binds **from its own commit
  onward** — so the verdict and notification that cases 2a, 4b, 5a and 6e-i commit stand after the
  input advance, the fence advance or the rollback that was waiting behind them. The question is
  whether that is accepted, or whether an administrative **lowering** in particular must reach
  **backwards** — retiring or re-judging what the generation being rolled back had already
  committed. *Recommendation: accept it as non-retroactive.* Reaching backwards would need a
  defined scope (which occurrences, how far back) and would have to un-send notifications that are
  already out, which nothing in this design can do; the re-judge sweep already revisits those
  occurrences and judges them at the pinned generation, which is the repair the design has. The
  decision is the owner's, asked with I4 like O3 and O8. *(Answered 2026-12-04: **O12 accepted as
  non-retroactive, O13 the three defaults as proposed** — "Yes, both as proposed".)*
- [x] 4.14 Coverage registration; `make check` and `make vet-tags` green (the latter type-checks
  the integration-tagged regression). *(Green for part 1 and for part 2.)*
- [ ] 4.15 VM check: a candidate becomes a card, the engine gives the three verdicts, a new SBOM
  produces a "newly associated" row, and a verdict transition is announced **once** — never on a
  recalculation and never from a stale inventory read. Result recorded in the EDR as "Step I4 as
  built". *(Run 2026-12-04, EDR section 11.6: the fetch, the answer with its
  stamps, the occurrence, the events once and a second "Check" announcing nothing are seen.
  After the second pass the three answers are seen: 71 affected, 8 not affected, 103 cannot
  tell. **Still open:** the new-SBOM row waits for a real upload. About half of the fetched
  cards state no range (`PSIRT-GATHER-RANGE-1`; measured 2026-12-04, CVE.org fills 52 of 53,
  and the owner chose CVE.org only, as a gap filler: EDR section 11.6; built as group 6a).)*
- [ ] 4.16 Confirm before the step is called done that the record (4.0) and this group say the
  same thing about every one of the 24 cases, the pinned-startup order of 4.9, the isolation level
  and failure paths of 4.7a and the two bounds of 4.7b included — the gate is the agreement of
  contract and test, and
  a correction that landed in only one of them is the defect 4.0 exists to close.

## Group 5 — I5 the PSIRT Case in Governance (**owner approval required** — a new domain model, and none is on record)

- [x] 5.1 Ask the owner for I5 with its why, alternatives, impact and files. D7 is a **new domain
  model**; nothing is built before the approval. *(Shown 2026-12-04 under the owner's go for I4 to I7; EDR-PSIRT-02 section 12.)*
- [x] 5.2 The record of D7: **PSIRT Case** (one per issue: owner, lifecycle, history) → **product
  workstream** (one per *associated* product: its own owner and progress) → **release exposure**
  (the component and the evidence) → the existing **Finding** → **Position**. *(Built in part 1: `internal/governance/domain/psirt_case.go`, migration 33. Section 12.1.)*
- [x] 5.3 The five things kept apart, each with its own state and none a copy of another: case
  lifecycle (`intake`, `investigation`, `assessment`, `remediation_coordination`, `closed`, and a
  closed case can be reopened); workstream progress (`open`, `assessed`, `remediation_linked`,
  `done`); release exposure (rung and version status); Position (as today); triage state
  (`awaiting_triage`, `under_investigation`, `triaged`). *(Built in part 1. Section 12.2, readings 13 and 15.)*
- [x] 5.4 The rules that keep the boundary: the Finding and the Position are **unchanged** and a
  case holds no decision of its own about applicability; a Finding does not need a case; a
  workstream is for an *associated* product and **confirms nothing**; a workstream may reach
  `done` while the case stays open for another product; **workstream states are progress, never a
  Position**; remediation work stays in the ticket system, linked from the workstream — Themis
  does not become a second ticket system. *(Built in part 1. Section 12.3, readings 3, 6 and 14.)*
- [x] 5.5 The **opening rule** (D13): a person opens a case from the investigation queue, on a
  match or a candidate; a rule the owner sets may open one by itself **only for an
  engine-confirmed match**, is configuration, can be switched off, and has two independent
  triggers — severity Critical or High, read as the **owner-set severity** when a person set one
  (EDR-SCORING-01 §7.1) and otherwise the **original selected score with its source named**,
  never merged and never silently the highest; and **known exploited**, which triggers by itself.
  The case records the rule, the trigger, the value, where it was read from and the time. **A
  later change never closes or downgrades a case** — it is shown on it. Nothing else opens a case,
  and one issue has one case. *(Part 1: a person opens a case over `POST /psirt/cases`; one issue has one case; the model refuses a rule opening that is not on an engine match or records no rule and trigger. Part 2, built 2026-12-04 (EDR section 13): the rule is a stored setting, off until switched on, set over `PUT /psirt/case-rule`, with the two triggers; it acts on what happens after the switch-on; a case it opens records the setting's version, the trigger, the value and where it was read from; a later change is one history line. **Two gaps, in the backlog:** the feed behind an original score is not named (`PSIRT-CASE-RULE-SOURCE-1`), and a person setting a higher severity raises no signal by itself (`PSIRT-CASE-RULE-OWNER-SEV-1`).)*
- [x] 5.6 The **closing guard** (D14): the case owner closes it; Themis refuses while a linked
  Finding has no decision or an `affected` one has no ticket linked; **open tickets do not block**;
  every close carries a reason from the closed set — `no_exposure_confirmed`, `all_not_affected`,
  `remediation_in_tickets`, `duplicate` (with a link to the case that stays) — **and its
  evidence**, written by the case owner. A closed case keeps everything and reopens on new
  evidence or a new exposure. *(Built in part 1. The guard also refuses a case with no owner; "the case owner closes it" is not compared with the key yet (section 12.3, reading 10). Reopening is a person's act in part 1. Part 2 (section 13): a closed case is reopened by the system on a new engine match it does not hold in force, never on a candidate, and never a case closed as a duplicate.)*
- [x] 5.7 Migrations after `000032_rebuild_recommendations` (up and down) + integration test;
  domain and app at 100% coverage per `scripts/check-coverage.sh`; `make check`, `make vet-tags`,
  `make clean-arch` and `make arch-test` green. *(Part 1: migration 000033 up and down with its test; domain and app 100%; the checks green. Part 2: migration 000034 up and down with its test; domain and app 100%; the checks green.)*
- [x] 5.8 VM check: one issue, one case across two products, a workstream per associated product
  with its owner, an automatic opening with its recorded trigger, a refused close and a close with
  its reason. Result recorded in the EDR as "Step I5 as built". *(**Part 1's half passed 2026-12-04** (EDR 12.6): a case with its workstream and owners, a refused close with its lists, a close with its reason. The VM has one product, so "one case across two products" was not shown there and rests on the tests. **Part 2's first look passed 2026-12-04** (EDR 13.6): migration 34, the worker on, the rule off and then on for known exploited, a rule with no trigger refused. **Part 2's second look passed 2026-12-07** (EDR 13.6): three cases opened by the rule with trigger `known_exploited` and where it was read from, signals settled as opened, refreshed and none with a reason, history lines written by the system on a refresh, no worker errors.)*

## Group 6 — I6 the Overview as a projection (**O9 is asked here**)

*(2026-12-04: I6 is built in two parts. **Part 1, built:** the pages of the PSIRT Case
(`#/psirt/cases`, one case, the case rule, the signals), GUI only; EDR-PSIRT-02 section 14.
It is not one of the tasks below, which are all part 2, the Overview itself. O9 was answered
2026-12-04: ship with the qualification shown, the limitation accepted with its owner and its
review date; 6.4 is closed by that answer. **Part 2, built:** the Overview; EDR-PSIRT-02
section 15. The look on the VM (6.6) passed 2026-12-08.)*

- [x] 6.1 The view reads **stored rows only** and triggers no source call (D8), in the React GUI
  (`web/dashboard/`). *(Two reads: Knowledge `GET /psirt/alerts` and the new Governance
  `GET /psirt/overview`; both read stored rows. EDR 15.2 reading 1.)*
- [x] 6.2 Counters, the investigation queue (each row saying **what it is** — match or which
  candidate rung — what it matched on, and the version status), the filters including **newly
  associated**, which is not newly published, and per-source **intelligence health** with the
  enrichment queue length. An empty list with a source behind reads "**not covered**", never "no
  matching issues". The default list stays Critical and High; every other row is one filter away.
  The bulletin register of EDR-PSIRT-01 is unchanged and joins the rows as today.
  *(Built. The two counters that need issue consolidation read "not counted yet" until I9;
  known exploited is stated for carded CVEs only (`PSIRT-KEV-WORLD-1`). EDR 15.2, 15.3.)*
- [x] 6.3 The **completeness qualification** of §2/D8 is shown: a clean Overview is not proof that
  every relevant component was classified correctly or that the Governance mirror is current
  (`KN-CLAIM-1`, `GOV-MIRROR-1` in `docs/BACKLOG.md`). Neither is fixed here.
- [x] 6.4 **O9 asked — and it is two decisions, not one**: shipping a qualified Overview is a
  product-release decision; accepting the limitation the two defects carry is a governance
  decision. If an acceptance is given it is recorded and **names the accountable owner, the
  limitation accepted, and a review or expiry condition** — without the third, "explicit
  acceptance" becomes an indefinite disclaimer.
- [x] 6.5 Component tests, `npm run check`, bundle rebuilt.
- [x] 6.6 VM check by eye: the queue shows action, says what it could not check, and says what it
  cannot vouch for. Result recorded in the EDR as "Step I6 as built". *(The API half passed
  2026-12-04, EDR 15.5. The look by eye passed 2026-12-08: EDR 14.5 for the case pages, 15.5 for
  the Overview.)*

## Group 6a — the CVE.org range gap filler (`PSIRT-GATHER-RANGE-1`; owner choice 2026-12-04: CVE.org only, as a gap filler)

- [x] 6a.1 Measure, read-only, what CVE.org and OSV state for the fetched cards with no range,
  and the shape of each bound (EDR 11.6 and 16.1).
- [x] 6a.2 The CNA's affected versions of a CVE JSON 5 record as range statements, on the safe
  side: an entry that cannot be expressed gives nothing and spoils its product (EDR 16.3).
- [x] 6a.3 The gather asks its gap sources last, and only about a card that is not retired and
  states no range; CVE.org is the one gap source; its trust class is Asserted.
- [x] 6a.4 `make check` and `make vet-tags` green; coverage of the new code 100%.
- [x] 6a.5 VM check: after one gather of the cards with no range, how many state a range and
  how the answers of their matches changed. Result recorded in EDR 16.7.
  **Passed 2026-12-05:** 83 of 84 cards gained a range (252 of 253 fetched cards state one);
  on those cards 353 of 432 matches are answered by arithmetic (240 not affected, 113
  affected) and 79 read `no_range_for_world`.

## Group 7 — I7 vendor advisories as a discovery source

- [x] 7.1 An advisory enters the same index as another source (D3.9): it lists its CVEs, and each
  becomes or updates an index line with the vendor's names and severity **beside the vendor as
  source**, never merged with NVD's. Built on the vendor feeds that exist
  (`internal/knowledge/adapters/feed/redhat_client.go`, `csafvex_client.go`, `vexfeed.go`).
  **Built 2026-12-07** for Red Hat's advisory list (`redhat_advisories.go`), behind its own
  switch `THEMIS_PSIRT_ADVISORIES`; the vendor's severity word is kept as a word and starts an
  alert only while no source has a score (O14, open). EDR section 17.
- [x] 7.2 **One advisory is one source record with one history, however many CVEs it names**:
  stored once under `(vendor, advisory id)` with one index link per named CVE, never once per CVE.
  A revision that changes the named set is one new statement whose links are recomputed; the
  checkpoint and digest rules of I1 apply unchanged.
  **Built 2026-12-07** on the tables of I1, no migration. The enrichment queue takes such a
  record as one item per CVE with one state per record (EDR 8.3 reading 20, built: 17.3
  readings 6 and 7), and a line takes its dates from the CVE's own record (17.3 reading 8).
- [x] 7.3 `make check` and `make vet-tags` green. (2026-12-07: vet-tags, lint, architecture
  checks and the CI coverage gate green; domain and app at 100%.)
- [x] 7.4 VM check: an advisory starts an alert **before NVD has the details**, with the vendor's
  severity shown beside the vendor. Result recorded in the EDR as "Step I7 as built".
  **Passed 2026-12-07** (EDR 17.6): the shape of the vendor's list confirmed; 1,869 advisories
  of 30 days stored with no error, naming 2,923 CVEs; 2,910 of them have their own record after
  the queue ran; 3 CVEs of the last 7 days are listed on the vendor's word alone, 2 of them
  tied to our products. O14 answered the same day, as proposed.
  **Finding:** rung 4 grew from 4,399 to 18,728 ties, 8,583 of them on a Red Hat package name
  (`PSIRT-ADVISORY-TIES-1`); the owner chose "only for new CVEs" the same day (7.5).
- [x] 7.5 An advisory's names are tied only while the CVE is new: no own record yet, or an own
  record published in the last 30 days (EDR 17.3 reading 12). **Built 2026-12-07**
  (`domain.NamingRecordNamesTie`, the matching, the store read; domain and app at 100%).
  **VM look passed 2026-12-07** (EDR 17.6): after one matching pass the rung-4 ties on a Red
  Hat package name fell from 8,583 to 1,475; 5,636 retired with `no_longer_tied`; rungs 1-3
  unchanged. The other 5,700 rung-4 ties are traced: names of the CVEs' own CVE.org records
  (CNA vendor names), fetched for the CVEs the advisories named; not touched by the change.

## Group 8 — I8 the association event and its route (**gate F4** on the notification side; O7)

- [x] 8.1 `knowledge.psirt_associated.v1` with its **checked-in schema** beside the nine in
  `internal/knowledge/adapters/store/schemas/`, registered in `schemaRefByEventType`
  (`internal/knowledge/adapters/store/store.go`) so the outbox write stamps `schema_ref`, plus its
  contract test. The event names the state — candidate or match — in its first line, and carries
  the rung, the previous rung and the previous version status, so **every answer to O7 is a
  routing rule and never a contract change**.
- [x] 8.2 The **state-entry table** keyed `(association_id, state_key)`. A state is announced
  **once, ever**: flapping does not re-notify, and the Overview shows the current state
  continuously for anyone who wants to watch it.
- [x] 8.3 The identity rules the key rests on: an `association_id` is assigned once and never
  changes; retirement **marks** the row and keeps the id (as `000010_match_retired` does —
  retirement is a projection change, not an erasure); reactivation keeps the same id and its
  notification history; a genuinely new `(index row, release, component)` gets a new id and an
  empty history, so its first eligible state announces normally.
- [x] 8.4 The way out of permanent suppression, and no third: an **explicit re-announce** of one
  association's state — `admin`-scoped, never a rule and never a sweep, recorded with the actor's
  key id, the time and a **required reason** — and a new assessment generation, which reopens the
  verdict family by itself. Whether the re-announce exists at all is part of O7.
- [x] 8.5 **Gate F4 here**: the state entry and the outbox note are written in the **same**
  transaction that changes the verdict and emits `knowledge.component_verdict_changed` — one
  transition, two independent consequences, neither derived from the other, so a notification can
  never be a governance decision. No second event type and no second subscription for the verdict
  family.
  **8.1 to 8.5, 8.7 and 8.8 built 2026-12-07 as part 1** (EDR section 18); O7 answered
  2026-12-04. Part 2 is 8.6 and 8.6a, and the Communication half of 8.10.
- [x] 8.6 Communication's **second subscription on the `knowledge` stream** — today
  `internal/communication/adapters/inbound/consumer.go` declares one `Subscription`, on the
  `governance` stream — following the shape of Governance's `CommunicationSubscription`
  (`internal/governance/adapters/inbound/consumer.go`), with a second reader in
  `cmd/communication/main.go` beside the `readerLoop` it starts today.
- [x] 8.6a Prove the **existing** `governance` binding is untouched by the second one (owner's
  review, 2026-12-03): its interest filter, its cursor, its retry handling and its delivery
  idempotency behave exactly as before, with the two readers running together. A second
  subscription that quietly changed the Position and delivery routes would be a regression in the
  part of Communication that already works.
  **8.6 and 8.6a built 2026-12-07 as part 2** (EDR section 19), on the owner's choice of the
  delivery shape: one summary per release per hour, a Teams card when routed and a mail.
- [x] 8.7 **O7 asked, and answered in all six dimensions** before the routing rule is built: which
  association states are eligible, which verdict transitions are eligible, whether re-entering a
  state after a reversal re-notifies, whether reactivating a retired association re-notifies, the
  audience, and whether the explicit re-announce is permitted at all. **A partial answer leaves an
  implementer choosing the rest**, which is the one outcome the choice exists to prevent. Until it
  is answered the events publish and no route is configured, so nothing is sent.
- [x] 8.8 **Seed the state-entry table with the current state of every association that already
  exists**, so switching notification on tells people what happens next instead of replaying the
  estate's backlog.
- [x] 8.9 `make check` and `make vet-tags` green.
- [x] 8.10 VM check: a first association and an escalation each notify once, a flap does not, and
  a de-escalation follows whatever O7 was answered. Result recorded in the EDR as "Step I8 as
  built".
  **Passed 2026-12-07** in two halves: part 1 (EDR 18.5) and part 2 (EDR 19.5). An escalation
  and a flap were proven by the tests (18.4); on the VM the told path was driven by "tell again".

## Group 9 — I9 issue identity, correlation and report intake (**owner approval required**; **F1, F2 and F3 settled at this step's domain-model approval**)

- [x] 9.1 Ask the owner for I9 with its why, alternatives, impact and files. This is a
  domain-model change in Knowledge **and** Governance.
  **Approved 2026-12-08** ("go I9"), in three parts: issue identity, joins, merge and split;
  report intake; dispositions, consolidation and the case events. D11's open point answered:
  "Governance only, cards unchanged" (EDR section 20).
- [x] 9.2 **F1 settled at this approval** — the Case-lifecycle event contract: the payloads of
  `psirt_case_opened` · `reopened` · `required` · `closed`, their actors, `case_version`, the
  idempotency boundary, and schema registration, in the shape of 8.1.
  **Built 2026-12-08 in part 3b** (EDR section 23): four schemas, written with the case's
  history row (`case_version` = its sequence) or with the filing; VM check passed 2026-12-08
  (EDR 23.5).
- [x] 9.3 **F2 settled at this approval** — the workstream `disposition_code` vocabulary as a
  **governed set**, not free text.
  **Settled 2026-12-08** (owner's card: the six proposed codes) and built in part 3a (EDR
  section 22).
- [x] 9.4 **F3 settled at this approval** — the completion audit contract for an **incomplete
  report exposure**: completion is **two facts, not an edit**. The original report exposure stays
  exactly as submitted, immutable and marked **superseded by** the exposure that completed it; a
  replacement exposure carries the component the investigation established and is linked both
  ways; the act records actor, time, reason and **the source of the component identity**; and
  completion establishes no engine verdict and opens no Finding — a person naming a component is a
  better-informed report, not a match.
  **Built 2026-12-08 in part 2** (EDR section 21): corrected and completed write a replacement
  report exposure with `replaces`, the original marked `replaced_by`, and the identity source.
- [x] 9.5 **Issue identity** (D11): a Security Issue has an id of its own, and a CVE id, a vendor
  advisory id and a report id are **identifiers of it**, each kept with the source that stated it.
  An issue can exist with no CVE; one that arrives later is joined, nothing is re-keyed and no
  history is lost. D11's one open point is designed **here, before any table**: how the Faultline
  card, today made from a canonical CVE, carries an issue that has none.
  **Part 1 built 2026-12-08** (EDR section 20): the issue and its identifiers in Governance,
  cards unchanged. An issue with no CVE arrives with report intake (part 2). VM check of part 1
  passed 2026-12-08 (EDR 20.5).
- [x] 9.6 **Correlation is a person's act** (D12, owner P-7): every join of a source record into a
  Security Issue is approved by a person — **no automatic join, also not when an advisory names
  its CVE**. A source-stated link is **evidence**: recorded as that source's assertion, raising a
  *proposed* join shown first with the statement it rests on. A deterministic identifier or a
  model may propose and sort; neither approves. **Merge and split are both possible and both
  audited** — who, when, why, what was joined or separated — and a split restores the records as
  they were. A join changes what is shown together, never what a source said and never a Position.
  **The engine's alias handling for CVE cards is unchanged** and creates no Security Issue.
  **Part 1 built 2026-12-08** (EDR section 20): joins, merges and their splits by a person,
  audited; proposals read from Knowledge with their statement. Open: the queue view
  (`PSIRT-ISSUE-GUI-1`).
- [x] 9.7 **Report intake** (D15): possible duplicates are shown **before anything is created** and
  a person decides, under D12 — nothing merges by itself. A **new issue** is created with the report
  as its first source record and **its case is opened in the same step**, because there are no
  version ranges for the engine to read. An **existing issue** has three branches: an open case
  takes the report as evidence (adding an exposure or workstream it does not already cover), a
  closed case is **reopened**, and an issue with **no case** carries a **`case_required`** flag
  naming the report that raised it and shows in the queue as awaiting a case — an unassigned
  obligation, never an automatic opening, because correlating a report and deciding to investigate
  it are two acts. Themis opens no case quietly and swallows no report either.
  **Part 2 built 2026-12-08** (EDR section 21): duplicates read before filing; the four
  branches; the obligation written with every filing and met only by a case. VM check of part 2 passed 2026-12-08 (EDR 21.5).
- [x] 9.8 The **full combination matrix** of what the reporter named, on its two rules: a release
  resolves to its product **through Registry's own graph** (resolving is not inventing), and
  nothing is ever manufactured upward from a name — a component name alone creates nothing below
  the case, and anything that cannot be placed stays on the report as **unstructured report
  evidence, verbatim**. An **incomplete exposure** (a release, no component, evidence kind
  `report`, version status `unknown`) is a first-class state and opens no Finding. Product,
  release and component are named by the person filing the report, as evidence of a person and
  never of the engine, and the report keeps its own identity and provenance on every path.
  **Part 2 built 2026-12-08** (EDR 21.1, 21.2): `PlaceReport`; unplaced kept verbatim.
- [x] 9.9 **Report-sourced exposures and their investigation outcomes**: confirmed, corrected
  (the exposure is retired as misreported and a new one created for what the investigation found —
  two facts, not an edit), disproved (retired as not reproduced), or still open. **Retiring a
  report-sourced exposure is a statement about the report, never about the software**: it marks and
  never deletes, writes no `verdict_state`, emits no `component_matched` or
  `component_verdict_changed`, opens no Finding and establishes no Position, and a Finding from an
  independent engine match is left untouched.
  **Part 2 built 2026-12-08** (EDR 21.1): confirmed by the engine only; corrected, disproved,
  completed by a person with a reason; no verdict, no Finding, no Position written.
- [x] 9.10 **Duplicate-case consolidation** with its four linking rules, by a person; the
  one-issue/one-open-case invariant holds across intake by construction.
  **Part 3a built 2026-12-08** (EDR section 22): `POST /psirt/cases/{id}/consolidate`, D14's
  four rules, undone by a split. VM check passed 2026-12-08 (EDR 22.5).
- [x] 9.11 **O10 asked** — which Case-lifecycle facts are told to anyone and to which audience,
  separately from O7, and answering one must not be read as answering the other. Until it is
  answered the events publish and no route is configured.
  **Answered 2026-12-04, built 2026-12-08 in part 3b** (EDR 23.2 reading 5): opened and required
  on opt-in routes of their own; reopened and closed not consumed.
- [x] 9.12 Migrations in both contexts (up and down) + integration tests; coverage registration;
  `make check`, `make vet-tags`, `make clean-arch` and `make arch-test` green.
  **Done per part** (PRs 321, 322, 326, 328): Governance migrations 35-37 with up/down tests;
  part 3b needed no migration; the gates green on each PR.
- [x] 9.13 VM check: an issue with no CVE, a later CVE joined to it by a person and the join undone
  by a split, a report that lands with an investigation asked for, and two cases for one issue
  consolidated. Result recorded in the EDR as "Step I9 as built".
- [x] 9.13a VM check of the **obligation's persistence** (owner's review, 2026-12-03): a
  `case_required` issue **cannot leave the investigation queue until a person opens its case** —
  re-checked after a report update, after a duplicate has been identified and dismissed or joined,
  and across a case-lifecycle transition on a *neighbouring* case. 9.7 states the obligation; this
  is what proves it cannot be lost silently, which is the one failure mode that would make intake
  look like it worked while nobody investigated.
  **9.13 and 9.13a passed 2026-12-08** (EDR section 24): the issue stayed in the queue through
  a second report, a dismissed duplicate, a neighbouring case's close and reopen, and a merge;
  it left only when a person opened its case. Tasks 9.4 to 9.9 ticked with it: each was
  built and VM-checked in its part; the GUI for issues, reports and consolidation is in the
  backlog (`PSIRT-ISSUE-GUI-1`, `PSIRT-REPORT-GUI-1`, `PSIRT-CONSOLIDATE-GUI-1`).

## Group 10 — the small PSIRT items after I9 (owner 2026-12-08: "all of it in single PR")

- [x] 10.1 `KN-NVD-PACE-1`: one shared NVD pacer per base URL and key in a Knowledge process.
- [x] 10.2 `PSIRT-ENRICH-METRIC-1`: the gauge `themis_psirt_enrichment_queue{state}`.
- [x] 10.3 `PSIRT-RETAIN-1`: the daily retention pass (`THEMIS_PSIRT_RETAIN_MONTHS`, default
  13) with Governance's `GET /psirt/references` read first; a referenced row survives at any
  age (integration test `TestPSIRTRetain_PrunesOnlyWhatNothingPointsAt`).
- [x] 10.4 `PSIRT-BACKFILL-1` + `PSIRT-IDENTITY-BACKFILL-1`: one history run
  (`THEMIS_PSIRT_HISTORY_FROM`): CVE.org records requeued once, then NVD's publish walk back
  to the day.
- [x] 10.5 `PSIRT-BULLETIN-ACTOR-1`: the dashboard forwards the signed-in person; bulletin
  changes and alias statements record `key:<id> operator:<name>`; the bulletin history in the
  edit form.
- [x] 10.6 `PSIRT-ALIAS-GUI-1`: the admin-only PSIRT aliases tab under Settings.
- [x] 10.7 Gates: `go build`, `make vet-tags`, `make lint`, `make clean-arch`, `make arch-test`,
  unit and integration tests, `npm run check`, `npm run build`.
- [ ] 10.8 VM check (EDR 25.4), with the bulletin GUI check B3 (`GUI-PSIRT-1`).
