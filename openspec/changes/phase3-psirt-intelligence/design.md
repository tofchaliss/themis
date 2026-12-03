# Design — phase3-psirt-intelligence

The design is `docs/engineering/decisions/EDR-PSIRT-02.md` (D1 to D15, owner answers Q1–Q4 and
P-1 to P-7, open choices O1 to O11, steps I0 to I9). Its **revision 16** is the accepted
conditional design baseline (O11, 2026-12-02), the condition being the F1–F4 gates; revisions 17
and 18 corrected F4's contract inside that baseline and authorise nothing. This file only records
how the steps map to the code; it decides nothing.

- **I1, I2** live in **Knowledge** only. The source records, the world-index lines over them, the
  per-source checkpoint and the enrichment queue are new tables under
  `internal/knowledge/adapters/store/migrations/` (the next numbers after
  `000014_psirt_bulletins`), with the "one in force, every earlier one kept" shape the repository
  already uses for a current row — a partial unique index, as
  `idx_finding_owner_severities_current` does in
  `internal/governance/adapters/store/migrations/000027_owner_severity.up.sql`. The worker and
  its knobs are wired in `cmd/knowledge/main.go` beside the NVD watch and the re-discovery sweep
  it already reads from the environment. The feed side is
  `internal/knowledge/adapters/feed/nvd_client.go` (one-day slices) and `cveorg_client.go`.
- The read **replaces** today's live walk: `internal/knowledge/app/psirt.go` loses the page budget
  (`OlderNotRead`), the 200-lookup cap (`PSIRTMaxCVEOrgLookups`) and the 20-second budget
  (`PSIRTLookupBudget`), and `GET /psirt/alerts` answers from stored rows.
  `/psirt/alerts` already exists in `api/knowledge.openapi.yaml`, so its new fields are
  spec-first there and the handlers are regenerated with `make generate-api-knowledge` — never
  hand-edited — and served through `internal/knowledge/adapters/http/psirt.go`.
- **I3** is Knowledge too: the alias list and the stored candidates are tables in the same
  migrations directory, and alias writes sit behind `RequireScope(ScopeAdmin)` from
  `internal/platform/auth/middleware.go` (D6's floor). The ladder reads the engine's
  ecosystem-aware comparison (`value.SelectRanges`) and never compares version strings itself.
- **I4** is the verdict path. The occurrence row and its stamps already exist —
  `verdict_state` / `verdict_grade` / `verdict_reason` / `verdict_card_version` from
  `000007_match_verdict`, `verdict_generation` from `000009_match_verdict_generation`, the
  component detail from `000005_match_component_detail`, the card's optimistic `version` from
  `000001_knowledge`, and `internal/knowledge/domain/verdict.go` for `VerdictState` — so F4 adds
  `assessment_generation`, `assessment_input_digest`, the per-release `inventory_version`, the
  single-row `active_verdict_generation` fence and `verdict_fence_audit` as further migrations
  (up and down, reversible). The verdict is computed outside the transaction, which is the
  EDR-EVENTBUS-01 D5 read/write phase separation, and the six writes commit inside one.
  **The concurrency contract the code implements is D9 *as corrected* by the owner's reviews of
  2026-12-03 and the round before it** — lock order decides, for an input-writer advance, a fence
  advance and an administrative lowering alike, and a waiting transaction is invisible to the
  holder. The same contract pins the **isolation level** — `READ COMMITTED`, stated rather than
  inherited, since no `pgx.TxOptions` or `IsoLevel` appears anywhere under `internal/` and every
  store runs at the default today — the handling of a lock timeout, a deadlock and a serialization
  failure, the lock-wait and discard bounds as named parameters (task 4.7b), and the order in which
  startup evaluates a **pinned** fence, where the pin is checked before the ordinary comparison so
  the rolled-back-to generation still assesses (task 4.9). That correction to the record is a
  **prerequisite to I4**, not part of this change (tasks 4.0–4.0b), and the regression that gates
  the step is enumerated as 13 scenarios / 24 test cases (task 4.11), each ordered case proving
  through `pg_blocking_pids` and `pg_locks` which transaction holds the contested row and which is
  blocked on it — the pattern of
  `internal/registry/adapters/store/uniqueness_migration_integration_test.go`, with the row-level
  lock relationship established by the new test itself (task 4.12a).
- **I5** lives in **Governance** only: the Case, its product workstreams, the release exposures
  and the triage state are a new domain model with its own migrations after
  `000032_rebuild_recommendations`. The Finding and the Position are unchanged — a case links to
  Findings and holds no decision about applicability of its own.
- **I6** is the React GUI in `web/dashboard/` (the one in daily use at `/next/`), reading the I1
  and I3 endpoints only; it triggers no source call.
- **I7** adds vendor advisories as another index source through the feed adapters that exist
  (`internal/knowledge/adapters/feed/redhat_client.go`, `csafvex_client.go`, `vexfeed.go`), one
  source record per `(vendor, advisory id)` and one index link per named CVE.
- **I8** is the notification edge. `knowledge.psirt_associated.v1` gets a checked-in schema beside
  the nine in `internal/knowledge/adapters/store/schemas/` and an entry in
  `schemaRefByEventType` in `internal/knowledge/adapters/store/store.go`, which is what stamps
  `schema_ref` on the outbox write. Communication today declares **one** binding —
  `Subscription` on the `governance` stream in
  `internal/communication/adapters/inbound/consumer.go` — so the second one on the `knowledge`
  stream follows the shape of Governance's `CommunicationSubscription`
  (`internal/governance/adapters/inbound/consumer.go`), with a second reader in
  `cmd/communication/main.go` beside the one `readerLoop` it starts today. The existing
  `governance` binding's interest filter, cursor, retry handling and delivery idempotency must be
  provably unchanged by the addition (task 8.6a).
- **I9** crosses Knowledge and Governance: the Security Issue, its identifiers, the recorded and
  reversible joins, report intake and the Case-lifecycle events. D11 leaves one thing open for
  this step and it is designed there before any table — how the Faultline card, which today is
  made from a canonical CVE, carries an issue that has none.
- Gates that apply to every group, not restated per item: a new package is registered in
  `scripts/check-coverage.sh` under its tier (`domain`/`app` 100%, adapters 90%, stores 80%),
  `make clean-arch` runs per context, migrations are reversible both ways, and `make vet-tags`
  type-checks the integration-tagged files F4's regression lands in.
