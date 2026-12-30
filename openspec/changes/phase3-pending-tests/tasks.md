# Tasks — phase3-pending-tests

No `specs/` deltas — archive with `openspec archive phase3-pending-tests --skip-specs -y`.

Each task below was moved here **verbatim** from the change named in its section, on 2026-11-10,
so that change could be archived with its built code. The task numbers keep their original
numbering, so a reference in an EDR or a PR still finds them.

## Section 1 — from `phase3-report-intake` (EDR-INTAKE-01)

The intake door (`POST /intake`, groups 1–4) is built and merged (#138–#141). What is left is
proof: the gate, the live estate round, the contract test matrix, and the D10 follow-through.

- [ ] 4.6 `make check` green.

### Group 5 — Live verification on the estate (the gate that has caught every real defect)

- [ ] 5.1 Re-run the **2026-10-05 body** through intake on the VM: it must be converted and filed
      (427/427), or refused by name — never filed unreadable.
- [ ] 5.2 Cortex CSV and Cortex JSON of the same scan → **byte-identical** curated document, one
      evidence id, `created=false` on the second (D3 determinism, D8 dedup).
- [ ] 5.3 Report before SBOM → `409 no_inventory_for_release`; with `allow_without_sbom=true` →
      filed, and provenance says so.
- [ ] 5.4 A large report over the inline budget → `202`, receipt polled to `filed`.
- [ ] 5.5 `scripts/vm-verify.sh` clean afterwards, **and** the evidence stream not halted — the
      failure mode this change exists to make impossible.

### Group 6 — The intake contract test matrix (review gate, 2026-10-09)

Adopted verbatim from the architecture review as the **implementation approval gate**. Every check
is a test, not a manual step. Grouped as the review grouped them; the EDR decision each one defends
is named so a failing check points at a contract, not just a line.

#### Format identification (D5a)

- [ ] 6.1 Valid SPDX JSON and CycloneDX JSON are identified as SBOMs.
- [ ] 6.2 Valid Trivy JSON, Cortex JSON and Cortex CSV are each identified as their own dialect.
- [ ] 6.3 A declared `kind`/`format` contradicting the body → `declared_format_mismatch`, **never a
      silent override**. Includes the invalid combination `kind=sbom, format=trivy`.
- [ ] 6.4 Unknown vendor JSON, unknown CSV, a JSON object with `spdxVersion` but no SPDX structure,
      and an ambiguous body are each refused — `unrecognised_format` or `source_invalid`, never
      admitted as "probably a scanner report".

#### Cardinality and conversion (D5b, CONVENTIONS R5)

- [ ] 6.5 An **empty** Cortex array is refused (`empty_report`) **without indexing element zero** —
      the 0/1/>1 cardinalities, and 0 is the one that panics.
- [ ] 6.6 One-row and multi-row CSV reports preserve the expected finding count.
- [ ] 6.7 A malformed row can neither silently disappear nor become an accepted finding: it is
      counted in `findings_skipped` **and** the structure that contained it passed D5b. A report
      malformed at element 47 but valid at element 0 is refused, not skipped-and-filed.
- [ ] 6.8 Missing, duplicate and ambiguous component identities preserve EDR-IDENTITY-01 D6:
      exactly-one match resolves, anything else **abstains**. No invented identities.

#### Timestamp and idempotency (D3)

- [ ] 6.9 Same bytes + same effective timestamp → byte-identical output (property test: `Convert`
      is pure in `(bytes, observedAt)`).
- [ ] 6.10 No derivable timestamp and none supplied → `observed_at_underivable`. Present but
      unparseable or implausible → `observed_at_invalid`.
- [ ] 6.11 An identical resubmission creates **no** duplicate evidence: the `(source_digest,
      release_id)` lookup hits before conversion, `created=false`, `dedup_basis=source_digest`.
- [ ] 6.12 A genuinely new observation of the same artifact is **not** suppressed as a retry
      (`created=true`), and **the same source after a converter-version bump still dedups** —
      the defect the review found. `force_reconvert=true` is the only way to refile it.

#### Inventory and processing (D6, D10)

- [ ] 6.13 No SBOM for the release → `no_inventory_for_release`, naming what to upload first.
- [ ] 6.14 **No `inventory_not_ready` state exists** — asserted, not assumed: a test proves the
      inventory is queryable in the same transaction the SBOM is filed in, so the reason is
      deliberately absent from the enum. If SBOM parsing ever becomes async, this test fails first.
- [ ] 6.15 An inventory belonging to a **different release** cannot satisfy the precondition.
- [ ] 6.16 A successful upload is distinguishable from downstream completion: a terminal receipt
      says `filed`, **never** "correlated", and carries `next_checks`.

#### Immutability and recovery (D13)

- [ ] 6.17 Invalid input creates **no** evidence row and **no** outbox note — only a `rejected`
      receipt.
- [ ] 6.18 A conversion failing part-way through a large report leaves no partial evidence.
- [ ] 6.19 A duplicate upload follows the existing idempotent path (`200`, `created=false`), and
      byte-identical content aimed at a **different** release still refuses loudly with
      `duplicate_other_release`.
- [ ] 6.20 A downstream consumer failure after a valid upload is observable **and does not
      masquerade as an upload failure**: the receipt stays `filed`. (The consumer-side half of this
      is `OBS-HALT-1`, tracked separately — intake must not paper over it.)

**Approval gate:** all twenty green, plus group 1.4's byte-equality corpus and group 5's live
estate round. 6.5, 6.7 and 6.12 are the three that encode defects already paid for; if time
pressure forces triage, those three are not negotiable.

### Group 7 — The three verification points (review, second pass 2026-10-09)

Raised as pre-publication conditions on D3/D3a/D5b. Each is a test, and each defends a property
that a happy-path demo would not exercise.

- [ ] 7.1 **Concurrency, not just speed (D3).** `UNIQUE (fingerprint)` already exists; add the
      **partial** `UNIQUE (provenance_source_digest, subject_release_id, provenance_observed_at)
      WHERE provenance_source_digest <> ''` in the intake migration. Integration test
      (`-tags=integration`): **N concurrent identical submissions** of one converted source →
      exactly **one** evidence row, every caller receiving the same `evidence_id` with
      `created=false` for the losers. The write path must be `INSERT … ON CONFLICT`; a test that
      passes only because the goroutines happened not to interleave is not this test — drive it
      with a barrier.
- [ ] 7.2 **Same source, different supplied `observed_at` (D3).** Must **not** dedup: two evidence
      documents, because the caller asserted two distinct observations. Twin case: same source with
      a **derived** timestamp twice → dedups, since derivation is pure in the bytes.
- [ ] 7.3 **`force_reconvert` creates a generation, never mutates (D3a).** Under a bumped converter
      version: `201`, a **new** evidence id, and the prior document still present and byte-unchanged
      (assert its fingerprint and `filed_at`). Under an unchanged converter: `200`,
      `created=false`, `dedup_basis=content_fingerprint`, and the `detail` says reconversion
      produced identical bytes. Assert explicitly that **no row was updated or deleted** — this is
      an immutable store and the test is what keeps it one.
- [ ] 7.4 **The accepted-input contract matches the maintained converter (D5b).** A table-driven
      test over every row of D5b's table. The skip row must be exactly the script's line 77
      condition (`not cve or not (purl or name)`) and the coercion rows must match `num()`,
      `Unknown`→`""`, and empty `fix_versions` — asserted against the **script's own output** on the
      same fixtures, so the contract cannot drift from the oracle in either direction.
- [ ] 7.5 **Element 47 is a regression fixture, not a validation case (D5b).**
      `report/testdata/cortex-json-malformed-at-47.json` — the real 2026-10-05 export with element
      47 structurally broken and element 0 valid, committed with a provenance note. Asserts
      `source_invalid` naming index **47**. A general "invalid input is refused" test passes without
      ever reaching element 47, which is exactly how this class survived the first draft.

### Group 8 — The two approval proof obligations (review, third pass 2026-10-09)

The reviewer's standing condition: **evidence for the uniqueness-conflict response path, and for the
downstream effects of deliberate reconversion.** Neither is satisfied by a declaration. Approval is
gated on these, and the principle the review generalized applies throughout — *test the specific
counterexample that motivated the rule, not a broad success or failure condition*.

#### 8.1–8.2 The uniqueness-conflict response path (D3)

- [ ] 8.1 **A source-digest conflict must read as an ordinary duplicate, not a persistence
      failure.** Today `Save` resolves the benign case via `errors.Is(err, pgx.ErrNoRows)`
      (`store.go:82`) and sends everything else to `case err != nil` (`store.go:97`) as
      `"evidence: insert: …"`. A `23505` on the new constraint lands there — **a 500 where the API
      contract requires `200 created=false`.** Implement the constraint-name dispatch in D3 and
      test it with a **differing fingerprint**, which is the only case the existing handler cannot
      reach: same source bytes, same release, same resolved `observed_at`, converter bumped so the
      curated output differs. Expected: `200`, the existing `evidence_id`, `dedup_basis =
      source_digest`. The counterexample, not a generic duplicate test.
- [ ] 8.2 **The partial index must be inferable, and the conflict target must be the intended
      one.** Create it as a **named** partial unique index
      (`evidence_source_digest_release_observed_key … WHERE provenance_source_digest <> ''`) and
      assert against real PostgreSQL (`-tags=integration`) that: (a) a statement targeting it
      **without** restating the `WHERE` predicate fails to infer and errors — proving the predicate
      is load-bearing rather than decorative; (b) the dispatch keys on
      `PgError.ConstraintName`, so a future third constraint cannot be silently absorbed into the
      source-digest branch; (c) pass-through rows (empty `source_digest`) are **outside** the index
      and unaffected, which is what keeps `POST /evidence` behaviour unchanged.

#### 8.3–8.4 Downstream effects of deliberate reconversion (D3a)

- [ ] 8.3 **Occurrence cardinality across a reconversion — the measurement, not the assertion.**
      `faultline_matches` is keyed `(release_id, faultline_id, component_purl)` with **no evidence
      id** (`000001_knowledge.up.sql:53`), so the two cases must be measured separately through the
      full pipeline, not reasoned about:
      - converter change that leaves identity derivation alone → occurrence count **unchanged**
        (tuples collapse onto existing rows; re-processing is idempotent).
      - converter change that **alters** purl or ecosystem derivation → occurrence count **rises**,
        old rows stay active, both identities live on the same card and release.
      Record the before/after counts of `faultline_matches` and `COUNT(DISTINCT component_purl)`
      per `(release, faultline)`. The second case is KN-SCAN-4(b)'s shape — 87 of 87 rows on P1
      2026-09-17 — and is the *usual* reason a converter gets bumped, so it is the case that must be
      measured rather than the comfortable one.
- [ ] 8.4 **Nothing is retired implicitly.** Assert that a reconversion sets no
      `faultline_matches.retired_at`: retirement is *asserted, never inferred*
      (`000010_match_retired.up.sql`), so a new generation must not quietly supersede the old one.
      Then document, in TESTING.md beside the intake procedure, that `force_reconvert` is **not**
      routine remediation and that its occurrence delta is checked afterwards — the operational half
      of D3a, which no test can supply.

**Both obligations are open.** Until 8.1–8.2 are green the conflict path is specified and unproven;
until 8.3 is measured on a real estate, `force_reconvert` stays out of documented remediation
procedure. Neither blocks M1, which does not ship `force_reconvert`.

### Group 9 — D10 correction follow-through (2026-10-09, post-merge)

D10's "no correlation-complete signal exists" limit was stale on the day this change merged: PR #129
shipped `knowledge.release_correlation_completed.v1` on 2026-10-07, keyed by `sbom_id`. Verified
**SBOM-only** — one non-test caller (`app/correlate.go:314`), nothing in `app/scanner.go:274`.

- [ ] 9.1 **M2's receipt consumes the event for SBOMs instead of telling the client to poll.** A
      receipt for `kind: sbom` can reach a real `correlated` state. Needs a decision first on **who
      relays** the event to the receipt: Evidence must not poll Knowledge (D10's coupling argument
      stands), so the relay is Governance's or a dedicated consumer's. **Blocked on 9.3.**
- [ ] 9.2 **`next_checks` is the fallback, not the default.** Emit it for the kinds with no event
      (`vuln-report`, `vex`); for `sbom`, name the event. Test: a receipt for an SBOM and a receipt
      for a report carry **different** completion mechanisms, so a client cannot assume one.
- [ ] 9.3 **OPEN QUESTION for the owner of EDR-DELIVERY-01 N-M2** — should
      `ScannerReportService.ApplyIngest` publish the same event (`cause` extended, or a sibling
      event)? That would make `correlated` uniform across kinds and remove the polling fallback
      entirely. Not proposed here: the event's schema says it describes one SBOM, and widening a
      published integration-contract v1 belongs to its author. **This is the question that decides
      whether 9.1 and 9.2 are two code paths or one.**

## Section 2 — from `phase3-decision-scope-s1` (EDR-SYNC-01 step S1)

The scope API (S1, #223) passed its VM round on 2026-11-03. The GUI scope picker (#226) has not
had its VM check yet.

- [ ] 4.3 VM: open a finding on a release whose CVE is open on other projects; pick scope
  product; the preview lists the sibling projects by name; Raise & accept; the sibling's drawer
  shows "applied from another release" and the scoped proposal within a minute.

## Section 3 — project rename (EDR-KERNEL-01 D5)

The rename API and the Estate page's Rename form landed with unit, handler, proxy-gate and
store integration tests. The VM round is open.

- [ ] R.1 VM: rename a project with `PATCH /api/v1/projects/{id}` and the admin key; the answer
  carries the same id and product; the Estate page, a release's posture, the Watches page and
  a finding's decision scope preview show the new name with no restart.
- [ ] R.2 VM: a rename to a name another project of the same product carries is `409` and
  changes nothing; a product-scoped key is `403`.
- [ ] R.3 VM: the CI job uploads with the NEW name and lands in the renamed project (no new
  project appears under the product).

## Section 3a — project merge (EDR-KERNEL-01 D6)

The merge API (`POST /projects/{id}/merge`, Registry migration 8) and the Estate page's merge
offer landed with unit, handler, proxy-gate and store integration tests. The VM round is open.
Before it, one merge was done by hand on the VM (2026-12-07, by SQL after a backup), which is
the same write the API makes, without the audit row.

- [x] M.1 VM: pull, build, restart `themis@registry` (migration 8 runs) and `themis@dashboard`.
  PASSED 2026-12-21 (with migration 9).
- [ ] M.2 VM: in Estate, rename a test project to the name of another project of the same
  product; the page offers the merge and lists the releases that move; confirm; the target
  shows all releases, the source is gone, and a moved release's posture still shows its
  findings and decisions.
- [x] M.3 VM: a pair with the same release version in both: the preview lists it as
  `v<version> (as v<version>-merged)` and the button is on; the merge keeps both builds (the
  moved release under `<version>-merged`, same release id, its findings with it); Registry
  migration 9 adds `moved_new_versions` to the audit row (D6 C1b, owner 2026-12-21).
  PASSED 2026-12-21: a GUI merge of `<group>-typo/<image>` into `<group>/<image>`, both holding
  the same version, moved the source's release as `<version>-merged`; the audit row reads
  `moved_versions {<version>}`, `moved_new_versions {<version>-merged}`, actor `admin`.
- [x] M.4 VM: `registry_project_merges` has one row for M.2 with the source's id and name, the
  moved versions and the person. PASSED 2026-12-21 (the M.3 row).

## Section 3b — withdraw a wrong SBOM upload (EDR-EVIDENCE-01 D11)

VM round PASSED 2026-12-09 on a release whose only SBOM came from an old scan: withdraw 200;
Knowledge retired all 5,073 rows `evidence_withdrawn` at once; Governance followed one event per
row (about 5 minutes) and the posture went to 0. The correct SBOM (1,253 components) then
correlated in about 13 minutes: 1,090 rows of unchanged packages were restored, 727 new rows
opened, 3,983 stay withdrawn; posture 367 findings. The release stays in Estate (withdraw
removes an upload's findings, not the release).

- [x] W.1 VM: pull, build, restart `themis@evidence` (migration 7), `themis@knowledge`
  (migration 21), `themis@governance` and `themis@dashboard`.
- [x] W.2 VM: withdraw the wrong SBOM of a release (API or SBOM page); a second withdraw is
  `409`; the SBOM list shows it withdrawn.
- [x] W.3 VM: its match rows are retired with reason `evidence_withdrawn`; the release's open
  count drops; no row from a scanner report or another live SBOM is retired.
- [x] W.4 VM: upload the correct SBOM; components it lists again are restored; posture matches
  the new inventory.

## Section 3c — same module build verdict (EDR-VERDICT-01 D11, KN-MODULE-BUILD-1)

VM round PASSED 2026-12-15: the fence advanced to generation 7 at start and the sweep re-judged
all 37,143 live rows in about 20 minutes. 390 rows moved from open to `cleared_vendor_fix` at
the Inferred grade, every one with the reason "same module build as ...": `ruby-libs`,
`rubygems` and four bundled gems 48 each, `rubygem-did_you_mean` 32, `rubygem-json` 16,
`rubygem-openssl` 6, and four httpd sub-packages 12 each. Open modular rows went from 1,434 to
1,044. Two open rows still share a build with a cleared row of the same CVE (held back, not
yet read one by one).

- [x] B.1 VM: pull, build, restart `themis@knowledge`; its log says the verdict fence advanced
  to generation 7 and the process assesses.
- [x] B.2 VM: after the catch-up sweep, the three measured rows (`rubygem-openssl` on the
  patched release) are `cleared_vendor_fix`, grade `inferred`, and the reason names the
  interpreter of the same module build and the bound.
- [x] B.3 VM: the count of open modular rows that share a build with a cleared row of the same
  CVE drops from 376 to the rows rule 4 holds back (measured: 2). Reading those two rows is
  `KN-MODULE-BUILD-2`.
- [x] B.4 VM: no row of a plain (non-modular) rpm changed state in the sweep (the 390 Inferred
  clearances on the estate are exactly the 390 rows that carry the same-build reason; the
  Observed count was not recorded before the sweep, so this rests on the rule's own first
  precondition for those).

## Section 3d — a module build bound speaks only for its own vendor (EDR-VERDICT-01 D12, KN-VENDOR-BUILD-1)

Before the build (2026-12-15): 647 cleared modular rows of Red Hat packages; by who published
the bound they rest on: Rocky feed only 241, discovery feed and Rocky 96, Red Hat 208, discovery
feed only 82, others 20.

VM round PASSED 2026-12-15: the fence advanced to generation 8 at start and the sweep re-judged
all 37,143 live rows in under 30 minutes. Cleared modular rows of Red Hat packages went from 647
to 478 (344 Inferred, 134 Observed); 1,174 are open. By who published the bound a cleared row
rests on, after the sweep: Red Hat 374, discovery feed only 84, discovery feed and Red Hat 16,
all three 2, Red Hat and Rocky 2; Rocky only 0, discovery feed and Rocky 0.

- [x] V.1 VM: pull, build, restart `themis@knowledge`; its log says the verdict fence advanced
  to generation 8 and the process assesses.
- [x] V.2 VM: after the catch-up sweep, the measured `mod_http2` rows of the `httpd` CVE are
  `open`, and the reason names Red Hat's own bound, not the Rocky one (all 125 live `mod_http2`
  rows are open: 114 "below" one of five Red Hat bounds, 11 with no fix on record).
- [x] V.3 VM: no cleared modular row of a Red Hat package rests on a bound that only the Rocky
  feed published (241 and 96 before; 0 and 0 after).
- [x] V.4 VM: cleared rows of plain (non-modular) rpms are the same count before and after the
  sweep (Red Hat 252, Rocky 95, every group unchanged); rows of Rocky packages cleared by Rocky
  bounds stay cleared (135 before and after).
- [x] V.5 VM: record how many cleared modular rows still rest on a bound of unknown vendor
  (`KN-VENDOR-BUILD-2`): 84 rest on a bound only the discovery feed published.

## Section 3e — the fix list of a Finding (GOV-FIX-STALE-1, GOV-FIX-VENDOR-1, AI-MENTION-PURL-1)

- [x] F.1 VM: pull, build, restart `themis@knowledge`, `themis@governance`, `themis@intelligence`
  and `themis@dashboard`; run the one-time pass (`THEMIS_GOVERNANCE_REJUDGE_RANGES=1`, restart,
  unset) and record `fixes_restamped` from its log line. **Passed 2026-12-15**: the pass ran
  21 minutes over 2,287 undecided Faultlines and ended `done` with `fixes_restamped` 10,752,
  `raised` 1, `vendor_raised` 0, `rollforward_raised` 1, `skipped` 1; the switch was removed
  from the env file after.
- [x] F.2 VM: the measured Finding (the `httpd` CVE whose three packages were withdrawn) shows
  in the release list the fix of its open package, and none of the withdrawn packages' fixes.
  **Passed 2026-12-15**: the row shows the open module package with the Red Hat module build
  of its own stream (the build of Red Hat's build service, not another vendor's) and no fix of
  a withdrawn package.
- [x] F.3 VM: its drawer lists for the Red Hat package no module build labelled with another
  vendor. **Passed 2026-12-15**: the Fixes row holds one entry, the open module package's own
  stream build, labelled "(Red Hat)".
- [x] F.4 VM: an AI explanation of that Finding names no other vendor's build and carries no
  "unverified mentions" note for the package's own purl. **Passed 2026-12-15**: the explanation
  cites the package's whole purl (module build and `distro` qualifier) with no unverified note
  and names only the Red Hat fix build. The drawer's AI decision box reads "not asked: no
  carrier" (its one component is scope-class, EDR-ATTRIBUTION-01 D12), as designed.

## Section 3f — upload by routing build_id, with metadata (EV-INTAKE-BUILDID-1)

- [x] B.1 VM: pull, build, restart `themis@evidence`; evidence migration 8 applied
  (`intake_metadata` exists). PASSED 2026-12-21: table with its key, two indexes and the
  foreign key to `evidence`.
- [x] B.2 VM: an SBOM upload with `product=<P>&build_id=<project>:<image>:<tag>` and a
  `metadata` object for a project that does not exist yet answers `201`; Registry now holds the
  project `<project>/<image>` with release `<tag>`; the receipt echoes the metadata and
  `intake_metadata` holds one row for it. PASSED 2026-12-21: `filed`, project
  `vmcheck/b8-image` with release `b8-test-1` created, receipt and table both hold
  `{"job":"vm-check","run":"1"}`.
- [ ] B.3 VM: the same upload again answers `200` (dedup), creates no second project or release,
  and saves its own metadata row.
- [ ] B.4 VM: a scanner report with the same `build_id` files under the same release.
- [x] B.5 VM: refusals: `build_id=a:b` -> `400 build_id_invalid`; `metadata={"a":1}` ->
  `400 metadata_invalid`; none creates anything. PASSED 2026-12-21 (both refusals by name; the
  metadata table kept its one row).
- [ ] B.6 VM: a routing build_id beside `release_id` files under that release and keeps the
  build_id as a label only (owner change 2026-12-21; covered by unit tests, not yet run on the VM).
- [ ] B.7 VM: Estate shows what can be clicked (EDR-GUI-02 D19): column hints, bordered rows with
  a chevron, the version link and the Settings button; no short ids in the rows.

## Section 3g — name-only CVEs in the daily PSIRT mail (EDR-PSIRT-02 26.3)

- [ ] N.1 VM: after the next 08:00 mail, the mail has the part "New CVEs at High or above tied
  to your releases by name only" with a count and rows, or "None in this day."
- [ ] N.2 VM: the subject names the count when it is above zero.

## Section 3h — AI first look after an SLA breach (EDR-AITRIAGE-01 steps T1-T3)

- [ ] AT.1 VM: pull, build, restart `themis@governance`; governance migration 38 applied
  (`ai_triage_outcomes` exists); the log says `AI triage worker off`; `GET /ai-triage` answers
  `enabled: false` with the waiting count.
- [ ] AT.2 VM: with `THEMIS_GOVERNANCE_AI_TRIAGE_ENABLED=1` and a small
  `THEMIS_GOVERNANCE_AI_TRIAGE_DAILY_LIMIT`, the first pass records the skips (about the number
  of breached Findings that hold a vendor or rule proposal) and asks at most the limit, Critical
  first; every `proposed` row names an AI proposal that is still `proposed` on its Finding.
- [ ] AT.3 VM: no Finding gained a Position from it, and the `sla_breaches` count is unchanged.
- [ ] AT.4 VM: a second pass inside the same 24 hours asks nothing more (`daily_limit`).
- [ ] AT.5 GUI: on a release that holds a `proposed` outcome, the row shows "AI triaged", the
  filter "AI triaged (n)" keeps only those rows, and the decision page shows "after SLA breach"
  beside the AI proposal.
- [ ] AT.6 VM: with `THEMIS_COMMUNICATION_AI_TRIAGE_MAIL_AT` set a few minutes ahead, one mail
  "Themis AI first look" reaches the operations list with the day's counts; a restart of
  `themis@communication` sends no second one.

## Gate

- [ ] G.1 `make check` green after the last test lands; then archive this change.
