# Tasks — phase3-image-rebuild

No `specs/` deltas — archive with `openspec archive phase3-image-rebuild --skip-specs -y`.
Every step waits for the owner's go and lands as its own PR.

## Group 0 — Record

- [x] 0.1 EDR-REBUILD-01 merged (PROPOSED, D1 to D46); backlog item `COMM-REBUILD-POLICY-1`.
- [x] 0.2 Owner choices 1 to 4 and 6 to 10 answered; choice 5 (connector repository) is asked
  again at R5.

## Group 1 — R1 installation policy (owner go 2026-11-27)

- [x] 1.1 Domain: `RebuildPolicy` with the seven fields of D2, defaults, validity, mode order and
  `LowestRebuildMode` (D17), `EvaluateRebuild` with `counted_because` (D34). 100% coverage.
- [x] 1.2 App: `RebuildPolicyService` (read, change with a named actor, history). 100% coverage.
- [x] 1.3 Store + migration 28 (up / down): policy in force, version counter, history in one
  transaction; integration test.
- [x] 1.4 API: `GET` / `PUT /rebuild-policy`, `GET /rebuild-policy/history`; admin to change;
  a field left out is refused; wiring; tests.
- [x] 1.5 `make check` and `make vet-tags` green.
- [x] 1.6 VM check PASSED 2026-11-28: defaults at version 0, two changes, a refused change
  (field left out, 400), history newest first. A read-only key was not tried on the VM; the
  handler tests cover it. Result in the EDR, "Step R1 as built".

## Group 2 — R1a Product and Release overrides (owner go 2026-11-28)

- [x] 2.1 Domain: `ResolveRebuildPolicy` (nearest wins whole, mode ceiling of D17). App: set,
  read, remove, history, list, in force for a Release. 100% coverage.
- [x] 2.2 Store + migration 29 (up / down): three scope kinds, removal kept in the history,
  version counted per scope across removals; integration test with concurrent changes.
- [x] 2.3 API: `/rebuild-policies`, `/products/{id}/rebuild-policy`, `/releases/{id}/rebuild-policy`
  (+ `/history`, `/in-force`); admin or the Product's key to change; tests; `make check` parts
  and the dashboard's generated API types green.
- [x] 2.4 VM check PASSED 2026-11-28: a Product policy and a Release policy, the in-force read
  for two releases at each stage, the list, both removals, the history. Result in the EDR,
  "Step R1a as built".
- [x] 2.5 GUI page for the policies (`GUI-REBUILD-POLICY-1`): built 2026-11-30, see group 10.

## Group 3 — R2 part 1: the judgement as a read (owner go for R2 2026-11-28)

- [x] 3.1 Knowledge: `FixStandingOf` (known / none / unknown from the recorded verdict),
  `GET /releases/{id}/fix-verdicts`, store read of the live match rows; unit and integration
  tests. No migration.
- [x] 3.2 Governance domain: `ResolveRebuildTag` (D4), `EffectiveRebuildMode` (D17),
  `RebuildOutcome`, skip counts on `EvaluateRebuild`. 100% coverage.
- [x] 3.3 Governance app and adapters: Registry tag read per level, Knowledge fix-verdict
  client, `RebuildFacts` store read, `RebuildEvaluationService`; the in-force read carries the
  tag and the effective mode. No migration.
- [x] 3.4 API: `GET /releases/{id}/rebuild-evaluation`; `tag`, `effective_mode`,
  `effective_mode_set_by` on the in-force read; tests; lint, vet-tags, clean-arch, arch-test
  and the dashboard's generated API types green.
- [x] 3.5 VM check PASSED 2026-11-28 (second run, after 3.6): no tag, `rebuild:ask` and
  `rebuild:auto` on the Release, `rebuild:off` on its Product, tags removed; the judgement of a
  real Release (596 open occurrences, 92 counted, skip counts add up). The first run found the
  defect of 3.6. Result in the EDR, "Step R2 part 1 as built".
- [x] 3.6 Fix from the VM check: the Registry client reads each level's own tags from the tag
  reads, and refuses an answer with no `tags` field (the single-entity views do not carry
  tags; backlog `RG-VIEW-TAGS-1`).

## Group 4 — R2 part 2: triggers, decision record, events (same owner go)

- [x] 4.0 `KN-BEHIND-MODULE-1` settled for the judgement (owner decision 2026-11-28: do not
  count, show as own group): Knowledge answers `fix: other_stream`, Governance never targets it
  under `fix_required` and lists it in `other_stream`. No migration.
- [x] 4.0a VM check of 4.0: on the checked Release the 92 counted entries split into counted
  and `other_stream` (expected about 48 and 44). PASS 2026-11-28: 48 and 44, groups add up to
  596 (EDR "VM check of this change").
- [ ] 4.0b Sample the `other_stream` fix answers by hand: Knowledge gives 379 of 563 on the
  checked Release. Read 20 across packages and confirm each has no reachable bound (backlog
  `KN-OTHER-STREAM-SAMPLE-1`).
  2026-11-28: 20 of 39 packages read, all right (shape b, one Perl module stream). The other
  19 packages are still to read.
- [x] 4.1 Settle the open points of "Step R2 part 1 as built" that touch the event contract:
  the event keeps the list `fixed_versions`; `fix_source` stays `knowledge_verdict` (EDR "Step
  R2 part 2 as built").
- [x] 4.2 Trigger queue `rebuild_triggers`, written in the same transaction as the
  `release_evaluated` note (cause `new_sbom`) and the `fix_available` note; a worker that
  judges off the inbox transaction, every 30 seconds.
- [x] 4.3 Decision record `rebuild_decisions` with the frozen facts (D27, D29); migration 30,
  reversible. Read `GET /releases/{id}/rebuild-decisions`.
- [x] 4.4 Events `governance.rebuild_requested.v1` and `governance.rebuild_recommended.v1`
  with frozen schemas and contract tests; Communication's consumer ignores event types it does
  not know (its `default` case), confirmed in the code.
- [x] 4.5 VM check: migration 30 applies, a forced trigger is judged, a tagged Release gives a
  decision and one event, an untagged one gives `none` with the reason, nothing is sent out.
  PASS 2026-11-28 (EDR "VM check of part 2").
- [ ] 4.6 See one trigger written by a real event on the VM (a new SBOM or a real
  `fix_available`), and its outcome on the decisions read (backlog `GOV-REBUILD-TRIGGER-LIVE-1`).

## Group 5 — R2a build profile (owner go 2026-11-28, all three parts)

- [x] 5.1 Registry domain and app: the profile checks (JSON object, 16 KiB, 5 levels, no key
  named like a secret), records with revision, actor and digest, removal as a record, and the
  resolved profile of a Release (own, else the Project's, never merged).
- [x] 5.2 Registry store and API: migration 6 `registry_build_profiles`, reversible; `GET`,
  `PUT`, `DELETE` on Project and Release, and `GET /releases/{id}/build-profile/resolved`.
- [x] 5.3 Governance: the worker reads the resolved profile when a judgement would ask for
  something; "no profile, no request"; `recommend_reason`, `build` and `build_profile` on the
  decision, the two events and the decisions read; schemas and contract tests updated.
- [x] 5.4 GUI: the build profile card on the Estate page of the current GUI, with the
  no-secrets rule on the form.
- [x] 5.5 Gates: unit tests, `make vet-tags`, `make lint`, `make clean-arch`, `make arch-test`,
  Registry and Governance integration tests on embedded Postgres.
- [x] 5.6 VM check: Registry migration 6 applies; a Project profile is saved and read back; a
  profile with a secret-like key is refused; a forced trigger on a tagged Release gives a
  decision with `build`; with the profile removed the decision says `no_build_profile`.
  PASS 2026-11-28 (EDR "VM check of R2a").
- [x] 5.6a The same card in the React GUI (`/next/`), which is the GUI in daily use; #280 had
  it in the old GUI only. Component tests, `npm run check`, bundle rebuilt.
- [x] 5.7 Look at the build profile card in the React GUI on the VM. PASS 2026-11-28 after
  #281: the card shows for a picked Project, and the owner saved and removed a profile through
  it (EDR "VM check of R2a").

## Group 6 — R3 Communication acts on the events (owner go 2026-11-28 for R3 to R6)

- [x] 6.1 Switch `THEMIS_COMMUNICATION_REBUILD_OPEN_FROM` (`evaluation` default, `decision`).
- [x] 6.2 Communication migration 12: cycle origin and frozen decision, `rebuild_requests`,
  `rebuild_holds`, `release_last_sbom`; down and up tested.
- [x] 6.3 Consume `governance.rebuild_requested.v1` and `rebuild_recommended.v1`; join an open
  cycle (D20), cool-down hold, new intent id per try (D40).
- [x] 6.4 Request rendered once as `themis.rebuild.requested.v1`, same bytes on every retry
  (D36); unsigned route refused at startup and at send time (D42); Jenkins sender as one
  connector (D43).
- [x] 6.5 Status call on `POST /callbacks/ci-rebuild` (`submitted`, `refused`, `uncertain`),
  three refusals close the cycle, mails, the 24 hour silence sweep.
- [x] 6.6 Person actions: read the cycle, settle, request again, stop.
- [x] 6.7 `communication.rebuild_cycle_closed.v1` and Governance trigger type `cycle_closed`
  (Governance migration 31, second bus cursor) (D21).
- [x] 6.8 `make vet-tags`, lint, clean-arch, arch-test, unit and store tests green.
- [x] 6.9 VM check PASS 2026-11-30 for: switch `decision`, join of an open cycle, stop, closure
  to Governance, a cycle opened from a decision with one request. Still open under 9.1: signed
  webhook route, status call, refusal, uncertain and settle.

## Group 7 — R4 mode ask: the standing recommendation and "start rebuild" (same owner go)

- [x] 7.1 Governance migration 32: state of a recommendation, approval, one standing per
  Release; outcome `unchanged`, trigger type `mode_changed`; down and up tested.
- [x] 7.2 Trigger worker: unchanged, supersede, withdraw, expire first, hold after approval
  (D41, D44).
- [x] 7.3 Approval `POST /rebuild-recommendations/{decision_id}/approve` with the policy lock,
  fresh tags, fail closed (D15, D22, D45, D46); read `GET /releases/{id}/rebuild-recommendation`.
- [x] 7.4 Expiry sweep and `governance.rebuild_recommendation_expired.v1` (D26, D32).
- [x] 7.5 Communication: closure said for every decision cycle; notices name the decision,
  the replaced one and the expiry (D45).
- [x] 7.6 React GUI: "Rebuild recommendation" card with "Start rebuild" on the Release page;
  component tests, `npm run check`, bundle rebuilt.
- [x] 7.7 `make vet-tags`, lint, clean-arch, arch-test, unit and store tests green.
- [x] 7.8 VM check PASS 2026-11-30: standing, `unchanged`, approval with its record, hold ends
  at the closure, new recommendation after it. The GUI card by eye is under 9.1.

## Group 8 — R5 reference build connector (same owner go)

- [x] 8.1 Nested Go module `connectors/jenkins-rebuild` (standard library only, imports no
  Themis code); own repository later (`CONN-REBUILD-OWN-REPO-1`).
- [x] 8.2 Signed event intake with the durable record first (D12) and the required checks
  (D18): type, age, allow-list per Product and Project, parameter schema per job.
- [x] 8.3 Value rules with a command-syntax test per rule (D31).
- [x] 8.4 Stored states, per-intent claim with counter, recovery pass, "ask before calling
  again" (D37, D39).
- [x] 8.5 Jenkins client: submit as form parameters, search of queue and builds in two
  passes, credential check that fails closed (D33).
- [x] 8.6 Status call to Themis, sent again until confirmed (D28).
- [x] 8.7 README, example configuration (loaded by a test), `make connector-check` in
  `check` and `check-ci`.
- [ ] 8.8 Run against a real Jenkins (`CONN-REBUILD-REAL-JENKINS-1`), part of R6 step 7.

## Group 9 — R6 VM check (handed to the owner 2026-11-28)

- [ ] 9.1 VM check. PASS 2026-11-30: migrations, switch, recommendation, approval, join, stop,
  closure, decision cycle, the GUI card by eye, cleanup (EDR "Step R6"). Still open:
  connector on the VM with a signed route and its status call, a real Jenkins build with SBOM
  and comparison, refusal and settle, "Start rebuild" pressed in the GUI.
- [ ] 9.2 After a pass: move the default of `THEMIS_COMMUNICATION_REBUILD_OPEN_FROM` to
  `decision` (`COMM-REBUILD-OPEN-FROM-1`).

## Group 10 — The rebuild policy in the GUI (owner go 2026-11-30, `GUI-REBUILD-POLICY-1`)

- [x] 10.1 Page "Rebuild policy": list of all policies in force, installation form, history.
- [x] 10.2 Estate: the form for a product and for a release, with remove and "in force".
- [x] 10.3 Component tests, `npm run check`, bundle rebuilt.
- [ ] 10.4 The owner's look on the VM (`GUI-REBUILD-POLICY-CHECK-1`).

## Group 11 — Build connection of a Product in the GUI (owner 2026-11-30, D47)

- [x] 11.1 Registry: build connection record per Product with history, migration 7 (up and
  down), `GET/PUT/DELETE /products/{id}/build-connection`, `GET /build-connections`.
- [x] 11.2 Connector: rules read from Themis at start and on a timer, one source of rules,
  fail closed on a failed read and on a credential that does not fit, `rules` on `/status`.
- [x] 11.3 React GUI: "Build connection" form on the Estate page for a product; component
  tests, `npm run check`, bundle rebuilt.
- [x] 11.4 `make vet-tags`, lint, clean-arch, arch-test, `make connector-check`, unit and
  store tests green.
- [ ] 11.5 VM check: Registry migration 7, the form by eye, the connector reading the rules
  (`GUI-BUILD-CONNECTION-CHECK-1`), together with 9.1.
