# EDR-KERNEL-01 — Shared Kernel (M2) Realization

Status: **Grilled — ready for issue breakdown** (4 decisions locked; D5 added 2026-11-24; D6 added 2026-12-07)
Date: 2026-07-14
Author: architecture grilling session

## Purpose

Engineering Decision Record for the **Shared Kernel** — the shared foundation built **before** the four
bounded contexts (Phase-3 sprint M2). Its first job is to resolve the forward dependency left open by
`EDR-EVIDENCE-01` (D5): **who owns the Product → Project → Release → Artifact identity** that Evidence's
`SubjectRef` validates against. Ground rule: **ADR wins; the PoC (`internal/`) is reference only.**

## Realizes (ADR traceability)

- **Constitution:** CON-0001 (single ownership), CON-0011 (bounded contexts = unit of ownership),
  CON-0014 (business capability separation)
- **Domain:** DOM-0027 (stable identity), DOM-0028 (aggregate relationships preserve ownership),
  DOM-0029 (global vs release-scoped state), DOM-0032 (business relationships are explicit);
  Book II Ch.4 (Products/Projects/Releases)

## Grilled against (PoC reference slice)

`internal/domain` (`version.go`, product/project/version model) and the `products` / `projects` /
`versions` / `artifacts` schema.

---

## Decisions (resolved)

### D1 — Split structural identity from governance state; ADRs held on top (K-Q1)

The **shared registry** (Shared Kernel) owns **only the structural identity** of
Product → Project → Release → Artifact — names, versions, membership, image digests — and holds **no
security state**. **Governance retains full ownership of Findings, Enterprise Positions, and release
security posture** (Book II §4.4; Domain Invariant 4; DOM-0022): the Release remains the governance
boundary, and Governance *references* the release identity and hangs its release-scoped state off it.

**ADR consistency (ADR stays on top):** CON-0001 (single owner) — identity and governance-state have
distinct single owners ✓; DOM-0029 (global vs release-scoped) — this split **is** that distinction, so it
*realizes* the ADR rather than bending it ✓; Book II §4.2/§4.3 (Products/Projects don't own
findings/positions) ✓; Domain Invariant 4 (Release = governance boundary) unchanged ✓. Also respects the
one-way flow: the registry sits above all four stages, so upstream Evidence referencing it never depends
on downstream Governance.

*Rejected:* Governance owns the whole hierarchy (identity + state) — forces upstream stages (Evidence) to
depend on a downstream context, violating the directional model.

### D2 — No Artifact entity; Evidence's subject is the Release; image digest is provenance (K-Q2)

The domain model has **no Artifact/image concept**: the ubiquitous language (Book II §2.3) and hierarchy
(§4.1) stop at **Product → Project → Release**, and the Release is the boundary. Per **ADR-wins**: the
registry owns **Product → Project → Release only**; Evidence's `SubjectRef` targets the **Release**; the
**image digest is recorded as provenance on the Evidence record** (Book II §5.7 — "Evidence retains
provenance"), never modeled as a business entity and never stored as the image itself. Users register
Products/Releases (few, deliberate); the digest rides along per upload — **zero per-build burden, zero
image storage**.

*Rejected:* Artifact as a first-class registry entity with Evidence pointing at it (the PoC's `artifacts`
table shape) — the PoC has it, but the domain model does not; ADR wins. Also heavier and drifts toward
per-build identity. This decision **corrects an earlier PoC-influenced lean** — the ADR check overrode it.

**Downstream note:** update `EDR-EVIDENCE-01` D5 — `SubjectRef` validates a **Release**, and the image
digest becomes an Evidence provenance field (not an Artifact reference). *(Applied.)*

### D3 — Minimal Shared Kernel: registry + universal value-nouns + base primitives (K-Q3)

**Admission rule** — a member enters the Shared Kernel only if it is (1) used by every stage, (2) stable,
(3) not owned by any context, and (4) behavior-free. **Residents:** the Product → Project → Release
registry (D1); universal value objects — **CVE-ID** (canonical/normalized), **PURL**, **content
fingerprint (SHA-256)**, **CVSS** (score + vector), **Severity**; base primitives (typed-ID/UUID helper,
clock). **Excluded:** context-owned aggregate IDs (EvidenceID, FaultlineID, FindingID) and any business
behavior — those live in their owning context and are only referenced.

*Rejected:* a fat shared kernel holding context-owned entities or shared business logic — becomes exactly
the "central shared repository" ADR-CON-0001 forbids.

### D4 — Event envelope in the kernel; delivery machinery in M5 (K-Q4)

Split the event plumbing: the **integration-event envelope** (id, type, occurred-at, source context,
subject/aggregate ref, payload schema ref, correlation-id) is a stable, behavior-free contract →
**Shared Kernel** (ADR-BCK-0046). The **outbox runner + relay + event bus** have behavior → **Event
Infrastructure (sprint M5)**, a shared platform, not the kernel (honors D3's behavior-free rule).
**Specific event types** (`EvidenceRegistered`, …) are owned by their publishing context, not the kernel.
The Evidence D7 outbox becomes the reusable M5 component.

*Rejected:* putting the outbox mechanism in the kernel — it has behavior, violating D3 and blurring the
domain-kernel / platform-infrastructure boundary.

### D5 — A project's name can be corrected; its identity cannot (2026-11-24)

A project registered under a wrong name (a CI job's find-or-create with a mistyped or
mis-derived name) used to need a delete and a re-upload, which loses every decision made on it.
`PATCH /projects/{id}` with `{"name": …}` now changes the **name only**. The id and the owning
product are immutable, and nothing else moves.

Why this is safe: every other context keys the project by **id** and reads the name live from
Registry over the read seam — Governance (findings, positions, decision scope `project`, watches),
Evidence, Knowledge, Communication (delivery intents carry `project_id`) and the dashboard. No
context stores the name, and none caches it. So a rename is visible everywhere on the next read,
with no event and no restart.

Rules:

1. **Uniqueness is unchanged.** The name stays unique per product, case folded, by the same
   index `(product_id, lower(name))` that find-or-create relies on (EDR-INTAKE-01 B4). A name
   another project of the product carries is `409` and the row is unchanged. A case-only change
   (`alpha` → `Alpha`) is the same row and is allowed. Two concurrent renames to one name cannot
   both win: the index decides inside the `UPDATE`.
2. **Admin key only.** A product-scoped key (the CI bot) only needs find-or-create; a bot that
   could rename would quietly move every later upload's name. The dashboard proxy holds the same
   rule for the operator, because it forwards with the admin node key (EDR-GUI-01 D4/D11).
3. **Find-or-create follows the new name.** After a rename, a CI job that still sends the old
   name finds nothing and **registers a new project** under the old name. The job must be changed
   with the rename. This is not guarded in code: refusing the old name would break a legitimate
   later project of that name.
4. **What does not change:** text already sent (Jira tickets, mails, Teams cards) keeps the name
   it was rendered with. That is history, not state.
5. **The GUI asks before it renames** (owner's ask, 2026-12-09: the Rename button looked dead
   while the box still held the current name). The Estate card shows the current name, an empty
   box for the new one, the reason the button is off (no admin key, no name typed, the same
   name), and a confirm step "<old> will be renamed to <new>" with Yes and Cancel. Only the
   confirm sends the `PATCH`.

*Rejected:* a rename history table — no consumer needs the old name today, and the request log
records the call; add it when one does. Renaming products — not asked for; the same reasoning
applies if it is.

### D6 — A project can be merged into another project of the same product (2026-12-07)

D5 refuses a rename to a name another project of the product carries (`409`). The owner hit
it on the test VM: a CI job had once sent a slightly different name, find-or-create made a
second project, and one real project's releases sat under two rows. The owner expected the
project to move under the existing one.

`POST /projects/{id}/merge` with `{"into": <target id>, "actor_id": <person>, "dry_run": bool}`
moves every release of the source (`{id}`) under the target and removes the emptied source.

Why it is a Registry-only write (checked in the code, main 7c9fd92): `releases.project_id` is
the only place that says which project a release is in. Governance has no project id column;
findings, positions, watches, decision scope `project` (EDR-SYNC-01) and roll-forward siblings
read the owner live from Registry, like the name in D5. Evidence and Knowledge key by release.
Communication keeps a project id on delivery intents and rebuild cycles as a record of what
was sent; that is history, like a sent ticket's text (D5 rule 4), and an open rebuild cycle
keeps the old id until it closes.

Rules (owner picks C1–C3, 2026-12-07):

1. **Same product only.** Across products is `409`: it would change whose estate a release is.
2. **A version both projects have is kept twice; the moved one is renamed (C1b, owner
   2026-12-21; replaces C1a "refuse the whole merge").** Two release rows each carry their own
   evidence, findings and decisions, so they are never folded. The source's release keeps its id
   and moves under `<version>-merged` (then `-merged-2`, … when that name is taken in either
   project). The dry run lists the clashing versions and each moved release's `new_version`;
   the rename runs first, while the release is still under the source, in the same
   transaction. The unique index `(project_id, version)` stays the last word (`409`). Why the
   change: on the test estate a CI typo had put a second, NEWER build of the same version under
   a second project name; C1a left no way to merge it short of hand SQL.
3. **The source's own settings stop applying (C2).** Its own tags are removed with it; its own
   CR/IR/AR and build profile rows stay in their append-only tables as history and are no
   longer read. The target's own settings stay. A moved release keeps its own settings. The
   dry run names what stops applying.
4. **The emptied source row is removed, with no alias (C3).** A CI job that still sends the
   old name registers a new project under it, as after a rename (D5 rule 3). Change the job.
5. **Admin key only**, like D5 rule 2, and the dashboard proxy holds the same rule; the body's
   `actor_id` must be the signed-in operator (EDR-GUI-01 D13).
6. **One audit row per merge** in `registry_project_merges` (Registry migration 8): product,
   source id and name, target id and name, moved release ids and versions (and, since
   migration 9, each one's new version, `''` when unchanged), dropped tags,
   whether CR/IR/AR or a build profile stopped applying, the person, the key, the time. Since
   the source row is gone, this is the only place that still knows it existed.
7. **Race safety.** Both project rows are locked `FOR UPDATE` (in id order) before the state
   is read and judged. A release registered meanwhile waits on that lock and then lands on the
   target, or fails on the removed source; it cannot slip past the clash check.

What follows the releases with no other change, and is wanted: a project-scope decision of the
target now covers the moved releases and the other way round, applied on the next evaluation and
never over a local decision (EDR-SYNC-01); roll-forward proposes (never copies) between the new
siblings (EDR-ROLLFORWARD-01).

GUI: when the Estate Rename answers `409`, the page offers "Move the releases of A into B
instead?" with the dry run (releases that move, with `v1.0 (as v1.0-merged)` for a renamed one, settings that
stop applying, a note on clashes) and a confirm button.

Undo is by hand from the audit row: re-create the source project with its id and name, then
move the listed release ids back, and give a renamed one its old version again. The source's
own CR/IR/AR and build profile rows were never deleted, so they apply again once its id is back;
its tags come back from `dropped_tags`. As one transaction (`:seq` = the merge's audit row):

```sql
BEGIN;
CREATE TEMP TABLE m AS SELECT * FROM registry_project_merges WHERE seq = :seq;
-- refuse if a later merge moved one of these releases again (undo newest first)
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM (SELECT m.target_project_id tgt, unnest(m.moved_release_ids) id FROM m) x
             LEFT JOIN releases r ON r.id = x.id WHERE r.project_id IS DISTINCT FROM x.tgt) THEN
    RAISE EXCEPTION 'a release of this merge was moved again later: undo the later merge first';
  END IF;
END $$;
INSERT INTO projects (id, product_id, name) SELECT source_project_id, product_id, source_name FROM m;
UPDATE releases r SET project_id = x.src, version = x.old
FROM (SELECT m.source_project_id src, unnest(m.moved_release_ids) id, unnest(m.moved_versions) old FROM m) x
WHERE r.id = x.id;
INSERT INTO registry_tags (entity_kind, entity_id, tag) SELECT 'project', source_project_id, unnest(dropped_tags) FROM m;
COMMIT;
```

The insert of the project stops the whole undo if the old name was registered again meanwhile
(the unique name index). Take `pg_dump -t projects -t releases -t registry_tags
-t registry_project_merges` before a merge for a full fallback.

**VM check 2026-12-21 (C1b):** a merge of two projects that both held the same version kept
both builds; the moved one reads `<version>-merged` and the audit row carries both names
(`phase3-pending-tests` M.1, M.3, M.4). Positions that spread by project scope after the merge are
recorded decisions and are not taken back. No undo endpoint: not asked for; add it when a merge
is undone more than once.

*Rejected:* making the rename itself merge on a clash — a typo in the Rename box would move
every release of a project with no question asked. Folding two releases of the same version
(C1 option c) — work across Governance and Evidence for a case the owner has not met. Keeping
the old name as an alias for find-or-create (C3 option b) — one more table and a change to
B4 find-or-create; a CI job change is the cheaper fix.

---

## Grilling complete

All open questions resolved (D1–D4). One cross-cutting hand-off: the outbox **machinery** belongs to
**Event Infrastructure (M5)**, seeded by Evidence's D7; the kernel provides only the event **envelope**
contract.

## Traceability → issues

Suggested delivery: an OpenSpec change `openspec/changes/phase3-shared-kernel/`.

| # | Issue | Realizes |
| --- | --- | --- |
| KERN-01 | Scaffold `internal/kernel` module + admission-rule doc; arch-test: kernel imports nothing from any context | D3 · CON-0001 |
| KERN-02 | Universal value objects — CVE-ID (canonical/normalized), PURL, ContentFingerprint (SHA-256), CVSS (score + vector), Severity (+ validation + tests) | D3 · CON-0006 |
| KERN-03 | Base primitives — typed-ID/UUID helper, clock | D3 |
| KERN-04 | Registry domain — Product/Project/Release aggregates (identity + structure only, no security state); invariants (project ∈ product, release ∈ project) | D1 · DOM-0028/0029 |
| KERN-05 | Registry persistence + API — products/projects/releases tables; register + lookup use cases; `ReleaseExists` query backing Evidence `SubjectRef` | D1 · BCK-0048 |
| KERN-06 | Integration-event **envelope** contract (value shape + JSON schema) in the kernel | D4 · BCK-0046 |
| M5-seed | Outbox runner + event bus as **Event Infrastructure (M5)** — reusable component seeded by Evidence D7 (tracked for M5, not a kernel issue) | D4 · BCK-0041 |
