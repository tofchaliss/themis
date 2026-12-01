# EDR-PSIRT-02 — PSIRT intelligence and triage: a stored world index, candidates, and cases

Status: **PROPOSED — 2026-12-01, revision 6 the same day.** Design only, nothing is built. The
owner answered the four framing questions (section 3). Revisions 1 to 5 were each reviewed and
each sent back to revise before approval — the first two on the owner's side, the rest by the
independent design review. Revision 2 took in the first review and five policy answers
(section 3.1), revision 3 took in the second review and two more answers (section 3.2),
revision 4 took in the third review and raised two new owner choices, O7 and O8 (section 3.3),
revision 5 took in the fourth review and corrected the event payload casing (section 3.4), and
**revision 6 takes in the fifth review (section 3.5), which repeated the fourth's claim that
this record cites Knowledge paths that do not exist. They exist, in committed `HEAD` and
identically on `main`; section 3.5 carries the commands that show it and the trap that most
likely caused the misreading.** No new owner choices. Each step in section 6 waits for the
owner's go.

**On the revision number** (fifth review, a fair editorial point). The task of each round asks
for "revision 4". This is **revision 6** because there have been three review rounds since
revision 3, not one: revision 4 took in the third review, 5 the fourth, 6 the fifth. The number
counts revisions of this document, which is what sections 3.1 to 3.5 are a record of; renumbering
each round back to 4 would overwrite two rounds of settled findings and leave the §3.x sections
unable to say which review they answered. The alternative — one section per review, numbered by
review — is what sections 3.1 to 3.5 already are.
Date: 2026-12-01
Author: the design discussion of 2026-12-01 (thread "Redesign PSIRT intelligence and triage").
Builds on: EDR-PSIRT-01 (the early alert and the bulletin register), EDR-KNOWLEDGE-01 (D5),
EDR-INCIDENT-01 (watches), EDR-GOVERNANCE-01 (D5, the Finding seam). Revision 4 adds the
contracts it has to name: EDR-EVENTBUS-01 (D5-D7, D9), EDR-VERDICT-01 (D2, D5, D7),
EDR-SECURITY-01 (F1), EDR-DELIVERY-01 (N-M0), EDR-EVIDENCE-01 (D3), EDR-SCORING-01 (7.1),
EDR-CORRELATION-01 (D3).

## 1. Why this record exists

**What happened (2026-11-30, test VM).** The owner looked for one CVE in the PSIRT alert table
and it was not there. The CVE was 11 days old and had a High source score. The read answered
`older_not_read: 14457`: the world published about 16,500 CVEs in the 30-day window, and the
read keeps only the newest 2,000 (10 pages of 200). The same read skipped 660 CVE.org lookups.
Backlog `PSIRT-WINDOW-1`.

**Why a bigger page is not the fix.** The page is 200 on purpose: a wide window at NVD's full
page size came back as a stream reset (measured 2026-10-21; `nvdPublishedPageSize` in
`internal/knowledge/adapters/feed/nvd_client.go`, the greenfield feed client — **not** the frozen
`internal/adapter/nvd/`, which the fifth review mistook it for; section 3.5). And
the owner's review of 2026-12-01 names the real fault: the alert does **discovery, product
matching, assessment and showing in one page read**. A larger limit moves the failure further
out. It does not remove it.

**The owner's six findings (2026-12-01), accepted:**

| | Finding | Today |
| --- | --- | --- |
| A | Discovery is tied to the Overview page | Nothing is found unless a person opens the page |
| B | NVD is the only way in | CVE.org only fills gaps; vendor advisories do not start an alert |
| C | Name matching is too weak | A name match with a few spelling rules; no stored aliases |
| D | Version is not evaluated | A name hit ignores the version |
| E | Nothing is stored | No first-seen date, no history, no record that a window was covered |
| F | Only Critical and High are kept | An unscored or Medium CVE is dropped at the read |

## 2. What Themis already has (do not build it twice)

The review proposed a set of new entities. Most of them exist in the engine under other names.
A second copy would give two systems that disagree, so this design **reuses** them.

| Proposed entity | Themis today | Used as |
| --- | --- | --- |
| SecurityIssue | The Faultline card has its own id, but today every card is made from a CVE | The full record of an issue that is relevant to us. The issue identity itself becomes independent of the CVE (D11) |
| SourceRecord, SourceEvidence | The card's source Proposals: one per source, append-only, each score kept with its source | Unchanged |
| ProductOccurrence | The release inventory in Evidence | Unchanged |
| IssueAssociation with version | The engine match: purl, per-ecosystem version ranges, vendor statements, carrier or scope | The only place a version verdict comes from |
| ComponentAssessment, PSIRTPosition | Finding and Position in Governance, with history. A Finding is one CVE on one release | Unchanged. It is **not** the PSIRT Case (D7) |
| PSIRTCase | Nothing | New in Governance (D7, D13, D14) |
| KEV, EPSS, OSV, vendor feeds | Existing feeds and sweeps | Unchanged |
| NotificationRecord | Communication (mail, Teams, tickets) | Gains one route (D9) |

**The real gaps are five** (it said four through revision 3, while already listing five — the
fifth arrived with D11 in revision 2 and the count was not corrected; third review):

1. Discovery runs only on a page view and stores nothing (A, E, F).
2. A candidate is only shown; it never becomes a card the engine can judge (D).
3. There is no alias list a person can confirm (C).
4. There is no PSIRT Case: nothing holds one issue across products, with an owner and a state.
5. An issue cannot exist without a CVE, and nothing records which source records are one issue.

## 3. The owner's four answers (2026-12-01)

| # | Question | Answer |
| --- | --- | --- |
| Q1 | What enters the PSIRT intelligence system | **CVEs and vendor advisories first.** Customer reports and non-CVE issues later, with their own intake |
| Q2 | How a CVE is matched to our products | **Hybrid.** Exact matches count as matches; alias and name matches are shown only as candidates |
| Q3 | What Themis stores | **A slim index of every CVE, full records only for ours** |
| Q4 | How much workflow Themis owns | **Discovery, association and triage.** Remediation work stays in the ticket system, linked from the case |

### 3.1 The review of revision 1 and the owner's policy answers (2026-12-01)

Revision 1 was reviewed on the owner's side. Disposition: **revise before approval**; keep the
four owners and the ingestion and matching direction; correct the domain model first. Each
comment and how it is settled:

| Review comment | Settled as | Where |
| --- | --- | --- |
| P1: "the case is the Finding" is too narrow | A PSIRT Case is its own record: one per issue, a workstream per product, linked to the Findings of the releases | D7 |
| P1: the issue model must not need a CVE | The issue has its own id; a CVE id, an advisory id and a report id are identifiers of it. The build order of Q1 stays | D11 |
| P1: issue identity and source correlation are undefined | Source records keep their own id; joining them is a recorded, reversible act | D12 |
| P1: triage state and assessment state are mixed | Case lifecycle, product workstream, release exposure, Position and triage state are five separate things | D7 |
| P2: what an undecidable engine result becomes | An open Finding labelled "cannot tell", never shown as affected | D5 |
| P2: component alias is not issue correlation | Two records, two approvals; an alias never joins two issues | D6, D12 |
| P2: the index needs a source and coverage contract | Per-source checkpoint and status, change history, withdrawn rows kept, "not covered" apart from "no match" | D2, D3, D8 |

The owner's five policy answers:

| # | Question | Answer |
| --- | --- | --- |
| P-1 | What opens a PSIRT Case | **A person, plus a rule the owner sets.** Default rule: an engine-confirmed match that is Critical, High or known exploited |
| P-2 | The engine cannot tell the version | **An open Finding, labelled "cannot tell"**, never shown as affected |
| P-3 | Who joins source records into one issue | ~~A link the source itself states is joined automatically; any other join waits for a person.~~ **Replaced by P-7 (section 3.2).** Every join can be undone |
| P-4 | When a case can be closed | **The case owner closes it, with a guard:** refused while a linked Finding is undecided or an affected one has no ticket linked. Open tickets do not block |
| P-5 | A customer report with no CVE | **The issue and its case are created in one step** when a person files it. A later CVE or advisory is joined to it |

### 3.2 The review of revision 2 and two more answers (2026-12-01)

Revision 2 was reviewed on the owner's side. Disposition again: **revise before approval**;
keep the architecture, no broad redesign. Each comment and how it is settled:

| Review comment | Settled as | Where |
| --- | --- | --- |
| P1: D12 let a source-stated link join automatically, against the owner's human authority | A person approves every join into a Security Issue. The engine's alias handling for its CVE cards is a different thing and stays (P-7) | D12 |
| P1: the index was at once "one row per CVE" and "keyed by the source record" | Three identities, three records: source record, world CVE index, Security Issue | D2, D11 |
| P1: the opening rule did not say which score it reads | Owner-set severity if present, else the selected original score with its source named; the trigger is recorded; a later change never closes or downgrades (P-6) | D13 |
| P2: a workstream was "per affected product", but a case can open on a candidate | The workstream is per **associated** product and confirms nothing | D7 |
| P2: the closure guard says nothing about a case with no Finding or with all not affected | Every close carries a recorded reason and evidence | D14 |
| P2: can a workstream finish while the case is open | Yes. Workstream states are progress, never a Position | D7 |
| P2: report intake can make duplicate issues | Possible duplicates are shown first; a person decides; nothing merges by itself | D15 |

The owner's two answers:

| # | Question | Answer |
| --- | --- | --- |
| P-6 | Which severity the automatic case-opening rule uses | **The owner-set severity when there is one, otherwise the original source score, with its source named.** Known exploited is a trigger of its own |
| P-7 | Who joins source records into one issue (asked again, replaces P-3) | **A person for PSIRT, automatic for cards.** The engine keeps joining stated aliases for its CVE cards as today; joining records into a PSIRT Security Issue always needs a person |

### 3.3 The review of revision 3 (2026-12-01)

Revision 3 went to the independent design review. Disposition: **REJECT — revise before
approval**; the architecture is right, it is aligned with the prior ADRs and EDRs, and no
decision is reopened. What the review asks for is **buildability**:
the record decided *what* happens and left an implementer to guess *against which existing
column, event and scope*. Every comment is settled by naming the construct that already exists.

| Review comment | Settled as | Where |
| --- | --- | --- |
| The new notification has no event name, no payload and no stated overlap with the existing routes | One event `knowledge.psirt_associated.v1`, its fields, its subject, its dedup key, and the stream binding Communication needs for it | D9 |
| "Idempotent by (source, source-id) and its version" — "version" was undefined | A version is the SHA-256 digest of the record's normalized stored fields. The digest is the identity of a statement; `modified` is what the source called it | D3.3 |
| "Cannot tell" was not tied to a field that exists | `verdict_state = 'open'` (migration `000012_component_verdict`, where anything but `cleared_vendor_fix` reads as open) with the premise in `verdict_reason`. The *label* needs a stable token, which does not exist — owner choice O8 | D5 |
| Unclear whether Knowledge opens the Finding or the existing event path does | The existing path, restated: Knowledge publishes `knowledge.component_matched`, Governance's consumer opens or updates the Finding. Knowledge never writes Governance | D5 |
| Spec-first and migration ownership were implied by the steps, not stated at the decisions | Named at each new read/write surface | D2, D3, D7 |
| The alias approval is "admin-only" without naming the scope | `admin` on Knowledge's edge. A product-scoped key may not write an alias, and `RequireWriteScope` alone would let it | D6 |
| The enrichment queue is "newest and highest first" with no rule for an unscored row | A five-part ordering key, total, with the unscored in their own bucket — and today's read is shown to skip exactly the unscored, which is the point of the queue | D3.7 |
| D7 is a new Governance record and the record did not say so | Marked as needing the owner's approval, at the decision and at the step | D7, I5 |
| The association event may double-notify beside `finding_opened` | They do not overlap: there is no `finding_opened` route. Which rungs notify at all is owner choice O7 | D9 |
| Four gaps, five items | Corrected to five | §2 |
| `GET /psirt/alerts` named without its spec path | Named; the endpoint already exists in the spec | D8, I1 |
| Backfill and reconcile have no operational knobs | Named, in the convention the other feeds use | D3.5 |
| What if an advisory names a CVE before NVD does (info) | The index row is created from the advisory's CVE id string; the later records join it | D2 |
| Show the two approval paths visually (info, optional) | A diagram under D6 | D6 |

**No new owner policy answers.** The owner was not asked anything between revision 3 and this
one, so this revision records no P-8 and no P-9: every statement below comes from the review
just quoted or from the repository. Two questions the review raises are the owner's and are
**not** answered here — they are O7 and O8 in section 5.

**Traceability for what revision 4 adds.** Nothing new is invented; each addition names the
document or the code that already governs it:

| Addition | Governed by |
| --- | --- |
| Event name, schema file, subject, dedup key, stream binding (D9) | EDR-EVENTBUS-01 D9 (`schema_ref`'d contract, the producer owns the mapping), D5 (envelope id is the dedup key), D6 (`Subject` is the ordering grain), D7 (a consumer subscribes to a stream, filtered by an interest set) |
| Finding opens from `component_matched`, not from Knowledge (D5) | EDR-GOVERNANCE-01 D5; `internal/governance/adapters/inbound/consumer.go` → `Coordinator.OnComponentMatched` → `OpenOrUpdateFinding` |
| "Cannot tell" = open with a reason (D5) | EDR-VERDICT-01 D2/D5/D7; `internal/knowledge/domain/verdict.go` (`VerdictState.IsOpen` — anything but `cleared_vendor_fix` is open); EDR-KNOWLEDGE-01 D13-D14; EDR-CORRELATION-01 D3 |
| Source-record version as a content digest (D3) | EDR-EVIDENCE-01 D3 (content addressing); the "one in force, history kept" index shape of `000027_owner_severity` |
| Alias write floor and audit fields (D6) | EDR-SECURITY-01 F1 (the inbound-edge switch) and D10 (`actorProvenance`, the `key:` / `dev:` prefixes); EDR-DELIVERY-01 N-M0 (the closed scope vocabulary `admin` · `read` · `product:<id>` · `delivery:callback` in `internal/platform/auth/auth.go`) |
| Communication's dedup for the new route (D9) | `uq_delivery_intents_origin_event_type` on `(origin_event_id, type)` (`000007_delivery_intents_origin_per_type`) |
| Spec-first surfaces and migration homes (D2, D3, D7, D8) | CLAUDE.md (spec-first; handlers are generated), CONVENTIONS.md R2 |

### 3.4 The review of revision 4 (2026-12-01)

Revision 4 went to the independent design review. Disposition: **REJECT**, on six findings: one
about a convention, and five stating that the record cites artifacts that do not exist in the
greenfield tree. **The convention finding is right and is taken. The five are not**: every path
the review doubted is tracked in the greenfield tree today, and the evidence is in the table.
Recording this is the point of a review round — a finding that the design is wrong about the
current system is the most important kind, and so is showing that it is not.

**Taken.**

| Review comment | Settled as | Where |
| --- | --- | --- |
| **The payload casing is wrong.** Revision 4 specified PascalCase keys and justified it as "like every other Knowledge event". Recent events use snake_case | **Corrected to snake_case**, with the rationale replaced. The review is right twice over: the claim was factually false (`knowledge.release_correlation_completed.v1` and `governance.release_evaluated.v1` are snake_case) and normatively backwards — snake_case is the convention of record, and PascalCase on the older events is an artifact, not a precedent. `occurred_at` now rides in the body as well as on the envelope, for the reason M2a-1 gives | D9 |
| The single `processed_events` inbox across two streams relies on envelope ids being globally unique; the design should say so rather than leave a reader to assume it | Stated, with the two facts it rests on: the table is keyed on `envelope_id` alone, and the ids are uuids | D9 |

**Not taken — five findings about the current system, each contradicted by the tree.** All five
said a cited artifact is absent from the greenfield tree or belongs to the frozen monolith. Each
exists. The fifth review repeated the same claim, so the evidence for all of them is consolidated
once in **section 3.5** rather than kept in two tables that would drift apart.

**The one change made because of it.** Two different contexts each own a migration numbered
`000012`: Knowledge's is `000012_match_verdict_behind`, Governance's is `000012_component_verdict`.
Revision 4 cited Knowledge's `000007` and Governance's `000012` in adjacent rows of one table,
which reads as a single sequence if the context prefix is skipped. Migration numbers are **per
context** and are only ever unique within one — so every migration citation in this record now
carries its full path, not its number. No decision moved.

**No new owner choices in this revision.** The casing correction is a convention already fixed
by EDR-DELIVERY-01 M2-2, not a choice; the dedup clarification states a property of the existing
schema. O7 and O8 stand as raised in revision 4, unanswered. O1-O6 are untouched.

### 3.5 The review of revision 5, and the Knowledge-paths question settled (2026-12-01)

Revision 5 went to the independent design review. Disposition: **REJECT**, on five findings that
are one finding: that this record cites greenfield Knowledge artifacts — migrations, the store's
schema map, app code, the feed client, the domain verdict — which "are not present in this
repository", the strongest form being "there is no `internal/knowledge/app/` directory or
`psirt.go` in the repository" and "no Knowledge store migrations directory is present".

**They are present, in committed `HEAD`, and identical on `main`.** `internal/knowledge` holds
**242 tracked files** on both. This is the second round the finding has been raised and the
second time the tree contradicts it, so it is settled here with commands a reader runs instead of
a claim a reader trusts. At `HEAD` = `572c8bc0`, branch
`agent/next-review-round-of-edr-psirt-02-revisi-37d7d9`:

```sh
# Every path this record cites, as COMMITTED — not working-tree, not another branch.
git ls-tree -r --name-only HEAD -- internal/knowledge/app/psirt.go \
  internal/knowledge/adapters/store/store.go \
  internal/knowledge/adapters/store/migrations/000007_match_verdict.up.sql \
  internal/knowledge/adapters/feed/nvd_client.go \
  internal/knowledge/domain/verdict.go \
  internal/knowledge/adapters/store/schemas
# And the whole context on main, to rule out "it lives only on a branch":
git ls-tree -r --name-only main -- internal/knowledge | wc -l    # 242, same as HEAD
```

| Doubted in the fourth or fifth review | Exists at | Evidence beyond existence |
| --- | --- | --- |
| A Knowledge store **migrations directory** | `internal/knowledge/adapters/store/migrations/` | 14 migrations, `000001`-`000014`. `000007_match_verdict.up.sql` adds `verdict_state`, `verdict_grade`, `verdict_reason`, `verdict_card_version` to `faultline_matches`, citing EDR-VERDICT-01 D2/D6 in its own header; the context also owns `000009_match_verdict_generation` and `000012_match_verdict_behind` |
| A Knowledge **store package** with `schemaRefByEventType` | `internal/knowledge/adapters/store/store.go` | The map pins nine event types; `schemaRefFor` reads it to stamp `schema_ref` at both outbox writes (the writes also stamp `uuid.NewString()` as the envelope id, which is what D9's dedup paragraph rests on) |
| A Knowledge **event-schema directory** | `internal/knowledge/adapters/store/schemas/` | Nine checked-in `knowledge.*.v1.schema.json` files, one per mapped type — `component_matched`, `component_retired`, `component_verdict_changed`, `faultline_{created,enriched,matured,superseded}`, `fix_published`, `release_correlation_completed` |
| A Knowledge **app ring** with `psirt.go` | `internal/knowledge/app/psirt.go` | 454 lines; `fillFromCVEOrg` holds the score-descending sort D3.7 quotes, and `PSIRTMaxCVEOrgLookups` / `PSIRTLookupBudget` are the 200-cap and 20-second budget section 1 reports |
| A Knowledge **domain** `verdict.go` | `internal/knowledge/domain/verdict.go` | `VerdictState` with `VerdictOpen` / `VerdictClearedVendorFix`, and `IsOpen()` returning true for everything but `cleared_vendor_fix` — the fail-safe D5 maps "cannot tell" onto |
| A greenfield **NVD client** | `internal/knowledge/adapters/feed/nvd_client.go` | `const nvdPublishedPageSize = 200` at line 561 — the identifier section 1 cites, defined **only** here |

**The trap, named so the next reader does not fall into it.** The fifth review's NVD finding says
"the only visible NVD client is under the frozen monolith path `internal/adapter/nvd/`". Both
clients exist, and that is exactly the hazard CLAUDE.md opens with — *two code trees at once,
know which one you are in*:

| Tree | NVD client | Standing |
| --- | --- | --- |
| Frozen PoC (v0.3.x) | `internal/adapter/nvd/client.go` + `ratelimit.go` | Reference only. Never modified (its one sanctioned exception is the CVSS-4.0 fix) |
| Greenfield (go-forward) | `internal/knowledge/adapters/feed/nvd_client.go` + `nvd.go` | What this record designs against |

Finding the frozen one and concluding the greenfield one is absent turns on one letter in the
ring name — `internal/adapter/…` is the frozen tree, `internal/knowledge/adapters/…` the
greenfield one — and it reverses the authority CLAUDE.md sets, because the frozen tree is the one
that may **not** be built on. A near-collision of the same kind explains the rest: Governance and Communication do own `adapters/store/schemas/`
directories, as the fifth review says, and so does Knowledge; a search that stopped at the first
two would report the third missing.

**Nothing in the document changes for these five findings**, because nothing in it was wrong.
Two things are added as insurance: this section's commands, and the citation convention below.

**Citation convention, from here on.** Every path this record names is a **full path from the
repository root**, and every migration is cited by full path rather than by number (the change
revision 5 already made). A path under `internal/<context>/{domain,app,adapters}` is greenfield
and current; the frozen tree is never cited for a go-forward statement, and if it ever is, it is
labelled frozen in the same sentence. A reader checking a citation should use
`git ls-tree -r --name-only HEAD -- <path>` rather than a directory listing or an editor's file
tree, both of which can be stale or scoped.

**No new owner choices in this revision**, and no decision is touched. O7 and O8 stand as raised
in revision 4, unanswered; O1-O6 are untouched.

## 4. Decisions

### D1 — Four responsibilities, four owners

| Responsibility | Question | Owner |
| --- | --- | --- |
| Discovery | What did the world publish? | Knowledge (the world index, D2-D3) |
| Association | Which of our releases may carry it? | Knowledge makes candidates and engine matches (D4-D6) |
| Assessment | Is it applicable, and what do we do? | Governance (Finding, Position, PSIRT Case, D7) |
| Notification | Who must know? | Communication (D9) |

The Overview owns none of them. It only shows stored state (D8).

**A candidate is never shown as a confirmed vulnerability.** Discovery, candidate, engine
match, case and decision are different states, and every screen and event names which one it
is. Each is its own transition: a discovered CVE is not a candidate, a candidate is not a
match, and neither is a case, whatever its score.

### D2 — Source records, and the world index built from them

Three identities are kept apart (second review, P1). None stands in for another:

| Identity | What it is | Key |
| --- | --- | --- |
| **Source record** | What one source published about one of its own identifiers, with every earlier version | the source and the source's own id (`nvd` + a CVE id, `cve.org` + the same CVE id, a vendor + its advisory id) |
| **World CVE index** | A listing view for discovery: one line per published CVE, put together from the source records that name that CVE | the CVE id |
| **Security Issue** | The canonical issue that source records are joined to, by a person (D11, D12) | its own id |

So the NVD record and the CVE.org record of one CVE are **two source records** with two
histories. The world index shows them as one line, each score beside its source. The index is
a view for listing; it is not the store of the source records and it is not the issue
registry. The first build may hold the source records in a compact form, but the three keys
above are fixed from the first row, so nothing is re-keyed when advisories and reports come.

The stored source records are **slim**, whatever the severity, scored or not (finding F). They
hold only what is needed to list, sort, match and prove coverage:

- the source, the source's own id, and the CVE id it names when it names one;
- `published`, `modified` (as the source states them);
- `first_seen_at` and `last_seen_at` (when Themis read it; never the same thing as published);
- the source status (a rejected or withdrawn record keeps its row and says so);
- a short summary;
- **that source's own score**; the index shows the scores side by side and never merges them;
- the CWE ids; the affected vendor, product and package names that source gave;
- the enrichment state (D3).

A source record is **not a card**: no Proposals, no reconciliation, no version ranges, no
references, no lifecycle. Nothing in Governance reads it. It answers "what was published and
did we read all of it", not "what does it mean for us".

**This amends EDR-KNOWLEDGE-01 D5 in one point, by the owner's answer Q3.** D5 says cards are
bounded by relevance and the feed is never mirrored. That stays true for **cards**. The slim
source records are a list of what exists: about 16,500 CVEs a month at today's rate, with one
or two small records each. A note goes into EDR-KNOWLEDGE-01 D5 when step I1 is built.

**The contract (first review, P2):**

- A source's update **adds a history row** to that source record; it does not overwrite what
  the source said before. The current row is the newest statement, the history is every
  earlier one.
- A rejected or withdrawn record keeps its row and its history.
- Which source records are one Security Issue is a separate, recorded statement (D12). Two
  records that name the same CVE are listed on one index line; that is a listing, not a join.
- **An advisory may name a CVE before NVD or CVE.org has one** (third review). The index still
  creates the CVE-index row, keyed by the CVE id string the advisory states; when NVD or
  CVE.org publish later, their source records join that existing index row. The line then shows
  each new score beside its own source, and the index was never re-keyed.

**Where this lives** (third review; CLAUDE.md spec-first rule, CONVENTIONS.md R2). The source
records, their history and the index are Knowledge tables: migrations go under
`internal/knowledge/adapters/store/migrations/` with up/down reversibility as a task gate, and
each new package is registered in `scripts/check-coverage.sh`. The read surface over them is
spec-first in `api/knowledge.openapi.yaml` with handlers generated by
`make generate-api-knowledge` — never hand-edited.

Retention: open choices O1 and O5.

### D3 — Ingestion is a background job with a checkpoint, never a page view

1. **A worker stores the source records** the index is built from. It walks NVD by **one-day slices**, the shape that is already
   proven for the NVD watch (a one-day span at the full page size does not reset). Per slice it
   pages until the source says the slice is done. There is no page budget that drops rows.
2. **A checkpoint per source.** It moves forward only after a slice is stored. A failed slice
   is retried with backoff and is never skipped.
3. **Writes are idempotent**, and "version" is a defined thing (third review). A **statement's
   version is the SHA-256 digest of the record's normalized stored fields** — the fields listed
   in D2, serialized in a fixed order. Content addressing is how Themis already identifies an
   immutable document (EDR-EVIDENCE-01 D3), and here it is the only identity that cannot
   disagree with the thing it identifies, because Themis computes it over what Themis stored.
   `modified` is the source's own bookkeeping about its record: it is **recorded as what the
   source called it** (D2) and never used as the version, so a source that moves `modified`
   without changing anything costs nothing, and one that changes a field without moving
   `modified` is still seen.
   - **Uniqueness.** The history table is append-only on its own key. The *current* statement is
     a partial unique index — one row per `(source, source_id)` where `superseded_at IS NULL` —
     the same "one in force, every earlier one kept" shape as
     `idx_finding_owner_severities_current` (`000027_owner_severity`).
   - **Current vs history.** Current is the newest statement by the source's `modified`, with
     Themis's read time breaking a tie. A record that arrives stating an **older** `modified`
     than the current row is stored as history and does **not** become current, so "current is
     the newest statement" stays true whichever order the slices land in.
   - **Retry vs revision.** The worker computes the digest before writing. Digest equal to the
     **current** row's ⇒ this is a retry or an unchanged re-read: `last_seen_at` moves, no
     history row, no event. Digest different ⇒ a new statement: the current row gets
     `superseded_at`, the new row becomes current, and the index line is rebuilt. A digest that
     matches some *earlier* history row but not the current one is a revert, which is a new
     statement and is recorded as one.
   - A write never touches another source's record: the key carries the source.
4. **Two walks:** by publish date (new CVEs) and by modified date (a score or names that
   arrived later, a rejection). Whether the existing NVD watch pass can feed the index from the
   pages it already fetches is checked in I1; if it can, there is one NVD walk, not two.
5. **Backfill** on first start: the last 30 days (open choice O2). **Reconcile** once a day:
   re-walk the last few days to catch a late change. The knobs, in the convention the other
   feeds already use (`THEMIS_<FEED>_ENABLED` / `_URL` / `_POLL_INTERVAL`, as
   `cmd/knowledge/main.go` reads them for NVD and the re-discovery sweep), named here for I1 and
   I2 and not built now (third review): **`THEMIS_PSIRT_BACKFILL_DAYS`** (default 30, O2),
   **`THEMIS_PSIRT_RECONCILE_LOOKBACK_DAYS`** (default 3 — "the last few days" above),
   **`THEMIS_PSIRT_POLL_INTERVAL`** (default 12h, as every other feed), and
   **`THEMIS_PSIRT_ENRICH_LIMIT`** (the enrichment queue's per-pass bound, item 7). Each is
   documented inline in `deploy/node.env.example` when its step lands (CONVENTIONS.md R2).
6. **Health is stated, per source.** Each source has its own checkpoint, its own status and
   its own "covered up to <time>". A current NVD walk says nothing about CVE.org enrichment or
   a vendor feed. When a worker is behind or a source is down, every read says so, and names
   the source. A list is never presented as complete when it is not, and "not covered" is
   never shown as "no match".
7. **CVE.org enrichment is a queue**, not a lookup on a page view. Rows with no score or no
   names wait in it, paced to the source's limit, retried on error. The queue length is visible.
   The cap of 200 per read and the 20-second budget go away (`PSIRTMaxCVEOrgLookups`,
   `PSIRTLookupBudget` in `internal/knowledge/app/psirt.go`).

   **"Highest first" needs a rule for a row that has no score, and this is it** (third review).
   Today's read sorts the lookup list by score descending only — `fillFromCVEOrg` in
   `internal/knowledge/app/psirt.go`, which is the **greenfield** Knowledge app ring and the
   code this design replaces, not a frozen-monolith reference (fourth and fifth reviews both
   doubted the path; verified in section 3.5, and the monolith holds no PSIRT file for it to be
   confused with). That sort is deterministic solely because the list
   it sorts was already ordered, and it puts the **unscored last** — so the 200-cap falls on
   exactly the rows the lookup exists to fill, which is finding F again. A stored queue has no
   pre-sorted input, so the order is stated in full. The key, top to bottom:

   | | Key | Direction |
   | --- | --- | --- |
   | 1 | **Bucket**: scored rows before unscored rows | scored first |
   | 2 | The score the index already selected as this row's original, **with its source named** (EDR-SCORING-01) — never a fresh maximum across sources, because D2 forbids merging them | descending |
   | 3 | `published` as the source states it | descending |
   | 4 | `modified` as the source states it | descending |
   | 5 | The CVE id | ascending |

   Key 5 makes the order **total**, so two workers and two reads agree and a re-run is
   reproducible. The unscored bucket is therefore ordered newest-published first, which is the
   intent today's comment states and the code does not reach. Known-exploited is **not** in this
   key: the queue exists to fill a score and the affected names from CVE.org, while the exploit
   signals come from the EPSS/KEV sweep, which is relevance-bounded to existing cards
   (EDR-KNOWLEDGE-01 D5) and so says nothing about an index row that is not ours yet.
8. **Opt-in, like every outbound feed** (`THEMIS_PSIRT_INGEST_ENABLED`, off by default): no
   silent outbound calls. Without it the PSIRT view says it is not fed.
9. **Vendor advisories (Q1)** enter the same index as another source: an advisory lists its
   CVEs, each becomes or updates an index row with the vendor's names and severity beside the
   vendor as source. Built as its own step (I7), on the vendor feeds that exist.

### D4 — Matching is a ladder, and only the engine gives a version verdict

| Rung | Evidence | Called | Version status |
| --- | --- | --- | --- |
| 1 | The engine matched a release's component (purl, per-ecosystem range, vendor statement) | **match** | from the engine: affected, not affected, or cannot tell |
| 2 | Same package identity (purl type, namespace and name), no card yet | candidate, `identity` | unknown until the engine judges (D5) |
| 3 | A **person-confirmed alias** between the source's name and our component (D6) | candidate, `alias` | unknown until the engine judges |
| 4 | Normalized name only (today's rule) | candidate, `name` | unknown |

Rules:

- A lower rung **never turns into a higher one by itself**. Only a confirmed alias (a person)
  or an engine match (evidence) does that.
- Rungs 2-4 never say "affected". They say "may be present".
- Version comparison is the engine's (ecosystem-aware, `value.SelectRanges`). The ladder never
  compares version strings itself.
- Fuzzy and AI matching are **not in this design**. Later, a model may *propose* an alias for a
  person to confirm; it never makes a candidate count.
- **No match is not proof of absence.** A release with no SBOM, or an inventory that could not
  be read, is shown as "not checked", never as "not affected".

### D5 — A candidate becomes a card, so the engine and Governance take over

Today a name match is shown and nothing follows. New:

1. Candidates are **stored** (Knowledge): the CVE, the release, the component, the rung, what
   matched on what, the evidence, `first_associated_at`. That date is separate from
   `published`: a CVE from last month can become ours today.
2. For a candidate, Knowledge **gathers the CVE** (the existing on-demand gather, the same
   sources and fold path as the sweeps). This is inside EDR-KNOWLEDGE-01 D5: the card is
   created because a component we hold named it. **Gathering says nothing about
   applicability.** It only puts the card where the engine can judge it; a confirmed alias
   decides that the card is fetched, never that the CVE applies.
3. The releases that carry the component are **correlated against the new card**. The engine
   gives the version verdict, and each outcome has one defined treatment (owner, P-2):

   | Engine result | Treatment |
   | --- | --- |
   | Affected | A Finding in Governance, as for any CVE |
   | Not affected by the stated range | The evidence and the association are kept in the history; no active Finding, not in the queue |
   | Cannot tell | An **open Finding labelled "cannot tell"**. It is undecided, has priority and a deadline like any open Finding, and is never shown or counted as affected |

   The third row keeps the standing rule that a gap in evidence must never hide a live
   vulnerability (EDR-KNOWLEDGE-01 D13-D14: an undecidable range is never cleared;
   EDR-CORRELATION-01 D3: an unknown claim class acts as carrier).

   **Who opens the Finding: Governance, over the path that already exists** (third review).
   Nothing here is a new write seam, and **Knowledge never writes Governance** — there are no
   cross-context writes (CLAUDE.md; EDR-EVENTBUS-01 D11). Knowledge publishes
   `knowledge.component_matched` as it does for every correlation; Governance's inbound consumer
   dispatches it to `Coordinator.OnComponentMatched`, which find-or-creates the (Release,
   Faultline) Finding (EDR-GOVERNANCE-01 D5;
   `internal/governance/adapters/inbound/consumer.go`, `internal/governance/app/coordinator.go`).
   That is already idempotent, so a redelivered match adds nothing. What a candidate changes is
   only **which cards exist to be correlated** — not how a Finding is born. The association
   event of D9 is a notification fact and opens nothing.

   **What "cannot tell" is, in the columns that exist** (third review). It is not a new Finding
   state and needs no new table:

   Migration numbers are **per context** and unique only within one, so each row below carries
   its full path: Knowledge and Governance each own a `000012`, and citing the bare numbers side
   by side in revision 4 read as one sequence (fourth review).

   | | Today's construct | Value |
   | --- | --- | --- |
   | The occurrence, in Knowledge | `faultline_matches.verdict_state`, added by `internal/knowledge/adapters/store/migrations/000007_match_verdict.up.sql` | `open` — and `open` is what every value other than `cleared_vendor_fix` already means, which is the fail-safe direction `VerdictState.IsOpen` encodes (`internal/knowledge/domain/verdict.go`) |
   | Its evidence strength | `faultline_matches.verdict_grade`, same migration | `''` — there is no clearance to grade |
   | Why | `faultline_matches.verdict_reason`, same migration | the premise, in words: no range for this component's world, or a version the comparator cannot read |
   | The mirror, in Governance | `finding_components.verdict_state` / `_grade` / `_reason`, added by `internal/governance/adapters/store/migrations/000012_component_verdict.up.sql` | the same three values, mirrored by `OnComponentMatched`, never re-derived (EDR-VERDICT-01 D5) |
   | The Finding | `findings` (Governance) | open and undecided, with priority and deadline as any open Finding. No Position, so nothing counts it as affected |

   Both sides are **greenfield** tables in their contexts' own stores, built for EDR-VERDICT-01
   (KN-VERDICT-1); neither is a frozen-monolith reference, and both — with
   `internal/knowledge/domain/verdict.go` — are verified in section 3.5, which two review rounds
   have now asked for. Knowledge is the authority on the
   occurrence verdict — "these files already carry the vendor's fix" is a fact about software,
   computed where the card's fixes and the comparators live — and Governance mirrors it so queue
   membership and priority derive without a cross-context read. That is the division
   `000007_match_verdict` and `000012_component_verdict` state in their own headers, and this
   design adds nothing to it.

   So the **state** is already expressible and nothing in the domain model has to change for it.
   What does not exist is a **stable token to label and filter on**: `verdict_reason` is
   documented as prose rendered verbatim by the drawer
   (`knowledge.component_matched.v1.schema.json`), and an Overview filter cannot key on prose.
   Adding a closed reason code beside the verdict is a domain-model change, so it is the owner's
   to approve — **open choice O8**, asked at I4 with D7's record at I5.
4. **A new SBOM re-opens the question.** When a release's correlation completes, its inventory
   is checked against the index, so an old CVE that only now meets a component becomes a
   candidate with today's association date.

Which rungs gather by themselves is open choice O3.

### D6 — The alias list

A Knowledge table of **aliases**: a source's name (vendor and product, or package) on one side,
our component identity on the other, with a state: `proposed`, `confirmed`, `rejected`.

- `confirmed` raises every present and later match of that pair to rung 3.
- `rejected` removes that pair from the name rung for good. This is how a known false alarm
  stops coming back.
- The list is about names, not about one CVE, so it is reused across all releases and products.
- **A component alias is not an issue correlation.** An alias answers "which of our components
  does this source name mean". Correlation answers "which source records are the same issue"
  (D12). They are two records with two approvals and two histories, and confirming one never
  does the other — the diagram at the end of this decision says it in one picture.

**Who may write it, in the scope vocabulary that exists** (third review). An alias write
requires an **`admin`** key on Knowledge's `/api/v1` edge. The vocabulary is closed —
`admin` · `read` · `product:<id>` · `delivery:callback` (`internal/platform/auth/auth.go`,
EDR-DELIVERY-01 N-M0) — and the floor must be stated as `admin` explicitly, because the
mount-time method guard is not enough: `RequireWriteScope` passes any write-capable key, and a
**product-scoped key is write-capable** (`internal/platform/auth/middleware.go`). A
product-scoped key writing an alias would change matching for every other product, which is
precisely what that scope exists to prevent. So the route is mounted behind
`RequireScope(ScopeAdmin)`, which admin satisfies and a product grant does not. With auth off
for single-context dev (`THEMIS_AUTH_DATABASE_DSN` unset, EDR-SECURITY-01 F1) there is no
principal; the audit row then records that, and is marked as unauthenticated rather than dressed
up as an identity.

Audit fields per alias statement, as the owner-set severity already records them
(`000027_owner_severity`):

| Field | What it holds |
| --- | --- |
| `actor_id` | the authenticated principal's key id, resolved server-side and never taken from the request body, carrying the provenance prefix `key:` (authenticated) or `dev:` (caller-declared, auth off) — the `actorProvenance` rule of EDR-SECURITY-01 D10 (`internal/governance/adapters/http/handler.go`; it exists because until 2026-09-21 the recorded actor was whatever string the caller sent, and 138 rejections landed recorded as decided by an example address) |
| `set_at` | when the statement was made |
| `reason` | why, in the writer's words; required, also for a rejection |
| `ended_at` / `ended_by` / `end_cause` | how a statement stopped being in force; the row itself is never rewritten or deleted |

One row per pair is in force (a partial unique index where `ended_at IS NULL`); the history
stays. The read and write surface is spec-first in `api/knowledge.openapi.yaml`.

**The two approval paths, side by side** (third review, optional suggestion taken — an operator
who confirms one of these believing it does the other is the error worth a picture):

```
   alias approval (D6)                        issue correlation (D12, owner P-7)
   "this source name means our component"     "these source records are one issue"
            |                                              |
   raises the pair to rung 3 (D4)              shows the records together
   for every release, every product            under one Security Issue id
            |                                              |
   decides nothing about any CVE               decides nothing about any version
   opens no Finding, opens no case             opens no Finding, opens no case
            |                                              |
   reversible: `rejected` ends the pair        reversible: a split restores both records

   Confirming one NEVER performs the other. Two records, two approvals, two histories.
```

### D7 — The PSIRT Case, and the five things kept apart (Q4, review P1)

Revision 1 said "the case is the Finding". That is withdrawn: a Finding is one CVE on one
release, and a case must hold one issue across products.

> **Needs the owner's approval at I5 — this is a domain-model change** (third review). The Case,
> the workstream, the release exposure and the triage state are new Governance records, and a new
> domain model is on the repository's "must ask" list, with the why, the alternatives, the impact
> and the files affected (CLAUDE.md). **No such approval is on record**: the owner's "ok" of
> 2026-12-01 was given to this record as a design, which is not approval of the model. The tables
> go under `internal/governance/adapters/store/migrations/` with up/down reversibility as a task
> gate, and the read and write surface is spec-first in `api/governance.openapi.yaml` with
> handlers generated by `make generate-api-governance`.

**The PSIRT Case** is a new record in Governance:

```
PSIRT Case            one per issue: owner, lifecycle, history
  Product workstream  one per associated product: its own owner and progress
    Release exposure  one per release of that product: the component and the evidence
      Finding         the existing Governance record for that CVE on that release
        Position      the authorised decision
```

Five things, each with its own state, none a copy of another:

| Thing | It says | States |
| --- | --- | --- |
| Case lifecycle | Where the investigation of the issue stands | `intake`, `investigation`, `assessment`, `remediation_coordination`, `closed`; a closed case can be reopened |
| Product workstream | Who handles it for one associated product, and how far | owner; `open`, `assessed`, `remediation_linked`, `done` |
| Release exposure | Which component of which release, on what evidence | match or candidate rung; version status |
| Position | The decision on one Finding | as today (`affected`, `not_affected`, `accepted_risk`, ...) |
| Triage state | Whether a person has picked the item up | `awaiting_triage`, `under_investigation`, `triaged` |

Rules:

- The Finding and the Position are **unchanged**. A case links to Findings; it never holds a
  decision of its own about applicability.
- A Finding does not need a case. Most Findings are handled as today, without one (D13).
- **A workstream is for an associated product, and it confirms nothing.** A product enters a
  case through an engine match, a candidate, or a person's report. How it entered, the
  evidence and the version status are on the release exposure. Only a Position says a release
  is affected.
- **A workstream can finish alone.** One product's workstream may reach `done` while the case
  stays open for another product. The case closes only under D14.
- **Workstream states are progress, never a decision.** `assessed`, `remediation_linked` and
  `done` say how far the work is; they never stand in for a Finding's Position.
- New evidence re-opens the question the way it does today (the disposition watcher), and a
  new release that carries the issue adds a release exposure to the open or reopened case.
- Remediation work, validation and delivery stay in the ticket system and are linked from the
  workstream. Themis does not become a second ticket system.

A candidate that has no Finding yet (rungs 2-4 before the engine judged) is reviewed in
Knowledge: confirm the alias, reject it, or leave it open.

### D8 — The Overview is a projection

The PSIRT view reads stored rows only. It triggers no source call.

- **Counters:** candidates and matches at Critical/High; awaiting triage; open cases; known
  exploited; cases in remediation coordination.
- **Investigation queue:** each row says what it is (match or which candidate rung), on what
  it matched, and the version status.
- **Filters:** all intelligence; associated with our products; awaiting investigation;
  applicable; not affected; known exploited; unscored or incomplete; recently updated; and
  **newly associated**, which is not the same as newly published.
- **Intelligence health:** per source "current" or "behind since" and "covered up to", and the
  enrichment queue length. An empty list with a source behind reads "not covered", never "no
  matching issues".
- The default list stays Critical and High. Every other row is one filter away.
- The bulletin register of EDR-PSIRT-01 revision 3 is unchanged and joins the rows as today.

The view reads `GET /psirt/alerts`, which **already exists** in `api/knowledge.openapi.yaml`:
the path is declared at line 115 and `operationId: getPSIRTAlerts` at line 117, with a summary
citing EDR-PSIRT-01 P2 and describing today's behaviour — "Read LIVE from NVD, gaps filled from
CVE.org". That summary is the fault of section 1 written down in the spec, and replacing it is
part of I1. What changes is what the endpoint reads — stored rows instead of a live page walk —
and the counters, filters and health fields it gains. Every one of those fields goes into the
spec first and the handler is regenerated with `make generate-api-knowledge`; the generated
handlers are never hand-edited (third review; the fourth review asked for the exact citation).

### D9 — Notification: one event, named and bounded (third review)

Knowledge publishes an event when a candidate or a match is **first** associated with a product.
Communication routes it like the existing alerts, and the message names the state (candidate or
match) in its first line. Revision 3 stopped there, which left the contract to an implementer.
It is written out here, against the event-bus rules that already govern every other event
(EDR-EVENTBUS-01 D5, D6, D7, D9).

**The event.** `knowledge.psirt_associated.v1` — a Knowledge-owned integration contract, so the
name follows the existing `knowledge.<fact>.v1` form, the schema is a checked-in file under
`internal/knowledge/adapters/store/schemas/` beside the nine that are there, and it is pinned
in the Knowledge store's own schema registry: the `schemaRefByEventType` map in
`internal/knowledge/adapters/store/store.go`, which `schemaRefFor` reads to stamp every outbox
row's `schema_ref`. The contract test guards the wire shape, so a later refactor fails the build
instead of a consumer (EDR-EVENTBUS-01 D9 / BCK-0046). The store file, the map and the schemas
directory all exist today — the fourth and fifth reviews each doubted it, and section 3.5 carries
the evidence. The map pins nine event types as of this revision, one per checked-in schema, and
an unmapped type falls back to the raw type with the contract test forbidding that gap. This
event makes ten.

**The payload: snake_case keys**, additive and `omitempty`, ids carried verbatim as TEXT and
never parsed. Revision 4 said PascalCase "like every other Knowledge event" and was wrong on
both halves (fourth review):

- It is **not** every Knowledge event. `knowledge.release_correlation_completed.v1` is
  snake_case, as are `governance.release_evaluated.v1`, the three `governance.rebuild_*` events,
  `communication.rebuild_cycle_closed.v1` and `evidence.registered.v1`.
- snake_case is **the convention of record**, not the exception: EDR-DELIVERY-01 M2-2 states
  "field names are **snake_case** and counts are **integers** — the kernel envelope's body
  convention, and the one shape a JSON consumer never has to guess at."

The PascalCase on `component_matched`, `faultline_*` and the `finding_*`/`position_*` family is
an **artifact of the M5 freeze**, not a precedent to follow: EDR-EVENTBUS-01 D9 froze the
then-current payload shapes as integration-contract v1, and those shapes were Go structs
marshalled with their field names — which is exactly how M2a-1 describes them, "Knowledge's own
Go-field-name wire", a divergence the newer events left behind on purpose. D9's stated
architectural target is **explicit integration DTOs**. A new event is a new DTO, written to the
target rather than copied from the freeze, so it is snake_case. Following the older shape would
be choosing a legacy wire for a contract that has no legacy.

| Field | What it holds |
| --- | --- |
| `release_id` | the release the association is about. **Required** |
| `faultline_id` | the card, when there is one (rung 1 always; rungs 2-3 after D5 gathered one). Omitted on a candidate with no card yet |
| `cve` | the CVE id the index row is keyed by. **Required** — an issue with no CVE does not reach this event before I9 |
| `association_state` | `match` or `candidate`. **Required**; a closed set, so a consumer switches on it |
| `rung` | integer `1` for a match, `2`-`4` for the candidate rungs of D4. **Required** |
| `evidence` | the short summary of what matched on what: the component identity and purl, and for a candidate the source name it matched. This is the first line of the message, and it is produced by Knowledge because only Knowledge knows it |
| `version_status` | `affected` · `not_affected` · `cannot_tell` for a match; `unknown` for a candidate. A closed set. The engine's word (D5), never the notification's own |
| `first_associated_at` | the stored `first_associated_at` of D5 — the association date, never `published` |
| `occurred_at` | when the fact happened. It rides **in the body as well as on the envelope**, for M2a-1's reason: a stored fact that cannot say when it happened without its transport metadata is incomplete |

**No product or project id in the payload.** Communication resolves those from the release over
its own Registry read seam (`Client.ReleaseIdentity` in
`internal/communication/adapters/registry/client.go`), which is how it already resolves the
audience for a release evaluation. Putting them on the wire would duplicate Registry's answer
into a frozen contract and let the two drift. This is the same call M2a-1 made for the sibling
event, for a reason that has since changed: Knowledge **did** hold no Registry seam then, and
now holds one (`ReleaseProducts` in `internal/knowledge/adapters/registry/client.go`, added for
the PSIRT alert's product matching). So Knowledge *could* state the two ids today — the reason
not to is non-duplication, not inability, and it is the weaker of the two reasons. If the owner
later wants them on the wire, that is an additive change to a v1 contract, which this payload is
already shaped for.

**Subject and ordering.** `Envelope.Subject` is the `FaultlineID` when there is one — the same
subject Knowledge stamps on `component_matched` and `faultline_enriched`, so the association
orders correctly against them (EDR-EVENTBUS-01 D6: the ordering grain is the producer's
aggregate). With no card, the subject is the candidate row's own id. Because that same
EDR-EVENTBUS-01 D6 promises **no** ordering across *different* subjects, nothing may assume this
event arrives before or after the `component_matched` of another card — and a consumer that would
need it to must be written to be indifferent, as Knowledge's own reconciliation already is.

**Idempotence, at both ends.**

- *Publishing* is "first associated" and is enforced by a key, not by a check-then-write: the
  candidate row is unique on `(index row, release, component)`, and the outbox note is written
  **in the same transaction as the insert that created it** (EDR-EVENTBUS-01 D2). So exactly the
  insert that won publishes, and a re-run that stores nothing publishes nothing. A later rung
  change on an existing row is not a first association and publishes no second event.
- *Consuming* dedups on the envelope id, in Communication's own `processed_events` inbox —
  exactly-once **application** over an at-least-once transport (EDR-EVENTBUS-01 D5). A
  redelivery is a no-op. **One inbox serves both of Communication's streams, and that is safe
  because envelope ids are globally unique** (fourth review, stated rather than left to be
  assumed): the table is `envelope_id TEXT PRIMARY KEY` with no stream or consumer column
  (`000003_communication_inbox`), and every producer stamps the id with `uuid.NewString()` — so
  a governance envelope and a knowledge envelope can never collide in it, and the key needs no
  stream to stay correct. Were ids ever scoped per stream instead, this table would need a
  column; nothing in this design changes that, it only depends on it.
- *Delivering* dedups on `(origin_event_id, type)`, the existing unique index
  `uq_delivery_intents_origin_event_type` (`000007_delivery_intents_origin_per_type`). One event
  may therefore raise at most one intent **per intent type** — one mail and one webhook, never
  two mails — and a redelivery adds none. No new dedup mechanism is introduced anywhere.

**How Communication receives it, and why that is not a new pattern.** Communication subscribes
today to **one** stream, `governance` (`internal/communication/adapters/inbound/consumer.go`), so
a Knowledge event does not reach it as things stand. It gains a **second subscription** —
`{Consumer: "communication", Stream: "knowledge", Interest: ["knowledge.psirt_associated"]}` —
and a second reader in `cmd/communication`. This is an instance of a shape already in the tree,
not a new one: Governance holds two (`knowledge` and `communication`, both under the consumer
name `governance`) and Intelligence holds two (`governance` and `knowledge`). The consumer name
may stay `communication` because the read position is keyed `(consumer, source_context)` —
`stream_cursor`'s primary key (`internal/platform/eventbus/migrations/000002_bus.up.sql`) — so
the second stream gets its own cursor row and neither can rewind the other. The one inbox
(`processed_events`, keyed by envelope id) serves both streams. The interest set stays narrow,
and narrowing or widening an interest set can never affect ordering (EDR-EVENTBUS-01 D7).

**It duplicates no existing notification.** The route is new because nothing today tells anyone
that a release became *associated* with a world CVE:

| Existing route | What it says | Overlap |
| --- | --- | --- |
| `governance.finding_opened.v1` | a Finding was opened | **None — it is not routed.** Governance publishes it, and Communication's interest set does not contain it (`consumer.go`). There is no mail and no webhook on a Finding opening |
| `governance.release_evaluated.v1` | a release was re-evaluated after a new SBOM | Different fact, different moment: that one is about *our* document arriving, this one about the *world* publishing |
| `governance.disposition_stale.v1`, `review_due_soon`, `sla_breached`, `fix_available` | a decision we already took needs looking at again | Later in the life of a Finding; all presuppose one |

So there is nothing to suppress. **Which associations are worth telling anyone about is the
owner's call, not this record's** — a rung-4 name candidate on a common package name could notify
on hundreds of rows a day, and that is a policy about noise, not a technical limit. It is **open
choice O7**; until the owner answers, the Overview (D8) shows every association and the event
carries the rung so any routing rule can be expressed without changing the contract.

### D10 — What this design refuses

- Raising the page limit and calling it fixed.
- A bigger lookup cap with lookups still done on a page view.
- Any model or fuzzy rule that declares applicability.
- One merged score that overwrites what the sources said.
- Reading "no match" as "not affected".
- An Overview that owns workflow.

### D11 — An issue has its own identity; a CVE is one of its identifiers (review P1)

- A **Security Issue** has an id of its own. A CVE id, a vendor advisory id, a customer report
  id and any other source id are **identifiers of the issue**, each kept with the source that
  stated it.
- An issue can exist with no CVE. A CVE that arrives later is joined to it (D12); nothing is
  re-keyed and no history is lost.
- A Security Issue is the third identity of D2: it is neither a source record nor an index
  line. Source records are joined to it under D12.
- The build order of Q1 stays: CVEs and vendor advisories first. What changes is the model: it
  must take a report or a non-CVE issue without a redesign.
- **Not settled here:** how the Faultline card, which today is made from a canonical CVE,
  carries an issue that has none. That is designed and asked at step I9, before any table.

### D12 — Joining source records into an issue is a person's act (owner P-7)

Revision 2 let a link the source itself states join automatically. That is withdrawn.

- Every source record keeps its own identifier and provenance, whatever it is joined to.
- **Every join of a source record into a Security Issue is approved by a person.** There is no
  automatic join, also not when an advisory names its CVE.
- **A source-stated link is evidence.** It is recorded as that source's assertion and raises a
  *proposed* join, shown first in the queue with the statement it rests on. A deterministic
  identifier or a model may propose and sort; neither approves.
- **Merge and split are both possible and both audited:** who, when, why, and what was joined
  or separated. A split restores the records as they were; identifiers and history survive
  both directions.
- A join changes which records are shown together. It never changes what any source said, and
  it never changes a Position.
- **The engine's alias handling for CVE cards is a different thing and is unchanged.** When a
  source record lists its aliases, the engine files that record under the CVE's card as it
  does today. That decides where the engine keeps facts about one CVE. It creates no Security
  Issue, joins nothing into one, and opens no case.

### D13 — What opens a case (owner P-1, P-6)

Discovery, candidate association and case creation are three separate transitions.

- **A person opens a case** from the investigation queue, on a match or on a candidate.
- **A rule the owner sets may open one by itself**, only for an **engine-confirmed** match.
  The rule is configuration, can be switched off, and has two independent triggers:
  1. **Severity is Critical or High.** The value read is the **owner-set severity** of the
     Finding when a person has set one (EDR-SCORING-01 section 7.1); otherwise the **original
     score** as Themis already selects it among the sources, with that source named
     (EDR-SCORING-01). Scores of different sources are never merged and the highest is never
     taken silently.
  2. **Known exploited.** This triggers by itself, whatever the score.
- **The case records what opened it:** the rule, the trigger, the value and the source record
  or owner-set severity it was read from, and the time.
- **A later change never closes or downgrades a case.** If the source revises its score or a
  person changes the severity, the case stays as it is; the change is shown on it.
- **Nothing else opens a case.** A discovered CVE never does, whatever its score. A candidate
  never does by itself.
- One issue has one case. A further product or release joins the existing case as a
  workstream or an exposure.

### D14 — Closing a case (owner P-4)

- The **case owner closes it**; closing is a named person's act.
- Themis **refuses** while a linked Finding has no decision, or a Finding decided `affected`
  has no ticket linked.
- Open tickets do not block: remediation lives in the ticket system (Q4).
- **Every close carries a reason and its evidence**, written by the case owner. The guard above
  is the minimum; it does not replace the reason. This also covers a case that has no Finding
  (opened on a candidate) or whose Findings are all not affected. Reasons:
  - `no_exposure_confirmed`: the investigation found no product exposed;
  - `all_not_affected`: every release exposure was assessed as not affected;
  - `remediation_in_tickets`: the remaining work is in the linked tickets;
  - `duplicate`: the same issue as another case, with a link to the case that stays.
- A closed case keeps everything. New evidence or a new exposure reopens it.

### D15 — A customer report with no CVE (owner P-5)

- **Before anything is created, Themis shows possible duplicates:** existing issues and cases
  that may be the same report. A person decides whether this is a new issue or belongs to an
  existing one, under D12. Nothing is merged by itself.
- The report always keeps its own identity and provenance as a source record, also when it is
  joined to an existing issue.
- A person files it. Themis creates the **issue** (own id, the report as its first source
  record) and **opens its case in the same step**: there are no version ranges for the engine,
  so a person must investigate from the first minute.
- Product, release and component are named by the person who files it, as evidence of a
  person, not of the engine.
- A CVE or an advisory that appears later is joined under D12.
- Built late (I9), because it needs D11's identity first.

## 5. Open choices for the owner

The owner said "ok" to this record on 2026-12-01 without changing a row, so the proposals
below stand until the owner says otherwise. Each is confirmed again at the step that uses it.
**O1-O6 are unchanged and unanswered here.** **O7 and O8 were new in revision 4**, raised by the
third review; that "ok" predates them, so they carry a recommendation and no answer. Both are
questions this record must not decide for the owner: O7 is a policy about how much noise the
estate accepts, and O8 is a change to a domain model. **Revision 5 adds no new owner choice**:
the fourth review's one accepted finding was a wire convention already fixed by EDR-DELIVERY-01
M2-2, which is a rule to follow, not a choice to offer.

| # | Choice | Proposal |
| --- | --- | --- |
| O1 | How long an index row is kept | 13 months, set by an env variable; a row tied to a candidate, a card or a case is never pruned |
| O2 | Backfill on first start | 30 days |
| O3 | Which candidate rungs gather a card by themselves | Rungs 2 and 3; a rung 4 (name only) candidate waits for a person's click, so a generic name cannot fill the estate with cards. Gathering only fetches the card; the engine alone judges (D5) |
| O4 | An NVD API key | Needed in practice: without one NVD allows 5 calls in 30 seconds, and the first backfill is slow. An operations setting, not a model decision |
| O5 | How long the change history of an index row and audit evidence are kept (review) | Decided at I1, apart from O1: audit evidence of a join, an alias or a case is never pruned |
| O6 | A historical backfill beyond the first 30 days (review) | A separate, operator-started run; decided at I1 |
| O7 | **New in revision 4.** Which associations are told to anyone, and which audience (D9) | Notify on a **match** (rung 1) and on a **person-confirmed alias** candidate (rung 3); rungs 2 and 4 stay in the Overview and send nothing. Reason: a rung-4 name candidate on a common package name can be hundreds of rows a day, and a channel that cries wolf gets muted — after which a real match is also unread. The audience is the one the release already resolves to, as a release evaluation does; no new audience is introduced. The event carries the rung either way, so the answer is a routing rule and never a contract change |
| O8 | **New in revision 4.** Whether a closed reason code is stored beside the occurrence verdict, so "cannot tell" can be labelled and filtered (D5) | **Yes, add one** — a small closed set (`no_range_for_world`, `version_unparsable`, …) beside `verdict_state`, not prose in `verdict_reason`. Reason: the state already exists (`open`), but the only place the cause lives today is free text rendered verbatim for a human, and a filter cannot key on prose. The alternative — re-deriving the cause when the Overview is read — would put a second copy of the engine's judgement in a read model, which is the stopgap this repository refuses. It **is** a domain-model change and so needs the owner's approval; asked at I4, with D7's record at I5 |

## 6. Steps (each on the owner's go, each with its VM check)

| Step | Scope | Result |
| --- | --- | --- |
| I0 | This record | The design is agreed |
| I1 | Knowledge: the slim source records with their history, the world index over them, the worker with checkpoints, per-source health; `GET /psirt/alerts` reads the index (**owner approval required** — new tables + API). Migrations under `internal/knowledge/adapters/store/migrations/`; the endpoint exists already and its new fields are spec-first in `api/knowledge.openapi.yaml`, handlers generated by `make generate-api-knowledge` | No CVE is lost to a read limit. Closes `PSIRT-WINDOW-1` |
| I2 | Knowledge: the CVE.org enrichment queue | No lookups on a page view; skipped lookups are gone |
| I3 | Knowledge: the alias list, stored candidates, the ladder (**owner approval required** — new tables + API); alias writes behind `RequireScope(ScopeAdmin)` (D6) | Matches say how strong they are; a false alarm can be rejected for good |
| I4 | Knowledge: candidate to card to engine; re-check on a new SBOM. O8 (the closed "cannot tell" reason code) is asked here — it is a **domain-model change** | Version verdicts; "newly associated" |
| I5 | Governance: the PSIRT Case, workstreams, exposures, triage state; opening rule and closing guard (D7, D13, D14). **Owner approval required — a new domain model**, and none is on record (D7) | An issue has one case across products, with owners |
| I6 | GUI: the Overview as in D8 | The view shows action, and says what it could not check |
| I7 | Vendor advisories as a discovery source | An advisory starts an alert before NVD has the details |
| I8 | Communication: the association event and its route (D9) — `knowledge.psirt_associated.v1` with its checked-in schema and contract test, the second subscription on the `knowledge` stream, a second reader in `cmd/communication`, and O7's routing rule once the owner has answered it | The team is told, and only about what the owner chose to be told about |
| I9 | Knowledge and Governance: issue identity without a CVE, correlation with merge and split, customer report intake (D11, D12, D15) | Reports and non-CVE issues enter the same lifecycle |

The domain model of section 4 is settled before the sequence, not by it. I1 and I2 come first
because they are the base and fix the reported fault, and they are built so that D11 and D12
fit later: source records are keyed by the source and its own id and keep their history from
the first row (D2). I1, I3, I4, I5 and I9 each add tables or change a domain model and an API,
so **each is asked again, with its why, alternatives, impact and files, before it is built**
(CLAUDE.md "must ask"). The order of the sequence is not what makes that approval unnecessary:
the design being agreed at I0 is agreement about shape, never about a table.
