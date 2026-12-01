# EDR-PSIRT-02 — PSIRT intelligence and triage: a stored world index, candidates, and cases

Status: **PROPOSED — 2026-12-01, revision 2 the same day.** Design only, nothing is built. The
owner answered the four framing questions (section 3). Revision 1 was reviewed on the owner's
side with the result "revise before approval"; revision 2 takes in that review and the owner's
five policy answers (section 3.1). Each step in section 6 waits for the owner's go.
Date: 2026-12-01
Author: the design discussion of 2026-12-01 (thread "Redesign PSIRT intelligence and triage").
Builds on: EDR-PSIRT-01 (the early alert and the bulletin register), EDR-KNOWLEDGE-01 (D5),
EDR-INCIDENT-01 (watches), EDR-GOVERNANCE-01.

## 1. Why this record exists

**What happened (2026-11-30, test VM).** The owner looked for one CVE in the PSIRT alert table
and it was not there. The CVE was 11 days old and had a High source score. The read answered
`older_not_read: 14457`: the world published about 16,500 CVEs in the 30-day window, and the
read keeps only the newest 2,000 (10 pages of 200). The same read skipped 660 CVE.org lookups.
Backlog `PSIRT-WINDOW-1`.

**Why a bigger page is not the fix.** The page is 200 on purpose: a wide window at NVD's full
page size came back as a stream reset (measured 2026-10-21, see `nvdPublishedPageSize`). And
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

**The real gaps are four:**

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
| P-3 | Who joins source records into one issue | **A link the source itself states is joined automatically; any other join waits for a person.** Every join can be undone |
| P-4 | When a case can be closed | **The case owner closes it, with a guard:** refused while a linked Finding is undecided or an affected one has no ticket linked. Open tickets do not block |
| P-5 | A customer report with no CVE | **The issue and its case are created in one step** when a person files it. A later CVE or advisory is joined to it |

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

### D2 — The world index: one slim stored row per published CVE

A new Knowledge table, the **world index**. One row per CVE the sources published, whatever its
severity, scored or not (finding F).

It holds only what is needed to list, sort, match and prove coverage:

- the CVE id; `published`, `modified` (as the source states them);
- `first_seen_at` and `last_seen_at` (when Themis read it; never the same thing as published);
- the source status (a rejected or withdrawn CVE keeps its row and says so);
- a short summary;
- **each source's score beside its source** (`nvd`, `cve.org`), never one merged score;
- the CWE ids; the affected vendor, product and package names, each with the source that gave it;
- the enrichment state (D3).

It is **not a card**: no Proposals, no reconciliation, no version ranges, no references, no
lifecycle. Nothing in Governance reads it. It answers "what was published and did we read all
of it", not "what does it mean for us".

**This amends EDR-KNOWLEDGE-01 D5 in one point, by the owner's answer Q3.** D5 says cards are
bounded by relevance and the feed is never mirrored. That stays true for **cards**. The index
is a list of what exists, about 16,500 small rows a month at today's rate. A note goes into
EDR-KNOWLEDGE-01 D5 when step I1 is built.

**The contract of the index (review, P2):**

- A source's update **adds a history row**; it does not overwrite what that source said before.
  The current row is the newest statement per source, the history is every earlier one.
- A rejected or withdrawn CVE keeps its row and its history.
- The index is keyed by the source record's own identifier. Which records are one issue is a
  separate, recorded statement (D12).

Retention: open choices O1 and O5.

### D3 — Ingestion is a background job with a checkpoint, never a page view

1. **A worker fills the index.** It walks NVD by **one-day slices**, the shape that is already
   proven for the NVD watch (a one-day span at the full page size does not reset). Per slice it
   pages until the source says the slice is done. There is no page budget that drops rows.
2. **A checkpoint per source.** It moves forward only after a slice is stored. A failed slice
   is retried with backoff and is never skipped.
3. **Writes are idempotent** (upsert by CVE id), so a retry makes nothing twice.
4. **Two walks:** by publish date (new CVEs) and by modified date (a score or names that
   arrived later, a rejection). Whether the existing NVD watch pass can feed the index from the
   pages it already fetches is checked in I1; if it can, there is one NVD walk, not two.
5. **Backfill** on first start: the last 30 days (open choice O2). **Reconcile** once a day:
   re-walk the last few days to catch a late change.
6. **Health is stated, per source.** Each source has its own checkpoint, its own status and
   its own "covered up to <time>". A current NVD walk says nothing about CVE.org enrichment or
   a vendor feed. When a worker is behind or a source is down, every read says so, and names
   the source. A list is never presented as complete when it is not, and "not covered" is
   never shown as "no match".
7. **CVE.org enrichment is a queue**, not a lookup on a page view. Rows with no score or no
   names wait in it, newest and highest first, paced to the source's limit, retried on error.
   The queue length is visible. The cap of 200 per read and the 20-second budget go away.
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
- Who, when and why are recorded; there is a history. Writing is admin-only.
- The list is about names, not about one CVE, so it is reused across all releases and products.
- **A component alias is not an issue correlation.** An alias answers "which of our components
  does this source name mean". Correlation answers "which source records are the same issue"
  (D12). They are two records with two approvals and two histories, and confirming one never
  does the other.

### D7 — The PSIRT Case, and the five things kept apart (Q4, review P1)

Revision 1 said "the case is the Finding". That is withdrawn: a Finding is one CVE on one
release, and a case must hold one issue across products.

**The PSIRT Case** is a new record in Governance:

```
PSIRT Case            one per issue: owner, lifecycle, history
  Product workstream  one per affected product: its own owner and progress
    Release exposure  one per release of that product: the component and the evidence
      Finding         the existing Governance record for that CVE on that release
        Position      the authorised decision
```

Five things, each with its own state, none a copy of another:

| Thing | It says | States |
| --- | --- | --- |
| Case lifecycle | Where the investigation of the issue stands | `intake`, `investigation`, `assessment`, `remediation_coordination`, `closed`; a closed case can be reopened |
| Product workstream | Who handles it for one product, and how far | owner; `open`, `assessed`, `remediation_linked`, `done` |
| Release exposure | Which component of which release, on what evidence | match or candidate rung; version status |
| Position | The decision on one Finding | as today (`affected`, `not_affected`, `accepted_risk`, ...) |
| Triage state | Whether a person has picked the item up | `awaiting_triage`, `under_investigation`, `triaged` |

Rules:

- The Finding and the Position are **unchanged**. A case links to Findings; it never holds a
  decision of its own about applicability.
- A Finding does not need a case. Most Findings are handled as today, without one (D13).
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

### D9 — Notification

Knowledge publishes an event when a candidate or a match is first associated with a product.
Communication routes it like the existing alerts. The message names the state (candidate or
match) in its first line.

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
- The build order of Q1 stays: CVEs and vendor advisories first. What changes is the model: it
  must take a report or a non-CVE issue without a redesign.
- **Not settled here:** how the Faultline card, which today is made from a canonical CVE,
  carries an issue that has none. That is designed and asked at step I9, before any table.

### D12 — Issue correlation is a recorded, reversible act (review P1, owner P-3)

- Every source record keeps its own identifier and provenance, whatever it is joined to.
- **A link the source itself states** (an advisory that names its CVE, a record that lists its
  aliases) is joined automatically, and the join records which source stated it.
- **Any other join** is only a suggestion. A person approves it. A model may suggest; it never
  approves.
- **Merge and split are both possible and both audited:** who, when, why, and what was joined
  or separated. A split restores the records as they were; identifiers and history survive
  both directions.
- A join changes which records are shown together. It never changes what any source said, and
  it never changes a Position.

### D13 — What opens a case (owner P-1)

Discovery, candidate association and case creation are three separate transitions.

- **A person opens a case** from the investigation queue, on a match or on a candidate.
- **A rule the owner sets may open one by itself.** Default: an engine-confirmed match whose
  source score is Critical or High, or that is known exploited. The rule is configuration, is
  recorded on the case as its opener, and can be switched off.
- **Nothing else opens a case.** A discovered CVE never does, whatever its score. A candidate
  never does by itself.
- One issue has one case. A further product or release joins the existing case as a
  workstream or an exposure.

### D14 — Closing a case (owner P-4)

- The **case owner closes it**; closing is a named person's act.
- Themis **refuses** while a linked Finding has no decision, or a Finding decided `affected`
  has no ticket linked.
- Open tickets do not block: remediation lives in the ticket system (Q4).
- A closed case keeps everything. New evidence or a new exposure reopens it.

### D15 — A customer report with no CVE (owner P-5)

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

| # | Choice | Proposal |
| --- | --- | --- |
| O1 | How long an index row is kept | 13 months, set by an env variable; a row tied to a candidate, a card or a case is never pruned |
| O2 | Backfill on first start | 30 days |
| O3 | Which candidate rungs gather a card by themselves | Rungs 2 and 3; a rung 4 (name only) candidate waits for a person's click, so a generic name cannot fill the estate with cards. Gathering only fetches the card; the engine alone judges (D5) |
| O4 | An NVD API key | Needed in practice: without one NVD allows 5 calls in 30 seconds, and the first backfill is slow. An operations setting, not a model decision |
| O5 | How long the change history of an index row and audit evidence are kept (review) | Decided at I1, apart from O1: audit evidence of a join, an alias or a case is never pruned |
| O6 | A historical backfill beyond the first 30 days (review) | A separate, operator-started run; decided at I1 |

## 6. Steps (each on the owner's go, each with its VM check)

| Step | Scope | Result |
| --- | --- | --- |
| I0 | This record | The design is agreed |
| I1 | Knowledge: the world index, the worker with checkpoints, health; `GET /psirt/alerts` reads the index | No CVE is lost to a read limit. Closes `PSIRT-WINDOW-1` |
| I2 | Knowledge: the CVE.org enrichment queue | No lookups on a page view; skipped lookups are gone |
| I3 | Knowledge: the alias list, stored candidates, the ladder | Matches say how strong they are; a false alarm can be rejected for good |
| I4 | Knowledge: candidate to card to engine; re-check on a new SBOM | Version verdicts; "newly associated" |
| I5 | Governance: the PSIRT Case, workstreams, exposures, triage state; opening rule and closing guard (D7, D13, D14) | An issue has one case across products, with owners |
| I6 | GUI: the Overview as in D8 | The view shows action, and says what it could not check |
| I7 | Vendor advisories as a discovery source | An advisory starts an alert before NVD has the details |
| I8 | Communication: the association event and its route | The team is told |
| I9 | Knowledge and Governance: issue identity without a CVE, correlation with merge and split, customer report intake (D11, D12, D15) | Reports and non-CVE issues enter the same lifecycle |

The domain model of section 4 is settled before the sequence, not by it. I1 and I2 come first
because they are the base and fix the reported fault, and they are built so that D11 and D12
fit later: the index is keyed by the source record's own id and keeps source history from the
first row. I1, I3, I5 and I9 each add tables or change a domain model and an API, so each is
asked again before it is built.
