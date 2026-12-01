# EDR-PSIRT-02 — PSIRT intelligence and triage: a stored world index, candidates, and cases

Status: **PROPOSED — 2026-12-01.** Design only, nothing is built. The owner answered the four
framing questions on 2026-12-01 (section 3). Each step in section 6 waits for the owner's go.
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
| SecurityIssue | The Faultline card (own id; the CVE is an alias) | The full record of an issue that is relevant to us |
| SourceRecord, SourceEvidence | The card's source Proposals: one per source, append-only, each score kept with its source | Unchanged |
| ProductOccurrence | The release inventory in Evidence | Unchanged |
| IssueAssociation with version | The engine match: purl, per-ecosystem version ranges, vendor statements, carrier or scope | The only place a version verdict comes from |
| ComponentAssessment, PSIRTPosition | Finding and Position in Governance, with history | Gains an owner and a triage state (D7) |
| KEV, EPSS, OSV, vendor feeds | Existing feeds and sweeps | Unchanged |
| NotificationRecord | Communication (mail, Teams, tickets) | Gains one route (D9) |

**The real gaps are four:**

1. Discovery runs only on a page view and stores nothing (A, E, F).
2. A candidate is only shown; it never becomes a card the engine can judge (D).
3. There is no alias list a person can confirm (C).
4. A case has no owner and no "awaiting triage" state.

## 3. The owner's four answers (2026-12-01)

| # | Question | Answer |
| --- | --- | --- |
| Q1 | What enters the PSIRT intelligence system | **CVEs and vendor advisories first.** Customer reports and non-CVE issues later, with their own intake |
| Q2 | How a CVE is matched to our products | **Hybrid.** Exact matches count as matches; alias and name matches are shown only as candidates |
| Q3 | What Themis stores | **A slim index of every CVE, full records only for ours** |
| Q4 | How much workflow Themis owns | **Discovery, association and triage.** Remediation work stays in the ticket system, linked from the case |

## 4. Decisions

### D1 — Four responsibilities, four owners

| Responsibility | Question | Owner |
| --- | --- | --- |
| Discovery | What did the world publish? | Knowledge (the world index, D2-D3) |
| Association | Which of our releases may carry it? | Knowledge makes candidates and engine matches (D4-D6) |
| Assessment | Is it applicable, and what do we do? | Governance (Finding, Position, case owner, D7) |
| Notification | Who must know? | Communication (D9) |

The Overview owns none of them. It only shows stored state (D8).

**A candidate is never shown as a confirmed vulnerability.** Discovery, candidate, engine match
and decision are four different states, and every screen and event names which one it is.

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

Retention: open choice O1.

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
6. **Health is stated.** The worker records a feed-health row. The index knows "covered up to
   <time>". When the worker is behind or a source is down, every read says so. A list is never
   presented as complete when it is not.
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
   created because a component we hold named it.
3. The releases that carry the component are **correlated against the new card**. The engine
   gives the version verdict. An affected or undecidable match becomes a Finding in Governance
   as for any CVE; a version the range excludes is recorded as not affected by the stated range
   and stays in the history, not in the active queue.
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

### D7 — Triage: an owner and a state on the case (Q4)

The **case is the Finding**. Governance already holds its decision, rationale, premise, review
date, fix availability, deadline and ticket link. Added:

- an **owner**: the named person who investigates;
- a **triage state** beside the decision: `awaiting_triage`, `under_investigation`, `assessed`.

New evidence re-opens a case the way it does today (the disposition watcher), so the states are
not a one-way line. Remediation work, validation and closure stay in the ticket system and are
linked from the case; Themis does not become a second ticket system.

A candidate that has no Finding yet (rungs 2-4 before the engine judged, or where the engine
cannot judge) is reviewed in Knowledge: confirm the alias, reject it, or leave it open.

### D8 — The Overview is a projection

The PSIRT view reads stored rows only. It triggers no source call.

- **Counters:** candidates and matches at Critical/High; awaiting triage; known exploited;
  remediation in progress.
- **Investigation queue:** each row says what it is (match or which candidate rung), on what
  it matched, and the version status.
- **Filters:** all intelligence; associated with our products; awaiting investigation;
  applicable; not affected; known exploited; unscored or incomplete; recently updated; and
  **newly associated**, which is not the same as newly published.
- **Intelligence health:** per source "current" or "behind since", the time the index is
  covered up to, the enrichment queue length.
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

## 5. Open choices for the owner

The owner said "ok" to this record on 2026-12-01 without changing a row, so the proposals
below stand until the owner says otherwise. Each is confirmed again at the step that uses it.

| # | Choice | Proposal |
| --- | --- | --- |
| O1 | How long an index row is kept | 13 months, set by an env variable; a row tied to a candidate or card is never pruned |
| O2 | Backfill on first start | 30 days |
| O3 | Which candidate rungs gather a card by themselves | Rungs 2 and 3; a rung 4 (name only) candidate waits for a person's click, so a generic name cannot fill the estate with cards |
| O4 | An NVD API key | Needed in practice: without one NVD allows 5 calls in 30 seconds, and the first backfill is slow |

## 6. Steps (each on the owner's go, each with its VM check)

| Step | Scope | Result |
| --- | --- | --- |
| I0 | This record | The design is agreed |
| I1 | Knowledge: the world index, the worker with checkpoints, health; `GET /psirt/alerts` reads the index | No CVE is lost to a read limit. Closes `PSIRT-WINDOW-1` |
| I2 | Knowledge: the CVE.org enrichment queue | No lookups on a page view; skipped lookups are gone |
| I3 | Knowledge: the alias list, stored candidates, the ladder | Matches say how strong they are; a false alarm can be rejected for good |
| I4 | Knowledge: candidate to card to engine; re-check on a new SBOM | Version verdicts; "newly associated" |
| I5 | Governance: owner and triage state on the Finding | A case has a person and a state |
| I6 | GUI: the Overview as in D8 | The view shows action, and says what it could not check |
| I7 | Vendor advisories as a discovery source | An advisory starts an alert before NVD has the details |
| I8 | Communication: the association event and its route | The team is told |

I1 and I2 come first: they are the base, and they fix the reported fault. I1, I3 and I5 each
add a table or change a domain model and an API, so each is asked again before it is built.

Later, outside this record: customer reports and issues with no CVE (Q1), which need an intake
form and a non-CVE identity; the card's own id already allows it.
