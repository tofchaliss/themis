# EDR-PSIRT-02 — PSIRT intelligence and triage: a stored world index, candidates, and cases

Status: **ACCEPTED as the CONDITIONAL DESIGN BASELINE — owner decision, 2026-12-02, on revision
16.** Design only; **nothing is built and no implementation is authorised.** The owner answered
**O11** that day: revision 16 is the conditional design baseline, the condition being the recorded
**F1-F4** implementation gates — F1, F2 and F3 settled at **I9**'s domain-model approval, F4 at
**I4** and **I8** (section 6). **O1 to O10 stay open** until their gates, and baseline acceptance
answers none of them.

**Step I1 is built (2026-12-03), on the owner's go for that step alone** — the stored source
records, the world index, the ingest worker and `GET /psirt/alerts` reading the index. The owner
answered **O1, O2, O4, O5 and O6** with it ("go for all 5"). What was built, every reading made
while building it, and the VM check (**passed 2026-12-03**, section 7.6) are in **section 7**. The
design above is unchanged.

**Step I2 is built (2026-12-03), on the owner's go for that step alone** — the CVE.org enrichment
queue: the lookup is a background job with state, attempts and last error per record, and the
alert read makes no lookup. What was built and every reading made while building it are in
**section 8**, with the VM check (**passed 2026-12-03**, section 8.6).

**Step I3 is built (2026-12-04), on the owner's go of that day and the owner's "ok" on the step's
own ask** — the stored associations with their rung, the alias list, the ladder, and a background
matching so that the alert read walks no inventory. What was built and every reading made while
building it are in **section 9**, with the VM check (**passed 2026-12-04**, section 9.6).

**I3 to I9: the owner's go of 2026-12-04 covers them as one piece of work** ("take it up in one
go"), so no step waits for a separate go any more. What that go does not replace: I3, I4, I5 and
I9 each add tables or change a domain model and an API, and each is still shown to the owner
before it is built (why, alternatives, impact, files); and the gates F1 to F4 stand. **O3 and O7
to O10 were answered the same day, each as its proposal stood** (section 5). Each step still lands
as its own PR with its VM check. Until a step's section says it is built, it is not.

**Step I4, part 1, is built (2026-12-04), on the owner's go of that day for I4 to I7** — gate F4
on the verdict side: the assessment contract of D9 (the three held stamps, the commit protocol,
the fence with its lowering and its audit, the bounds) and its acceptance evidence, the 13
scenarios / 24 cases on a real database. The owner answered **O12 and O13** with it, both as
proposed. What was built and every reading made while building it are in **section 10**, with
the VM check (**passed 2026-12-04**, section 10.6).

**Step I4, part 2, is built (2026-12-04), on the same go** — D5: a match the engine is asked
about has its CVE's card fetched and the engine gives the version verdict; affected and cannot
tell are recorded as an occurrence and open a Finding over the existing path, not affected is
kept on the match; a name-only match waits for a person's "Check"; a new SBOM is matched and
judged without waiting out the period. What it adds was shown to the owner the same day. What
was built and every reading made while building it are in **section 11**. **Its VM check (task
4.15) was run 2026-12-04** (section 11.6): the mechanics pass and the engine gives the three
answers; about half of the fetched cards state no version range, so their matches read "cannot
tell" (`PSIRT-GATHER-RANGE-1`).

**Step I5, part 1, is built (2026-12-04), on the same go** — D7 and D14 in Governance: the PSIRT
Case of one CVE, a workstream per product, the release exposures with their evidence, the
closing guard, reopening, and the triage state, all over the API and admin only. A person opens
a case; the rule that opens one by itself (D13) is part 2. What it adds was shown to the owner
the same day. What was built and every reading made while building it are in **section 12**.
**Its VM check (task 5.8, the part-1 half) passed 2026-12-04** (section 12.6); the VM has one
product, so one case across two products is proven by the tests only.

**Step I5, part 2, is built (2026-12-04), on the same go** — D13's rule and the keeping of a
case up to date without a person. The rule is a stored setting, **off until a person switches it
on**, with the two triggers of D13; it acts only on what happens after the switch-on. A new
match, a CVE becoming known exploited and a severity changing are recorded as **case signals**
and settled by a worker: the rule opens a case, an open case is brought in line, a closed case
is reopened on a new exposure or shows the change and stays closed. Open cases are also
refreshed on a period. What it adds was listed for the owner with part 1. What was built and
every reading made while building it are in **section 13**. **Its VM check passed: the first
look 2026-12-04, the second look 2026-12-07** (section 13.6).

**Step I6, part 1, is built (2026-12-04), on the same go** — the case pages in the React GUI:
the list of cases, one case whole with its workstreams, exposures and history, the acts an
admin does on a case, the case rule and the signals. GUI only: no API and no table changes.
What the step adds, in its two parts, was shown to the owner the same day. Part 2 is the
Overview as a projection (D8). What was built is in **section 14**. **Its look on the VM is
not done yet.**

**Step I6, part 2, is built (2026-12-04), on the same go** — the Overview as a projection
(D8). The alert read of Knowledge gains the window the days count (published, updated, newly
associated), the rows that are unscored or incomplete, and "known exploited" for the CVEs
Themis holds a card for. Governance gains one read, `GET /psirt/overview`, that answers the
triage state, the case and the Findings with their Position for the CVEs a page shows, and
the case counters. The PSIRT card shows the counters, the filters, the triage state and the
case of a row, the engine's verdict and the Position as two separate filters, and the
completeness note of O9. No new table. What was built and every reading made while building
it are in **section 15**. **Its VM check passed: the API half 2026-12-04, the look by eye
2026-12-08** (sections 14.5 and 15.5).

**The CVE.org range gap filler is built (2026-12-04), on the owner's choice of the same day**
(`PSIRT-GATHER-RANGE-1`). When a fetched card states no version range, the same fetch reads
the CVE's own record at CVE.org and keeps the affected versions its CNA states, as CVE.org's
own Proposal. It is asked last and only for that gap. No new table, no API change, no new
setting. What was measured first, what was built and every reading made while building it are
in **section 16**. **Its VM check passed 2026-12-05** (section 16.7): CVE.org gave a range to 83
of the 84 fetched cards that stated none, and on the cards it filled the engine now answers 82
of every 100 matches by arithmetic.

**Step I7 is built (2026-12-07), on the owner's go of 2026-12-04 for I4 to I7** — vendor
advisories as one more source of the world index (D3 item 9). Knowledge reads Red Hat's public
list of security advisories; one advisory is one stored record that names its CVEs, never a
copy per CVE. The vendor's severity word is shown beside the vendor and is never turned into a
score. A CVE that only an advisory names is asked about at CVE.org, and its own date is used
once it is known, so an old CVE does not read as new. No new table; three optional fields on
the alert; one new setting, off by default; one more outbound read. It raised **O14** (does a
vendor's word start an alert when no source has a score), which the owner **answered
2026-12-07, as proposed: yes**. What was built and every reading made while building it are in
**section 17**. **Its VM check (task 7.4) passed 2026-12-07** (section 17.6): 1,869 advisories
of 30 days were stored with no error, and three CVEs of the last 7 days are listed on the word
of the vendor alone, two of them tied to our products. **One finding:** the source adds many
"Name only" ties for old CVEs (`PSIRT-ADVISORY-TIES-1`). The owner chose the same day to tie an
advisory's names only while the CVE is new; that is built (section 17.3, reading 12) and **its
look on the VM passed the same day** (task 7.5): the ties on a Red Hat package name fell from
8,583 to 1,475.

**Step I8 part 1 is built (2026-12-07), on the owner's go of that day ("go I8")** — the
Knowledge half of D9: every state a tie enters is recorded once, ever, in a new table
(migration 20, seeded with today's states so switching on replays nothing), and the event
`knowledge.psirt_associated.v1` is published for what the owner's O7 answer tells: a match, a
name a person confirmed, a verdict that got worse. One admin-only route tells a tie's state
again, with a reason. **Nothing consumes the event yet**: Communication's subscription and route
are part 2. What was built and every reading made while building it are in **section 18**;
**its VM check (task 8.10, part-1 half) passed 2026-12-07** (section 18.5): every one of the
29,041 ties was seeded, nothing was told at the switch-on, and a told-again tie published once.

**Step I8 part 2 is built (2026-12-07)** — Communication's half of D9: a second subscription on
the `knowledge` stream keeps each told tie, and each release gets **one summary at most every
hour** (the owner's choice of 2026-12-07 on the delivery shape), as a webhook on the opt-in
`psirt_associated` route and a mail to the evaluation audience. **A release the Registry cannot
name waits** — never dropped, never sent to a guessed audience — and the wait is shown with its
age; an admin can close it as undeliverable, with a reason. What was built and the readings made
while building it are in **section 19**; **its VM check (task 8.10, part-2 half) passed
2026-12-07** (section 19.5): the first two summaries reached Teams and the mail.

**Revision 19 (2026-12-04) corrects the record inside F4, and is the prerequisite of step I4.**
The owner's reviews of the OpenSpec change (2026-12-03) found that D9's concurrency text asserted
outcomes its own locking protocol forbids: an in-flight assessment was said to *discard* when an
input-stamp advance, a fence advance or an administrative lowering **wanted** the row — but a
transaction that is waiting for a lock cannot change a row the assessment already holds, so that
assessment commits. D9 now states one rule for all three races (**whichever transaction takes the
contested row first decides, and a waiting transaction is invisible to the one holding the
lock**), the isolation level and every failure path, the bounds as named parameters, the order in
which startup reads a pinned fence, and the regression as **13 scenarios / 24 test cases** with
the ordering of each proved from the lock catalog. Like revisions 17 and 18 it is a correction to
a *contract inside F4*: **it approves nothing, authorises nothing and answers no open choice.** It
raises two for the owner, both asked with I4: **O12** (a change binds from its own commit onward —
is that accepted for a rollback) and **O13** (the defaults of the three bounds). Only D9, sections
5 and 6 and the review record changed. *(Both answered 2026-12-04, as proposed — section 5.)*

**Revision 18 (2026-12-02) is a narrow correction on top of the accepted baseline**, and does not
replace it. Revision 17 closed the fence's own read-then-act race on the *advance* side; the owner's
review of revision 17 found the **lowering** side unspecified, and undoable by the generation it
fences out — an operator rolls back from 12 to 11, a generation-12 process restarts, the ordinary
*greater ⇒ advance* rule takes it straight back to 12. The fence now records **whether its value
was chosen deliberately** (`pinned`), so a pinned fence denies a higher generation both advancement
and assessment; and the lowering itself is specified — exclusive lock, expected-generation check,
fence change and audit row in one transaction. Both land inside **F4**'s existing gate, and only
D9 and the I4/F4 test contract changed.

Revisions 16 and 17 preceded it: 16 took in the review of revision 15, moving the logic generation
into a lockable fence row; 17 made the fence advance a compare-and-advance under the row lock.

**What this record is.** The PSIRT design: a stored world index, a matching ladder, candidates
that become cards the engine judges, and a PSIRT Case that holds one issue across products.
**Section 4 is the contract** — D1 to D15, and it is the only place to read the current design
from. Section 5 holds the owner choices — **O1 to O13 answered as of 2026-12-04** (O12 and O13, raised by
revision 19, with I4) — and section 6 the
implementation sequence, each step gated separately.

**Where it stands.** Nineteen revisions, seventeen review rounds. The architecture has been accepted
across the last five rounds and is not reopened here: the responsibility boundaries, the matching
ladder, human authority over issue correlation, the Case/workstream/exposure model and the
engine-verdict/Position separation are settled. **Revision 16 finishes one contract** — D9's
commit protocol, which three rounds have now worked on. Revision 14 added a currency check,
revision 15 made it hold for the card and the inventory, and the owner's review of revision 15
found the last hole: the verdict-logic generation was a compiled constant, so a rolling deploy
could still commit a superseded assessment, and that was **documented as a window rather than
controlled**. Revision 16 moves the generation into a lockable **fence row**, which makes all
three inputs uniform; adds the input writer's own **one-transaction** contract for content plus
stamp; and extends the I4 regression to real database locking over all three races.

**The architecture the owner has accepted**, and the line the whole record is built on: *the
engine establishes technical evidence; Governance owns authorised decisions.* An engine verdict
may move a view and must never become an enterprise Position.

**The approval gate, now exercised.** What the owner accepted on 2026-12-02 is the **design
baseline only**: the domain-model approvals at I1, I3, I4, I5 and I9 remain separate gates,
**implementation is unauthorised** until its step is explicitly approved, and release readiness
remains conditional on O9 and on the two inherited defects of section 2. Acceptance of the
baseline is not permission to proceed on F1-F4 — that was the whole point of asking O11 rather
than assuming it.

**Review history is in section 3.2, per-round detail in Appendix A.2** — moved out of the
decisions on the owner's editorial note, so the contract is read from section 4 rather than
reconstructed from the history. **On the revision number:** each round's task asks for
"revision 4"; this is revision 19 because seventeen review rounds and one dependency disclosure
have followed revision 3, and the number counts revisions of this document.
Date: 2026-12-01, last revised 2026-12-04 (revision 19, D9); section 7 (step I1 as built) added
2026-12-03; section 10 (step I4, part 1, as built) added 2026-12-04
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
`internal/adapter/nvd/`, which the fifth review mistook it for; Appendix A). And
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

**Reusing those mechanisms inherits their open defects, and two are tracked.** This record builds
on the engine match and on Governance's mirror of the occurrence verdict, so it inherits whatever
is wrong with them; it does not fix them and must not be read as claiming they are sound:

| Tracked defect | What this record rests on it | Effect if unfixed |
| --- | --- | --- |
| **KN-CLAIM-1** (`docs/BACKLOG.md`, HIGH, filed 2026-09-16) — an upstream project name that is not a substring of the distro package name classifies the **real carrier** as `scope`, and a scope-only Finding silently leaves the triage queue | D4 rung 2 keys a candidate on package identity, and D5 hands the card to the same classifier. Measured on `CVE-2023-31122`: `http_server` vs `httpd` returns `scope` for three genuine carriers | A PSIRT candidate can become a Finding that drops out of the queue at priority 0. The ladder would be working and the row still unranked |
| **GOV-MIRROR-1** (`docs/BACKLOG.md`, MED-HIGH, filed 2026-09-16) — nothing checks that Governance's occurrence-verdict mirror agrees with Knowledge. Measured on one release: Knowledge 192 cleared, Governance 132 — **60 diverged, undetected for six days**, invisible to `/healthz`, `/readyz`, feed health, the relay and every reader cursor | D5 maps "cannot tell" onto the verdict and its Governance mirror, and says Governance never re-derives it — which is the correct design and exactly why a bypassed write diverges permanently | The Overview's engine-verdict filter family (D8) can disagree with the stored mirror, and nothing says so |

Neither is this record's to fix — the emission invariant already holds in code, so the gap is
reconciliation, which belongs to EDR-VERDICT-01's line of work, and the classifier belongs to
EDR-CORRELATION-01 D3/D4. They are named here because a PSIRT queue built on a classifier that
can mark a carrier `scope` inherits a false negative, and because D8's two filter families are
only as honest as the mirror behind them.

**What follows for this design** (owner P2, revision 9): **PSIRT completeness and queue
correctness cannot be claimed while either defect is unresolved or not explicitly accepted.** A
clean PSIRT Overview is not proof that every relevant component was classified correctly or that
the Governance mirror is current. D8 states what the view therefore says about itself, and
whether step I6 ships under that qualification is open choice **O9**.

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
| Q1 | What enters the PSIRT intelligence system | **Scope: CVEs, vendor advisories, customer reports and non-CVE security issues.** Delivery order: CVEs and advisories first, reports and non-CVE issues at I9 — *sequencing, not scope* (amended, revision 10) |
| Q2 | How a CVE is matched to our products | **Hybrid.** Exact matches count as matches; alias and name matches are shown only as candidates |
| Q3 | What Themis stores | **A slim index of every CVE, full records only for ours** |
| Q4 | How much workflow Themis owns | **Discovery, association, triage, investigation, ownership, assessment, remediation *coordination* and closure.** External ticketing stays the execution mechanism for remediation work; Themis owns the PSIRT lifecycle around it (amended, revision 10) |

**Q1 and Q4 are amended by the owner's review of revision 10**, which found both narrower than the
agreed direction. Their earlier wording is kept here because they are the framing decisions later
scope is read against, and the difference matters:

| | Said through revision 10 | Reads from revision 10 on |
| --- | --- | --- |
| **Q1** | "CVEs and vendor advisories **first**. Customer reports and non-CVE issues **later**, with their own intake" | Reports and non-CVE issues are **part of the intended architecture from the outset**. What is deferred is their *delivery* (I9), not their place in the model. This is what D11 and D15 already build, and what makes "nothing is re-keyed when reports come" (D2) a requirement rather than a courtesy |
| **Q4** | "Discovery, association and triage. Remediation work **stays in the ticket system**, linked from the case" | Themis owns **the PSIRT lifecycle**: investigation, ownership, assessment, remediation **coordination**, ticket linkage, workstream progress and closure. The ticket system **executes** remediation; owning the coordination of it is not the same as replacing it, which is what "stays in the ticket system" was read as |

Nothing in section 4 changes for this amendment — D7's workstreams, D13's opening and D14's closure
already implement the broader lifecycle, and "Themis does not become a second ticket system" (D7)
is the boundary that remains exactly where it was. What changes is that the framing no longer
contradicts them.

### 3.1 The owner's policy answers (P-1 to P-7)

These are decisions, not review narrative, so they stay here. Each was given in the round named.

| # | Question | Answer |
| --- | --- | --- |
| P-1 | What opens a PSIRT Case | **A person, plus a rule the owner sets.** Default rule: an engine-confirmed match that is Critical, High or known exploited |
| P-2 | The engine cannot tell the version | **An open Finding, labelled "cannot tell"**, never shown as affected |
| P-3 | Who joins source records into one issue | ~~A link the source itself states is joined automatically; any other join waits for a person.~~ **Replaced by P-7.** Every join can be undone |
| P-4 | When a case can be closed | **The case owner closes it, with a guard:** refused while a linked Finding is undecided or an affected one has no ticket linked. Open tickets do not block |
| P-5 | A customer report with no CVE | **The issue and its case are created in one step** when a person files it. A later CVE or advisory is joined to it |
| P-6 | Which severity the automatic case-opening rule uses | **The owner-set severity when there is one, otherwise the original source score, with its source named.** Known exploited is a trigger of its own |
| P-7 | Who joins source records into one issue (replaces P-3) | **A person for PSIRT, automatic for cards.** The engine keeps joining stated aliases for its CVE cards as today; joining records into a PSIRT Security Issue always needs a person |

### 3.2 Review history

Eight review rounds, each sent back to revise. **The current contract is section 4 — read it
there, not here.** This table exists for traceability: which round changed what, and where the
change lives. The per-round detail is in **Appendix A.2**, moved out of the decisions on the
owner's editorial note of revision 10 (the same conclusions were being restated in the revision
history, the decisions and the open choices, leaving a reader to reconstruct the contract from
three narratives).

| Round | Reviewed by | What it settled | Landed in |
| --- | --- | --- | --- |
| 1 | owner | The Case is its own record, not the Finding; the issue needs its own identity; correlation and triage states separated. Five policy answers (P-1 to P-5) | D5-D7, D11, D12 |
| 2 | owner | Human authority over every join (P-7 replacing P-3); three identities named apart; which score the opening rule reads (P-6); workstreams are progress, never a Position | D2, D7, D11-D13 |
| 3 | independent | Buildability: the event contract, the source-statement version, the "cannot tell" mapping, the Finding-creation path, spec-first and migration homes, the alias write scope, queue ordering. Raised **O7** and **O8** | D2, D3, D5, D6, D8, D9, §5 |
| 4 | independent | Event payload casing corrected to snake_case; the inbox dedup assumption stated. Five path findings **not taken** — the artifacts exist (Appendix A.1) | D9 |
| 5 | independent | Repeat of the path findings, again not taken; produced the path-authority convention | Appendix A.1 |
| 6 | owner | Three P1 contract defects: the digest covered mutable observation metadata; notification missed state escalation; the gathering rule contradicted O3. Plus five clarifications | D2, D3, D5, D7-D9, §5 |
| 7 | owner | Four lifecycle contracts: a report attached to an issue with no case; workstream linking on consolidation; full timestamp precision; association identity across retirement | D3, D9, D14, D15 |
| 9 | owner | Two P1 contract gaps: advisory-to-CVE cardinality; the existing Finding on a `not_affected` verdict. Plus the completeness qualification. Raised **O9** | D2, D3, D5, D7, D8, §5 |
| 10 | owner | **Whole-document review.** Twelve findings, four P1: Q1/Q4 framing corrected to the agreed scope; verdict-change notifications; immutable statement identity behind each CVE assertion; report-sourced exposures. Plus eight contract gaps — workstream accounting at closure, separated case counts, bounded re-announce, the Registry permanent-failure path, the complete state-key vocabulary, the multi-occurrence aggregate rule, timestamp syntax limits, feed absence ≠ withdrawal. Editorial: this history condensed | §3, D2, D3, D5, D7-D9, D14, D15, §5 |
| 11 | owner | Whole-document review; eleven of twelve revision-10 corrections confirmed. **Five gaps, one P1:** the verdict-notification generation named only the card version, so a changed component inventory could suppress a genuine transition; reports and non-CVE issues had no notification contract; three report-intake input combinations were undefined; the workstream closure disposition had no lifecycle; a disproved report-sourced exposure had no outcome. Raised **O10** | D9, D14, D15, §5 |
| 12 | owner | **No architectural defect found; design-baseline approval recommended.** All five revision-11 corrections assessed resolved and twelve cross-section consistency checks sound. Four final contract clarifications (**F1-F4**): the Case-event contract to the association event's precision; a controlled `disposition_code` vocabulary; the completion audit for an incomplete report exposure; the atomic write set and occurrence lock behind the assessment generation. Raised **O11** — is the baseline approval conditional on F1-F4 | D9, D14, D15, §5, §6 |
| 13 | owner | **Architecture retained; F1-F3 resolved, F4 partly.** One P1: locking the occurrence row serialized the writes but did not establish that the verdict being committed was computed from inputs still current, so an older assessment could overwrite a newer inventory's. Corrected with a post-lock currency revalidation against monotonic input stamps, plus a concurrency regression. No new owner choice | D9, §6 |
| 14 | owner | **Architecture retained.** One P1: the currency check was a post-lock *read*, so an authoritative input could advance between the check and the commit — the occurrence lock serializes assessment writers but says nothing to input writers. Corrected with a shared/exclusive locking protocol that holds the input stamps through the commit, a fixed lock order, a bounded-wait fallback that discards rather than commits, and a two-race regression. No new owner choice | D9, §6 |
| 15 | owner | **Architecture retained; the row-backed currency protocol accepted.** One P1: the rolling-deploy window was documented rather than enforced, so a superseded binary could still commit an assessment and send an irreversible notification. Plus two P2s: the input writer needed an explicit one-transaction contract for content plus stamp, and the regression needed to verify real locking rather than mock it. Corrected by moving the logic generation into an `active_verdict_generation` **fence row** — lockable, so uniform with the other two stamps — with startup and commit-time checks. No new owner choice | D9, §6 |
| 16 | owner | **Baseline accepted conditionally (O11 answered); architecture retained.** One P1: the fence's own advance compared against a pre-lock read, so two concurrent deployments could **regress** it — generation 12 advances, generation 11 then writes 11 — recreating the obsolete worker the fence exists to stop. Corrected to a compare-and-advance under the row lock — `SELECT … FOR UPDATE`, re-read, advance only if strictly greater — with the seed race settled on the row key and its loser re-reading under the lock. Plus a P2: I0 still asked O11 after it was answered. No new owner choice | D9, §6 |
| 17 | owner | **Baseline unchanged; one P2.** The fence's *advance* side was now sound but its **administrative lowering** was not specified, and was undoable by the generation it fences out: lower 12 to 11, a generation-12 process restarts, *greater ⇒ advance* returns the fence to 12. Corrected by recording whether the value was chosen deliberately (`pinned` — a pinned fence denies a higher generation both advancement and assessment) and by specifying the lowering: exclusive lock, expected-generation check, fence change and audit row in one transaction. No new owner choice | D9, §6 |

| 18 | owner (the reviews of the OpenSpec change `phase3-psirt-intelligence`, 2026-12-03) | **Baseline unchanged; a record correction inside F4.** One P1: D9 said an in-flight assessment discards when an input-stamp advance, a fence advance or an administrative lowering *wants* the row, which its own locking protocol forbids — a waiting transaction cannot change a row held `FOR SHARE`, so that assessment commits. Corrected to one lock-order rule for all three races. Plus seven findings on what those outcomes silently depend on: the isolation level and failure paths, the seed race's third comparison, deterministic ordering in the regression, the pinned-fence startup order, the bounds as named parameters, the isolation level asserted at runtime, and proof that a wait is the intended one. Raised **O12** and **O13** | D9, §5, §6 |

A round is numbered by the revision it reviewed, and each produced the next revision. **There is
no round 8:** revision 8 was not reviewed — revision 9 followed it as a dependency disclosure
(the KN-CLAIM-1 / GOV-MIRROR-1 note in section 2), and the review then landed on revision 9.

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
| **World CVE index** | A listing view for discovery: **one line per known CVE identifier**, put together from the source records that name that identifier — whoever named it first | the CVE id |
| **Security Issue** | The canonical issue that source records are joined to, by a person (D11, D12) | its own id |

So the NVD record and the CVE.org record of one CVE are **two source records** with two
histories. The world index shows them as one line, each score beside its source. The index is
a view for listing; it is not the store of the source records and it is not the issue
registry. The first build may hold the source records in a compact form, but the three keys
above are fixed from the first row, so nothing is re-keyed when advisories and reports come.

**A source record names zero, one or many CVEs, and the relationship is many-to-many** (owner P1,
revision 9). The three keys above are right, but revision 9 described the CVE reference in the
singular — "the CVE id it names when it names one" — which is true of an NVD or CVE.org record
and **false of a vendor advisory**, the case D3 item 9 and step I7 exist for. An advisory
`ADV-2026-001` naming CVE-A, CVE-B and CVE-C is **one** source record with **one** vendor-owned
identifier and **one** history, and the index needs **three** lines. Written in the singular, an
implementer could reasonably store three copies of the advisory or keep only the first CVE id.
Neither is correct, so the cardinality is stated:

| | Rule |
| --- | --- |
| **Source record → CVE** | **Zero, one or many.** The named-CVE set is a field of the statement, not part of the record's key. Zero is legitimate and necessary: a customer report (D15) or an advisory that names no CVE is a source record with no index line, which is what an issue with no CVE (D11) is built on |
| **CVE line → source records** | **Many.** A line is referenced by every source record whose current statement names it — the NVD record, the CVE.org record and each advisory that lists it, each with its own score beside its own source |
| **The advisory is never copied** | Its identity stays `(source, source_id)` and its history stays one chain. Three index lines reference one record; they do not own fragments of it. There is no per-CVE advisory row |
| **The link carries provenance** | Each link records which **statement** of that record asserted it and when Themis read it, so "which version of this advisory first named CVE-B" is answerable from the link, not only from the record. The statement is named by an immutable id — the next block |

**An advisory revision changes the links without touching the record's identity.** The named-CVE
set is class-1 source-stated content, so it is **inside the digest**: adding CVE-D is a new
statement under D3.3 — the current row is superseded, the new one becomes current, and the
identity and history are untouched, which is exactly the behaviour already specified. What
follows from it:

- **A CVE added** by the new statement gains a link, and its index line is created if no source
  had named it yet — the `named_only` path of the identifier-keyed block below.
- **A CVE dropped** by the new statement loses the link **from the current projection only**. The
  superseded statement keeps it, so "this advisory used to name CVE-C" stays answerable, and the
  **index line is never deleted** — it is a known identifier whatever any one source now says,
  and O1/O5 retention protects a line and the records behind it while anything references them.
- **Only the affected lines are rebuilt.** The projection is derived per link, so a revision that
  changes one CVE of three does not disturb the other two.

**A statement has an immutable id, and the assertion is keyed by it** (owner P1, revision 10).
Revision 10 said a link "records which statement asserted it" without saying how a statement is
named — and the obvious candidate is wrong: **the digest cannot be the key**, because D3.3 defines
a revert as a new statement whose digest equals an earlier one, so a digest can legitimately
repeat. The three-part answer:

| | |
| --- | --- |
| **`statement_id`** | The immutable identifier of one history row: assigned when the row is written, never reused, never changed, and never derived from content. It is the append-only history table's own key (D3.3), and it is what every assertion and every audit reference points at. The **digest** stays what it is — the identity of the *content*, used to tell a retry from a revision — and the two are not interchangeable |
| **Assertion records (history)** | Append-only, one row per `(statement_id, cve_id)`. A statement naming three CVEs writes three assertions. They are never updated or deleted, so the record of what was asserted when survives every later revision |
| **Current links (projection)** | Derived: the assertions of each source record's **current** statement, i.e. `(cve_id, source, source_id, statement_id)` where that `statement_id` is the current one. This is a projection and may be rebuilt from the assertions at any time |

**Add, remove, re-add is therefore three assertions and one current link, unambiguously.** An
advisory that names CVE-C, drops it, then names it again produces statements S1, S2, S3 with
assertions `(S1, CVE-C)` and `(S3, CVE-C)` — S2 asserts nothing about it — and exactly one current
link, pointing at S3 while S3 is current. The question "is this CVE asserted now" is answered by
the projection; "has it ever been, and by which version" by the assertions; and the two can never
disagree, because one is derived from the other.

**Which assertion is active when several source records name one CVE** is not a contest: each
source record contributes **its own** current link, and the index line shows them side by side as
D2 has said from the first revision — one line, each source's score beside its source, nothing
merged. There is no single "active assertion" per line, and nothing has to choose between sources.

This is a data-model contract, not a new decision: the index was already a projection over source
records (above), and this says what its grain is when one record speaks about several CVEs, and
what names the statement behind each assertion.

**An index line is keyed by a CVE *identifier*, not by a CVE having been published** (owner P2,
revision 6). Revision 6 said "one line per published CVE" and then allowed a vendor advisory to
create a line before NVD or CVE.org had the CVE at all — two different ideas under one word. The
identity is the identifier string; **who first named it and whether any source has published it
yet are recorded as attributes of the line, not as conditions of its existence**:

| On the line | What it says |
| --- | --- |
| `cve_id` | the identifier. The key, and the only thing the identity depends on |
| `first_named_by` | which source first named this identifier, and when Themis saw that |
| `publication_status` | per source: `published` (that source has a record for it), `named_only` (a source referred to it but no record exists there yet), `rejected`/`withdrawn` as the source says |

So the line's identity never depends on the publication sequence of a particular source, and a
line that exists only because an advisory referred to it is **visibly** that — it is not shown as
an NVD-published CVE with missing fields, which would read as "we failed to enrich it" rather
than "NVD does not have it yet".

The stored source records are **slim**, whatever the severity, scored or not (finding F). They
hold only what is needed to list, sort, match and prove coverage — and the fields fall into
**two classes that must never be mixed**, because D3's digest covers the first and not the
second (owner P1, revision 6):

**Class 1 — source-stated content.** What the source said. This is the statement, and it is what
the content digest of D3.3 covers:

- the source, the source's own id, and **the CVE identifiers it names — zero, one or many** (the
  many-to-many rule above; the set is content, so it is inside the digest);
- `published`, `modified` (as the source states them);
- the source status (a rejected or withdrawn record keeps its row and says so);
- a short summary;
- **that source's own score**; the index shows the scores side by side and never merges them;
- the CWE ids; the affected vendor, product and package names that source gave.

**Class 2 — Themis observation metadata.** What *we* did, not what the source said. It is stored
on the same row, it is **excluded from the digest**, and updating it creates no history row:

- `first_seen_at` — when Themis first read **this statement**, so it is set once per history row
  and never changes; and `last_seen_at` — when Themis last read it, which moves on every
  unchanged re-read. Neither is ever the same thing as `published`;
- the enrichment state and queue position (D3.7);
- the read/attempt counters and the last error, if any.

Only `last_seen_at` is mutable on a current row; the rest of class 2 is either set once or
advisory. That is what makes "update class 2 in place" safe: the row's **content** is immutable
once written, exactly as the digest asserts.

The line between the classes is the question "would this field be the same if a different
installation of Themis read the same source record?" Class 1 yes, class 2 no. A field whose class
is unclear is class 2: wrongly excluding a source field loses a revision, wrongly including an
observation field manufactures one on every poll, and only the second failure compounds.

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
- **An advisory may name a CVE before NVD or CVE.org has one** (third review; the identity
  consequence is the identifier-keyed block above). The index still creates the CVE-index row,
  keyed by the CVE id string the advisory states and marked `named_only` for the sources that do
  not have it; when NVD or CVE.org publish later, their source records join that existing index
  row and their status becomes `published`. The line then shows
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
3. **Writes are idempotent**, and "version" is a defined thing (third review; corrected on the
   owner's P1 of revision 6). A **statement's version is the SHA-256 digest of its class-1
   source-stated content** (D2) — and of **nothing else**. Content addressing is how Themis
   already identifies an immutable document (EDR-EVIDENCE-01 D3), and here it is the only
   identity that cannot disagree with the thing it identifies, because Themis computes it over
   what Themis stored. `modified` is the source's own bookkeeping about its record: it is
   recorded as what the source called it and is **inside** the digest as content, but it is not
   the version, so a source that changes a field without moving `modified` is still seen.
   - **Observation metadata is excluded, and this is the defect the owner caught.** Revision 5
     said the digest covers "the fields listed in D2", and that list included `last_seen_at` and
     the enrichment state. `last_seen_at` moves on **every** read, so every poll of an unchanged
     record would have produced a new digest, hence a new statement, hence a history row and a
     rebuilt index line — the exact opposite of the unchanged-read rule two bullets below, and
     unbounded growth driven by the poll interval rather than by the world changing. The digest
     covers class 1 only; class 2 is updated in place and **never** opens a revision.
   - **Canonical serialization**, so the digest is deterministic across processes and versions:
     the class-1 fields are serialized as a JSON object with keys sorted bytewise, no
     insignificant whitespace, absent fields omitted rather than written as null, and
     list-valued fields (the CWE ids, the affected names) sorted bytewise before writing — a
     source that reorders a list has not changed its statement. The serialization is part of the
     contract: changing it re-digests every record, so it is pinned by a test over stored
     fixtures from the first row.
   - **Timestamps keep every digit the source gave** (owner P2, revision 7). Revision 7 said
     "RFC 3339 in UTC at second precision", which **truncates**: two statements whose only
     difference is a sub-second `modified` would digest identically and the second would be read
     as an unchanged re-read — losing a revision, in the one field most likely to be the only
     thing that moved. The rule is **normalize the zone, never the precision**: convert to UTC
     (`Z`), and keep the instant exactly as stated, including fractional seconds; a source that
     states whole seconds keeps whole seconds. The one normalization applied to the fraction is
     that trailing zeros are stripped and an all-zero fraction is omitted, so `…:00.100Z` and
     `…:00.1Z` — the same instant written two ways — produce the same bytes. That is
     canonicalization, not truncation: **the same instant always digests the same, and different
     instants always digest differently**, at whatever precision the source works in.
     **The accepted syntax and the precision ceiling are part of that contract** (owner P2,
     revision 10), because "different instants always digest differently" is a stronger promise
     than a representation can keep unless its limits are stated. Accepted input is **RFC 3339**;
     the supported fractional precision is **nanoseconds**, the native precision of the
     implementation's time type. Then:
     - **Finer than nanoseconds** — a source stating more fractional digits than can be
       represented is **not** rounded or truncated into the digest. The **source's original
       string is preserved verbatim** and digested as given, because the alternative silently
       breaks the guarantee this rule exists to make.
     - **Unparseable or out-of-range** — the field is kept **verbatim as the source sent it**,
       marked unparseable, and digested as that string. It is never silently dropped, never
       replaced by a zero time, and never used for the current-vs-history ordering of D3.3,
       which falls through to the next key as though the timestamp were absent.
     - **A leap second** (`:60`) is accepted as written and preserved verbatim rather than
       normalized to the following second, for the same reason: normalizing would make two
       distinct source statements digest alike.
     In short, **the digest never improves on what the source said.** Where the instant can be
     represented it is canonicalized as above; where it cannot, the original bytes are the
     statement.
     The canonicalization test carries vectors for exactly this: fractional seconds at several
     precisions, trailing-zero variants of one instant, and two offsets (`+01:00` and `Z`)
     naming the same instant, which must collapse to one digest while two instants a
     millisecond apart must not.
   - **Uniqueness.** The history table is append-only on its own key. The *current* statement is
     a partial unique index — one row per `(source, source_id)` where `superseded_at IS NULL` —
     the same "one in force, every earlier one kept" shape as
     `idx_finding_owner_severities_current` (`000027_owner_severity`).
   - **Current vs history.** Current is the newest statement by the source's `modified`. **A
     statement with no `modified` orders by `published`; with neither, it orders by its own
     `first_seen_at`** — the read time stamped on that history row (the owner's clarification
     list, revision 6). The three are tried in that order, the first one present decides, and
     `first_seen_at` breaks any remaining tie, so the order is total and no two statements of one
     source can both be current. A record that arrives stating an **older** `modified` than the
     current row is stored as history and does **not** become current, so "current is the newest
     statement" stays true whichever order the slices land in. A record with no `modified` never
     displaces a current row that has one: an absent timestamp is not evidence of being newer.
   - **Retry vs revision.** The worker computes the digest before writing. Digest equal to the
     **current** row's ⇒ this is a retry or an unchanged re-read: `last_seen_at` moves, no
     history row, no event, no index rebuild. Digest different ⇒ a new statement: the current row
     gets `superseded_at`, the new row becomes current, and the index line is rebuilt. A digest
     that matches some *earlier* history row but not the current one is a revert, which is a new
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

   **Absence from a feed is not withdrawal** (owner P2, revision 10). A record that was in an
   earlier response and is missing from a later one could mean a withdrawal — or a pagination
   fault, a source outage, a changed query window, a re-indexing, or a bug in this worker. Those
   are indistinguishable from the outside, so:
   - **Only an explicit source status** (`rejected`, `withdrawn`, as the source itself states it)
     or a **defined source-specific reconciliation rule** may change a record's status. A rule
     has to say what the source guarantees about completeness for a given query before it may
     read a gap as a fact; absent such a guarantee there is no rule, and silence stays silence.
   - **A missing record keeps its current statement untouched.** Its `last_seen_at` simply stops
     advancing, which is observable without being an assertion.
   - **Coverage and record lifecycle are separate axes.** A gap moves the source's *health*
     ("covered up to", behind-since) and never the *record's* status. This is the same rule as
     item 6's main clause, one level down: "not covered" must not become a statement about any
     particular record, just as it must not become "no match".
   The failure this forbids is the expensive direction: a source hiccup that silently retires
   live records would clear Findings nobody decided, which is the one thing every other rule in
   this record is arranged to prevent.
7. **CVE.org enrichment is a queue**, not a lookup on a page view. Rows with no score or no
   names wait in it, paced to the source's limit, retried on error. The queue length is visible.
   The cap of 200 per read and the 20-second budget go away (`PSIRTMaxCVEOrgLookups`,
   `PSIRTLookupBudget` in `internal/knowledge/app/psirt.go`).

   **"Highest first" needs a rule for a row that has no score, and this is it** (third review).
   Today's read sorts the lookup list by score descending only — `fillFromCVEOrg` in
   `internal/knowledge/app/psirt.go`, which is the **greenfield** Knowledge app ring and the
   code this design replaces, not a frozen-monolith reference (fourth and fifth reviews both
   doubted the path; verified in Appendix A, and the monolith holds no PSIRT file for it to be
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
   **One advisory is one source record with one history, however many CVEs it names** (owner P1,
   revision 9): the worker stores it once under `(vendor, advisory id)` and writes one index link
   per named CVE, per D2's many-to-many rule. It does **not** store the advisory once per CVE —
   that would give one document several identities and several histories, and a later revision
   would then have to be applied N times and could half-fail. A revision that changes the named
   set is one new statement whose links are recomputed; the checkpoint and the digest rules of
   items 2 and 3 apply unchanged, because this is one record like any other.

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
   applicability.** It only puts the card where the engine can judge it.

   **Which rungs gather, stated once and consistently** (owner P1, revision 6). Revision 6 said
   "a confirmed alias decides that the card is fetched", which described rung 3 alone and
   contradicted O3 — rung 2 is an exact package-identity candidate, not a person-confirmed alias,
   and O3 has it gathering too. The policy, per rung:

   | Rung | Gathers a card | Why |
   | --- | --- | --- |
   | 1 (match) | already has one | a match presupposes a card |
   | 2 (`identity`) | **automatically** | the purl type, namespace and name are ours; this is evidence, not a name resemblance |
   | 3 (`alias`) | **automatically** | a person already confirmed that the source's name means our component (D6) |
   | 4 (`name`) | **no — waits for a person's action** | a generic name could otherwise fill the estate with cards |

   Gathering is **fetching, never judging**: it creates no applicability decision, no Position
   and no suppression, and **only the engine gives the version verdict** (item 3). What a rung
   decides is whether the card is fetched; what the card applies to is never a rung's business.
   This is O3's proposal, which the owner's revision-6 review restated as the required
   behaviour; O3 stays listed in section 5 and is confirmed at I4 like every other choice.
3. The releases that carry the component are **correlated against the new card**. The engine
   gives the version verdict, and each outcome has one defined treatment (owner, P-2):

   | Engine result | Treatment |
   | --- | --- |
   | Affected | A Finding in Governance, as for any CVE |
   | Not affected by the stated range | The occurrence is **recorded with its verdict**; it is not an open carrier, so it does not put a Finding in the queue. What happens to a Finding that **already exists** is the next block — never a deletion |
   | Cannot tell | An **open Finding labelled "cannot tell"**. It is undecided, has priority and a deadline like any open Finding, and is never shown or counted as affected |

   The third row keeps the standing rule that a gap in evidence must never hide a live
   vulnerability (EDR-KNOWLEDGE-01 D13-D14: an undecidable range is never cleared;
   EDR-CORRELATION-01 D3: an unknown claim class acts as carrier).

   **"Not affected" is two different situations, and revision 9 described only one of them**
   (owner P1, revision 9). It said "no active Finding, not in the queue", which reads correctly
   for an occurrence being assessed for the first time and dangerously for one that already has a
   Finding — "no active Finding" could be read as deactivating it. A later vendor fix or a
   re-judged range turning the verdict `not_affected` must never delete a Finding, close a Case
   or touch a Position. So:

   | | Then |
   | --- | --- |
   | **No Finding exists** | A not-affected engine result **does not create one.** The occurrence is still recorded with its verdict — EDR-VERDICT-01 D2 exists precisely so that "checked and fine" stays distinguishable from "never looked", which is what silently dropping the match used to destroy |
   | **A Finding already exists** | It is **retained**, with all of its history. The occurrence verdict is mirrored through the existing `knowledge.component_verdict_changed` seam onto the Finding's component row (`OnComponentVerdictChanged`), and **nothing else happens**: no deletion, no archival, no Case closure, no change to any Position |

   **Queue visibility is derived, not decided.** A Finding leaves the triage queue when every
   carrier occurrence is cleared or covered by the Position, and cleared occurrences contribute
   zero to priority while open ones are never discounted — re-derived from the mirrored state **at
   read time**, which is how `000012_component_verdict` and EDR-VERDICT-01 D7 already define it.
   So the Finding leaving the queue is a *consequence* of the verdict, not an act performed on the
   Finding, and it reverses by itself if the verdict reopens.

   **The line this protects is the one the whole record is built on.** An engine verdict is a fact
   about software; a Position is an authorised decision. The engine may therefore remove a Finding
   from a queue and must never *answer* it: a cleared occurrence is not a `not_affected` Position,
   and only a Position suppresses (D8's two filter families say which a reader is looking at). The
   acknowledged **GOV-MIRROR-1** dependency makes this sharper rather than softer — the mirror has
   to converge, and convergence must stay a projection catching up, never an implicit governance
   decision. A reconciler that may overwrite Governance's mirrored verdict must not be able to
   reach a Finding's lifecycle or its Position.

   **One Finding, many occurrences: the aggregate rule** (owner P2, revision 10). The verdict is
   per **occurrence** while the queue is described per **Finding**, and a Finding routinely holds
   several components — some cleared, one open, one later reopening. Stated explicitly:

   - **The Finding stays one aggregate.** Occurrences are content on it (`finding_components`),
     never separate Findings. No verdict change on any occurrence creates a second Finding for
     the same (Release, Faultline), which is what makes the find-or-create of D5 idempotent in
     both directions.
   - **Each occurrence is mirrored independently and idempotently.** One
     `knowledge.component_verdict_changed` carries one occurrence's new state and touches only
     that component's row; a redelivery is a no-op; a change for a Finding that does not exist
     yet is a no-op, not an error, because the `component_matched` that creates it carries the
     same verdict.
   - **Queue membership is recomputed from the complete current carrier set**, never adjusted by
     a delta. A Finding is in the queue while **any** carrier occurrence is open and not covered
     by the Position; cleared occurrences contribute zero to priority and open ones are never
     discounted. So one occurrence reopening returns the Finding to the queue on the next read,
     and one clearing does not remove it while another stays open.
   - **Reopening resets nothing that a person decided.** It creates no Finding, re-opens no Case
     by itself, and leaves the Position exactly as it stands — if that Position suppressed the
     Finding, the disposition watcher is the mechanism that re-asks the question, not the verdict.

   This is the existing architecture (EDR-VERDICT-01 D5/D7) rather than anything new; it is
   written out here because this record describes the queue at Finding level and the verdict at
   occurrence level, and the join between them was left implicit.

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
   `internal/knowledge/domain/verdict.go` — are verified in Appendix A, which two review rounds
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

Which rungs gather by themselves is open choice O3; the per-rung table in item 2 is that
proposal written out, and the two now say the same thing.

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
PSIRT Case             one per issue: owner, lifecycle, history
  Product workstream   one per associated product: its own owner and progress
    Release exposure   one per release of that product: the component and the evidence
      [Finding]        OPTIONAL — the existing Governance record for that CVE on that
      │                release. Present only once the engine has judged; a candidate
      │                exposure (rungs 2-4) has none, and that is not a missing row
      └─ [Position]    OPTIONAL — and only under a Finding: the authorised decision.
                       No Finding ⇒ no Position ⇒ nothing is affected
```

**The bracketed levels are optional, and the nesting is not a promise that they exist** (owner
P2, revision 6; the hierarchy read as though every exposure had a Finding under it):

- A **release exposure may exist as a candidate**, with no Finding at all. It carries its rung
  and its version status (`unknown` for a candidate) and is reviewed in Knowledge (D6).
- An **engine-confirmed result creates or links the Finding over the existing Governance event
  path** — `knowledge.component_matched` → Governance's consumer, never a cross-context write
  (D5). The case links the Finding; it does not own it or create it.
- A **Finding has its own Position**, and the Position is the only thing that says a release is
  affected.
- Therefore a **candidate must never be read as a Finding, and an exposure without a Finding is
  not an affected release**. An exposure with no Finding and an exposure whose Finding is decided
  `not_affected` are different states, and the Overview names which (D8).
- **Optional means "not yet", never "no longer"** (owner P1, revision 9). An exposure that has a
  Finding keeps it: a later engine verdict of `not_affected` does not take the level away, close
  the workstream or close the case (D5). The bracket marks a level a candidate has not reached,
  not one an engine result can remove. So the exposure's **version status** may change while its
  Finding and Position stand — which is the same separation one level down.

This is a clarification of the relationship, not a change to the domain model.

Five things, each with its own state, none a copy of another:

| Thing | It says | States |
| --- | --- | --- |
| Case lifecycle | Where the investigation of the issue stands | `intake`, `investigation`, `assessment`, `remediation_coordination`, `closed`; a closed case can be reopened |
| Product workstream | Who handles it for one associated product, and how far | owner; `open`, `assessed`, `remediation_linked`, `done` |
| Release exposure | Which component of which release, on what evidence | **evidence kind**: engine `match`, candidate `rung 2-4`, or **`report`** — a person's statement from an intake (D15), which is evidence of a person and never of the engine; plus version status |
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

- **Counters:** candidates and matches at Critical/High; awaiting triage; known exploited; cases
  in remediation coordination; and the four case-related counts below, **each its own measure**.
- **Case counts are never one number doing several jobs** (owner P2, revision 10). "Open cases",
  "issues with an open case" and "consolidations outstanding" are different questions that happen
  to agree most of the time, and a single deduplicated count would be wrong exactly when it
  matters:

  | Counter | Counts | Differs when |
  | --- | --- | --- |
  | **Open cases** | actual open Case **records** | a merge left two open cases on one issue — this reads 2 |
  | **Issues with an open case** | distinct **Security Issues** having at least one open case | the same situation — this reads 1 |
  | **Consolidations outstanding** | duplicate **pairs** awaiting a person's consolidation (D14) | the same situation — this reads 1, and is the work item |
  | **Issues awaiting a case** | issues flagged `case_required` (D15) with no case at all | always its own thing: an obligation nobody has discharged, which is not an open case and must not hide inside one |

  Reading the first two together is how an operator sees a duplicate pair exists at all; the
  third is what they act on. Collapsing any of them into "open cases" would make a backlog item
  invisible in the one state where it needs doing.
- **Investigation queue:** each row says what it is (match or which candidate rung), on what
  it matched, and the version status.
- **Filters:** all intelligence; associated with our products; awaiting investigation; known
  exploited; unscored or incomplete; recently updated; **newly associated**, which is not the
  same as newly published; and the two applicability families below, which are **never merged
  into one "not affected" filter**.
- **The engine's verdict and the authorised Position are different filters, and the Overview
  says which it is showing** (owner's clarification list, revision 6). They answer different
  questions and can disagree, which is the whole point of AI-proposes/humans-decide:

  | Filter family | Reads | Vocabulary |
  | --- | --- | --- |
  | **Engine version verdict** | Knowledge's occurrence verdict for this component (D5) | `affected` · `not_affected` · `cannot tell` · `unknown` (a candidate, not yet judged) · `not checked` (no SBOM, or the inventory could not be read) |
  | **Governance Position** | the authorised decision on the Finding, when there is one | `not_affected` · `accepted_risk` · … as today, plus **undecided** and **no Finding** |

  A row the engine calls `not_affected` with no Position is "the engine cleared it, nobody has
  ruled"; a row with a `not_affected` Position is "a person or policy decided". Only the second
  is a governed answer, and only the second suppresses. Collapsing them would let an engine
  clearance read as an enterprise decision — the one confusion this whole record exists to
  prevent. **A Finding whose engine verdict turned `not_affected` therefore leaves the queue
  while keeping its Finding, its history and whatever Position it has** (D5): the queue filter
  reads the derived open-carrier set, not a changed Finding, so it is a view moving and not a
  decision being made.
- **Intelligence health:** per source "current" or "behind since" and "covered up to", and the
  enrichment queue length. An empty list with a source behind reads "not covered", never "no
  matching issues".
- The default list stays Critical and High. Every other row is one filter away.
- The bulletin register of EDR-PSIRT-01 revision 3 is unchanged and joins the rows as today.

**What a clean Overview does and does not prove** (owner P2, revision 9). The health line above
covers the sources; it says nothing about the two inherited defects of section 2, and those bound
what this view may claim:

- **PSIRT completeness and queue correctness cannot be claimed while `KN-CLAIM-1` or
  `GOV-MIRROR-1` is unresolved or not explicitly accepted.** An empty or short queue is not proof
  that every relevant component was classified correctly, nor that Governance's mirror is current.
- Each bounds a different claim. **`KN-CLAIM-1`** means a genuine carrier may be classified
  `scope`, and a scope-only Finding is forced to priority 0 and leaves the ranked queue — so "the
  queue is empty" does not mean "nothing is exposed". **`GOV-MIRROR-1`** means the mirrored
  verdict may be stale, and because the queue derives from it, a row's absence may be the
  projection's lag rather than the world's answer.
- So the Overview applies its own standing rule to itself: **a list is never presented as complete
  when it is not**. While either defect is open, the view says so where it would otherwise imply
  completeness — the same way a source behind reads "not covered" and never "no matching issues".
- This record does not fix either, and must not appear to: the fixes belong to
  EDR-CORRELATION-01's classifier and EDR-VERDICT-01's reconciliation. What belongs here is the
  honesty of the claim. **Whether I6 ships with the qualification shown or waits for the two
  fixes is the owner's call — open choice O9.**

The view reads `GET /psirt/alerts`, which **already exists** in `api/knowledge.openapi.yaml`:
the path is declared at line 115 and `operationId: getPSIRTAlerts` at line 117, with a summary
citing EDR-PSIRT-01 P2 and describing today's behaviour — "Read LIVE from NVD, gaps filled from
CVE.org". That summary is the fault of section 1 written down in the spec, and replacing it is
part of I1. What changes is what the endpoint reads — stored rows instead of a live page walk —
and the counters, filters and health fields it gains. Every one of those fields goes into the
spec first and the handler is regenerated with `make generate-api-knowledge`; the generated
handlers are never hand-edited (third review; the fourth review asked for the exact citation).

### D9 — Notification: the association event, and the Case-lifecycle family

Knowledge publishes an event when an association **first enters a state worth telling someone
about**. Communication routes it like the existing alerts, and the message names the state
(candidate or match) in its first line. Revision 3 stopped at "when a candidate or a match is
first associated", which left the contract to an implementer; revision 6 wrote that contract
around the **row's** creation, which silently dropped every escalation (owner P1 — the defect and
its fix are in "Idempotence" below). It is written out here against the event-bus rules that
already govern every other event (EDR-EVENTBUS-01 D5, D6, D7, D9).

**The event.** `knowledge.psirt_associated.v1` — a Knowledge-owned integration contract, so the
name follows the existing `knowledge.<fact>.v1` form, the schema is a checked-in file under
`internal/knowledge/adapters/store/schemas/` beside the nine that are there, and it is pinned
in the Knowledge store's own schema registry: the `schemaRefByEventType` map in
`internal/knowledge/adapters/store/store.go`, which `schemaRefFor` reads to stamp every outbox
row's `schema_ref`. The contract test guards the wire shape, so a later refactor fails the build
instead of a consumer (EDR-EVENTBUS-01 D9 / BCK-0046). The store file, the map and the schemas
directory all exist today — the fourth and fifth reviews each doubted it, and Appendix A carries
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
| `rung` | integer `1` for a match, `2`-`4` for the candidate rungs of D4. **Required**. This is the rung the association just **entered**, which is what the event is about |
| `previous_rung` | the rung it held before, when this is an escalation rather than a first association. Omitted on a first association, so "this is new to us" and "this got worse" are distinguishable without the consumer keeping state |
| `evidence` | the short summary of what matched on what: the component identity and purl, and for a candidate the source name it matched. This is the first line of the message, and it is produced by Knowledge because only Knowledge knows it |
| `version_status` | `affected` · `not_affected` · `cannot_tell` for a match; `unknown` for a candidate. A closed set. The engine's word (D5), never the notification's own |
| `previous_version_status` | what it was before, when this event is a **verdict** transition rather than an association-state one. Omitted on a first association, so a consumer tells the two notification families apart from the payload alone |
| `first_associated_at` | the stored `first_associated_at` of D5 — when the association began, never `published`. It does **not** move when the association escalates, so an escalation event still says how long this has been ours |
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

**If Communication cannot resolve the release identity, the notification is delayed, never
dropped and never sent blind** (owner's clarification list, revision 6). Registry being
unreachable is the one failure this design must not turn into silence, because the event's whole
job is to tell someone:

- The envelope is **not** acknowledged as applied. It is a transient failure, so it is retried
  with backoff and the fact stays durable in the log (EDR-EVENTBUS-01 D8). Nothing is
  dead-lettered and nothing advances past it for that subject.
- The failure is **stated**, not inferred: the node logs the unresolved release id and the
  variable at fault, distinguishing *no key sent* from *a key the peer refused*, as every
  inter-node read already must (EDR-SECURITY-01, the 2026-10-13 note).
- **No partial send.** A notification naming a release but not the product it belongs to would
  reach whichever audience the router guessed, which is worse than late: the fail-safe is to wait
  for the identity rather than to pick a recipient.
- Once Registry answers, the retry resolves and the intent is recorded under the same
  `(origin_event_id, type)` key, so the delay costs one message's lateness and never a duplicate.

This is the opposite of the blast-radius seam's fail-safe-to-1.0 (C2), and deliberately: there,
an unreachable Registry must not block a triage priority, so a defined default is better than a
stall. Here there is no defensible default for "who must know".

**Retrying forever is right for an outage and wrong for a release that will never resolve** (owner
P2, revision 10). A deleted release id, or one that never existed, cannot be fixed by waiting, and
under D8's subject-level isolation an unresolvable one would block its subject indefinitely with
nobody told. The recovery path, which does **not** weaken the no-blind-send rule:

- **The event stays durable.** It is never discarded, never dead-lettered into oblivion and never
  routed to a guessed audience. Everything below is about making it *visible and actionable*, not
  about dropping it.
- **The failure is surfaced with its age.** After a bounded number of attempts the unresolved
  release id, the reason, the first-failure time and the **age** of the failure appear on the
  node's health read, so "a notification has been stuck for three days" is a thing an operator
  can see. Age is the signal that separates an outage from a permanent fault — nothing else can.
- **An authorised operator has exactly two moves**, both audited with actor, time and reason:
  **repair** the Registry reference so the retry resolves, or **explicitly resolve** the event as
  undeliverable, which records that a person decided nobody will be told and why.
- **Audit survives either way.** The event, every attempt, and the resolution stay on record; a
  resolved-as-undeliverable event is distinguishable forever from one that was delivered and from
  one still waiting.
- **No automatic expiry.** Nothing times out into silence on its own, because an event that
  quietly stops existing is the failure mode the whole no-blind-send rule is protecting against —
  it would turn "we could not tell anyone" into "nothing happened".

**Subject and ordering.** `Envelope.Subject` is the `FaultlineID` when there is one — the same
subject Knowledge stamps on `component_matched` and `faultline_enriched`, so the association
orders correctly against them (EDR-EVENTBUS-01 D6: the ordering grain is the producer's
aggregate). With no card, the subject is the candidate row's own id. Because that same
EDR-EVENTBUS-01 D6 promises **no** ordering across *different* subjects, nothing may assume this
event arrives before or after the `component_matched` of another card — and a consumer that would
need it to must be written to be indifferent, as Knowledge's own reconciliation already is.

**Idempotence, at both ends.**

- *Publishing* is **"first entry into a notification-eligible state", not "row created"** — the
  P1 defect of revision 6, corrected. Revision 6 said the event is published by the insert that
  creates the association and that "a later rung change on an existing row is not a first
  association and publishes no second event". With O7 proposing that rung 1 and rung 3 are the
  states worth notifying, that rule loses exactly the notifications that matter:

  | | Sequence | Revision 6 | Revision 7 |
  | --- | --- | --- | --- |
  | 1 | A CVE is discovered as a rung-4 name candidate; the row is created | no event (rung 4 is not eligible) | same — no event |
  | 2 | A person confirms the alias; the row becomes rung 3 | **no event ever** — the row already existed | **an event**: the association entered an eligible state for the first time |
  | 3 | The engine judges it; the row becomes a rung-1 match | **no event ever** | **an event**: a second, higher eligible state |

  The row's creation is not the fact anyone wants to hear about. **The fact is the state.** So:
  the association row carries its current `rung` and `association_state`, and **every entry into
  a state** — eligible or not — is recorded once in a **state-entry table keyed
  `(association_id, state_key)`**. The insert is written **in the same transaction as the state
  change**, and — exactly as revision 6 had it for creation — the outbox note rides that same
  transaction (EDR-EVENTBUS-01 D2). So the insert that wins the key publishes, and nothing else
  does: a retried state change, a redelivered upstream event, or a re-run of the re-judge pass
  stores nothing and publishes nothing.
- **The `state_key` vocabulary is closed and complete** (owner P2, revision 10). Revision 10 gave
  `match` and `candidate:3` as examples, which was read as the whole set — and an unrecorded
  state is a latent surprise: if O7 later makes rung 2 or rung 4 eligible, associations whose
  entry was never recorded would announce on their next touch. Every rung has a key, whether or
  not it is eligible today:

  | Family | Keys | Recorded |
  | --- | --- | --- |
  | Association state | `match` · `candidate:2` · `candidate:3` · `candidate:4` | **always**, on entry |
  | Applicability verdict | `verdict:<status>@<assessment_generation>` — the generation is the complete assessment input set, defined below | **always**, on a verdict transition |

  **Eligibility decides whether an entry publishes; it never decides whether the entry exists.**
  Seeding at I8 therefore covers **every** existing association — one entry for its current
  association state and one for its current verdict — not only the ones eligible under today's
  O7 answer, so widening eligibility later changes future behaviour and never replays the past.
- **Eligibility is applied when the entry is written, and the row records whether it published.**
  Recording *every* entry and deciding publication at that moment is what keeps O7 a pure routing
  knob: widening eligibility later — adding rung 2, say — affects only entries made after the
  change, because the earlier entries are already recorded. The alternative, recording only what
  was announced, would make a config change re-announce the whole back-catalogue on its next
  touch, which is the same switch-on flood the seeding rule below exists to prevent.
- *The idempotency key is therefore the transition, not the row*: `(association_id, state_key)`.
  A first association that is *born* eligible (a rung-1 match on a card we already held)
  publishes on its creating transaction, because that transaction is also its first entry into
  the state — one rule covers both, which is why creation needs no special case.
- **A verdict can change while the rung does not, and that needs its own notification family**
  (owner P1, revision 10 — the sharpest finding of the round). The rung says *how we found it*;
  the verdict says *whether it applies*. They move independently, so keying only on the rung
  loses the transition that matters most:

  | | Sequence | Revision 10 | Revision 11 |
  | --- | --- | --- | --- |
  | 1 | A component matches; the engine cannot tell (no usable range) | `match` entered, notified | same |
  | 2 | A vendor advisory supplies the range; the engine now says **affected** | **no event ever** — still rung 1, `match` already recorded | **an event**: `verdict:affected` entered for the first time at this evidence generation |
  | 3 | A new SBOM reassesses a cleared occurrence back to **affected** | **no event ever** | **an event**, for the same reason |

  **How it is kept from becoming noise.** The trigger is a *transition of the verdict*, never a
  recalculation: the key is `verdict:<status>@<assessment_generation>`. A re-judgement reaching
  the same status on the same evidence writes nothing and publishes nothing — the "repeated
  assessment of unchanged evidence" the owner excluded; a flip driven by new evidence announces
  once.

  **What the generation has to be, and why the card version is not enough** (owner P1, revision
  11). Revision 11 defined the generation as `verdict_card_version`, the card the occurrence was
  judged against. That is one input of several, and the owner's counterexample defeats it:

  | | Component version in the SBOM | Card version | Verdict | Key under revision 11 |
  | --- | --- | --- | --- | --- |
  | 1 | `1.0` | C1 | affected | `verdict:affected@C1` — written, notified |
  | 2 | `2.0` | C1 | not_affected | `verdict:not_affected@C1` |
  | 3 | `1.0` | C1 | **affected** | `verdict:affected@C1` — **already exists ⇒ suppressed** |

  Step 3 is a genuine change in applicability evidence and the key swallows it, which invalidates
  the guarantee revision 11 was written to make. The fault is that a verdict depends on **the
  inventory as much as the card**, and the card version says nothing about the inventory.

  **The generation identifies the complete assessment input set.** Themis already carries most of
  it on the occurrence row, and two of the inputs are stamps that exist precisely because a
  missing one once made a re-judgement a no-op:

  | Input | Where it lives | Why it is material |
  | --- | --- | --- |
  | The card version | `verdict_card_version` (`000007_match_verdict`) | the ranges, fixes and vendor statements being applied |
  | The **verdict-logic generation** | `verdict_generation` (`000009_match_verdict_generation`) | a code change advances no data version, so without it "deploying a binary that changes `judgeOccurrence` re-judged NOTHING" — the defect that migration was written for |
  | The component **as the assessed inventory states it** | `component_purl` · `component_name` · `component_version` · `component_ecosystem` · `component_source` (`000005_match_component_detail`) | the owner's counterexample: this is what moves when a new SBOM lands |
  | The **inventory statement** it came from | the SBOM/evidence id — the one field of the four that is new | which upload asserted that component; Evidence is content-addressed, so this is a stable identity for "the inventory we assessed" |

  Any later input that can materially change a verdict **must be added to this set**, and adding
  one is itself a generation change for every occurrence — which is the same reasoning
  `verdict_generation` already embodies.

  **The generation is minted, never derived from content** — and this is the trap worth naming,
  because this document already fell into it once and corrected it for source statements. A
  content digest of the input set would make step 3's generation *equal* step 1's, since their
  inputs are identical, and the key would suppress the notification exactly as before. So:

  - Each occurrence carries an **`assessment_generation`** — a per-occurrence counter, advanced
    monotonically, **never reused and never decreasing** — and the **`assessment_input_digest`**
    of the input set that generation was minted for. The digest is for *comparison*; the
    generation is the *identity*. This is D3.3's distinction between a statement's digest and its
    `statement_id`, one level down: a revert is a new statement even though its digest repeats,
    and a return to `1.0` is a new assessment even though its inputs repeat.
  - **On every assessment:** compute the input digest. **Equal** to the one recorded and the
    status unchanged ⇒ nothing happens — no mint, no state entry, no event, no write. **Different**
    — or the status changed — ⇒ mint the next generation, store the new digest, write the state
    entry and the outbox note, **all in one transaction**.
  - **Retries are safe by construction.** The mint is conditional on comparing against the
    occurrence's own persisted row inside that transaction, so a retried assessment, a redelivered
    upstream event or a re-run sweep recomputes the same digest, finds it equal, and does nothing.
    No separate dedup table is needed, and there is no window in which a retry can mint twice.
  - So the owner's two requirements both hold: an unchanged recalculation produces no
    notification, and **a materially changed assessment that returns to a previously observed
    status does** — step 3 mints generation 3 and announces, because the inventory moved twice.

  The key in full is therefore `(association_id, verdict:<status>@<assessment_generation>)`, which
  is the single `(association_id, state_key)` shape the state-entry table already uses.

  **The consistency boundary, written out as a write set** (owner F4, revision 12). Revision 11
  said the generation, the state entry and the outbox note commit together, which left the
  verdict itself and the digest outside the sentence — and an implementer could then persist a
  generation whose verdict never landed, or publish a transition computed from a half-updated
  assessment. **All six of these commit in one Knowledge transaction, or none of them does:**

  | | In the write set |
  | --- | --- |
  | 1 | the occurrence verdict — `verdict_state`, `verdict_grade`, `verdict_reason` |
  | 2 | the staleness stamps it was judged against — `verdict_card_version`, `verdict_generation` |
  | 3 | **`assessment_generation`** — the newly minted value |
  | 4 | **`assessment_input_digest`** — the digest that generation was minted for |
  | 5 | the **state-entry** row `(association_id, verdict:<status>@<generation>)` |
  | 6 | the **outbox notes** — `knowledge.component_verdict_changed` for Governance's mirror, and `knowledge.psirt_associated` for the notification |

  There is no ordering in which a partial failure leaves a usable state, so there is no partial
  commit: the digest without the verdict would make the next assessment believe nothing changed,
  and the event without the digest would re-announce on the next pass.

  **The verdict is computed before the transaction opens, not inside it.** The card and the
  inventory are reads, and a write transaction held open across them pins the cluster-wide
  `pg_snapshot_xmin` horizon, which stalls the gap-free watermark every bus reader depends on —
  a consumer's own long apply silently halting the whole bus (EDR-EVENTBUS-01 D5, the read/write
  phase separation). So the judging happens outside the transaction, and everything below exists
  to make that safe.

  **Concurrency: an older assessment must not be able to overwrite a newer one** (owner P1,
  revision 13). Revision 12 locked the occurrence row and then compared the computed digest
  against the **persisted** one, treating any difference as "something changed, mint and commit".
  That is a lost update, and the owner's interleaving shows it:

  | | Operation A | Operation B |
  | --- | --- | --- |
  | 1 | reads the old inventory: component `1.0` | |
  | 2 | | reads the new inventory: component `2.0` |
  | 3 | computes `affected` for `1.0` | |
  | 4 | | computes `not_affected` for `2.0` |
  | 5 | | locks, mints generation 2, commits `not_affected` |
  | 6 | locks | |
  | 7 | its digest differs from the persisted one — **so it mints** | |
  | 8 | commits `affected`, generation 3 | |

  The estate now records `affected` for a release whose inventory says `2.0`, from a read that was
  already stale when it was taken. **The lock did its job and the comparison did not**: it
  serialized the writes, but a digest difference cannot distinguish *"I am holding newer inputs"*
  from *"somebody else already wrote newer inputs than mine"*. Both look like "different".

  **The missing step is a currency check, and it is a different question from the change check.**
  A digest identifies **content**; it does not establish that the content is still **current** —
  the same distinction that made a statement need a `statement_id` beside its digest (D3.3) and
  made the generation a minted value rather than a hash (above). This is its third appearance, and
  the lesson is the same each time: *a digest is an identity, never a currency.*

  So each input carries a **monotonic stamp**, and the snapshot is captured as stamps, not only as
  content:

  | Input | Stamp | Monotonic because |
  | --- | --- | --- |
  | The card | the Faultline's `version`, its optimistic-concurrency stamp (`internal/knowledge/adapters/store/migrations/000001_knowledge.up.sql`) | it advances on every write to the card |
  | The verdict logic | the current logic generation, a code constant; the occurrence stores the one it was judged at in `verdict_generation` (`internal/knowledge/adapters/store/migrations/000009_match_verdict_generation.up.sql`) | the constant is only ever raised, when the judging logic changes — which is why that column exists, since "a code change advances no data version" |
  | The release's inventory | an **`inventory_version`** per release — the ordinal of the SBOM that is its current inventory. The one new stamp | it advances when a new SBOM becomes current; Evidence is append-only, so it never goes back |

  Each stamp must **advance whenever its input's content changes** — that is the property that
  makes "the stamp moved" equivalent to "my snapshot is stale", and it is why a stamp works where
  a digest cannot: stamps are **ordered**, so behind is distinguishable from merely different.

  **A post-lock read is not enough: the stamps must be held, not sampled** (owner P1, revision
  14). Revision 14 added the currency re-read and stopped there, which leaves a second race —
  narrower than the first and just as wrong:

  | | Worker A | Another transaction |
  | --- | --- | --- |
  | 1 | computes against `inventory_version = 10` | |
  | 2 | locks the occurrence, re-reads the stamp: still 10 ✓ | |
  | 3 | | makes `inventory_version = 11` authoritative, and commits |
  | 4 | commits its version-10 verdict | |

  **The occurrence lock serializes assessment writers; it says nothing to the writers that advance
  the inputs.** A's re-read was true when it was taken and false when it committed, and under
  `READ COMMITTED` nothing stands between the two. Raising the isolation level does not close it
  either: under snapshot isolation A would simply not see version 11, and `SERIALIZABLE` detects a
  cycle of read-write dependencies, which a single one — A reads what the other writes, and the
  other reads nothing A writes — does not form. **So the guarantee has to be taken, not inferred
  from an isolation level.**

  **The locking protocol, shared between assessment writers and input writers.** The two stamps
  that live in rows are locked; the third needs no lock, for a reason worth stating:

  | Input | Assessment writer takes | Input writer takes | Why |
  | --- | --- | --- | --- |
  | The card row | **shared** (`FOR SHARE`) | **exclusive** (`FOR UPDATE`) before advancing `version` | a shared lock held to commit makes the advance wait; the advance's exclusive lock makes a new assessment wait |
  | The release's inventory-version row | **shared** | **exclusive** before advancing `inventory_version` | the same, for the input the owner's race turns on |
  | The **active logic generation** | **shared** | **exclusive** before advancing it (the deployment transition below) | revisions 14-15 left this unlocked because the generation was a *compiled constant* and a constant cannot be locked. **Revision 16 makes it a row**, which is what makes it lockable — see the fencing protocol below |

  **Lock order is fixed and input writers never reach the other way:** an assessment takes
  *occurrence → card → inventory-version → fence*, always in that order, and an input writer takes
  **only** its own row and never an occurrence row. With no writer holding an input row while
  waiting for an occurrence, there is no cycle, so no deadlock — and the locks are held only across
  the short write phase, never across the judging, which keeps the EDR-EVENTBUS-01 D5 constraint
  above intact.

  **The input writer's own contract: content and stamp advance in one transaction** (owner P2,
  revision 15). Taking the exclusive lock is half of it. If a writer committed the new content and
  then advanced the stamp in a **second** transaction, an assessment in between would read **new
  content with an old stamp** — its currency check would pass against a snapshot that had already
  moved, which is the exact hole this protocol exists to close, re-entered through the back door.
  So, for each input:

  | Input | The one transaction must contain |
  | --- | --- |
  | The card | the card content change **and** the advance of its `version` — both Knowledge rows, so this is one transaction by construction, and the optimistic stamp already works this way |
  | The release's inventory | the record that **this SBOM is now the release's current inventory for assessment** **and** the advance of `inventory_version` |
  | The fence | nothing else — advancing `active_verdict_generation` is its own transaction, and the generation is the content |

  The exclusive lock must be held **for that whole transaction**, not merely across the stamp
  update, so no assessment can observe a partially applied input.

  **What a writer's wait means** (revision 19). A writer whose exclusive request **waits** behind
  an assessment's shared lock invalidates nothing: its advance lands after that assessment
  commits, and the advanced stamp is what makes the **next** assessment necessary. The writer is
  never expected to cancel an assessment that was current when it committed (the lock-order rule
  below). Its own wait is bounded too, with its own timeout and a **retry** rather than a discard
  — the bounds table below. A writer never commits content without its stamp: when it gives up,
  the whole transaction aborts.

  **The inventory needs one more sentence, because it crosses a context boundary.** The inventory's
  *content* lives in **Evidence** and the stamp lives in **Knowledge**, and there are no
  cross-database transactions — that is structural, by EDR-EVENTBUS-01 D3, not an omission. So the
  atomicity is **within Knowledge, over Knowledge's own record of which SBOM it assesses against**:
  when correlation takes up a newly registered SBOM for a release, one Knowledge transaction records
  that SBOM as the release's current assessment inventory **and** advances `inventory_version`.
  - The stamp therefore means *"the inventory Knowledge judges from"*, not *"the newest bytes
    Evidence holds"* — which is the only thing it could honestly mean, and the only thing an
    assessment needs, since that is what it reads.
  - Evidence being ahead of Knowledge is **lag, not inconsistency**: the stamp has not moved, so no
    committed assessment is stale with respect to it. When Knowledge takes the SBOM up, the stamp
    advances, and the re-judge sweep revisits what that changed.

  **The commit protocol, in order:**

  1. **Capture** the input identity: the three stamps — card version, `inventory_version`, and
     this binary's implemented logic generation — plus the component identity and version and the
     SBOM/evidence id they were read from.
  2. **Compute** the verdict, outside any transaction.
  3. **Open** the transaction and **take the occurrence row for update**, so no second assessment
     of this occurrence can interleave from here on.
  4. **Take the shared locks** on all three input rows — the card, the release's
     inventory-version, and the `active_verdict_generation` fence — in that order. From here no
     stamp **can advance** until this transaction ends: a writer wanting to advance any of them
     blocks. If a shared lock cannot be had within a bounded wait, **nothing is committed** — the
     assessment is discarded and retried, which is the owner's "mark stale rather than commit"
     fallback. The wait is a named parameter, not a word (the bounds table below).
  5. **Revalidate currency**, now against stamps that are pinned: the card version, the inventory
     version, and that the fence still equals this binary's implemented generation. If **any has
     advanced** past the captured snapshot, this assessment evaluated a world that no longer
     exists: **discard the computed verdict, write nothing, and recompute from the latest inputs**
     — or, if the fence moved, do not recompute at all, because this binary is now superseded. In
     the first race A discards here and `not_affected` stands; in the second and third the advance
     cannot occur at all, because step 4 is holding it. **Revalidation can only fail against a
     change that committed *before* this transaction took its shared locks** (revision 19): once
     the locks are held the snapshot cannot move, so a writer that is merely waiting does not
     make a held snapshot stale, and the assessment commits.
  6. **Only then check for change**, which is now a well-posed question: compare the captured
     input digest with the occurrence's persisted `assessment_input_digest`. Equal and the status
     unchanged ⇒ nothing happens, the unchanged recalculation. Different ⇒ mint the next
     generation.
  7. **Commit the six writes** of the write set above, atomically, releasing every lock.

  **The invariant, stated as the owner put it:** *an assessment may commit only if the input
  snapshot it evaluated is still the current authoritative snapshot at commit time.* Step 4 makes
  the snapshot **hold** through the commit, step 5 enforces currency and step 6 enforces
  materiality. Revision 14 had steps 5 and 6 and not step 4; revision 15 had step 4 for two inputs
  of three. Both stated the invariant without enforcing it, which is the distinction this protocol
  has spent three rounds learning to respect.

  **Which transaction decides a contested row: the one that takes it first** (revision 19, a
  correction of this record). Until revision 18 this section said, in three places, that an
  in-flight assessment *discards* when an input-stamp advance, a fence advance or an
  administrative lowering **wants** the row. The protocol above forbids that outcome: a
  transaction that is **waiting** for a lock cannot change a row the assessment already holds
  `FOR SHARE`, so that assessment revalidates successfully and **commits**. The owner's reviews of
  the OpenSpec change (2026-12-03) found the contradiction; an earlier round of that review had
  corrected the lowering only, and correcting one race does not complete the clarification. The
  rule is one rule, and it is about lock order, not about which actor is more important:

  > **Whichever transaction takes the contested row first decides the outcome, and a waiting
  > transaction is invisible to the one holding the lock.**

  It applies identically to all three races:

  | The contested row | The other transaction | The assessment took the row **first** | The other transaction **committed first** |
  | --- | --- | --- | --- |
  | The card row, or the release's inventory-version row | an **input writer** advancing `version` or `inventory_version` | the writer waits; the assessment revalidates and **commits**; the writer then commits content and stamp, and the advanced stamp triggers the next assessment | the assessment waits for the row, reads the advanced stamp, fails revalidation and **discards and recomputes** |
  | The fence row | a **fence advance** by a newer generation at startup | the advance waits; the assessment finds the fence equal to its implemented generation and **commits — verdict and notification**; the advance commits after it | the assessment reads the advanced fence and **discards**, and does not recompute: this binary is superseded |
  | The fence row | an **administrative lowering** | the lowering waits; an assessment at the higher generation **commits**; the lowering then applies and pins, and from there that generation neither advances nor assesses | an assessment above the pinned value reads the lowered, pinned row and **discards**; one at exactly the pinned generation revalidates equal and commits |

  Two consequences, the same in each row. An assessment that held the lock **commits, and its
  commit is not retroactively stale** — the input or generation change applies from its own
  commit onward and triggers the next assessment. An assessment that takes the lock **after** the
  change reads it, fails revalidation and **discards**. So **stale** has one meaning in this
  record: *an assessment whose input snapshot had already moved at its own commit*. A commit that
  held its locks through revalidation is by definition not stale.

  Whether a change binding only **from its own commit onward** is acceptable for a rollback in
  particular is the owner's to say, and this correction does not answer it: **open choice O12**,
  asked with I4. *(Answered 2026-12-04: accepted as non-retroactive — section 5.)*

  **The isolation level and the failure paths — stated, not inherited** (revision 19). The
  assessment transaction and every input-writer transaction run at **`READ COMMITTED`**, and this
  contract says so instead of leaving it to the driver. No `pgx.TxOptions` or `IsoLevel` appears
  anywhere under `internal/`, so every store in this repository already runs at the PostgreSQL
  default, and the analysis above is written against that level. **The level is load-bearing even
  though the locks do the work:** at `READ COMMITTED` a locking read that waited on a concurrent
  update proceeds against the **newly committed row version**, which is exactly what lets an
  assessment that lost the race *read the new value and discard*. At `REPEATABLE READ` the same
  wait raises a **serialization failure (`40001`)** instead, so the designed discard-and-recompute
  path would become an error path and would never be exercised. The failure paths, each defined
  and each ending the same way:

  - **The bounded wait** is enforced explicitly — a `SET LOCAL lock_timeout` on the transaction
    that takes the locks. (The repository's one precedent deliberately sets none, where waiting
    *was* the designed outcome:
    `internal/registry/adapters/store/uniqueness_migration_integration_test.go`.) A timeout
    (`55P03`) **discards**: nothing committed, retried under the bounded count below.
  - **A deadlock (`40P01`) must be impossible**, by the fixed lock order plus the rule that an
    input writer never takes an occurrence row. If one is ever observed it is a defect, is logged
    with the order observed, and is still **never** a commit.
  - **A serialization failure (`40001`) cannot arise** for this protocol at `READ COMMITTED`. If
    the level is ever changed the regression must **fail** rather than the behaviour quietly
    changing — which is why the regression reads the level from the live transaction (scenario S9
    below) instead of trusting this paragraph.
  - Every failure path ends identically: **nothing committed, no generation minted, no state
    entry and no outbox note.** The write set is all-or-nothing, so there is no partial outcome to
    reason about.

  **The retry is bounded and cannot livelock.** A discarded assessment is recomputed, and after a
  small number of discards the occurrence is simply left to the re-judge sweep — which will find
  it stale by its stamps and judge it against whatever is current then. An occurrence whose inputs
  are churning faster than it can be judged is a sweep's problem, not a spin loop's.

  **The bounds are named parameters with defaults** (revision 19) — "bounded" is not a value, and
  an undefined bound is an implementer's choice made silently. They are named in the convention
  the other knobs use and documented inline in `deploy/node.env.example` (CONVENTIONS.md R2). The
  defaults are proposals, **agreed with the owner at I4 before implementation: open choice O13.**
  *(Answered 2026-12-04: the three defaults as proposed — section 5.)*

  | Parameter | Proposal | Why that way round, and its limits |
  | --- | --- | --- |
  | `THEMIS_KNOWLEDGE_ASSESSMENT_LOCK_TIMEOUT` | **2s** | The assessment holds its locks only across the short write phase, so a wait of seconds means something else is already slow; discarding costs only a recomputation, because the verdict is computed outside the transaction. **`0` (wait forever) is refused**: the fail-safe is to discard, not to queue |
  | `THEMIS_KNOWLEDGE_ASSESSMENT_MAX_DISCARDS` | **3** consecutive discards per occurrence | The "small number of discards" above, after which the occurrence falls through to the re-judge sweep and is judged against whatever is current then. **Minimum 1**: `0` would mean a single contended attempt never retries |
  | `THEMIS_KNOWLEDGE_INPUT_LOCK_TIMEOUT` | **5s**, then retry with backoff | The input writer's own wait policy. It is **deliberately the larger of the two**: an assessment that gives up loses only a recomputation, while a writer that gives up defers the truth, so the writer waits longer and **retries** rather than discarding. It never commits content without its stamp — the whole transaction aborts — and a writer that keeps timing out is **surfaced** on worker health with the stamp it could not advance, never silently dropped |

  Neither side waits indefinitely, so neither can be blocked forever by the other, and both
  outcomes are failures with a defined shape rather than a hang.

  **Logic-generation fencing: the deploy window is closed by a control, not a caveat** (owner P1,
  revision 15). Revision 15 recorded the rolling deploy as a bounded limitation — two binaries on
  different logic generations can both judge one occurrence, the sweep converges the row, and the
  notification already sent cannot be unsent. The owner's position is that the system must
  **enforce** the rule rather than document the window, and that is right: the harm is an operator
  acting on an assessment the current logic no longer supports, which no amount of eventual data
  convergence repairs.

  **What makes it unlockable is that the generation is a constant. So it stops being one.** The
  authoritative generation moves out of the binary and into **a single fence row** in Knowledge:

  | | |
  | --- | --- |
  | `active_verdict_generation` | the generation currently authoritative for this estate — **a row**, therefore lockable, therefore uniform with the card and inventory stamps above. A single-row table in Knowledge, migration under `internal/knowledge/adapters/store/migrations/`, like every other table this record adds |
  | the binary's **implemented** generation | still a compiled constant, but now a *claim* a process makes rather than the authority it acts on |

  **An empty fence is seeded by the first process to reach it**, in one transaction, so a fresh
  database and a single-context dev node need no setup step and no operator action. Seeding is not
  a transition — there is no older generation to fence out, so nothing discards — and when two
  processes reach an empty fence at once the race is settled by the key, as the seeding rule below
  sets out.

  **Startup is the fence, and the comparison is made against the value under the lock** (owner P1,
  revision 16). Revision 16 said a greater generation "advances the fence — one transaction,
  exclusive lock" without binding the *comparison* to the locked read, which leaves the fence
  itself open to the read-then-act race it was introduced to close:

  | Step | Event | Fence |
  | --- | --- | --- |
  | 1 | generation 10 is running | 10 |
  | 2 | generation 11 starts and reads 10 | 10 |
  | 3 | generation 12 starts and also reads 10 | 10 |
  | 4 | generation 12 takes the lock and advances | **12** |
  | 5 | generation 11 takes the lock | 12 |
  | 6 | acting on its *startup* read, it writes 11 | **11 — regressed** |

  Generation 11 may now assess although 12 is authoritative, which recreates exactly the obsolete
  worker the fence exists to stop. **The startup read decides nothing**; it is at most a hint for
  logging. The decision is taken from the row's state at the moment of deciding:

  **Compare-and-advance, under the row lock.** One transaction, and the comparison reads the fence
  *after* the lock is held:

  ```sql
  BEGIN;
  -- 1. take the fence row exclusively; concurrent starters serialize here
  SELECT generation INTO current FROM active_verdict_generation FOR UPDATE;
  -- 2. decide from `current` — the value read UNDER the lock, never the startup read
  --      current <  implemented  -> advance, then assess   (unless pinned: REFUSE)
  --      current == implemented  -> advance nothing, assess
  --      current >  implemented  -> advance nothing, REFUSE to assess
  UPDATE active_verdict_generation
     SET generation = $implemented, advanced_at = now()
   WHERE generation < $implemented;          -- strictly greater, belt and braces
  COMMIT;
  ```

  | `current` under the lock | The process | Because |
  | --- | --- | --- |
  | **less** than implemented | **advances the fence, then assesses** — unless the fence is **pinned**, in which case it refuses (administrative lowering, below) | this *is* the deployment transition, and it is the only thing that advances it |
  | **equal** | **assesses**, writing nothing | the estate is already on this generation |
  | **greater** | **refuses to assess**, loudly: starts, serves reads, runs no assessment worker | the estate has moved past this binary — step 5 above now lands here instead of regressing |

  **Startup has one order of evaluation, and `pinned` is checked first** (revision 19). The table
  above is the rule for a fence nobody pinned. After a deliberate rollback it is the wrong rule
  (the administrative lowering, below), so the pin is read before the comparison, under the same
  lock:

  | Under the lock | The process |
  | --- | --- |
  | **pinned**, implemented **equal** to `generation` | **assesses normally**, advances nothing — this is the rollback target, and it must not be locked out by its own fence |
  | **pinned**, implemented **greater** | **refuses to assess and does not advance** — the estate is deliberately held below this binary |
  | **pinned**, implemented **less** | **refuses, as always** — below the fence is below the fence, pinned or not. Bringing the estate down to it is a *second* audited lowering, never a startup's decision |
  | **not pinned** | the three-way comparison above: less ⇒ advance then assess · equal ⇒ assess · greater ⇒ refuse to assess loudly (start, serve reads, run no assessment worker) |

  The three pinned rows are the pinned table of the lowering section, not new policy. The startup
  path contains no branch that can lower the fence, and none that can advance a **pinned** one.

  Step 1 is what makes step 2 sound: generation 11 **blocks** at the `FOR UPDATE` until generation
  12's transaction commits, then reads **12**, and refuses. Its startup read of 10 never enters the
  decision. The `WHERE generation < $implemented` on the update is redundant given the branch and is
  kept deliberately — it makes a regression impossible even if the branch is ever coded wrongly, so
  the predicate and the branch would both have to be wrong for the fence to go backwards. A single
  conditional `UPDATE … WHERE generation < $implemented` followed by a read-back is an acceptable
  equivalent, since PostgreSQL evaluates that predicate under the row lock the update itself takes;
  what is **never** acceptable is comparing against anything read before the lock.

  **The startup path has no branch that lowers the fence.** There is no `UPDATE` in it whose
  predicate can decrease the value — the one above can only raise it — so a rollback cannot regress
  the fence even by accident. Lowering it remains the `admin`-scoped audited act below, and that is
  the only code path in the system that can.

  **Seeding races the same way, and is settled by the same rule.** The fence is a single-row
  table — one fixed primary key, with a constraint admitting exactly one row — so two processes
  finding it empty both attempt the insert and **one wins on the key**. The loser does not retry
  and does not overwrite:

  ```sql
  BEGIN;
  INSERT INTO active_verdict_generation (id, generation, advanced_at)
  VALUES (1, $implemented, now()) ON CONFLICT (id) DO NOTHING;
  -- inserted or not, now take the row under the lock and apply the SAME comparison
  SELECT generation INTO current FROM active_verdict_generation FOR UPDATE;
  -- … the three-way branch above, unchanged
  COMMIT;
  ```

  So the seed path has **no separate logic**: whether it inserted or lost, it ends up reading the
  row under `FOR UPDATE` and taking the same three-way decision. A process that loses the seed to a
  **newer** generation refuses to assess; one that loses to an **older** generation advances it;
  and one that loses to the **same** generation recognises equality, advances nothing, lowers
  nothing and **assesses** (revision 19 — the third comparison, which the seed race had left
  unsaid). The unique key guarantees **one fence row**, which is not the same as one assessing
  process: several replicas at the fence's generation all assess, and that is correct.
  There is no special case for an empty fence and no window in which two seeds both look like
  winners.

  **Commit-time fencing.** The fence row joins the shared locks of step 4 and the revalidation of
  step 5: an assessment takes it **shared** and rechecks that `active_verdict_generation` still
  equals its implemented generation. So the owner's sequence cannot complete — once the new
  binary's advance has **committed**, every old-generation assessment that takes the fence lock
  after it **discards at step 5 instead of committing**, through the discard path that already
  exists. An old-generation assessment that **already holds** the fence shared when the advance
  arrives is the other order of the same race: the advance waits, the assessment finds the fence
  still equal to its generation and commits, and the advance lands after it (the lock-order rule
  above; revision 19 corrects the earlier wording, which had every in-flight assessment discard
  "the moment" the advance was attempted). Nothing new is needed
  downstream, and the uniformity is the point: three row-backed stamps, one rule, no special case.

  Three consequences worth stating, because each is a question an implementer would otherwise
  answer alone:

  - **The transition prefers a gap in assessment to a wrong commit.** The first new process
    advances the fence before it is fully warm, so for a moment old workers are fenced out and the
    new ones are still starting. Nothing assesses in that window; nothing commits wrongly either,
    and the sweep closes the gap afterwards. That is the fail-safe direction, chosen deliberately.
  - **A rollback refuses to assess, and un-fencing is a person's act.** Deploying an older binary
    leaves it below the fence, so it will not assess — surprising unless it is written down, which
    is why it is. Lowering the fence is an **`admin`**-scoped, audited act with a required reason,
    the same shape as D9's explicit re-announce: deciding to re-run superseded judging logic is a
    decision, not a deployment side effect. **Its protocol is specified below**, because an
    operator's act needs the same rigour as a process's.
  - **Replicas on one generation never contend.** Many Knowledge processes at the same implemented
    generation all match the fence, so the shared lock is uncontended between them; only the
    transition takes it exclusively, once.

  **Administrative lowering, specified** (owner P2, revision 17). Revision 17 named the act and left
  its protocol loose, which leaves the rollback it exists to perform undoable by the thing it is
  fencing out:

  | Step | Event | Fence |
  | --- | --- | --- |
  | 1 | generation 12 is authoritative | 12 |
  | 2 | an operator lowers the fence to roll back to 11 | **11** |
  | 3 | a generation-12 process is still running, or restarts | 11 |
  | 4 | by the ordinary startup rule its implemented 12 **exceeds** 11, so it advances | **12 — the rollback is undone** |

  The ordinary advance rule is exactly wrong after a deliberate lowering: *greater ⇒ advance* is
  right for a deployment and wrong for a rollback, and the fence as a bare number cannot tell the
  two apart. **So the fence records not just a value but whether that value was chosen
  deliberately:**

  | Column | Meaning |
  | --- | --- |
  | `generation` | the authoritative generation, as before |
  | `pinned` | **true** when an operator set this value deliberately. While pinned, the estate is *held* at the generation rather than having merely *reached* it |
  | `pinned_by`, `pinned_at`, `pinned_reason` | who, when and why — the `actorProvenance` rule of D6, reason required |

  **While pinned, only an exact match may assess, and nothing may advance:**

  | Implemented vs `generation` (pinned) | The process |
  | --- | --- |
  | **equal** | assesses normally |
  | **greater** | **refuses to assess, and does not advance.** Step 4 above now lands here: the estate is deliberately held below this binary, and overriding that is not a startup's decision |
  | **less** | refuses, as always |

  So a deploy of generation 13 onto a fence pinned at 11 **refuses to assess** rather than silently
  un-doing the operator's rollback — the fail-safe direction, and the same choice as the transition
  gap above. Resuming roll-forward is a second, separate audited act that clears the pin; a
  rollback is therefore two deliberate decisions, never one plus a side effect.

  **The lowering transaction** mirrors the startup protocol, and the audit is inside it:

  ```sql
  BEGIN;
  SELECT generation INTO current FROM active_verdict_generation FOR UPDATE;  -- 1. lock
  -- 2. re-read under the lock and check the operator's EXPECTED current value
  --    current <> $expected      -> refuse: the fence moved since the operator looked
  --    $new    >  current        -> refuse: this operation only lowers
  UPDATE active_verdict_generation
     SET generation = $new, pinned = true,
         pinned_by = $actor, pinned_at = now(), pinned_reason = $reason
   WHERE generation = $expected;                       -- compare-and-set, belt and braces
  INSERT INTO verdict_fence_audit (from_generation, to_generation, pinned,
                                   actor_id, reason, at)
  VALUES (current, $new, true, $actor, $reason, now());
  COMMIT;                          -- 3. fence change and audit record commit together
  ```

  - **The expected-generation check is what makes a stale command safe.** An operator who read 12,
    went away, and returns after someone else moved the fence is refused rather than silently
    applying to a different starting point — the same compare-and-set discipline the processes are
    held to, applied to the person.
  - **The fence update and its audit row are one transaction.** There is no state in which the
    fence moved and no record says who moved it, which is the only acceptable arrangement for an
    act that re-enables superseded judging logic.
  - **Against an in-flight assessment the outcome follows the lock order and nothing else**
    (revision 19; the earlier wording had the operator wait behind the assessment's shared lock
    *and* the assessment discard, which the protocol forbids). The lowering's `FOR UPDATE` and
    the assessment's `FOR SHARE` on the fence row serialize, and whichever transaction takes the
    row first decides. A lowering that is still **waiting** changes nothing an assessment can
    observe: an assessment at the higher generation that already holds the row **commits**, and
    the lowering applies after it. A lowering that has **committed** is seen by every assessment
    that takes the lock after it: one above the pinned value finds the fence no longer equal to
    its implemented generation and **discards** (step 5 of the commit protocol) — nothing
    committed, nothing notified, and no recomputation, because that binary is superseded. An
    in-flight assessment at **exactly** the pinned generation revalidates equal and commits: the
    lowering fences out the generations above it, not the one it selected. The rollback therefore
    binds **from its commit onward** — which is what open choice **O12** asks the owner about.

  **The rollback procedure, and which part of it is load-bearing.** Operationally: lower-and-pin
  first, then stop or drain the superseded processes. **The pin is the enforcement and the draining
  is hygiene** — the design does not depend on the operator stopping anything, because a pinned
  fence already denies a higher generation both advancement and assessment. That ordering matters:
  pinning first means there is no window in which a restart re-advances the fence, whereas draining
  first would leave one.

  **This closes the last place where the invariant was bounded rather than absolute.** The D9
  invariant now holds for every input: *an assessment may commit only if the input snapshot it
  evaluated — card, inventory **and logic** — is still the current authoritative snapshot at commit
  time.*

  **The gate is a test, not a reading of this paragraph.** I4 ships one concurrency regression
  covering **all three races**, the fence protocol in both directions and the input-writer
  contract. **Revision 19 replaces the table that stood here.** It had thirteen rows — twelve
  scenarios plus a property asserted in every case — and three of them (4, 5 and 6e) asserted a
  discard where the protocol commits, because they described a waiting transaction as if it had
  already won; a fourth (2) called "stale" a verdict that commits validly. Two words are used strictly from here on, because an ambiguous count cannot be an
  acceptance gate: a **scenario** is one logical concurrency property, and a **test case** is one
  concrete transaction ordering with its asserted result. The thirteen rows expand to
  **13 scenarios / 24 test cases**: a row that said "both orders" or "and, as a control" is more
  than one execution, the seed race has three comparisons rather than two, a pinned fence has
  three, and the isolation contract is a scenario of its own. **The enumeration is the gate:**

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
  | S6e lowering vs an **in-flight** assessment of a **higher** generation | 6e-i | an assessment at **12** holds the fence shared first; the operator's lowering to 11 waits | the assessment **commits — verdict and notification**; the lowering then applies and pins, and from there generation 12 neither advances nor assesses (the committed verdict stands — open choice O12) |
  | | 6e-ii | the **lowering to 11** commits first; the in-flight assessment is at **12**, above the newly pinned value | the assessment waits, reads the lowered and pinned row, finds the fence no longer equal to its implemented 12, and **discards**: nothing committed, no notification, no generation minted — and it does not recompute, because this binary is superseded. An in-flight assessment at **11** would instead revalidate equal and commit (the lowering section above) |
  | S6f a refused lowering leaves no trace | 6f-i | `expected` no longer matches the current value | refused, the fence unchanged, **no audit row written** |
  | | 6f-ii | the operation would **raise** the generation | refused, the fence unchanged, no audit row written |
  | S8 churn is bounded | 8 | an input advancing repeatedly under a retrying assessment | the discard count stops at `THEMIS_KNOWLEDGE_ASSESSMENT_MAX_DISCARDS` (the bounds table above) and the occurrence falls through to the re-judge sweep rather than spinning; the bound is read from the parameter, so a changed default cannot silently unbound it |
  | S9 the isolation contract is pinned **at runtime**, not in a comment (PSIRT-R12) | 9-i | the assessment transaction, mid-transaction, on its own connection | `SHOW transaction_isolation` / `current_setting('transaction_isolation')` inside that live transaction reads **`read committed`** — the actual session setting in force, not a Go constant |
  | | 9-ii | an input-writer transaction, the same way | the same, and if the configured level is ever changed these two cases **fail** — which is what makes "the regression must fail rather than the behaviour quietly changing" true in practice rather than asserted |

  **P7, asserted in every case above and not a case of its own:** no stale generation is minted —
  a discarded assessment leaves the counter where it was — and no stale notification reaches the
  outbox, where **stale means an assessment whose input snapshot had already moved at its own
  commit**. A commit that held its locks through revalidation is by definition not stale, which is
  why cases 2a, 4b, 5a and 6e-i assert a commit rather than a discard.

  **The ordering in each case is established deterministically, never by a sleep** (revision 19).
  Otherwise a case passes while exercising the opposite order, or neither. Two dedicated
  connections and a goroutine, as
  `internal/registry/adapters/store/uniqueness_migration_integration_test.go` already does, whose
  `waitForLockWait` states the principle: polling the catalog "is what makes 'it has not completed
  yet' a statement about the lock and not about scheduling". That test is the **pattern, not the
  assertion** — it waits on relation locks taken by a migration, while these cases wait on row
  locks, and **an ungranted lock is not by itself proof of waiting for the intended row**: a
  row-lock wait usually appears as a wait on the holder's `transactionid`, not on the tuple. So
  each ordered case establishes the specific relationship itself, in four parts:

  1. **who holds** — the holder's backend pid and its `backend_xid` are captured from
     `pg_stat_activity` after it has taken the row lock, so the holder is identified by
     transaction, not by assumption;
  2. **who waits** — the waiter's own pid, with `pg_blocking_pids(waiter_pid)` containing
     **exactly** that holder pid;
  3. **that the wait is the intended one** — the waiter's ungranted `pg_locks` row is on the
     holder's `transactionid` (or a `tuple` lock on the intended relation), and the waiter's
     statement in `pg_stat_activity` is the scenario's own statement against the **target row's
     key**, which is captured before the race starts;
  4. **release only afterwards** — the holder commits only once 1 to 3 have been observed, and the
     case then asserts the waiter saw the holder's committed value, which is the behavioural proof
     that it was waiting for *that* row and not merely for something.

  A case that cannot establish 1 to 3 within its deadline **fails** rather than passing. No case
  concludes anything from elapsed time; the catalog poll loop is the only place a sleep appears.

  **The test exercises real database locking, not stubbed lock calls** (owner, revision 15): it is
  an integration test against the embedded PostgreSQL the repository already uses for this
  (`make test-integration`, `-tags=integration`), driving two concurrent transactions on one
  database. A test that mocks the lock proves only that the code calls what the test expects; the
  property under test here is a property of the database, so the database has to be in it.

  Different occurrences never contend, and an input writer contends only with assessments of
  occurrences that actually read it, so this costs nothing in throughput on unrelated work.

  - **Which transitions are eligible** is O7's, like every other notification policy. Proposal:
    the ones that **establish or worsen** applicability — into `affected`, and `cleared → open` —
    because those are the ones somebody must act on. De-escalations (`affected → not_affected`,
    an occurrence clearing) are **recorded and shown in the Overview but not sent**: good news
    that arrives as an alert trains people to ignore alerts.
  - **The contract is extended, not duplicated.** This rides the same event
    `knowledge.psirt_associated.v1`, the same stream, the same route and the same delivery
    dedup; `association_state` and `rung` say where the association stands, `version_status` and
    the new **`previous_version_status`** say what moved, and a consumer tells the two families
    apart by which of them changed. No second event type and no second subscription.
  - **It is published by the same transition that mirrors the verdict**, not by a watcher over
    the mirror: the state entry and the outbox note are written in the transaction that changes
    the verdict and emits `knowledge.component_verdict_changed` (D5). One transition, two
    independent consequences — Governance's mirror and Communication's notification — and
    neither is derived from the other, so a notification can never be a governance decision.
- **A state is announced once, ever — flapping does not re-notify.** If an alias is rejected and
  later re-confirmed, the association returns to `candidate:3`, the state-entry key already
  exists, and no second event goes out. That is deliberate: an alias a person is still arguing
  about would otherwise mail the team on every toggle, and the Overview shows the current state
  continuously for anyone who wants to watch it. The cost is that a re-confirmation after a long
  gap is silent; the alternative — keying on `(association_id, state_key, occurrence)` so every
  entry announces — is one column away if the owner would rather have the noise, and that
  preference belongs to O7.
- **Turning notification on is not an event storm.** Because an unrecorded eligible state would
  otherwise announce on its next touch, I8 **seeds the state-entry table with the current state
  of every association that already exists**. A switch-on therefore tells people what happens
  from then on, rather than replaying however many matches the estate has accumulated — the same
  reasoning that makes a budget switched on by accident indistinguishable from an outage
  something this repository avoids by design.

**The key only works if `association_id` means one thing for one association's whole life, so
that is stated** (owner P2, revision 7). Otherwise a stale state-entry row could suppress a
notification for an association that is genuinely new, which is the one failure this key must not
have:

| | Rule |
| --- | --- |
| **Stable for the lifetime** | An association's id is assigned once, at creation, and never changes — not when its rung changes, not when it is retired, not when it is reactivated. Rung, state and version all move; the identity does not |
| **Retirement keeps the identity** | Retiring an association **marks** it, exactly as a retired match is marked and never deleted (`retired_at`, NULL meaning active, in `internal/knowledge/adapters/store/migrations/000010_match_retired.up.sql`): "retirement is a PROJECTION change, not an erasure … 'we retired this' stays distinguishable from 'this never happened'". The row and its id survive, so its notification history survives with it |
| **Reactivation keeps the history** | Reactivating the same association clears the retirement on the same row and the same id. Its state entries are still there, so a state it already announced does not announce again — the flapping rule above, applied to a longer gap. This is the owner's stated default, and the alternative belongs to O7 |
| **A genuinely new association is new** | A new `(index row, release, component)` that has no row gets a **new id** and therefore an **empty notification history**, so its first eligible state announces normally. The unique key is what decides "same association or new one", and it is the same key that makes first-association publishing idempotent |

So "retired then reactivated" and "new" are different things with different ids, and neither can
be mistaken for the other. A component withdrawal that retires an association is not a licence to
re-announce it later; a component that genuinely re-enters an inventory under a new association
row is announced, because nobody was told about that one.

**Permanent suppression needs a way out, and it is a controlled operation** (owner P2, revision
10). The once-per-state default is right for noise, and wrong for one case: an association
retired long ago, reactivated now, where the component or the evidence has materially changed. It
is the same association by identity and a different exposure in substance, and silence is then
the wrong answer. Two permitted operations, and no third:

| | Operation | Who, and what is recorded |
| --- | --- | --- |
| 1 | **Explicit re-announce** of one association's state | An **`admin`**-scoped act (D6's floor), never a rule and never a sweep. It writes a new state entry for that `(association_id, state_key)` under a fresh announcement sequence and publishes once. Recorded with the actor's key id, the time and a **required reason**, on the `actorProvenance` rule of D6 |
| 2 | **A new assessment generation** reopens the verdict family by itself | Already true and not new: `verdict:<status>@<assessment_generation>` advances whenever the assessment's input set moves — a newer card, a changed inventory, a new verdict-logic generation — so an association returning with materially different evidence announces without anybody intervening. This is the path that handles "materially different exposure" automatically whenever the difference is one the engine can see |

**What is not permitted:** a reactivation that re-announces on its own (that is the flapping the
default exists to stop), a bulk re-announce pass, and any automatic clearing of state entries. The
asymmetry is deliberate — suppression is the safe default and un-suppressing is an act somebody
signs, because the failure mode of a wrongly re-announced state is a confused team while the
failure mode of an automatic one is a channel nobody reads.

**O7 owns the policy; this owns the contract.** Whether operation 1 should exist at all, and
whether a reactivation after some age should notify, are O7's to answer. What this record fixes is
that the capability is *defined and bounded* rather than left as an implementation's improvisation
on a rule that otherwise has no escape.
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

**Reports and non-CVE issues notify through a Governance family, not this event** (owner P2,
revision 11). Everything above is a **Knowledge** event about an **association**: it requires a
`cve` and it describes a component meeting a card. Q1 now puts customer reports and non-CVE
issues in scope from the outset, and D15 gives them intake — so the gap the owner found is real:
Communication was said to own PSIRT notification while the paths for those facts were
unspecified. Widening `psirt_associated` is the wrong fix, because a case opening is not an
association and an issue with no CVE cannot fill the field the event requires.

**They are Case-lifecycle facts, so Governance publishes them:**

| Fact | Event | Triggering transition |
| --- | --- | --- |
| A case was opened | `governance.psirt_case_opened.v1` | a person opens one (D13), or the owner-set rule does — including the one-step creation of a new report (D15) |
| A case was reopened | `governance.psirt_case_reopened.v1` | new evidence or a new exposure reopens a closed case (D14) — the path a report attached to an existing closed case takes |
| A case is required and none exists | `governance.psirt_case_required.v1` | the `case_required` obligation is raised on an issue with no case (D15's third branch) |
| A case was closed | `governance.psirt_case_closed.v1` | the case owner closes it, carrying the reason and the workstream dispositions (D14) |

**A non-CVE issue needs no separate family:** an issue under investigation has a case, so its
lifecycle is these four facts, and nothing in them requires a CVE.

**The contract, to the same precision as the association event** (owner F1, revision 12 — naming
the events and reusing the transport does not specify a payload or a business idempotency
boundary). All four are Governance-owned, snake_case, with schemas under
`internal/governance/adapters/store/schemas/`, pinned in that store's own `schemaRefByEventType`
and guarded by its contract test — the same registry that pins the nineteen Governance events
already published.

| | `psirt_case_opened` | `psirt_case_reopened` | `psirt_case_closed` | `psirt_case_required` |
| --- | --- | --- | --- | --- |
| **Required ids** | `security_issue_id`, `case_id`, `case_version` | same | same | **`security_issue_id` only — there is no case** (see below), plus `report_source_record_id` |
| **Also carries** | `opened_by_kind` (`person` \| `rule`), the rule's trigger and the value it read when a rule opened it (D13), and the workstreams created at opening with their `product_id` | the **cause** — new evidence, a new exposure, or a report attached to a closed case — and what supplied it | `closure_reason` (D14's closed set), and per workstream: `product_id`, progress state, `disposition_code` (F2) | `reason_code` for **why a case is required**, and the reporter's statement id |
| **Actor and reason** | required when `opened_by_kind = person`; absent for a rule, which records its trigger instead | required — a reopening by a person names them; an automatic reopening names the evidence | **always required**: closing is a named person's act (D14) | the actor who filed the report; the obligation itself has no decider yet, which is the point |
| **Version** | `case_version`, the monotonic stamp of the case's **append-only lifecycle history**; the event references that immutable history row rather than describing the case's current shape | same | same | **none** — an obligation is not a case transition; it is keyed by the issue and the report that raised it |
| **Emitted** | once per transition into the state, not on every write touching the case | once per reopening | once per closing | **once per obligation**, when it is raised; cleared without an event when a case is opened, because `psirt_case_opened` already says that |
| **Idempotency boundary** | the **command** carries the expected `case_version` and is refused on mismatch, so a repeated or double-submitted command cannot produce a second transition; the **event** is then one per history row, and transport redelivery is caught by the envelope id as everywhere else | same | same | unique on `(security_issue_id, report_source_record_id)` — the same report cannot raise the obligation twice, and a second report on the same issue raises its own |

**Two points worth stating plainly, because they are where an implementer would guess wrong:**

- **`psirt_case_required` is the odd one out, deliberately.** It is an **outstanding obligation**,
  not a case opening: it carries **no `case_id`** because no case exists, no `case_version`
  because there is no lifecycle to stamp, and no decider because nobody has taken it on. What it
  must identify is **which report raised it and why** — otherwise the recipient is told that
  something needs a case without being told what arrived. It is the one event in this record that
  describes an absence, and the one whose delivery failing means a customer report sits unworked.
- **Repeated command and new transition are distinguished at the write, not at the wire.** The
  version check refuses the duplicate command before any event exists, which is why this family
  needs no generation marker: unlike a verdict (D9's `assessment_generation`), a closure is not
  recomputed from inputs that drift — it is an act, and an act is identified by the version it
  moved the case from. `case_version` plays the role for cases that `PositionVersion` already
  plays for Positions in `governance.proposal_accepted.v1` and `disposition_stale.v1`.

**Three things fall out, and all three are reuse rather than new mechanism:**

- **No new subscription.** Communication already consumes the **governance** stream, so these
  arrive on the binding that has existed since M5 — unlike `psirt_associated`, which needed the
  knowledge-stream addition. The interest set gains four types and nothing else.
- **Dedup and retry are the existing ones, unchanged.** Envelope id in Communication's
  `processed_events` (exactly-once application), delivery intent on `(origin_event_id, type)`, and
  the transactional outbox for publication. A case transition is a single discrete act by a
  person or a rule, so it needs no generation marker — that machinery exists because a *verdict*
  can be recomputed, and a closure cannot.
- **The Registry rule of D9 applies unchanged**: these events name a case and an issue, and where
  an audience has to be resolved from a release the same no-blind-send and permanent-failure path
  governs.

**Audience and eligibility are policy, and they are not O7's.** O7 is about association noise on
the release audience; a case opening concerns the case owner and the product workstream owners,
which is a different question with a different answer. It is **open choice O10**. Until it is
answered the events are published and recorded, and no route is configured — so nothing is sent,
which is the same off-by-default posture every outward route in this repository starts from.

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
  **Answered 2026-12-08 (owner): "Governance only, cards unchanged"** — the issue lives in
  Governance and the card stays one per canonical CVE (section 20).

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

- **A person opens a case** from the investigation queue, on a match, on a candidate, or on an
  issue that has none and needs one — which is how a customer report attached to an existing
  issue gets investigated when that issue never had a case (D15's third branch, owner P1 of
  revision 7). A case opened that way records what prompted it, the same as any other.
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
  never does by itself. **Nor does report intake** (D15): attaching a report to an existing issue
  raises the obligation to open a case and makes it visible, and a person still opens it.
- **One issue has one open case.** Themis refuses to open a second case for an issue that
  already has one; a further product or release joins the existing case as a workstream or an
  exposure. The one way two open cases can exist for one issue is a merge of two issues that had
  each already opened one, which is not an opening at all — D14 defines how a person consolidates
  that pair.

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

**Every workstream is accounted for before the case closes** (owner P2, revision 10). D14 guarded
Findings and tickets and said nothing about workstreams, so a case could read `closed` while a
product workstream read `open` and a release exposure still needed work — the case silently
abandoning product-level work that D7 deliberately lets run independently. The rule, which is the
owner's recommendation:

- **A workstream need not be `done`** for the case to close. Independent progress is the point of
  D7, and holding a whole case open for one product's paperwork would push people to close
  workstreams they have not finished.
- **But every workstream must be explicitly accounted for.** Closing requires, for each
  workstream not `done`, a **recorded disposition and reason** written by the case owner: what
  state it is in, and why the case can close anyway (the work moved to a ticket, the product is
  out of support, the exposure was not confirmed, and so on).
- **Themis refuses the close while any workstream is unaccounted for** — the same shape as the
  existing guards, and for the same reason: the guard makes the omission impossible rather than
  detectable later.
- **An accounted-for workstream is not a finished one, and the record says so.** A closed case
  shows which workstreams closed `done` and which closed with a disposition, so "we finished" and
  "we stopped" never read alike.
- Reopening the case (new evidence, a new exposure) reopens the question for those workstreams
  too; their recorded dispositions stay as history.

**The disposition is a versioned decision, and it is not the workstream's state** (owner P2,
revision 11). Revision 11 required one and left its lifecycle open. The five questions, answered:

| Question | Answer |
| --- | --- |
| Is it the current state or a closure record? | **A closure record.** The workstream keeps its own progress state (`open`, `assessed`, `remediation_linked`, `done`) and the disposition is a separate, dated decision *about* that state at the moment of closing. They are never collapsed: "this workstream is open" and "we closed the case anyway, because…" are both true and both visible |
| Can it be changed after the case closes? | **Never edited.** It is append-only, like every decision in this record. A correction is a **new version** of the disposition with its own actor, time and reason, and the superseded one stays readable. The current disposition is the newest version |
| Does reopening clear it? | **No — reopening reopens the question, not the record.** The disposition is marked superseded by that reopening and stays as history; the workstream's progress state returns to what it was. Clearing it would erase why the case was once allowed to close |
| Can the workstream resume without a new one? | **Yes, and it must be the same workstream.** Resuming is a progress-state change on the existing row — one workstream per product (D7), which consolidation also relies on (D14 above). A second workstream for one product is never created, so the product's whole history stays in one place |
| Who has the authority? | **The case owner records it**, because closing is their act and the disposition is part of closing. The **workstream owner may supply** the reason and is named as its source when they do — their input is evidence for the decision, not the decision |

So a workstream can go `open` → disposition recorded at closure → case reopened → disposition
superseded, workstream `open` again → work resumes → `done` → case closed again with a new
disposition, and every step of that is readable afterwards in order. A subsequent closure writes
a new disposition; it never rewrites the previous one.

**A disposition is five fields, not a sentence** (owner F2, revision 12). Revision 11 gave
examples — work moved to a ticket, the product is out of support, the exposure was not confirmed
— and examples are not a vocabulary: a reporting query over free text cannot tell those apart,
and audit is exactly what this record exists for. So:

| Field | What it is |
| --- | --- |
| `disposition_code` | a **closed, governed set** — the classification, and the only field anything queries or counts |
| `reason` | free text: why, in the case owner's words. Required, and never parsed |
| `evidence_refs` | references to what it rests on — the ticket, the Finding, the report, the investigation record. A disposition that cites nothing is allowed only where `disposition_code` implies no evidence exists |
| `recorded_by`, `recorded_at` | the case owner (authority above) and the time, on the `actorProvenance` rule |
| `version` | the disposition's own version, per the append-only lifecycle above |

**The code set is the owner's to agree, not an implementer's to invent**, and it belongs to I9's
domain-model approval along with the records it sits on. The candidate set, offered for that
approval and not settled here: `work_in_tickets` · `out_of_support` · `exposure_not_confirmed` ·
`superseded_by_release` · `covered_by_position` · `no_action_required`. **Agreed by the owner on
2026-12-08 (decision card, F2): exactly these six codes, no `other`.** Built in step I9 part 3a
(section 22). It is deliberately
**separate from D14's `closure_reason`**, which classifies why the *case* closed; one case closing
`remediation_in_tickets` can hold one workstream `work_in_tickets` and another
`exposure_not_confirmed`, and collapsing the two axes would lose which product was in which
state.

**Duplicate consolidation: what happens when two already-open cases turn out to be one issue**
(owner P2 and the clarification list, revision 6). D14 had a `duplicate` reason and D12 had
merge, and nothing joined them — so the case where a person merges two issues *after* both have
opened a case was undefined. It is the common case, not the exotic one: two people each file what
they are looking at.

- **The invariant is one *open* case per issue.** D13's "one issue has one case" is about opening
  a second case for an issue that already has one — Themis refuses that. It was never a promise
  that a merge cannot produce two.
- **A merge never closes a case by itself.** D14 is explicit that closing is a named person's
  act with a reason and evidence, and an automatic close would be a decision taken by machinery
  about work a person owns. So the merge **records the duplication and raises a consolidation
  task**; it does not resolve it.
- **Until a person consolidates, both cases stay open and both say so.** Each carries
  `duplicate_of_issue: <issue id>` and names the other case. The alternative — hiding one
  immediately — would make a case vanish from its owner's queue because somebody else merged two
  issues. **Both remain actual open cases and are counted as such**; revision 10 said the
  open-case count "shows the pair as one item", which quietly made one counter mean two things
  (owner P2, revision 10). D8 now exposes the three measures separately instead.
- **Consolidating is one person's act with a surviving case named**, and the linking is exact
  (owner P2, revision 7 — revision 7 said the survivor "gains a workstream for every associated
  product it lacked and an exposure for every release the other case covered", which left open
  whether a release joins an existing workstream or arrives with a second one for the same
  product). Case A has a Product X workstream covering Release 1; case B has a Product X
  workstream covering Release 2; A survives. The rules, in order:

  | | Rule |
  | --- | --- |
  | 1 | **A workstream is created only when the survivor has none for that product.** Product X already has one on A, so no second Product X workstream is created — the one-workstream-per-product model of D7 is preserved |
  | 2 | **A missing release exposure is added to the surviving workstream for its product.** Release 2's exposure is linked under A's **existing** Product X workstream, not under a new one |
  | 3 | **The duplicate's own workstreams and exposures stay as they are**, on the closed case, as the historical record of what was investigated under it |
  | 4 | **Every added link records the consolidation and the case it came from**, so each exposure on the survivor says whether it was raised there or linked in from case B, and by whom |

  A product the survivor has no workstream for arrives with one, owned per D7 — and
  consolidation does not pick its owner: an unowned workstream is a question for the case owner,
  not something machinery answers.
- **Nothing is moved and nothing is deleted.** The duplicate keeps its own workstreams,
  exposures, history and audit trail as the closed record of what was investigated under it —
  consistent with D12's requirement that a **split restores the records as they were**, which a
  design that re-parented rows could not honour. The survivor *links* what it needs; the two
  cases are related, not fused.
- **Findings are untouched.** A Finding belongs to a release and a card, never to a case (D7), so
  consolidation creates, closes and re-decides nothing. Both cases may link the same Finding, and
  after consolidation the survivor's links are the union.
- A split under D12 that separates the issues again **reopens the duplicate case** and removes
  the links consolidation added; the exposures each case already held were never moved, so there
  is nothing to reconstruct.

### D15 — A customer report with no CVE (owner P-5)

- **Before anything is created, Themis shows possible duplicates:** existing issues and cases
  that may be the same report. A person decides whether this is a new issue or belongs to an
  existing one, under D12. Nothing is merged by itself.
- The report always keeps its own identity and provenance as a source record, also when it is
  joined to an existing issue.
- Product, release and component are named by the person who files it, as evidence of a
  person, not of the engine.
- A CVE or an advisory that appears later is joined under D12.
- Built late (I9), because it needs D11's identity first.

**The person's decision leads to two different paths, and only one of them creates a case by
itself** (owner P2, revision 6). Revision 6 offered the duplicate check and then said Themis
creates the issue and its case "in the same step" — true of a new issue, wrong for a report that
belongs to an issue we already have, where it would open a second case for one issue and break
D13:

| The person decides | Themis does |
| --- | --- |
| **A new issue** | Creates the **Security Issue** (own id, the report as its first source record), **opens its case in the same step**, and creates the **workstream and exposure the report names** (next block). The one-step rule is P-5's and it stands here: there are no version ranges for the engine, so a person must investigate from the first minute |
| **It belongs to an existing issue** | Attaches the report to that issue as a **new source record**, on that person's approval, under D12. **No second case is created.** What happens to the case depends on whether there is one — the three branches below |

**The existing-issue path has three branches, because an existing issue need not have a case**
(owner P1, revision 7). Revision 7 wrote this path as though attaching the report to an issue
meant attaching it to that issue's case. Nothing in the design guarantees one exists: an issue
can be created from a discovered CVE, fail the automatic opening rule of D13 — which fires only
on severity or known-exploited, and only for an **engine-confirmed match** — and sit there with
nobody having opened a case by hand. A customer report could then enter the system and get no
investigation at all, which is the one thing the intake workflow exists to prevent:

| The existing issue | Themis does |
| --- | --- |
| **has an open case** | Attaches the report to that case as evidence, and adds an exposure or a workstream if the report names a product or release the case does not already cover (the linking rules are D14's) |
| **has a closed case** | Attaches the report and **reopens** the case: a report is new evidence, and D14 already says new evidence reopens a closed case |
| **has no case at all** | Attaches the report, and **requires a person to open the case** — an explicit, recorded act under D13, never an automatic one. Until that happens the issue carries a `case_required` flag naming the report that raised it, and the investigation queue shows it as awaiting a case. Themis does not quietly open one, and it does not quietly swallow the report either |

**What the new-issue path does with the product, release and component the reporter named**
(owner P1, revision 10). Revision 10 said the reporter names them and said nothing about where
they go, while the existing-issue path explicitly adds a workstream or exposure — so the new path
could create a case with nothing under it, contradicting D7's hierarchy:

**Every combination is defined, and none of them is rejected** (owner P2, revision 11; revision
11 covered three of the six and left the partial ones unclear). Two rules decide all of them:

1. **Resolving through Registry's own graph is not invention.** A release belongs to a project
   belongs to a product, and Registry owns that fact — so a release id yields its product.
2. **Never manufacture upward from a name.** A component name does **not** imply a release, and a
   release does not imply a component. Anything the reporter said that cannot be placed stays on
   the report as **unstructured report evidence**, verbatim. Nothing they wrote is discarded.

| The report names | Themis creates | Why |
| --- | --- | --- |
| **product** only | a **workstream**, no exposure | the product is known; which release is what investigation answers |
| **product + release + component** | **workstream + exposure**, evidence kind `report` | the complete statement |
| **release** (no product) | the product **resolved from the release** via Registry, then the workstream, then an exposure for that release | rule 1 — the product is a fact Registry holds, not a guess. If the release id does not resolve, the id is kept as report evidence and nothing is created (rule 2) |
| **product + release**, no component | **workstream + an incomplete exposure** for that release, evidence kind `report`, component empty and marked *awaiting investigation* | the release is exposed-as-reported; "which component" is the investigation's question. An exposure with no component names no package and so can match nothing by itself |
| **component** only, no release | **nothing below the case.** The component name is kept as report evidence | rule 2, and the owner's explicit instruction: a component name alone must not manufacture a product or release association. The ladder (D4) may later produce a real candidate for that name on its own evidence — which is a different thing arriving by a different path |
| **none of the three** | **nothing below the case** | a legitimate state: D7's lower levels are optional, and a report that cannot yet name a product is exactly what investigation is for |

An **incomplete exposure** is a first-class state, not a defective row: it carries a release, no
component, evidence kind `report`, version status `unknown`, and it is what a person fills in or
retires when they find out. It opens no Finding, because there is no component to match.

**Completing one is an audited act that leaves the original intact** (owner F3, revision 12).
"A person fills it in" was the loose phrase; filling in would mutate the row, and the row is
evidence of what a customer submitted. So completion is **two facts, not an edit** — the same
shape as the `corrected` outcome below and as D2's statements:

1. **The original report exposure is immutable.** It stays exactly as submitted, as the record of
   what was reported, and is marked **superseded by** the exposure that completed it. It is never
   rewritten and never deleted.
2. **A replacement exposure is created and linked to the original**, carrying the component the
   investigation established. The link is both ways, so the completed exposure always says what
   it came from and the original says where it went.
3. **The act records actor, time, reason and the source of the component identity** — which
   inventory, SBOM, scanner report or person's determination supplied the component. "Who says
   this is the component" is the question the original report could not answer, so the answer is
   recorded rather than implied.
4. **Completion establishes no engine verdict and opens no Finding.** A replacement exposure
   still carries evidence kind `report` until the **engine** associates that component with the
   release — only an actual engine association produces a verdict and takes the ordinary
   `component_matched` path (D5). A person naming a component is a better-informed report, not a
   match.

The failure this forbids is small and corrosive: an implementation that wrote the component onto
the original row would leave a record claiming the customer had named a component they never
named, and every later audit would read the report as more precise than it was.

**A report-sourced exposure is unconfirmed, and says so.** Its evidence kind is `report`, not a
rung and not a match: **a customer-provided component name is never an engine-confirmed match.**
It carries no version verdict (`unknown`, as any unjudged association does), it opens no Finding,
and it is not an affected release. The same applies on the existing-issue path, where the
report's named product or release is added with the same evidence kind — one intake contract, two
entry points.

**How a report-sourced exposure ends** (owner P2, revision 11 — revision 11 said "until
investigation either produces an engine match or a person records otherwise" and left the second
half undefined). Four outcomes, all recorded with actor, time and reason:

| Outcome | What happens to the exposure | What happens elsewhere |
| --- | --- | --- |
| **Confirmed by the engine** | it gains the engine's evidence and verdict; the `report` evidence stays on it as how it was found, so "a customer told us" is never overwritten by "we matched it" | the ordinary path: the match opens or updates a Finding through `component_matched` (D5). The *engine* did that, not the report |
| **Corrected** | the exposure is **retired** as misreported, and a new exposure is created for the product, release or component the investigation actually found — if it found one | the retired row stays as the record of what was reported. A correction is two facts, not an edit |
| **Disproved** | the exposure is **retired** as not reproduced | nothing else at all — see the rule below |
| **Still open** | nothing; it stays unconfirmed | the case keeps it in view. An exposure is allowed to be an open question |

**Retiring a report-sourced exposure is a statement about the report, never about the software.**
This is the rule that matters, and it is the same boundary D5 draws for verdicts:

- Retirement **marks** the exposure and never deletes it — the repository's retirement semantics
  (`retired_at`, NULL meaning active: *"retirement is a PROJECTION change, not an erasure"*), so
  "we investigated and found nothing" stays distinguishable from "nobody ever said this".
- It writes **no `verdict_state`**, emits **no `component_matched`** and no
  `component_verdict_changed`, **opens no Finding**, and **establishes no Position**. A person
  disproving a report has not produced an engine verdict, and Themis must not manufacture one on
  their behalf — the engine's verdict vocabulary is for facts about software the engine checked.
- If a Finding already exists for that release and card from an **independent** engine match, it
  is **untouched**: not closed, not archived, no Position changed. The report was wrong about
  something the engine found anyway, and those are different claims.
- The exposure's product workstream is unaffected and may still hold other exposures; retiring
  the last one leaves the workstream in place with its own progress and disposition (D14).

**Why the third branch is a person's act and not a rule** (the owner's recommendation, taken).
Opening a case is a decision about committing investigation effort, and this record has held from
D13 onward that only a person or an owner-set rule opens one — the rule being narrow and
engine-confirmed on purpose. Letting intake open a case automatically would make "a customer sent
us a mail" an opening trigger, which is a broader rule than the owner set for engine matches, and
it would collapse the distinction this design keeps everywhere else: **correlating a report to an
issue and deciding to investigate it are two acts, by possibly two different people.** The flag is
what makes the obligation visible without taking the decision — the same shape as a proposal
raised and awaiting a human, rather than a position established.

Both paths keep the report's own identity and provenance, and neither merges anything by itself.
**The one-issue/one-open-case invariant holds across intake by construction**: Themis itself
creates a case on exactly one path — the new issue, which by definition has none — and every other
case here is opened by a person for an issue that has none. No path can produce a second open
case for an issue that already has one.

## 5. Open choices for the owner

**O1 to O13 are answered (2026-12-04).** O12 and O13, raised by revision 19, were asked with I4
and answered that day, both as proposed ("Yes, both as proposed"). O3, O7, O8, O9 and O10 were put to the owner together,
ahead of their steps, when the owner took I3 to I9 up as one piece of work; the owner answered
"all five as proposed". The rows below say so, and the paragraphs that follow are kept as the
record of how the choices stood until then. O1 still comes back at I9 for correlation-referenced
records. The owner accepted revision 16 as the **conditional design baseline** on 2026-12-02 (status
line, and O11's row below) and left the other ten to their gates — baseline acceptance resolved
none of them. On **2026-12-03** the owner answered the five that belong to step I1, each as its
proposal stood ("go for all 5"); the rows below say so. O1 comes back at I9 for
correlation-referenced records, as the gate table already says.

**Nothing below is resolved by being written down here** (the owner's note, every round since
revision 7). A proposal in the table is what this record recommends and what an implementation
will assume **if nothing is said** — never a decision, and none of it becomes one by having
survived sixteen revisions. Each open choice is confirmed, changed or refused by the owner at its
step:

| Confirmed at | Choices |
| --- | --- |
| I0 | ~~O11~~ — **answered 2026-12-02**: conditional on the F1-F4 gates |
| I1 | ~~O2, O4, O5, O6 — and O1 for index rows~~ — **answered 2026-12-03**, each as proposed |
| I4 | ~~O3, O8~~ — **answered 2026-12-04**, as proposed. ~~O12, O13~~ (raised by revision 19) — **answered 2026-12-04**, both as proposed |
| I6 | ~~O9~~ — **answered 2026-12-04**, as proposed, with the acceptance named in its row |

**O9 note, owner 2026-12-08 (GUI clean-up, EDR-GUI-02 D18):** the completeness note is
removed from the Overview page ("does not make sense in the product"). The acceptance of
2026-12-04 and its review date (2027-03-01, or when `KN-CLAIM-1` or `GOV-MIRROR-1` closes)
are unchanged; the limitation is now recorded in the backlog as `PSIRT-COMPLETENESS-1`
instead of on the page.

| I8 | ~~O7~~ — **answered 2026-12-04**, all six dimensions as proposed |
| I9 | ~~O10~~ — **answered 2026-12-04**, as proposed — and O1 again, for correlation-referenced records |

**Revisions 16, 17 and 18 add no new owner choice.** Their corrections are a fence row, its
compare-and-advance, the pinned administrative lowering, a writer-side transaction contract and
tests — engineering, deciding nothing that belongs to the owner. The
owner had offered to accept the deploy window as a bounded governance risk *or* to take an
enforceable control; the control is provided, so there is nothing to accept and no O to raise.

**Design approval of this record is approval of the shape** — which the owner has now given,
conditionally. It remains **not** approval of the ten open choices and not of any table: the
domain-model gates at I1, I3, I4, I5 and I9 stay separate, exactly as they did before the baseline
was accepted. Where the owner's reviews said what a proposal must *cover*, the proposal was
sharpened rather than answered: O1 and O5 on what retention may never prune, O7 on notification
eligibility, O9 on what an acceptance must name. **O3 is a special case** — the owner's
revision-6 P1 restated its proposal as the required behaviour and D5 is written to match, but it
stays open and is confirmed at I4 like the rest.

**O7 carries six independent dimensions and each needs its own answer** (owner, revisions 11 and
12, which both singled it out): which **association states** are eligible, which **verdict
transitions** are eligible, whether **re-entering** a state after a reversal re-notifies, whether
**reactivating** a retired association re-notifies, the **audience**, and whether the explicit
**re-announce** of D9 is permitted at all. Answering O7 means answering all six; **a partial
answer leaves an implementer choosing the rest**, which is the one outcome this choice exists to
prevent. **O10 is not among them** and is answered separately, for the reason its row gives.

| # | Choice | Proposal |
| --- | --- | --- |
| O1 | How long an index row is kept — **ANSWERED 2026-12-03 (as proposed)** | 13 months, set by an env variable. **Never pruned, whatever the age:** a row tied to a candidate, a card or a case — and (owner, revision 6) a row whose **source records are referenced by an active issue correlation**, because pruning the index line under a join would leave a Security Issue citing evidence Themis no longer holds. Retention applies to lines nothing points at |
| O2 | Backfill on first start — **ANSWERED 2026-12-03 (as proposed)** | 30 days (`THEMIS_PSIRT_BACKFILL_DAYS`) |
| O3 | Which candidate rungs gather a card by themselves — **ANSWERED 2026-12-04 (as proposed)** | Rungs 2 and 3; a rung 4 (name only) candidate waits for a person's click, so a generic name cannot fill the estate with cards. Gathering only fetches the card; the engine alone judges (D5) |
| O4 | An NVD API key — **ANSWERED 2026-12-03 (as proposed)** | Needed in practice: without one NVD allows 5 calls in 30 seconds, and the first backfill is slow. An operations setting, not a model decision |
| O5 | How long the change history of an index row and audit evidence are kept (review) — **ANSWERED 2026-12-03 (as proposed)** | Decided at I1, apart from O1: audit evidence of a join, an alias or a case is never pruned. **And neither is a source record or any of its history while an active issue correlation references it** (owner, revision 6) — the join's evidence *is* the source statement it rested on, so a retention rule that kept the join and dropped the statement would keep an audit trail that cannot be audited. The protection follows the reference, not the age, and it is released when a split removes the last correlation |
| O6 | A historical backfill beyond the first 30 days (review) — **ANSWERED 2026-12-03 (as proposed)** | A separate, operator-started run; decided at I1. The run itself is not built in I1 (section 7) |
| O7 | **New in revision 4.** Which association **states** are told to anyone, and which audience (D9) — **ANSWERED 2026-12-04, all six dimensions as proposed:** eligible states `match` and `candidate:3`; verdict transitions: escalations only; re-entering a state after a reversal does not notify again; reactivating a retired association does not notify again; the audience is the one the release already resolves to; the explicit re-announce exists, `admin`-scoped and audited | **Which states are notification-eligible:** `match` (rung 1) and `candidate:3`, the person-confirmed alias; rungs 2 and 4 stay in the Overview and send nothing. Reason: a rung-4 name candidate on a common package name can be hundreds of rows a day, and a channel that cries wolf gets muted — after which a real match is also unread. Since revision 7 this is read as **states, not first associations** (owner P1): an association that is born at rung 4 and later confirmed to rung 3, or judged to rung 1, notifies **on entering** each eligible state, so an escalation is never silent. Three sub-questions ride with it, each one column from either answer: whether re-entering a state after a reversal notifies again (proposal: **no** — announce once per state, so a contested alias cannot mail the team on every toggle); whether **reactivating a retired association** re-announces the states it already announced (proposal: **no** — it is the same association with the same id and the same history, which is the owner's stated default in D9; the opposite reading would make a retirement-and-return a fresh alert); and the audience (proposal: the one the release already resolves to, as a release evaluation does; no new audience). Revision 11 adds two more, both from the owner's P1 and P2 on notification: **which verdict transitions are eligible** (proposal: escalations only — into `affected`, and `cleared → open`; a de-escalation is recorded and shown but not sent, because good news arriving as an alert trains people to ignore alerts), and **whether the explicit re-announce of D9 should exist at all** (proposal: yes, `admin`-scoped and audited, as the only escape from permanent suppression). The event carries the rung, the previous rung and now the previous version status either way, so every answer here is a routing rule and never a contract change |
| O8 | **New in revision 4.** Whether a closed reason code is stored beside the occurrence verdict, so "cannot tell" can be labelled and filtered (D5) — **ANSWERED 2026-12-04 (as proposed): yes.** The domain-model change itself is still shown to the owner in I4's ask | **Yes, add one** — a small closed set (`no_range_for_world`, `version_unparsable`, …) beside `verdict_state`, not prose in `verdict_reason`. Reason: the state already exists (`open`), but the only place the cause lives today is free text rendered verbatim for a human, and a filter cannot key on prose. The alternative — re-deriving the cause when the Overview is read — would put a second copy of the engine's judgement in a read model, which is the stopgap this repository refuses. It **is** a domain-model change and so needs the owner's approval; asked at I4, with D7's record at I5 |
| O9 | **New in revision 10.** Whether step I6 (the Overview) ships while `KN-CLAIM-1` and `GOV-MIRROR-1` are open, with its completeness qualified, or waits for them — and, separately, whether the inherited limitation is accepted (§2, D8) — **ANSWERED 2026-12-04 (as proposed): ship, with the qualification shown; and the limitation is accepted.** The acceptance names its three parts: **accountable owner** — the product owner who gave the answer; **limitation accepted** — while `KN-CLAIM-1` and `GOV-MIRROR-1` are open the Overview cannot vouch that its list is complete or that every row is ranked, and it says so on the page; **review** — when either defect is closed, and at the latest on 2027-03-01, whichever comes first. The acceptance resolves neither defect | **Ship, with the qualification shown.** Reason: the view's own standing rule is that a list is never presented as complete when it is not, and a queue that states what it cannot vouch for is more useful than no queue — today there is no queue at all, and the reported fault is that nothing is found unless a person opens a page. Waiting would hold a working product hostage to two defects in other workstreams, neither of which this record can fix. The qualification is not cosmetic: it is the difference between "nothing is exposed" and "nothing we could classify is exposed". **The alternative is defensible** if the Overview is to be an audited completeness claim rather than a working queue, and that is the owner's call. **These are two decisions, not one** (owner, revision 10): shipping a qualified Overview is a **product-release** decision; accepting the risk the two defects carry is a **governance** decision, and neither resolves `KN-CLAIM-1` or `GOV-MIRROR-1` — the fixes stay on their own workstreams. So an acceptance, if given, must name **the accountable owner, the limitation being accepted, and a review or expiry condition.** Without the third, "explicit acceptance" becomes an indefinite disclaimer, which is the failure this choice exists to prevent. Confirmed at I6 |
| O10 | **New in revision 12.** Which PSIRT **Case-lifecycle** facts are told to anyone, and to which audience (D9's Governance family) — **ANSWERED 2026-12-04 (as proposed)** | **Notify on `psirt_case_opened` and `psirt_case_required`; not on `reopened` or `closed` by default.** Audience: the **case owner** for an opening, and **whoever would own it** for a `case_required` — not the release audience O7 governs, which is the point of a separate choice: a case opening concerns the people who will work it, an association concerns the people who ship the release. Reason for the two chosen: an opening assigns work and `case_required` *is* an unassigned obligation, which is the one state in this design where nothing happens unless somebody is told. A closure notifies nobody because the people who closed it know, and a reopening already reaches its owner through the Finding routes that caused it. **Separate from O7 on purpose** — answering one must not be read as answering the other. Until it is answered the events publish and no route is configured, so nothing is sent. Confirmed at I9, with the events built there |
| **O11** | **ANSWERED — owner decision, 2026-12-02.** Whether design-baseline approval is **conditional** on F1-F4 being incorporated into the implementation contracts they govern, or unconditional with F1-F4 tracked separately | **"I accept revision 16 as the conditional design baseline."** So: revision 16 **is** the design baseline, and the condition is the recorded F1-F4 gates — F1 (the Case-event contract), F2 (the disposition vocabulary) and F3 (the completion audit) settled at **I9**'s domain-model approval; F4 (the write set, the locks, the fence and the writer contract) at **I4** and **I8** (section 6). **What acceptance does not do:** it authorises no implementation, approves no domain model, and answers none of O1-O10. The reason the question was asked rather than assumed stands as the reason it matters — an unconditional baseline would have let four clarifications be read as permission to proceed |
| O12 | **New in revision 19 — ANSWERED 2026-12-04, as proposed: accepted as non-retroactive.** Whether a change that binds **from its own commit onward** is accepted, or whether an administrative **lowering** in particular must reach **backwards** (D9's lock-order rule) | **Accept it as non-retroactive.** Because the lock order decides, the verdict and the notification that an assessment commits while an input advance, a fence advance or a rollback is still *waiting* behind it **stand** afterwards (regression cases 2a, 4b, 5a and 6e-i). Reaching backwards would need a defined scope — which occurrences, how far back — and would have to un-send notifications that are already out, which nothing in this design can do. The repair the design has is the re-judge sweep, which already revisits those occurrences and judges them at the pinned generation. **The alternative is defensible** if a rollback is meant to erase what the rolled-back logic concluded, and that is the owner's call |
| O13 | **New in revision 19 — ANSWERED 2026-12-04, as proposed: 2s, 3 and 5s.** The defaults of the three bounds of D9's commit protocol | `THEMIS_KNOWLEDGE_ASSESSMENT_LOCK_TIMEOUT` **2s** · `THEMIS_KNOWLEDGE_ASSESSMENT_MAX_DISCARDS` **3** · `THEMIS_KNOWLEDGE_INPUT_LOCK_TIMEOUT` **5s**, then retry with backoff. Reason, per parameter, in D9's bounds table: an assessment that gives up loses only a recomputation, so it waits briefly and discards; a writer that gives up defers the truth, so it waits longer and retries. They are operations settings, changeable later without a contract change; what is asked is only that the starting values are the owner's and not an implementer's |
| O14 | **New with step I7 (2026-12-07) — ANSWERED 2026-12-07, as proposed: "Yes, when no source has a score".** Whether a vendor's severity word starts an alert for a CVE **no source has scored** | **Yes, at the band the word stands for** (`critical`; `important` as high; `moderate` as medium; `low`), **only while no source states a score**; a score always wins. Reason: this is the case I7 exists for — the vendor ships a fix and rates it before NVD or the CNA has scored the CVE, and a floor that reads scores alone would not list it. The word is the rating of the **whole advisory**, so for one CVE of it an upper bound; it is shown as the vendor's word beside the vendor and never as a score. **Alternatives:** only when the advisory names one CVE (the word is then that CVE's rating, and a many-CVE advisory starts nothing); or scores only, as before I7 (an unscored CVE is then found on the "unscored" view and nowhere else). Changing the answer is one function (`alertRank`) and its tests (section 17.3, reading 9) |

## 6. Steps (each on the owner's go, each with its VM check)

| Step | Scope | Result |
| --- | --- | --- |
| I0 | This record. **Records the owner's conditional acceptance of the design baseline** (O11, answered 2026-12-02 on revision 16) and identifies the **F1-F4** gates that condition it | The design baseline is agreed, and the condition on it is recorded rather than assumed. **No implementation is authorised by it** |
| I1 | Knowledge: the slim source records with their history, the world index over them, the worker with checkpoints, per-source health; `GET /psirt/alerts` reads the index (**owner approval required** — new tables + API). Migrations under `internal/knowledge/adapters/store/migrations/`; the endpoint exists already and its new fields are spec-first in `api/knowledge.openapi.yaml`, handlers generated by `make generate-api-knowledge` | No CVE is lost to a read limit. Closes `PSIRT-WINDOW-1` |
| I2 | Knowledge: the CVE.org enrichment queue | No lookups on a page view; skipped lookups are gone |
| I3 | Knowledge: the alias list, stored candidates, the ladder (**owner approval required** — new tables + API); alias writes behind `RequireScope(ScopeAdmin)` (D6) | Matches say how strong they are; a false alarm can be rejected for good |
| I4 | Knowledge: candidate to card to engine; re-check on a new SBOM; the **assessment generation** with its atomic write set, the occurrence lock, the **`inventory_version`** stamp, the **`active_verdict_generation` fence row** with its startup, commit-time and **administrative-lowering** protocols (lock, expected-generation check, pin, in-transaction audit), the **shared locks** on all three input rows and the **currency revalidation** under them (D9, **F4**); plus the **integration-level concurrency regression** covering all three races and the input-writer atomicity contract. O8 (the closed "cannot tell" reason code) is asked here — it is a **domain-model change** | Version verdicts; "newly associated"; a verdict transition is announced once, never on a recalculation, and **never from a stale inventory read** |
| I5 | Governance: the PSIRT Case, workstreams, exposures, triage state; opening rule and closing guard (D7, D13, D14). **Owner approval required — a new domain model**, and none is on record (D7) | An issue has one case across products, with owners |
| I6 | GUI: the Overview as in D8, including the completeness qualification of §2/D8. **O9 is asked here** — whether this ships while `KN-CLAIM-1` and `GOV-MIRROR-1` are open, and if so that acceptance is recorded | The view shows action, and says both what it could not check and what it cannot vouch for |
| I7 | Vendor advisories as a discovery source | An advisory starts an alert before NVD has the details |
| I8 | Communication: the association event and its route (D9) — `knowledge.psirt_associated.v1` with its checked-in schema and contract test, the **state-entry table** keyed `(association_id, state_key)`, the second subscription on the `knowledge` stream, a second reader in `cmd/communication`, and O7's routing rule once the owner has answered it. **F4's write set and concurrency control are a gate here**, since this is where the notification side of the transaction lands. **The state-entry table is seeded with the current state of every association that already exists**, so switching notification on tells people about what happens next instead of replaying the backlog | The team is told, and only about what the owner chose to be told about |
| I9 | Knowledge and Governance: issue identity without a CVE, correlation with merge and split, the report-intake paths including the **`case_required`** branch and the full combination matrix, report-sourced exposures and their investigation outcomes, **duplicate-case consolidation** with its four linking rules, and the **Case-lifecycle event family** of D9 (`psirt_case_opened` · `reopened` · `required` · `closed`). **O10 is asked here**, and **F1, F2 and F3 are settled at this step's domain-model approval** — the four Case-event payloads, the `disposition_code` set, and the completion audit contract (D9, D11, D12, D14, D15) | Reports and non-CVE issues enter the same lifecycle; a report can never land without an investigation being asked for; two cases for one issue can be consolidated by a person |

The domain model of section 4 is settled before the sequence, not by it. I1 and I2 come first
because they are the base and fix the reported fault, and they are built so that D11 and D12
fit later: source records are keyed by the source and its own id and keep their history from
the first row (D2). I1, I3, I4, I5 and I9 each add tables or change a domain model and an API,
so **each is asked again, with its why, alternatives, impact and files, before it is built**
(CLAUDE.md "must ask"). The order of the sequence is not what makes that approval unnecessary:
the design being agreed at I0 is agreement about shape, never about a table.

**The four final clarifications of revision 13 and where each is gated** (owner F1-F4, revision
12). They are written into section 4 now; what is gated is their incorporation into the
implementation contract of the step that builds them:

| | Clarification | Settled at |
| --- | --- | --- |
| F1 | The Case-lifecycle event contract — payloads, actors, `case_version`, idempotency boundary, schema registration | **I9**, before implementation approval |
| F2 | The workstream `disposition_code` vocabulary, as a governed set | **I9**'s domain-model approval |
| F3 | The completion audit contract for an incomplete report exposure | **I9**'s domain-model approval |
| F4 | The atomic write set; the occurrence-row lock; currency revalidation against monotonic input stamps; the shared/exclusive locking protocol holding those stamps from validation through commit; **the `active_verdict_generation` fence, with compare-and-advance under the lock so it can never regress, and the pinned administrative lowering with its expected-generation check and in-transaction audit**; and **the input writer's own one-transaction contract** for content plus stamp. Strengthened five times — revision 14 added the revalidation, 15 made it enforceable for the row-backed inputs, 16 closed the deploy window and the writer side, 17 closed the fence's own read-then-act race, 18 specified the lowering so a rollback cannot be undone by the generation it fences out — and **corrected once**: revision 19 made the record say what the locks do (the transaction that takes a contested row first decides), and stated the isolation level, the failure paths, the bounds and the pinned startup order | **I4** where the verdict path is built, gated on the integration-level concurrency regression (**13 scenarios / 24 test cases**, D9) — which is the **acceptance evidence** for the fence protocol; **I8** for the notification side |

**These four are the condition on the accepted baseline.** The owner answered O11 on 2026-12-02 —
"I accept revision 16 as the conditional design baseline" — so F1-F4 are no longer a proposal about
how approval might be framed: they are **mandatory gates** on the steps above, and acceptance of the
baseline authorises none of them. The reason the question was asked rather than assumed is the
reason it still matters: an unconditional approval would have let four clarifications be read as
permission to proceed.

## 7. Step I1 as built (2026-12-03)

Built on the owner's go of 2026-12-03 for step I1 ("go for all 5"). Knowledge only. This section
says what exists, which readings were made where the contract left a choice, and what is not
done. **No reading here changes section 4.** Where one looks wrong, it is the code that changes.

### 7.1 The owner's five answers

| | Answer (2026-12-03) | Where it is in the build |
| --- | --- | --- |
| O1 | An index row is kept 13 months; a row something points at is never pruned | **Not enforced in code yet** — see 7.4, `PSIRT-RETAIN-1` |
| O2 | The first run reaches back 30 days | `THEMIS_PSIRT_BACKFILL_DAYS`, default 30 |
| O4 | An NVD API key is used | The worker reads `THEMIS_NVD_API_KEY`; the start-up log line says whether a key is set, never the key |
| O5 | History and audit evidence of a record a join, an alias or a case refers to are never pruned | **Nothing is pruned at all in I1** — see 7.4 |
| O6 | A longer history is a separate, operator-started run | Not built. The modified walk is fenced so it cannot become one by accident (7.3, reading 2) |

### 7.2 What exists

| Part | Where |
| --- | --- |
| The statement (class 1), its canonical bytes, the digest, the timestamp rule, current versus history | `internal/knowledge/domain/sourcerecord.go` |
| The pinned canonical forms and digests (D3.3 "from the first row") | `internal/knowledge/domain/testdata/source_statement_vectors.json` |
| The worker: slices, pages, checkpoint, reconcile, health | `internal/knowledge/app/psirt_ingest.go` |
| The index read: one line per CVE, sources side by side, coverage per source | `internal/knowledge/app/psirt_index.go` |
| The tables | migration `000015_psirt_source_records` (up and down) |
| The store | `internal/knowledge/adapters/store/psirt_index.go` |
| NVD as a source of world records, one page of one slice per call | `internal/knowledge/adapters/feed/nvd_world.go` |
| The alert reads the index | `internal/knowledge/app/psirt.go`, `internal/knowledge/adapters/http/psirt.go`, `api/knowledge.openapi.yaml` |
| The settings | `cmd/knowledge/main.go`, `deploy/node.env.example` |
| The card says "stored index", "not fed" and the coverage | `web/dashboard/src/components/psirt-card.tsx` |

The five tables:

| Table | One row is | Key |
| --- | --- | --- |
| `psirt_source_statements` | one **statement**: one version of one source record. `content` is the canonical class-1 JSON exactly as digested, so `sha256(content) = digest` can be checked at any time | `statement_id` (an identity column: given at write, never derived from content). One current row per `(source, source_id)`: the partial unique index `WHERE superseded_at IS NULL` |
| `psirt_statement_cves` | one **assertion**: this statement names this CVE. Append-only | `(statement_id, cve_id)` |
| `psirt_index_lines` | one **line**: a CVE identifier, and which source and statement first named it, and when Themis saw that. Never deleted | `cve_id` |
| `psirt_ingest_checkpoints` | how far one walk of one source is **stored** | `(source, walk)` |
| `psirt_ingest_health` | one source's last attempt, last success, last reconcile, last error, failures in a row | `source` |

The current links of the index are **derived** on read: the assertions of each record's current
statement. Nothing stores them twice.

### 7.3 Readings made while building

Each is a choice the contract left open or a place where two sentences of it met. They are listed
so the owner sees them, not so they stand unseen.

1. **Task 1.7, "can the existing NVD watch feed the index": there is no such watch any more.**
   The modified-since watch was replaced by per-CVE enrichment (EDR-KNOWLEDGE-01 D5a);
   `NVDClient.ChangedSince` is still in the code and nothing calls it. So there is no walk to
   share. The index worker runs the only window walks: one by publish date, one by modified date,
   as D3.4 says.
2. **The modified walk takes in only what the publish walk covers.** NVD's modified walk returns
   every record changed that day, however old — about 3,000 a day against about 550 new ones. A
   record published **before** the covered range is applied only if Themis already holds it, and
   is otherwise left out (`skipped_not_in_range` in the log). Without this the index would fill
   with an arbitrary part of the past, which is the historical backfill the owner said is a
   separate run (O6). The index is therefore exactly: every record published since the backfill
   start, with its later changes.
3. **The modified walk starts at the moment the first run starts**, and that moment is saved
   before the backfill reads anything. A record the backfill already read and the source changes
   afterwards is then inside the modified walk, even if the first run is cut off half way.
4. **Each walk starts one hour before its checkpoint**, and once a day both walks go over the last
   `THEMIS_PSIRT_RECONCILE_LOOKBACK_DAYS` days again. A source can show a record a little after
   the time it stamps on it; writes are idempotent, so reading a stretch twice costs unchanged
   re-reads and loses nothing. The checkpoint itself never moves back: the store refuses it.
5. **A slice whose total changes between two of its pages is read again from its first page.** A
   record that leaves a slice while it is paged shifts every later offset by one, and one row
   would be stepped over without any error. An **empty page before the source's own total** is an
   error too, never the end of the slice. Both leave the checkpoint where it is.
6. **A slice is tried three times in one run** (5 seconds, then 20 seconds apart). After that the
   run ends, health says failing with the error, and the next run starts at the same slice. A
   failed run is tried again after one minute, doubling up to the poll interval.
7. **"A revert is a new statement" and "an older `modified` does not become current" meet in one
   case**: a source that states old content again **with its old `modified`**. By D3.3's order
   that statement is older than the current one, so it is stored as history and is **not**
   current. To keep it from being stored again on every poll, an older statement that is already
   **the last one written** for its record is not written a second time (outcome `repeated`; its
   `last_seen_at` moves). A revert that is **newer** — a later `modified`, or no `modified` at all
   and a later read — becomes current as a new statement with a repeated digest, as D3.3 says.
   Both paths are in the store test on real Postgres.
8. **Comparing a statement that has a `modified` with a current one that has none**: the two
   ordering instants are compared (the incoming `modified` against the current row's `published`,
   or its first-seen time). D3.3 fixes the order of the keys and the rule that a missing
   `modified` never displaces a present one; it does not spell this crossing out.
9. **NVD writes its timestamps without a zone** (`2026-11-19T07:17:11.740`) and documents them as
   UTC. The NVD reader appends `Z` and keeps every digit; the domain then applies the rule of
   D3.3 unchanged. The same string with no zone, arriving from any other source, is **not** RFC
   3339 and is kept verbatim.
10. **A leap second and a timestamp finer than a nanosecond are digested verbatim, and still
    order.** For ordering only, `:60` is the second after `:59`, and a finer fraction is cut to
    nanoseconds (which can tie, never reverse). An unparseable timestamp does not order at all.
11. **The summary is bounded at 1,000 characters, and lists are de-duplicated as well as sorted.**
    Both are part of the canonical form and are pinned by the fixture. A source that repeats a
    list entry has not changed its statement.
12. **One score per NVD record**: the one `extractNVDCVSS` already selects (3.1, then 3.0, 4.0,
    2; NVD's own before the CNA's). The record is slim; every metric of every version stays where
    it is, in the source ratings of EDR-SCORING-01, for cards.
13. **The affected names are NVD's application products with their vendors** (`vendor:product`),
    the same list the alert matched on before. A record NVD has not analysed yet has none.
14. **`publication_status` is derived**, per source, from that source's current statement
    (`published`, `rejected`, `withdrawn`). `named_only` cannot occur while NVD is the only
    source: it needs a source that names a CVE it has no record for, which is step I7.
15. **A rejected record is stored and is not an alert line.** A line is listed when at least one
    source has a live record for it. Absence from a feed changes nothing on any record (D3.6):
    there is no code path from "not in this page" to a status.
16. **A line's published date is the earliest any live source states**, its modified date the
    latest, and its score the highest stated with that source named (the owner's choice A of
    EDR-PSIRT-01). With one source these are simply NVD's.
17. **The CVE.org lookup on the read is still there.** Section 6 gives "no lookups on a page
    view" to step I2, so I1 keeps `fillFromCVEOrg` with its cap of 200 and its 20-second budget.
    Task 1.10's "triggers no source call" is therefore true of the **world list** and not yet of
    the gap filling. `lookups_skipped` will read **higher** than before, because the window is
    now whole: that number is what I2 removes.
18. **`enrichment_state` exists and nothing writes it** (default `none`). The attempt counter and
    the last error of an enrichment lookup arrive with the queue in I2.
19. **Health is PSIRT's own table, per source**, and is shown on the alert read. It is not put
    into `GET /feeds`: that report grades card feeds by tier, and a world-list worker has no tier.
    The worker does record the usual poll metric, under `psirt-nvd`.
20. **`behind` means the last stored slice is older than two poll intervals plus one hour.**
21. **The first backfill walks forward, oldest day first.** While it runs, the newest days are
    the last to arrive; the coverage line says how far it is.
22. **`GET /psirt/alerts` changed**: `older_not_read` is gone (nothing is left unread); `fed`,
    `coverage[]`, and per alert `sources[]`, `first_named_by`, `first_named_at` are new. A node
    whose worker is off answers **200 with `fed: false`**, not 503: "not fed" is a fact the page
    states. 503 is left for a node that does not serve the alert at all.
23. **`GET /faultlines/published-recently` is untouched.** The "latest published" panel still
    reads NVD live with its page budget. It is not the PSIRT alert and not part of I1.

### 7.4 Not done, on purpose

- **Retention (O1, O5) is answered and not enforced.** No row can be 13 months old before
  2028-01, and nothing yet points at an index row (candidates, joins and cases are I3, I5, I9), so
  a pruner written now could not be tested against the one rule that matters — never prune what
  something points at. Nothing is pruned at all until it is built. Backlog `PSIRT-RETAIN-1`.
- **The operator-started historical backfill (O6)** is not built. Backlog `PSIRT-BACKFILL-1`.
- **Every NVD client paces itself.** The worker, the per-CVE enrichment, the gather and the
  latest-published read each hold their own client, so together they can ask faster than one key
  allows. This was already so before I1; the worker adds one more. A refused call fails its slice,
  which is retried. Backlog `KN-NVD-PACE-1`.
- **CVE.org is not an index source yet.** Its records enter the index with the queue in I2.
  (Done with I2, section 8.)

### 7.5 What the tests prove

| Claim | Test |
| --- | --- |
| The canonical form and digest, over stored fixtures, with the vectors D3.3 names | `TestCanonicalTimeVectors`, `TestSourceStatementCanonicalVectors` (the fixture's digests were computed outside the code under test) |
| One instant, one digest; two instants a millisecond apart, two digests | `TestCanonicalTimeSameInstantOneDigestDifferentInstantsDiffer` |
| Every class-1 field changes the digest; reordering or repeating a list entry does not | `TestSourceStatementNormalForm` |
| The order of current versus history, all crossings | `TestStatementOrderSupersedes`, `TestDecideStatement` |
| On real Postgres: retry, revision, sub-second revision, older statement, repeated digest, exactly one current row, `sha256(content) = digest` | `TestSourceStatements_CurrentAndHistory` |
| On real Postgres: one advisory, three CVEs, one record; a dropped CVE keeps its line; two sources on one line | `TestWorldIndex_LinesAndLinks` |
| On real Postgres: a failed slice is not skipped, the checkpoint survives a restart and never moves back | `TestPSIRTIngest_CheckpointAndHealthOnPostgres` |
| Slices, pages, the moved slice, the short page, backoff, the fenced modified walk | `internal/knowledge/app/psirt_ingest_test.go` |
| Coverage per source; a rejected line is left out | `internal/knowledge/app/psirt_index_test.go` |
| The wire: `fed`, `coverage`, `sources`; not fed is 200 | `TestGetPSIRTAlerts_FedCoverageAndSources` |
| The migration goes down and up | `TestMigration_DownUp` |

### 7.6 VM check (task 1.13) — passed 2026-12-03

Run by the owner on the test VM, on main after the merge of step I1, with
`THEMIS_PSIRT_INGEST_ENABLED=1`, `THEMIS_PSIRT_POLL_INTERVAL=1h` and an NVD API key set.

| Point of the check | Result |
| --- | --- |
| The migration | version 15, not dirty |
| The first run | 30 one-day slices, 18,918 records read and 18,918 created, in 52 seconds; `first_backfill` and `reconciled` both true |
| What is stored | 18,918 statements, all current, 18,918 index lines |
| **The CVE of section 1 is in the index** | yes: stored as published, Critical 9.8, published 14 days before the check; listed by `GET /psirt/alerts?days=30&min_severity=high` with 6 component matches |
| **No row lost to a read limit** | 8,121 alerts on the 30-day window, the oldest published on the first day of the window and the newest minutes before the read; `older_not_read` is not in the answer |
| **Coverage stated per source** | `fed: true`; `nvd`, status `ok`, covered from 30 days before to the run's start, changes up to the same instant |
| **The checkpoint survives a restart** | after a restart the next run read 2 slices and 10 records, all `unchanged`, with `first_backfill: false` and `reconciled: false` |
| Health | no failure, no error text |
| The GUI | the owner saw the "stored index" badge on the PSIRT card of the Overview |

`PSIRT-WINDOW-1` is closed with this result.

**What the check also showed.** Step I1 took the world list off the page view. Two other things
are still done on the page view, the CVE.org gap lookup and the product inventory walk, and they
now show at their real size:

1. **The CVE.org gap lookup is the incomplete part of the list.** The 30-day read answered
   `lookups_skipped: 8549`: rows that needed a lookup and did not get one. The stored records
   say what they are: of 18,365 published records, 1,744 carry no NVD score yet (1,311 of them
   from the last 7 days), so at least 6,800 of the skipped rows are High or Critical rows NVD
   has scored but not given product names. The read asks CVE.org about
   200 rows per call, inside 20 seconds, and keeps an answer 6 hours, so the list can no longer
   fill in "over a few page views" as the bound once assumed. An unscored row is not an alert, so
   a High CVE that only its CNA has scored is missing until its lookup happens. Before I1 the
   same gap was 660 rows of the newest 2,000 and the rest was not read at all. This is the work
   of step I2 (the enrichment queue), not a defect of I1.
2. **A cold read is slow.** The first 30-day read after a start took 48 seconds, and a first
   7-day read 13.7 seconds. A repeated read inside the handler's 5-minute memory took 0.25
   seconds. The cold cost is the product inventory walk (kept 15 minutes) and the CVE.org
   lookups; the index read was not measured alone.
3. **One number is not explained.** A first 30-day read, a minute after a restart, took 0.3
   seconds, and 200 CVE.org lookups cannot finish that fast. A direct check twenty minutes later
   found CVE.org answering normally, about one second per record on a new connection, so "CVE.org
   refused the lookups" has no support. The likelier reading, not proven: the answer was already
   in the handler's 5-minute memory, because an open Overview page had asked for the same window
   (the page asks again when its window gets the focus). The read of the index and the matching
   were therefore **not measured alone**; that is to be measured when I2 takes the lookups off
   the read.
4. **A failed lookup is silent** (read from the code, not seen on the VM): `fillOne` reports a
   failed CVE.org call as done, so it is neither counted in `lookups_skipped` nor shown. At about
   one second per record, 200 lookups by 4 workers also do not fit the 20-second bound on a new
   connection. Both the wait and the silence go away with the I2 queue, which has its own state
   and error per record (D4). Backlog `PSIRT-LOOKUP-1`.

## 8. Step I2 as built (2026-12-03)

Built on the owner's go of 2026-12-03 for step I2. Knowledge only, plus one note on the card.
The step adds four columns to a table and changes one API answer, so it was asked the same day
with its why, alternatives, impact and files (CLAUDE.md "must ask"; task 2.3), and the owner
answered "ok" on 2026-12-03.
**No reading here changes section 4.** Where one looks wrong, it is the code that changes.

What it fixes is `PSIRT-LOOKUP-1` (section 7.6, points 1, 2 and 4): the CVE.org lookup ran inside
the page read, 200 rows per read inside 20 seconds, and a failed lookup was silent.

### 8.1 What exists

| Part | Where |
| --- | --- |
| Who waits, what happens after an answer, the wait after a failure | `internal/knowledge/domain/enrichment.go` |
| The queue worker: one pass, in order, spaced, stopped when the source is down | `internal/knowledge/app/psirt_enrich.go` |
| CVE.org as a source of world records, one CVE per call | `internal/knowledge/adapters/feed/cveorg_world.go` (the HTTP read is shared with the ratings read in `cveorg_client.go`) |
| The queue columns and the backfill of the rows I1 stored | migration `000016_psirt_enrichment_queue` (up and down) |
| The queue in the store: the due rows in order, a lookup's result, the counts | `internal/knowledge/adapters/store/psirt_index.go` |
| The ingest worker marks what it stores | `internal/knowledge/app/psirt_ingest.go` (`StatementWrite.Enrich`) |
| The alert read makes no lookup and states the queue | `internal/knowledge/app/psirt.go`, `psirt_index.go`, `internal/knowledge/adapters/http/psirt.go`, `api/knowledge.openapi.yaml` |
| The loop and the setting | `cmd/knowledge/main.go`, `deploy/node.env.example` |
| The card says how many records wait, and when the check fails | `web/dashboard/src/components/psirt-card.tsx` |

**No new table.** The queue is the statement row itself. Migration 000015 already had
`enrichment_state` on `psirt_source_statements`; migration 000016 adds:

| Column | Says |
| --- | --- |
| `enrichment_state` (from I1) | `none` · `pending` (waits for a first answer) · `recheck` (answered, still lacking, asked again later) · `done` |
| `enrichment_failures` | failed lookups in a row; 0 after an answer |
| `enrichment_error` | the last failed lookup's error, at most 300 characters; empty after an answer |
| `enrichment_at` | when the record was last asked about |
| `enrichment_next_at` | when it is due again; NULL means due now |

All five are class 2 of D2: what Themis did, outside the digest. Writing them opens no history
row and changes no digest.

### 8.2 The life of one waiting record

1. The ingest worker stores an NVD record. It is live and has no score, or no affected name: it
   is written with `pending`.
2. The queue worker picks the due rows in the order of D3.7 and asks CVE.org about each CVE, one
   after the other.
3. CVE.org has a record: it is stored as **CVE.org's own source record** (`source = cveorg`,
   `source_id` = the CVE id), by the same rule as every statement (D3.3). The NVD row is not
   touched. The index line of the CVE now has two sources side by side, and the alert reads the
   higher score with its source named.
4. Score and names are both known between the two records: the row is `done`. One is still
   missing and the CVE was published less than 30 days ago: the row is `recheck`, due again in
   24 hours. Older than that: `done`.
5. The lookup fails: the row keeps its state, counts the failure, keeps the error text, and is
   due again after 5 minutes, doubling up to 6 hours.

### 8.3 Readings made while building

1. **The queue is columns, not a table.** D2 already lists the enrichment state as class-2
   metadata of the record, and there is exactly one waiting item per current statement. A
   revision is a new row, so it gets a fresh state by construction and the old row can never be
   asked about again. A separate table would have needed its own key and its own cleanup for the
   same facts.
2. **Who waits** is one rule, `SourceStatement.NeedsEnrichment`: a record with status
   `published` and either no score or no affected name. A rejected record never waits. Only the
   ingest worker marks rows, so today only NVD records wait; CVE.org's answer is written with
   `none` and is never itself asked about.
3. **The answer is a source record, never a merge** (D2). A retry that reads the same answer
   writes nothing (`unchanged`); a changed answer supersedes the earlier one and keeps it as
   history.
4. **One score per source record, and a CVE.org record can state several** (the CNA's and each
   ADP's, in several CVSS versions). The highest base score is taken, which is what the page
   read did before this step and what the owner chose for the alert (EDR-PSIRT-01, owner A).
   Which assessor stated it is kept by the ratings record of EDR-SCORING-01, not by this line.
5. **What is taken from the record**: the id, the published and updated times, published or
   rejected, the CNA's English description (else its first), the CNA's CWE ids, the CNA's
   affected products as `vendor:product:package`. A reserved id states nothing and counts as
   "no record".
6. **`score_source` now reads `cveorg`**, the stored source key; it read `cve.org` when the read
   made the lookup itself. The card shows it as "cve.org".
7. **On an equal score the first source by key is named**, so `cveorg` before `nvd`. A source
   takes the line's score only by stating a strictly higher one after that.
8. **The order is D3.7's, on the waiting row's own stored score**: scored before unscored; that
   score, descending; published, descending; modified, descending; the CVE id, ascending. It is
   one `ORDER BY`, so two passes and two nodes agree. Known-exploited is not in it.
9. **"Not found" is an answer.** CVE.org answering 404, or holding only a reserved id, fills
   nothing and is not an error: the row goes to `recheck` or `done` by rule 4 of 8.2.
10. **A record with no orderable publication time is asked once.** It cannot be shown to be
    younger than 30 days, so it does not recheck.
11. **What a failure is**: a refusal, any status other than 200 and 404, a transport error, or a
    body that is not JSON. It is written on the record. A pass that ends because the node stops
    writes no failure on any record.
12. **The pass stops after 5 failed lookups in a row** and reports it as the source's health, so
    a source that is down is asked 5 times per pass and not once per waiting record. The next
    pass waits one minute, doubling up to one hour.
13. **The pace is ours, not the source's.** CVE.org publishes no rate limit. Lookups run one at a
    time with at least 200 ms between the end of one and the start of the next, so never more
    than five a second. D3.7
    says "paced to the source's limit"; with no stated limit this is a polite bound, and it is
    one constant (`enrichSpacing`).
14. **One pass asks about at most `THEMIS_PSIRT_ENRICH_LIMIT` records** (2000). A pass that used
    its whole limit is followed by the next after 5 seconds; otherwise the worker looks again
    every 5 minutes. A pass that asked about nothing writes no log line.
15. **No new switch.** The queue runs under `THEMIS_PSIRT_INGEST_ENABLED`. A node whose index is
    not fed makes **no** CVE.org call for the alert at all; before this step every read made up
    to 200.
16. **The API**: `lookups_skipped` is gone from `GET /psirt/alerts` (it was a required field; the
    card was its only reader). The answer gains `enrichment`: `source`, `pending` (rows waiting
    for a first answer), `failing` (waiting rows whose last lookup failed), and when known
    `last_success_at` and `last_error` of the last pass. It is absent on a node without a queue.
17. **The queue length on a read can be 5 minutes old**, because the handler keeps an answer
    that long (unchanged from before). The table is exact at any time.
18. **CVE.org's health row is not in `coverage[]`.** It is stored in `psirt_ingest_health` under
    `cveorg` like every source's, but CVE.org is asked per record and has no slices, so "stored
    from" and "stored up to" would mean nothing for it. It is read as `enrichment` instead.
19. **The rows I1 stored are marked by the migration**: every current, published NVD record
    with no score or no `affected` key in its content becomes `pending`. It is the rule of
    reading 2, said once in SQL. The down migration sets every state back to `none`.
20. **A record that names several CVEs would be one queue item per CVE with one state per
    record.** No such record waits today (an NVD record names one CVE). It has to be looked at
    again when vendor advisories become a source (I7). *(Looked at and built with I7: section
    17.3, readings 6 and 7.)*
21. **The 6-hour answer memory of the read is gone** with the lookup. The 15-minute memory of
    the product inventory walk stays; that walk is still done on the page read.

### 8.4 Not done, on purpose

- **The product inventory walk is still on the page read.** It is the other cost section 7.6
  measured. It is not part of I2; the stored candidates of I3 are what take it off the read.
- **No metric for the queue length.** It is on the API and in the table; a gauge is backlog
  `PSIRT-ENRICH-METRIC-1`.
- **CVE.org is asked by two clients** (this queue, and the per-card ratings read of
  EDR-SCORING-01), each with its own pace. Same shape as `KN-NVD-PACE-1`.
- **Recheck is by the clock**, 24 hours, not by CVE.org's own change feed.
- **Retention** is unchanged from 7.4: nothing is pruned.

### 8.5 What the tests prove

| Claim | Test |
| --- | --- |
| Who waits; done versus recheck, all crossings; the wait after a failure | `TestNeedsEnrichment`, `TestEnrichmentAfterAnswer`, `TestEnrichmentBackoff` |
| A CVE.org record read as a slim statement: highest score, CNA fields, states, 404, refusal | `TestCVEOrgSourceStatement`, `TestCVEOrgSourceStatement_States`, `TestCVEOrgClient_Record` |
| One pass: answers stored, counts, health; a failed lookup waits and is retried; the pass stops when the source is down; a stopped pass writes no failure; the spacing | `internal/knowledge/app/psirt_enrich_test.go` |
| The ingest worker marks what needs asking | `TestPSIRTIngest_MarksWhatNeedsEnrichment` |
| The alert makes no lookup, reads the enriched line and states the queue | `TestPSIRT_ReadsEnrichedLinesAndStatesTheQueue`, `TestWorldIndex_EnrichedLineAndQueueState` |
| On real Postgres: the total order, the limit, the due time, a lookup's result, no history row for any of it | `TestEnrichQueue_OrderDueAndResults` |
| On real Postgres: a revision waits in its own right, history never waits, a result for a superseded row is dropped | `TestEnrichQueue_RevisionAndHistory` |
| On real Postgres: the worker end to end; the answer beside NVD's record; the line reads the CVE.org score; CVE.org not in the coverage | `TestPSIRTEnrich_OverPostgres` |
| The migration marks the rows stored before it, and goes down and up with a filled queue | `TestMigration_EnrichmentBackfill`, `TestMigration_DownUp` |
| The wire: `enrichment` present, `lookups_skipped` absent | `TestGetPSIRTAlerts_FedCoverageAndSources` |
| The card: the count, one failed lookup, a failing check, an older node | `enrichmentNote` tests in `web/dashboard/src/components/psirt-card.test.tsx` |

### 8.6 VM check (task 2.5) — passed 2026-12-03

Run by the owner on the test VM, on main after the merge of step I2, with the settings of
section 7.6 unchanged (`THEMIS_PSIRT_ENRICH_LIMIT` left at its default of 2000).

| Point of the check | Result |
| --- | --- |
| The migration | version 16, not dirty. A minute after the start 16,861 stored NVD records were in the queue (113 of them already answered) and 2,532 needed nothing |
| **No lookup on a page view** | the read answers from the index. A repeated read took 0.26 seconds (7 days) and 0.32 seconds (30 days); a first 30-day read with the product inventory already in memory took 8.2 seconds |
| **Skipped lookups are gone** | `lookups_skipped` is not in the answer; `enrichment` is: `source: cveorg`, `pending`, `failing: 0`, `last_success_at` |
| **The queue drains at the source's pace** | about 2.3 lookups a second. A pass of 2,000 took 14 to 16 minutes. The whole queue was empty 2 hours 6 minutes after the start, across at least two restarts of the node |
| **Its length is visible** | `pending` went 16,748 · 13,748 · 11,351 · 10,912 · 8,957 · 0 over the two hours, read from the table and from the answer of the read |
| Answers | every lookup was answered: 0 not found, 0 failed, no error text on any record. 16,927 CVE.org records stored, one per waiting record, none merged into NVD's |
| After the queue | 14,705 records `done`; 2,222 `recheck` (answered, still without a score or names, younger than 30 days: asked again daily) |
| The alert list, 30 days, High and above | 8,593 alerts with the queue empty; 8,121 at the I1 check the same morning. 7,423 carry CVE.org's score and 1,170 NVD's (on an equal score CVE.org is named, reading 7 of 8.3). 229 alerts name a component of ours |
| A restart in the middle of a pass | nothing lost and nothing asked twice: each lookup's result is on its record at once, and the next pass starts from the table |

`PSIRT-LOOKUP-1` is closed with this result.

**What the check also showed.**

1. **A read with nothing in memory is still slow, and it is the product inventory walk.** A
   7-day read 30 seconds after a restart took 34.3 seconds. A 30-day read two and a half hours
   later, with no restart but with the 15-minute inventory memory and the 5-minute answer memory
   both expired, took 42.5 seconds. The 30-day read with the inventory in memory took 8.2
   seconds, so the walk is about 34 seconds and the index read with the matching about 8. That
   8 is the number section 7.6 point 3 could not measure. The walk reads every release's SBOM
   from Evidence, one release after the other, inside the page read (8.4). So whoever opens the
   Overview first after 15 quiet minutes waits about 40 seconds for this card. The figures of
   section 7.6 (48 and 13.7 seconds) are not a baseline for it: they held lookups, and the
   13.7 may have had the inventory in memory. Where the 34 seconds go was **not measured** (the
   number of releases, the size of each inventory, the key check on every call). Backlog
   `PSIRT-COLD-READ-1`. The stored candidates of I3 take the walk off the read.
2. **Postgres ran out of connections during the check, and the queue was not the cause.** The
   VM has 24 CPUs, pgx sizes a pool by the CPU count, and the nodes together held 94 idle
   connections against a limit of 100 (Knowledge 4 of them). Fixed the same day: every pool has
   a stated bound (backlog `OPS-PGPOOL-1`); after it the installation held 40 to 46.
3. **`last_success_at` is the start of the last complete pass**, and a pass of 2,000 takes 14
   minutes. So while the queue is long the value looks up to a quarter of an hour old, and a
   node restarted in the middle of a pass writes neither that value nor a log line for the
   part it did. The records themselves are right. Not changed: the value is the health of the
   source, and the queue's length is the live number.
4. **The scored records went first, as D3.7 orders.** With a third of the queue done the alert
   count had not moved (8,111); it rose only when the unscored records at the end were asked
   about (8,241 with half done, 8,593 at the end). The last two passes show it: 1,242 and 957
   of their records stayed `recheck`, because CVE.org had no score for them either.
5. **The line on the card ("N records wait for the cve.org check") was not looked at on the
   VM.** The queue was empty by the time the GUI was to be opened. Its text is covered by the
   card's tests only.

### 8.7 After the check: the alert is prepared ahead of a read (2026-12-03)

Point 1 of 8.6 was taken up the same day, on the owner's go, as a small step before I3. It adds
no table and changes no API answer.

- **Knowledge prepares the alert on a period** (`THEMIS_PSIRT_WARM_INTERVAL`, default 4 minutes;
  `0` or `off` disables it). Each time, it walks the product inventory when the kept copy is
  older than 8 minutes, and it computes the answer of the view the Overview opens with (7 days,
  High and above) and keeps it exactly as a read would.
- **A read is no longer held up by a walk under way.** The kept inventory and the walk had one
  lock; they have two now. A read during a refresh is answered from the copy already kept, and
  two readers that both find nothing kept cause one walk, not two.
- **Nothing a read would not do itself is done**: the same service, the same memory, only
  earlier. So the staleness is unchanged (an answer up to 5 minutes old, an inventory up to 15),
  and so is the honesty: a walk that fails is logged once, the old copy serves for the rest of
  its 15 minutes, and after that the read says the inventory could not be read.
- **What it costs**: one inventory walk about every 8 minutes and one 7-day index read every 4,
  whether or not anybody looks. On the test VM that is about 34 seconds of one-at-a-time reads
  from Evidence per walk.
- **What it does not fix**: the other views (1 day, 30 days, Critical only) are computed when
  first asked, about 8 seconds for 30 days on the test VM, and then kept 5 minutes. And the walk
  still exists; it has only moved off the read. The stored candidates of I3 remove it.

Where: `PSIRTService.RefreshEstate` (`internal/knowledge/app/psirt.go`), `Handler.WarmPSIRT`
(`internal/knowledge/adapters/http/psirt.go`), the loop in `cmd/knowledge/main.go`. Tests:
`TestPSIRT_RefreshEstate`, `TestPSIRT_OneWalkAtATimeAndReadsDoNotWait`, `TestWarmPSIRT`.

**VM check — passed 2026-12-03** (the merged code, Knowledge restarted alone, nobody on the GUI
during the waits):

| What was checked | Before (8.6) | With the warm-up |
| --- | --- | --- |
| First warm-up after a start | — | starts by itself, done 46 seconds after the start, took 35.5 seconds |
| 7 days, first read after a restart | 34.3 s | 0.31 s |
| 7 days, read after 17 quiet minutes | not measured (the 30-day read was 42.5 s) | 0.26 s |
| 30 days, first read after a restart | 8.2 s (inventory already in memory) | 10.9 s, repeat 0.35 s |
| 30 days, read after 17 quiet minutes | 42.5 s | 10.0 s |
| Warm-up failures in 25 minutes | — | none logged |
| Knowledge's connections | 3 to 4 | 4 |

What this says:

1. **The opening view no longer waits**, after a restart and after a quiet time longer than the
   15 minutes the inventory is kept. That was the complaint.
2. **The inventory stays in memory without a reader.** The 30-day read after 17 quiet minutes
   costs what the index read and the matching cost, and no walk: 10 seconds where it was 42.
3. **The first read of a view that is not prepared is still slow**: about 10 seconds for 30 days.
   It was 8.2 seconds in the afternoon; the stored index is larger now (every CVE.org answer is
   its own record since the queue emptied), which is the likely reason, and it was not measured
   apart. This is the part I3 removes. The warm-up was deliberately not widened to more views:
   each one is another index read every 4 minutes for a view that may not be opened.
4. **The log is quiet when it works**: one line at the first success and nothing after, so the
   absence of a failure line is the evidence that the later rounds ran. A count of rounds is
   not exposed (the same gap as `PSIRT-ENRICH-METRIC-1` for the queue).

**The poll interval on the test VM is 6 hours since 2026-12-04** (owner's choice;
`THEMIS_PSIRT_POLL_INTERVAL=6h`, the default stays 12h). A CVE reaches the index at most about
6 hours after NVD lists it, plus the minutes the CVE.org queue and the kept answer add. The
worker logged the interval at start, and its first run after the restart read 183 records
(3 new, 70 revised).

## 9. Step I3 as built (2026-12-04)

Built on the owner's go of 2026-12-04 for I3 to I9. The step adds two tables and two API routes
and changes one API answer, so it was asked the same day with its why, alternatives, impact and
files (CLAUDE.md "must ask"; task 3.1), and the owner answered "ok" on 2026-12-04. Knowledge,
one line in the dashboard's admin gate, and the card on the Overview.
**No reading here changes section 4.** Where one looks wrong, it is the code that changes.

What it fixes: until this step the alert tied a CVE to components by comparing names inside the
page read and stored nothing. So a tie had no strength, no date and no identity, a known false
alarm came back with every read, and the read itself paid for a walk of every release's
inventory (`PSIRT-COLD-READ-1`).

### 9.1 What exists

| Part | Where |
| --- | --- |
| The ladder: the four rungs, the package identity, the name rule, the lookup index | `internal/knowledge/domain/psirt_ladder.go` |
| The alias statement, the alias book, the association and the plan of one pass (create, update, retire) | `internal/knowledge/domain/psirt_association.go` |
| A source's package identity as part of the stored statement | `internal/knowledge/domain/sourcerecord.go` (`SourceStatement.Packages`) |
| CVE.org's package identity, read from `packageURL` or from `collectionURL` + `packageName` | `internal/knowledge/adapters/feed/cveorg_world.go`, `cveorg_client.go` |
| The background matching: walk the estate, tie the index to it, store the difference | `internal/knowledge/app/psirt_candidates.go` (`CandidateService`) |
| The alias list: record a statement, then tie again without a walk | `internal/knowledge/app/psirt_alias.go` (`AliasService`) |
| The alert reads the stored ties and states the matching | `internal/knowledge/app/psirt.go` |
| The two tables | migration `000017_psirt_candidates` (up and down) |
| The store: names of the index, the engine's ties, associations, aliases | `internal/knowledge/adapters/store/psirt_candidates.go` |
| The wire: match strength, `matching`, `GET` and `POST /psirt/aliases` | `api/knowledge.openapi.yaml`, `internal/knowledge/adapters/http/psirt.go`, `psirt_alias.go` |
| The loop and the setting | `cmd/knowledge/main.go` (`psirtMatchLoop`), `deploy/node.env.example` |
| The GUI may not state an alias for a non-admin operator | `internal/dashboard/proxy/gate.go` (`adminWrites`) |
| The card: a strength label per match, "Confirm" and "Not ours", the releases not checked | `web/dashboard/src/components/psirt-matches.tsx`, `psirt-card.tsx` |

**Two tables, as asked.**

| Table | One row is | Never |
| --- | --- | --- |
| `psirt_associations` | a tie between a CVE of the world index and one component of one release: its rung (1 to 4), what matched, the rung before, first associated, on this rung since, retired and why | deleted. `association_id` is given once; the rung moves, the row is retired and comes back, the id stays (D9) |
| `psirt_aliases` | one statement about a pair of names: state, who, when, why, and how it stopped being in force | rewritten or deleted. A later statement about the same pair ends it; one per pair is in force (partial unique index) |

**The four strengths as the page shows them** (D4):

| Rung | On the wire (`kind`) | On the card | What it rests on |
| --- | --- | --- | --- |
| 1 | `match` | Themis | the engine's own live match in `faultline_matches`: exact and version-aware |
| 2 | `identity` | Same package | the source states the same package identity (purl type, namespace, name) |
| 3 | `alias` | Confirmed name | a person confirmed that the source's name means this component |
| 4 | `name` | Name only | the normalized names are alike, and nothing more |

Rungs 2 to 4 say "may be present". The ladder compares no version anywhere; the code has no
version comparison to get wrong.

### 9.2 The life of one tie

1. Every `THEMIS_PSIRT_MATCH_INTERVAL` (default 10 minutes) a pass reads the estate's releases
   from Registry and each release's SBOM inventory from Evidence, one after the other.
2. It reads, from Knowledge's own store, what the live source records of each index line say
   the CVE affects (names and package identities), the alias statements in force, and the
   engine's live matches of the CVEs that have an index line.
3. For each line it looks the names up in an index of the components (no line is compared with
   every component) and keeps the strongest evidence per component. The engine's match is rung
   1 whatever the names say.
4. It compares the result with the stored rows. A tie with no row is created. A tie with a row
   keeps the row: a new rung records the rung before and the time; a retired row is in force
   again under its own id. A row with no tie is retired, with the cause, **only where the pass
   looked**: its release is gone from the estate, or its inventory was read and nothing ties
   the pair any more.
5. The page read lists the stored ties in force of the CVEs it shows. One component in several
   releases of a product reads as one match with the releases beside it.

An alias statement does steps 2 to 4 at once, from the estate the last pass read, so "Confirm"
and "Not ours" show on the next read. It walks nothing.

### 9.3 Readings made while building

1. **Our side of an alias is a version-free identity**: a component with a purl is its package
   identity `type/namespace/name` (lower case, no version, no qualifiers; a PyPI name compared
   the way PyPI compares it), a component without one is `name:` and its normalized name. So
   one statement covers every version and every release that ships the package, which is what
   D6 asks ("reused across all releases and products").
2. **A tie's identity keeps the version**: `(CVE, release, component key)`, where the key is
   the purl as the SBOM wrote it. A release that moves to a new version of a package holds a
   new component and gets a new tie; the old one is retired. D9 names the three parts and does
   not say which spelling of the component; this is the one the engine's match table uses.
3. **Rung 2 needs a package identity from the source, and until now none was stored.** A stored
   statement kept only names (`vendor:product[:package]`). The statement gains `Packages`
   (class 1 of D2: source content, inside the digest; **left out of the canonical form when
   empty, so no stored digest changes**). CVE.org is the one source that states it: an
   `affected` entry's own `packageURL`, or its `packageName` in the registry its
   `collectionURL` names (npm, PyPI, Maven, Go, crates.io, RubyGems, Packagist, NuGet; a
   collection outside that list states no identity). NVD states none.
4. **So rung 2 is rare at first.** Only a CVE.org record read after this step carries an
   identity, and the queue of I2 asks only about records NVD left open. The records already
   stored gain it when CVE.org is asked again. Reading every stored CVE.org record once more is
   backlog `PSIRT-IDENTITY-BACKFILL-1`.
5. **A tie exists only for a CVE that has an index line** (a foreign key). An engine match of
   a CVE the index does not hold is not a PSIRT tie; it is on the release's own pages as before.
6. **The engine's match is rung 1 also for a release the pass could not read.** It is evidence
   Knowledge already holds, so it needs no inventory. A match of a release the estate no longer
   has ties nothing.
7. **"Not checked" is stated and never guessed** (D4: no match is not proof of absence). A
   release with no SBOM, or one Evidence did not answer for, is listed with its reason
   (`no_sbom`, `inventory_unreadable`); its stored ties stay exactly as they were. A pass that
   cannot read the list of releases, the index or the store fails as a whole and changes
   nothing. A pass that runs out of time changes nothing either.
8. **The state of the matching is kept in memory, not in a table**: when the last pass
   completed, its error, which releases were not checked. Two tables were asked and approved,
   and a third only for this would not be worth an ask. The cost: after a restart the answer
   says "the first matching run is not complete yet" until the first pass ends (it starts 10
   seconds after the node), while the stored ties are shown all the time.
9. **`estate_unavailable` means less than it did.** It was "the inventory could not be read,
   so no row has matches". It is now "no matching runs on this node, or none has completed
   since the node started and the last try failed". The rows carry the stored matches either
   way; the flag says they may be old.
10. **The name rule did not change.** It is the rule EDR-PSIRT-01 measured on 2026-11-24 (whole
    name or source package, a leading `lib` aside; a path-shaped name on its last segment when
    the vendor is one of its other segments; nothing under three characters), moved from the
    page read into the ladder. `domain.MatchComponents` is gone, and so is the store's
    `MatchesByCVE`, which only the old read used.
11. **A rejection is about one pair** (source vendor, source name, our identity). It removes
    that pair from the name rung and from nothing else: the same component can still be tied by
    its package identity or by the engine. A tie that rested on the rejected name alone is
    retired with the cause `alias_rejected`; when a later statement takes the rejection back,
    the same row is in force again.
12. **A confirmed alias ties names that are not alike.** It is looked up by the source's pair,
    so `acme:http-server` can be confirmed for a component named `httpd`.
13. **`proposed` is a state nobody writes yet.** D6 names it; it is accepted on the API,
    recorded, and changes nothing. No rule proposes an alias in this step.
14. **The actor is the key, never the body.** `key:<key id>` from the authenticated principal,
    or `dev:unauthenticated` on a node with auth off (D6, EDR-SECURITY-01 D10). A field named
    `actor_id` in the request body is ignored. The write sits behind
    `RequireScope(ScopeAdmin)`: a product-scoped key, which may write elsewhere, gets a 403.
15. **Nothing leaves Knowledge.** No event is published (that is I8), no candidate becomes a
    card (I4), no Finding and no case is opened (I5). An alias joins no source records (D12).
16. **A pass that changed a tie drops the kept answers**, and so does an alias statement, so
    the next read shows the ties as they are. The warm-up of 8.7 no longer walks anything: it
    only keeps the answer of the opening view ready.

### 9.4 Not done, on purpose

- **No page for the alias list.** The card states an alias from a row; the list and its history
  are read on the API (`GET /psirt/aliases`, `?history=true`). A rejected pair leaves the row,
  so taking a rejection back is an API call until that page exists (backlog
  `PSIRT-ALIAS-GUI-1`).
- **No backfill of package identities** (reading 4): `PSIRT-IDENTITY-BACKFILL-1`.
- **A pass reads every release every time.** It does not yet skip a release whose SBOM did not
  change; I4 brings the inventory stamp that makes that possible. Until then the cost is the
  walk section 8.7 measured, in the background.
- **No metric** for the pass (ties, not checked, duration): on the log and on the API only, the
  same gap as `PSIRT-ENRICH-METRIC-1`.
- **Retired rows are kept for ever**, like every other PSIRT row (`PSIRT-RETAIN-1`).
- **Fuzzy and AI matching are not in this design** (D4) and not in this step.

### 9.5 What the tests prove

| Claim | Test |
| --- | --- |
| The name rule, case by case, as it was before the step | `TestLadder_NameRung` |
| Package identity from a purl; component identity and key | `TestPackageIdentity`, `TestComponentIdentityAndKey` |
| Rungs 2 and 3, a rejection, the strongest evidence wins whatever the order | `TestLadder_IdentityAliasAndRejection`, `TestEvidence_StrongerThan`, `TestLadderIndex_OneComponentPerKey` |
| An alias statement in normal form; what is refused; the book reads only what is in force | `TestNewAliasStatement`, `TestAliasBook` |
| The plan of a pass: create, keep the id, move the rung, retire only where looked, reactivate | `TestPlanAssociations` |
| `Packages` is in the digest when stated and leaves old digests alone when not | `TestSourceStatement_Packages` |
| CVE.org's package identity, registry by registry | `TestCVEOrgPackageIdentity`, `TestCVEOrgSourceStatement_Packages` |
| A pass stores the ties; the engine is rung 1, also for an unread release; a second pass changes nothing | `TestCandidates_PassStoresTheTies` |
| Later passes move, retire and reactivate under the same id; a release gone from the estate | `TestCandidates_LaterPassesMoveRetireAndReactivate` |
| An unreadable release is not checked and keeps its ties | `TestCandidates_UnreadableReleasesAreNotChecked` |
| A failed pass changes nothing and the status says why | `TestCandidates_FailedPassChangesNothing` |
| An alias takes effect without a walk; a re-tie never calls a release gone | `TestCandidates_RetieAppliesAliasStatements`, `TestAlias_SetAppliesToTheStoredTies` |
| The alert reads stored ties: grouping, order, floors, the state of the matching | `TestPSIRT_AlertsReadStoredTies`, `TestPSIRT_FailuresAndMatchingState`, `TestPSIRT_TieOrder` |
| On real Postgres: the names of the index, the engine's ties, rows applied and read back, one statement in force per pair | `TestPSIRTCandidates_IndexNames`, `TestPSIRTCandidates_IndexEngineTies`, `TestPSIRTAssociations_ApplyAndRead`, `TestPSIRTAliases_ALaterStatementEndsTheOneInForce` |
| On real Postgres: the whole step, a rejection and its undo on the same row, a confirmed alias, the engine's match | `TestPSIRTCandidates_OverPostgres` |
| The migration goes down and up | `TestMigration_DownUp` |
| The wire: strength and pair on a match, `matching`, the warm-up walks nothing, a pass drops the kept answers | `TestGetPSIRTAlerts`, `TestWarmPSIRT`, `TestMatchPSIRT` |
| The alias routes: admin only (a product key is refused), the actor from the key, history, refusals record nothing | `TestPSIRTAliases_SetAndList`, `TestPSIRTAliases_RefusalsAndFailures` |
| The GUI gate: a product operator cannot state an alias | `internal/dashboard/proxy/gate_test.go` |
| The card: a label per strength, the buttons only for an admin and only where a name matched, the form, the releases not checked | `web/dashboard/src/components/psirt-matches.test.tsx` |

### 9.6 VM check (task 3.8) — passed 2026-12-04

**Part 1, the stored matches and the read — passed 2026-12-04** (the merged code; Knowledge and
the dashboard restarted; migration 17 applied, not dirty):

| What was checked | Before (section 8.7) | With the stored matches |
| --- | --- | --- |
| First matching pass after a start | — | starts by itself 10 seconds after the node, done 43 seconds after the start, took 33.5 seconds |
| What the first pass read | — | 31 releases, all 31 checked, none not checked; 10,407 components; 19,337 index lines that name something |
| What it stored | — | 6,400 ties: 956 on rung 1 (the engine), 5,444 on rung 4 (name only), none on rung 2 or 3 |
| 7 days, first read after a restart | 0.31 s | 0.28 s |
| 30 days, first read after a restart | 10.9 s | 1.2 s |
| 30 days, first read after the pass dropped the kept answers | — | 1.2 s, repeat 0.36 s |
| The 30-day answer | 8,593 alerts, 229 with a match (2026-12-03) | 8,568 alerts, 218 with a match; 171 matches on rung 1 and 321 on rung 4; `estate_unavailable` false |
| Warm-up | took 35.5 s (it walked the inventory) | took 0.36 s (it reads rows) |

What this says:

1. **The read no longer pays for the matching.** The first 30-day read costs 1.2 seconds where
   it cost about 10, with the matches on it. That was what `PSIRT-COLD-READ-1` left open, and
   it closes with this.
2. **The cost moved to the background and did not shrink**: one pass is about 33 seconds of
   one-at-a-time inventory reads from Evidence, every 10 minutes, whether or not anything
   changed. Section 9.4 names it; the inventory stamp of I4 is what lets a pass skip a release
   that did not change.
3. **Rungs 2 and 3 are empty, as reading 4 of 9.3 expects.** No stored record carries a package
   identity yet (`PSIRT-IDENTITY-BACKFILL-1`) and nobody has confirmed a name.
4. **The stored ties are many more than a view shows**: 6,400 over the whole index against 492
   matches on the 30-day view at High and above. The pass ties every index line, also the
   unscored and the older ones, so a line that gains a score later already has its ties.
5. **Not compared row by row with the old read.** The day before, the 30-day view had 229
   alerts with a match; it has 218 now, of 25 fewer alerts, because the window moved by a day.
   The name rule is the same code path moved, and its tests are the ported cases, but the two
   lists were not set side by side on the VM.

**Part 2, the alias list — passed 2026-12-04.** One pair was taken from the 7-day list (a
source name on rung 4 against a component with a package identity; the pair held 55 ties,
one per CVE and release) and three statements were made about it in a row on the API, with an
admin key and the same reason:

| Statement | The pair's 55 ties after it | The API said |
| --- | --- | --- |
| before | rung 4, in force, rung before 0 | — |
| `rejected` | not in force, cause `alias_rejected`, still rung 4 | `matches_updated: true` |
| `confirmed` | in force again, rung 3, rung before 4 | `matches_updated: true` |
| `proposed` | in force, rung 4, rung before 3 | `matches_updated: true` |

What this says:

1. **The same 55 rows the whole way**: the first and the last id were the same after every
   statement. A rejection retired the rows and did not delete them; the next statement put the
   same rows back in force (D9: the id stays).
2. **A statement takes effect at once, without a walk**: each answer said the matches were
   updated, and the table showed it before the next periodic pass.
3. **The rung before is recorded** at each change of rung (0, then 4, then 3).
4. **The alias list holds three rows**: the first two ended, cause `superseded`, the third in
   force; each with the actor as `key:` and the reason. Nothing was rewritten.
5. **The pair ends neutral** (`proposed` changes nothing), so the check left the matching as
   it found it; the three statements stay as history, with the reason "VM check of step I3".

Not checked on the VM: the two buttons on the card were not pressed (the same route, through
the dashboard's admin gate; covered by `psirt-matches.test.tsx` and `gate_test.go`), and a
rejected pair was not left standing across a periodic pass (covered by
`TestPSIRTCandidates_OverPostgres`).

## 10. Step I4 (part 1) as built (2026-12-04)

Built on the owner's go of 2026-12-04 for I4 to I7 ("go I4, 5, 6, 7"). The step adds three tables,
six columns and three API routes and changes how every occurrence verdict is written, so what it
adds was shown to the owner the same day (CLAUDE.md "must ask"; task 4.1). The owner answered
**O12 and O13 on 2026-12-04, both as proposed** (section 5). Knowledge only.
**No reading here changes section 4.** Where one looks wrong, it is the code that changes.

**I4 lands as two PRs.** Part 1, this section, is gate **F4** on the verdict side: the assessment
contract of D9 and its acceptance evidence, the 13 scenarios / 24 cases on a real database. Part 2
is D5: a candidate becomes a card, the engine judges it, a new SBOM re-opens the question. Part 1
goes first because part 2 writes verdicts, and after part 1 there is one way to write one.

What it fixes: until this step a verdict was written by whoever reached the row last. The row lock
put the writers in a line and said nothing about whether the verdict being written was computed
from inputs that were still current. A slow assessment could overwrite a newer one, a card could
move between the check and the commit, and two binaries with different judging logic could both
write.

### 10.1 What exists

| Part | Where |
| --- | --- |
| The inventory stamp, the input digest, the minting rule, the fence and its three acts (startup, lower, unpin) as pure decisions | `internal/knowledge/domain/assessment.go` |
| The closed reason code beside a verdict (O8), and the version status it implies | `internal/knowledge/domain/verdict.go` (`VerdictReasonCode`, `ReasonCodeFor`) |
| The four outcomes a caller can get, the bound on discards, the one judging entry point, the recompute loop | `internal/knowledge/app/assessment.go` |
| The fence service: startup decision, status, lower, unpin | `internal/knowledge/app/fence.go` |
| The commit protocol in the database: bounded waits, the lock order, revalidation, the input writers, the inventory ledger | `internal/knowledge/adapters/store/assessment.go` |
| The write set: insert, flip, same-state refresh, the no-write rule | `internal/knowledge/adapters/store/store.go` (`RecordMatch`, `assess`, `insertOccurrence`, `updateOccurrence`) |
| The fence row and its audit | `internal/knowledge/adapters/store/fence.go` |
| The unit of work is bounded too | `internal/knowledge/adapters/store/inbox.go` (`WithLockTimeout`) |
| The re-judge queue reads the third stamp | `internal/knowledge/adapters/store/reverdict.go` |
| Three tables, six columns | migration `000018_assessment` (up and down) |
| The wire: `GET /verdict-fence`, `POST /verdict-fence/lower`, `POST /verdict-fence/unpin` | `api/knowledge.openapi.yaml`, `internal/knowledge/adapters/http/fence.go` |
| The GUI may not change the fence for a non-admin operator | `internal/dashboard/proxy/gate.go` (`adminWrites`) |
| `VerdictReasonCode` on the three verdict events | `internal/knowledge/domain/event.go`, the three schemas under `adapters/store/schemas/` |
| The three settings, the startup decision, which loops a fenced-out process runs | `cmd/knowledge/main.go` (`assessmentBounds`, `startFence`), `deploy/node.env.example` |

**Three tables.**

| Table | One row is | Never |
| --- | --- | --- |
| `release_inventory_versions` | a release, the SBOM Knowledge judges it from, and the ordinal of that SBOM | goes back. The ordinal rises by one when a different SBOM becomes the inventory. 0 means no SBOM (only a scanner report named the release) |
| `active_verdict_generation` | the judging generation that is authoritative for the estate, whether a person pinned it, by whom, when and why | more than one row (one fixed key and a check) |
| `verdict_fence_audit` | one deliberate change of the fence by a person: lowered or unpinned, from, to, who, why, when | written by a refused change |

**Six columns on `faultline_matches`:** `assessment_generation` (a per-occurrence counter, minted,
never reused), `assessment_input_digest` (what that generation was minted for), `verdict_inventory_version`
and `verdict_evidence_id` (the third stamp and the SBOM it names), `verdict_reason_code` (O8) and
`detection_origin` (which engine first named the occurrence: `discovery`, `scanner/<name>`, `psirt`).

**The three settings** (O13, answered as proposed):

| Setting | Default | What happens at the bound |
| --- | --- | --- |
| `THEMIS_KNOWLEDGE_ASSESSMENT_LOCK_TIMEOUT` | 2s | the assessment is discarded: nothing written, the caller recomputes |
| `THEMIS_KNOWLEDGE_ASSESSMENT_MAX_DISCARDS` | 3 | the occurrence is left stale for the re-judge sweep |
| `THEMIS_KNOWLEDGE_INPUT_LOCK_TIMEOUT` | 5s | the writer tries again, three times in all, then fails with nothing written |

A value that is set and not usable (not a duration of 1ms or more, not a count of 1 or more) stops
the node at startup. Zero would mean "wait forever" and is refused.

### 10.2 The life of one assessment

1. The caller reads the card (and so its version) and the release's inventory stamp, and judges
   outside any transaction. Every path that records a verdict judges through one function, which
   also sets the reason code.
2. The store opens a transaction with the bounded wait and takes the occurrence row `FOR UPDATE`.
3. It takes the card, the release's inventory row and the fence row, in that order, `FOR SHARE`.
   They stay held until the transaction ends.
4. It compares what it holds with what the caller read. The fence is compared first: a binary
   that is not on the estate's generation is refused (`ErrAssessmentFenced`) and does not
   recompute. A card or an inventory that moved is a discard (`ErrAssessmentStale`).
5. It computes the digest of the inputs it holds. Same digest and same open-or-cleared state as
   recorded: no new generation. Anything else mints one.
6. Same state, all three stamps current, same reason, same code, same component detail: **nothing
   is written at all.** Otherwise the row is written, and a note is queued only for a real change
   (open to cleared or back, a new reason text, a newly published fix).
7. Commit. A wait that ran out anywhere is a discard (`ErrAssessmentBusy`) with nothing written.

An input writer (a card fold, a new SBOM for a release, a startup, a lowering) takes only its own
row, `FOR UPDATE`, in a transaction of its own, and writes content and stamp together.

### 10.3 Readings made while building

1. **The digest is over what the verdict was computed from and what the row will hold:** the card
   version held, the binary's judging generation, the SBOM of the inventory stamp held, the purl
   and the stored name, version, ecosystem and source of the component. A repeated or retried
   assessment computes the same value and mints nothing. A return to earlier inputs repeats a
   digest and still mints: the digest is for comparison, the generation is the identity.
2. **A corrected component detail resets the card stamp, the generation stamp and the digest, and
   mints nothing.** The verdict in hand was computed for the component as observed, and the row
   now holds the component as corrected. The stale stamps invite the sweep, whose re-judgement
   finds no digest and mints then.
3. **A change of the reason code alone is written and announced to nobody.** The first sweep after
   this step fills the code on every row; an event per row would storm Governance for no change a
   person can see. A change of the reason **text** still travels as `component_verdict_changed`,
   as before (EDR-VERDICT-01 D10), so the first real judgement of a row that had no reason text
   announces it once.
4. **`VerdictGeneration` is 6**, and the rule "a fix is news only if the row was judged since
   bounds are recorded" now reads `domain.BehindRecordedFrom` (5) instead of "the current
   generation". Without that, a fix arriving while the estate catches up from 5 to 6 would not be
   announced.
5. **A new occurrence takes the card `FOR UPDATE`, not shared.** Its first match advances the card
   to Correlated and so raises the card's version: that write is a card writer's, made inside the
   assessment that causes it. The row is stamped with the version it leaves behind, or every new
   row would be stale by one at its own commit. The insert is `ON CONFLICT DO NOTHING`, and no row
   inserted is a discard: another assessment recorded the occurrence first. **Accepted cost:** a
   second component of the same CVE in one correlation run takes one discard of its own making
   and one reload of the card.
6. **The inventory row is created on demand at ordinal 0** by the first assessment of a release
   nobody stamped, so there is something to hold: an SBOM that becomes its inventory waits for
   that commit. An empty fence is seeded the same way, with the binary's generation, by whichever
   comes first, a startup or an assessment. Seeding is not a transition.
7. **`AdvanceInventory` is always a transaction of its own**, also when a unit of work rides the
   context, and takes no lock at all when the SBOM is already the one on record (the usual
   re-correlation). So the stamp can commit and the unit of work around it can still roll back.
   That converges: the redelivered event finds the stamp current and judges against it.
8. **The inbox unit of work folds cards and records verdicts in one transaction**, so left alone
   it would hold a card while asking for an occurrence, the reverse of an assessment's order. It
   now takes its release's occurrences first, in a fixed order. It runs under the input writer's
   bound, and a wait that runs out fails the whole unit of work (`ErrInputBusy`): the claim rolls
   back with it and the bus redelivers.
9. **No cycle can form with that unit of work holding shared locks.** PostgreSQL does not queue a
   share locker behind a waiting exclusive locker on a row, so "A holds shared, a writer waits, B
   asks shared" lets B in. Checked in the PostgreSQL the tests run on, and the reason the lock
   order above is enough.
10. **A writer that first makes sure its row exists can already wait there.** `INSERT ... ON
    CONFLICT DO NOTHING` waits for a transaction that has **updated** the row (not for one that
    only locked it). Found by the test of two writers bringing the same SBOM. The wait is for the
    same holder, under the same bound, and the writer then reads the committed row, so the outcome
    is the one the contract states.
11. **A fenced-out process starts and serves reads.** It does not start the re-verdict loop, the
    re-discovery loop or the bus reader, so uploads wait on the bus until a process that assesses
    reads them. The feed loops still run: they write cards, which no fence forbids. A fence that
    cannot be read or advanced at startup stops the node. The decision is taken once: after an
    unpin, the node that should assess is restarted.
12. **S6 is proved in two places:** the fence service refuses and reports that the process does
    not assess, and the store refuses any assessment that reaches it anyway. The gating of the
    loops in `cmd/knowledge` is an `if` on that answer.
13. **Fence API.** `GET /verdict-fence` needs a key that may read. The two changes need an admin
    key. The actor is the key (`key:<id>`, or `dev:unauthenticated` with auth off), never a field
    of the body. The dashboard forwards with its own key, so its gate refuses the two changes to
    an operator who is not an admin, as it does for the alias list. 400 for a request that names no reason or no usable generation, 409 for a fence
    that is not where the operator saw it, for a raise, and for clearing a pin that is not there,
    503 on a node without the fence.
14. **"Surfaced with the stamp it could not advance"** (4.7b) is the error itself: `ErrInputBusy`
    names the row, the stamp and the attempts. It reaches the log of the loop that wrote, the
    feed-health row where that loop has one, a redelivery for a unit of work, and a refused start
    for the fence. There is no new health surface (`KN-ASSESS-HEALTH-1`).
15. **A deadlock (40P01) or a serialization failure (40001) is named `ErrProtocolDefect`** and is
    never read as a discard. Neither can be provoked while the protocol holds, so the naming is
    tested on a constructed error.
16. **The seam the regression uses is in the store and off in production:** nine named points of
    the protocol call an observer when one is set. The test pauses the real code path there and
    reads the lock catalog. The setters for it compile into the integration test binary only.
17. **S9 as built:** 9-i reads the isolation level and the bound from inside a live assessment
    transaction, both as a transaction of its own and inside the unit of work. 9-ii does the same
    inside the card writer, the inventory writer, the startup act and the lowering. Both run with
    the bounds a node ships with and assert `2s` and `5s` exactly.
18. **After the upgrade every occurrence is re-judged once.** The generation moved from 5 to 6,
    and migration 18 starts every correlated release at inventory ordinal 1 while its rows say 0.
    The sweep works through them in batches. That pass fills the reason code, the stamps, the
    digest and generation 1 of each row. It announces only what really changed.
19. **The fence holds out only builds that know it.** A build from before this step does not
    read the row. Where it applies its migrations at startup it also refuses to start on a
    database at a migration version it does not know. Going back that far is a restore. From this step on a rollback is the lowering of
    D9 (INSTALLATION.md, "Going back to an older Knowledge build").
20. **O12 as answered:** a change binds from its own commit onward. What an assessment committed
    while an input advance, a fence advance or a rollback was waiting behind it stands (cases 2a,
    4b, 5a, 6e-i). The repair after a rollback is the re-judge sweep at the pinned generation.

### 10.4 Not done, on purpose

1. **Candidate to card to engine** (tasks 4.2 to 4.4) is part 2.
2. **The state-entry row and the `knowledge.psirt_associated` note** of the write set (4.5) join
   the same transaction at I8 (task 8.5). Four of the six are written here.
3. **No third verdict state.** "Cannot tell" is read from the reason code
   (`VerdictReasonCode.Status`), on a row that stays open. A stored third state would change what
   Governance mirrors (`PSIRT-VERDICT-STATE-1`).
4. **No page for the fence.** It is read and changed on the API (`KN-FENCE-GUI-1`).
5. **No count of discards on a metric or a health row.** The sweep logs them
   (`KN-ASSESS-HEALTH-1`).

### 10.5 What the tests prove

The regression is `internal/knowledge/adapters/store/assessment_regression_integration_test.go`
on the harness in `assessment_harness_integration_test.go`. Two processes, each a Store over its
own connections, run the real code paths against the embedded PostgreSQL. In every ordered case
the test holds one transaction at a named point and proves from the catalog, before it lets go,
that the other one waits for it on the intended row: the holder has a transaction id,
`pg_blocking_pids` of the waiter is exactly the holder, the waiter's one ungranted lock is on the
holder's transaction id, the waiter holds the tuple lock of the target row, and the statement it
is stopped in is the scenario's own. No case concludes anything from elapsed time.

| Scenario | Cases | Test |
| --- | --- | --- |
| S1 | 1 | `TestAssessment_S1_StaleAssessmentIsDiscarded` |
| S2 | 2a, 2b (card and inventory each) | `TestAssessment_S2a_AssessmentFirstThenWriter`, `TestAssessment_S2b_WriterFirstThenAssessment` |
| S3 | 3 (inventory at two points, card) | `TestAssessment_S3_ContentAndStampCommitTogether` |
| S4 | 4a, 4b (the real sweep, the real engine) | `TestAssessment_S4a_SweepBehindACardWriter`, `TestAssessment_S4b_SweepAheadOfACardWriter` |
| S5 | 5a, 5b | `TestAssessment_S5a_AssessmentFirstThenAdvance`, `TestAssessment_S5b_AdvanceFirstThenAssessment` |
| S6 | 6 | `TestAssessment_S6_OlderBinaryStartsAndDoesNotAssess` |
| S6b | 6b-i, 6b-ii | `TestAssessment_S6b_ConcurrentStartups` |
| S6c | 6c-i, 6c-ii, 6c-iii | `TestAssessment_S6c_ConcurrentSeeds` |
| S6d | 6d-i, 6d-ii, 6d-iii | `TestAssessment_S6d_PinnedFence` |
| S6e | 6e-i, 6e-ii | `TestAssessment_S6e_i_AssessmentFirstThenLowering`, `TestAssessment_S6e_ii_LoweringFirstThenAssessment` |
| S6f | 6f-i, 6f-ii | `TestAssessment_S6f_RefusedFenceChanges` |
| S8 | 8 (bounds 1, 2 and 4 from the parameter) | `TestAssessment_S8_DiscardsAreBounded` |
| S9 | 9-i, 9-ii | `TestAssessment_S9_i_AssessmentTransaction`, `TestAssessment_S9_ii_InputWriterTransactions` |

**P7 in every case that discards or refuses:** the occurrence is the same row version as before
(`xmin` and `ctid` unchanged, so nothing at all was written) and no verdict note was added.

Beside the regression, on the same database (`assessment_store_integration_test.go`): a wait that
runs out discards and writes nothing; each of the four input writers gives up after its three
attempts with nothing written, names what it could not advance, and succeeds once the row is free;
a writer stops when its context ends; the unit of work rolls its claim back on a lock timeout and
applies on redelivery; two first recordings of one occurrence leave one row and one
`component_matched`; what an assessment stamps and when it mints (including the A to B to A
return and the corrected detail); the inventory ledger; the fence row from empty to unpinned with
its audit; and migration 18 down and up, with the seeding of the ledger. Without a database: the
domain rules and the app's recompute loops at 100%, the fence API, and the naming of a protocol
defect. Coverage: domain and app 100%, the store 86.7%, the HTTP adapter 97.7%.

### 10.6 VM check — passed 2026-12-04

The merged code, Knowledge restarted. One block, with the counts before and after.

| What was checked | Before the start | After the first sweeps |
| --- | --- | --- |
| Knowledge migration | — | 18, not dirty |
| The fence (`GET /verdict-fence`) | no row | generation 6, the binary's own generation 6, not pinned, seeded at the start, `startup: assess`, `assesses: true`, an empty audit list |
| Occurrence rows | 19,303 (18,856 open, 447 cleared) | 19,318 (18,871 open, 447 cleared) |
| Rows on older judging logic | all (generation 5) | 0 |
| Rows never assessed under the contract | all | 0 |
| Rows with a reason code | 0 | all 19,318 |
| The sweep | — | batches of 200, about 1.5 seconds each, `changed: 0` in every batch; the last batch 159 rows, then an empty one. The whole estate in about 3 minutes from the start |
| Releases with an inventory stamp | — | 31, all on ordinal 1 |
| `knowledge.component_verdict_changed` in the outbox | 3,203 | 3,203 |
| `knowledge.fix_published` | 1,094 | 1,094 |
| `knowledge.release_correlation_completed` | 453 | 454 |
| `knowledge.component_matched` | 304,710 | 312,280 |

The reason codes after the sweep:

| State | Reason code | Rows |
| --- | --- | --- |
| cleared | `vendor_fix_present` | 447 |
| open | `below_vendor_fix` | 17,347 |
| open | `in_range` | 1,264 |
| open | `source_matched` | 259 |
| open | `out_of_range` | 1 |

What this says:

1. **Every occurrence was re-judged once and nothing was announced for it** (reading 18): no
   new `component_verdict_changed`, no new `fix_published`, and no batch changed a state. The
   codes, the stamps, the digest and the first assessment generation were filled silently.
2. **The fence was seeded, not advanced**: there was no row, the start wrote generation 6, and
   the audit list is empty because seeding is not a transition (reading 6).
3. **No "cannot tell" row exists yet.** Every row comes from a feed or a scanner that matched
   the version, so the weakest code is `source_matched`. "Cannot tell" appears with part 2,
   where a tie on a name or a package identity is judged.
4. **One open row says `out_of_range`.** Its state is open because the vendor-fix verdict left
   it open, and the code says what the range says (section 10.4, item 3,
   `PSIRT-VERDICT-STATE-1`). In Governance the version-range rule proposes `not_affected` for
   it; nothing is cleared by the code.
5. **15 new rows and one more completed correlation** are one release correlated again between
   the two counts. Its inventory stamp stayed on ordinal 1: the SBOM was the one on record
   (reading 7).
6. **`component_matched` grew by 7,570, and this step's sweep is not the writer.** The sweep
   queues `component_verdict_changed` or nothing. 15 of the 7,570 are the new rows. The rest
   is read as re-announcements of recorded matches, which the re-classification sweep and a
   fold that changes a card's carriers have always written (EDR-CORRELATION-01 D4,
   `KN-CLAIM-1`), and which run after every start. **This is a reading, not a measurement:**
   the block did not split the count by writer. Governance takes a re-announcement as a no-op.
7. **Not seen in this block:** the start-up log line of the fence. The API answer above states
   the same decision.

## 11. Step I4 (part 2) as built (2026-12-04)

Built on the owner's go of 2026-12-04 for I4 to I7. The step adds one table, ten columns, one
API route and one setting, so what it adds was shown to the owner the same day (CLAUDE.md "must
ask"). Knowledge and the GUI only; Governance is not changed.
**No reading here changes section 4.** Where one looks wrong, it is the code that changes.

What it fixes: since step I3 a match is stored with its strength, and nothing followed. A match
on the same package said "may be present" for ever, because no card existed for the engine to
judge. From this step the card is fetched and the engine answers.

### 11.1 What exists

| Part | Where |
| --- | --- |
| Migration 000019: the table `psirt_card_gathers` (one row per CVE: what the sources were asked, how often, what came of it, when they are asked again) and ten columns on `psirt_associations` (a person's request to check, the engine's answer with its reason code and the three stamps it was computed from, the reason to wait, when a pass last looked) | `internal/knowledge/adapters/store/migrations/000019_psirt_judgement.{up,down}.sql` |
| The rules with no I/O: which rung fetches by itself (`RungGathers`), when the engine is asked (`Association.Judgeable`), what a page states (`Association.Answer`), which answer is recorded as an occurrence (`AssociationJudgement.OpensOccurrence`), the record of a fetch and its waits (`CardGather`) | `internal/knowledge/domain/psirt_judgement.go`, `psirt_association.go` |
| The pass: find the card or fetch it through the existing on-demand gather, read the release's inventory, let the engine judge, record | `internal/knowledge/app/psirt_judge.go` (`CandidateJudgeService`) |
| The store side: the matches a pass is given, the fetch record, the answer, a person's request | `internal/knowledge/adapters/store/psirt_judgement.go` |
| `POST /psirt/checks` (**admin only**): a person asks the engine to look at a name-only match. The actor is taken from the key | `api/knowledge.openapi.yaml`, `internal/knowledge/adapters/http/psirt_check.go` |
| A match on `GET /psirt/alerts` states `version_status` (`affected`, `not_affected`, `cannot_tell`, `unknown`), and where there is one `reason_code`, `pending`, `checked_at`, `check_requested` | `internal/knowledge/app/psirt.go`, `adapters/http/psirt.go` |
| The loop: the judging runs after every matching pass, and the loop is woken by a new SBOM and by an alias statement | `cmd/knowledge/main.go` (`psirtMatchLoop`, `psirtJudgePass`), `adapters/store/inbox.go` (`WithAfterCommit`), `app/psirt_candidates.go` (`Nudge`) |
| The setting `THEMIS_PSIRT_GATHER_LIMIT` (default 20; `0` or `off` = no automatic fetch) | `cmd/knowledge/main.go`, `deploy/node.env.example` |
| The dashboard lets only an admin session send the check | `internal/dashboard/proxy/gate.go` |
| GUI: the answer beside the strength label ("Affected", "Not affected", "Cannot tell"), what a match waits for, and a "Check" button on a name-only match for an admin | `web/dashboard/src/components/psirt-matches.tsx` |

### 11.2 The life of one match after it is stored

1. **Is the engine asked?** A match in force on strength 2 (same package) or 3 (a name a person
   confirmed): yes, by itself. Strength 4 (name only): only after an admin's "Check". Strength 1
   is the engine's own match and is judged where every match is; the page reads its reason code
   from the occurrence row. A retired match is never asked about.
2. **Is there a card?** If yes, go on. If not, the pass may fetch it: the automatic fetch is on
   (`THEMIS_PSIRT_INGEST_ENABLED=1` and a limit above 0), the pass has not used up its limit, and
   the wait on record for this CVE has run out. A person's "Check" fetches at once, whatever the
   limit and the wait say. The fetch is the existing gather: every gather source is asked for
   this one CVE and what it returns is folded like any source Proposal.
3. **What came of the fetch is on record**, one row per CVE: `found`, `not_found` (every source
   answered and none has a usable record) or `failed` (a source could not be asked), with the
   count, the first and last attempt, who asked and when it is asked again. Not found: after 12
   hours, then doubling up to 7 days. Failed: after 15 minutes, doubling up to 12 hours. Found:
   never again.
4. **Is there an inventory?** The engine judges from the SBOM of the release's inventory stamp
   (D9), the one Knowledge correlated. No stamp, an unreadable inventory, or a component the
   stamp's SBOM does not hold: the match waits (`inventory`). A component with no package
   identity in the SBOM waits too (`identity`).
5. **The engine answers** through `assessOccurrence`, the function every verdict goes through,
   with the origin `psirt`.
6. **Affected or cannot tell:** recorded as an occurrence through the assessment contract of
   D9, with the card version and the inventory stamp it was computed from. The existing
   `knowledge.component_matched` goes out and Governance opens the Finding as for any match.
   The answer is also kept on the match.
7. **Not affected:** kept on the match, with its code, its reason and its stamps. No occurrence
   row, no event, no Finding.
8. **Asked again** when the card's version, the release's inventory ordinal or the judging
   generation is not the one the answer was computed from. A match that waits is looked at by
   every pass, after the matches no pass has looked at yet.

### 11.3 Readings made while building

1. **Where "not affected" is recorded when no Finding exists.** D5 says the result "does not
   create" a Finding and that "the occurrence is still recorded with its verdict". An occurrence
   row in `faultline_matches` cannot do both today: recording one announces
   `knowledge.component_matched`, which is what opens a Finding, and the row's state would be
   open, because "not affected by the range" is a reason code on an open row and not a state
   (`PSIRT-VERDICT-STATE-1`). So the record is the match itself: the answer, its code, its
   reason, when it was given and the three stamps are stored on the `psirt_associations` row.
   "Checked and fine" stays distinguishable from "never looked", which is what the sentence
   protects. Task 4.3 words it the same way ("the evidence and the association kept in the
   history").
2. **A Finding that already exists is not touched by this pass.** When a match that was
   answered "affected" is later answered "not affected", the pass writes the new answer on the
   match and nothing else. The occurrence row it recorded earlier is re-judged by the paths
   that re-judge every occurrence (the card fold, the re-verdict sweep), which announce a real
   change over `knowledge.component_verdict_changed`. This is the second row of D5's table.
3. **Fetching is bounded and opt-in.** A fetch is an outbound call per gather source, so the
   automatic fetch needs `THEMIS_PSIRT_INGEST_ENABLED=1`, the existing opt-in for outbound
   calls on the PSIRT path, and is bounded per pass (20). A node with no gather source wired
   fetches nothing and its matches wait (`card`).
4. **A person's "Check" is the opt-in for a name-only match (O3 as answered).** It records who
   asked and when on every name-only match in force of that CVE and that component, in every
   release and product, and judges that CVE at once. The first request is kept; asking again
   changes no record and judges again. A request is not withdrawn: the match stays one the
   engine is asked about until it is retired.
5. **A check is admin only.** Fetching a card changes what every product's page shows, so a
   product-scoped key may not start it. The same reason as for the alias list (section 9.3).
6. **A process the verdict fence holds out judges nothing.** Its loop still ties and does not
   judge, and `POST /psirt/checks` answers 409 and records no request it cannot serve.
7. **A source that has nothing is not a failure, and neither is "wait".** A CVE no source has
   yet is usually a new one. "Asked, nothing there" is stored apart from "never asked", and a
   waiting match is never shown as not affected.
8. **The judge reads the inventory Knowledge judges from, not the newest bytes.** The matching
   (I3) reads the newest SBOM from Evidence; the judge reads the SBOM of the inventory stamp.
   A match made from an SBOM whose correlation has not completed waits (`inventory`) and is
   judged by the pass after the correlation.
9. **A component with no package identity is not filed.** The engine files an occurrence under
   the component's purl and never under one it made up. Such a match stays a match and says
   why (`identity`).
10. **"Cannot tell" opens the Finding; the label on the Finding comes with I5.** The occurrence
    is recorded with its reason code (`no_range`, `no_range_for_world`, `version_unreadable`)
    and the events carry it. Governance does not store the code yet, so its pages show an
    open Finding without the words "cannot tell". The PSIRT alert shows them.
11. **A new SBOM re-opens the question (D5 item 4) by waking the loop.** The inbox calls a
    function after an envelope was applied and its transaction committed, never for a
    redelivery and never inside the transaction. The loop then runs one matching pass and one
    judging pass. A burst of uploads is a few passes: a nudge while one is pending is one pass,
    and the loop pauses 10 seconds after each.
12. **An alias statement wakes the loop too.** The statement re-ties the stored matches at once
    (I3); the matches it raised to "Confirmed name" are then judged without waiting out the
    period.
13. **`first_associated_at` is the "newly associated" date** and is not moved by an answer, a
    check or a fetch (I3, section 9.2).
14. **A pass is bounded twice:** 500 matches looked at and 20 cards fetched. What it could not
    reach is first in the next pass, because the matches are ordered by when a pass last looked.
15. **A discarded assessment** (D9: a stamp moved, or the row could not be held) is tried again
    in the same pass with the card read again, up to `THEMIS_KNOWLEDGE_ASSESSMENT_MAX_DISCARDS`,
    and then left for the next pass with no answer stored.
16. **The kept alert answer is dropped only on a change.** A judging pass drops it when a match
    states another answer or another reason to wait than before; a check always drops it.
17. **The gather shares the NVD pace with the ingest** (`KN-NVD-PACE-1`, open). 20 fetches per
    pass is small beside the ingest's own calls; the item stays as it is.
18. **The answer carries the card version the recording leaves behind.** The first occurrence
    recorded for a card advances it to Correlated, which is one card version of the recording's
    own (section 10: the occurrence row is stamped the same way). The pass reads the card again
    after such a recording and stores that version on the match. Without it every first answer
    on a freshly fetched card was stale by one the moment it was stored, and the next match of
    the same CVE was discarded once. Found by the test over PostgreSQL, not on the VM. A version
    further on than that one step is somebody else's change: the answer keeps the version it
    was computed from and the next pass asks again.
19. **The advance reaches the earlier answers of the same pass** (added 2026-12-04, with step
    I6). Reading 18 covered the answer that records the first occurrence and every answer after
    it. It did not cover a "not affected" answer given **before** it in the same pass: that
    answer opens no occurrence, so it was stamped with the version the first occurrence then
    left behind, and the next pass asked about it once more with nothing moved. The second
    answer was the same and nothing was announced, so no data was wrong; it was one wasted
    question per such match. The pass now keeps the answers of a CVE that opened no occurrence,
    and when a recording advances the card by its own one version, it stores them again with
    the new version. Only an answer stamped with exactly the version left behind is carried
    along; an answer from before somebody else's change is not, and neither is an answer of an
    earlier pass. Found by CI and not on the VM: the test over PostgreSQL built its three
    matches from a Go map, whose order is random, and failed in the one order in which the
    not-affected match came first. The test now fixes that order.

### 11.4 Not done, on purpose

1. **No label "cannot tell" in Governance** (reading 10). It comes with I5, which mirrors the
   reason code.
2. **No state-entry row and no `knowledge.psirt_associated` note** (task 4.5). They join the
   write set at I8 (task 8.5), as section 10.4 says.
3. **No way to take a check request back.** Retiring the match ends it (`PSIRT-CHECK-UNDO-1`).
4. **No page for the fetch record.** `psirt_card_gathers` is read with SQL; the alert states the
   reason a match waits (`PSIRT-GATHER-VIEW-1`).
5. **No "Check" for a whole CVE or a whole product.** One click is one CVE and one component.

### 11.5 What the tests prove

Without a database (`internal/knowledge/app/psirt_judge_test.go`, the real gather and the real
engine over fakes of the store, the sources and the inventory):

| Test | What it proves |
| --- | --- |
| `TestJudge_TheThreeAnswers` | affected and cannot tell record an occurrence with the origin `psirt`, the card version and the inventory stamp; not affected records none and is kept on the match; a second pass with nothing moved changes nothing |
| `TestJudge_NoRangeIsCannotTell` | a card with no range is "cannot tell", never "not affected" |
| `TestJudge_WaitsForTheCard` | with the automatic fetch off, or no source wired, or the wait not run out, the match waits, says for what, and no source is asked |
| `TestJudge_FetchesTheCard` | a pass fetches up to its limit; found, not found and failed are each on record with the count and the next attempt; a found card is judged in the same pass |
| `TestJudge_UnusableCVEIsAFailedFetch` | an identifier the gather refuses is a failed fetch, not a crash |
| `TestJudge_WaitsForTheInventory` | no stamp, an unreadable inventory, a component the SBOM does not hold, and a component with no purl each wait with their own reason |
| `TestJudge_DiscardedAssessments` | a discard is tried again with the card read again, the fresh answer may be one that opens nothing, and after the bound the match is left with no answer |
| `TestJudge_Failures` | a store fault, a fenced-out binary and a fold that could not be stored end the pass with the error; what was judged before it is stored and counted |
| `TestJudge_Check` | a check records the request, fetches whatever the limit and the wait say, and refuses an empty input and a match that does not exist |

`TestJudge_TheCardsOwnAdvance` proves reading 18: the stored answer carries the advanced card
version, the next match of the CVE is recorded against it without a discard, and a version
further on is not taken over.

`TestJudge_TheAdvanceReachesEarlierAnswers` proves reading 19: a not-affected answer given
before the first occurrence carries the advanced version afterwards and is otherwise unchanged;
it is left alone when the card moved by more than the recording's own step, or moved between
the two answers; and a store that cannot keep it ends the pass with the error.

`TestPSIRT_MatchesCarryTheEngineAnswer` proves what the alert states per match: one match per
answer, the engine's own code on strength 1, "waits for a person" on an unasked name match.

On the embedded PostgreSQL (`psirt_judgement_integration_test.go`): which matches a pass is
given and in which order; that an answer is asked again exactly when the generation, the card
or the inventory moved; the request kept from the first asker; the fetch record with its first
attempt kept; the strength-1 reason code read from the live occurrence and not from a retired
one; the inbox's after-commit call (once per applied envelope, not for a redelivery, not after
a rollback); migration 19 down and up with the match kept. And the whole step in one test
(`TestPSIRTJudgement_OverPostgres`, the real store, the real gather and the real engine): a
match with no card has it fetched, two affected matches are recorded with the origin `psirt`
and announced once each, the not-affected match records nothing, no match is given to a pass
again while nothing moved (with the not-affected match answered first, reading 19), and after the card moved every match is asked again and nothing is
announced for the unchanged answers.

The API (`psirt_check_test.go`): 200 with the counts, the actor from the key and never the
body, 400, 403 for a read key, 404, 409 for a held-out process and for a fence that moved, 500,
503 when not wired, and the kept alert answer dropped. The GUI: the answer badges, the waiting
notes, the tooltip that stops saying "the version was not compared" once the engine answered,
and the "Check" button with its refusal shown on the row.

Coverage: domain and app 100%, the store 86.9%, the HTTP adapter 97.9%.

### 11.6 VM check (task 4.15) — run 2026-12-04: the mechanics pass, one finding

Run by the owner on the test VM with the merged build.

| Checked | Seen |
| --- | --- |
| Migration | Knowledge at 19, not dirty |
| The loop | The log states that matches are judged after each matching pass, 20 card fetches per pass, automatic fetch on |
| The first pass | 500 matches looked at, 20 cards fetched, 79 answered, 421 waiting, none discarded, 26 seconds |
| The matches in force | strength 1: 959; strength 3: 1,223; strength 4: 4,283; strength 2: none, because the stored CVE.org records carry no package identity (`PSIRT-IDENTITY-BACKFILL-1`) |
| A confirmed name is judged by itself | the 79 answers are all on strength 3, with no request by a person |
| A name-only match waits for a person | strength 4: none asked, none answered, before the "Check" |
| A "Check" on one CVE and one component | 5 matches in 5 releases: the card fetched (1), 5 answered. The fetch record reads `found`, 1 attempt, the admin key as requester. Each of the 5 rows carries the request, the code, and the stamps: card version 2 (the card's own advance, section 11.3 reading 18), inventory version 1, generation 6 |
| The occurrence | 5 rows with the origin `psirt`, open, with the reason code |
| The events | 5 `knowledge.component_matched`, 1 `knowledge.faultline_created`, 1 `knowledge.faultline_enriched` |
| A second "Check" of the same | 0 matches judged, and the same event counts: nothing is announced twice |

**After the second pass (same day):** 41 cards fetched, all `found`; NVD answered for 41 and
Red Hat for 40. 20 of the 41 cards state a version range, 14 a fixed version, 20 a carrier
product. The answers: **71 affected** (`in_range`), **8 not affected** (`out_of_range`), and
103 cannot tell (84 `no_range`, 19 `no_range_for_world`); 823 confirmed-name matches still
wait for their card. So the engine gives the three answers on the VM. A match the engine
answered "cannot tell" or "affected" about is the engine's own match from the next matching
pass on (strength 1), which is where the first 84 are counted.

**Not seen on the VM yet:** a new SBOM matched and judged without waiting out the period (to
be looked at with the next real upload). Task 4.15 stays open for it.

**The finding: about half of the fetched cards state no version range.** The first pass
fetched 20 cards and every one of its 79 answers, and the 5 of the "Check", was "cannot tell"
with the code `no_range`. The engine said what the card allows. The fetch asks the two gather
sources, NVD and Red Hat: for a CVE of the last weeks NVD often has no analysed version range
yet, and Red Hat states a fixed build only once there is one. Two sources that could state a
range are not asked: the CVE.org record Themis already stores for that CVE (its `affected`
versions), and OSV by CVE id. What follows from it: every "cannot tell" opens a Finding (D5),
which a person must judge by hand. Tracked as `PSIRT-GATHER-RANGE-1`. **The owner first chose
to pause the automatic fetch on the VM and, the same day, chose to let it run**
(`THEMIS_PSIRT_GATHER_LIMIT` is not set to 0): the waiting matches are fetched and judged, and
those whose card states no range read "cannot tell" until a source that states a range is
asked.

**Measured 2026-12-04, read-only, on the same VM** (the first step `PSIRT-GATHER-RANGE-1` asks
for). A script listed the fetched cards that state no range and asked CVE.org and OSV about
each CVE; it wrote nothing.

| Measured | Count |
| --- | --- |
| Cards fetched and found | 174 |
| Of those, cards that state a version range | 121 |
| Cards that state no range | 53 |
| Of the 53, CVE.org states a range | 52 |
| Of the 53, CVE.org states single versions and no range | 1 |
| Of the 53, OSV states a range | 6, and CVE.org states a range for every one of the 6 |
| Of the 53, OSV does not know the CVE | 47 |

So CVE.org alone fills the gap on this estate, and OSV adds nothing to it. **The owner's
choice (2026-12-04): CVE.org only, as a gap filler.** The card fetch also reads the CVE.org
record of the CVE and takes its range only when NVD and Red Hat state none; it never overrides
them. It is built as its own change with its own VM check, before step I7. What was built, and
the second measurement that came before it, are in **section 16**.

## 12. Step I5 (part 1) as built (2026-12-04)

Built on the owner's go of 2026-12-04 for I4 to I7. The step adds a domain model, six tables,
one column and API routes in two nodes, so what it adds was shown to the owner the same day
(CLAUDE.md "must ask"). Governance holds the case; Knowledge gains one read; the GUI is not
changed.
**No reading here changes section 4.** Where one looks wrong, it is the code that changes.

The step is in two parts. **Part 1 (this section)** is the case a person opens, works and
closes. **Part 2** is the rule that opens a case by itself (D13) and the keeping of an open
case's exposures up to date without a person asking. Nothing in part 1 opens a case by itself.

### 12.1 What exists

| Part | Where |
| --- | --- |
| The model with no I/O: the case of one issue, its workstreams, its release exposures, the account of a workstream at a close, the history, the closing guard, the triage state | `internal/governance/domain/psirt_case.go` |
| Migration 000033: the tables `psirt_cases`, `psirt_case_events`, `psirt_workstreams`, `psirt_exposures`, `psirt_workstream_dispositions`, `psirt_triage_states`; the column `finding_components.verdict_reason_code`; an index on `findings (cve)` | `internal/governance/adapters/store/migrations/000033_psirt_cases.{up,down}.sql` |
| The store: a case is saved whole in one transaction under its version; nothing is deleted | `internal/governance/adapters/store/psirt_case.go` |
| The service: read what the issue is tied to, open, change, refresh, close under the guard, reopen, correct an account, triage | `internal/governance/app/psirt_case.go` (`CaseService`) |
| The routes under `/psirt/cases` and `/psirt/triage` (table below) | `api/governance.openapi.yaml`, `internal/governance/adapters/http/psirt_case.go` |
| Knowledge: `GET /psirt/associations?cve=`, the stored ties in force of one CVE, each with its release, product, component, strength and the engine's answer | `api/knowledge.openapi.yaml`, `internal/knowledge/app/psirt.go` (`Ties`), `adapters/http/psirt.go` |
| Governance's client of that read | `internal/governance/adapters/knowledge/psirt.go` |
| The engine's reason code kept beside the verdict Governance mirrors, and a component on a Finding stating `verdict_reason_code` and `version_status` | `internal/governance/domain/component.go`, `adapters/inbound/consumer.go`, `adapters/store/store.go`, `adapters/http/handler.go` |
| The dashboard lets only an admin session send a case or triage write | `internal/dashboard/proxy/gate.go` |

The routes. Every write is **admin only** and takes the actor from the key.

| Route | What it does |
| --- | --- |
| `GET /psirt/cases` (`state`, `cve`) | The cases, open ones first, each with its counts |
| `POST /psirt/cases` | A person opens the case of a CVE. 409 with the existing case's id when the CVE has one |
| `GET /psirt/cases/{id}` | One case whole: opening, workstreams, exposures, accounts, history |
| `POST /psirt/cases/{id}/owner` | Name or change the case owner |
| `POST /psirt/cases/{id}/state` | Move between the four open states |
| `POST /psirt/cases/{id}/refresh` | Read the sources again and bring the exposures in line |
| `POST /psirt/cases/{id}/workstreams/{product}` | Owner, state, linked ticket of one product's workstream |
| `POST /psirt/cases/{id}/close` | Close under the guard. 409 with everything that stands in the way |
| `POST /psirt/cases/{id}/reopen` | Reopen a closed case, with the reason |
| `POST /psirt/cases/{id}/workstreams/{product}/disposition` | A new version of a workstream's account on a closed case |
| `GET /psirt/triage` (`cves`) | The triage state in force per CVE |
| `PUT /psirt/triage/{cve}` | A person sets the triage state of a CVE |

### 12.2 The life of one case

1. **A person opens it** with a CVE id, and may name the owner. Governance reads what the CVE
   is tied to at that moment (step 2) and stores the case in the state `intake`, with who
   opened it, when, and whether it was opened on a match, on candidates only, or on nothing.
   A CVE tied to nothing needs a note saying what prompted the case. A CVE that already has a
   case answers 409 with that case's id and state.
2. **What the CVE is tied to** comes from two places. Governance's own Findings of that CVE are
   the engine's matches: each live component of each Finding is an exposure with the evidence
   `match`, linked to that Finding. Knowledge's ties add the candidates (`identity`, `alias`,
   `name`), which have no Finding. Where both name the same component of the same release, the
   Finding is the exposure.
3. **A workstream per product.** Every product that has an exposure gets one workstream, in the
   state `open`, with no owner yet. The product of a release is Registry's word; where Registry
   cannot say, the product the tie was stored with.
4. **People work it.** The case moves between `intake`, `investigation`, `assessment` and
   `remediation_coordination` in any order. A workstream gets its owner, moves between `open`,
   `assessed`, `remediation_linked` and `done` in any order, and has one linked ticket.
   `remediation_linked` is refused while no ticket is linked.
5. **A refresh** reads step 2 again. A new product gets a workstream, a new component an
   exposure, an exposure that is no longer tied is ended with its time, and one that is tied
   again is in force again. A Finding linked once stays linked.
6. **A close** refreshes first, then asks every linked Finding for its Position, then the guard
   answers. It refuses, with all of it at once, while: the case has no owner; a linked Finding
   has no decision; a product has a Finding decided `affected` and no ticket linked; a
   workstream is neither `done` nor accounted for in the request. An open ticket does not
   block. A close carries a reason from the closed set and its evidence in words; `duplicate`
   names the case that stays, which must exist.
7. **A workstream that is not done is accounted for.** The close request carries, per such
   product, why it is not done, what that rests on (references) and where it was learned. It
   is stored as version 1 of that workstream's account with the workstream's state at the
   close. "Done" and "stopped, for this reason" stay apart.
8. **A closed case keeps everything.** It can be reopened with a reason: it returns to
   `investigation`, the accounts in force are marked superseded, the closure stays in the
   history, the workstreams are where they were, and the exposures are refreshed.
9. **An account can be corrected on a closed case**: a new version is added and the one before
   it is marked superseded and stays readable.
10. **Every change is one line of history** with its number, time, actor, kind, product, from,
    to and note.

### 12.3 Readings made while building

1. **The issue is a CVE until I9.** The case stores an issue kind and key (`cve`, the id), so
   that an issue without a CVE (D11, I9) is a new kind and not a new table.
2. **One issue, one case, closed ones included.** D13 says an issue has one open case; D7 says
   one per issue. The table allows one row per issue. Opening on a CVE whose case is closed
   answers 409 and names it: the person reopens it, so the history stays in one place. Two
   cases for one issue can come only from a merge of issues, which is I9.
3. **The engine's matches are read from Governance, not from Knowledge.** D7 says the case
   links the Finding, and a Finding is Governance's record. Reading Findings by CVE needs no
   call to another node, so a case can be opened, refreshed and closed on its matches while
   Knowledge is down.
4. **Knowledge down is stated, never guessed.** The answer of open, refresh, close and reopen
   carries `sources`: whether the candidates could be read, and the error if not. In that case
   the matches are still brought in line, and an exposure with no Finding is left as it is:
   "could not read" is never "no longer tied".
5. **A Finding nobody can place on a product is reported, not dropped silently.** With Registry
   unreachable and no tie naming the product, the Finding's id is listed under
   `sources.unplaced_findings` and the case holds no exposure for it. The next refresh places
   it.
6. **Optional means "not yet", never "no longer" (D7).** An exposure keeps the Finding it was
   linked to. A later "not affected" from the engine changes the exposure's version status and
   nothing else: not the Finding, not the workstream, not the case.
7. **The version status of an exposure.** For a match it is read from the reason code beside
   the verdict Governance mirrors: `affected`, `not_affected`, `cannot_tell`. Where the Finding
   has no code yet (reading 8), Knowledge's answer for the same component is used, and where
   there is none the status is `unknown`, or `not_affected` for a component the engine cleared.
   A status is never guessed from a missing code, the same rule as in Knowledge.
8. **The reason code is mirrored from now on, not backwards.** `component_matched` and
   `component_verdict_changed` already carried the code (I4). Governance now stores it:
   a stated code replaces the stored one, the same verdict with no code keeps it, another
   verdict with no code blanks it. Knowledge did not announce the one-time re-judge of step I4
   (section 10), so the Findings that existed before this step have no code until their verdict
   next changes (`PSIRT-CODE-MIRROR-BACKFILL-1`). This is also what closes reading 10 of
   section 11.3: a component of a Finding now states `cannot_tell` on the API. The pages show
   it with I6.
9. **Every write is admin only.** A case spans products, and a product-scoped key is confined
   to one product. The node enforces it for a key; the dashboard gate enforces it for a GUI
   session, because the node sees the dashboard's key and not the person's.
10. **The closing guard and "the case owner closes it" (D14).** Themis cannot yet tell that the
    key in use belongs to the named owner: a GUI session's writes arrive under the dashboard's
    key (`PSIRT-BULLETIN-ACTOR-1`). So the guard refuses a close while the case has **no**
    owner, and the record states who closed it. Comparing the two is left to that item.
11. **A refused close still stores what it read.** The refresh before the guard is true whether
    or not the close goes through, so it is saved with the refusal.
12. **The account of a workstream has four of D14's five fields.** Reason, references, where it
    was learned, and who and when are stored. `disposition_code` is gate F2 and comes with I9;
    until then the reason is words and nothing counts or filters on it.
13. **A workstream state may go back**, and so may a case state between its four open ones.
    They are progress (D7), and progress is corrected by moving it.
14. **One ticket per workstream.** A workstream links one ticket key or URL as text. Themis
    does not read the ticket's state (D14: open tickets do not block).
15. **Triage is its own record per CVE.** It is append-only, the newest row is in force, and a
    CVE nobody touched reads `awaiting_triage`. It changes no case and no decision, and a CVE
    needs no case to have one.
16. **A case is saved under a version.** Two people changing one case at the same moment: the
    second write is refused with 409 and nothing of it is stored. The history lines keep their
    numbers.
17. **A rule opening is in the model and has no caller.** The model already refuses a rule
    opening that is not on an engine match or that does not record its rule and trigger (D13).
    The rule itself is part 2.

### 12.4 Not done, on purpose

1. **No automatic opening** (D13's rule). Part 2.
2. **No refresh without a person.** An open case's exposures move on a refresh, a close or a
   reopen. Keeping them in line on the release-evaluation path and on a period is part 2, and
   so is the reading for "a new exposure reopens a closed case".
3. **No page.** The case pages come with the Overview (I6). Until then the case is API only.
4. **No events.** The Case-lifecycle family of D9 joins the bus at I8.
5. **No report evidence** (`report`, D15) and no issue without a CVE. I9.
6. **No backfill of the reason code** on Findings that existed before (reading 8).
7. **No check that the closer is the owner** (reading 10).
8. **A case read is not confined to a product.** Any read key reads a case whole, as it reads
   any Governance record today (`PSIRT-CASE-READ-SCOPE-1`).

### 12.5 What the tests prove

Without a database, the model (`domain/psirt_case_test.go`): the vocabulary; the opening and
its refusals; that a refresh adds, ends and brings back without deleting, and leaves a
candidate alone when Knowledge could not be read; that a linked Finding stays linked; the
workstream changes and the ticket rule; each refusal of the guard and all of them at once; the
requests the guard does not judge; close, reopen, close again with the accounts superseded in
order; the triage state.

The service (`app/psirt_case_test.go`, fakes of the store, the Findings, Knowledge and
Registry): open with its refusals and failures; the read with Knowledge not wired and with
Knowledge failing; a release placed by Registry, by the tie, and not at all; a Finding winning
over a tie for the same component, and the tie's answer filling a missing code; the changes;
the refresh; the close under the guard with the refresh stored on a refusal; the reopen with a
failing read; the duplicate that names a case that does not exist; triage.

The API (`adapters/http/psirt_case_test.go`): a whole life over HTTP, 403 on every write for a
key that is not admin, 400, 404, 409 for an existing case, for a refused
close with its lists, and for a closed case, 503 when not wired, the actor from the key.
The Knowledge read (`TestPSIRT_TiesOfOneCVE`, `TestGetPSIRTAssociations`) and Governance's
client of it (`TestPSIRTTies`, `TestPSIRTTies_Errors`). The dashboard gate: a product operator
reads the cases and cannot open, close or triage.

On the embedded PostgreSQL (`psirt_case_integration_test.go`): a case saved and read back
whole; the version refusing a stale write; a second case for one CVE refused; close, reopen
and a corrected account kept with their versions; the list with its filters and order; the
Findings of a CVE; the newest triage row in force; the reason code mirror with its three
rules; migration 33 down and up.

Coverage: domain and app 100%, the Governance HTTP adapter 98.8%, the store 83.2%.

### 12.6 VM check (task 5.8, the part-1 half) — passed 2026-12-04, one part not shown

The owner ran one block on the VM after the merge. All over the API, with the admin key.

| What was checked | What was seen |
| --- | --- |
| Governance migration | version 33, not dirty |
| A case opened for the open CVE found in the most releases | state `intake`; one product, so one workstream; 62 exposures in force; 24 Findings linked |
| The case owner and the workstream owner | both set, each one line of history |
| A close with the reason `all_not_affected` | refused, with everything at once: 24 linked Findings have no decision, 1 workstream is not done and not accounted for; no owner missing, no product without a ticket |
| A second case, for a CVE id tied to nothing, opened with a note | opened with no workstream |
| That case closed with `no_exposure_confirmed` and its evidence | state `closed`, the reason kept; history `opened`, `owner_set`, `closed` |
| The list of cases | two lines, the open case first, each with its counts of products, exposures and Findings |

**Not shown: one case across two products.** The VM holds one product, so the case had one
workstream. A workstream per product, each with its own owner, is proven by the tests of
section 12.5 only, until an estate with two products runs this check.

**Seen and kept for the case page (I6):** the history holds one line per exposure and one per
linked Finding, so this case opened with more than 120 lines. Each line is right; a page that
lists them one by one would hide the few lines a person looks for. The case page groups them.

The first case stays open on the VM: its Findings are not decided. Part 2's check uses it.
The automatic opening with its recorded trigger is part 2's check (section 13.6).

## 13. Step I5 (part 2) as built (2026-12-04)

Built on the owner's go of 2026-12-04 for I4 to I7; what it adds (the rule, and keeping the
exposures up to date) was listed for the owner with part 1. The step adds two tables, three API
routes, one worker and one setting, all in Governance. Knowledge and the GUI are not changed.
**No reading here changes section 4.** Where one looks wrong, it is the code that changes.

### 13.1 What exists

| Part | Where |
| --- | --- |
| The model with no I/O: the rule and its versions, a case signal, what the rule reads about a Finding, "engine-confirmed", the rule's answer to one signal, a signal shown on a case, the new match a closed case is reopened on | `internal/governance/domain/psirt_case_rule.go` |
| Migration 000034: `psirt_case_rules` (the settings, one row per version) and `psirt_case_signals` (the signals with what came of each) | `internal/governance/adapters/store/migrations/000034_psirt_case_rule.{up,down}.sql` |
| The store: the setting in force and its history; a signal written in the inbox transaction, only when somebody will read it; the open signals; the read the rule judges on | `internal/governance/adapters/store/psirt_case_rule.go` |
| The service of the setting, the four acts the system does on a case (open by rule, bring in line, reopen on a new exposure, show a change on a closed case), and the worker | `internal/governance/app/psirt_case_rule.go` (`CaseRuleService`, `CaseSignalWorker`) |
| The two places a signal is written: a new match, and an enrichment that changes the known-exploited flag or the severity | `internal/governance/app/coordinator.go` (`OnComponentMatched`, `OnFaultlineEnriched`) |
| The routes (table below) | `api/governance.openapi.yaml`, `internal/governance/adapters/http/psirt_case_rule.go` |
| The setting `THEMIS_PSIRT_CASE_REFRESH_INTERVAL` | `cmd/governance/main.go`, `deploy/node.env.example` |
| The dashboard lets only an admin session change the rule | `internal/dashboard/proxy/gate.go` |

| Route | What it does |
| --- | --- |
| `GET /psirt/case-rule` | The setting in force (off when it was never set) and the last 20 settings |
| `PUT /psirt/case-rule` | A new setting: on or off, and which of the two triggers. **Admin only**, the actor from the key, an optional note. 400 for "on" with no trigger |
| `GET /psirt/case-signals` (`cve`, `limit`) | The signals, newest first, each with what came of it: `opened`, `refreshed`, `reopened`, `noted`, `none` and the reason, or still open |

The setting:

| Variable | Default | What it does |
| --- | --- | --- |
| `THEMIS_PSIRT_CASE_REFRESH_INTERVAL` | `1h` | How often every open case is read against its sources again. `0` or `off` switches the period off; the signals are still settled |

### 13.2 The life of one signal

1. **Something happens to a CVE.** Three things count: the engine records a new match
   (`match`), an enrichment changes the known-exploited flag (`known_exploited`, with the value
   before and after), or an enrichment moves the score into another severity bucket
   (`severity`, with the bucket before and after). The value before is read **before** the
   enrichment is applied, in the same inbox transaction.
2. **It is recorded only when somebody will read it:** the CVE has a case, or the rule in force
   is on. So with the rule off and no case, nothing is written, and **nothing that happened
   before the switch-on is ever looked at**. The same signal still waiting is one row, so a
   redelivered envelope or a Finding with many components leaves one. The row commits or rolls
   back with the envelope.
3. **A worker settles it**, off the inbox transaction, every 30 seconds, oldest first:

   | The CVE has | The signal is | What happens | Recorded as |
   | --- | --- | --- | --- |
   | an open case | any | The case is read against its sources again (12.2 step 5); a change is also one line of its history. Stored only when something moved | `refreshed` |
   | a closed case | a change | The change is one line of the case's history. **The case stays closed** | `noted` |
   | a case closed as a duplicate | a new match | Nothing: the case that stays is the one to work | `none` |
   | another closed case | a new match | When the sources show an engine match the case does not hold in force, the case is **reopened** with the release and component as the reason, and refreshed. Otherwise nothing | `reopened` or `none` |
   | no case | any | The rule in force judges it (step 4) | `opened` or `none` with the reason |

4. **The rule's answer.** It reads every Finding of the CVE. A Finding counts as
   **engine-confirmed** when it is not resolved or archived and has a live component that is
   open, carries the flaw (or nothing says it does not), and whose version the engine did not
   answer "cannot tell" about. For a new match only the Finding of that match is read. Then:
   - a `known_exploited` signal opens a case when that trigger is on, the flag **became** true
     and the CVE is known exploited now;
   - a `severity` signal opens one when that trigger is on, the bucket **rose into** High or
     Critical from below, and a confirmed match reads High or Critical now;
   - a `match` signal opens one when the CVE is known exploited (trigger on), or else when the
     new match reads High or Critical (trigger on).
5. **A case the rule opens** is stored like any other, in `intake` and with no owner. Its
   opening says `rule`, the version of the setting (`case-rule v3`), the trigger, the value
   (`high (score 82)` or `known exploited`), and where it was read from (the owner-set severity
   of a named Finding, its original score, or the reconciled exploit signals). The actor is
   `system:psirt-case`.
6. **A signal that cannot be settled** (Knowledge is down, the store fails) stays open and is
   tried again on every pass, logged once. After 24 hours it is closed `none` with "gave up"
   and the error, logged again.
7. **On a period** (default one hour) every open case is read against its sources again, with
   no signal: this is what brings in a candidate tie that Knowledge stored, which raises no
   Governance event.

### 13.3 Readings made while building

1. **The rule is a row, not an environment variable.** D13 calls it configuration the owner
   sets and can switch off. It is stored in Governance and changed over the API, the way the
   rebuild policy is (EDR-REBUILD-01): a change takes effect without a restart, names who made
   it, and a case can name the exact setting that opened it. Settings are appended, never
   edited.
2. **Off means never set, too.** No row reads as off. The first setting is version 1.
3. **"On" needs a trigger.** A rule that is on with both triggers off would read as working
   and open nothing, so the request is refused (and the table refuses it as well).
4. **The rule acts on what happens after the switch-on** (reading b shown to the owner).
   Switching it on opens no case for what is already matched; a person opens those. The
   alternative, a sweep at switch-on, would open a case for every High Finding of the estate at
   once, which is not what "a rule may open one" asks for.
5. **A change opens a case only when it is a rise.** Known exploited going from true to false,
   a score falling, or High becoming Critical open nothing. High to Critical is not a rise into
   the band: when the severity trigger was on, the case exists from the day the score entered
   High.
6. **A later change never closes or downgrades a case** (D13). On an open or a closed case a
   change is one history line (`signal_changed`, with before and after) and nothing else.
7. **Which severity is read.** The score the Finding's priority and deadline already read: the
   owner-set one when a person set it, else the original (EDR-SCORING-01 section 7.1). The
   bucket is the one the remediation deadline uses. Among several confirmed Findings the
   highest score is the one named, then the lowest id, so the same facts always name the same
   Finding. The opening says whether it was owner-set. **It does not name the feed that
   supplied an original score**: Governance does not hold that name
   (`PSIRT-CASE-RULE-SOURCE-1`).
8. **A person setting a higher severity raises no signal.** The signals come from the event
   path (a match, an enrichment). An owner-set severity is a write on another path and is not
   hooked yet, so the rule reads an owner-set value when something else triggers and is not
   triggered by the setting itself (`PSIRT-CASE-RULE-OWNER-SEV-1`).
9. **Known exploited is read for the CVE.** One Finding saying so says it for all: a Finding
   opened after the last enrichment has not been told yet.
10. **"Cannot tell" is not engine-confirmed.** A match whose version the engine could not
    judge opens a Finding (D5) and never a case by rule. A component with **no** recorded
    answer counts as confirmed: a gap in the record must not hide a live vulnerability.
11. **A new exposure reopens a closed case** (D14) is read as: a new engine match, on a
    release and component the closed case does not hold in force. A candidate tie reopens
    nothing, and neither does a change of a signal. The match that reopens is not required to
    be engine-confirmed in the sense of reading 10: any new match is a new exposure to look at.
12. **A case closed as a duplicate is never reopened by a match.** The match belongs to the
    case that stays; reopening the duplicate would split the work again.
13. **The rule opens a case with no owner.** Nobody was asked. The closing guard already
    refuses a case with no owner (12.2 step 6), so it cannot be closed unseen.
14. **The severity trigger has no setting for the band.** D13 says Critical or High.

### 13.4 Not done, on purpose

1. **No sweep at switch-on** (reading 4).
2. **No signal from an owner-set severity** (reading 8).
3. **No source name on an original score** (reading 7).
4. **No pruning of settled signals.** Every signal with a case or with the rule on is kept
   with its outcome (`PSIRT-CASE-SIGNAL-RETAIN-1`).
5. **No events.** A case opened or reopened by rule publishes nothing yet; the Case-lifecycle
   family of D9 joins the bus at I8 and I9.
6. **No page.** The setting and the signals are API only until I6.
7. **No report or non-CVE signal.** I9.

### 13.5 What the tests prove

Without a database, the model (`domain/psirt_case_rule_test.go`): when a rule acts; the
refused settings; "engine-confirmed" for each stage, class and answer; the rule's answer for
every kind of signal with each trigger on and off, a rise and a fall, and the Finding it names;
a signal shown on a case; the new match of a closed case.

The service and the worker (`app/psirt_case_rule_test.go`, fakes of the stores, Knowledge and
Registry): setting and reading the rule; a signal opening a case with its recorded trigger,
rule version and source; each "no" with its reason; an open case brought in line and stored
only when it moved; a closed case shown a change, reopened on a new match, left closed when it
holds the match, and left closed as a duplicate; a failure keeping the signal open, logged
once, and given up after 24 hours; the periodic refresh; the two hooks, with the value read
before the enrichment and no signal for a payload with no score.

The API (`adapters/http/psirt_case_rule_test.go`): read, set, 403 for a key that is not admin,
400 for "on" with no trigger, the actor from the key, the signals with their filter and limit,
503 when not wired. The dashboard gate: a product operator reads the rule and cannot set it.

On the embedded PostgreSQL (`psirt_case_rule_integration_test.go`): the versions and the
table's own refusal; a signal recorded only with a case or with the rule on, and not after the
rule is switched off again; one row while waiting and a new row after a settle; a second
settle changing nothing; the lists; the signal kept or dropped with the inbox transaction and
the state read inside it; the Findings the rule reads, with the owner-set score in force and
retired components left out; migration 34 down and up with the cases left alone.

Coverage: domain and app 100%, the Governance HTTP adapter 98.8%, the store 83.5%.

### 13.6 VM check (task 5.8, the part-2 half) — first look passed 2026-12-04, second look passed 2026-12-07

Run by the owner on the test VM right after the merge, with one block of commands.

| Check | Expected | Seen |
| --- | --- | --- |
| Governance migration | 34, not dirty | 34, not dirty |
| The case worker at start | one log line with its two periods | "psirt case worker enabled", poll 30s, refresh 1h |
| The rule before any setting | off, no setting kept | version 0, off, no setting kept |
| The rule switched on for "known exploited" only | version 1, on, severity off, known exploited on, set by the key that sent it | as expected |
| A rule that is on with no trigger | refused, 400 | 400 |
| The signals | a list; it may be empty right after the switch-on | empty |

**Not shown yet, because each needs time to pass:** a signal with its outcome, a case the rule
opened with its recorded trigger, and an open case refreshed without a person (the first
refresh runs one period after the start). They rest on the tests of section 13.5 until a
second, read-only look on the VM, to be recorded here. The rule stays on for "known exploited"
on the VM after this check.

**Second look, passed 2026-12-07.** Read-only, run by the owner three days after the switch-on,
with one block of SQL over Governance and one log grep.

| Check | Expected | Seen |
| --- | --- | --- |
| The rule in force | version 1, on, severity off, known exploited on | as expected, set 2026-12-04 |
| Signals with an outcome | each settled signal has one | match: 3 `opened`, 296 `refreshed`, 21,251 `none`; severity: 45 `none` |
| The reason on a `none` | says why nothing was done | "no match the engine confirmed" (a candidate tie) |
| A case the rule opened, with its recorded trigger | `opened_how` rule, the trigger, its value and where it was read from | 3 cases, state intake, trigger `known_exploited`, value "known exploited", read from "the exploit signals Knowledge reconciled for this CVE" |
| The cases a person opened | unchanged by the rule | 1 closed, 1 in intake, as left by section 12.6 |
| A refresh without a person | history lines by the system actor after the opening | `system:psirt-case`: 44 `exposure_added` (last 2026-12-07), 3 `exposure_ended`, plus the opening lines (1 `opened`, 1 `workstream_added`, 11 `finding_linked`) |
| Errors of the case worker, last 3 hours | none | none |

Readings:

1. **The severity signals all settled as `none`.** The rule's severity trigger is off on the
   VM, so this is the rule working, not a gap.
2. **Most match signals settle as `none`.** A new tie that is only a candidate never opens a
   case (D13); 21,251 of them over three days is the matching passes of I7 and the range gap
   filler, each new tie being one signal. The table grows with every pass:
   `PSIRT-CASE-SIGNAL-RETAIN-1` (BACKLOG) stays the place for its retention.
3. **Only one `opened` line falls inside the 3-day window** for three rule-opened cases: the
   window began 2026-12-04 at 21:16 local time, and the other two cases were opened before
   that, after the switch-on at 17:28. No line is missing.
4. **An exposure ending is written by the refresh too** (`exposure_ended`), so a tie the
   engine retires leaves the case by itself, with its line. The three seen came on
   2026-12-07 at 14:39, right after I7's 30-day limit retired name ties (section 17.6); that
   they are those ties is likely, not traced.

## 14. Step I6 (part 1) as built (2026-12-04)

Built on the owner's go of 2026-12-04 for I4 to I7. I6 is in two parts, shown to the owner the
same day. **Part 1 (this section)** is the pages of the PSIRT Case, so that what I5 built can
be used without `curl`. **Part 2** is the Overview as a projection (D8): the counters, the
filters, the triage state on a row and the completeness note of O9. Part 1 changes no API and
no table: every read and write it uses exists since I5.
**No reading here changes section 4.** Where one looks wrong, it is the code that changes.

### 14.1 What exists

| Part | Where |
| --- | --- |
| The reads, the one write helper that keeps a refusal's whole body, the grouping of the history, the order of the exposures | `web/dashboard/src/lib/psirt-cases.ts` |
| The page "PSIRT cases" (`#/psirt/cases`): the list with a state filter, the form that opens a case, the case rule, the signals | `web/dashboard/src/routes/psirt-cases.tsx` |
| The page of one case (`#/psirt/cases/<id>`): opening, closure, a card per workstream with its exposures, the accounts, the history, and the acts | `web/dashboard/src/routes/psirt-case.tsx` |
| The state badge | `web/dashboard/src/components/case-state.tsx` |
| The two routes, their breadcrumbs, and the entry in the left rail | `web/dashboard/src/lib/router.ts`, `src/app/app.tsx`, `src/app/rail.tsx` |
| The built bundle | `cmd/dashboard/static/next` |

What a person sees and does:

| Who | Where | What |
| --- | --- | --- |
| Everyone signed in | The list | Each case with its CVE, state, owner, how and when it was opened, its counts, and the closing reason. Open cases by default |
| Everyone | One case | What opened it (a person with the note, or the rule with its version, trigger, value and where it was read from); the closure; per product the owner, progress, ticket and exposures; the accounts of a close; the history |
| Everyone | The list page | The case rule in force with its last settings, and the last 50 signals with what came of each |
| Admin | The list page | Open a case (CVE, optional owner, what prompted it). Set the rule |
| Admin | An open case | Set the owner, move the state, refresh, change a workstream's owner, progress and ticket, close |
| Admin | A closed case | Reopen with the reason |

### 14.2 Readings made while building

1. **The case pages come before the Overview.** The Overview's rows will link to a case, so
   the page they link to is built first. It also lets I5 be used on the VM by eye.
2. **The page decides nothing and checks nothing.** Every rule is Governance's. A refusal is
   shown as it came: the 409 of a close lists, all at once, a missing owner, the Findings with
   no decision, the products with no ticket and the workstreams with no account; the 409 of an
   opening links to the case the CVE already has.
3. **Who sees the write controls.** A session with the admin scope (or, with auth off, a
   session that can write). It is a convenience only: the dashboard's gate and the node refuse
   the write of anybody else (section 12.1).
4. **The history is grouped by act.** Lines with the same time and the same actor are one
   entry. Inside it, the lines about exposures, linked Findings and added workstreams are
   counted ("62 × exposure added"), never listed one by one; every other line is shown whole,
   with the product by name. This is the answer to what the part-1 VM check saw (section
   12.6): a case that opens on sixty components is one act.
5. **An exposure row shows the engine's answer and never a Position.** The columns are the
   release, the component, how it came in (the engine's match, or which kind of candidate) and
   the engine's word about the version. The decision lives on the Finding, and the row links
   to its decision page. A candidate has no Finding and says so.
6. **Ended ties are one click away.** The table lists the exposures in force, the engine's
   matches first. A button shows the ended ones, each with when it ended.
7. **A release is shown by project and version**, read from Registry once per release. Where
   Registry cannot say, the release id is shown.
8. **The close form asks for an account only where one is needed:** per workstream that is
   not done. A workstream left without an account is sent without one, so that Governance's
   refusal names it; the page does not pre-empt the guard.
9. **What a refresh could not read is said on the page** (Knowledge not answering, Findings on
   a release whose product nobody can name), in Governance's own words.
10. **The rule card states the rule's limits** next to the switch: it acts only on what
    happens after the switch-on and never closes a case.

### 14.3 Not done, on purpose

1. **No Overview change.** Counters, filters, the triage state and the completeness note are
   part 2.
2. **No Position on an exposure row** (reading 5). The row links to the Finding. Whether a
   decided / undecided mark belongs on the row is looked at with part 2, which adds the read
   that would supply it.
3. **No form to correct an account on a closed case**, and no field for who supplied an
   account's reason. Both exist in the API (`PSIRT-CASE-GUI-ACCOUNT-1`).
4. **No filter of the signals by CVE** on the page; the API has it.
5. **No product-confined view** (`PSIRT-CASE-READ-SCOPE-1` stands).

### 14.4 What the tests prove

`web/dashboard/src/routes/psirt-cases.test.tsx`: the list with its default and each filter;
no case, an older node, a node that does not answer; opening a case and the link to an
existing one; the rule read by a reader and set by an admin, with a refusal shown; the
signals with each outcome; the history grouping and the exposure order as pure functions; one
case whole for a reader with no write control; a case opened by rule and a closed case with
its accounts; each admin act with the exact body sent; what a refresh could not read; a
refused close with its four lists, then a close as a duplicate with an account; a refusal
that is not the guard's; a reopen. The routes and breadcrumbs are in `small.test.ts` and
`app.test.tsx`. `npm run check` is green: the two new pages are at 100% and 98% of lines.

The pages were also opened in a browser against the built bundle with made-up data (list,
one case with 62 exposures in its history, a refused close): no console error.

### 14.5 Look on the VM (task 6.6, the part-1 half) — passed 2026-12-08

Looked at by eye by the owner on the test VM, in the React GUI, after the second look of I5
(section 13.6). Every step below was reported as working.

| Step | Expected |
| --- | --- |
| The list with the state filter on "all" | the two cases a person opened (section 12.6) and the three the rule opened (section 13.6) |
| A case the rule opened | the top says it was opened by the rule, with the trigger "known exploited" and where it was read from |
| The same case | its product, the table of exposures, and a history where the exposure lines are counted, not listed one by one (section 14.2, reading 4) |
| Close, with nothing filled in | refused on the page with Governance's lists of what is missing; nothing is closed |

## 15. Step I6 (part 2) as built (2026-12-04)

Built on the owner's go of 2026-12-04 for I4 to I7, after what the step adds was shown the same
day. This is the Overview of D8: the PSIRT card on the Overview page becomes a projection of
stored rows from two nodes. It adds two read surfaces and no table.
**No reading here changes section 4.** Where one looks wrong, it is the code that changes.

### 15.1 What exists

| Part | Where |
| --- | --- |
| Knowledge: the window of a listing (`published`, `updated`, `associated`), the lines of named CVEs, the "waits for its second source" flag of a record, and which carded CVEs are known exploited | `internal/knowledge/app/psirt_index.go`, `internal/knowledge/adapters/store/psirt_index.go` |
| Knowledge: `AlertsIn` (the alert for any window, and for the unscored or incomplete rows), and the CVEs first tied to the estate in a window | `internal/knowledge/app/psirt.go`, `internal/knowledge/adapters/store/psirt_candidates.go` |
| Knowledge API: `GET /psirt/alerts` gains `window`, the value `unscored` of `min_severity`, and per alert `known_exploited` and `incomplete` | `api/knowledge.openapi.yaml`, `internal/knowledge/adapters/http/psirt.go` |
| Governance: `Overview`, the read of what Governance holds about the CVEs asked | `internal/governance/app/psirt_overview.go` |
| Governance: the three stored reads behind it (the case per CVE, the Findings with the stance of the Position, the case counters) | `internal/governance/adapters/store/psirt_case.go` |
| Governance API: `GET /psirt/overview?cves=` | `api/governance.openapi.yaml`, `internal/governance/adapters/http/psirt_case.go` |
| GUI: the counters, the completeness note, the triage cell, the case cell, and the two filter families as pure functions | `web/dashboard/src/components/psirt-overview.tsx` |
| GUI: the card itself, with the filters and the new column | `web/dashboard/src/components/psirt-card.tsx` |
| GUI: the two reads | `web/dashboard/src/lib/queries.ts` (`usePSIRTAlerts`), `web/dashboard/src/lib/psirt-cases.ts` (`usePSIRTOverview`) |

What a person sees on the card:

| What | How it reads |
| --- | --- |
| Counters | Candidates and matches at the floor shown; of those, awaiting triage; known exploited; cases in remediation coordination; open cases; issues with an open case; consolidations outstanding; issues awaiting a case. Eight tiles, each its own measure |
| Filters | Our products (the default) · All world · Awaiting investigation · Known exploited · Unscored or incomplete · Recently updated · Newly associated · Bulletins |
| Two more filters, kept apart | "Engine verdict" (affected, not affected, cannot tell, not judged yet) and "Position" (each stance in force, undecided, no Finding). A line under them says which one is filtering and what it means |
| On a row | A "known exploited" mark, an "incomplete" mark, "not scored yet" where no source has a score, the Findings by Position under "in Themis", and a column with the triage state and the case |
| Admin, on a row | Sets the triage state; opens a case, which goes to the case page |
| Always | The note of what the list cannot vouch for, naming `KN-CLAIM-1` and `GOV-MIRROR-1`, the acceptance and its review date |

### 15.2 Readings made while building

1. **The Overview reads two nodes and joins them in the page.** Knowledge answers the rows;
   Governance answers what it holds about them. No node calls the other for this view, and
   nothing is stored for it: it is a projection (D8).
2. **Governance is asked about the rows tied to our products.** Those are the investigation
   queue ("candidates and matches"). A world row tied to nothing of ours shows "not tied" in
   the triage column. One read takes at most 200 CVEs; the page asks in parts.
3. **The engine's verdict and the Position are two filters and two vocabularies** (D8). The
   engine filter reads the version status Knowledge states on each match. The Position filter
   reads the stance of the authorised Position on each Finding, from Governance. They can be
   set together, and a line says which is on. `undecided` (a Finding nobody decided) and
   `no Finding` are their own choices, and "no Finding" says it is not "not affected".
4. **"Not checked" is not a choice of the engine filter.** A release that could not be
   checked has no row to filter. It is said where it always was: the matching strip names the
   releases not checked and why.
5. **Known exploited is stated only for a CVE Themis holds a card for.** Exploit signals are
   gathered for cards (EDR-KNOWLEDGE-01 D5). For any other CVE the field is absent in the API
   and the page shows no mark: "not stated", never "no". The counter and the filter say so in
   their hint (`PSIRT-KEV-WORLD-1`).
6. **"Recently updated" means changed after publishing.** A CVE published in the window and
   not changed since is new, and the default list has it. The date is the source's own
   (EDR-PSIRT-01 P1), never the time Themis read it.
7. **"Newly associated" counts the first tie.** A CVE is listed when a tie in force to one of
   our components was first found in the window, whatever its publish date. A tie that was
   retired does not count.
8. **"Unscored or incomplete" replaces the floor.** It lists the rows no source has scored and
   the rows whose record still waits for its second source. The severity picker is switched
   off in that view, because there is nothing to filter by.
9. **"Awaiting investigation" is the triage state `awaiting_triage`** of a row tied to our
   products. Triage stays its own state (D7): setting it from the row changes no case and no
   decision.
10. **A counter nobody can count yet says so.** "Consolidations outstanding" and "issues
    awaiting a case" need issue consolidation (step I9). They read "not counted yet", never 0.
    Until I9 one issue has one case, so "open cases" and "issues with an open case" agree;
    both are shown because D8 makes them two measures.
11. **The counters of the list count the list.** "Candidates and matches", "awaiting triage"
    and "known exploited" count the rows of the window and floor shown. The case counters
    count every case.
12. **When Governance does not answer, the card says so** and shows no triage column; its
    counters read "not available". An older Governance node (no overview read) shows the
    card as before, without the column.
13. **Opening a case from a row sends the CVE only.** A CVE tied to nothing needs a note,
    and such a row has no button: the button is on rows tied to our products.
14. **The memory of answers at Knowledge keeps each window apart.** The warm-up still
    prepares the opening view only (High, 7 days, published).

### 15.3 Not done, on purpose

1. **No count on the five new filters.** Three of them are another question to Knowledge; a
   count on each would ask every question on every page load (`PSIRT-OVERVIEW-COUNTS-1`).
2. **No triage of a world row from the Overview** (reading 2). The API takes it
   (`PSIRT-OVERVIEW-TRIAGE-WORLD-1`).
3. **Known exploited for a CVE without a card** (reading 5, `PSIRT-KEV-WORLD-1`).
4. **The Position filter is per CVE, not per product.** It reads every Finding of the CVE,
   also when one product is picked.
5. **`KN-CLAIM-1` and `GOV-MIRROR-1` are not fixed here.** The note states the limitation;
   the fixes stay on their own workstreams (O9).
6. **The two I9 counters** (reading 10).

### 15.4 What the tests prove

- **Knowledge app** (`psirt_index_test.go`, `psirt_test.go`, 100%): the updated window keeps
  only lines changed in it after publishing, latest change first; the lines of named CVEs
  state known exploited only where there is a card, and incomplete where a record waits; each
  window reads its own source of rows; an unreadable tie store is an error, never "nothing
  newly associated"; the unscored view lists what is not complete and leaves a scored,
  complete row out.
- **Knowledge store** (integration, real Postgres): the changed-since and named-CVE reads,
  the waiting flag, the known-exploited read over real cards, the first-tie read with a
  retired tie left out, and each failed query surfacing.
- **Knowledge HTTP**: the windows, a repeat answered from memory per window, an unknown
  window refused, `known_exploited` present for a carded CVE (true and false) and absent
  otherwise, `incomplete` only when true.
- **Governance app** (100%): one row per CVE asked in the order asked, a CVE named twice
  answered once, the counters alone when no CVE is asked, the bound of 200, an id that is no
  CVE, each failing read.
- **Governance store** (integration): the counters over open, moved and closed cases, the
  case per CVE, the Findings with an empty stance while undecided.
- **Governance HTTP**: the Position absent while undecided, the case absent while there is
  none, `[]` and never null, 400, 503 and 500.
- **GUI** (`psirt-overview.test.tsx`, `psirt-card.test.tsx`): the two filter families as pure
  functions; each counter, "not available" and "not counted yet"; the note; the triage cell
  and the case cell for a reader and an admin, with a refusal shown as it came; the card with
  both nodes answering, each filter, both applicability filters together, the three views
  that ask another question, Governance failing, and an older node. `npm run check` is green.

The card was also opened in a browser against the built bundle with made-up data (the
default view, all world, unscored, newly associated, a Position filter): no console error.

### 15.5 Look on the VM (task 6.6) — the API half passed 2026-12-04, the look by eye is open

Run by the owner on the test VM with the merged build, after a restart of Knowledge, Governance
and the dashboard.

| Checked | Seen |
| --- | --- |
| The three nodes | active |
| `GET /psirt/alerts`, 7 days, by publish date | 1,599 alerts, 17 tied to the products |
| The same, `window=updated` | 3,351 alerts, 72 tied; the answer names the window |
| The same, `window=associated` | 232 alerts, all 232 tied (the window lists nothing else), 1 known exploited |
| 30 days, `min_severity=unscored` | 2,103 alerts, every one marked incomplete, 5 tied |
| A window that does not exist | 400 |
| `GET /psirt/overview` with no CVE | the counters alone: 1 open case, 1 issue with an open case, none in remediation coordination; no rows |
| The same for 150 CVEs tied to the products | 150 rows, 117 with Findings, 439 Findings: 431 undecided, 4 not affected, 4 affected; every triage state reads "awaiting triage" |
| 201 CVEs in one read | 400 |

None of the 150 rows carries a case while the counters state one open case. That is the
expected reading when the CVE of that case is not among the 150 asked (the block asked the
High-and-above CVEs of the last 30 days); it is looked at by eye with the case's own CVE.

**The look by eye, passed 2026-12-08.** Run by the owner in the React GUI on the same day as
the case pages (section 14.5). Every step below was reported as working.

| Step | Expected |
| --- | --- |
| The counters | open cases, issues with an open case, and in remediation coordination, at the top of the card |
| Each window (published, updated, associated) and each severity choice | the list changes, and the note says what the list cannot vouch for |
| The product, the engine's verdict and the Position as filters | the list narrows on each |
| The row of a case's own CVE | shows the link to its case, and the link opens it. This closes the open point of the API half: the 150 CVEs asked there did not include that CVE |
| A triage state set from a row by an admin | the row shows it after a reload |

## 16. The CVE.org range gap filler as built (2026-12-04)

Not a numbered step of section 6: it closes the finding of the I4 part 2 VM check (section
11.6, `PSIRT-GATHER-RANGE-1`), on the owner's choice of 2026-12-04 ("CVE.org only, as a gap
filler").

### 16.1 What was measured first

Two read-only blocks on the test VM, both written into this record without a CVE id.

The first (section 11.6) said that CVE.org states *a bound* for 52 of the 53 cards with no
range, and OSV for 6 of them, all among the 52. "A bound" was too coarse to build on: a bound
can be a git commit, a range of versions that are *not* affected, or a statement about a
product whose name is not our component's. So a second block read the shape of each bound, for
the 84 cards with no range the VM held by then:

| Measured | Count |
| --- | --- |
| Cards with no range | 84 |
| CVE.org states an "affected" bound with a comparable version | 82 |
| Only a wildcard bound | 1 |
| No bound | 1 |
| Bounds by version type | rpm 223, semver 89, oss 20, custom 13, git none |
| How CVE.org names the package | by product name only 78, by purl 4, by registry 1 |
| The product name equals the component name, capital letters aside | 71 of 84 |
| Kind of the tied components | maven 63, generic 20, apk 2, rpm 1 |

Three things follow. The range is there and it can be compared. The record names the product
by name only, so the range's world is a name. And the names differ in spelling: a CNA writes
"Product Name" where the component is `product-name` (11 of the 13 "other name" cards).

One more thing the block showed, which this step does not change: 52 of the 84 cards are the
CVEs of one database server, tied to a Java driver that carries the same name. The server and
its driver are different products. The range makes those matches read "not affected", because
the driver's version is outside every range of the server, and that is the right answer; the
tie itself is the defect (`PSIRT-ALIAS-SAME-NAME-1`).

### 16.2 What exists

| Piece | Where | What it does |
| --- | --- | --- |
| Range translation | `internal/knowledge/adapters/feed/cveorg_ranges.go` | reads the CNA's `affected[].versions` of a CVE JSON 5 record into range statements; registered as the ACL of the source `cveorg` |
| Per-CVE read | `CVEOrgClient.VulnsForCVE` | one GET of the record; found only when the record is published and states a range the translation can express |
| Gap sources of the gather | `GatherService.WithRangeGapSources`, `fillRangeGap` | asked last, and only when the CVE has a card that is not retired and states no range |
| Wiring | `wiring.go` | CVE.org is the one gap source, with the base URL of `THEMIS_CVEORG_URL` |
| Trust class | `trust_sources.go` | `cveorg` is Asserted |

The gather is the one the operator's `POST /faultlines/gather`, a person's "Check" and the
PSIRT card fetch all use, so the three behave alike. No table, no migration, no API field, no
setting: the response of the gather lists `cveorg` among its sources when it was asked.

### 16.3 The rules of the translation

Each is on the safe side: a version outside a stored range reads "not affected", so a product
must never get a narrower range than its record states.

1. **Only the CNA container is read.** It is the record's own statement.
2. **Only versions marked "affected" make a range.** A bounded entry becomes one constraint
   group (`>= 9.0.0, < 9.0.99`); a start of `0`, `unspecified` or the like is "from the
   beginning" and leaves the upper bound alone; a single affected version is an exact-version
   group.
3. **An entry that cannot be expressed gives nothing, and spoils its product.** That is: a
   default status of "affected" (every version the entry does not list is affected, which is
   the complement of a list), a git commit, a wildcard bound, a status change inside a range, a
   bound that is not a version. Every statement for that product name is then dropped, also
   what another entry of the same record stated, however it spells the name. The engine keeps
   answering "cannot tell" about that product.
4. **An entry with no product name, or named "n/a", gives nothing.** A range with no world
   would speak about every component.
5. **The world of a statement is what the entry says:** the purl type when it gives a purl or
   a registry this package knows, else none, and the product or package name.
6. **Each statement is stored once per spelling of the name:** as written, in lower case, and
   in the spelling the PSIRT ladder compares (`NormalizeProductName`). The engine compares names
   as they are spelled (`value.SelectRanges`), and that rule is not changed by this step.
7. **The Proposal states ranges and nothing else:** no severity, so it never contests the
   headline; no fix; no summary. It is observed when the record was last updated, so the same
   record is the same Proposal however often it is read, and a later revision of the record
   replaces the statement.

### 16.4 Readings made while building

1. **"Only when NVD and Red Hat state none" is decided when the card is fetched.** The gap
   source is asked about a card that states no range after the other sources were folded. If
   NVD states a range later, the two stand side by side, as the ranges of any two sources do
   (the reconciliation is a union of each source's latest statement). CVE.org's statement is
   not removed then, and it never replaces NVD's. A rule that dropped it would turn an answered
   match back into "cannot tell" on the day NVD names the product in another spelling.
2. **An absent or "unknown" default status is read as NVD reads the same records:** what the
   CNA does not list as affected is not claimed to be. A CNA commonly lists its supported
   branches only, so a version of a branch it no longer supports reads "not affected". That is
   why the source is classed Asserted (reading 3).
3. **`cveorg` is Asserted, not Observed.** It is a public record, and it is the vendor speaking
   about its own product with nobody to corroborate it. A range verdict that rests on it is
   never auto-accepted in Governance. A side effect, on the safe side: on a card that holds
   both NVD's range and CVE.org's, the range grade is the weaker of the two.
4. **A gap source starts no card and touches no retired one.** It describes ranges only. A
   rejected record is not read as a withdrawal here: retiring a card is the business of the
   sources that describe the CVE.
5. **A card that states a range for another product is not a gap.** NVD may name the product
   in a spelling no component has, and the answer is then "cannot tell" with the code
   `no_range_for_world`. CVE.org is not asked about such a card (`KN-RANGE-NAME-1`).
6. **A failed read of CVE.org is reported and not tried again by itself.** The fetch record of
   the card reads `found`, because the card is there. An operator's gather of the CVE asks
   again (`PSIRT-GATHER-RANGE-RETRY-1`).
7. **The cards fetched before this step are not asked again by themselves.** The VM check
   gathers them once, through the operator's endpoint.
8. **The ACL is in the feed registry.** That is what makes the trust table's own test demand a
   class for it; nothing else reads the registry entry.

### 16.5 Not done, on purpose

1. **OSV by CVE id.** Measured: it adds nothing to CVE.org on this estate.
2. **No change to how the engine compares names.** A normalized comparison in
   `value.SelectRanges` would change verdicts of every source and needs a new judging
   generation (`KN-RANGE-NAME-1`).
3. **No complement ranges.** A record that lists what is *not* affected (default status
   "affected") is left out whole.
4. **No ADP container.** An ADP's affected list is another party's statement about the
   product.

### 16.6 What the tests prove

| Test | What it proves |
| --- | --- |
| `TestCVEOrgRanges_WhatARecordStates` | every bound shape, the three spellings, the world from a purl or a registry, an unnamed entry and an entry with nothing affected |
| `TestCVEOrgRanges_TheSafeSide` | each of the nine shapes that cannot be expressed gives nothing for its product and leaves another product's statement alone; a spoiled product loses what another entry stated |
| `TestCVEOrgRanges_RecordsThatStateNothing` | a rejected or reserved record states nothing; bad JSON, no id and no date are errors; the observation time is the record's |
| `TestCVEOrgClient_VulnsForCVE` | found, no usable range, 404, a refusal and bad JSON, each told apart; never a withdrawal |
| `TestGatherCVE_RangeGapSources` | asked only for a card with no range; not asked a second time once the gap is closed, when another source states a range, with no card, or for a retired card; a failing and an empty gap source are reported and the next is asked; a store fault ends the gather; the headline is untouched |
| `TestJudge_AGapSourceGivesTheRange` | the same fetch that brings the card brings the range: three "cannot tell" become affected, not affected, and "cannot tell" for the component the range does not name |

Coverage: `cveorg_ranges.go` and the gather 100%.

### 16.7 VM check (task 6a.5) — passed 2026-12-05

Run by the owner on the test VM, in two blocks: one that pulled and built the merged step,
restarted Knowledge, gathered every fetched card with no range once through the operator's
endpoint and waited for one judging pass (2026-12-04), and one that only read (2026-12-05).
Written here without a CVE id, a product name or a host name.

**The cards.**

| Measured | Before | After |
| --- | --- | --- |
| Fetched cards | 253 | 253 |
| Fetched cards that state a range | 169 | 252 |
| Cards gathered (those with no range) | | 84 |
| CVE.org's range stored | | 83 |
| CVE.org states no usable range | | 1 |
| CVE.org not asked, a failed read, an answer that could not be read | | 0 |

83 is one more than the second measurement foresaw (82, section 16.1). The likely reading: the
measuring script counted only an entry with an upper bound, and the translation also keeps a
single affected version as an exact version (section 16.3), which is what the one card
measured as "no bound" would state. The one card left without a range is then the one that
states wildcard bounds only. The output names no card, so this is a reading and not a
measurement.

**The answers.** The first block counted the answers on rungs 2 and 3 only. That was a mistake
in the block, not in the build: an "affected" or "cannot tell" answer is recorded as an
occurrence, the next matching pass reads it as the engine's own match, and the tie is on
rung 1 from then on, where its answer is the match table's. So the first block saw 36 new
`in_range` answers and one `no_range_for_world` before they moved, and nothing of the rest.
The second block read every rung, rung 1 from the match table:

| Ties in force of the fetched cards | Rung | Answer | Ties |
| --- | --- | --- | --- |
| Cards CVE.org gave a range to | 1 | `out_of_range` (not affected) | 240 |
| | 1 | `in_range` (affected) | 113 |
| | 1 | `no_range_for_world` (cannot tell) | 79 |
| The other fetched cards | 1 | `in_range` (affected) | 584 |
| | 1 | `no_range_for_world` (cannot tell) | 169 |
| | 1 | `no_range` (cannot tell) | 5 |
| | 3 | `out_of_range` (not affected) | 92 |

What it shows:

1. **The range is used.** On the cards CVE.org gave a range to there are 432 ties. With no
   range on the card each of them could only read `no_range`. Now 353 (82 of every 100) are
   answered by arithmetic, 240 not affected and 113 affected, and none reads `no_range`.
2. **The verdicts followed the cards.** No match on rung 1 holds a verdict older than its
   card, which is what the re-verdict sweep is there for.
3. **`no_range` is nearly gone.** 5 ties, of the 1,282 in force on rungs 1 to 3 of the fetched
   cards. They belong to the card or cards that still state no range.
4. **The automatic fetch asks CVE.org too.** 90 cards hold a CVE.org range in the second
   block, seven more than the first block gathered. The automatic fetch ran in between and is
   the only other path that was used; the output does not prove which path stored them.
5. **What stays "cannot tell" is the name question.** 248 ties (79 and 169, 19 of every 100)
   read `no_range_for_world`: the card states a range, and for a product whose name is not the
   component's. On the first VM check of step I4 this code stood 19 times. The output does not
   say how many of the 248 are one product in another spelling (`KN-RANGE-NAME-1`) and how many
   are truly another product, where "cannot tell" is the right answer.
6. **The 240 "not affected" are not all good news.** Section 16.1 measured that most of the
   cards with no range are one database server's CVEs tied to a Java driver of the same name.
   Those ties read "not affected" now, which is the right answer for the wrong reason; the tie
   is still the defect (`PSIRT-ALIAS-SAME-NAME-1`). The output does not split the 240.
7. **Nothing was accepted by itself.** A range verdict that rests on CVE.org is Asserted
   (section 16.4, reading 3), so Governance proposes and a person decides. This check did not
   look at Governance.

Not seen on the VM, and resting on tests: a failed read of CVE.org during a fetch, a retired
card, and a card for which another source states a range first.

## 17. Step I7 as built (2026-12-07)

Built on the owner's go of 2026-12-04 for I4 to I7. What the step adds was shown to the owner on
2026-12-05 and again on 2026-12-07, with one choice (**O14**, section 5; answered the same day,
as proposed) and a read-only probe
of Red Hat's list for the VM. The probe's answer had not come back when the step was built, so
the reader was written from Red Hat's published description of the list and reads it
defensively (reading 3). **The answer came the same day and confirmed the shape** (17.6, part
1); one small thing was changed for it (the first page is asked without a page number). The
source is off by default.
The step adds no table and no migration: the many-to-many link of D2 (`psirt_statement_cves`)
was built for this in I1.
**No reading here changes section 4.** Where one looks wrong, it is the code that changes.

### 17.1 What exists

| Part | Where |
| --- | --- |
| The vendor's advisory list as a source of world records: one page of one slice, one record per advisory | `internal/knowledge/adapters/feed/redhat_advisories.go` |
| The ingest worker for a source that cannot be walked by change date (`WithoutChangesWalk`) | `internal/knowledge/app/psirt_ingest.go` |
| A CVE's own record against a record that only names it (`OwnRecordOf`), and what the queue does after a named CVE was asked about (`EnrichmentAfterNamed`) | `internal/knowledge/domain/sourcerecord.go`, `enrichment.go` |
| The enrichment queue for a record that names several CVEs: one item per CVE, one state per record | `internal/knowledge/app/psirt_enrich.go`, `internal/knowledge/adapters/store/psirt_index.go` (`EnrichDue`) |
| The index line: its dates from the CVE's own records, `named_only`, the vendor's severity word | `internal/knowledge/app/psirt_index.go` (`buildLine`) |
| The alert: the floor and the order read the band (`alertRank`); three optional fields per alert, `vendor_severity`, `vendor_severity_source`, `named_only` | `internal/knowledge/app/psirt.go`, `api/knowledge.openapi.yaml`, `internal/knowledge/adapters/http/psirt.go` |
| The switch and the second worker loop | `internal/knowledge/adapters/wiring/wiring.go`, `cmd/knowledge/main.go`, `deploy/node.env.example` (`THEMIS_PSIRT_ADVISORIES`) |
| GUI: the vendor's word in the score cell, the "named only" mark, the vendor's name | `web/dashboard/src/components/psirt-card.tsx` |

What a person sees on the PSIRT card:

| What | How it reads |
| --- | --- |
| A CVE with a score, that a vendor also rated | The score and its source as before, and under it a small line, for example "Red Hat: important" |
| A CVE no source has scored, that a vendor rated | The vendor's word where the score would be, in the colour of its band, with "Red Hat advisory, no score yet". Hovering names the advisories and says it is the rating of the whole advisory |
| A CVE whose own record is not stored yet | A "named only" mark. The date shown is the advisory's |
| The notes above the list | The advisory source is named like any other source when its worker has stored nothing yet, is behind or failed. The API's `coverage` states no `changes_up_to` for it |

### 17.2 The life of one advisory

1. On the worker's period (`THEMIS_PSIRT_POLL_INTERVAL`) the list is read in one-day slices by
   release date, from the checkpoint to now. The first run reaches back
   `THEMIS_PSIRT_BACKFILL_DAYS` (30).
2. One row of the list becomes one statement: source `redhat`, the advisory id as the record's
   id, the release time as published, the vendor's severity word, the CVE ids it names, and one
   name `redhat:<package name>` per package it shipped. No score, no change date, no summary and
   no package identity: the list states none, and none is made up.
3. The statement is stored once under `(redhat, advisory id)`, with one link per named CVE. A
   CVE the index has no line for gets one. A later read with the same content writes nothing; a
   changed one (a CVE added) is one new statement with its links computed again (D3 item 9).
4. The record has no score, so it waits in the enrichment queue. What it waits for is the own
   record of each CVE it names (reading 7). A CVE whose own record is already stored costs no
   lookup. For the others CVE.org is asked, and the answer is stored as CVE.org's own record.
   The advisory's one state is written after the last of its CVEs (reading 6).
5. The line of each named CVE now shows Red Hat beside the other sources. Its dates are the
   CVE's own; while no own record is stored they are the advisory's, and the line says
   `named_only` (reading 8).
6. On the alert, a line with a score is listed by its score as before. A line no source has
   scored is listed at the band of the vendor's word (reading 9, O14).
7. The background matching ties the advisory's package names to the components of the estate as
   "Name only" (rung 4). Such a tie is never judged by itself; a person's "Check" asks the
   engine (D4, D5, reading 11).
8. Once a day the last 14 days are read again, which is how a change to a released advisory is
   seen (reading 5).

### 17.3 Readings made while building

1. **The source is the vendor, and the record's id is the advisory id.** The source key is
   `redhat`; the id is the vendor's own, upper-cased. This is D2's key for a vendor record, and
   it is what keeps an advisory apart from a CVE's own record whatever it names.
2. **The list read is the slim one.** The Security Data API serves a list of advisories
   (`csaf.json`) with, per advisory, its id, release time, severity word, CVEs and released
   packages. That is all a source record holds. The full CSAF document of each advisory is not
   read: it is one fetch per advisory, and the card path already reads the vendor's per-CVE
   statements where the engine needs them. The list is under the base URL the per-CVE Red Hat
   feed already uses (`THEMIS_REDHAT_URL`); it needs no key.
3. **The reader does not trust what it could not see.** It asks by date a day wider on each
   side than the slice and cuts the rows to the slice by their own release time, so it does not
   matter whether the list reads its bounds as inclusive. It asks page after page until a page
   brings no row it has not seen: that ends on an empty page, and it also ends when the list
   ignores the page number. The first page is asked without a page number, so it is the list's
   own first page whatever number the list gives it. More than 50 pages for one day is an
   error, not a cut. An answer
   that is not a list is an error the source's health shows. A release time with no zone is read
   as UTC and a bare day as that day's first second; any other spelling is not a time.
4. **A row with no id or no readable time is counted and gives no record.** The slice's total
   then says a row was there. A row whose time is outside the slice belongs to another slice.
5. **The list cannot be walked by change date, so there is no changes walk.** The worker runs
   the publish walk only and keeps no changes checkpoint, so the coverage never claims that
   changes were read. The daily reconcile reaches back at least 14 days for such a source
   (`AdvisoryReconcileLookbackDays`) instead of 3. A change to an advisory released longer ago
   is not seen (`PSIRT-ADVISORY-CHANGES-1`). The probe showed what a changes walk could be
   built on: Red Hat publishes a list of changed advisory files with the time of each change,
   and the advisory list answers for one advisory id.
6. **Reading 20 of section 8.3, built: one queue item per named CVE, one state per record.**
   The state of an advisory is written once in a pass, after the last of its CVEs was looked
   at. One failed lookup makes the whole advisory wait with the usual backoff, whatever its
   other CVEs answered. An advisory the pass's limit cut is left as it is: the next pass meets
   it again, and what was answered is stored, so it costs no second lookup. Two advisories that
   name one CVE cost one lookup in a pass. A pass that is cut off writes nothing on it.
7. **What an advisory waits for is the CVE's own record, not a score.** For an NVD record the
   queue asks for a score and names. For a record that only names a CVE it asks for that CVE's
   own record, whatever it states, because its date is what tells a new CVE from an old one. A
   record found ends the wait for that CVE. One not found is asked for again after a day while
   the advisory is younger than 30 days, by the rule of I2.
8. **The line's dates are the CVE's own.** An advisory of today often fixes a CVE published
   long ago. Read as the line's date, the advisory's release day would list that CVE as
   published today. So published, modified, the summary and "incomplete" come from the live
   own records of the CVE (NVD's, CVE.org's). Only while none is stored do they come from the
   records that name it, and the line then says `named_only`. This is the first time D2's
   `named_only` occurs (section 7.3, reading 14). The window of a listing is cut on the line's
   date, so once the own record of an old CVE is stored it leaves the "published" window.
9. **A vendor's word is not a score, and it can start an alert (O14, answered as built).** The word is kept as the
   vendor stated it, in its own fields, beside the vendor. No number is made of it. For the
   floor a line is ranked by its score when any source states one, and otherwise by the band of
   the highest word a live record states: `critical`; `important` as high; `moderate` as
   medium; `low`. The order is the band first, so a row rated by word sits with its band and
   below every scored row of it. The word rates the whole advisory, so for one CVE of it an
   upper bound, and the page says so. `min_severity=unscored` still lists such a row: a word is
   not a score.
10. **Only an advisory states a word without a score today.** NVD's and CVE.org's records carry
    a severity word only as the band of their score. The rule is written for any source all
    the same: it reads "a live record with a word and no score".
11. **The names are package names, and that is all they are.** Each shipped build
    (the list writes `name-epoch:version-release.arch`) gives `redhat:<name>`, once per name
    however many architectures shipped; a bare version names nothing. No package
    identity is made from it: the list names builds, not package URLs, and an identity made up
    here would put the tie on a rung the source did not earn (D4). So an advisory's names tie
    on rung 4 only and are never judged automatically. The card path is untouched: the per-CVE
    Red Hat feed stays what tells the engine which build fixes what.
12. **Every CVE an advisory names is tied by name, whatever its age.** The matching reads every
    index line that has names. A Red Hat based estate carries many of the packages Red Hat's
    advisories ship, so the number of "Name only" ties grows with this source, and it is not
    known by how much before the VM check measures it (17.6, `PSIRT-ADVISORY-TIES-1`). What
    bounds the effect on the views: a tie on rung 4 opens no Finding and raises no case signal;
    a component the engine already matched keeps rung 1; and the default view lists only CVEs
    published in the window.
    **Changed after the VM check (17.6, owner choice of 2026-12-07): an advisory's names are
    tied only while the CVE is new.** New means that no source holds the CVE's own live record
    yet, or that this record was published in the last 30 days
    (`domain.NamingRecordNamesTie`). For an older CVE the names of its own records still tie
    as before, and the engine's match is the exact answer. An own record with no readable date
    cannot be shown to be new, so the advisory's names do not tie for it. When a CVE grows
    older than 30 days, or its own record arrives and says it is old, the tie is retired by
    the next pass like any tie that is no longer wanted. The advisory's record, its link to
    the CVE and its severity word are untouched by this: only the name ties are limited.
13. **Its own switch.** `THEMIS_PSIRT_ADVISORIES=redhat`, empty by default, and only with
    `THEMIS_PSIRT_INGEST_ENABLED=1`: it is one more outbound host. The node logs whether it is
    on. A vendor name it does not know is logged and ignored, never read as "off" in silence.
    Switching it off again stops the reading and removes nothing: the stored advisories, their
    lines and their ties stay, and the list then says the source is behind, which is true.
14. **Every row is a published advisory.** The list states no status. An advisory that leaves
    the list changes nothing on its stored record (D3 item 6).
15. **A named id that is not a CVE id is left out of the named set.** An advisory that then
    names no CVE is still one stored record, with no index line (D2: zero is legitimate).

### 17.4 Not done, on purpose

1. **No walk by change date** (reading 5, `PSIRT-ADVISORY-CHANGES-1`).
2. **One vendor.** The generic CSAF directories of `THEMIS_VEXFEED_URLS` and the other distro
   feeds are not read as advisory sources (`PSIRT-ADVISORY-VENDORS-1`).
3. **No package identity from an advisory**, so no automatic version verdict for its names
   (reading 11). The advisory's full CSAF document states product identifiers; reading it is
   its own piece of work (`PSIRT-ADVISORY-IDENTITY-1`).
4. **No advisory title or text.** The list states none; a `named_only` line has no summary
   until the CVE's own record is stored.
5. **No link from the page to the advisory.** The advisory ids are in the hover text only.
6. **Nobody is told.** A new tie announces nothing until I8.
7. **No history beyond the first run's 30 days** (`PSIRT-BACKFILL-1`, as for NVD).

### 17.5 What the tests prove

- **Domain** (100%): a record is a CVE's own only when the CVE is its id; after a named CVE
  was asked about, found ends the wait, not found is asked again while the advisory is young,
  and an old or undated advisory is done.
- **Knowledge app** (100%): an advisory with three CVEs, one known, one found, one with no
  record, is written once, as "ask again"; a CVE two advisories name is asked about once; one
  failed lookup makes the whole advisory wait; an advisory cut by the limit is left as it is;
  five failures in a row stop the pass and what was learned is still written; a cut-off pass
  writes nothing. The line takes its dates from the own record and says `named_only` without
  one; the highest word of an unscored line starts an alert at its band and a score wins. The
  worker without a changes walk asks the publish walk only, keeps one checkpoint, reads 14
  days again on the daily reconcile, and reports a failing slice.
- **Feed** (the reader, 100%): the query, the cut to the slice, one record per advisory with
  its CVEs and package names, the two rows that give no record, a list that ignores the page
  number, a list that pages, and every refusal (the other walk, a status, a body that is not a
  list, a short body, more than 50 pages, a server that is not there).
- **Knowledge store** (integration, real Postgres): an advisory with three CVEs is three queue
  items with one statement id, each saying how many CVEs the advisory names and whether the
  CVE's own record is stored; it counts as one waiting record; one result ends its wait.
- **Knowledge HTTP**: the three fields present for a CVE only an advisory names, absent for a
  scored one.
- **GUI** (`psirt-card.test.tsx`): the word in place of the score with the vendor and the
  advisory ids, the small line under a real score, the "named only" mark, an unknown word shown
  as it is. `npm run check` is green.

`make vet-tags`, the lint, the architecture checks and the coverage gate of CI are green.

### 17.6 VM check (task 7.4) — passed 2026-12-07, one finding

**Part 1, the shape of the list — confirmed 2026-12-07.** Run by the owner on the test VM, read
only, before the step was merged. What the live list answered:

| Asked | Answer | What it means for the reader |
| --- | --- | --- |
| The fields of one row | the advisory id, the severity word, the release time, the CVEs, the released packages, and three fields the reader does not use (bug ids twice, a link to the full document) | The five fields the reader reads are there, under the names it expects |
| The release time | a full time with its zone (`...T04:41:23Z`) | Read as it is. The two other spellings the reader accepts are not used by the list today |
| The released packages | `name-epoch:version-release.arch`, one entry per architecture | The existing name rule gives the package name; the same name from several architectures is kept once |
| CVEs in one advisory | of 12 advisories in 3 days, 5 name more than one CVE and one names 43; none names no CVE | One record with many links is the common case, not the rare one |
| Severity words | `critical` and `important` in those 3 days | Words, as expected. Red Hat's own CVE list uses `critical`, `important`, `moderate`, `low` |
| 30 days, 1,000 rows asked | exactly 1,000 came back | More than 1,000 advisories in 30 days, so one request cannot hold a first run. The reader asks one day at a time and pages |
| `before`, and page 2 of 5 rows | 5 rows, all before the bound, newest first | The date bounds and the page number are honoured |
| One advisory by its id | 1 row, the same id | A changed advisory could be read again by id (`PSIRT-ADVISORY-CHANGES-1`) |
| The list of changed advisory files | about 33,000 lines, each a file name and the time of its last change | A changes walk has something to walk (`PSIRT-ADVISORY-CHANGES-1`) |
| Red Hat's own CVE list, 3 days | 86 CVEs, every one with a score, 3 with an advisory | Red Hat scores CVEs long before it ships a fix. It is not read by this step (`PSIRT-REDHAT-CVE-LIST-1`) |

One thing the probe could not tell is whether the list counts its pages from 1. The reader no
longer depends on it: the first page is asked without a page number (reading 3).

**Part 2, on the merged build — passed 2026-12-07.** Run by the owner on the test VM: the
merged build, the switch set, Knowledge and the dashboard restarted, then two looks, the second
about an hour after the first.

The first run of the worker:

| What | Number |
| --- | --- |
| Slices read (the first run, 30 days) | 30, in about 40 seconds, no error |
| Advisories stored, each once | 1,869 |
| Links from an advisory to a CVE | 18,873 |
| Different CVEs named | 2,923 |
| Most CVEs in one advisory | 217 |
| Checkpoint | the publish walk only; no changes checkpoint, as built |

The enrichment queue, about an hour later:

| What | Number |
| --- | --- |
| Advisories done | 1,831 |
| Advisories still waiting (first answer, or asked again) | 19 and 19 |
| Failed lookups | 0 |
| Named CVEs that have their own record | 2,910 of 2,923 |
| Named CVEs that are `named_only` | 13 |
| Named CVEs whose own record is younger than 30 days | 559 |

So four of five CVEs that the advisories of one month name were published more than a month
before. With the advisory's day as the line's date they would all have read as new (17.3,
reading 8).

The alert at the High floor:

| What | 7 days | 30 days |
| --- | --- | --- |
| Rows | 1,904 | 8,335 |
| Rows with a vendor's word | 19 | 383 |
| Rows listed on the vendor's word alone (no source has a score) | 3 (all `important`) | 26 (12 `critical`, 14 `important`) |
| Of those, tied to our products | 2 | 15 |
| Rows that are `named_only` | 2 | 13 |

**This is what task 7.4 asks:** a CVE is on the alert because a vendor shipped a fix and rated
it, before any source has scored it, with the vendor's word beside the vendor.

**The finding: the ties** (17.3, reading 12; `PSIRT-ADVISORY-TIES-1`).

| Rung | Before the switch | About an hour after |
| --- | --- | --- |
| 1, the engine's match | 2,181 | 10,184 |
| 2, same package | 0 | 19 |
| 3, a confirmed name | 92 | 110 |
| 4, name only | 4,399 | 18,728 |

Readings of these numbers:

1. **Rung 1 grew without one new match.** The matching reads the engine's matches of the CVEs
   that have an index line. The advisories name about 2,900 CVEs, most of them older than the
   index reached, and each now has a line. The engine had matched many of them on the estate's
   components long before; those matches are now ties of the PSIRT index too. No Finding was
   opened by this, and nothing was judged again.
2. **8,583 of the new rung-4 ties rest on a Red Hat package name**, over 853 CVEs. The names
   that tie most are the kernel packages, each for about 340 CVEs, because one kernel advisory
   names hundreds of CVEs and ships every kernel package. For most of these CVEs the engine made
   no match, which for a package the estate carries usually means the installed build is not in
   the affected range. So most of these ties say "may be present" about something the engine
   would answer "not affected" for.
3. **About 5,700 more rung-4 ties rest on no Red Hat name.** Not measured further. The likely
   cause is the names in the CVE.org records fetched for the named CVEs: an old CVE that got a
   line through an advisory is tied by its CNA's product names like any other line.
4. **The default view is not flooded:** 20 rows of the last 7 days are tied to our products, 5
   of them with a vendor's word. The "newly associated" view is, on the day the source is
   switched on.

The owner was asked how to limit these ties (2026-12-07): only for a CVE published in the last
30 days or one no other source holds yet (proposed); or leave it for a week and look again; or
no name ties from advisories at all. **The owner chose the first, the same day**, and it is
built (17.3, reading 12): the matching keeps the names of a CVE's own records apart from the
names of the records that only name it, and ties the second kind only while the CVE is new.
No table, no API change, no setting.

**Its look on the VM (task 7.5) passed 2026-12-07**, one matching pass after the restart on the
new build:

| Ties now (retired_at empty) | Before | After |
|---|---|---|
| Rung 1, 2, 3 | 10,184 · 19 · 110 | 10,184 · 19 · 110 (unchanged) |
| Rung 4 | 18,728 | 13,092 |
| Rung 4 on a Red Hat package name | 8,583 | 1,475 |
| Retired in the pass, cause `no_longer_tied` | | 5,636, all on a Red Hat package name |

Rung 4 fell by exactly the 5,636 retired ties. The other 1,472 ties that rested on a Red Hat
name were not retired and no longer name Red Hat as their source: read as the same tie now
carried by a name of the CVE's own record (one row per CVE, release and component). That is
inferred from the counts, not traced row by row. The 1,475 that stay are ties of new CVEs, as
chosen.

**The 5,700 of reading 3 are traced: they are own-record names, as guessed.** The rung-4 ties
not on a Red Hat package name, grouped by the vendor that names them, are led by CNA vendor
names of CVE.org records (Red Hat as a CNA, an SSL library, a transfer tool, a C library, and
so on), first made on two days: the card fetch of 2026-12-04, and 2026-12-07, when the
enrichment queue fetched the CVE.org record of each CVE an advisory named. The CVEs of the ties
made 2026-12-07 have current records at CVE.org (326 CVEs), Red Hat (263) and NVD (106). So an
advisory adds such a tie indirectly: it brings an old CVE into the index, the queue fetches that
CVE's own record, and the own record's names tie like any line. The change of reading 12 does
not touch them, by design (own-record names always tie). Whether to limit them too is left to
the owner (`PSIRT-ADVISORY-TIES-1`). Such a tie opens no Finding and raises no case signal.

## 18. Step I8 (part 1) as built (2026-12-07)

Built on the owner's go of 2026-12-07 ("go I8"). What the step adds was shown to the owner the
same day, in two parts: **part 1 (this section)** is Knowledge's half of D9, the state entries
and the event; **part 2** is Communication's subscription and route, so that somebody is told.
**O7 was answered 2026-12-04, all six dimensions as proposed** (section 5), and every rule below
is that answer. **No reading here changes section 4.** Where one looks wrong, it is the code that
changes.

### 18.1 What exists

| Part | Where |
| --- | --- |
| The state keys, what is told (O7), the event payload, a request to tell a state again | `internal/knowledge/domain/psirt_announce.go` |
| The state-entry table, seeded with the state every tie is in today | `internal/knowledge/adapters/store/migrations/000020_psirt_association_states.up.sql` |
| The entries and the event in the pass that writes the ties, and in the assessment that changes a verdict | `internal/knowledge/adapters/store/psirt_announce.go`, `psirt_candidates.go` (`ApplyAssociationChanges`), `store.go` (`updateOccurrence`) |
| The event's checked-in schema, pinned in `schemaRefByEventType`, and its contract test | `internal/knowledge/adapters/store/schemas/knowledge.psirt_associated.v1.schema.json`, `store.go`, `contract_test.go` |
| Tell one tie's state again: `POST /psirt/associations/{id}/announce`, admin only, with a reason | `api/knowledge.openapi.yaml`, `internal/knowledge/app/psirt_announce.go`, `internal/knowledge/adapters/http/psirt_announce.go`, `internal/dashboard/proxy/gate.go` |
| The tie's own id on `GET /psirt/associations` (`association_id`, additive), so a person can name it | `api/knowledge.openapi.yaml`, `internal/knowledge/app/psirt.go` |

What is told, and what is only recorded:

| A tie ... | Recorded | Told |
| --- | --- | --- |
| enters rung 1 (the engine's match) | `match`, and the verdict it holds as `verdict:<status>@<generation>` | **yes**, once, with the engine's word on the version |
| enters rung 3 (a name a person confirmed) | `candidate:3` | **yes**, once |
| enters rung 2 or 4 | `candidate:2` / `candidate:4` | no |
| on rung 1, its verdict moves into affected, or from not affected to cannot tell, on a new assessment generation | `verdict:<status>@<generation>` | **yes**, with the status before |
| on rung 1, its verdict moves the other way | the same | no |
| flaps between two rungs, or is retired and comes back | nothing new: the state is already recorded | no |
| is told again by a person | a new entry under the next number, with who and why | **yes**, marked as told again |

### 18.2 Readings made while building

1. **A verdict entry belongs to a tie, and the tie comes after the occurrence.** The engine
   records an occurrence first; the matching pass (every `THEMIS_PSIRT_MATCH_INTERVAL`, 10
   minutes by default) then ties it on rung 1. So an occurrence no tie holds records no verdict
   entry, and the tie, when it enters `match`, records the verdict the occurrence holds then,
   told by the match event itself and never a second time. The cost: a new match is told up to
   one matching period after the engine found it.
2. **A verdict entry is written only when the assessment mints a generation** (D9's write set,
   items 5 and 6, in the transaction of items 1 to 4). A repeated assessment of the same inputs
   writes nothing, and a detail-only correction, which resets the stamps and mints nothing,
   records nothing either.
3. **"Got worse" is read from the version status**, the reason code's (`VerdictReasonCode.Status`):
   into `affected` from anything else, and `not_affected` back to `cannot_tell` (cleared to open).
   A row from before reason codes reads `unknown`; `unknown` to `cannot_tell` is not told.
4. **A candidate's verdict is not a verdict entry.** A tie on rung 2 or 3 the engine judges
   affected opens an occurrence, the next pass moves the tie to rung 1, and `match` is told then.
5. **Telling again tells the tie's current rung state**, never a verdict key, under
   `announce_seq` 1, 2, ...; the database refuses such an entry with no actor or no reason. A
   retired tie is refused (409): it has no state in force.
6. **The seeding covers every tie, retired ones too** (with the rung they were retired on), so a
   reactivation after the switch-on tells nothing it already held. The verdict seed reads the
   status from the stored reason code in SQL, the same mapping as `VerdictReasonCode.Status`.
7. **The subject** is the card when Knowledge holds one, as on `component_matched`; a candidate
   with no card is ordered on `psirt-association:<id>`.
8. **No product or project id on the wire**, as D9 says: part 2 resolves them from the release.
9. **Governance reads the `knowledge` stream and ignores the new type** (its consumer's default
   branch), checked before the event was added.

### 18.3 Not done, on purpose

1. **Nobody is told yet.** Communication's second subscription, the route to the release's
   audience, and the delayed-never-dropped rule with its age on the health read are part 2.
2. **No button for "tell again"** on the PSIRT pages; the route is called with `curl`
   (`PSIRT-ANNOUNCE-GUI-1`).
3. **No page for the entries.** `psirt_association_states` is read with SQL.

### 18.4 What the tests prove

| Test | What it proves |
| --- | --- |
| `TestAssociationStateKey`, `TestAnnouncesAssociationState`, `TestVerdictEscalates`, `TestNewAssociationAnnounced`, `TestNewReannounceRequest` | The closed key set, O7's rules, the payload and the refusal of a request with no reason |
| `TestPSIRTAnnounce_StatesOverPostgres` | Over Postgres: a rung-4 tie is recorded and not told; rung 3 and rung 1 are told once; 4 to 3 is told with the rung before; a flap and a reactivation tell nothing; a cleared verdict is recorded and not told, open again on new inputs is told with the status before; the same verdict again writes nothing; telling again writes a new numbered entry and an event, refuses a retired tie and an unknown id; the database refuses an entry told again with no actor |
| `TestMigration_PSIRTAssociationStates` | The seeding: every tie (a retired one too) and every rung-1 verdict, told to nobody; down and up; a pass after the seeding tells nothing |
| `TestIntegrationContractV1_KnowledgeEvents` | The event validates against its checked-in schema, which is pinned |
| `TestReannouncePSIRTAssociation`, `_Refusals`; the dashboard gate test | The route: admin only (also behind the GUI), the actor is the key, 400 / 404 / 409 / 503 |

### 18.5 VM check (task 8.10, the part-1 half) — passed 2026-12-07

Run by the owner on the test VM right after the merge, with one block: restart Knowledge,
wait one matching pass (12 minutes), tell one tie again by the API.

| Check | Expected | Seen |
| --- | --- | --- |
| Knowledge migration | 20, not dirty | 20, not dirty |
| The seeding | one rung state per tie; one verdict per rung-1 tie; nothing told | 29,041 ties, 29,041 rung states; 10,184 verdicts (the rung-1 ties of 17.6); 0 told |
| One matching pass and the verdict sweep after the restart | entries for what moved, nothing told for old ties | 3 new candidate entries (rungs 2 and 4) and 255 verdict entries, none told; 0 events |
| Tell one rung-1 tie again, with a reason | 200, the event, a numbered entry with the key and the reason | 200; `match`, version status `cannot_tell`, the card's id; entry `match` / 1 / told, with the key and the reason |
| The same without a reason | 400 | 400 |

**Reading.** In steady state the told set is small: no event in the 12 minutes after the
restart. The 255 verdict entries are the sweep re-judging occurrences on new inputs, each to a
status that is not an escalation. **What part 2 must size for is a new SBOM**: every component
the engine newly matches enters `match` and is told, so one upload with many new matches is many
events at once. That is put to the owner before part 2 is built.

## 19. Step I8 (part 2) as built (2026-12-07)

Built on the same go as part 1. **Before building, the owner chose the delivery shape**
(decision card, 2026-12-07): *one summary per release per hour*, over "one message per match"
and "Teams only, one per match", because section 18.5 showed that one new SBOM can tell hundreds
of matches at once. **No reading here changes section 4**, except reading 1, which is how D9's
"retried, not acknowledged" is kept on this bus.

### 19.1 What exists

| Part | Where |
| --- | --- |
| The second binding: the `knowledge` stream, for `knowledge.psirt_associated` only, same consumer name, own cursor, same inbox (task 8.6) | `internal/communication/adapters/inbound/psirt.go`; a second reader in `cmd/communication/main.go` |
| The kept facts, one row per event, waiting until sent or closed | `internal/communication/adapters/store/migrations/000013_psirt_notices.up.sql`, `adapters/store/psirt_notices.go` |
| The summary: due per release, names read from the Registry, one webhook on `psirt_associated` (opt-in) and one mail to the evaluation audience | `internal/communication/app/psirt_notice.go`, `app/delivery_intent.go` (`EnqueuePSIRTSummaryMail`) |
| The words: a one-line summary for the webhook and a Teams card titled "PSIRT: vulnerabilities newly tied to a release"; a mail with the counts and one line per tie | `adapters/serializer/webhook.go`, `adapters/serializer/outward.go`, `adapters/delivery/webhook_teams.go` |
| Where the wait is seen, and the one way to close it: `GET /psirt-notices/waiting`; `POST /psirt-notices/releases/{release_id}/undeliverable` (admin only, also behind the GUI, with a reason) | `api/communication.openapi.yaml`, `adapters/http/psirt_notices.go`, `internal/dashboard/proxy/gate.go` |
| The window, `THEMIS_COMMUNICATION_PSIRT_DIGEST_INTERVAL` (default 1h) | `adapters/delivery/delivery.go`, `deploy/node.env.example` |

What one summary says:

| Line | From |
| --- | --- |
| Product / project / version of the release | the Registry, read once when the summary is made, and kept in the message |
| New matches; ties by a confirmed name; verdicts that got worse; sent again by an admin (with the reason) | the counts of the kept events, whole |
| One line per tie: the CVE, what happened, what tied what | the Teams card names 5, the mail up to 30; both say how many more |
| "Nothing was decided: a person triages these in Themis." | every summary |

### 19.2 Readings made while building

1. **The fact is kept, not left unacknowledged on the bus.** D9 says an event whose release
   cannot be named is "not acknowledged as applied" and retried. On this bus a reader that fails
   one event five times **halts its whole stream** (EDR-EVENTBUS-01 D8, the M5 cut: there is no
   per-subject isolation yet), so a Registry outage would have stopped every later PSIRT event,
   and a release that never resolves would have stopped them for good. So the reader only
   writes the fact into Communication's own table (no other system is read on the reader path)
   and the wait happens there. Every rule of D9 still holds: the fact stays durable, nothing is
   sent before the names resolve, the failure is counted with its age, and the two moves are
   there (repair the Registry, or close as undeliverable with who and why). Nothing expires.
2. **When is a release due.** Once its oldest waiting tie is one window old (one hour). So a
   burst is one message, the first tie of a burst waits at most an hour (plus one 5-minute
   tick), and a release gets at most one summary per hour. The worker looks every 5 minutes.
3. **The retry pause doubles**: 5, 10, 20, 40 minutes, then hourly. A Registry outage is
   retried soon; a release that never resolves costs one read an hour. A release is **stuck**
   on the waiting read after 3 failed tries, and every pass that leaves a release waiting is
   logged at ERROR.
4. **A route by tag needs the tags.** The other webhooks fall back to the plain route when the
   release's tags cannot be read; the PSIRT summary waits instead, because D9 forbids a route
   chosen blind.
5. **The mail always goes; the webhook only when routed.** Same as the fix-available alert
   (EDR-INCIDENT-01 D1): the mail goes to `THEMIS_COMMUNICATION_EVALUATION_AUDIENCE`, the
   release's readers (since section 26: `THEMIS_COMMUNICATION_PSIRT_AUDIENCE` when set); the Teams card needs `psirt_associated=<audience>` in
   `THEMIS_COMMUNICATION_WEBHOOK_ROUTES`. With outward delivery off, the reader keeps nothing
   (a node that will not send must not pile up a queue), like every other delivery fact.
6. **On its first start the second reader reads the whole `knowledge` stream** from the
   beginning and skips every other type, so it drains until a batch comes back short each tick.
   The one event told before part 2 (section 18.5's told-again tie) is therefore kept and sent
   in the first summary an hour later.
7. **A summary that was enqueued but not marked** (a database error between the two writes) is
   sent again on the next pass under a new id: a duplicate, never a loss.
8. **The card says what each tie is** (owner's feedback on the first two cards, 2026-12-07).
   The first cards named only the count and the CVE ("1 told again: CVE-..."), which read as
   a notice about nothing. The card now carries the first five tie lines (CVE, what happened,
   the component, and for a tie sent again the admin's reason), and "told again" reads "sent
   again by an admin".
9. **No new event, no change to the governance binding** (task 8.6a): the governance reader
   keeps its interest set, its cursor, its retries and its inbox; the test below runs both
   readers over one bus.

### 19.3 Not done, on purpose

1. **No page for the waiting summaries.** The read is `curl` (`PSIRT-NOTICE-GUI-1`).
2. **No Jira ticket** for a PSIRT tie; the owner chose a Teams card and a mail.
3. **No per-match message**, by the owner's choice.

### 19.4 What the tests prove

| Test | What it proves |
| --- | --- |
| `TestPSIRTDigest_OneSummaryPerReleasePerWindow` | Nothing before the window; one webhook and one mail per release; the counts, the label, the lines; nothing twice; a new tie after a summary starts a new window |
| `TestPSIRTDigest_WaitsNeverBlind`, `_TagRouteAndNoSeam` | A release the Registry cannot name waits, with the first-failure time kept and the pause doubling to an hour; stuck after 3 tries; sent once it resolves; a route by tag waits for the tags; no Registry seam sends nothing |
| `TestPSIRTDigest_CloseUndeliverable`, `TestClosePSIRTNoticesUndeliverable`, the dashboard gate test | The close needs a release, a person and a reason; admin only, also behind the GUI; recorded against the key |
| `TestConsumer_PSIRTAssociated`, `TestKnowledgeSubscription` | The reader keeps every field of the event and reads no other system; with delivery off it keeps nothing; a malformed event is an error (retried) |
| `TestPSIRTNotices_OverPostgres` | Once per event; a failed try written on all waiting rows of the release; the database refuses a close with nobody named, and a notice both sent and closed |
| `TestPSIRTNotices_SecondBindingLeavesGovernanceUntouched` | Task 8.6a over one bus: each reader applies only its own types on its own cursor; a redelivery of either is a no-op; a poison PSIRT event halts the knowledge reader and the governance reader keeps going |
| `TestRenderWebhook_PSIRTSummary`, `TestRenderPSIRTSummaryEmail` | The words of the summary and the mail |

### 19.5 VM check (task 8.10, the part-2 half) — passed 2026-12-07

Run by the owner on the test VM after the merge: add `psirt_associated` to the Teams route,
restart Communication, tell one more tie again, and look again one window later.

| Check | Expected | Seen |
| --- | --- | --- |
| Communication migration | 13, not dirty | 13, not dirty |
| The new reader on its first start | reads the whole `knowledge` stream, then follows it | 99,045 of 469,058 after one minute; caught up (469,061 of 469,061) about five minutes later; the governance reader went on as before |
| The facts kept | the tie told again in the part 1 check, and the one told again now | 2 rows, one per release (the same CVE is tied in two releases), both waiting, 0 failed tries |
| One window later | one summary per release, a webhook and a mail each, all delivered; nothing waiting | 2 releases, 1 summary each; 2 webhooks to the Teams audience and 2 mails to the evaluation audience, all delivered on the first attempt; waiting read `[]` |
| Errors in the Communication log | none | none |

**Reading.** The delivery path works end to end. **The owner found the card unhelpful**: it
said only "1 told again: CVE-..." and did not say what the tie was. Fixed the same day
(reading 8 of 19.2): the card names each tie, and "told again" reads "sent again by an admin".

## 20. Step I9 (part 1) as built (2026-12-08)

The owner said "go I9" on 2026-12-08 and split it into three parts, one PR and one VM check
each: **part 1** issue identity, joins, merge and split (D11, D12); **part 2** report intake
(D15, F3); **part 3** the F2 disposition codes, consolidation (D14), and the case events (F1)
with O10. This section is part 1.

**D11's open point, answered by the owner (decision card, 2026-12-08): "Governance only, cards
unchanged".** The Security Issue lives in Governance. The Faultline card in Knowledge stays a
card per canonical CVE and knows nothing of issues; an issue with no CVE (part 2) therefore
needs no card at all, because the card is the engine's place for facts about one CVE and the
issue is the person's place for "these records are one flaw". Knowledge only gains a read.

### 20.1 What exists

| Part | Where |
| --- | --- |
| The issue, its identifiers (CVE or advisory, each with the source that stated it, who joined it and why), merges of two issues, and the split of either; nothing deleted, a split ends a row | `internal/governance/domain/psirt_issue.go`; migration `000035_psirt_issues` (`psirt_issues`, `psirt_issue_identifiers`, `psirt_issue_merges`) |
| Every case points at an issue. A case opened before this step got one at migration time, **with the case's id as the issue's id** and the case's CVE as its founding identifier (source `case`); a new case founds its issue the same way | migration 35 backfill; `app/psirt_case.go` (`found`) |
| An exposure names its CVE, so one component exposed to two CVEs of one issue is two rows, each with its Finding | `psirt_exposures.cve` (part of the key); `domain/psirt_case.go` |
| A case reads every CVE of its issue, and of issues merged into it that have no case of their own | `IssueCVEs`; `app/psirt_case.go` (`readCase`) |
| The case of a CVE is the nearest case up the merges from the issue that holds it | `caseOfCVEs` in `adapters/store/psirt_issue.go`, used by the case lookup, the case list filter and the Overview |
| Proposed joins, read when asked: Knowledge's records that name the issue's CVEs and are not the CVE's own record (vendor advisories), each with what the source said, and the issue that already holds it if any | Knowledge `GET /psirt/records?cve=`; `app.IssueService.Get` |
| The API: `GET /psirt/issues?cve=`, `GET /psirt/issues/{id}`, `POST /psirt/issues/{id}/identifiers` (join), `POST .../identifiers/{seq}/split`, `POST /psirt/issues/{id}/merges`, `POST /psirt/issue-merges/{id}/split`; the writes are admin only, also behind the GUI | `api/governance.openapi.yaml`, `adapters/http/psirt_issue.go`, `internal/dashboard/proxy/gate.go` |
| The Overview counter "issues with an open case" counts an issue once with the issues merged into it | `OverviewCounters` |

### 20.2 Readings made while building

1. **The issue id of an old case is the case id.** It needed no new id scheme, it is stable
   across a down and up of the migration, and a person who knows the case knows its issue.
2. **A merge moves nothing.** The absorbed issue keeps its identifiers and its case, and every
   read follows the merge; so a split is one row ended, and both issues are back exactly as they
   were. A merge that would make a loop is refused; every walk is bounded at 64 steps whatever
   the rows say.
3. **Two cases, one issue, after a merge.** D13's "one issue, one open case" is held for new
   cases (a case is never opened for an issue that has one, merges followed). Two issues that
   each had a case and are then merged keep both cases, and the counter counts one issue:
   joining those cases is consolidation (D14), which is part 3. Until then each case keeps
   reading its own CVEs: an absorbed issue with a case of its own is not read by the survivor's
   case.
4. **Proposals are not stored.** A proposed join is computed when the issue is read, from what
   Knowledge holds now, and shows the statement it rests on (D12). There is no "reject this
   proposal" yet, so a proposal a person does not want simply stays shown. If Knowledge cannot
   be read, the issue is still shown and the reply says the proposals could not be read.
5. **The founding identifier cannot be split.** It is what the issue was created with, not a
   join; to separate two flaws a person splits the joined identifier or the merge.
6. **An identifier is in force on one issue at a time**, enforced by the database. A join of an
   identifier another issue holds is refused and names that issue; the person merges the two
   issues instead, which keeps who decided what.

### 20.3 Not done, on purpose

1. **No GUI.** The issue is read and changed through the API (`PSIRT-ISSUE-GUI-1`).
2. **No issue without a CVE yet**: that arrives with reports (part 2). The model takes it; no
   table changes.
3. **The identifier and merge rows have no retention rule**; they go with `PSIRT-RETAIN-1`.
4. **No event** for a join, merge or split; the case events are part 3 (F1, O10).

### 20.4 What the tests prove

| Test | What it proves |
| --- | --- |
| `TestIssue_*`, `TestMerge_*` (domain) | Identifier rules: normalized keys, a held identifier refused, the founding one cannot be split, a split needs who, when and why, a merge cannot name one issue twice |
| `TestCase_ObserveSeveralCVEs` | One component under two CVEs is two exposures, each with its Finding; the history names the CVE when it is not the case's own |
| `app/psirt_issue_test.go` | Get, ByCVE, Join, split, Merge, split of a merge; a loop refused; an absorbed issue takes no join or merge; proposals with their holder; a Knowledge failure shows the issue anyway; a race on founding finds the holder |
| `TestSecurityIssue_API`, `TestSecurityIssue_Gates`, the dashboard gate test | The routes, their errors (404, 409 with the holder or the survivor, 400), and admin only for the writes |
| `TestPSIRTRecords`, `TestGetPSIRTRecords`, `TestPSIRT_RecordsNamingOneCVE` | Knowledge's read of the records naming a CVE, and Governance's client of it |
| `TestSecurityIssue_Store` | Over Postgres: a held identifier refused by the database; a joined CVE and an absorbed issue's CVE read by the case; the nearest case wins; counters count one issue per merged pair; list and Overview follow joins; split identifier and split merge kept and undone once only |
| `TestSecurityIssue_ExposurePerCVE`, `TestMigration_PSIRTIssues` | Two exposures of one component by CVE; migration 35 down and up, and the backfill of a case written before issues |

### 20.5 VM check (part 1) — passed 2026-12-08

Run by the owner on the test VM after the merge: rebuild, restart Knowledge and Governance,
then one join of a proposed advisory and its split through the API with the admin key.

| Check | Expected | Seen |
| --- | --- | --- |
| Governance migration | 35, not dirty | 35, not dirty |
| Every case got its issue | cases = issues = founding CVEs; no case without its own issue | 5 = 5 = 5; 0 |
| Every exposure names its CVE | none without | 123 exposures, 0 without |
| The issue of the first case whose CVE a vendor advisory names | its CVE, its case, the advisory as a proposal nobody holds | 1 CVE, 1 open case, proposals read, 1 Red Hat advisory (moderate) proposed, held by none |
| Join the advisory with a reason | the advisory in force beside the founding CVE | 2 identifiers, both in force |
| The same join again | 409 | 409 |
| Split it with a reason | 200; both rows kept, the join and the split with who and why | 200; the founding CVE in force, the advisory ended, joined and ended by the admin key with both reasons |
| Errors in the Governance log | none | none |

**Reading.** The backfill, the proposal read from Knowledge, the person's join, the refusal of a
held identifier and the split all work on the estate. Part 1 is done; part 2 is report intake.

## 21. Step I9 (part 2) as built (2026-12-08)

Part 2 of I9 is customer report intake (D15) with its outcomes and the completion contract
(F3). The owner's "go ahead" of 2026-12-08 covered it. One PR, one VM check.

### 21.1 What exists

| Part | Where |
| --- | --- |
| A report: title, body as given, reporter, when it was received, and the product, release and component the reporter named, kept verbatim with who filed it and when | `internal/governance/domain/psirt_report.go`; migration `000036_psirt_reports` (`psirt_reports`) |
| A report is an identifier of an issue, of kind `report` (source `report`). A report filed as new **founds** an issue; one filed onto an existing issue is **joined** to it by the person filing it, with a reason. The generic join refuses kind `report`: a report joins an issue by being filed | `domain/psirt_issue.go` (`NewIssueFromReport`, `JoinReport`) |
| Placement on D15's two rules: a named release resolves to its product **through the Registry**, and nothing is made up from a name. What cannot be placed (an unknown release, a component with no release, a product that is not the release's owner) stays on the report as **unplaced**, verbatim | `PlaceReport`; `app.CaseService.place` |
| Filing writes the report, its identifier and a **`case_required` obligation** in one transaction, always. The obligation is met only when a case holds the report | `psirt_issue_case_required`; `adapters/store/psirt_report.go` (`FileReport`) |
| D15's branches: **new** → a new issue and its case in the same step (the case is opened on the report, its id is the issue's); **existing, open case** → the case takes it; **existing, closed case** → the case is reopened for it; **existing, no case** → the obligation waits in the queue `GET /psirt/case-required` until a person opens the case | `app.CaseService.FileReport`, `takeUp`, `OpenOnIssue` |
| `POST /psirt/issues/{id}/case`: a person opens the case of an issue on its founding identifier (CVE or report), and the case takes every report waiting on the issue and the issues merged into it. If the issue already has a case and reports wait, that case takes them (reopened if closed); with none waiting it is 409 with the case | `OpenOnIssue` |
| Any case that is opened or saved through `Open` or the case rule also takes the reports waiting on its issue | `app.CaseService.save` |
| A **report exposure**: ref `<report id>.<n>`, evidence `report`, version status `unknown`, no Finding, no CVE. With a release and no component it is an **incomplete exposure**. A read of the sources never ends it | `Case.AttachReport`; `psirt_exposures` columns `ref`, `report_id`, outcome columns |
| **Confirmed** is the engine's: when a match exists on the same release and component (by key or by name), the observation marks the report exposure confirmed and links the Finding; its evidence stays `report` | `confirmReports` in `Case.observe` |
| **Corrected**, **disproved**, **completed** are a person's, with a reason (`POST /psirt/cases/{id}/report-exposures/{ref}/outcome`). Corrected and completed are **two facts (F3)**: the original stays as filed, marked `replaced_by`; the replacement is a new report exposure with `replaces`, the person's `identity_source`, and no Finding | `Case.RecordReportOutcome`; `app.CaseService.ReportOutcome` |
| Possible duplicates, read before filing: the issues whose cases cover the named release, component or product, or whose earlier reports named them, grouped by issue with why each was shown | `GET /psirt/reports/duplicates`; `ReportDuplicates` |
| The API writes are admin only, also behind the GUI | `api/governance.openapi.yaml`, `adapters/http/psirt_report.go`, `internal/dashboard/proxy/gate.go` |

### 21.2 Readings made while building

1. **The report is stored in Governance**, beside the issue, following "Governance only, cards
   unchanged". Knowledge has no card for a report and needs none.
2. **The obligation is always written, then met.** Even a report filed as new, whose case opens
   in the same step, writes its obligation first and the case meets it. If the case write fails,
   the report and its obligation are kept, the reply says so and names the issue, and the issue
   shows in the queue. So no failure can file a report without an investigation being asked for.
3. **Covered means the same release and component, by key or by name.** A report naming what a
   case already holds adds no exposure; its `report_attached` history entry says "(already
   covered)". A report that names no product adds nothing to a workstream; its entry says so.
4. **The Registry decides a release's product.** A report naming release R and a product that
   is not R's owner is placed under R's owner, and the product named is kept as unplaced.
5. **A completion keeps the release.** Completing names the component the investigation
   established on the original release. A **correction** may name another release, and the
   replacement then lands under that release's product, which can be another workstream.
6. **Confirmation is automatic and only from the engine.** It is checked on every observation;
   a person cannot record `confirmed`.
7. **A report identifier splits like any other joined one.** Splitting it from an issue ends
   the identifier row; the case's report exposures stay, because they are what was investigated.
   The founding report of an issue cannot be split.
8. **Duplicates are shown, not enforced.** The server never refuses a filing because a
   duplicate exists: the person filing decided (D12). The read decides nothing.

### 21.3 Not done, on purpose

1. **No GUI** for filing, the duplicates, the queue or the outcomes (`PSIRT-REPORT-GUI-1`).
2. **No event** for a filing, an obligation or an outcome; the case events are part 3 (F1, O10).
3. **No disposition codes and no consolidation** of two cases; both are part 3 (F2, D14).
4. **Reports have no retention rule**; they go with `PSIRT-RETAIN-1`.

### 21.4 What the tests prove

| Test | What it proves |
| --- | --- |
| `TestNewReport`, `TestPlaceReport` (domain) | A report needs a title and a body; every combination of what was named is placed or kept unplaced on the two rules |
| `TestOpenCase_OnReport`, `TestAttachReport`, `TestReport_ConfirmedByTheEngine`, `TestRecordReportOutcome`, `TestIssue_Reports` | A case on a report; covered by key or name; incomplete exposures; a read never ends a report exposure; confirmation by the engine only; corrected and completed as two facts; disproved with a reason; report identifiers on an issue |
| `app/psirt_report_test.go` | The four branches of a filing; the obligation met by the case and kept when the case write fails; open on an issue (CVE or report founded), with waiting reports and without; a merged issue's reports taken up; duplicates grouped; a correction placed through the Registry |
| `TestPSIRTReports_API`, `_Refusals`, `_Gates`, the dashboard gate test | The routes and their errors (400, 404, 409 for an absorbed issue or an existing case, 503 when not wired), the filed-but-case-failed reply, admin only for the writes |
| `TestPSIRTReport_Store`, `TestPSIRTReport_Refusals`, `TestMigration_PSIRTReports` | Over Postgres: filing in one transaction, a held report refused, the queue, meeting only open obligations, the case of an issue up the merges, duplicates; migration 36 down and up |

### 21.5 VM check (part 2) — passed 2026-12-08

Run by the owner on the test VM after the merge: rebuild, restart Governance and the
dashboard, then the filings and the outcome through the API with the admin key, on one release
and one component that an engine match already holds in a case.

| Check | Expected | Seen |
| --- | --- | --- |
| Governance migration | 36, not dirty | 36, not dirty |
| Possible duplicates for the release and component | at least one issue, with why | 4 issues: one by component and release, three by release |
| A test report filed as new | `new_case`, nothing unplaced, a case with one report exposure | `new_case`, nothing unplaced, a case in intake, exposure `<report>.1` with evidence `report` on the release and component |
| A second report onto that issue, naming an unknown release and a component | `attached`, both kept as unplaced | `attached`; unplaced: the release (not known to the Registry) and the component (no release named) |
| The case-required queue and the obligations of the issue | queue without the issue; 2 obligations, both met by the case | queue 0; 2 rows, both met by the case |
| Opening the case of the issue again | 409 | 409 |
| `disproved` with a reason on the first report exposure | recorded by the admin key; the exposure kept and no longer in force | `disproved`, by the admin key, not in force |
| The case history | opened, report attached twice, the outcome | opened, workstream added, exposure added, `report_attached` twice, `report_outcome` disproved |
| Errors in the Governance log | none | none |

Note: the first report was filed on a case's engine-matched component, but its own case reads
no CVE, so the engine had nothing to confirm there; confirmation is proved by the tests
(`TestReport_ConfirmedByTheEngine`). The second check was made on an issue that already had a
case; the branch "issue with no case → queue → a person opens the case" is proved by the tests
only, because every issue on the VM has a case. The test case stays open on the VM.

**Reading.** Filing, placement through the Registry, the obligation met by the case, the
refusal of a second case and a person's outcome all work on the estate. Part 2 is done; part 3
is the disposition codes (F2), consolidation (D14) and the case events (F1, O10).

## 22. Step I9 (part 3a) as built (2026-12-08)

The owner said "let us go for part 3" on 2026-12-08. Part 3 is split in two, one PR and one VM
check each: **3a** the disposition codes (F2) and duplicate consolidation (D14); **3b** the four
case events (F1) and who is told (O10). This section is 3a.

**F2, answered by the owner (decision card, 2026-12-08): "The 6 proposed codes".** The set is
closed: `work_in_tickets` · `out_of_support` · `exposure_not_confirmed` ·
`superseded_by_release` · `covered_by_position` · `no_action_required`.

### 22.1 What exists

| Part | Where |
| --- | --- |
| Every new account of a workstream at a close, and every correction, carries a code from the set. `work_in_tickets`, `superseded_by_release` and `covered_by_position` must cite what they rest on | `domain.DispositionCode`; `Case.Close`, `Case.CorrectDisposition`; migration `000037_psirt_consolidation` (`psirt_workstream_dispositions.code`, a CHECK on the set) |
| An account written before the codes keeps its words and has no code; it is never guessed | `code = ''` on old rows; the API leaves `code` out |
| A case read alone names the other open cases about the same issue (the pair a merge left), so both say so | `CaseService.DuplicateCases`; `open_duplicates` on `GET /psirt/cases/{id}` |
| A person consolidates: `POST /psirt/cases/{id}/consolidate` with the duplicate and a reason. The survivor links what the duplicate holds on D14's four rules; the duplicate closes as `duplicate` of it; one row records who and why. Both cases and the row are written in one transaction | `Case.LinkFrom`, `Case.CloseConsolidated`, `CaseService.Consolidate`; `psirt_case_consolidations`; `psirt_exposures.linked_from` |
| After a consolidation the survivor reads the duplicate's CVEs, and answers for them and for the duplicate's issue (a new report on it goes to the survivor) | `IssueCVEs`, `caseOfCVEs`, `CaseOfIssue` skip a consolidated duplicate |
| A split of the merge behind a consolidation undoes it before the split is written: the links end on the survivor, the duplicate reopens, the row ends | `IssueService.SplitMerge` → `CaseService.UndoConsolidations`; `Case.Unlink` |
| The close form in the GUI asks for the code of each account; an account shows its code; a case shows its open duplicates | `web/dashboard/src/routes/psirt-case.tsx` |

### 22.2 Readings made while building

1. **Which codes need evidence.** D14 allows an account that cites nothing "only where its code
   implies no evidence exists". Read as: a ticket, a later release and a Position exist to be
   named; an unsupported product, an exposure not confirmed and nothing to do are the absence of
   one.
2. **The case that stays is the case of the issue that absorbed the other.** The survivor's case
   reads the CVEs of the issues merged into it, so only that direction keeps every CVE read by
   one case. To keep the other case, a person splits the merge and merges the other way.
3. **A consolidation is the duplicate's close, without the closing guard.** The guard exists so
   no work is abandoned; here nothing is, because the survivor links everything the duplicate
   holds and the work goes on there. The duplicate records no workstream accounts.
4. **A link is a row of the survivor.** It names the case it came from (`linked_from`) and is
   then kept up to date by the survivor's own reads like any exposure; an exposure the survivor
   held once and ended comes back as the link (one row per exposure).
5. **The duplicate cannot be reopened by hand** while the consolidation stands (409). A split
   reopens it.
6. **The undo runs before the split is written.** If it fails, the merge stays in force and
   nothing is half done. A workstream the link created stays on the survivor, with no exposure in
   force, as history.
7. **Consolidation does not pick an owner** for a workstream it creates (D14): it arrives
   unowned.

### 22.3 Not done, on purpose

1. **No GUI button** to consolidate; it is an admin `POST` (`PSIRT-CONSOLIDATE-GUI-1`). The case
   page says when a duplicate exists.
2. **No event** for a consolidation or its undo; the case events are part 3b.
3. **The D8 counter "consolidations outstanding"** is not on the Overview yet; the issue read
   already counts open cases per issue (`open_cases`).

### 22.4 What the tests prove

| Test | What it proves |
| --- | --- |
| `TestCase_CloseRequestIsInvalid`, `TestCase_CloseReopenCloseAgain` (domain) | An account with no code, a code outside the set, or a code that needs evidence and cites none is refused; the code is kept |
| `TestCase_LinkFrom`, `_RevivesAnEndedExposure`, `_Refusals`, `TestCase_CloseConsolidated`, `TestCase_Unlink` | D14's four rules; covered exposures not linked twice; the duplicate untouched; its close without the guard; the undo ends the links only |
| `app/psirt_consolidation_test.go` | Duplicates read; consolidation only in the merge's direction; reopen refused while consolidated; a split undoes it; every store failure leaves the merge in force |
| `TestPSIRTCases_Consolidate`, `_ConsolidateGates`, the close test | The routes, 409 / 404 / 400 / 503, admin only, `open_duplicates`, a failed duplicates read still shows the case |
| `TestPSIRTConsolidation_Store`, `_DispositionCode`, `TestMigration_PSIRTConsolidation` | Over Postgres: before and after for the CVE reads and the case of an issue; a second consolidation and a stale case refused; the undo once only; the code CHECK; migration 37 down and up |

### 22.5 VM check (part 3a) — passed 2026-12-08

Run by the owner on the test VM after PR 326 merged, all twelve checks as expected:

| # | Check | Result |
| --- | --- | --- |
| 1 | Migration version | 37, not dirty |
| 2 | Two test reports filed as new issues | 201, 201 (two issues, two cases) |
| 3 | Issue B merged into issue A | 200 |
| 4 | Case A shows B as an open duplicate | B listed in `open_duplicates` |
| 5 | Consolidating the wrong way round (A into B) | 409: B's issue did not absorb A's |
| 6 | Consolidating B into A | 200 |
| 7 | B after it | closed, reason `duplicate`, duplicate of A; a hand reopen of B answers 409 |
| 8 | The consolidation row | survivor A, duplicate B, reason kept, in force |
| 9 | Splitting the merge | 200; B back in investigation; the row undone with the split's reason |
| 10 | Closing the part 2 test case with a code, and the two test cases | 200, 200, 200 |
| 11 | The account written at that close | version 1, code `exposure_not_confirmed`, state at close `open`, the reason |
| 12 | Governance errors since the restart | none |

The part 2 test case ("VM check test report", section 21.5) is closed with it, so no test case
is left open on the VM.

## 23. Step I9 (part 3b) as built (2026-12-08)

The second half of part 3: the four Case-lifecycle events of D9 to the contract of gate F1,
and who is told, on O10 as the owner answered it on 2026-12-04 ("notify on `psirt_case_opened`
and `psirt_case_required`; not on `reopened` or `closed` by default"). No migration in either
context.

### 23.1 What exists

| Part | Where |
| --- | --- |
| The four payloads, snake_case, and which history entry tells which | `domain/psirt_case_facts.go` (`CaseOpenedFact` · `CaseReopenedFact` · `CaseClosedFact` · `CaseRequiredFact`, `Case.LifecycleFact`) |
| Why a case was reopened | `domain.ReopenCause` (`person` · `new_exposure` · `report_attached` · `consolidation_undone`) and `Case.ReopenFor`; `Reopen` is a person's |
| Event types and the note of an entry | `app/psirt_case_events.go` (`governance.psirt_case_{opened,reopened,closed,required}`) |
| Written with the case | `saveCaseTx`: an opening, reopening or closing entry inserted now writes its outbox row in the same transaction; an entry already stored writes nothing |
| Written with the filing | `FileReport`: a filing whose issue has no case (D15's third branch) writes the required row in the filing's transaction |
| Frozen contracts | four schemas under `adapters/store/schemas/`, pinned in `schemaRefByEventType`, guarded by the contract test (now 23 types) |
| Told (O10) | Communication consumes `psirt_case_opened` and `psirt_case_required` on the governance stream it already reads; two opt-in webhook kinds of the same names; the Teams card "PSIRT: case opened" / "PSIRT: case required" with a link to the case, or to the list of cases |

### 23.2 Readings made while building

1. **`case_version` is the history row's sequence number**, not the case row's optimistic-lock
   counter: F1 says the event names "that immutable history row", and the sequence is exactly
   that. A case closed at entry 6 and reopened at entry 7 tells versions 6 and 7.
2. **The idempotency boundary is the store's, as F1 puts it.** A repeated or double-submitted
   command is refused before any row exists: a close of a closed case answers 409 from the
   domain, a stale write answers 409 from the version check. The history insert is
   `ON CONFLICT DO NOTHING`, and only a row inserted now writes its event, so a later save of
   the same case cannot tell it twice. Redelivery is the envelope id, as everywhere.
3. **The reopening's cause is not stored in the history table.** It rides with the entry until
   the entry is stored and its event written; the note already says the same in words, so no
   migration was added for it. An entry loaded later reads as a person's, which is never used
   because only new entries tell.
4. **A consolidation tells a closing; a split's undo tells a reopening** (cause
   `consolidation_undone`). Both are real transitions of the duplicate.
5. **"The case owner" as an audience (O10) is a route, not an address.** A case owner is a
   free-text name, and a rule-opened case and a required case have none: O10's own words are
   "whoever would own it". So the two kinds go to the audience the route names (the people who
   take PSIRT cases), by plain route only. A mail to the named owner needs an address book that
   does not exist: backlog `PSIRT-CASE-NOTICE-OWNER-1`.
6. **Off until a route is set**, as O10 says: with no `psirt_case_opened=` or
   `psirt_case_required=` route nothing is recorded in Communication. The events are published
   and stored in either case.
7. **The required event fires once per filing that raises an obligation on an issue with no
   case**, which is once per (issue, report): a report is filed once. It is not told again when
   a case later meets it; the opening tells that.

### 23.3 What is left out on purpose

- A route by release tag for the two kinds: a case is not a release.
- The reopened and closed events have no consumer (O10).
- The owner mail (`PSIRT-CASE-NOTICE-OWNER-1`).

### 23.4 What the tests prove

- Domain: each lifecycle entry tells its fact with the right ids, version and fields; a rule's
  opening names the rule and not a person; work inside the case tells nothing; the cause of a
  reopening; the required fact. App: each entry kind maps to its event type; a filing on an
  issue with no case carries the required note and the other filings do not.
- Store (Postgres): an opening, a close and a reopen write one row each, keyed by the case, with
  the pinned schema ref, and a later save writes none; a required filing writes its row.
- Contract: the four payloads with every optional field set validate against the frozen schemas.
- Communication: the two kinds are recorded only on a route, fail closed with no subject, the
  reopened and closed types are out of interest, and the cards' text and links.

### 23.5 VM check (part 3b) — passed 2026-12-08

Run by the owner on the test VM after PR 328 merged. The routes `psirt_case_opened=teams-sec`
and `psirt_case_required=teams-sec` are now on there (a copy of the env file before them is
`communication.env.bak-i9-3b`).

| # | Check | Result |
| --- | --- | --- |
| 1 | Case events already in the outbox before the test | 4 (the block had been run once before; the routes were already set) |
| 2 | A test report filed as a new issue | 201, its case opened |
| 3 | Owner, close, reopen | 200, 200, 200 |
| 4 | The case's events | `psirt_case_opened` version 1, `psirt_case_closed` version 4 (`no_exposure_confirmed`), `psirt_case_reopened` version 5 (cause `person`); each with its pinned `.v1` schema ref. The versions are the history rows: 2 and 3 were the owner and the report, which tell nothing |
| 5 | Closed again | 200; per type: opened 1, closed 2, reopened 1 (one per transition, none repeated) |
| 6 | Communication | one webhook intent, `psirt_case_opened` to `teams-sec`, delivered on the first attempt; the closings and the reopening told nobody (O10) |
| 7 | Governance and Communication errors | none |

The `sent` column read false in check 4 because the relay had not run in the second between the
writes and the read; the delivered card in check 6 shows the events crossed the bus. The
required event was not exercised on the VM (it has no issue without a case); its tests are in
23.4. The test case is closed.

## 24. Step I9 as built — the final VM check (2026-12-08)

Tasks 9.13 and 9.13a: the whole of I9 once more on the test VM, after parts 1 to 3 were each
checked (sections 20.5, 21.5, 22.5, 23.5). Run by the owner on 2026-12-08 with no new code.
Every result was as expected.

**Part A (9.13): an issue with no CVE, a CVE joined by a person, the join undone.**

| # | Check | Result |
| --- | --- | --- |
| A1 | A report filed as a new issue | 201, `new_case`: the investigation is asked for in the same step |
| A2 | Its CVEs | none; one open case |
| A3 | A person joins a test CVE | 200; the issue now reads the CVE |
| A4 | That join split | 200; the report identifier stays (founding), the CVE row is kept and ended with the split's reason |

The consolidation of two cases of one issue was checked in 22.5 and is not repeated.

**Part B (9.13a): an issue with no case cannot leave the queue until a person opens its case.**
The API opens a case with every new issue, so the test issue with no case (and a test CVE as
its founding identifier) was written by SQL; everything after it went through the API.

| # | Step | Result |
| --- | --- | --- |
| B2 | A report onto the issue | 201 `case_required`; in the queue with 1 report |
| B3 | A second report onto it (the report update) | 201 `case_required`; in the queue with 2 |
| B4 | A duplicate identified and dismissed: the duplicates read names the issue, nobody acts | listed (`earlier report`); still in the queue with 2 |
| B5 | A neighbouring case opened, closed and reopened | 201, 200, 200, 200; still in the queue with 2 |
| B6 | The duplicate joined: the issue merged into another issue with an open case | 200; **still in the queue with 2** — a merge is not a person opening the case |
| B7 | A person opens the case of the issue | 201; the open case of the issue it was merged into takes both reports; the queue is empty; both obligations met by that case |

**Part C: the events of the check.** Governance wrote 2 opened, 2 required, 3 closed and 1
reopened case events; Communication delivered 2 "case opened" and 2 "case required" Teams cards
and told nothing for the closings and the reopening (O10). No errors. The test cases are
closed; the test issue stays, merged, with its two reports.

**Reading.** I9 is done: an issue lives without a CVE, a person joins and splits its
identifiers, a report always asks for an investigation and cannot be dropped silently, two cases
of one issue are consolidated by a person and a split undoes it, the closing accounts carry a
governed code, and the four case events are published with the two O10 chose told.

## 25. The small PSIRT items as built (2026-12-08)

After I9 the owner asked for the seven small PSIRT items left in the backlog in one PR
("all of it in single PR", 2026-12-08): `KN-NVD-PACE-1`, `PSIRT-ENRICH-METRIC-1`,
`PSIRT-RETAIN-1`, `PSIRT-BACKFILL-1`, `PSIRT-IDENTITY-BACKFILL-1`, `PSIRT-BULLETIN-ACTOR-1` and
`PSIRT-ALIAS-GUI-1`, plus the bulletin VM check B3 (`GUI-PSIRT-1`) in the same VM block. No
migration in any context.

### 25.1 What was built

| Item | What it does now |
| --- | --- |
| `KN-NVD-PACE-1` | Every NVD client in one Knowledge process shares **one pacer per base URL and key** (`feed.sharedNVDPacer`). The per-CVE enrichment, the gather, the latest-published read, the discovery and the PSIRT worker together stay inside one key's limit. |
| `PSIRT-ENRICH-METRIC-1` | A gauge `themis_psirt_enrichment_queue{state}` (`pending`, `recheck`, `failing`) on Knowledge's `/metrics`, set after every enrichment pass, empty ones included, so a drained queue reads 0. |
| `PSIRT-RETAIN-1` | Once a day Knowledge removes the source records whose **last activity** (published, modified or last read) is older than `THEMIS_PSIRT_RETAIN_MONTHS` (default 13; O1), with every version and link, and the index lines only they name. Before anything is removed it asks Governance `GET /psirt/references`; if Governance cannot be asked, **nothing is removed**. |
| `PSIRT-BACKFILL-1` + `PSIRT-IDENTITY-BACKFILL-1` | **One** operator-started run, `THEMIS_PSIRT_HISTORY_FROM=YYYY-MM-DD` (O6). After each NVD worker run: first every stored CVE.org record goes back into the enrichment queue **once** (a marker row `cveorg / identity_recheck` in the checkpoint table, not shown as coverage); then NVD's publish walk is read **back** from its covered start to that day, one day slice at a time, newest first, 60 slices per run and the next run a minute later. Its log line is `psirt history run`. |
| `PSIRT-BULLETIN-ACTOR-1` | The dashboard proxy forwards the signed-in person in `X-Themis-Operator` (taken from the session; a browser's own value is dropped). Knowledge records a bulletin change, and an alias statement, as `key:<id> operator:<name>`. The bulletin edit form shows the bulletin's history: when, what, and who. |
| `PSIRT-ALIAS-GUI-1` | A Settings tab **PSIRT aliases** (admin only, `#/psirt-aliases`): every pair with its statement in force (who, when, why), its full history, and **State the opposite** with a required reason (`POST /psirt/aliases`). |

### 25.2 Readings

1. **Retention protects by reference, never by age** (O1, O5). A line is never removed while it
   has a tie (in force **or retired**: a retired tie is history somebody may read), a card, a
   card fetch, or a CVE Governance points at; a record is never removed while it names such a
   line in any version, first named a line that stays, or is an advisory Governance points at.
   The two sets are settled in rounds in one transaction: a line goes only if every record that
   names it goes, and a record goes only if every line it names goes.
2. **What Governance points at** is: every CVE an issue holds **in force**, every CVE a case or
   one of its exposures was ever about, and every advisory an issue holds in force. A split
   releases an identifier (O5: "the protection is released when a split removes the last
   correlation"); a case is never deleted, so its CVEs stay referenced. This is a new read edge
   Knowledge → Governance (`THEMIS_GOVERNANCE_URL`, default `http://localhost:8083`, read key).
   It is the only way Knowledge can know what a Security Issue cites.
3. **A record's age is its last activity, not its publish date.** A history run stores records
   published years ago; with a publish-date clock the next retention pass would remove them at
   once. With the last-activity clock a record the history run stores today is kept 13 months
   from today.
4. **The history run moves the covered start back and nothing else.** The forward walks keep
   their checkpoints; the changes walk takes in changes of the older records from then on,
   because its "known" bound is the covered start. A failed slice leaves the covered start where
   the last stored slice put it. NVD only: the vendor advisory list keeps its 30 days (I7).
5. **The identity step re-asks CVE.org about its own records** through the normal queue, at the
   queue's pace: a record whose answer now states a package identity gets a new version, which
   is what rung 2 reads. A record still waiting is left as it is.
6. **The operator name is the key's statement, not a verified identity.** The node verifies the
   dashboard's key, as before (EDR-GUI-01 D4), and records the name the key says it acted for
   beside it. The name is never read without a key, so an unauthenticated caller cannot write a
   person into a history. Per-operator key pass-through remains EDR-GUI-01's v2 answer.

### 25.3 Left out on purpose

- The operator name is recorded for bulletins and alias statements only. Every other write still
  records the dashboard's key; the same header is the seam for them (backlog
  `GUI-OPERATOR-ACTOR-1`).
- Settled case signals (`PSIRT-CASE-SIGNAL-RETAIN-1`), Governance's identifier, merge and report
  rows, and the bulletin history have no retention rule; nothing there is pruned.

### 25.4 VM check

Pending: one block after the merge (retention log line and a dry count, the queue gauge, a
short history run, the operator on a bulletin and an alias, the alias tab, and the bulletin
B3 GUI check).

## 26. PSIRT mail to its own list, once a day (2026-12-09)

The owner asked for PSIRT mail and operational mail to reach different lists (2026-12-09).
Operational mail already has its own audience (`THEMIS_COMMUNICATION_DEADLETTER_AUDIENCE`,
default `operations`). The PSIRT summary of section 19 shared the evaluation audience with the
release posture, fix-available and rebuild mails, so it could not go to a list of its own.

1. **New setting** `THEMIS_COMMUNICATION_PSIRT_AUDIENCE` on the Communication node: the governed
   audience the PSIRT summary mail goes to. **Empty = the evaluation audience**, so nothing
   changes until it is set. It is mapped to addresses like every audience, in
   `THEMIS_COMMUNICATION_MAIL_AUDIENCES` (for example `psirt=<psirt-list>`). The startup line
   shows it as `psirt_audience=`.
2. **Only the PSIRT summary moves.** The Teams card still follows the `psirt_associated` route.
   The case notices (section 23, O10) stay webhook only, as answered; they send no mail. No
   event change.
3. **One mail a day** (owner's choice on the card, 2026-12-09: "One 8 AM mail, Teams stays
   hourly"). `THEMIS_COMMUNICATION_PSIRT_MAIL_AT=HH:MM` and `THEMIS_COMMUNICATION_PSIRT_MAIL_TZ`
   (IANA, default UTC). When set, a release's summary goes out as the Teams card only, at the
   summary's pace, and **one** mail a day at that time carries every summary sent in the day that
   ends at it, all releases, one block per release (counts, then up to 30 lines). A day with
   nothing new sends no mail. Empty = a mail with every summary, as before.
4. **Readings.** The day is the window (slot minus one day, slot], read by when a summary went,
   so a tie is in exactly one daily mail and a release that waited for its name is in the mail of
   the day it was finally named. The mail is keyed on the day (`psirt-daily:YYYY-MM-DD`), so a
   restart, or a pass a few minutes late, cannot send it twice. A sent notice now keeps the name
   its summary said (`release_label`, Communication migration 14), so the mail never asks the
   Registry again and never names a release blind. A wrong time or zone is named at ERROR on
   startup and the mail goes with every summary: a setting mistake never silences PSIRT mail.
5. **VM check:** set the audience, its mail line and the daily time, restart Communication,
   read the startup line (`psirt_audience=`, `psirt_mail_at=`), see that hourly summaries make
   webhook intents only, and the next morning one mail intent `psirt-daily:<day>` to the new
   audience.

### 26.1 VM check (2026-12-09 / 2026-12-10): PASSED

1. Settings read on start: `psirt_audience="psirt" psirt_mail_at="08:00" psirt_mail_tz="Asia/Kolkata"`;
   Communication migration 14 applied, not dirty.
2. On the first start after the switch the mail of that day's slot (`psirt-daily:2026-12-09`) was
   sent at once, covering the summaries sent before the switch: expected (reading 4).
3. From then on the hourly summaries made Teams cards only (98 webhook intents, all delivered).
4. At 08:04 IST on 2026-12-10 one mail `psirt-daily:2026-12-10` to `psirt` was recorded and
   delivered: 2,967 ties over 42 releases, subject "Themis PSIRT daily: 2967 change(s) on 42
   release(s), 2026-12-10".
5. **Lesson:** the mail relay accepted the mail but the owner's PSIRT distribution list rejected
   it, because it took no mail from the tool's sender. Themis showed `delivered`, which is all an
   SMTP sender can know. The list was opened to the tool's mail, and the day's mail was sent again
   by setting its intent back to `pending` (the API retry refuses a delivered intent). A new mail
   audience that is a distribution list must accept mail from the relay before it is used.
6. One release had 2,665 of the day's ties. Not traced here; the mail caps each release at 30 lines.

### 26.2 Tables per release and new CVEs tied to nothing (2026-12-11)

The owner found the daily mail hard to read (one line per tie, the component and its version
inside a sentence) and asked two things on 2026-12-11: a table per release with the CVE, the
component and the component's version as columns; and the latest CVEs Themis found that are tied
to none of the releases. On the card the owner chose the floor "Critical and High".

1. **A table per release.** Columns: CVE, Component, Version, Verdict. The component and its
   version are read from the stored tie's evidence (the purl: name after the last `/`, version
   after the last `@`; other evidence: its first word, no version). Since 2026-12-23 (owner's
   ask) the CVEs that hit the same component, version and verdict are ONE row, all of them in
   the CVE column in CVE-number order ("stdlib 1.27.4 affected" with its six CVEs, not six
   rows); components whose CVE list, version and verdict are all the same then share a row and
   list their names together (for example `glibc, glibc-common`). Rows sort by their first CVE,
   then version, verdict, components. (Before: one row per CVE, version and verdict.) At most 50 rows per release; the rest
   is counted ("... and N more row(s)"). The verdict reads: the version-range answer of a match
   ("affected", "not affected", "cannot tell"), "now X (was Y)" for a verdict that got worse,
   "tied by name, not judged" for a candidate, with "; sent again" when an admin re-announced.
   Since 2026-12-30 (owner's question: "why is the same CVE under affected and tied by name?") a
   candidate row is left out, and not counted, when the same daily mail holds the engine's match for
   the same release, CVE, component and version. D9 tells both states of one tie, the confirmed
   name and then the match, and with cards fetched by themselves both fall in one day; the match
   is the newer and stronger word. A candidate the engine has not judged, one newer than the
   match, and one an admin sent again, stay. Only the daily mail changes: the hourly summary
   (webhook), the events and their history still tell both.
2. **HTML and plain text.** The mail is sent as `multipart/alternative`: the plain text first
   (same rows, `CVE | component | version | verdict`), the HTML second (inline-styled tables, every
   value escaped). The intent payload carries both: an optional header line
   `X-Themis-HTML-Bytes: N` after the subject says the first N bytes of the body are the HTML. A
   payload without that line is read as before; any other sender (Jira, webhook) sees the text
   only. Only the daily PSIRT mail sets it.
3. **New CVEs tied to nothing.** A second part lists the CVEs published in the mail's day at
   High or above (a score, or a vendor's word when no source scores it: section 17, O14) with no
   match to any component. It is read from Knowledge's PSIRT alert
   (`GET /psirt/alerts?min_severity=high&window=published`, alerts with no `matches`) by a new
   Communication read client (`THEMIS_KNOWLEDGE_URL`, default `http://localhost:8085`, key
   `THEMIS_API_KEY`, read scope). Columns: CVE, Severity, Score, Published, Summary (one line, at
   most 200 characters); highest score first; at most 100, the rest counted. "Tied to nothing"
   means no component name matched: a person may still find a product affected; the mail says so.
4. **A failed read is said, never hidden.** If Knowledge cannot be read, or answers that it could
   not read the estate (`estate_unavailable`, when every CVE would look untied), the part says
   "This part is missing: ..." and the reason. It never reads as "none". A day with no tie but
   with new untied CVEs still sends the mail; the subject then adds ", K new untied CVE(s)".
5. **No migration, no event change.** Only the Communication node changes. Only the daily mail
   (section 26 item 3) has the second part; with `THEMIS_COMMUNICATION_PSIRT_MAIL_AT` empty, the
   per-summary mail is unchanged.
6. **VM check:** pull, build, restart Communication; read the startup line (`knowledge_url=`);
   the next morning's mail shows the tables and the untied part. To see it at once, the day's
   mail intent can be set back to `pending` and its payload rendered again (block in the thread).

### 26.3 New CVEs tied by a name only are said in the daily mail (2026-12-28)

Found on the estate, 2026-12-28. The owner got three daily mails with no release table and asked
whether new CVEs had stopped. Nothing had stopped: the sources were read, the outbox was empty,
every reader was at the newest event, and the matching pass ran. In those days the matching made
126 and 691 new ties, all on rung 4 (a name that looks alike), and none on rungs 1 to 3; the
vendor published no advisory in the holiday days.

The gap was in what the mail says. A rung 4 tie is never announced (D9) and nothing is fetched or
judged for it until a person asks (D5), so it is in no release table. The untied part lists only
CVEs with no match at all, so a CVE with a name-only match was not there either. Such a CVE was
in no part of the mail, and a quiet mail read as "nothing new" while work waited for a person.

Decision (owner's go, 2026-12-28): the daily mail gets a third part, before the untied one: the
CVEs published in the mail's day at High or above whose every match is on rung 4. It states how
many wait for a person and lists them (CVE, severity, score, published, the components the name
looks like as "product: component"), at most 50; the count stays whole and is in the subject.

- It is read from the same `GET /psirt/alerts` answer the untied part reads. No API change, no
  new table, no new setting.
- A day with only such CVEs now sends the mail.
- A read that fails says "This part is missing" and never "none"; alone it sends no mail.
- A CVE with any match on rungs 1 to 3 is left out of this part: the engine answers for it and
  the release's table tells it.
- The part tells and decides nothing. A rung 4 tie stays unannounced on the event path, and the
  Teams card is unchanged.

Not done here: the count of ALL name-only ties in force, whatever their CVE's date and severity
(backlog `PSIRT-MAIL-NAME-TOTAL-1`); it needs a new read on Knowledge.

VM check: pending-tests section 3g.

## Appendix A — Review record

Traceability kept out of the decisions, on the owner's editorial note of revision 10. **Nothing
here is a contract**; section 4 is.

### A.1 The Knowledge-paths question (rounds 4 and 5)

Kept out of the decisions above on the owner's editorial note of revision 6: the ADR carries
decisions, rationale and constraints, and this is a review dispute. It is kept because the
distinction it turns on — the frozen PoC tree versus the greenfield tree — is load-bearing for
every path this record cites, and because the question was raised twice.

**The claim.** The fourth and fifth independent design reviews each held that this record cites
greenfield Knowledge artifacts that are not in the repository; the fifth put it most strongly as
"there is no `internal/knowledge/app/` directory or `psirt.go` in the repository" and "no
Knowledge store migrations directory is present".

**The verification.** All of them are in committed `HEAD` and identically on `main`;
`internal/knowledge` holds **242 tracked files** on both. At `HEAD` = `572c8bc0`, branch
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

| Doubted | Exists at | Evidence beyond existence |
| --- | --- | --- |
| A Knowledge store **migrations directory** | `internal/knowledge/adapters/store/migrations/` | 14 migrations, `000001`-`000014`. `000007_match_verdict.up.sql` adds `verdict_state`, `verdict_grade`, `verdict_reason`, `verdict_card_version` to `faultline_matches`, citing EDR-VERDICT-01 D2/D6 in its own header; the context also owns `000009_match_verdict_generation` and `000012_match_verdict_behind` |
| A Knowledge **store package** with `schemaRefByEventType` | `internal/knowledge/adapters/store/store.go` | The map pins nine event types; `schemaRefFor` reads it to stamp `schema_ref` at both outbox writes (the writes also stamp `uuid.NewString()` as the envelope id, which is what D9's dedup paragraph rests on) |
| A Knowledge **event-schema directory** | `internal/knowledge/adapters/store/schemas/` | Nine checked-in `knowledge.*.v1.schema.json` files, one per mapped type — `component_matched`, `component_retired`, `component_verdict_changed`, `faultline_{created,enriched,matured,superseded}`, `fix_published`, `release_correlation_completed` |
| A Knowledge **app ring** with `psirt.go` | `internal/knowledge/app/psirt.go` | 454 lines; `fillFromCVEOrg` holds the score-descending sort D3.7 quotes, and `PSIRTMaxCVEOrgLookups` / `PSIRTLookupBudget` are the 200-cap and 20-second budget section 1 reports |
| A Knowledge **domain** `verdict.go` | `internal/knowledge/domain/verdict.go` | `VerdictState` with `VerdictOpen` / `VerdictClearedVendorFix`, and `IsOpen()` returning true for everything but `cleared_vendor_fix` — the fail-safe D5 maps "cannot tell" onto |
| A greenfield **NVD client** | `internal/knowledge/adapters/feed/nvd_client.go` | `const nvdPublishedPageSize = 200` at line 561 — the identifier section 1 cites, defined **only** here |

**The trap.** The fifth review's NVD finding says "the only visible NVD client is under the frozen
monolith path `internal/adapter/nvd/`". Both clients exist — which is the hazard CLAUDE.md opens
with, *two code trees at once, know which one you are in*:

| Tree | NVD client | Standing |
| --- | --- | --- |
| Frozen PoC (v0.3.x) | `internal/adapter/nvd/client.go` + `ratelimit.go` | Reference only. Never modified (its one sanctioned exception is the CVSS-4.0 fix) |
| Greenfield (go-forward) | `internal/knowledge/adapters/feed/nvd_client.go` + `nvd.go` | What this record designs against |

Finding the frozen one and concluding the greenfield one is absent turns on one letter in the ring
name — `internal/adapter/…` is frozen, `internal/knowledge/adapters/…` is greenfield — and it
reverses the authority CLAUDE.md sets, because the frozen tree is the one that may **not** be
built on. A near-collision of the same kind explains the schema-directory finding: Governance and
Communication do own `adapters/store/schemas/` directories, as the fifth review says, and so does
Knowledge; a search that stopped at the first two would report the third missing.

**Outcome.** No decision changed in revisions 6 or 7 on account of these findings. What the
dispute produced is the path-authority convention in section 3.2's note, which is the part worth
keeping in the ADR.

### A.2 The review rounds in detail

The per-round narratives, as each revision recorded them, kept verbatim so the record of what
each round said is not rewritten by later ones. **Nothing here is the current contract** — where
a narrative and section 4 differ, section 4 is right, because a later round may have changed it.
The policy answers quoted in rounds 1 and 2 are reproduced in **section 3.1**, which is their
live version (P-3 is struck there, replaced by P-7).

#### Round 1 — the review of revision 1 (2026-12-01)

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
| P-3 | Who joins source records into one issue | ~~A link the source itself states is joined automatically; any other join waits for a person.~~ **Replaced by P-7.** Every join can be undone |
| P-4 | When a case can be closed | **The case owner closes it, with a guard:** refused while a linked Finding is undecided or an affected one has no ticket linked. Open tickets do not block |
| P-5 | A customer report with no CVE | **The issue and its case are created in one step** when a person files it. A later CVE or advisory is joined to it |

#### Round 2 — the review of revision 2 (2026-12-01)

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

#### Round 3 — the review of revision 3 (2026-12-01)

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

#### Round 4 — the review of revision 4 (2026-12-01)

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
once in **Appendix A** rather than kept in two tables that would drift apart.

**The one change made because of it.** Two different contexts each own a migration numbered
`000012`: Knowledge's is `000012_match_verdict_behind`, Governance's is `000012_component_verdict`.
Revision 4 cited Knowledge's `000007` and Governance's `000012` in adjacent rows of one table,
which reads as a single sequence if the context prefix is skipped. Migration numbers are **per
context** and are only ever unique within one — so every migration citation in this record now
carries its full path, not its number. No decision moved.

**No new owner choices in this revision.** The casing correction is a convention already fixed
by EDR-DELIVERY-01 M2-2, not a choice; the dedup clarification states a property of the existing
schema. O7 and O8 stand as raised in revision 4, unanswered. O1-O6 are untouched.

#### Round 5 — the review of revision 5 (2026-12-01)

Revision 5 went to the independent design review. Disposition: **REJECT**, on five findings that
were one finding: that this record cites greenfield Knowledge artifacts — migrations, the store's
schema map, app code, the feed client, the domain verdict — which are "not present in this
repository". **They are present**, in committed `HEAD` and identically on `main`. No decision
changed, because nothing in the design was wrong.

The verification, the per-path evidence and the two-trees trap that most likely caused the
misreading are in **Appendix A**, moved there on the owner's editorial note of revision 6: an
ADR should carry decisions, rationale and constraints, not an extended review dispute. What stays
in the ADR is the rule the dispute produced:

**Path-authority convention.** Every path this record names is a **full path from the repository
root**, and every migration is cited by full path rather than by number — numbers are per context
and unique only within one. A path under `internal/<context>/{domain,app,adapters}` is greenfield
and current; the frozen `internal/{domain,usecase,adapter,infrastructure}` tree is never cited
for a go-forward statement, and if it is cited at all it is labelled frozen in the same sentence.
A citation is checked with `git ls-tree -r --name-only HEAD -- <path>`, not with a directory
listing or an editor's file tree, either of which can be stale or scoped.

**No new owner choices in this revision**, and no decision is touched. O7 and O8 stand as raised
in revision 4, unanswered; O1-O6 are untouched.

#### Round 6 — the owner's review of revision 6 (2026-12-02)

The owner reviewed revision 6 directly. Disposition: **revise before approval — core architecture
retained.** Accepted outright: the responsibility boundaries, the three identities, append-only
source history with source-specific scores, human authority over issue correlation, aliases kept
apart from correlation, the matching ladder, the engine's authority over version applicability,
the independent PSIRT Case, the case-opening rule and the closure requirements. Sent back:
ingestion/history, association/notification and the candidate-to-card workflow — **three contract
defects, all of them mine, two of which would have misbehaved under normal operation.**

| Owner finding | Settled as | Where |
| --- | --- | --- |
| **P1 — the source digest includes mutable observation metadata.** D3 defined the version as the digest of "the fields listed in D2", and that list held `last_seen_at` and the enrichment state. `last_seen_at` moves on every read ⇒ every poll of an unchanged record manufactures a revision, which is precisely what D3's own unchanged-read rule says must not happen | D2's fields are split into **class 1, source-stated content** and **class 2, Themis observation metadata**. The digest covers class 1 only; class 2 updates in place and never opens a revision. A canonical serialization is pinned so the digest is deterministic, and the class test is stated for fields added later | D2, D3.3 |
| **P1 — the notification cannot handle state escalation.** D9 published on the association row's creation and said a later rung change publishes nothing. With O7 making rung 1 and rung 3 the eligible states, a rung-4 candidate later confirmed to rung 3 — or judged to rung 1 — would never notify anyone | The event fires on **first entry into a notification-eligible state**, not on row creation. The idempotency key becomes the transition: a state-entry table keyed `(association_id, state_key)`, written in the same transaction as the state change, with the outbox note on that transaction. Creation needs no special case — a match born eligible announces on its creating transaction | D9, O7 |
| **P1 — the gathering rule contradicts O3.** D5 said "a confirmed alias decides that the card is fetched", which is rung 3 only; O3 has rungs 2 and 3 both gathering, and rung 2 is package identity, not an alias | D5 now states the policy per rung in a table — rung 2 automatic, rung 3 automatic, rung 4 waits for a person — matching O3, with gathering explicitly fetching and never judging | D5, O3 |
| P2 — the world index is described as one row per *published* CVE, yet an advisory may create a row before any source publishes | The index is **one row per known CVE identifier**. Who first named it and each source's publication status are attributes of the line, not conditions of its existence, so identity never depends on one source's publication sequence | D2 |
| P2 — the case hierarchy draws a Finding under every release exposure, though D5 and D7 allow exposures without one | The two lower levels are drawn **optional**, with the four relationship rules spelled out: a candidate exposure has no Finding, the Finding is created or linked over the existing Governance event path, a Position exists only under a Finding, and a candidate is never an affected release | D7 |
| P2 — report intake has one path but needs two; "creates the issue and its case in the same step" is only true of a genuinely new issue | Two paths in a table. New issue ⇒ create the issue, the report as its first source record, and its case in one step (P-5 stands). Existing issue ⇒ attach the report as a new source record on a person's approval, **no second case**; a closed case reopens on the new evidence | D15 |
| P2 — case merge and `duplicate` closure have no defined relationship, especially once both cases are already open | Specified: the invariant is one **open** case per issue; a merge records the duplication and raises a consolidation task but **never closes a case by itself** (D14 reserves closing for a named person); consolidating links what the survivor lacks and closes the duplicate as `duplicate`; nothing is moved or deleted, so a D12 split reverses cleanly; Findings are untouched | D14 |

The owner's five further clarifications, all taken: ordering when `modified` is missing (D3.3 —
`modified`, then `published`, then `first_seen_at`, and an absent timestamp never displaces a
present one); the Overview distinguishing the **engine verdict** from the **authorised Position**
as two filter families that may disagree (D8); what happens when Communication cannot resolve the
release identity (D9 — retried, never dropped, never sent blind, and deliberately the opposite of
the blast-radius seam's fail-safe default); duplicate-case consolidation against the one-case
invariant (D14, above); and retention protecting **source records and history referenced by an
active issue correlation**, not only index rows tied to candidates and cases (O1, O5).

**No new owner choices.** Three proposals are sharpened where the owner said what they must
cover — O1, O5 and O7 — which is not the same as answering them; see section 5. The owner's P1 on
gathering restates O3's proposal as the required behaviour, and D5 is written to match it, but O3
stays open and is confirmed at I4 like the rest.

#### Round 7 — the owner's review of revision 7 (2026-12-02)

The owner reviewed revision 7. Disposition: **revise before approval — core architecture
retained**, with the three P1 corrections of revision 7 confirmed as landed and consistent. Four
findings remain, all of them **edge-case lifecycle contracts and data integrity, not
architectural direction**, and the owner asked for a revision that addresses only these. That is
what revision 8 is: no decision outside the four is touched.

| Owner finding | Settled as | Where |
| --- | --- | --- |
| **P1 — a customer report attached to an existing issue may have no case to attach to.** D15's existing-issue path assumed the issue already had one. Nothing guarantees it: an issue born from a discovered CVE that misses D13's automatic rule — which is narrow and engine-confirmed — and that nobody opened by hand has no case, so a report could enter with no investigation at all | The existing-issue path now has **three branches**: open case ⇒ attach to it; closed case ⇒ attach and reopen; **no case ⇒ attach, and a person opens the case** as an explicit recorded act under D13, with the issue carrying `case_required` and standing in the investigation queue until they do. Intake never opens a case by itself — correlating a report and deciding to investigate it are two acts, possibly by two people — and it never swallows the report either. This is the owner's recommendation, taken | D15 |
| **P2 — consolidation needs an explicit workstream-linking rule.** "The survivor gains a workstream for every product it lacked and an exposure for every release the other covered" did not say that a release joins the survivor's **existing** workstream for that product. Case A has Product X / Release 1, case B has Product X / Release 2, A survives | Four ordered rules: a workstream is created **only** when the survivor has none for that product; a missing exposure is added to the **corresponding surviving workstream** (Release 2 under A's existing Product X workstream, not a second one); the duplicate keeps its own workstreams and exposures as the historical record; every added link records the consolidation and the case it came from. One workstream per product (D7) is preserved and nothing is moved or deleted | D14 |
| **P2 — digest canonicalization loses timestamp precision.** "RFC 3339 in UTC at second precision" **truncates**, so two statements differing only in a sub-second `modified` digest identically and the second reads as an unchanged re-read — losing a revision in the field most likely to be the only one that moved | **Normalize the zone, never the precision**: convert to UTC and keep the instant exactly as stated, fractional seconds included; whole seconds stay whole seconds. The only fraction normalization is stripping trailing zeros, so one instant written two ways digests once. The test vectors now cover several fractional precisions, trailing-zero variants, and two offsets naming one instant — which must collapse — against two instants a millisecond apart, which must not | D3.3 |
| **P2 — state-entry notification needs a lifecycle boundary.** With the key `(association_id, state_key)` and seeding at switch-on, a stale entry could suppress a legitimate notification for a genuinely new association | Association identity is **stable for the association's lifetime** — assigned at creation, unchanged by rung, retirement or reactivation. Retirement **marks** the row and keeps the id, on the repository's existing retirement semantics (`retired_at`, NULL = active: "retirement is a PROJECTION change, not an erasure"), so the notification history survives with it; reactivation keeps that history, which is the owner's stated default with the alternative recorded under O7. A genuinely new `(index row, release, component)` gets a **new id and an empty history**, so its first eligible state announces normally | D9, O7 |

**No new owner choices.** The owner's closing note — that O1 to O8 remain open and are not
resolved by having their proposals written down — is now stated in section 5, with the step at
which each is confirmed. The reactivation default of the fourth finding is recorded as a third
sub-question under O7 rather than as a new choice, because it is the same policy family as the
flapping question already there: how much a returning association should say.

#### Round 9 — the owner's review of revision 9 (2026-12-02)

The owner reviewed revision 9. Disposition: **revise before design approval — core architecture
retained**, with the revision-9 dependency disclosure assessed as correct and to be kept. Two
**contract gaps**, both P1, neither reopening the architecture or the sequence; one P2. The owner
scoped the revision to exactly these three and told it not to redesign the ingestion worker,
change the ladder, reopen the case model, or resolve O1-O8 by implication. Revision 10 is that.

| Owner finding | Settled as | Where |
| --- | --- | --- |
| **P1 — one advisory can name many CVEs, and the source-record model did not express it.** D2 said "the CVE id it names when it names one" — true of an NVD or CVE.org record, insufficient for a vendor advisory. `ADV-2026-001` naming CVE-A, CVE-B and CVE-C is one record with one vendor id, and the index needs three lines. The singular wording could yield three copies of the advisory, or only its first CVE kept | The cardinality is stated: **source record → CVE is zero, one or many; CVE line → source records is many**. The advisory is never copied — identity stays `(source, source_id)`, one history — and each `(cve_id, source, source_id)` link records which **statement** asserted it. Because the named set is class-1 content it is inside the digest, so a revision is a new statement: an added CVE gains a link and a line if new, a dropped CVE loses the link **from the current projection only** while the superseded statement keeps it, the line is never deleted, and only the affected lines are rebuilt. Zero is deliberate — a report or an advisory naming no CVE is the source record an issue without a CVE (D11, D15) is built on | D2, D3 item 9 |
| **P1 — "no active Finding" was ambiguous for an occurrence that already has one.** It could read as "do not create one", "deactivate the existing one", or "drop it from a queue" — materially different, and the second would let an engine verdict delete a Finding, close a Case or overwrite a Position | Split in two. **No Finding exists** ⇒ a not-affected result does not create one, and the occurrence is still *recorded with its verdict*, because EDR-VERDICT-01 D2 exists so "checked and fine" stays distinguishable from "never looked". **A Finding exists** ⇒ it is **retained with its history**; the verdict is mirrored through `knowledge.component_verdict_changed` and nothing else happens — no deletion, no archival, no Case closure, no Position change. Queue visibility is **derived at read time** from the open-carrier set (EDR-VERDICT-01 D7), so the Finding leaving the queue is a consequence of the verdict rather than an act on the Finding, and it reverses if the verdict reopens. D7's optional levels are marked "not yet, never no longer"; D8 says the queue filter is a view moving, not a decision | D5, D7, D8 |
| **P2 — state that PSIRT completeness depends on the two inherited defects** being resolved or explicitly accepted; a clean Overview is not proof of correct classification or a current mirror | Stated in both places the owner offered. §2 carries the consequence; D8 says what the view claims about itself and what each defect bounds — `KN-CLAIM-1` means an empty queue does not mean nothing is exposed, `GOV-MIRROR-1` means a row's absence may be the projection's lag — and applies the view's own standing rule to itself: a list is never presented as complete when it is not | §2, D8 |

**One new owner choice, O9.** The owner's P2 turns on "resolution or **explicit acceptance**", and
acceptance has to be a recorded act by someone at some gate or the caveat has no owner. Whether
I6 ships with its completeness qualified or waits for the two fixes is therefore put to the owner
(recommendation: ship with the qualification shown), confirmed at I6, and it pre-empts neither
fix — those stay with EDR-CORRELATION-01's classifier and EDR-VERDICT-01's reconciliation. The
two P1 corrections are **not** choices: one is a data-model contract, the other a lifecycle
clarification, and both are settled in section 4.

**The approval gate, restated from the owner's review:** with these corrections the owner would
approve the **design baseline only**, subject to the open owner choices and to the separate
domain-model approvals at I1, I3, I4, I5 and I9. **Implementation stays unauthorised** until the
relevant step receives explicit approval.

#### Round 10 — the owner's review of revision 10 (2026-12-02)

A whole-document review, not a check of the three revision-10 changes: revision history and
framing through D1-D15, all nine open choices, the sequence and Appendix A. Disposition:
**revise before design approval — core architecture coherent.** The three revision-9 corrections
were confirmed as landed. **Twelve findings**, four P1, scoped to "these and nothing else", with
the architecture explicitly frozen: the ladder, the Case model, human correlation authority and
the engine-verdict/Position separation stay shut.

| | Owner finding | Settled as | Where |
| --- | --- | --- | --- |
| P1 | **Q1 and Q4 are narrower than the agreed scope.** Q1 read reports and non-CVE issues as "later"; Q4 read remediation as "stays in the ticket system". D7 and D15 already implement the broader scope, so the framing contradicted the decisions it is read against | Both amended, with the earlier wording kept visible. Q1 separates **scope** (CVEs, advisories, reports, non-CVE issues — all intended from the outset) from **sequencing** (I9 delivers the last two). Q4 says Themis owns the PSIRT lifecycle — investigation, ownership, assessment, remediation **coordination**, ticket linkage, workstream progress, closure — while the ticket system **executes** remediation. No decision in section 4 changed | §3 |
| P1 | **A verdict can change while the rung does not, so no notification is sent.** `cannot_tell → affected` after an advisory supplies the range, or `not_affected → affected` after a new SBOM, both leave the association at rung 1 with `match` already recorded — the most important transition was unreachable | A second notification family on the same event: `verdict:<status>@<generation>`, where generation is the card version the occurrence was judged against (`verdict_card_version`, EDR-VERDICT-01 D6). A re-judgement reaching the same status against the same evidence writes nothing; a flip on **new** evidence announces once. Eligibility (proposal: escalations only) is O7's. Published by the same transaction that emits `component_verdict_changed`, so the mirror and the notification stay independent | D9, O7 |
| P1 | **The assertion link had no statement identity.** "Records which statement asserted it" did not say what names a statement — and the digest cannot, since D3.3 makes a revert a new statement with a repeated digest | An immutable **`statement_id`** per history row, never derived from content; append-only **assertion records** `(statement_id, cve_id)`; **current links** as a projection over each record's current statement. Add/remove/re-add is three assertions and one current link. Several sources naming one CVE is not a contest — each contributes its own link, side by side, as D2 always had it | D2 |
| P1 | **New-report intake did not say where the named product, release and component go**, while the existing-issue path did — so a new case could have nothing under it | The new-issue path creates the **workstream** and the **release exposure** the report names, with evidence kind **`report`**; neither named ⇒ the case exists with nothing below it, which D7's optional levels already allow. A report-sourced exposure is unconfirmed, carries no version verdict and opens no Finding: **a customer-provided component name is never an engine-confirmed match** | D7, D15 |
| P2 | Case closure said nothing about unfinished workstreams, so a case could close `closed` over an `open` workstream | A workstream need not be `done`, but **every one must be explicitly accounted for**: a recorded disposition and reason per unfinished workstream, and Themis refuses the close until then. A closed case shows which closed `done` and which closed with a disposition | D14 |
| P2 | The open-case count silently meant a deduplicated view during a duplicate pair | Four separate counters: **open cases** (records), **issues with an open case**, **consolidations outstanding**, **issues awaiting a case**. Collapsing any would hide a work item in the state where it needs doing | D8, D14 |
| P2 | Once-per-state suppression had no escape for an association reactivated with materially changed evidence | Two bounded operations: an **`admin`**-scoped **explicit re-announce**, audited with actor, time and a required reason; and a **new evidence generation**, which reopens the verdict family by itself. No automatic reactivation re-announce, no bulk pass | D9, O7 |
| P2 | Registry retry-forever had no permanent-failure path, so an unresolvable release id blocks its subject invisibly | The event stays durable; the unresolved id, reason and **failure age** surface on the health read; an authorised operator may **repair** the reference or **explicitly resolve** it as undeliverable, both audited; **no automatic expiry**. The no-blind-send rule is untouched | D9 |
| P2 | The `state_key` examples covered only two states, so a later O7 change could replay history | The vocabulary is closed and complete — `match`, `candidate:2`, `candidate:3`, `candidate:4`, plus the verdict family — and **eligibility decides whether an entry publishes, never whether it exists**. Seeding covers every existing association's current association state and current verdict | D9 |
| P2 | The queue is described per Finding and the verdict per occurrence, with the join left implicit | Stated: the Finding stays **one aggregate**; each occurrence is mirrored independently and idempotently; queue membership is **recomputed from the complete current carrier set**, never from a delta; reopening one occurrence creates no duplicate Finding and resets no Position | D5 |
| P2 | "Different instants always digest differently" outran the stated representation | Accepted syntax **RFC 3339**, supported precision **nanoseconds**. Finer precision, unparseable values and leap seconds are **preserved verbatim** and digested as given rather than normalized. **The digest never improves on what the source said** | D3.3 |
| P2 | Absence from a feed was not distinguished from withdrawal | **Absence is never withdrawal.** Only an explicit source status or a defined source-specific reconciliation rule may change a record's status; a missing record keeps its statement and simply stops advancing `last_seen_at`; coverage and record lifecycle are separate axes | D3.6 |

**No new owner choice.** Two findings touch notification policy and both are folded into **O7**,
which already owns it — verdict-transition eligibility and whether an explicit re-announce should
exist. **O9 is sharpened** on the owner's own distinction: shipping a qualified Overview is a
**product-release** decision, accepting the inherited limitation is a **governance** decision,
neither resolves `KN-CLAIM-1` or `GOV-MIRROR-1`, and an acceptance must name the accountable
owner, the limitation and a **review or expiry condition** — without the last it is an indefinite
disclaimer. O1-O8 are untouched and unanswered.

**Editorial, also taken.** The revision history was restating the same conclusions in three
places. Section 3 now holds the policy answers and a one-row-per-round history table pointing at
the contract; the per-round narratives live here in A.2. The contract is section 4, and a reader
no longer reconstructs it from the history.

#### Round 11 — the owner's review of revision 11 (2026-12-02)

A second whole-document review. Disposition: **revise before approval — core architecture
retained.** Eleven of the twelve revision-10 corrections were assessed **resolved**; two were
"resolved, with a gap". **Five findings, one P1**, scoped to a focused revision 12 with the
architecture explicitly frozen and no previously settled decision reopened.

| | Owner finding | Settled as | Where |
| --- | --- | --- | --- |
| P1 | **The verdict-notification generation does not identify the complete assessment evidence.** Revision 11 made the generation `verdict_card_version`, but a verdict depends on the inventory as much as the card. Counterexample: component `1.0` ⇒ affected, new SBOM `2.0` ⇒ not_affected, another SBOM back to `1.0` ⇒ affected — the key `verdict:affected@C1` already exists, so the third, genuine transition is suppressed, invalidating the guarantee revision 11 was written to make | An **`assessment_generation`** identifying the whole input set: the card version, the **verdict-logic generation** (`verdict_generation`, which exists because a code change advances no data version), the component **as the assessed inventory states it** (`component_purl/name/version/ecosystem/source`), and the **SBOM/evidence id** that stated it — the one new field. It is **minted monotonically, never derived from content**: a content digest would make the third assessment's generation equal the first's and suppress it again, the same trap D3.3 already avoids by giving a statement an id distinct from its digest. On each assessment the input digest is compared with the occurrence's own persisted one; equal and status unchanged ⇒ nothing at all; otherwise mint, store, enter the state and write the outbox note in one transaction — so retries are idempotent by construction, with no second dedup table. Both of the owner's requirements hold: unchanged recalculation is silent, and a materially changed assessment returning to a previous status announces | D9 |
| P2 | **Reports and non-CVE issues had no notification contract.** D9's event requires `cve` and describes an *association*, while Q1 now puts reports and non-CVE issues in scope — so Communication was said to own PSIRT notification with those paths unspecified | A **Governance** family, because these are Case-lifecycle facts and not associations: `governance.psirt_case_opened.v1` · `_reopened` · `_required` · `_closed`, with the triggering transition for each. Widening `psirt_associated` was rejected — a case opening is not an association and an issue with no CVE cannot fill the field it requires. Three consequences are all reuse: **no new subscription** (Communication already consumes the governance stream), dedup and retry are the existing envelope-id and intent-key paths, and no generation marker is needed because a closure is a discrete act, not a recomputation. Audience and eligibility became **O10**, deliberately separate from O7 | D9, §5 |
| P2 | **Report intake left three input combinations undefined** — release without product, product and release without component, component without release | All six defined, none rejected, under two rules: **resolving through Registry's own graph is not invention** (a release id yields its product, which Registry owns), and **never manufacture upward from a name** (a component name implies no release). So release-only resolves its product; product-and-release gives an **incomplete exposure** awaiting investigation; component-only creates nothing and is kept as **unstructured report evidence**, verbatim. Nothing the reporter wrote is discarded, and no product or release is manufactured from a component name | D15 |
| P2 | **The workstream closure disposition had no lifecycle** — current state or closure record, editable or not, cleared by reopening or not, resumable, and whose authority | A **versioned closure decision, distinct from the workstream's progress state**: append-only and never edited (a correction is a new version); a reopening **supersedes** it and keeps it as history rather than clearing it; the workstream **resumes on the same row** — one workstream per product, so a product's history stays in one place; the **case owner records it** because closing is their act, with the workstream owner's reason named as its source when supplied | D14 |
| P2 | **A disproved report-sourced exposure had no outcome.** Revision 11 said "an engine match or a person records otherwise" and defined only the first | Four outcomes — confirmed by the engine, corrected, disproved, still open — each recorded with actor, time and reason. Retirement **marks** the row, never deletes it. The safety rule is the one the owner asked for: retiring a report-sourced exposure writes **no verdict**, emits no match or verdict-changed event, **opens no Finding** and **establishes no Position**; a Finding that exists from an independent engine match is **untouched**. A person disproving a report has not produced an engine verdict, and Themis must not manufacture one for them | D7, D15 |

**One new owner choice, O10** — the audience and eligibility of the Case-lifecycle family. It is
kept apart from O7 because the questions differ: O7 governs association noise on the *release*
audience, O10 governs who is told that work has been *assigned*, which is the case owner and the
workstream owners. Answering one must not be read as answering the other. O1 to O9 are untouched
and unanswered; the owner's note that O7 must explicitly settle verdict-transition eligibility,
re-entry, reactivation, audience and the re-announce permission is recorded in O7's own row.

#### Round 12 — the owner's review of revision 12 (2026-12-02)

A consolidated review. Disposition: **core architecture retained, design-baseline approval
recommended** — the first round not to send the record back for a defect. All five revision-11
findings were assessed **resolved**, with the `assessment_generation` correction singled out as
substantive: it "handles a return to previously observed evidence without confusing that return
with an unchanged recalculation". Twelve cross-section consistency checks came back sound. **No
new architectural defect**, and four final clarifications, all about buildability rather than
design.

| | Owner finding | Settled as | Where |
| --- | --- | --- | --- |
| F1 (P1) | **The Case-lifecycle events were named but not specified.** Reusing the Governance stream, envelope ids and intent keys does not specify a payload or a business idempotency boundary — the association event got that precision and this family did not | A per-event contract table: required identifiers, what else each carries, when an actor and reason are required, the **`case_version`** stamp referencing the case's append-only lifecycle history, when each is emitted, and the idempotency boundary. The boundary is **at the write, not the wire**: the command carries the expected `case_version` and is refused on mismatch, so a repeated command cannot become a second transition — which is why this family needs no generation marker, a closure being an act rather than a recomputation. `case_version` plays the role `PositionVersion` already plays in `proposal_accepted.v1`. Schemas under `internal/governance/adapters/store/schemas/`, pinned in that store's `schemaRefByEventType` beside the nineteen events already there. **`psirt_case_required` is the odd one out and says so**: no `case_id` and no version because no case exists, no decider because nobody has taken it on, and it must identify the report and the reason — it is the one event describing an *absence*, and the one whose non-delivery means a customer report sits unworked | D9 |
| F2 (P2) | **The disposition had examples, not a vocabulary.** "Work moved to a ticket", "out of support" and "exposure not confirmed" cannot be told apart by a reporting query over free text | Five fields: **`disposition_code`** (a closed governed set — the only field anything queries), `reason` (free text, required, never parsed), `evidence_refs`, `recorded_by`/`recorded_at`, and the disposition's own `version`. The code set is **the owner's to agree at I9**, not an implementer's to invent; a candidate set is offered there. It is deliberately **separate from D14's `closure_reason`**: one case closing `remediation_in_tickets` can hold one workstream `work_in_tickets` and another `exposure_not_confirmed`, and collapsing the axes loses which product was in which state | D14 |
| F3 (P2) | **Completing an incomplete report exposure had no audit contract.** "A person fills it in" would mutate a row that is evidence of what a customer submitted | Completion is **two facts, not an edit**: the original stays immutable and is marked superseded-by; a **replacement exposure** is created and linked both ways; the act records actor, time, reason and **the source of the component identity**; and completion establishes **no engine verdict and opens no Finding** — only an actual engine association does, so a replacement still carries evidence kind `report` until the engine matches it. The failure forbidden is a record claiming the customer named a component they never named | D15 |
| F4 (P2) | **The consistency boundary named three writes and left out the verdict and the digest**, so an implementer could persist a generation whose verdict never landed, or publish a transition computed from a half-updated assessment | The write set is enumerated — verdict state/grade/reason, both staleness stamps, `assessment_generation`, `assessment_input_digest`, the state-entry row, and both outbox notes — **six items, one transaction, no partial commit**, with the reason no partial state is usable. Concurrency control is **on the occurrence row**, taken for update before the digest comparison so read-compare-mint cannot interleave between the correlation path and the re-judge sweep. And the judging happens **before** the transaction opens: a write transaction held across those reads pins the cluster-wide `pg_snapshot_xmin` horizon and stalls every bus reader (EDR-EVENTBUS-01 D5's read/write phase separation) | D9 |

**One new owner choice, O11**, from the owner's own closing check: whether design-baseline
approval is **conditional** on F1-F4 being incorporated into the implementation contracts they
govern. Recommendation: **conditional, and recorded as conditional** — F1/F2/F3 at I9's
domain-model approval, F4 at I4 and I8 — because the owner's stated concern is exactly the
failure mode of not recording it, where four clarifications are read as permission to proceed.
Section 6 now carries a gate table naming where each is settled.

**On the ten existing choices:** the owner reviewed each and offered a view on every one, while
keeping all ten open. Those views are not written into the proposals — a view is not an answer,
and the standing rule since revision 7 is that nothing here becomes policy by being documented.
The owner's emphasis on **O7** is recorded in its row and in section 5: it has six independent
dimensions and a partial answer leaves implementation decisions unresolved.

#### Round 13 — the owner's review of revision 13 (2026-12-02)

Disposition: **architecture retained, revise narrowly.** F1, F2 and F3 assessed **resolved**; the
eleven cross-section consistency checks sound; no reason found to reopen any settled decision.
**One finding, P1** — and it is a real lost update in the commit protocol revision 13 introduced,
not a wording problem.

| | Owner finding | Settled as | Where |
| --- | --- | --- | --- |
| P1 | **Assessment concurrency can commit a stale verdict.** Revision 13 locked the occurrence row and then compared the computed digest against the **persisted** one, treating any difference as "mint and commit". The owner's interleaving: A reads inventory `1.0` and computes `affected`; B reads `2.0` and computes `not_affected`; B locks and commits generation 2; A locks, sees its digest differ from the persisted one, mints generation 3 and commits `affected`. The estate ends up recording `affected` for a release whose inventory says `2.0`. The lock serialized the writes; the comparison could not tell *"I hold newer inputs"* from *"somebody already wrote newer inputs than mine"* | A **currency check, distinct from the change check.** Each input carries a **monotonic stamp** — the card's `version`, `verdict_generation`, and a new per-release **`inventory_version`** — and each must advance whenever its input's content changes, which is what makes *behind* distinguishable from merely *different*. The protocol becomes: capture the stamps, compute outside the transaction, open and lock, **revalidate that no stamp has advanced** — if one has, **discard the verdict and recompute, writing nothing** — and only then compare the digest for materiality, mint and commit the six writes. The invariant is the owner's: *an assessment may commit only if the input snapshot it evaluated is still the current authoritative snapshot at commit time.* The retry is bounded and falls through to the re-judge sweep rather than spinning, and **I4 ships a concurrency regression** driving exactly that interleaving and asserting the newer verdict survives with no second generation minted | D9, I4 |

**The recurring lesson, now named.** This is the third time the same confusion has produced a
defect in this record: a **digest is an identity, never a currency**. It was why a source
statement needed a `statement_id` beside its digest (D3.3, round 10), why the assessment
generation had to be minted rather than hashed (D9, round 11), and why the post-lock check cannot
be a digest comparison (here). Each was found by a different review; the shape was the same every
time, and it is now stated in D9 so a fourth instance has somewhere to be caught.

**No new owner choice.** The correction is engineering — a commit protocol and a test — and
decides nothing that belongs to the owner. O1 to O11 are untouched and unanswered. The owner's
note that **O11 must remain open until explicitly confirmed**, notwithstanding this record's
recommendation of conditional approval, is recorded in its row.

#### Round 14 — the owner's review of revision 14 (2026-12-02)

Disposition: **architecture retained; the correction directionally sound but not complete.** The
owner accepted the currency-versus-change distinction as the right one — "a digest comparison
alone cannot establish freshness" — and found **one** remaining P1 in the same contract.

| | Owner finding | Settled as | Where |
| --- | --- | --- | --- |
| P1 | **The currency check is sampled, not held.** Revision 14 re-read the input stamps after taking the occurrence lock, which is true at the moment of reading and may be false at the moment of committing: A computes against `inventory_version = 10`, locks, re-reads 10 ✓, another transaction makes 11 authoritative and commits, and A then commits its version-10 verdict. The occurrence lock serializes **assessment writers** and says nothing to the writers that **advance the inputs** | A **shared/exclusive locking protocol spanning both sides.** An assessment takes **shared** locks on the card row and the release's inventory-version row after the occurrence lock and holds them to commit; a writer advancing either stamp must take it **exclusively**, so it blocks. The protocol is written out with a **fixed lock order** (occurrence → card → inventory-version) and the rule that input writers never take occurrence locks, so no cycle and no deadlock; locks are held only across the short write phase, leaving the EDR-EVENTBUS-01 D5 read/write separation intact. A shared lock not obtainable within a bounded wait **discards and retries rather than committing** — the owner's "mark stale" fallback. The **verdict-logic generation needs no lock** because it is a build constant that cannot move inside a running process, and a constant cannot be locked; the rolling-deploy window is recorded as a **stated limitation** rather than claimed closed. That note carries a correction worth keeping: the sweep converges the stored row, but **an event cannot be unsent**, so a stale commit leaves one alert the estate no longer agrees with. "The sweep heals it" is true of the data and false of the people — which is the reason the two row-backed stamps are locked instead of left to converge | D9 |

**Why raising the isolation level is not the answer**, recorded because it is the first thing an
implementer will reach for: under snapshot isolation A simply would not see version 11, and
`SERIALIZABLE` aborts on a **cycle** of read-write dependencies, which a single edge — A reads what
the other writes, the other reads nothing A writes — does not form. The guarantee has to be taken
explicitly, not inferred from a level.

**The test now covers both races and four assertions** (the owner's list): a newer assessment
committing before the older worker locks; an input advancing between the currency check and the
commit; no stale generation minted for a discarded assessment; and bounded retries falling through
to the sweep.

**No new owner choice** — the owner's own disposition records "New owner decisions: None". O1 to
O11 are untouched and unanswered, with O11 still awaiting explicit confirmation and O7 still
needing all six of its dimensions decided.

#### Round 15 — the owner's review of revision 15 (2026-12-02)

Disposition: **substantially improved; one concurrency gap remains.** The owner accepted
revision 15's shared/exclusive protocol as closing the card and inventory race — "a meaningful
correction, not merely a wording change" — and held the deploy window open as **P1** on a
principle worth recording: *the system must enforce the rule, not merely document the
rolling-deployment window as a limitation.* Three findings, no new owner choice.

| | Owner finding | Settled as | Where |
| --- | --- | --- | --- |
| P1 | **A rolling deploy can still commit an obsolete assessment.** Revision 15 excluded `verdict_generation` from the locking protocol because it is a build constant, and recorded the window as a bounded limitation: new binary commits at generation 11, old binary then commits at generation 10, the sweep converges the row, and the notification already sent cannot be unsent. The owner's point is that eventual data convergence does not repair an operator acting on logic the application no longer supports | **The constant stops being a constant.** The authoritative generation moves into a single **`active_verdict_generation` fence row** in Knowledge — a row, therefore lockable, therefore uniform with the card and inventory stamps rather than a special case. The binary's compiled generation becomes a *claim*, not the authority. **Startup:** equal ⇒ assess; greater ⇒ advance the fence in one exclusive transaction, which *is* the deployment transition; **less ⇒ refuse to assess**, serving reads only. **Commit time:** the fence joins the shared locks and the revalidation, so the moment the new binary advances it, every in-flight old-generation assessment **discards at step 5** down the path that already exists. Three consequences stated rather than left to an implementer: the transition prefers a brief **gap in assessment to a wrong commit**; a **rollback refuses to assess** and lowering the fence is an `admin`-scoped audited act with a reason, because re-running superseded logic is a decision and not a deployment side effect; and replicas on one generation never contend | D9 |
| P2 | **Input writers needed an explicit atomicity contract.** Taking the exclusive lock is half of it — committing new content and then advancing the stamp in a *second* transaction would let an assessment read **new content with an old stamp**, re-entering the same hole through the back door | Content and stamp advance **in one transaction**, with the exclusive lock held across the whole of it. Stated per input — and the inventory needed one more sentence, because its content lives in **Evidence** and its stamp in **Knowledge**, and there are no cross-database transactions by EDR-EVENTBUS-01 D3. So the atomicity is **within Knowledge, over Knowledge's own record of which SBOM it assesses against**: the stamp means *"the inventory Knowledge judges from"*, not *"the newest bytes Evidence holds"* — the only thing it could honestly mean and the only thing an assessment needs. Evidence running ahead is **lag, not inconsistency** | D9 |
| P2 | The regression should verify the input-writer contract, and real locking rather than mocks | Eight scenarios now, including lock-before-content, content-and-stamp-together, no partially-updated read, retry against the new snapshot, the fence advance mid-assessment, and a below-fence process running no worker. And it is an **integration test against the embedded PostgreSQL** the repository already uses, because "a test that mocks the lock proves only that the code calls what the test expects; the property under test is a property of the database" | D9, I4 |

**The invariant is now unqualified.** Through revision 15 it held for two of three inputs and was
*bounded* for the third; it now reads for all of them: *an assessment may commit only if the input
snapshot it evaluated — card, inventory and logic — is still the current authoritative snapshot at
commit time.* This was the last place in D9 where the record described a window instead of closing
one.

**No new owner choice.** The owner offered either an enforceable control **or** an explicit
acceptance of the residual risk; the control is provided, so there is nothing to accept. O1 to O11
stay open and unanswered, with O11 still needing explicit confirmation and O7 still needing all
six dimensions decided.

#### Round 16 — the owner's review of revision 16 (2026-12-02)

Disposition: **keep revision 16 as the accepted conditional design baseline; make a narrow
revision 17.** The owner answered **O11** the same day — *"I accept revision 16 as the conditional
design baseline"* — and found no reason to reopen the architecture, the card/inventory locking
protocol, the atomic content-and-stamp contract or the bounded retry. **Two findings.**

| | Owner finding | Settled as | Where |
| --- | --- | --- | --- |
| P1 | **Concurrent deployments can regress the fence.** Revision 16 said a greater generation "advances the fence — one transaction, exclusive lock on the fence row" without binding the *comparison* to the value read **under** that lock. So: generation 11 starts and reads 10; generation 12 starts and reads 10; 12 takes the lock and advances to 12; 11 then takes the lock and, acting on its startup read, writes **11**. Generation 11 may now assess although 12 is authoritative — the obsolete worker the fence was introduced to eliminate, reintroduced by the fence | **Compare-and-advance under the row lock:** `SELECT … FOR UPDATE` the fence row, **re-read** the value under that lock, and branch — less ⇒ advance then assess, equal ⇒ assess, greater ⇒ refuse loudly. The loser of a race **blocks at the `FOR UPDATE`** and so reads the committed value rather than its startup read. The advance also carries `WHERE generation < $implemented`, redundant given the branch and kept deliberately so a regression needs both the predicate and the branch to be wrong; a single conditional `UPDATE` plus a read-back is an acceptable equivalent. **The startup read decides nothing** — at most it is a log line. **No startup path can lower the fence**, because the only `UPDATE` in it can only raise; lowering stays the `admin`-scoped audited act. The **seed race** is settled the same way: a single-row table, one winner on the key, and the loser re-reads the winning row and applies the same comparison rather than retrying or overwriting | D9 |
| P2 | **I0 still asked O11 after it was answered**, and the F1-F4 gate table still framed the condition as a question put at I0 | I0 now **records** the owner's conditional acceptance and identifies the F1-F4 gates; the gate table says F1-F4 **are** mandatory gates on the steps rather than a proposal about how approval might be framed. The historical discussion stays in this appendix | §6 |

**The same defect, a third time, and what that says.** The fence was added in revision 16 to close
a read-then-act window, and arrived with one of its own — after revision 14 fixed the digest
comparison and revision 15 fixed the stamp sampling. Three rounds, three instances of *decide from
what you read before you held the lock*. D9 already names the digest-versus-currency half of this;
the fence correction is the same lesson applied to the fence's own write, and the I4 regression now
carries a scenario for each instance so the fourth has somewhere to be caught.

**No new owner choice.** The correction is a SQL predicate and two test scenarios; the I0 change is
bookkeeping on a decision already taken. **O1 to O10 remain open** at their gates, and **O11 stays
answered** — the baseline is revision 16 as accepted, and revision 17 lands inside F4's existing
condition rather than changing what was accepted.

#### Round 17 — the owner's review of revision 17 (2026-12-02)

Disposition: **revision 17 stays the baseline; change only D9's administrative fence lowering and
the I4/F4 test contract.** One P2, and it is the mirror of the advance-side race the two previous
rounds closed — this time on the operator's path.

| | Owner finding | Settled as | Where |
| --- | --- | --- | --- |
| P2 | **Administrative lowering had no concurrency or deployment contract.** Revision 17 said ordinary startup cannot lower the fence and that rollback is an `admin`-scoped audited act, but specified neither. So: generation 12 is active, an operator lowers to 11 to roll back, a generation-12 process is still running or restarts, and the ordinary *greater ⇒ advance* rule takes the fence straight back to 12 — **the rollback undone by the very generation it was performed to fence out** | Two parts. **(1) The fence records whether its value was chosen deliberately:** a `pinned` flag with `pinned_by`, `pinned_at`, `pinned_reason`. While pinned, **only an exact match may assess and nothing may advance** — a deploy of generation 13 onto a fence pinned at 11 refuses rather than silently undoing the operator's decision, and resuming roll-forward is a second audited act that clears the pin. So a rollback is two deliberate decisions, never one plus a side effect. **(2) The lowering transaction is specified** to the same rigour as startup: `SELECT … FOR UPDATE`, **re-read under the lock**, an **expected-generation check** that refuses a stale command, a refusal if the operation would raise, and the fence change **and its audit row in one transaction** — no state exists in which the fence moved and nothing says who moved it. An in-flight higher-generation assessment needs no new machinery: the operator waits behind its shared lock, and its commit-time revalidation then discards | D9 |

**Which part of the rollback procedure is load-bearing**, stated because the owner's requirement
allows either stopping the superseded processes or preventing them from advancing: the procedure is
**lower-and-pin first, then drain**, and **the pin is the enforcement while the draining is
hygiene** — the design does not depend on the operator stopping anything, since a pinned fence
already denies a higher generation both advancement and assessment. The ordering is not incidental:
pinning first leaves no window in which a restart re-advances the fence, draining first would.

**The I4 regression gains three scenarios** (thirteen in all): a lowering racing a
higher-generation process at **startup**; one racing an assessment **in flight**, asserting the
assessment discards with no verdict and **no notification** from the generation being rolled back;
and a lowering with a **stale expected** generation or one that would **raise**, asserting both are
refused with the fence unchanged and **no audit row written** — a refused operation leaves no trace
of having applied.

**No new owner choice**, and nothing outside D9 and the I4/F4 contract was touched. O1 to O10
remain open at their gates; O11 stays answered; revision 17 remains the accepted conditional
baseline and revision 18 lands inside F4's existing condition.

#### Round 18 — the owner's reviews of the OpenSpec change (2026-12-03)

Disposition: **revision 18 stays the baseline; correct D9's record of the concurrency outcomes
before step I4 is approved.** The reviews were of `openspec/changes/phase3-psirt-intelligence`,
which turned D9 into tasks, and they found that the tasks could not be made to agree with the
record because the record contradicted itself. So the correction is to this document, and the
tasks name it as their prerequisite (4.0 to 4.0b).

| | Owner finding | Settled as | Where |
| --- | --- | --- | --- |
| P1 | **D9 asserted outcomes its locking protocol forbids.** An in-flight assessment was said to discard when an administrative lowering, an input-stamp advance or a fence advance *wants* the row. A transaction that is **waiting** for a lock cannot change a row the assessment already holds `FOR SHARE`, so that assessment revalidates successfully and commits. An earlier round had corrected the lowering alone | One rule for all three races: **whichever transaction takes the contested row first decides the outcome, and a waiting transaction is invisible to the one holding the lock.** An assessment that held the lock commits and is not retroactively stale; one that takes the lock after the change discards | D9 (the lock-order rule, commit-time fencing, the lowering), §6 |
| PSIRT-R7 | The isolation level was inherited from the driver, and the failure paths were undefined | `READ COMMITTED`, stated; a lock timeout discards, a deadlock is a defect and never a commit, a serialization failure cannot arise at this level; every failure path commits nothing | D9 |
| PSIRT-R8 | The seed race named two comparisons; two processes at the **same** generation were unsaid | The loser recognises equality, advances nothing, lowers nothing and assesses; one fence row is not one assessing process | D9, case 6c-iii |
| PSIRT-R9 | A regression ordered by sleeps can pass while exercising the opposite order | Every ordered case establishes its ordering from the lock catalog; no case concludes anything from elapsed time | D9 |
| PSIRT-R10 | Startup's order of evaluation against a **pinned** fence was not stated, and the ordinary rule locks out the rollback target | `pinned` is read first: equal assesses, greater refuses without advancing, less refuses | D9, cases 6d-i to 6d-iii |
| PSIRT-R11 | "Bounded" was a word; the input writer had no wait policy at all | Three named parameters with defaults, the writer's the larger and a retry rather than a discard. The defaults are the owner's: **O13** | D9, §5 |
| PSIRT-R12 | The regression would have asserted that the isolation level is *documented* | It reads `transaction_isolation` inside the live assessment and input-writer transactions, so a changed level fails the test | D9, scenario S9 |
| PSIRT-R13 | An ungranted lock is not proof of waiting for the intended row | Four parts per ordered case: who holds (pid and `backend_xid`), who waits (`pg_blocking_pids` is exactly the holder), that the wait is the intended one (the holder's `transactionid`, the statement, the target row's key), and release only afterwards | D9 |

**What the correction changes in behaviour: nothing that was ever built.** No step before I4
implements the commit protocol. What changes is what I4 will be held to — four cases of the
regression (2a, 4b, 5a, 6e-i) now assert a **commit** where the earlier table asserted a discard
or called the committed verdict stale, and an implementation written to the earlier table would
have had to break its own locks to pass.

**The regression is counted, not described**: 13 scenarios / 24 test cases, enumerated in D9. A
*scenario* is one logical concurrency property; a *test case* is one concrete transaction ordering
with its asserted result.

**Two owner choices are raised, and neither is answered here.** **O12** — the lock order makes
every change bind from its own commit onward, so what an assessment committed while a rollback was
waiting behind it stands; whether that is accepted is the owner's. **O13** — the starting values
of the three bounds. Both are asked with I4, like O3 and O8 were. O1 to O11 stay as they are, and
revision 19 lands inside F4's existing condition.
