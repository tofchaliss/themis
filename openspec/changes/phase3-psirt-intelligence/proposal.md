# Proposal — phase3-psirt-intelligence (EDR-PSIRT-02)

## Why

The PSIRT early alert does discovery, product matching, assessment and showing **in one page
read**, and stores nothing. On 2026-11-30 the owner looked for one CVE in the alert table and it
was not there: 11 days old, a High source score, and the read answered `older_not_read: 14457` —
the world published about 16,500 CVEs in the 30-day window and the read keeps the newest 2,000,
ten pages of 200. The same read skipped 660 CVE.org lookups. Backlog `PSIRT-WINDOW-1`, and the
feature it belongs to is `PSIRT-INTEL-1`.

The read is `internal/knowledge/app/psirt.go` — `OlderNotRead`, `PSIRTMaxCVEOrgLookups` = 200 and
`PSIRTLookupBudget` = 20 s — served by `internal/knowledge/adapters/http/psirt.go` over
`internal/knowledge/adapters/feed/nvd_client.go`, where `nvdPublishedPageSize` = 200.

**A bigger page is not the fix** (EDR-PSIRT-02 §1, owner 2026-12-01): the page is 200 because a
wide window at NVD's full page size came back as a stream reset, so a larger limit moves the
failure out instead of removing it. The owner's six findings A–F name the rest — discovery tied to
a page view, NVD as the only way in, name matching with no stored aliases, a name hit that ignores
the version, nothing stored, and everything but Critical/High dropped at the read.

## What changes

Built in the steps of EDR-PSIRT-02 section 6, one PR each, **each on the owner's go**, each with
its VM check:

- **I0** this record and the condition on it: the owner's conditional acceptance of the design
  baseline (O11) and the F1–F4 gates it rests on. It authorises no implementation.
- **I1** Knowledge: the slim source records with their history, the world index over them, the
  ingest worker with per-source checkpoints and health; `GET /psirt/alerts` reads the index.
  Closes `PSIRT-WINDOW-1`. *Owner approval required — new tables + API.*
- **I2** Knowledge: the CVE.org enrichment queue, in place of the 200-lookup cap and the
  20-second budget.
- **I3** Knowledge: the alias list, stored candidates, the matching ladder. *Owner approval
  required — new tables + API.*
- **I4** Knowledge: candidate → card → engine, re-check on a new SBOM, and the assessment
  generation with its atomic write set, locks, `inventory_version` stamp and
  `active_verdict_generation` fence. *Owner approval required — a domain-model change (O8);
  **gate F4**, whose acceptance evidence is the PostgreSQL concurrency regression.*
- **I5** Governance: the PSIRT Case, workstreams, release exposures, triage state, the opening
  rule and the closing guard. *Owner approval required — a new domain model, none on record.*
- **I6** GUI: the Overview as a projection, with its completeness qualification. *O9 is asked
  here.*
- **I7** vendor advisories as a discovery source.
- **I8** Communication: the association event and its route. ***Gate F4** on the notification
  side; O7's routing rule once the owner has answered it.*
- **I9** Knowledge and Governance: issue identity without a CVE, person-approved correlation with
  merge and split, report intake, duplicate-case consolidation and the Case-lifecycle events.
  *Owner approval required; **F1, F2 and F3 are settled at this step's domain-model approval**;
  O10 is asked here.*

## The design baseline, and the condition on it

EDR-PSIRT-02 revision 18 is **ACCEPTED as the conditional design baseline** — the owner's answer
to **O11** on 2026-12-02, "I accept revision 16 as the conditional design baseline", revision 18
being a narrow correction on top of it. What that acceptance does **not** do, in the record's own
words: it authorises no implementation, approves no domain model, and answers none of **O1–O10**,
which stay open and are confirmed at their steps (I1: O1, O2, O4, O5, O6 · I4: O3, O8 · I6: O9 ·
I8: O7 · I9: O10 and O1 again). The condition is the four recorded gates — F1 the Case-event
contract, F2 the workstream `disposition_code` vocabulary, F3 the completion audit for an
incomplete report exposure, F4 the write set, locks, fence and writer contract.

## Out of scope here

Everything EDR-PSIRT-02 D10 refuses: raising the page limit and calling it fixed, a bigger lookup
cap with the lookups still on a page view, any model or fuzzy rule that declares applicability,
one merged score that overwrites what the sources said, reading "no match" as "not affected", and
an Overview that owns workflow. Remediation execution stays in the ticket system, linked from the
workstream (Q4).

Two inherited defects are **not** fixed here and are named so the queue is not read as a
completeness claim: `KN-CLAIM-1` (a real carrier classified `scope`) and `GOV-MIRROR-1`
(Governance's occurrence-verdict mirror is never reconciled against Knowledge), both in
`docs/BACKLOG.md`. Whether I6 ships under that qualification is O9.
