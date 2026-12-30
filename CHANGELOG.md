# Changelog

All notable changes to Themis are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]
### Added
- **One container image, a staging copy, and backup with a timed restore** (EDR-DEPLOY-01).
  `deploy/staging/staging.sh` builds one image from one exact commit and runs it beside live with
  its own database, keys and ports; `scripts/backup.sh` backs up the seven databases and proves the
  backup restores. Live still runs under systemd. Runbooks R4 and R5 in `INSTALLATION.md`.
- **Docs: user guide** (`docs/USER-GUIDE.md`). One guide for people who use Themis: the GUI
  screens, deciding, severity and SLA, PSIRT, rebuilds, notifications, CI uploads and
  troubleshooting. It is kept in the source tree and updated with every release.
- **GUI: the User guide link opens the guide** (`GUI-USER-GUIDE-1`). The build turns
  `docs/USER-GUIDE.md` into one static page (`/next/guide.html`); the top bar's User guide link
  opens it in a new tab. Build-only package `marked`; nothing new runs in the browser.
- **GUI: clearer project rename** (EDR-KERNEL-01 D5). The Estate Rename card shows the current
  name, an empty box for the new name, says why the button is off, and asks "<old> will be
  renamed to <new>" before it renames.
- **Communication: daily PSIRT mail as tables, plus new CVEs tied to nothing** (EDR-PSIRT-02
  26.2; no migration). One table per release (CVE, Component, Version, Verdict), sent as HTML
  with a plain-text copy; a second part lists the day's new High/Critical CVEs that no release is
  tied to, read from Knowledge's PSIRT alert (`THEMIS_KNOWLEDGE_URL`). A failed read is stated.
- **Communication: PSIRT mail to its own list, once a day** (EDR-PSIRT-02 section 26; Communication
  migration 14). `THEMIS_COMMUNICATION_PSIRT_AUDIENCE` (empty = the evaluation audience);
  `THEMIS_COMMUNICATION_PSIRT_MAIL_AT=HH:MM` + `_PSIRT_MAIL_TZ` send one mail a day with every
  release, the Teams card keeps the hourly summary (empty = a mail per summary, as before).
- **PSIRT small items** (EDR-PSIRT-02 section 25; no migration).
  - Knowledge: one NVD pacer per base URL and key for every NVD client in the process
    (`KN-NVD-PACE-1`).
  - Knowledge: gauge `themis_psirt_enrichment_queue{state}` on `/metrics`
    (`PSIRT-ENRICH-METRIC-1`).
  - Knowledge: a daily retention pass of the PSIRT index (`THEMIS_PSIRT_RETAIN_MONTHS`,
    default 13; `THEMIS_GOVERNANCE_URL`). A row a tie, a card, a card fetch, or a Security
    Issue or case points at is never removed, and nothing is removed when Governance cannot be
    asked. Governance: `GET /psirt/references` (`PSIRT-RETAIN-1`).
  - Knowledge: the operator's history run `THEMIS_PSIRT_HISTORY_FROM=YYYY-MM-DD`: CVE.org
    records asked again once for their package identity, then NVD read back to the day
    (`PSIRT-BACKFILL-1`, `PSIRT-IDENTITY-BACKFILL-1`).
  - Dashboard: the signed-in person is forwarded in `X-Themis-Operator`; Knowledge records
    bulletin changes and alias statements as `key:<id> operator:<name>`; the bulletin edit form
    shows the history (`PSIRT-BULLETIN-ACTOR-1`).
  - GUI: Settings tab "PSIRT aliases" (admin only) with each pair's history and "State the
    opposite" (`PSIRT-ALIAS-GUI-1`).
- **Governance and Communication: PSIRT case events** (EDR-PSIRT-02 step I9 part 3b, section
  23; gate F1, O10). Governance publishes `governance.psirt_case_opened.v1`, `_reopened.v1`,
  `_closed.v1` (one per case history row, `case_version` = the row's number, written in the
  case's transaction) and `_required.v1` (a report filed on an issue with no case). Four frozen
  schemas. Communication tells the opened and required events on the opt-in webhook kinds
  `psirt_case_opened` and `psirt_case_required` (Teams card with a link to the case); with no
  route nothing is sent. No migration.
- **Governance: workstream account codes and case consolidation** (EDR-PSIRT-02 step I9 part
  3a, section 22). Migration 37. Every account of a workstream at a case close now carries a
  code from the closed set the owner agreed (F2): `work_in_tickets`, `out_of_support`,
  `exposure_not_confirmed`, `superseded_by_release`, `covered_by_position`,
  `no_action_required`; old accounts keep their words and no code. A person consolidates two
  open cases of one issue with admin-only `POST /psirt/cases/{id}/consolidate` (D14): the case
  that stays links the other's workstreams and exposures, the other closes as a duplicate, and
  a split of the merge undoes it. `GET /psirt/cases/{id}` names the other open cases of the
  issue (`open_duplicates`). The GUI close form asks for the code.
- **Governance: customer report intake** (EDR-PSIRT-02 step I9 part 2, section 21). Migration
  36 adds `psirt_reports` and `psirt_issue_case_required`, the `report` identifier kind, and
  report exposures (ref, outcome, `replaces` / `replaced_by`, identity source). A person files a
  report as a new issue (its case opens in the same step) or onto an existing one (its open case
  takes it, a closed case is reopened, an issue with no case waits in the case-required queue).
  A named release resolves to its product through the Registry; what cannot be placed stays on
  the report verbatim. The engine confirms a report exposure it matches; a person records
  corrected, disproved or completed, the last two as two facts (F3). New routes
  `GET /psirt/reports/duplicates`, `GET /psirt/reports/{id}`, `GET /psirt/case-required`, and
  admin-only `POST /psirt/reports`, `POST /psirt/issues/{id}/case`,
  `POST /psirt/cases/{id}/report-exposures/{ref}/outcome`. No GUI yet (`PSIRT-REPORT-GUI-1`).
- **Governance: the Security Issue** (EDR-PSIRT-02 step I9 part 1, section 20). Migration 35
  adds `psirt_issues`, `psirt_issue_identifiers` and `psirt_issue_merges`; every case points at
  an issue (old cases get one with the case's id, founded on the case's CVE), and an exposure
  names its CVE. A person joins a CVE or an advisory to an issue, merges two issues, and splits
  either, always with a reason; nothing is deleted. A case reads every CVE of its issue and of
  the issues merged into it. New routes `GET /psirt/issues?cve=`, `GET /psirt/issues/{id}`, and
  admin-only `POST`s for join, split, merge and split of a merge. Proposed joins come from the
  new Knowledge read `GET /psirt/records?cve=` and are never applied by themselves. Knowledge
  cards are unchanged (owner, 2026-12-08).

### Changed
- **Communication: the PSIRT Teams card says what each tie is** (EDR-PSIRT-02 19.2 reading 8):
  the first five ties (CVE, what happened, the component, and the admin's reason for a tie sent
  again), "told again" reads "sent again by an admin", and the card is titled "PSIRT:
  vulnerabilities newly tied to a release".

### Added
- **Communication: PSIRT summaries** (EDR-PSIRT-02 step I8 part 2, section 19). A second
  reader on the `knowledge` stream keeps every `knowledge.psirt_associated.v1` in Communication
  (migration 13, `psirt_notices`), and each release gets **one summary at most every hour**
  (`THEMIS_COMMUNICATION_PSIRT_DIGEST_INTERVAL`, default 1h): new matches, ties by a confirmed
  name, verdicts that got worse, and ties told again, with one line per tie. It goes as a mail to
  the evaluation audience and, when routed (`psirt_associated=<audience>` in
  `THEMIS_COMMUNICATION_WEBHOOK_ROUTES`), as a webhook / Teams card. A release the Registry
  cannot name **waits** (never dropped, never sent to a guessed audience), retried after 5
  minutes doubling to an hour; `GET /psirt-notices/waiting` shows the wait with its age, and
  `POST /psirt-notices/releases/{release_id}/undeliverable` (admin only, with a reason) closes it.
  The governance reader is unchanged.
- **Knowledge: the PSIRT association event** (EDR-PSIRT-02 step I8 part 1, section 18).
  Migration 20 adds `psirt_association_states`: every state a PSIRT tie enters (its rung, and
  on rung 1 its verdict at each assessment generation) is recorded once, ever, in the
  transaction that changes it, and the table is seeded with the state of every tie that exists,
  so switching on replays nothing. `knowledge.psirt_associated.v1` (checked-in schema, contract
  test) is published only for what the owner's O7 answer tells: a match, a name a person
  confirmed (rung 3), and a verdict that got worse (into affected, or not affected back to
  cannot tell). A tie that flaps or comes back from retirement tells nothing twice.
  `POST /psirt/associations/{id}/announce` (admin only, also behind the GUI) tells one tie's
  current state again, with a required reason, recorded against the key. `GET
  /psirt/associations` gains the tie's `association_id`. Nothing consumes the event yet: the
  Communication route is part 2.
- **Knowledge: vendor advisories as a source of the PSIRT index** (EDR-PSIRT-02 step I7,
  section 17). With `THEMIS_PSIRT_ADVISORIES=redhat` (empty by default; it needs
  `THEMIS_PSIRT_INGEST_ENABLED=1` and is one more outbound read, of Red Hat's public list of
  security advisories under `THEMIS_REDHAT_URL`), each advisory is stored once as Red Hat's own
  record with one link per CVE it names. `GET /psirt/alerts` gains three optional fields per
  alert: `vendor_severity` and `vendor_severity_source` (the severity word a vendor gave its
  advisory, kept as a word and never turned into a score) and `named_only` (no source holds
  the CVE's own record yet; the date shown is the advisory's). A CVE no source has scored is
  listed at the band of the vendor's word ("important" counts as high, "moderate" as medium);
  a score always wins. A CVE that only an advisory names is asked about at CVE.org by the
  enrichment queue, and its own date is used once it is stored, so an old CVE that a new
  advisory fixes does not read as new. The advisory's package names make "Name only" matches,
  which are never judged by themselves. The list cannot be read by change date, so the last 14
  days are read again once a day. No table and no migration.
- **Knowledge: an advisory's package names match only new CVEs** (`PSIRT-ADVISORY-TIES-1`,
  owner choice 2026-12-07). The first VM run of the advisory source added thousands of "Name
  only" matches for old CVEs, because an advisory names the packages it ships for every CVE it
  fixes. The background matching now ties the names of a record that only names a CVE while
  the CVE is new: no source holds its own record yet, or that record was published in the last
  30 days. The names of the CVE's own records tie as before. Matches that no longer qualify are
  retired by the next pass. No table, no API change, no setting.
- **GUI: the vendor's rating on the PSIRT card.** A row a vendor rated shows the word beside
  the vendor: under the score when there is one, in place of it when no source has scored the
  CVE yet. A "named only" mark says that the CVE's own record is not stored yet.
- **Knowledge: CVE.org fills in a missing version range when a card is fetched**
  (`PSIRT-GATHER-RANGE-1`, EDR-PSIRT-02 section 16). For a new CVE, NVD often states no version
  range yet, and the engine then answers "cannot tell" for every match. The gather (the
  operator's `POST /faultlines/gather`, a "Check" on the PSIRT card, and the automatic card
  fetch) now asks the CVE's own record at CVE.org last, and only when the card states no range
  after NVD and Red Hat were asked. The affected versions the CNA states are kept as CVE.org's
  own statement. A record that says something a range cannot express (all versions except some,
  git commits, wildcards) gives nothing for that product, so a gap never becomes "not
  affected". The source is classed Asserted: a verdict that rests on it is not auto-accepted.
  No table, no API change, no new setting; the host is the one `THEMIS_CVEORG_URL` names.
- **GUI: the PSIRT Overview** (EDR-PSIRT-02 step I6, part 2). The PSIRT card on the Overview
  page now shows eight counters (candidates and matches, awaiting triage, known exploited,
  cases in remediation coordination, open cases, issues with an open case, and two that are
  counted from step I9 and say so). New filters: awaiting investigation, known exploited,
  unscored or incomplete, recently updated, newly associated. The engine's version verdict and
  the Position are two separate filters, and a line says which one is on. Each row tied to
  our products shows its triage state and its case; an admin sets the triage state and opens
  a case from the row. A note says what the list cannot vouch for while `KN-CLAIM-1` and
  `GOV-MIRROR-1` are open.
- **Knowledge: `GET /psirt/alerts` gains `window`** (`published`, `updated`, `associated`),
  the value `unscored` of `min_severity`, and per alert `known_exploited` (stated only for a
  CVE that has a card) and `incomplete`. Older callers are answered as before.
- **Governance: `GET /psirt/overview?cves=`**. One read of stored rows: per CVE its triage
  state, its case, and its Findings with the Position in force (absent while undecided), and
  the case counters. Read scope; at most 200 CVEs in one read. No new table.
- **GUI: the PSIRT case pages** (EDR-PSIRT-02 step I6, part 1). A new entry "PSIRT cases" in
  the left rail. The list shows every case with its state, owner and counts. The page of one
  case shows what opened it, a card per product with its owner, progress, ticket and
  exposures (the engine's matches first, each with the engine's answer and a link to its
  Finding), the accounts of a close, and the history grouped by act. An admin opens a case,
  sets the owner, moves the state, refreshes, works a workstream, closes (a refusal lists
  everything that stands in the way) and reopens. The same page shows the case rule, lets an
  admin set it, and lists the signals with what came of each. No API change.
- **Governance: a rule may open a PSIRT case, and cases keep themselves up to date**
  (EDR-PSIRT-02 step I5, part 2). The case rule is a stored setting, **off until an admin
  switches it on** over `PUT /psirt/case-rule`, with two triggers: the severity is High or
  Critical, and the CVE is known exploited. It opens a case only for a match the engine
  confirmed, and only on what happens after it was switched on: a new match, a CVE becoming
  known exploited, a severity rising to High. The case records the setting's version, the
  trigger, the value and where it was read from. An open case is brought in line with its
  sources when something happens to its CVE and every `THEMIS_PSIRT_CASE_REFRESH_INTERVAL`
  (default 1h); a closed case is reopened on a new engine match and otherwise shows the change
  and stays closed. `GET /psirt/case-signals` lists what happened and what came of it.
  Governance migration 34.
- **Governance: the PSIRT Case** (EDR-PSIRT-02 step I5, part 1). One case per CVE holds the
  investigation across products: a workstream per product with its owner, its progress and its
  linked ticket, and the release exposures with their evidence (an engine match, linked to its
  Finding, or a candidate from Knowledge). A person opens a case over `POST /psirt/cases`,
  moves it, refreshes it, and closes it under a guard that refuses while the case has no
  owner, a linked Finding has no decision, an affected Finding's product has no ticket, or a
  workstream is neither done nor accounted for. A close carries a reason from a closed set and
  its evidence; a closed case keeps everything and can be reopened. A triage state per CVE
  (`awaiting_triage`, `under_investigation`, `triaged`) is its own record. The Finding and the
  Position are unchanged: a case holds no decision about applicability. API only (the pages
  come with step I6), every write admin only. Governance migration 33; Knowledge gains the read
  `GET /psirt/associations?cve=`. A component on a Finding now states `verdict_reason_code` and
  `version_status`, so "cannot tell" is readable in Governance. The rule that opens a case by
  itself is part 2.
- **Knowledge: a verdict is written only from inputs that are still current** (EDR-PSIRT-02
  step I4, part 1; gate F4). Every occurrence verdict is now committed under one protocol: the
  occurrence row is locked, the card, the release's inventory stamp and the estate's judging
  generation are held, and the verdict is written only if they are the ones it was computed
  from. Otherwise nothing is written and it is computed again, at most
  `THEMIS_KNOWLEDGE_ASSESSMENT_MAX_DISCARDS` times (3), then left to the re-verdict sweep. A
  slow assessment can no longer overwrite a newer one. New per occurrence: an assessment
  generation that is minted for new inputs or a changed verdict and for nothing else, the digest
  of those inputs, the inventory stamp and SBOM the verdict was judged from, a closed
  **reason code** (`vendor_fix_present`, `out_of_range`, `below_vendor_fix`, `in_range`,
  `source_matched`, `version_unreadable`, `no_range`, `no_range_for_world`) and the engine that
  first named the occurrence. The three verdict events carry `VerdictReasonCode`. An unchanged
  recalculation writes nothing. Two bounded waits, so nothing waits forever:
  `THEMIS_KNOWLEDGE_ASSESSMENT_LOCK_TIMEOUT` (2s) and `THEMIS_KNOWLEDGE_INPUT_LOCK_TIMEOUT`
  (5s, three tries); a value that is set and unusable stops the node. **The judging generation
  of the estate is a database row** (the verdict fence): a newer Knowledge build advances it at
  startup, and a build below it, or held out by a pin, starts, serves reads and judges nothing.
  New `GET /verdict-fence` (any read key), `POST /verdict-fence/lower` and
  `POST /verdict-fence/unpin` (**admin only**): hold the estate at an older generation for a
  rollback and let it go again, each with a required reason, the actor taken from the key, and
  an audit row. Knowledge migration 000018 (tables `release_inventory_versions`,
  `active_verdict_generation`, `verdict_fence_audit`; six columns on `faultline_matches`).
  `VerdictGeneration` is 6, so the first sweeps after the upgrade judge every occurrence once
  and fill the new columns; they announce only real changes. Proved by a 24-case locking
  regression on a real PostgreSQL, each order established from the lock catalog.
- **PSIRT: the engine answers for a match** (EDR-PSIRT-02 step I4, part 2). Until now a match
  on the same package or on a confirmed name said "may be present" and nothing followed. Now
  Knowledge fetches the CVE's card for it through the existing gather (NVD, Red Hat) and the
  engine compares the version. The PSIRT alert shows the answer beside the strength:
  **Affected**, **Not affected** or **Cannot tell**, with the reason, or what the match waits
  for (the CVE record, the release's SBOM, a package identity). Affected and cannot tell are
  recorded as an occurrence and open a Finding as for any match; not affected is kept on the
  match and opens nothing. A **name-only** match is not fetched by itself: an admin clicks
  **Check** on the row (`POST /psirt/checks`, admin only). A new SBOM and an alias statement
  are matched and judged at once instead of after the period. The automatic fetch runs only
  with `THEMIS_PSIRT_INGEST_ENABLED=1`, at most `THEMIS_PSIRT_GATHER_LIMIT` cards per pass
  (default 20, `0` disables); a CVE no source has yet is asked again after 12 hours, then at
  doubling waits up to 7 days. `GET /psirt/alerts` matches gain `version_status`,
  `reason_code`, `pending`, `checked_at`, `check_requested`. Knowledge migration 000019 (table
  `psirt_card_gathers`, ten columns on `psirt_associations`). A fetch decides nothing and an
  answer is never a Position.
- **PSIRT: stored matches that say how strong they are, and a name list** (EDR-PSIRT-02 step
  I3). A background matching (`THEMIS_PSIRT_MATCH_INTERVAL`, default 10m, `0` disables) reads
  every release's inventory, ties the stored world index to the components and stores each tie
  with its strength: 1 the engine's own match, 2 the source names the same package, 3 a person
  confirmed the name, 4 the names are alike and nothing more. Only strength 1 compared a
  version; 2 to 4 say "may be present". `GET /psirt/alerts` reads those rows and walks no
  inventory: a match gains `rung`, `kind`, `component_identity`, `source_vendor`,
  `source_name`, `release_ids` and `first_associated_at` (one match per product, component and
  strength, with its releases), and the answer gains `matching` (when the last pass completed,
  its error, and the releases it could not check, each with a reason: not checked is never "no
  match"). New `GET /psirt/aliases` and `POST /psirt/aliases` (**admin only**; a product-scoped
  key gets 403): "this source name means this component" (`confirmed`) or "it does not"
  (`rejected`), with a required reason, the actor taken from the key, and every statement
  kept. A statement is about the two names, not one CVE, and takes effect on the stored
  matches at once. Knowledge migration 000017 (tables `psirt_associations`, `psirt_aliases`).
  A CVE.org record now keeps the package identity it states (strength 2). On the Overview each
  match carries its strength, an admin gets "Confirm" and "Not ours" beside a name match, and
  the card says which releases were not checked. `estate_unavailable` now means that no
  matching has completed on the node, and the rows still show the stored matches.
- **PSIRT: CVE.org is asked in the background, not when the page opens** (EDR-PSIRT-02 step
  I2). A stored NVD record without a score or without affected names waits in a queue; a
  second worker (same switch, `THEMIS_PSIRT_INGEST_ENABLED=1`) asks CVE.org about it and stores
  the answer as CVE.org's own source record beside NVD's. Highest scored first, at most five
  lookups a second, a failed lookup kept with its error and tried again (5 minutes, doubling
  to 6 hours), a record still lacking asked again daily for 30 days. `GET /psirt/alerts` makes
  no lookup any more: `lookups_skipped` is **removed**, `enrichment` (`source`, `pending`,
  `failing`, `last_success_at`, `last_error`) is new, and `score_source` reads `cveorg` where
  it read `cve.org`. Knowledge migration 000016 (four columns, no new table; it marks the
  records already stored). Setting `THEMIS_PSIRT_ENRICH_LIMIT` (2000 per pass). The card says
  how many records wait and when the check fails (PSIRT-LOOKUP-1).
- **PSIRT: a stored world index instead of a live read** (EDR-PSIRT-02 step I1). A worker
  (`THEMIS_PSIRT_INGEST_ENABLED=1`, off by default) stores a slim record of every CVE NVD
  publishes, with every earlier version: it walks one-day slices by publish date and by
  modified date, pages each slice to its end, moves its checkpoint only after a slice is
  stored and retries a failed slice instead of skipping it. `GET /psirt/alerts` now reads that
  index and walks no source, so no CVE is lost to a read limit (PSIRT-WINDOW-1). The answer
  gains `fed`, `coverage[]` (per source: status, stored from and up to) and per alert
  `sources[]`, `first_named_by`, `first_named_at`; `older_not_read` is gone; a node whose
  worker is off answers 200 with `fed: false`. Knowledge migration 000015. Settings
  `THEMIS_PSIRT_BACKFILL_DAYS` (30), `THEMIS_PSIRT_RECONCILE_LOOKBACK_DAYS` (3),
  `THEMIS_PSIRT_POLL_INTERVAL` (12h). The source records are a list of what exists, not cards:
  EDR-KNOWLEDGE-01 D5 still bounds cards by relevance. The card on the Overview says "stored
  index", says when it is not fed, and shows what each source has stored.
- **Watches — a wave's identifiers in, one state table out** (EDR-INCIDENT-01 D2, INC-1 step
  B): a Watch is a named list of CVE ids and Red Hat advisory ids (RHSA-/RHBA-/RHEA-) an
  operator pastes; `GET /watches/{id}/status` computes, on every read, one row per (release,
  CVE) over every release holding any of them — `not_affected` · `open_no_fix` ·
  `open_fix_available` · `fixed` · `accepted` · `unknown` — with the open packages, the
  recorded fix versions that apply, the standing stance and the release's newest evidence as
  "last proof". Nothing is stored but the list and the CVE set it last resolved to; nothing
  decides. API `GET/POST /watches`, `GET/DELETE /watches/{id}` (delete admin),
  `POST /watches/{id}/identifiers` (append-only), governance migration 000024. Knowledge gains
  `GET /faultlines/by-advisory?id=` (the cards whose `fixed` vendor statements carry the
  advisory; an unseen advisory resolves to nothing). GUI: a Watches rail page — paste, name,
  table with state filter chips and counts, CSV export, add identifiers, delete. D2a
  (`notify` → `watch_changed`) is stored, not yet emitted.
- **GUI: scope on the decision** (EDR-SYNC-01 D7, SYNC-1 step S2): the Decide form in the
  finding drawer has a Scope picker (this release · every release of this project · every
  project and release of this product). Choosing a wider scope previews, from
  `GET /findings/{id}/scope-targets`, how many findings in how many projects it will reach,
  named by project and version, before the click; a Registry outage shows as an error, never as
  zero. After the click the Current position line says "decided for product/project", a
  propagated target says "applied from another release", and a `scoped:` proposal is marked
  "applied by scope" (roll-forward proposals get their own chip).
- **One decision, chosen scope** (EDR-SYNC-01 D1–D8, SYNC-1 step S1): a decision carries a
  `scope` — `release` (default, unchanged) · `project` · `product`. Themis then establishes the
  same Position, recorded against the same person, on every undecided same-CVE same-component
  Finding in scope (artifact or component level, never a different package): on a sweep every
  `THEMIS_SCOPE_SWEEP_INTERVAL` (1m) and, for Findings born later, when their release is
  evaluated. The target carries `propagated_from_finding_id` / `_version`; the proposal is in
  the person's name (`scoped:<target>:<source>:v<n>`, Asserted). A local decision is never
  overwritten; two scoped decisions that disagree apply nothing; a propagated Position never
  propagates further. `GET /findings/{id}/scope-targets?scope=` previews what a scope reaches,
  each target with its `product_name`, `project_name` and `version` beside the ids, and the
  propagated rationale names the source as "<project> <version>", not a release UUID (owner
  ask, 2026-11-03 VM round). Governance migration 000023. Needs the Registry seam; without it
  the feature is off.
- **Fix-available alert** (EDR-INCIDENT-01 D1, INC-1 step A): when an open row learns a vendor
  fix it is behind (a same-major RPM bound or an Alpine bound), Knowledge announces
  `knowledge.fix_published.v1`; Governance collects the notices and every
  `THEMIS_FIX_AVAILABLE_INTERVAL` (10m) announces ONE `governance.fix_available.v1` per release
  — "N CVEs in M packages now have a vendor fix" with the RHSA ids when the feed carried them.
  Communication routes it as webhook kind `fix_available` (Teams title "Vendor fix available")
  and mails the evaluation audience. Every message ends with "Fix available is the vendor's
  statement. Patched is proven only by a new scan or SBOM of this release." Nothing is decided.
  The verdict stamps the bound (`verdict_behind`, VerdictGeneration 5); an upgrade backfills
  the column silently and announces nothing for history.
- **Red Hat gather source** (EDR-INCIDENT-01 D4): `POST /faultlines/gather {cve}` consults Red
  Hat's per-CVE security data beside NVD, so one call pulls today's advisory bounds for a CVE.
  `THEMIS_REDHAT_POLL_INTERVAL=1h` is documented as the incident setting for the sweep.
- Communication (EDR-REMEDIATION-01 D4): per-audience webhook **format** —
  `THEMIS_COMMUNICATION_WEBHOOK_FORMATS="teams-sec=teams"` wraps the Themis document in the
  Adaptive Card message a Microsoft Teams "Workflows" incoming webhook accepts (title, summary,
  product/project/release facts, "Open in Themis" button). `json` (default) is unchanged, so
  Slack and generic receivers see no difference. The signature covers the bytes sent.
### Fixed
- **GUI: the page no longer slides up over a grey band** on long screens (Estate project cards).
  `<main>` is `position: relative`, so hidden `sr-only` labels stay inside its scroll box and the
  document itself never scrolls (EDR-GUI-02 D18 item 3).
- **Knowledge: a "not affected" PSIRT match is no longer asked about twice.** When the engine
  answered "not affected" for one match of a CVE and, later in the same pass, recorded the
  first occurrence of that CVE, the earlier answer was left one card version behind and the
  next pass asked about it again. The second answer was the same and nothing was announced
  twice. The pass now carries the card's own advance to such an answer (EDR-PSIRT-02 section
  11.3, reading 19). No table, no API change.
- **The PSIRT card no longer waits for the product inventory walk** (PSIRT-COLD-READ-1). The
  first reader after a quiet quarter of an hour waited about 40 seconds on the test VM while
  Knowledge read every release's SBOM from Evidence. Knowledge now does that walk in the
  background and keeps the answer of the Overview's opening view (7 days, High and above)
  ready, on a period (`THEMIS_PSIRT_WARM_INTERVAL`, default 4m, `0` disables). A read during a
  refresh is answered from the copy already kept. No table, no API change.
- **A node's database pools have a stated size** (OPS-PGPOOL-1). The pool size followed the
  host's CPU count, so on a large host the nodes together could hold more connections than
  Postgres allows (100 by default) and every new connection was refused. Now: at most
  `THEMIS_DB_POOL_MAX` (default 8) on a node's own database, 3 on the bus and 3 on the auth
  store, which is at most 84 for a full installation. Each node logs `db pool bounded` at
  start.

## [0.5.0] - 2026-10-28

274 commits since 0.4.2 (2026-08-21 → 2026-10-27). The release the team's beta runs on from
2026-11-01. Grouped by theme; each item names its decision record or backlog id.

### Added
- **One intake door for everything** (EDR-INTAKE-01): `POST /intake` on Evidence takes an SBOM
  (CycloneDX/SPDX), a curated scanner report, raw Trivy/Cortex/Grype JSON, a Nessus `.nessus`
  export (read as the release's SBOM, SCAN-NESSUS-1/2) or a Nessus CSV (read as its scan report),
  detects the kind itself, converts, files, and answers a receipt. A CI bot can name the release
  by product/project/version with `create_release=true` and a `build_id`; a product-scoped key
  may file only under its own product (B1–B7). Hand-installed software a Nessus scan detected
  outside the package manager (Tomcat, Log4j, JARs, gems, eggs) is filed as components with
  `themis:install-path` and counted as `components_unmanaged` (H1–H6, P-G3).
- **Remediation workflow** (EDR-REMEDIATION-01 D1–D7): SLA policy and the remediation clock
  (7/30/90/180 days, KEV earlier; the severity bucket freezes at first sight; the clock pauses on
  accepted risk); risk acceptance with owner, treatment, proof and review warning; what each SBOM
  upload changed; a one-way outbound webhook with recorded health; KEV date added, due date and
  ransomware use; remediation metrics estate-wide and per product, a weekly report; tags on
  Product, Project and Release as filters.
- **Outward delivery** (EDR-DELIVERY-01, the remediation chain N-M0…N-M2i): Jira tickets and mail
  for a new release's findings, naming product, project and version; the CI rebuild callback;
  delivery attempts recorded (open → continuing → exhausted). Verified live against Jira Data
  Center and a mail relay 2026-10-19.
- **Occurrence verdicts** (EDR-VERDICT-01): every matched component carries a verdict (open,
  cleared by vendor fix, cleared by range…) judged through one seam for the discovery and the
  scanner roads, re-judged by a sweep when the card learns something, with a verdict-logic
  generation stamp; an open rpm verdict now states its premise (D10, KN-OPEN-REASON-1: "fix only
  in a newer module stream", "base repo build vs module fix", EUS-bound).
- **Vendor statements kept whole** (EDR-VEX-02): the full Red Hat record per RHEL major with
  scope and Themis's own applicability determination; `will_not_fix` / `fix_deferred` /
  `out_of_support` propose `accepted_risk` (VEX-WNF-1); a new release is judged against its
  cards when its correlation completes (VEX-RAISE-2); accept/reject scripts for the standing
  vendor proposals.
- **Component identity at intake** (EDR-IDENTITY-01): a purl-less scanner observation resolves
  onto its SBOM twin by name + version or abstains and is counted
  (`GET /scanner-reports/{id}/unresolved`); marked component retirement (KN-SCAN-4b).
- **Carrier attribution** (EDR-CORRELATION-01, EDR-ATTRIBUTION-01): a distro advisory's package
  list is scope, not N claims; each match carries `claim_class` (carrier / scope / unknown), the
  attribution gap is shown and gates the AI; a re-classification sweep with a rule generation.
- **Roll-forward proposes, never copies** (EDR-ROLLFORWARD-01); review-by timer and the Finding
  records its re-surfacing (RF-2); a range keeps the world it was published for (KN-RANGE-ECO-1).
- **Feeds**: Red Hat modified-since gate and the Rocky RXSA feed; RLSA per-CVE fix bounds and
  module-stream placement (KN-MODULE-2…5); apk fixed-verdict (EDR-VEX-01 D9); OSV keeps only the
  Red Hat records of the package's RHEL major (KN-RHEL-MAJOR-1); live "latest published" NVD
  read with Gather (GUI-16); the fan-out guard flags a long discovery answer for an unparseable
  version (KN-SANITY-1).
- **Intelligence**: `compare_releases@v1` narration; delta-aware precedent ranking; LLMOps store
  with redacted invocation capture and an eval replay command (Δ4a); the autonomous analyst with
  an un-erodable authority bar and a capped sweep (Δ4b, AUTO-VOL-1); on-demand CVE gather;
  deterministic decline reasons on `X-Themis-AI-Reason` + `X-Themis-AI-Detail`.
- **Communication**: release-scoped VEX rollup (COMM-VEX-1) and its Customer VEX card.
- **Dashboard**: password login and an Admin tab; find a CVE; What's new (paged, tag filter);
  Cleared tile; Scans view; SBOM manager uploads through `/intake`; "(N hand-installed)".
- **Platform/ops**: `/healthz` + `/readyz` on every node; every node sends `THEMIS_API_KEY`, so
  inbound auth can be ON everywhere (#156); the network edge — loopback nodes, Caddy TLS on 443,
  ufw (VM-NET-1); three VM runbooks at the top of INSTALLATION.md (R1 fresh install, R2 restart,
  R3 pull + restart); `scripts/vm-verify.sh`, `match-census.sh`, the attribution census and
  Red Hat probe; `release-posture.sh`.

### Fixed
- Knowledge: a card save writes only its new proposals (KN-SAVE-TAIL-1: one host SBOM took
  >13 min in a single transaction); each discovered feed record folds once per correlation run
  (KN-PROPOSAL-BLOAT-2: 6.4 copies per fact measured); an rpm install is compared with its epoch
  restored from the purl (KN-EPOCH-1); Go versions spelled `go1.27.1` (KN-GO-1), OSV range
  events paired and graded by their contributors (KN-GO-3/4); the re-verdict loop drains on one
  wake-up; scanner-only components get feed discovery (KN-SCAN-5/5b); a scanner report read
  before its SBOM's correlation completes resolves against the filed SBOM (KN-SCAN-RACE-1).
- Evidence: a converted document's identity names its source, so an empty report is no longer a
  duplicate of every other empty report (EV-DEDUP-EMPTY-1, D3b).
- Governance: the release's product scope comes from the release; the authenticated principal
  becomes the audit actor; a policy's decision and a system proposal are not AI precedent
  (AI-RF-4/4b); priority unclamped to 0–200 (GOV-15).
- Registry: a product key registers only under its own product (#158); name lookups abstain and
  say ambiguous.
- Intelligence: invocation capture survives a cancelled context and non-JSON redaction (Δ4a).

### Docs
- EDRs: INTAKE-01, REMEDIATION-01, DELIVERY-01, VERDICT-01, VEX-02, IDENTITY-01,
  CORRELATION-01, ATTRIBUTION-01, ROLLFORWARD-01, HARNESS-01; DefectDojo comparison; VM test
  logs 2026-10-12/14/17/19 and the Nessus round; the Confluence user guide and the architecture
  diagram (project files).

### Known limits for the beta
- Hand-installed software gets no CVE feed discovery of its own (KN-CPE-1); only what the scan
  report says about it is shown.
- EUS-bound packages (OSV `rhel_eus`) show open (KN-EUS-1, 45 rows measured).
- A scan report filed BEFORE its SBOM is not re-ingested when the SBOM arrives; re-upload it.
- Nessus findings whose version is a guess are skipped and counted, never filed.
- Duplicate proposal rows written before KN-PROPOSAL-BLOAT-2 stay until an owner cleanup.

## [0.4.2] - 2026-08-21
### Added
- Governance (EDR-GOVERNANCE-01 D16, IDEA-1): the **release-comparison read** —
  `GET /releases/{releaseId}/compare/{candidateId}` returns `{fixed, new, persisting}` buckets of
  `PostureEntry` rows (fixed carries the baseline's state, new/persisting the candidate's; sorted by
  residual then effective priority). The honesty guard is part of the contract and fails CLOSED:
  422 names the evidence-less release, 502 when Evidence cannot be asked — over a new
  `governance/adapters/evidence` presence seam (`THEMIS_EVIDENCE_URL`, default `:8081`).
- GUI multi-scanner (EDR-GUI-01 D14–D16): `provenance_source` labels evidence rows (Phase A); the
  per-scan **Scans** view — stored document ⋈ posture, joined in the browser (Phase B); raw Trivy
  JSON translated in the browser, the curated shape staying the only wire contract (Phase C).
- GUI: the **Compare** tab — fixed / new / persisting between two releases by CVE, rendered from the
  Governance comparison read (the client-side join it specified is retired). Live-verified
  2026-08-19 (P1 v20.1.0.0-109 vs -118).
- GUI (GUI-13): the SBOM manager can file a **new build** — "＋ New…" on each selector registers the
  Product→Project→Release chain on upload; typing an existing name is refused (reuse is a pick,
  never a duplicate registration).
### Fixed
- Dashboard write-gate (GUI-14): SBOMs over 1 MiB no longer die as a fake 502 "node unreachable" —
  document routes stream past the D13 identity buffer intact; any other over-cap mutation gets an
  honest 413 (which also closes the padding bypass a skipped check would have opened).
- Evidence (EV-DEDUP-1): byte-identical content aimed at a **different** release now refuses loudly
  with 409 naming the release and evidence id it already resolves to — never a silent
  `created=false` that leaves the new release empty. Same-release re-uploads still dedup benignly
  (D3 upheld; realization note in EDR-EVIDENCE-01).
### Docs
- EDR-GOVERNANCE-01 **D16** (comparison read, fail-closed guard, why Governance); IDEA-1 marked
  realized + live-verified; EV-DEDUP-2 (one observation ↔ many releases) filed as an open design
  question; GUI-11/GUI-12 filed from the 2026-08-17 live test; developer onboarding & architecture
  guide added (`docs/ONBOARDING-GUIDE.{html,pdf}`).

## [0.4.1] - 2026-08-14
### Added
- GUI (GUI-7a): scanner-report evidence kind in the dashboard's SBOM-manager upload — curated
  `{findings:[…]}` documents auto-detected with a finding count; `format` sent only for SBOMs.
- Knowledge/Governance (KN-SCAN-2): per-component **detection origin** (`discovery` vs
  `scanner/<name>`) threaded match → `ComponentMatched` (additive) → `finding_components`
  (governance migration 000011) → read API `detection_origin` → a "found by scanner/…" chip in
  the finding drawer. Display provenance only — never authority.
### Fixed
- The `component_matched` v1 contract schema now declares the additive fields that already
  shipped (`Source`, `ClaimClass`, `Priority`, `Fixes`); the contract test sample sets them so
  the guard actually validates them.
### Docs
- TESTING.md Trivy recipe maps Trivy's ecosystem vocabulary to purl types (measured live);
  KN-SCAN-3 filed for in-code canonicalization; `docs/backlog-ideas/ideas.md` seeded with
  IDEA-1 (release-comparison read API / fix-verification view).

## [0.3.11] - 2026-07-06
### Changed
- docs: consolidate under docs/ (Kubernetes/Istio-style layout) + refresh stale context

## [0.3.10] - 2026-07-02
### Changed
- docs(openspec): archive themis-core-model + sync specs; docs current to v0.3.9

## [0.3.9] - 2026-07-01
### Added
- feat(feeds): user-defined feed registry (vexfeed.feeds delta list) (@invalid-email-address)

### Changed
- release: v0.3.9 — feed registry (user-defined feeds) (@invalid-email-address)

## [0.3.8] - 2026-07-01
### Added
- feat(api): scoped vulnerability-listing endpoints (product/project/version) (@invalid-email-address)

### Changed
- ci: fix changelog workflow base branch on tag push (detached HEAD) (@invalid-email-address)
- release: v0.3.8 — scoped vulnerability-listing endpoints (@invalid-email-address)

## [0.3.7] - 2026-07-01
### Changed
- release: v0.3.7 — OSV GIT-range over-match fix (@invalid-email-address)

### Fixed
- fix(osv): skip GIT-type ranges so commit hashes never become version bounds (@invalid-email-address)

## [0.3.6] - 2026-07-01
### Changed
- docs(backlog): record RPM module fan-out vs Red Hat per-subpackage VEX as known characteristic (@invalid-email-address)
- release: v0.3.6 — Red Hat VEX minor-stream false-resolution fix (@invalid-email-address)
- docs: bring backlog + STATUS + PROJECT_CONTEXT current to the v0.3.x line (@invalid-email-address)

### Fixed
- fix(vex): scope Red Hat verdicts to main enterprise_linux stream + read epoch qualifier (@invalid-email-address)

## [0.3.5] - 2026-06-29
### Added
- feat(vex): Red Hat VEX overlay via on-demand Security Data API (Option B) (@invalid-email-address)

### Changed
- release: v0.3.5 — Red Hat VEX overlay (on-demand Security Data API) (@invalid-email-address)

## [0.3.4] - 2026-06-29
### Changed
- release: v0.3.4 — preserve backfilled CVSS in catalog upsert (@invalid-email-address)

### Fixed
- fix(correlation): preserve backfilled CVSS in catalog upsert (no clobber with empty/zero) (@invalid-email-address)

## [0.3.3] - 2026-06-29
### Changed
- release: v0.3.3 — distro-authoritative correlation + NVD backfill robustness + remediation surfacing (@invalid-email-address)

### Fixed
- fix(correlation): distro-authoritative identity + NVD backfill robustness + remediation surfacing (@invalid-email-address)

## [0.3.2] - 2026-06-28
### Changed
- test(correlation): golden Trivy/Rocky SBOM fixture + rpm-shape regressions (@invalid-email-address)
- docs(backlog): record the empty Red Hat CSAF VEX overlay gap (@invalid-email-address)
- release: v0.3.2 — correlation correctness (canonical CVE + el8/el9 streams) + feeder resilience (@invalid-email-address)

### Fixed
- fix(feeds): post-v0.3.0 feed resilience and severity-bucket fixes (@invalid-email-address)
- fix(correlation): key findings by canonical CVE, not advisory id (GHSA/RLSA) (@invalid-email-address)
- fix(correlation): scope RPM findings to their release stream (el8 vs el9) (@invalid-email-address)
- fix(correlation): read RPM release stream from purl + fixed NEVRA (@invalid-email-address)

## [0.3.0] - 2026-06-24
### Changed
- themis-core-model: add D15 Durable-Enrichment Identity Contract. (@invalid-email-address)
- themis-core-model: implement v0.3.0 schema restructure (Groups 1-9) (@invalid-email-address)
- themis-core-model: fix Layer 0 vulnerability correlation and identity (v0.3.0) (@invalid-email-address)
- themis-core-model: fix composite risk score saturation (v0.3.0) (@invalid-email-address)
- docs(backlog): add Layer-0 feeder + observability defects for next cycle (@invalid-email-address)
- docs(backlog): consolidate Layer-0 refactor plan (CR-1..CR-10) into backlog (@invalid-email-address)
- docs(readme): canonical from-scratch getting-started runbook (@invalid-email-address)
- refactor(layer-0): unify version/correlation/observability core (CR-1..CR-10) (@invalid-email-address)
- docs: reconcile backlog/status/README to the finished Layer-0 refactor (@invalid-email-address)
- release: v0.3.0 — core-model + Layer-0 refactor (docs, changelog, version plan) (@invalid-email-address)

## [0.2.1] - 2026-06-18
### Changed
- Document Alpine SBOM bring-up gaps and Phase 2a follow-ons in backlog. (@invalid-email-address)
- Add intel-source-tiers reference and Phase 2a blocking feed-reliability tasks. (@invalid-email-address)
- Archive Phase 2a: update STATUS.md, backlog, and README for post-2a state. (@invalid-email-address)
- Archive themis-phase-2a and establish canonical openspec/specs/ tree. (@invalid-email-address)
- Reconcile release versioning: v0.1.0 retag + v0.2.1 maintenance line. (@invalid-email-address)
- Sync repo memory snapshot with current phase/release state. (@invalid-email-address)
- Tighten core-model gating: it gates schema-dependent items, not v0.2.1. (@invalid-email-address)
- Propose themis-v0-2-1: maintenance release (feed reliability + Phase 1 hardening). (@invalid-email-address)
- Backlog: add feed-observability and feed-registry candidate changes. (@invalid-email-address)
- v0.2.1: add component-mismatch correlation logging (D5, group 4b) (@invalid-email-address)
- Complete v0.2.1 Alpine signal reliability patch. (@invalid-email-address)
- Sync v0.2.1 status tracking with implemented scope. (@invalid-email-address)
- Archive themis-v0-2-1 and sync canonical specs. (@invalid-email-address)
- Propose themis-core-model: greenfield schema restructure (v0.3.0). (@invalid-email-address)
- v0.2.1: harden Alpine backfill and upload-sbom helper scripts. (@invalid-email-address)

## [0.2.0] - 2026-06-14
### Changed
- Add CHANGELOG.md and fix changelog workflow first-run detection. (@invalid-email-address)
- Fix CVE correlation by wiring OSV and structured package matching. (@invalid-email-address)
- Map PURL ecosystems to OSV names and skip unsupported feeds. (@invalid-email-address)
- Document SBOM correlation, OSV mapping, and Linux distro debugging in README. (@invalid-email-address)
- Add verification checklist and Phase 1 post-bring-up task tracking. (@invalid-email-address)
- Archive Phase 1 OpenSpec, establish Phase 2 planning baseline (@invalid-email-address)
- Document Phase 2 architecture: AI intelligence pipeline and threat intelligence design. (@invalid-email-address)
- Add Phase 2a Signal Foundation OpenSpec planning artifacts. (@invalid-email-address)
- Complete Phase 2a Signal Foundation for v0.2.0 release. (@invalid-email-address)

## [0.1.0] - 2026-06-08
### Added
- Initial commit (@tofchaliss)
- Initial setup of project files and directory structure. (@invalid-email-address)

### Changed
- Refactor project structure and update configuration files for improved organization. (@invalid-email-address)
- Refactor domain package documentation, streamline main application logic, and enhance Makefile for better build management and organization. (@invalid-email-address)
- Update task definition to include Clean Architecture gate, revise coverage targets, and enhance project structure with new directory layout and dependencies for improved organization and compliance with architectural standards. (@invalid-email-address)
- Refactor project structure to improve organization, update dependencies, and enhance documentation for better compliance with architectural standards. (@invalid-email-address)
- Implement Phase 1 backend with property-based testing and CI workflows. (@invalid-email-address)
- Fix config docs so ./bin/themis startup requirements are clear. (@invalid-email-address)
- Fix make migrate-up by building golang-migrate with postgres driver. (@invalid-email-address)
- Fix chi panic by mounting API middleware inside /api/v1 routes. (@invalid-email-address)
- Document end-to-end local setup in README Getting Started guide. (@invalid-email-address)
- Document testing Themis with a user-supplied CycloneDX SBOM. (@invalid-email-address)
- Fix upload response returning nil ingestion_id. (@invalid-email-address)
- Document local SQL steps to reset or delete ingested SBOM data. (@invalid-email-address)
- Fix duplicate scans when multiple ingestion jobs reference one SBOM. (@invalid-email-address)
- Defer configurable debug logging to Phase 2 runtime-observability. (@invalid-email-address)

<!-- generated by git-cliff / .github/workflows/changelog.yml -->
