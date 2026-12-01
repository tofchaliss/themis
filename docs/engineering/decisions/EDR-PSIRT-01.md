# EDR-PSIRT-01 — PSIRT early alert on the Overview: newly published critical and high CVEs per product

Status: **PROPOSED — 2026-11-23, revision 2; revision 3 (bulletin register) proposed 2026-11-24, B1 and B2 built the same day.** The owner answered choices 1-6 and A-C on 2026-11-23.
The same day the owner approved the Knowledge change, a new read API and this design PR ("let us
see how it performs, if not we will revert"). Revision 2 follows the owner's reframing at 15:43Z
(below). Q1 answered 2026-11-24: (a) name match. P1, P2 and P3 built and the P4 VM check run 2026-11-24 (see Realization notes).
Superseded in part 2026-12-01: EDR-PSIRT-02 (PROPOSED) replaces the live read-time model of P1-P3 with a
stored index, candidates and triage. The bulletin register (revision 3) is unchanged.
Date: 2026-11-23
Author: the design discussion of 2026-11-23 (thread "Add PSIRT product severity view").

## Purpose

The owner's ask (2026-11-23): as part of PSIRT, teams need a page on the Overview that shows **the
latest issues in the world that may hit our products**, each with a severity.

**Revision 2 (owner, 2026-11-23 15:43Z).** The page is an **early alert, the first bucket before
the Themis engine**. It is not a view of Themis's own Findings:

1. It lists CVEs **the world published recently** with a **critical or high original (source)
   score**, including CVEs that Themis has **not yet** filed against any product.
2. It shows **no Themis (Expert) score**. The team assesses after the alert, so a Themis score
   adds nothing here.
3. "Latest" means **latest in the world**. A CVE that a scan brings in is already handled by the
   scanner intake and the Themis engine, so there is no "new in product" view.

Revision 1 rolled up existing Findings per product. That shape is withdrawn: it only shows what
the engine has already filed.

## What Themis has today (measured 2026-11-23, main `6eb71cc`)

1. **A live world read already exists.** `GET /api/v1/faultlines/published-recently?days=N`
   (Knowledge, GUI-16) asks NVD for the CVEs published in the last N days (at most 30). For each
   one it returns the CVE, publish time, summary, severity, score, and whether the estate holds a
   card for it. It stores nothing ("Gathering Is Not Knowing", EDR-KNOWLEDGE-01 D5).
2. **The NVD record behind that read carries the rest.** Each record also has `lastModified`,
   `weaknesses` (CWE ids) and `configurations` (CPE products). Today the read drops all three.
3. **A brand-new NVD record often has no CPE products yet.** NVD's analysis ("Awaiting
   Analysis") can take days. The CNA's CVE.org record usually names the `affected` vendor, product
   and package from day one. Knowledge already reads CVE.org records (`CVEOrgClient`,
   EDR-SCORING-01 S2).
4. **Product components are known.** Evidence keeps the inventory of every release, with
   component names and PURLs. Knowledge already reads it (`adapters/evidence`) for discovery.
   Registry maps each release to its project and product.
5. **Cards do not keep the publish date or the CWE.** That only matters once a CVE enters the
   engine. The alert page reads the world record directly.

## Proposed model

### What one alert row shows (owner, 2026-11-23)

| Column | Comes from |
| --- | --- |
| CVE number | the world record |
| Original score and severity | the source's CVSS Base score (NVD, else the CNA's rating in CVE.org) |
| Issue type | a short word from a fixed CWE table, with the CWE id beside it (choice 6-a) |
| Published / updated | the source's publish time and last-modified time |
| Component | the product component(s) that the CVE's affected names matched (Q1), or "not known" |
| Product(s) | the product(s) that hold the matched component |
| In Themis | whether Themis already has a card or Findings for it, as a link when it does |

The default filter is **critical and high** only and the **last 7 days** (1, 7 and 30 to pick).
Rows sort by score, then newest first. No Themis score appears anywhere on the page.

### Product severity (choices 1-a, 2, A)

When one CVE hits several products, each product row shows the CVE's **original score**. When
sources differ, the **highest** source score wins (A). The page lists world records, not
Findings, so choices 3 and 5 have no effect here. Decisions come after the alert, in the engine.

### Discovery health beside the alert (owner direction, 2026-11-23)

Source health shows as its **own** signal beside the list. When a source is behind, the page says
"No new issues, but N sources are behind" and never shows an empty "all clear". The freshness
model belongs to Knowledge and gets its own record. That covers per-source objectives,
feed-check freshness versus publication-to-ingestion latency, and the reconciliation contract.

Measured 2026-11-23: `feed_health` keeps `last_success_at`, `last_failure_at` and
`consecutive_failures` for each source. The stale threshold is set per **tier** (25 h for Tier 1,
48 h for Tier 2), not per source.

### Q1: how is a world CVE tied to a product before any Finding exists? (SETTLED by the owner 2026-11-24: (a))

- **(a) Name match (recommended).** Match the CVE's affected names against the component names in
  the product's releases, by normalized name, ignoring version. The affected names are NVD's CPE
  products plus the CNA's `affected` vendor, product and package from CVE.org, which covers the
  days before NVD analyses the record. The row says which component matched and on what. Expect
  some false alarms. That is the right direction for an alert: the team assesses next, and the
  engine decides.
- (b) Name match plus version range, where the source gives one. This raises fewer false alarms,
  but a distro backport or a missing range hides a real hit, and doing this well is the Themis
  engine's job.
- (c) No product tie. List every critical or high CVE in the world and let the team filter by
  text. This is simple, but a busy day means hundreds of rows.

With (a), a CVE that matches no product still appears under an **"All world"** tab, so a weak name
match never hides anything critical.

### Backend read (API change, which the owner agreed to on 2026-11-23)

One **Knowledge** read, because Knowledge owns the world feed and already reads the inventory:

```
GET /api/v1/psirt/alerts?days=7&min_severity=high
```

Each row: `cve`, `published`, `modified`, `summary`, `original_score`, `original_severity`,
`score_source`, `cwes`, `issue_type`, `matches` (each with `product_id`, `product_name`,
`component`, `matched_on`), and `carded`.

- **Live and relevance-bounded**, like `published-recently`: nothing from the world feed is stored
  (EDR-KNOWLEDGE-01 D5). An operator's gather stays the one act that creates a card.
- The **CWE table** is a pure domain function in Knowledge (`IssueType`, versioned, 100% coverage
  tier).
- **Product names** come from Registry. This needs a small read client in Knowledge (a new client
  seam), and its release-to-product walk mirrors Governance's `ReleaseProducts`. Component names
  come from the existing Evidence client, cached per poll, never one call per row.
- The same read can later feed a Teams alert ("a new critical CVE may hit product X"). That is a
  later step.

## Steps (each is its own PR, and each waits for the owner's go)

- **P0** This record (docs only).
- **P1** Knowledge: carry `lastModified`, CWE ids and affected names on the live world read; add
  the CWE table; add the CVE.org affected names for records NVD has not analysed yet.
- **P2** Knowledge: product matching (Q1) and `GET /psirt/alerts`, with the Registry client.
- **P3** GUI: the PSIRT card on the Overview: Critical/High, a 1/7/30-day window, a product
  picker, an "All world" tab and the source-health strip.
- **P4** VM check, written back here as realization notes.

## Revision 3: the bulletin register (owner, 2026-11-24, PROPOSED)

The owner asked for the PSIRT list to read like the team's bulletin register. An admin adds a
bulletin (the team's own write-up of an issue) and links it to the alert row. This is the first
thing the PSIRT page **stores**. It stores what a person wrote, never the world feed, so
EDR-KNOWLEDGE-01 D5 still holds: the alert list stays live and unstored.

### Owner answers (2026-11-24)

| # | Question | Answer |
| --- | --- | --- |
| R1 | Fields the admin types | bulletin ID, bulletin title, bulletin link (SharePoint), TSN/Alert link, a free note |
| R2 | Who edits | an `admin` key or admin GUI user, for every product today. Later, users scoped to a product |
| R3 | Rows with a bulletin outside the 1/7/30-day window | stay listed, under a **Bulletins** tab, newest on top |
| R4 | A bulletin with no CVE (e.g. a CA key compromise) | allowed |
| R5 | Where it lives | the **Knowledge** database |
| R6 | Type (Vulnerability or Risk) | derived, not typed: **Vulnerability** with a CVE, **Risk** without (owner OK 2026-11-24) |

### Model

- **Bulletin** (Knowledge domain, a small aggregate of its own). It has an opaque id, plus:
  - `bulletin_id` (the team's number, unique, free text);
  - `title`;
  - `bulletin_url` and `alert_url` (http or https only, checked);
  - `note`;
  - `cve`, which is optional and normalized. At most one live bulletin per CVE;
  - `report_date`, which defaults to the day it was created;
  - created and updated stamps with the actor (the key id).

  `Type` is derived (R6). The CVE link, the CWE issue type ("Technology area") and the CVE's last
  update come from the live world read when the row has a CVE.
- **History**: every create, edit and removal appends one row (`at`, `actor`, `action`, the
  fields before and after). Nothing is ever overwritten without a trace. A removal is a
  tombstone, so the register keeps the record and the GUI hides it.
- **Edit rule** (R2): one pure domain function, `CanEditBulletin(actor, bulletin)`. Today it
  returns true only for an admin principal. A later step can let a `product:<id>` key edit a
  bulletin tagged with that product (the existing scope vocabulary, EDR-SECURITY-01). The
  handler adds the explicit admin check, because `RequireWriteScope` also lets product keys
  write.

### API (Knowledge)

```
GET    /api/v1/psirt/bulletins            every live bulletin, newest report_date first
POST   /api/v1/psirt/bulletins            create (admin)
PUT    /api/v1/psirt/bulletins/{id}       edit (admin)
DELETE /api/v1/psirt/bulletins/{id}       tombstone (admin)
GET    /api/v1/psirt/bulletins/{id}/history
```

`GET /psirt/alerts` rows gain `bulletin` (id, bulletin_id, title, bulletin_url) when one is
linked to the CVE.

### GUI

- A third tab, **Bulletins**, beside "Our products" and "All world", lists newest first. Its
  columns are ID, CVE, vulnerability name (title), report date, bulletin (title as link),
  additional info (CVE link, last updated, TSN/Alert link, note), technology area and type.
  Admins see Add / Edit / Remove.
- The alert tabs gain a **Bulletin** column: the link when one exists, or **Add** for an admin
  (prefilled with the CVE).

### Steps (each on the owner's go)

- **B0** this revision (docs only).
- **B1** Knowledge: the domain type and edit rule, a migration (table plus history),
  the store, and the API with tests. The store tier is 80% and domain/app are 100%.
- **B2** GUI: the Bulletins tab, the alert column, the admin form.
- **B3** VM check.

## Not in scope

- A Themis score, decision or Position on this page. Those come after the alert, in the engine.
- Storing the world feed. Only matched rows might ever be kept, and only if the owner asks.
- A stored or exported product severity.
- The freshness model and the reconciliation contract. Those go in a separate Knowledge record.

## Owner choices (record)

| # | Choice | Answer (2026-11-23) |
| --- | --- | --- |
| 1 | Which releases count | (a) every release of every project |
| 2 | Severity basis | the **original (source)** severity, not Expert |
| 3 | Which releases still affect | (a), no effect in revision 2 |
| 4 | "Latest" | (b) published by the world |
| 5 | No Expert score | (a), no effect in revision 2 |
| 6 | Issue type | (a) fixed CWE table, with the CWE id shown |
| A | Highest source score wins | yes |
| B | Show the Themis score | **no**: the page is an alert, and the team assesses after it |
| C | "New in product" filter | **no**: scanned CVEs are already in the engine |
| Q1 | Tie a world CVE to a product | (a) name match (2026-11-24) |

## Realization notes

### P1 (2026-11-24, owner "yes" to P1)

- The live world read `GET /faultlines/published-recently` now carries, from the same NVD
  record it already fetched: `modified` (NVD `lastModified`; absent when not stated, never the
  fetch time), `cwes` (normalized, sorted, NVD placeholders dropped), `issue_type` +
  `issue_type_table` (the fixed table, version `1`), and `affected_products` (NVD CPE
  application parts, the same filter as the carrier products, so an OS that bundles a library is
  not named). Still live, still stores nothing.
- The CWE table is `domain.IssueType` in `internal/knowledge/domain/weakness.go`, 100% covered.
  When a CVE has several CWEs the first table row any of them maps to wins (worst type first);
  an unmapped CWE reads "Other". The CWE id is always on the wire beside the word.
- Not in P1, moved to P2: the CVE.org `affected` names for records NVD has not analysed yet.
  They need one CVE.org fetch per fresh critical/high CVE, which belongs behind the alert read's
  own cache, not on every page view of this read.

### P2 (2026-11-24, owner "start p2")

- `GET /api/v1/psirt/alerts?days=7&min_severity=high` (Knowledge). It reads the same live
  world list as `published-recently`, keeps rows whose original score is at or above the floor
  (critical | high | medium | low, default high; an unscored row is never an alert), and sorts
  by score, then newest, then CVE id. No Themis score is on the wire.
- **CVE.org gap filling.** A row NVD left without a score or without affected names gets one
  CVE.org lookup: the CNA's `affected` vendor/product/package names join the match, and a
  higher CVE.org score replaces NVD's (choice A; `score_source` says which). Rows that are
  already critical or high go first. At most 100 lookups per read, 4 at a time, all within a 20 s
  budget; the rest are counted in `lookups_skipped`. A failed lookup leaves the row as NVD gave
  it. No enable flag: like `published-recently` it runs only on a page view, never on a schedule.
- **Name match** (`domain.AffectedNames`, `domain.MatchComponents`, 100% covered). Both sides
  are lower-cased with `_` and spaces read as `-`. A component matches on its name, its source
  package (`openssl-libs` from `openssl`) or the last path segment (`golang.org/x/net` -> `net`).
  Names shorter than 3 characters never match. Version is ignored.
- **Estate.** Registry is read through a new client seam (`adapters/registry`,
  `THEMIS_REGISTRY_URL`, default `:8082`, with `THEMIS_API_KEY`), and each release's newest SBOM
  inventory through the existing Evidence client. The walk is reused for 15 minutes. If any hop
  fails, the rows are still listed with `estate_unavailable: true`, so the page never reads "no
  product hit" when it could not look.
- The handler keeps one answer per (window, floor) for 5 minutes, like `published-recently`.
- **Known limits of a name match** (accepted with Q1): a CPE product spelled differently from the
  package (`http_server` vs `httpd`, `linux_kernel` vs `kernel`) does not match. A generic name
  can match an unrelated component. Both are visible on the row (`matched_on`), and the "All
  world" tab (P3) still lists every row. An alias table is a possible later step, if the VM check
  shows it is needed.

### P3 (2026-11-24, owner "yes" to P3)

- The **PSIRT early alert** card sits on the new GUI's Overview (`/next/`), under the hero row
  (`web/dashboard/src/components/psirt-card.tsx`). It reads `GET /psirt/alerts` when the page
  opens and reuses the answer for 5 minutes, the same as Knowledge's own cache.
- Controls: **Critical and High** (default) or **Critical only**; a **1 / 7 / 30 day** window
  (default 7); **Our products** (rows with at least one name match, default) or **All world**
  (every row); and a **product picker** on the products tab, built from the products the rows
  matched.
- Columns: original score with its severity and source (`nvd` | `cve.org`), CVE (links to the
  NVD record, with the summary on hover), issue type with the CWE ids under it, published and
  updated (relative, exact time on hover), product and component (the matched name on hover;
  "not known" when nothing matched), and **In Themis** (a link to the CVE page when the estate
  holds a card, else "not yet"). No Themis score anywhere.
- **Source health beside the list**, from `GET /feeds`: a source whose status is `stale` or
  `degraded` is "behind" (informational feeds never are). The strip names them. An empty list
  with a source behind, or with unreadable source health, reads "No new issues, but N sources
  are behind" and never an all clear.
- `estate_unavailable` shows a warning and "inventory not read" in place of "not known", and
  the products tab says "Products could not be checked" instead of "no product hit".
  `lookups_skipped` is stated in one line. A Knowledge node without the read (404) says the
  alert is not available on that node.

### P4 (2026-11-24, VM check, owner)

Measured on the test VM (auth on), `GET /psirt/alerts?days=7&min_severity=high`:

| What | Value |
| --- | --- |
| Rows (critical or high, 7 days) | 1018 |
| Rows with affected names (NVD CPE, plus CVE.org for the first 100 looked up) | 219 |
| Rows with no affected names | 799 |
| Rows matched to a product | 1 |
| `lookups_skipped` (over the CVE.org cap of 100) | 1656 |
| `estate_unavailable` | false (Registry and Evidence read fine) |

Two findings, both fixed in the follow-up PR:

1. **A false alarm from a path's last segment.** A Go module component
   (`github.com/go-openapi/runtime`) matched another vendor's CPE product `runtime`, at CVSS
   10. The last segment alone is too loose. **Fix:** the match now keeps each affected name's
   vendor (`domain.AffectedRef`; NVD's CPE vendor, the CNA's `affected` vendor). A path-shaped
   component matches on its last segment only when the vendor is one of its other segments
   (`go-openapi:runtime` matches; a bare or another vendor's `runtime` does not). A host
   segment reads without its domain, so `golang.org` fits the vendor `golang`. A whole-name or
   source-package match is unchanged. `matched_on` reads `vendor:product` for a path match.
2. **Most of a fresh week has no names to match.** 78% of the rows had none, and one read could
   ask CVE.org about only 100. **Fix:** each CVE.org answer (a "nothing there" included; never
   an error) is reused for 6 hours (`PSIRTCVEOrgTTL`), so each read asks only about rows not yet
   answered and the list fills in over a few page views. The cap is now 200 per read, still
   inside the 20 s budget. A row NVD scored below the floor is no longer looked up, because it
   is not an alert and its names would show nowhere. A lookup that the budget cuts off now
   counts in `lookups_skipped`.

The one estate match was the false alarm, so the honest count for that week is no product hit
among the 219 named rows. The GUI check of the card is still open.

**Overview layout (owner, 2026-11-24).** The Overview is now one compact top row and the PSIRT
list below it:

- "Find a CVE" with only the box and a small search button;
- one "Status" card with the four figures (products, feeds healthy, exploit signals, degraded
  feeds);
- a smaller "Estate risk" donut;
- "Quick links" (Releases, Upload an SBOM, Feed health), which replaces the old section at the
  bottom.

The rest of the page is the PSIRT list, now 25 rows per page.

### P4 second round (2026-11-24, owner "yes" to fix 2)

Measured after the first fixes, `days=30&min_severity=high`:

| What | Value |
| --- | --- |
| Rows | 806 (fewer than the 7-day window's 1018) |
| Rows already in Themis (`carded`) | 6 |
| Of those, matched to a product | 0 |
| Carded rows naming `libexpat`, where the component is `expat` | 2 |
| Carded rows with no names yet | 4 |

Three causes, all fixed:

1. **The newest CVEs were cut off.** NVD returns a window oldest first, and the read's page
   budget is 10 x 200 CVEs. A busy window ran past it, and the read dropped the newest CVEs,
   the ones an alert exists for. That is why 30 days listed fewer rows than 7. **Fix:** when the
   first page says the window is larger than the budget, the read drops that oldest page and
   jumps to the newest pages. The CVEs it skips are counted as `older_not_read` (a new field of
   `GET /psirt/alerts`), and the card says so.
2. **A CVE already in Themis did not show its products.** **Fix:** for a carded row, the alert
   reads Knowledge's own live match rows (`MatchesByCVE`: `faultline_matches` joined to
   `faultlines`, retired rows left out), maps each release to its product through the same
   estate walk, and lists those first with `matched_on: "themis"`. That is exact and
   version-aware. A name match for the same component is not repeated. If the engine read
   fails, `estate_unavailable` is set.
3. **Spelling: "libexpat" vs "expat".** **Fix:** a leading `lib` is not part of the spelling on
   either side, unless fewer than 3 characters remain (`libc` keeps it). The source's name is
   the one reported in `matched_on`.

### B1 and B2 (2026-11-24, owner "Go B1 and B2")

**B1, Knowledge.**

1. **Domain** (`domain/bulletin.go`): `BulletinInput`, `Bulletin`, `NormalizeBulletin` and the
   one edit rule `CanEditBulletin`. Limits: bulletin ID 64 characters, title 300, note 4000,
   each link 2000. A link must be an absolute `http` or `https` URL. The CVE is stored in its
   canonical spelling. The report date is a day.
2. **Store** (migration `000014`): `psirt_bulletins` and `psirt_bulletin_history`. Two partial
   unique indexes keep one **live** bulletin per bulletin ID and per CVE. A removal sets
   `removed_at`. Every write and its history row commit in one transaction. The history keeps
   the whole bulletin before and after as JSON with the API's keys.
3. **API**: the five routes of this revision, plus `bulletin` on each `GET /psirt/alerts` row.
   The join runs after the alert cache, so a new bulletin shows on the next read. A register
   that cannot be read leaves the rows without a bulletin and does not fail the alert.
4. **Who may write.** Knowledge refuses a key that is not `admin` with 403. With auth off on
   the node, every caller may write and the history records `unauthenticated`.

**B2, GUI.**

1. A **Bulletins** tab on the PSIRT card, with the columns of this revision. "Technology area"
   and "CVE updated" come from the live alert read, so they show only while the CVE is in the
   chosen window.
2. A **Bulletin** column on the two alert tabs: the bulletin ID as a link, or **Add** for an
   admin, which opens the form with the CVE filled in.
3. One form to add, edit and remove. Remove asks once more before it acts.

**Two things found while building.**

1. **The dashboard gate had to learn "admin only".** The dashboard sends the node's own key for
   every GUI request, so Knowledge cannot tell a product-scoped GUI user from an admin. The
   proxy gate (`internal/dashboard/proxy`) now refuses a bulletin write from a session that is
   not `admin`. A direct API call is refused by Knowledge itself.
2. **The history names the key, not the GUI user.** For a change made in the GUI, the actor is
   the dashboard's node key, the same as every other GUI write today (EDR-GUI-01 D4, until
   key pass-through). Tracked as `PSIRT-BULLETIN-ACTOR-1`.

**Not built:** a GUI view of a bulletin's history (the API has it), and product-scoped editing
(R2, later).
