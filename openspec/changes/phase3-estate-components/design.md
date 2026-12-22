# Design — phase3-estate-components

The design of record will be `docs/engineering/decisions/EDR-ESTATE-01.md`, written and accepted
before E1 starts. Until then this file holds the starting position and the open decisions.

## Facts on `main` (2026-12-22)

- Evidence: `evidence.canonical_inventory` is JSONB per upload; no component table. A component
  is purl, name, version, ecosystem, source package. The raw document is kept forever, so an old
  upload can be re-read.
- Knowledge: `faultlines.cve` is `NOT NULL UNIQUE`. `release_inventory_versions` names the SBOM a
  Release is judged from.
- Governance: a Finding is keyed by (release, faultline id) and carries the CVE only as a label.
  The rebuild policy already resolves installation / Product / Release, nearest wins.

## Steps

- **E1.** A component index in Evidence: one row per component of an SBOM (release, evidence,
  purl, name, version, ecosystem, source package). Written at registration in the same
  transaction; a one-time backfill from the stored inventory. Only the newest SBOM of a Release
  that is not withdrawn is searched. Read call: search by name or purl, optional version, exact
  first and "contains" as an option. The dashboard joins Registry for Product, Project and the
  customer reach it already reads. No cross-context import: Evidence answers release ids only.
- **E2.** The CycloneDX and SPDX parsers keep the licence fields as written (no normalising).
  Stored in the index; old uploads re-read from the raw document. Per-release licence list with
  counts and a CSV export. Components with no licence stated show as "not stated".
- **E3.** The OSV reader keeps records whose id starts with `MAL-`. The card's business key
  widens from "one CVE" to "one canonical id". Such a card skips NVD, EPSS/KEV, CVE.org and fix
  bounds. Matching is the existing package + version compare. Governance opens a Finding of fixed
  Critical severity that no machine verdict clears. Existing alert routes carry it. No effect on
  rpm components.
- **E4.** A flag (package name or purl, optional version range, reason, reference, author) is a
  card of the E3 kind with a local id and source "operator". Created and ended by a person only.
  Findings open through the E1 index and on later uploads; ending the flag resolves them and
  keeps the history.
- **E5.** A check rule per installation / Product / Release. First rule proposed: fail on a
  malware Finding, a flagged package, or an open undecided Critical Finding. The read call
  answers `pass`, `fail` or `not_ready` with reasons; `not_ready` until the Release's evaluation
  after its newest SBOM is complete. It never refuses an upload and never changes a Finding.
  Every answer given is stored.

## Open decisions (owner)

1. Go per step during the freeze (proposed: E1 first).
2. Which SBOM counts when a Release has several (proposed: newest not withdrawn; see
   `EV-CURRENT-SBOM-1`).
3. Search every Release or only the newest per Project (proposed: every, with a switch).
4. Card key: widen to one canonical id, or a second aggregate for non-CVE cards (proposed: widen).
5. Malware severity and closing (proposed: always Critical, closed by a person only).
6. First rule of the release check (proposed above).

## Risks

- E3 touches every reader that assumes a CVE; the EDR lists each one before any code.
- Index size: one row per component per upload; replaced uploads can be left out.
- E5 timing: a build that reads before the evaluation is complete must get `not_ready`, never a
  pass.
