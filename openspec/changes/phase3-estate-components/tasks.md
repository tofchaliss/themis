# Tasks — phase3-estate-components

No `specs/` deltas — archive with `openspec archive phase3-estate-components --skip-specs -y`.
Every step waits for the owner's go and lands as its own PR.

## Group 0 — Record

- [ ] 0.1 Owner answers the six open decisions in `design.md`.
- [ ] 0.2 EDR-ESTATE-01 written and ACCEPTED.

## Group 1 — E1 package search

- [ ] 1.1 Evidence migration (up / down): component index; written at registration.
- [ ] 1.2 One-time backfill from the stored inventory; withdrawn uploads left out.
- [ ] 1.3 Read call (spec-first), store, handler, tests; coverage registered.
- [ ] 1.4 Dashboard: Component search page (Product, Project, Release, customer reach).
- [ ] 1.5 VM check: a package known to be in several Products; count equals a direct query.
- [ ] 1.6 `make vet-tags` green.

## Group 2 — E2 licence

- [ ] 2.1 Parsers keep the licence fields (CycloneDX, SPDX); domain field on the component.
- [ ] 2.2 Index column + re-read of old raw documents.
- [ ] 2.3 Per-release licence list, CSV export, GUI column.
- [ ] 2.4 VM check; `make vet-tags` green.

## Group 3 — E3 malware

- [ ] 3.1 EDR section: every reader that assumes a CVE, and what a non-CVE card skips.
- [ ] 3.2 Knowledge: card key widened (migration up / down), OSV reader keeps `MAL-` records.
- [ ] 3.3 Governance: Finding on a malware card, fixed Critical, no machine clearing.
- [ ] 3.4 GUI and alert texts.
- [ ] 3.5 VM check: a test SBOM with one package from the public malware list.
- [ ] 3.6 `make vet-tags` green.

## Group 4 — E4 bad-package flag

- [ ] 4.1 Flag record, create / end by a person, history kept.
- [ ] 4.2 Findings on every Release that has the package, and on later uploads.
- [ ] 4.3 GUI: flag form on the Component search page.
- [ ] 4.4 VM check; `make vet-tags` green.

## Group 5 — E5 release check

- [ ] 5.1 Check rule per installation / Product / Release with history.
- [ ] 5.2 Read call `pass | fail | not_ready` with reasons; answers stored.
- [ ] 5.3 Pipeline step example and GUI badge.
- [ ] 5.4 VM check; `make vet-tags` green.
