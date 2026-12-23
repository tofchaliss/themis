# Proposal — phase3-estate-components (EDR-ESTATE-01, to be written)

Status: **PLANNED, not started.** Every step waits for the owner's go (release freeze).

## Why

A comparison of Themis with the OpenSSF projects GUAC and Trustify (owner ask, 2026-12-15) found
four things Themis cannot do today, each one a shipped feature in tools many organisations run
(component search and component policies in OWASP Dependency-Track, malware alerts fed by the
OpenSSF malicious-packages list):

1. **Find a package across the estate.** Evidence keeps a release's inventory as one JSON block per
   upload. Nothing answers "which Products, Projects and Releases ship package X".
2. **Show malware.** The OSV reader refuses any record with no CVE
   (`internal/knowledge/adapters/feed/osv.go`, "no canonical CVE"), so `MAL-` records, which OSV
   already returns for the components Themis asks about, are dropped.
3. **Flag a bad package that has no CVE yet.** A card is keyed by exactly one CVE, so a backdoor
   reported before its CVE cannot be tracked.
4. **Licences.** The parsers drop the licence fields of an SBOM component.
5. **A release check for the build.** A pipeline can upload, but no call answers "may this release
   ship" by policy.

## What changes

Five steps, one or two PRs each, each on the owner's go, in this order:

- **E1 package search.** Evidence component index + read call + GUI page. No existing behaviour
  changes.
- **E2 licence.** Parsers keep the licence; per-release licence list and CSV export.
- **E3 malware.** Knowledge keeps OSV `MAL-` records as cards without a CVE; Governance opens
  Findings on them.
- **E4 bad-package flag.** A person flags a package; Findings open on every Release that has it,
  now and on later uploads.
- **E5 release check.** A check rule (installation / Product / Release, nearest wins) and a read
  call that answers pass, fail or not ready, with reasons.

## Out of scope here

Most-used component ranking, end-of-life signals, an "unknowns" page, signature checks on uploads,
OpenSSF Scorecard signals, running GUAC beside Themis, and a chat front end. No public report of
steady production use was found for the ranking, the unknowns page, GUAC as a side system or the
chat front end (checked 2026-12-21); they stay ideas until the owner picks them.

## Impact

API changes (spec-first) in Evidence, Knowledge and Governance; domain model changes (licence on
a component; a card without a CVE; a flag; a check rule); migrations in Evidence, Knowledge and
Governance. E3 is the wide one: feeds, scoring, the CVE-first GUI list and the PSIRT identifiers
all assume a card is a CVE. Each step keeps `make check-ci` green and ends with `make vet-tags`.
