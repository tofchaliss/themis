# EDR-VERDICT-01 — Per-occurrence verdicts and the ownership bridge (KN-VERDICT-1)

Status: **Accepted — grilled and confirmed 2026-09-02** (all eight decisions taken with the user in one
session; evidence measured live before any decision)
Date: 2026-09-02
Author: KN-VERDICT-1 case session (CVE-2025-47273 / P1 investigation → grill)

## Purpose

Engineering Decision Record for the **KN-VERDICT-1 fix arc**: a vendor-backported fix that Themis had
fully ingested could not clear a live finding, and the finding's single all-or-nothing Position could not
be honest about a release carrying two copies of the same package with opposite truth values. This EDR
decides the occurrence-level verdict model, the RPM→language-package ownership bridge, re-verdict timing,
queue semantics, remediation selection, and the GUI shape — as one cross-cutting arc with a single owner,
because the 2026-07-31 parity audit's root-cause finding was that per-context EDRs leave exactly this kind
of horizontal concern ownerless.

**Evidence base (measured, not read from code):** CVE-2025-47273 on P1/project-alpha/R20.1.0.0-118,
verified live 2026-09-02 — the card held the exact bound `python-setuptools 0:39.2.0-9.el8_10 (rpm)`,
the `redhat` proposal had folded, feed health was honestly green, the image carried the patched
`platform-python-setuptools-39.2.0-9.el8_10` (changelog names the CVE) — and the finding stayed open
because its component is `setuptools@39.2.0 (pypi, source empty)`. Full case file:
`docs/BACKLOG.md` → KN-VERDICT-1, and the published report
(claude.ai/code/artifact/b57b9622-c500-4a8e-9e10-6503bdb91210).

## What the grounding decided (before intuition)

- **The feeds are not the defect.** Red Hat's Hydra data was fetched, folded, reconciled; Rocky's
  RLSA-2025:11044 is a 1:1 clone the `rocky` feed rightly skips (EDR-VEX-01 D11). Red Hat's record says
  RHEL 8 is *affected → fixed via RHSA-2025:11044*, NOT `not_affected` — so the Phase-2 suppression
  overlay correctly never fires and the only path that can clear the finding is the Phase-3 rpm
  fixed-verdict.
- **A name map cannot fix it (measured).** The language-package row carries bare `39.2.0` — no build
  release — so an rpm compare against `0:39.2.0-9.el8_10` is undecidable from that row alone. The bridge
  is two hops (file → binary RPM → source package); hop two already exists (`componentPackage`'s
  source-wins rule); hop one is ownership evidence only the inventory can supply.
- **The fail-safe direction is preserved.** Every fail-safe that produced this false positive exists to
  prevent false negatives. Nothing below weakens that: clearing requires affirmative evidence, and every
  undecidable input keeps the occurrence open.
- **"Overlays, never deletes" governs the whole arc.** A clearance is recorded state with a stated
  premise — never a silent row deletion. Match rows are never removed, only stateful.

## Realizes (ADR/EDR traceability)

- **EDR-GOVERNANCE-01 D1** — the (Release, Faultline) Finding business key is **upheld** (D1 below).
- **EDR-VEX-01 Phase 3** — `RPMFixedByStream` / EL-stream scoping is **reused unchanged** as the
  comparator; this EDR changes where its verdict lands, not how it is computed.
- **EDR-CORRELATION-01** — claim classes (`carrier`/`scope`/unknown-as-carrier) are untouched; only
  carrier occurrences drive queue state (D7).
- **EDR-TRUST-01** — the bridge's two evidence grades are expressed as the existing trust classes
  (Observed / Inferred), not a new vocabulary (D3).
- **EDR-KNOWLEDGE-01 D5** — no new feeds; every input to the verdict already lives on the card or in the
  inventory.
- **Domain Invariant 3 ("Gathering Is Not Knowing")** — a clearance is a deterministic computation over
  gathered evidence, honestly labeled with its evidence grade; the Inferred grade exists precisely so a
  guess is never presented as knowledge.

## Decisions

### D1 — The decision unit stays (Release, CVE); verdict state moves to the occurrence

One Finding per (release, CVE) remains the unit of human decision. Each component row (an **occurrence**)
under a Finding gains its own verdict state. A Finding leaves the triage queue only when every *carrier*
occurrence is cleared or covered by the Position. **Rejected:** splitting Findings per component (count
explosion ~3×, repeated decisions on the same CVE, breaks EDR-GOVERNANCE-01 D1, every projection, the
disposition watcher, and the AI's one-Finding grounding); status quo (a single Position over occurrences
with opposite truth values is dishonest in one direction or the other — measured: marking the Finding
`not_affected` for the patched RPM copy would silently suppress the genuinely-vulnerable pip copy).

### D2 — Record every examined occurrence, with its state; one recording path

Discovery and scanner-report intake unify into a single record-then-judge path: every examined occurrence
is recorded, and the verdict sets its state instead of silently dropping the match. States (initial
vocabulary; design.md owns the enum): `open` · `cleared_vendor_fix` (with evidence grade + reason).
"Checked and fine" becomes a visible row, so silence never has two meanings ("checked, fine" vs "never
looked" were indistinguishable in the live investigation — the missing rpm-setuptools row could not be
explained from the data). This also closes **link (b)** (scanner matches took no verdict) by unification
rather than by a parallel gate. **Rejected:** silent drops (the measured ambiguity), scanner-only gating
(two code paths for one meaning).

### D3 — The ownership bridge: two evidence grades through the existing trust classes

A language-package occurrence may be cleared by an rpm fix only via an **owning-RPM** connection:

- **Observed grade** — the SBOM carries an explicit ownership relationship (e.g. Syft's rpm→python
  edges): file → binary RPM → source package, then the existing source-wins rule meets the fix
  attribution. Pure evidence.
- **Inferred grade** — no ownership edge, but the SAME inventory holds an rpm component whose **source
  package equals the fix's attributed package** AND whose **upstream version segment equals the language
  row's version** (39.2.0 == 39.2.0), same release. A careful, labeled guess.

Both grades clear (subject to the unchanged EL-stream rpm comparator on the owning RPM's full EVR); the
grade is stored on the occurrence and always shown. A configuration switch (design.md names it) disables
the Inferred grade entirely for strict estates. **Clearing requires all of:** owning rpm present in the
inventory with full EVR · same EL stream · fix attributed to its source package. Anything less keeps the
occurrence open. **Rejected:** name-map table (version evidence missing — see grounding); Observed-only
(zero coverage on the motivating estate, and the pressure to weaken it later would arrive without design
scrutiny).

### D4 — An Inferred clearance removes the occurrence from the queue by default, clearly labeled

The label states plainly that Themis matched it itself ("matched to vendor package X at the distro
version — inferred"), distinct from the Observed label ("the scan document confirms this belongs to X").
Rationale: a Red Hat estate produces hundreds of these; leaving them half-on-the-list rebuilds the noise
the arc exists to remove. Strict mode (D3 switch) is the escape hatch. **Rejected:** downweight-until-
human-confirms as the default (someone must click through hundreds once, for a guess whose failure mode —
a pip install of the exact distro version — is rare and visible in the drawer).

### D5 — Knowledge owns the verdict; Governance mirrors it; humans stay Governance's alone

The occurrence verdict is a fact about software ("these files carry the fix") — Knowledge computes it
(all inputs live there: card fixes, inventory, comparators; it is the same comparison correlation already
performs once today) and stores it on the match record. Governance receives it over the existing event
seam (additive fields / a state-change event beside `ComponentMatched`), mirrors it on
`finding_components`, and re-derives queue state. Human decisions (accept risk, not affected) remain
exclusively Governance's book; the drawer shows which kind of "handled" each label is. **Rejected:**
Governance computes (would duplicate the comparator and need new read seams for the card's fixes and the
inventory).

### D6 — Re-verdict: immediate on real card news, plus a self-targeting catch-up sweep

- **Immediate:** when a fold actually changes a card's fix set (the KN-PROPOSAL-BLOAT-1 rule already
  makes "changed" mean real news, not a feed restating itself), Knowledge re-verdicts the occurrences
  matched to that card — a direct index lookup, nothing else touched.
- **Catch-up:** every match record carries a stamp, "verdict checked against card version N", written at
  record time. A bounded, interval-configured sweep (the KN-RECOR-1 / KN-FIX-2 pattern) picks records
  whose stamp is missing (all pre-existing rows — the P1 finding IS history) or behind their card,
  re-verdicts, stamps. Idempotent; a completed sweep writes nothing; downtime self-heals because stamps
  lag. **Rejected:** trigger-only (never heals history — the motivating finding would stay flagged
  forever); sweep-only (hours of latency for news whose arrival moment is precisely known).

### D7 — Full urgency while any carrier occurrence is open

Priority (effective and residual) is computed from open carrier occurrences ONLY, at full value; cleared
occurrences contribute zero; there is no proportional discount. A finding whose every carrier occurrence
is cleared or decided leaves the queue — that is where the noise reduction comes from. **Rejected:**
proportional scoring (nine cleared copies would drag one live path-traversal to a tenth of its urgency —
a live copy is not diluted by dead neighbours).

**Realization note 2026-12-09 (owner report).** "Leaves the queue" was applied to priority only:
the SLA clock and the breach sweep still ran for a Finding whose every active carrier was
`cleared_vendor_fix`, and the GUI lists read "open" for it. Measured on one release: 60 such
Findings, one shown as an open critical with "SLA breached". Now: Governance's SLA reads
(`SLAFactsForRelease`, `RunningSLAFacts`) skip a Finding with at least one active carrier and
every active carrier cleared (no carrier at all stays in, fail-safe; withdrawn and duplicate rows
do not count), so it shows no clock and raises no breach; the GUI decision badge reads
"cleared, vendor fix" for an undecided Finding in that state. A person's Position still wins,
and nothing is decided for anyone.

### D8 — Per-occurrence remediation, selected by the occurrence's own ecosystem

Each open occurrence gets the fix that matches its world: rpm-owned → the rpm bound; language-package →
the upstream ecosystem's fix already on the card ("upgrade to 78.1.1+"). Cleared occurrences get nothing.
`plan_remediation`'s deterministic pre-prompt grouping becomes (package, world) so "update the RPM" and
"upgrade the pip install" emerge as distinct work items. Unknown world → show the upstream fix with an
explicit "confirm how this copy was installed" caveat, never a guess. Module-stream bounds keep their
KN-MODULE-1 labeling and non-preference.

**Amendment 2026-12-15 (GOV-FIX-STALE-1): the Finding stores candidates, the read selects.**
The selection above was computed once and stored — when a component was absorbed, or when the
card enriched — over the components that were open and installed at that moment. Which fixes
are a Finding's is a function of state that keeps changing after that moment, and nothing wrote
the list again. Measured on one Finding: three httpd packages of a withdrawn upload were still
advertised with their fix in the release list, and the one package still open showed none,
because it had been cleared on the day the list was written and was reopened since (D12).

The stored list is now every fix that applies to ANY component the Finding holds, whatever its
state (name, world, EL major and — for a module build — vendor: properties of the component and
the fix, which do not change). The state-dependent part, "installed and still open", is applied
on every read of the posture, by the same function the assessment read uses. A withdrawal, a
restore or a verdict change is therefore right at the next read with no write at all.

Findings written before this hold the narrower list. They heal when their card next enriches,
and the one-time pass (`THEMIS_GOVERNANCE_REJUDGE_RANGES=1`) now writes the candidates again
from the card for every undecided Faultline, and logs `fixes_restamped`. A write that carries no
band keeps the stored band.

**Honest limits.** The pass covers undecided Faultlines only; a decided Finding heals at its
card's next enrichment. The stored list is as old as the last match or enrichment: a fix the
card learned and announced reaches it by that announcement, not by the read.

**As measured after the build (2026-12-15, test VM).** The one-time pass ran 21 minutes over
2,287 undecided Faultlines and rewrote 10,752 fix lists (`fixes_restamped`), with no error. The
measured Finding's release row now shows the open module package with the module build of its
own vendor and stream, and none of the withdrawn packages' fixes.

### D9 — GUI: the card is the headline; the drawer tells the per-occurrence story

The Faultline/Finding card stays the list row. The drawer lists occurrences with state, evidence-grade
label, plain-language reason, and per-occurrence fix advice — the measured case renders as: `setuptools
39.2.0 · cleared — vendor backport (owned by platform-python-setuptools-39.2.0-9.el8_10)` above
`setuptools 70.3.0 · open — below upstream fix 78.1.1, pip-installed`. Cleared rows sit in a quiet
section below open ones.

### D10 — An open verdict states its premise too (amendment 2026-10-26, KN-OPEN-REASON-1)

**Measured:** the Nessus VM round (SCAN-NESSUS-2), a fully patched RHEL 8 host. After KN-RHEL-MAJOR-1 the
host still held ~1,300 open rpm occurrences, all with an empty `verdict_reason`; Nessus reported no
missing update. The two inspected (CVE-2026-61109 on `mysql-libs`, CVE-2026-47242 on `ruby-libs`) were
real and unreachable by `dnf update`: the host runs the `mysql:8.0` and `ruby:2.5` module streams, and
every el8 fix on both cards is an `8.4` / `3.x` module build. Nothing on the page said so; a person had
to read the version strings side by side to find out. D2 gave a cleared row its premise and left an
open row mute — "open" was carrying "below the fix", "fix is in another stream", "no fix exists" and
"never compared" under one empty string.

**Decision.** `judgeOccurrence` writes a reason on the open verdict of every **rpm-class** occurrence,
in the vocabulary of the direct rpm verdict (the comparison it actually ran): *no vendor fix on record
for `<pkg>`* · *installed `<v>` names no EL stream* · *no el`N` fix on record for `<pkg>`* (bounds exist
for other majors only; `RPMFixedByStream` never compares across them) · *installed `<v>` is below every
el`N` fix for `<pkg>`: `<up to three bounds>`*. When the install and every same-major fix are
module-stream builds and none shares the install's upstream series (first two dot-segments —
the part a RHEL stream is named by), the reason adds *those fixes are module builds of another
series (8.4, installed 8.0) — likely another module stream*. "Likely", deliberately: a rolling
stream (`container-tools:rhel8`) does move its series, and an installed build names no stream the
rule could read. A NON-modular install whose same-major bounds are all module builds (RHEL 8's base
perl 5.26 against `perl:5.32` rebuilds — 569 rows on the measured host, 2026-10-27) gets the
base-repository wording instead: the fix was published only for a stream the host does not run.
The KN-SANITY-1 fan-out flag, when present, leads the premise instead of replacing it.

**First-day yield (2026-10-27, KN-EPOCH-1).** The premise exposed a defect on its first VM run:
280 rows read `installed 21.0.12.1.1-1.1.el8 is below … 1:21.0.12.1.1-1.1.el8` — the same build,
compared without its epoch because the Nessus inventory keeps the epoch on the purl only. The
install is now compared through `value.RPMInstalledVersion` everywhere (discovery already did), and
`VerdictGeneration` 4 re-judges history. That is what the premise is for: a verdict that shows its
comparison can be checked by a reader; one that only says "open" cannot.

**What does not change.** The reason is audit prose; nothing branches on it (D2 holds — `Reason` is
"never a decision input"). No state moves: the host's 1,300 rows stay open, now saying why. Non-rpm
worlds get no premise — there "open" already means exactly "not cleared", with no comparison behind it
to describe. A structured hint (`other_stream` / `below_fix` / `no_fix`) was considered and deferred:
it needs a migration on both Knowledge and Governance plus an API change, and nothing reads it yet.

**Mechanics.** (a) `VerdictGeneration` 2 → 3, so the D6 catch-up sweep re-judges every row once and
history gets its premise. (b) `RecordMatch`'s same-conclusion branch now writes `verdict_reason` and
emits `ComponentVerdictChanged` when the premise text changed — before D10 it refreshed only the
stamps, so the sweep would have rewritten nothing visible; Governance mirrors the three verdict
columns verbatim, and the drawer reads Governance. A one-time burst of one small event per re-judged
row follows the upgrade (~30k on the measured estate), after which an unchanged premise is a plain
dedup. (c) The drawer renders the reason under open rows as it already did under cleared ones.

### D11 — A modular rpm is as fixed as its module build (amendment 2026-12-15, KN-MODULE-BUILD-1)

**The defect.** A modular advisory reaches a card lopsidedly. The vendor's own record names a
fixed stream by its SOURCE packages only (`ruby 2.5.9-111`), by design (EDR-CORRELATION-01: the
binary list is rebuild scope). The discovery feed names binary packages, and returns an advisory
only while the install is still below it — so for a patched install it brings the builds of the
OTHER streams and never the install's own. A sub-package that carries its own name and version
therefore holds only foreign builds as bounds, and stays open beside a `ruby` the same card
clears. An SBOM that states the source package hides this (the source name wins in the lookup);
an inventory that states none does not.

Measured 2026-12-15 on a patched RHEL 8 estate whose inventory states no source package:
`rubygem-openssl 2.1.2-119.module+el8.10.0+25387+b232f1b4` open on three CVEs as "below
`2.1.4-139.module+el8.8.0+18745+f1bef313`" (the 2.7 stream), while the vendor's advisory for the
2.5 stream fixes all three in `2.1.2-111` and `ruby` of the same build was cleared against
`2.5.9-111`. The shape counted 376 of 1,434 open modular rows: the bundled gems, `ruby-libs`,
`rubygems`, and four httpd sub-packages.

**The decision.** The unit a modular fix ships in is the module build, and its number is on
every rpm it produced (`.module+el8.10.0+25387+b232f1b4`). So an occurrence is cleared when ALL
of these hold, and stays open on any gap:

1. it is an rpm whose version names its module build;
2. the same inventory holds another rpm of that exact build;
3. that sibling is at/above a module-build vendor bound for its own package (the unchanged
   EL-stream comparator);
4. every bound the occurrence itself is below was produced by a build that also produced a
   bound for the sibling's package.

Rule 4 is the guard. A module build reuses the packages it did not change, and a reused package
keeps the build number it was made under. An advisory that fixes only the occurrence's own
source therefore lists a new build for it and the old build for everything else: no sibling
bound shares the new build, and the row stays open. Bounds of another stream always pass rule 4,
because that stream's build produced the sibling's package too.

**The grade is Inferred**, and the rule rides the D4 switch: nothing in the scan document states
the connection, Themis reads it off two version strings. The reason names the sibling, the
build and the bound, so the drawer shows whom the clearance rests on.

**What it does not change.** No fix bound is added to a card, no name rule widens, and a row
with no build sibling on record is judged exactly as before. `VerdictGeneration` moves to 7, so
the catch-up sweep re-judges the estate once after the upgrade.

**Honest limit.** The clearance is as sound as the sibling's and no sounder: it inherits the
any-match limit of the stream comparator (`KN-STREAM-1`, parallel module contexts) and adds none
of its own.

**Rejected:** recording the binary builds of every modular advisory on the card (the scope list
would become N fix claims, hundreds of bounds per card, and each one a new way for another
stream's build to clear a row); a name rule tying `rubygem-*` to `ruby` (true for the bundled
gems, false for the gems with their own source, and no version evidence either way).

**As measured after the build (VM round, 2026-12-15).** The sweep re-judged all 37,143 live
rows under generation 7 in about 20 minutes. 390 rows moved from open to cleared at the Inferred
grade, each naming its build sibling and the bound (the three measured rows read "same module
build as ruby 2.5.9-119.module+el8.10.0+25387+b232f1b4 ... vendor fix 0:2.5.9-111... present").
Open modular rows fell from 1,434 to 1,044. The 390 is above the 376 estimated beforehand; the
likely reason is that the estimate could only see a sibling with a match row of its own for
the CVE, while the rule reads the whole inventory (not verified row by row). Two open rows still sit beside a cleared row of the same build and CVE;
they are not yet read one by one (`KN-MODULE-BUILD-2`).

**Not done here:** an open row of this shape whose sibling is NOT cleared still reads "below the
vendor fix" where "fix only in another stream" would be truer (`KN-BEHIND-MODULE-2`).

### D12 — A module build bound speaks only for its own vendor (amendment 2026-12-15, KN-STREAM-1)

**The defect.** The stream comparator reads a module build marker as
`el<major>.<minor>.<z>+<build>+<context>` and orders two builds of one package and one release
by it. The `<build>` number is issued by the vendor's own build service. Red Hat's numbers on
EL 8.10 are five digits; a clone vendor that rebuilds the same module issues its own, much
smaller ones. A card that holds bounds from both vendors therefore holds numbers from two
counters, and the any-match rule clears an install of one vendor as soon as it is "above" the
other vendor's build of the same release — which, for a Red Hat install against a clone's
bound, is always.

Measured 2026-12-15 on a Red Hat EL 8 estate. One CVE of `httpd`: the installed
`mod_http2 1.15.7-10.module+el8.10.0+21653+eaff63f0` was cleared at the Observed grade against
`…module+el8.10.0+1775+6b057638`, a bound published by the Rocky feed, while Red Hat's own
bound for the same CVE is `…module+el8.10.0+24521+219dcfc5.7` — newer than the install. Counted
over the estate: of 647 cleared modular rows of Red Hat packages, 241 rest on a bound that only
the Rocky feed published and 96 on one published by Rocky and the discovery feed together
(about 337, half); 208 rest on a Red Hat bound and 82 on a discovery-feed bound alone. This is
the first counterexample `KN-STREAM-1` asked for, and it is not the parallel-context shape that
entry expected: the two bounds are the same fix, built twice.

**The decision.**

1. A fix bound carries the rpm **vendor** that built it (`redhat`, `rocky`, `almalinux`, or
   unknown). The Red Hat and Rocky feeds state their own; the discovery feed reads it from the
   affected entry's ecosystem string; no other source states one.
2. An occurrence's vendor is the namespace of its purl.
3. A **module build** bound whose vendor is known and differs from the occurrence's known
   vendor is left out of the verdict: the direct comparison, both bridges (D3, D4), the
   same-build bridge (D11), the "behind" list and the open reason.
4. A **plain** bound stays comparable across vendors. It carries no build-service number, the
   clone vendors rebuild Red Hat's plain builds under the same version, and their feeds skip
   those 1:1 advisories for exactly that reason (EDR-VEX-01 D11) — a clone host rests on Red
   Hat's plain bounds, and must keep doing so.
5. **Unknown never excludes.** A bound with no vendor, or an occurrence whose purl names none,
   is judged exactly as before. The rule can only remove a comparison it can prove is between
   two counters.
6. When every bound on record for the package was left out, the open reason says so
   ("no redhat fix on record for … (N module build bound(s) of another vendor are not
   comparable)") instead of reading as if no vendor had published anything.

**Where the vendor lives.** On the stored Proposal payload and the stored view (`vendor`, omitted
when empty). It is **not** on any event: the v1 event contracts are closed, and no consumer
needs it — Governance shows the bounds it is given. History is not rewritten: a Proposal of the
Red Hat or Rocky feed stored before the field existed is read with its source's vendor at
decode, and a stored view is stamped from the card's own Proposals at load, so every live card
heals with no migration and no re-fold. A discovery-feed Proposal stored earlier keeps an
unknown vendor until the feed observes the record again and appends one that states it (one
more Proposal on such a card; by rule 5 nothing is wrong meanwhile, only not yet narrowed).

Amended the same day, twice. (1) The read APIs (Knowledge's card, Governance's assessment and
posture) carry the vendor as an optional field so the GUI can name whose build a bound is
(EDR-GUI-02 D13 amendment). (2) The vendor is also an additive, omitted-when-empty property of
a fix on `knowledge.component_matched.v1`, and Governance stores it with the fix it mirrors:
"no consumer needs it" was wrong within hours. Governance selects the fixes it shows and hands
to the AI per component, and without the vendor it offered a Red Hat package five Rocky module
builds as "upgrade to one of" (measured on the first look at the drawer after the upgrade).
The rule of this decision is therefore applied a second time, in Governance's fix selection
(`fixAppliesTo`): a module build of another known vendor is not a fix for the component. See
D8's amendment below for the stored list.

When two vendors publish one package at one identical version, the folded bound has no single
vendor and stays unknown.

`VerdictGeneration` moves to 8, so the catch-up sweep re-judges the estate once.

**What to expect after the upgrade.** Rows cleared only by another vendor's module bound
**reopen** — that is the fix, not a regression: the earlier clearance had no evidence behind
it. On the measured estate the bound of about 337 rows is no longer read; a row among them
reopens unless a bound of its own vendor (or of unknown vendor) also clears it. About 111
`mod_http2` rows are expected to reopen as "below" Red Hat's bound.

**As measured after the build (VM check, 2026-12-15).** The generation 8 sweep re-judged all
37,143 live rows. Cleared modular rows of Red Hat packages went from 647 to 478, and none of the
478 rests on a bound that only the Rocky feed published (241 and 96 before, 0 and 0 after). Rows
resting on a Red Hat bound rose from 208 to 374: most rows that had named a Rocky bound are
also satisfied by Red Hat's own, and now say so. 169 rows reopened; all 125 live `mod_http2`
rows are open, 114 of them as "below" a Red Hat bound. Cleared plain rows did not move in any
group (Red Hat 252, Rocky 95), and the 135 cleared modular rows of Rocky packages stayed. No
row carries the rule-6 reason on this estate: every package that lost a foreign bound has a
Red Hat bound on record. Which packages make up the 169 beyond `mod_http2` was not listed.

**Honest limits.** (a) The 82 rows resting on a discovery-feed bound alone are not narrowed
until that feed restates the record. (b) The parallel-context question of `KN-STREAM-1` within
ONE vendor is untouched. (c) An inventory whose purls name no vendor namespace gets no
protection from this rule.

**Rejected:** dropping the clone feed's bounds from Red Hat estates at ingest (the card is one
per CVE for every estate; which bounds apply is a per-occurrence question); comparing module
builds by context hash (a hash names a build, it does not order two); refusing every
cross-vendor comparison (breaks rule 4's clone hosts, which depend on it).

## Validation criterion (from the measured case — binding on every phase)

The fix is validated on CVE-2025-47273 / P1 only when: the 39.2.0 occurrence is **cleared with its
stated reason and grade**, the 70.3.0 occurrence is **still open** with the upstream-fix advice, and the
Finding is **still in the queue** at full urgency. A validation that celebrates "the CVE went away" has
validated the wrong outcome.

## Phases (each independently shippable; `make check` + vet-tags gate each)

1. **The record book** — occurrence state + grade + reason + checked-version stamp on match records;
   unified record-then-judge intake; additive event fields; Governance mirror + queue derivation (D1, D2,
   D5, D7).
2. **The bridge** — both grades + the strict-mode switch, applied at record time; per-occurrence fix
   selection on the read path (D3, D4, D8 read side).
3. **The re-verdict** — fold-change trigger + catch-up sweep with stamps. *This phase clears the P1
   finding's historical rows* (D6).
4. **The face** — drawer per-occurrence view + labels; plan grouping by (package, world) (D8 plan side,
   D9).

## Honest limits

- The Inferred grade can be wrong exactly one way: a hand-installed copy of the exact distro version
  beside the patched RPM would be cleared. Rare, labeled, and switchable off; the drawer keeps it
  auditable.
- Observed-grade coverage depends on SBOM tooling: Syft emits ownership edges; Trivy's analyzers do not.
  Estates on Trivy-only documents run on the Inferred grade until their tooling changes — the labels make
  that visible rather than hidden.
- The bridge covers RPM ↔ language-package ownership. The same shape exists for deb and apk worlds; this
  EDR deliberately ships rpm-first (the measured case) and leaves deb/apk as recorded follow-ups, not
  silent scope creep.
- Priority projections and the compare read gain a new input (occurrence state); their consumers must
  treat missing state as `open` (fail-safe direction), so mixed-version fleets stay correct during
  rollout.
