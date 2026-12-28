# EDR-VEX-02 — Vendor statement scope, and Themis's applicability determination (VEX-SCOPE-1)

Status: **Accepted — decided with the user 2026-09-17/18, every decision grounded in measurement
taken before it was made.**
Date: 2026-09-18
Author: the VEX-SCOPE-1 investigation (found by a reviewer reading one drawer line)

## Purpose

Engineering Decision Record for **what a vendor's `not_affected` statement covers, and who decides
whether it applies here.**

It exists because Themis had no answer to the second half. A vendor statement carried no product scope
at all, so a statement about one product could be presented against a release running another.

## The measured defect

A **Rocky Linux 8.10** release showed this vendor proposal on an httpd Finding:

> *vendor VEX: not_affected for httpd (Red Hat: not affected in Red Hat Enterprise Linux 7)*

RHEL 7 is not what the estate runs, and nothing said so.

**Mechanism, read from the code.** `domain.Applicability` is `{Package, Status, Justification}` — no
product field. Red Hat's Hydra document lists `package_state` per product, and `redhat_client.go`
dedups with a map keyed on **the package name alone**, so exactly one entry survives per (CVE, package)
and **which one is decided by its position in the array**. The product survived only as display prose,
via `productSuffix` → `" in Red Hat Enterprise Linux 7"`. Then `coveringStatement` takes the **first**
statement whose package the Finding covers — first-match on top of arbitrary survival.

**Measured distribution of surviving statements (≈907):**

| product | statements | applies to a Rocky 8.10 estate |
| --- | --- | --- |
| RHEL 6 | 207 | no — EOL |
| RHEL 7 | 193 | no — EOL |
| RHEL 10 | 130 | no |
| **RHEL 8** | **90** | **yes** |
| RHEL 9 | 87 | no |
| Hardened Images · Software Collections · JBoss Core Services · Ansible · OpenShift · Satellite · RHV · OpenJDK | ~170 | no |
| RHEL 5 | 30 | no — EOL |

**≈90% of surviving statements are scoped to products the estate does not run.**

**Impact measured before severity was claimed (CONVENTIONS R4):** 26 accepted `not_affected`
proposals, **zero** of them EOL-scoped; 60 of 171 pending ones EOL-scoped. The accepted rationales
confirm none came from the vendor path — 23 are the version-range path, 1 a supersession, 2 test/human.
**The guard is real and named:** the wired policy requires `TrustObserved`, vendor VEX is hard-coded
`TrustAsserted`, and `MaxTrust(Asserted, Observed) = Asserted`, so the floor is never met. The
composition root announces it at startup.

**So this is a HUMAN-DECEPTION risk, not an automation one.** Nothing auto-suppresses. The exposure is
a reviewer accepting a statement about another product — vendor statements being exactly the evidence a
reviewer trusts — or one policy change admitting Asserted evidence and suppressing all 60 at once.

## Decisions

### D1 — Three concepts, kept separate

    Statement
       ├── what the vendor ASSERTED       (evidence — immutable, theirs)
       ├── product SCOPE                  (what the vendor said it covers)
       └── APPLICABILITY to this release  (Themis's determination)

**Applicability SHALL NOT be encoded by modifying or interpreting the vendor's statement.** These two
sentences must stay distinguishable forever:

- *"Red Hat said httpd is not affected in Red Hat Enterprise Linux 7."*
- *"Themis determined that statement does not apply to this Rocky 8.10 release."*

Concretely forbidden: appending "(does not apply here)" to the justification; discarding the statement
so only Themis's conclusion survives; reusing the vendor's `Status` field to carry Themis's
determination; recovering the scope by parsing the justification prose.

This is Domain Invariant 3 ("Gathering Is Not Knowing") and EDR-VEX-01's *gathered, not obeyed*, applied
one level down — to the statement's SCOPE rather than its content. **External evidence stays evidence;
Themis determines its applicability rather than rewriting it.**

### D2 — Show and block; a mismatched statement is NOT "ignored"

The statement is displayed, marked, and unusable for disposition:

    Vendor said:        not_affected on Red Hat Enterprise Linux 7
    Themis determined:  does not apply to this release (Rocky Linux 8.10)
    Finding:            unaffected status NOT established

The applicability state is **visually and semantically explicit** — it must not render like an active,
applicable statement. The correct description is *a valid vendor assertion with `not_applicable`
scope*, never "ignored", which keeps **"no vendor statement exists"** distinguishable from **"a
statement exists and Themis determined its scope does not apply"**.

Hiding it was rejected: it would recreate the invisibility this arc has spent itself removing, and it
destroys the audit trail for exactly the situation that prompted the investigation.

### D3 — Three applicability states, keyed on the EVIDENCE, not on the outcome

| scope evidence | Themis determination |
| --- | --- |
| structured scope positively **matches** the release | `applicable` |
| structured scope is positively **known and does not match** | `not_applicable` |
| scope **cannot be reliably determined** | `unknown` |

### D4 — `unknown` is epistemic uncertainty, NOT product mismatch

The load-bearing distinction: **"I know this does not apply" ≠ "I cannot determine whether this
applies."** So `unknown` is reserved for a malformed, absent or unclassifiable scope — never used as a
catch-all for "not the product we run".

    RHEL 8               → enterprise-linux / 8      → applicable
    RHEL 7               → enterprise-linux / 7      → not_applicable
    OpenShift Pipelines  → redhat / openshift_pipelines → not_applicable
    malformed / absent   → cannot establish scope    → unknown

### D5 — Classify the product FIRST, then compare; never extract a version from a string

The CPE must not be treated as a string to pull a major number out of. The resolver **establishes the
CPE's product identity, then compares it against the release's structured identity.**

The measured reason: `cpe:/a:redhat:openshift_pipelines:1` has a perfectly valid version — `1` — that
has nothing to do with an OS major version. A resolver that extracted "the version" before establishing
"which product" would read that as major 1 and compare it against an OS release. That is the same
mistake class as deriving identity from a name.

    Vendor package_state
        └── structured CPE
              └── classify product scope
                    ├── enterprise-linux / N  → compare with the release
                    ├── known different product → not_applicable
                    └── unclassifiable         → unknown

### D6 — Equivalence at distribution FAMILY + MAJOR, not product-string equality

`Red Hat Enterprise Linux 8` and `Rocky Linux 8.10` both reduce to *(enterprise-linux, 8)* and match;
RHEL 7 and RHEL 9 do not. Explicitly **not** `contains("RHEL") && contains("8")`.

Themis already relies on this equivalence twice: the rocky feed skips RLSA as a 1:1 RHSA clone
(EDR-VEX-01 D11), and `RPMReleaseMajor` reduces `el8.10.0` to major `8` — which is the same pair the
release side yields, so both sides of the comparison come from structured data.

### D7 — Keep one statement per (package, PRODUCT); stop collapsing to one per package

The dedup key gains the product. `coveringStatement` must then select among the statements covering a
Finding's package by APPLICABILITY, not by array position.

### D8 — The vendor's statement is immutable and is never discarded

`Status` and `Justification` are the vendor's. An inapplicable statement is retained in full: it is
evidence about the world, and its inapplicability is a separate fact Themis owns.

## The structured scope exists and is simply unread

`package_state` entries **do** carry a CPE — measured 2026-09-18:

    {"product_name": "OpenShift Pipelines", "fix_state": "Affected",
     "package_name": "httpd", "cpe": "cpe:/a:redhat:openshift_pipelines:1"}

The DTO reads `product_name`, `fix_state`, `package_name` and drops the `cpe`. So D5/D6 need **no prose
parsing** — the DTO gains one field.

`redhatIsMainStream` already parses this exact CPE form (2.2 URI) on `AffectedRelease` to exclude
EUS/AUS/E4S/TUS. **It is implementation evidence that the parsing is feasible — not business semantics
to borrow wholesale.** The applicability decision is its own domain operation; that function answers a
different question (is this advisory a main-stream fix line?) and must not be repurposed to answer this
one.

### D9 — NON-GOAL: this EDR does not change the auto-accept trust policy

It determines whether a vendor statement **applies to the release**. It does **not** elevate the vendor
assertion from `Asserted` to `Observed`, and it does not alter any policy rule.

Stated as a decision because the two are easy to conflate, and conflating them would undo the guard this
investigation confirmed twice:

    not_applicable
        └── visible vendor evidence, cannot clear the Finding

    applicable + not_affected
        └── enters the EXISTING governance path
              └── still subject to the TrustObserved floor → still waits for a human

So `applicable` means *"this statement is about your release"*, never *"this statement may be acted on
automatically"*. Two independent barriers remain, and D2's block is aimed at the human path while the
trust floor is aimed at the automated one.

### D11 — Four states, because `unknown` was carrying two facts of different value

Decided 2026-09-21 after measuring the first cleanup run (`DEF_VEX_UNKNOWN_CONFLATES_TWO_UNCERTAINTIES`).
D3's three states were insufficient, and the insufficiency is **D4's own mistake one level down**.

The measured case — three of 138 rejections, and one of them is decisive:

    spring-web → "Red Hat build of Apache Camel 4 for Quarkus 3"   [unknown × 6]

Red Hat's side of that comparison is **perfectly clear**. It is Themis's side that could not be
placed: a Maven artifact carries no `elN` build, and nothing else on the Finding says which
distribution major the release is. That returned the same word as *"Red Hat named no product at
all"*, which is a feed-quality gap from which nothing follows.

    unknown  (before)
      ├── the vendor's statement could not be placed   → nothing follows; a feed gap
      └── the statement WAS placed, the release was not → a reviewer dismisses it instantly

So the state set becomes:

    ScopeMatch
      ├── applicable
      ├── not_applicable    — both placed, and they differ
      ├── unknown           — the VENDOR'S STATEMENT could not be placed
      └── not_comparable    — the statement was placed; the RELEASE was not

**The vendor side is tested first, so each word means exactly one thing.** When both sides fail,
`unknown` wins: evidence that cannot be read is the more fundamental gap, and that keeps `unknown`
from ever leaking the release-side case.

**`not_comparable` is ONE-SIDED, and therefore uniform.** Vendor-known plus release-known always
resolves through family/major, so the only route into it is a release that cannot be placed — a
fact about the Finding, not about any statement. Every statement on such a Finding reports it, and
that repetition is the signal rather than noise. It is also why the name describes the relation
instead of naming a role: a kernel value object should not carry Governance's word for one of its
operands.

**Safety, and why adding a state changed no behaviour.** Every governance check compares against
`ScopeApplicable`, so a fourth state is non-clearing by construction — asserted directly by
`TestScopeNotComparableIsNotApplicable` rather than left as a reading of the code. A new word is
not a new escape hatch.

**The rejected alternative, named because it is the tempting one:** widening `unknown` to cover the
release case, or reporting it as `not_applicable`. The first is what D4 already forbids; the
second would assert a comparison Themis did not make.

**RETROSPECTIVE CORRECTION, added the same day (2026-09-21) — D11's measured trigger was a
DEFECT, not the world.** The three `unknown` rows quoted above were produced by
`DEF_GOV_RELEASE_SCOPE_FROM_FINDING` (D12): the release scope was being read from one Finding's
components, so a Java Finding on a 688/721-rpm release could place nothing. With D12 fixed, all
three became `not_applicable`, and a census of the estate found **3 releases, every one resolving
to a single major, none unplaceable**. So `not_comparable` currently has **zero reachable
instances here**.

D11 stands, on semantic grounds and not on that measurement: `unknown` and `not_comparable`
genuinely say different things, the state is non-clearing, and it is the honest answer for a
release with no distribution packages at all — the case tracked as
`DEF_VEX_NONRPM_RELEASE_UNPLACEABLE`, which is now known to have no instances on this estate
either. What is NOT true is that measurement demanded it. **R4c is the rule extracted from this:
a measured population can be the output of a defect rather than of the domain, and the question
"is this trigger the world or a bug?" has to be asked before the population is used as
justification.**

**Explicitly NOT solved here.** Themis still cannot place a non-rpm release against a vendor
product scope at all — a PyPI, npm or Maven component has no distribution major, so every Red Hat
statement about it resolves `not_comparable` however clear the vendor was. This decision makes that
gap **legible**; it does not close it. Closing it is a separate product-scope model question and is
tracked on its own.

### D10 — The scope is part of the STATEMENT, so it must round-trip through persistence

Recorded because it was violated within hours of the implementation landing, and the violation was
invisible in every test: the scope reached the read API, the event payload and the dashboard, but the
store codec's two applicability DTOs had no scope field, so it was recomputed on every fold and thrown
away on every save. Measured on the deployment: 1844 stored statements, every one reporting no scope
(`DEF_VEX_SCOPE_CODEC_DROP`).

Two consequences, and the second is the one that makes this a decision rather than a bug note:

1. Applicability degrades to `unknown` everywhere — the fail-safe direction, so nothing was wrongly
   suppressed, but D2/D3 stop being able to say anything at all.
2. **The reconciled view is compared for equality before every fold.** A field that is computed but not
   stored makes the view differ from itself on every reload, so the aggregate reports a view change that
   did not happen and re-announces `FaultlineEnriched` forever.

So the rule, and it generalises past this EDR: **any field added to the reconciled view or to a Proposal
payload must be added to the store codec in the same change, and guarded by a test that asserts a
repeated identical fold produces NO new event** — not merely that the field survives a round trip. The
presence test passes while the system loops; only the convergence test fails.

Stored as two flat fields (`scope_family`, `scope_major`), not a nested object, for the same reason the
read API emits them flat: a half-populated object must not be readable as an established scope. A record
written before the field decodes with an empty scope and therefore reads as `unknown` — which per D4
cannot suppress anything.

### D12 — The release's scope is a property of the RELEASE, not of one Finding

Decided 2026-09-21, minutes after D11 shipped, from the output taken to verify it
(`DEF_GOV_RELEASE_SCOPE_FROM_FINDING`).

D3/D6 said to compare the vendor's scope against "the release's scope" and left where that comes
from implicit. The implementation derived it from **the Finding's own matched components**, which
is wrong whenever a Finding carries only Maven/PyPI/npm packages — it places nothing, even when
the release around it is almost entirely rpm.

**Measured.** Release `7bc21a1b`: **688 of 721** components carry `el8`, 33 carry no marker, and
**no conflicts**. A Java Finding on that release reported:

    xbean     | enterprise-linux 9 | not_comparable   ← the truth was not_applicable
    resteasy  | enterprise-linux 9 | not_comparable   ← the truth was not_applicable

Estate-wide, **49 Findings** were unplaceable from their own components while their release was
placeable.

**And it was worse than a lost distinction — it suppressed `applicable` too.** The guard test run
against the pre-fix code reports `not_comparable` for the `enterprise-linux 8` statement as well,
so a vendor clearance that genuinely covered the release could never raise a proposal. Same
false-negative class as `DEF_VEX_COVERING_FIRST_MATCH`, reached by a different route.

**Resolution — narrow evidence first, then the release:**

    the Finding's own components place the release?
      ├── yes → use that                 (unchanged; the most specific evidence)
      └── no  → ask the release          (D12)
                  ├── exactly one major → use it
                  └── none, or several   → unresolved, today's behaviour

**Additive by construction, which is the whole safety argument.** A Finding that already placed its
release keeps exactly the scope it had, so no existing `applicable` or `not_applicable` verdict can
move. The repository is consulted only where the Finding placed *nothing* — so this can fill in a
verdict that was `not_comparable` and can never change one that was decided.

**Several majors is not a tie to break.** A release built from one base with packages from another
genuinely has no single product scope, and choosing the most common one would assert a fact nobody
established — R4's rule applied to a resolver rather than to a rule. The estate resolves cleanly,
so that branch is a guard, not a workaround.

**One resolution rule, shared.** Both the raise path and the assessment projection call the same
function, because a drawer and a decision that disagreed about one statement would be worse than
either answer alone.

**Derived in Go, not in SQL.** The query fetches distinct versions; `value.ScopeFromRPMRelease`
does the judging. A second implementation of "what major is this build" in SQL would be a second
thing to keep correct, and `RPMReleaseMajor` already handles `.el8`, `+el8` and `el8_10`.

**Fail-safe.** A repository error degrades to the unresolved scope — today's behaviour — rather
than failing the fold or the read. An unplaced release yields `not_comparable`, which cannot clear
anything.

**Does NOT close `DEF_VEX_NONRPM_RELEASE_UNPLACEABLE`.** A release with no distribution packages
at all still cannot be placed, and should not be: that gap is real and remains open.

## Implementation sequence

Ordered so that each step is verifiable before the next depends on it:

1. **Extend the `PackageState` DTO with the CPE** — one field; the data is already on the wire.
2. **Preserve the vendor assertion unchanged** — `Status` and `Justification` stay exactly as received
   (D1, D8).
3. **Build the structured product scope** — classify the CPE's product identity FIRST (D5).
4. **Resolve applicability** → `applicable` / `not_applicable` / `unknown` (D3, D4, D6).
5. **Prevent an inapplicable statement from clearing a Finding** (D2).
6. **Keep the statement visible and auditable** — including when inapplicable (D2, D8).

## Validation order — and where to STOP

**Check the `unknown` population FIRST, before looking at whether the 60 pending proposals changed.**

> **If `unknown` is unexpectedly large, stop there.** That means the structured-scope resolver is not
> doing what D3/D4 intend. It is **not** permission to loosen the definition of `unknown` — which is
> precisely the temptation, because a looser `unknown` would make the numbers look reasonable while
> hiding a broken resolver.

Then the concrete matrix, on a Rocky 8.10 release:

| vendor scope | relation | expected |
| --- | --- | --- |
| `Red Hat Enterprise Linux 8` | same family + major | **`applicable`** |
| `Red Hat Enterprise Linux 7` | different major | **`not_applicable`** |
| `OpenShift Pipelines` | different product | **`not_applicable`** |
| missing / malformed CPE | insufficient evidence | **`unknown`** |

Then the governance consequence, which is what the whole change is for:

- `not_applicable` → the statement is visible and **cannot clear the Finding**.
- `applicable` + `not_affected` → enters the existing path and is **still held by the TrustObserved
  floor** (D9).

## Validation criteria

On the measured estate, after this ships:

1. The ~90 `Red Hat Enterprise Linux 8` statements read **`applicable`**.
2. RHEL 5/6/7/9/10 statements read **`not_applicable`** — visible, and blocked from disposition.
3. The ~170 non-OS product statements (OpenShift, JBoss, Software Collections, …) read
   **`not_applicable`** — a definite answer, not an open question.
4. **`unknown` is rare or zero.** A large `unknown` population means the CPE reading is failing, not
   that the estate is ambiguous — which makes this the criterion that falsifies the design.
5. No vendor `Status` or `Justification` is mutated; no statement is discarded.
6. The 60 pending EOL-scoped proposals become visibly `not_applicable` rather than silently pending.

## Honest limits

- **Why a particular product won the old dedup is unexplained, and must stay that way.** An earlier
  note inferred "Hydra lists oldest-first" from RHEL 6 winning 207 times; a sampled document's first
  entry is `OpenShift Pipelines`, so that inference is unsupported. The cause of record is
  **first-match/dedup behaviour**, not array ordering.
- **This does not change the auto-accept guard**, and does not need to: the Observed floor already
  keeps vendor VEX from auto-accepting, confirmed in code and in data. D2's block is a second,
  independent barrier aimed at the human path.
- **Non-Red Hat VEX sources are untouched here.** The generic CSAF path (`csafvex_client.go`) and
  uploaded VEX build the same `Applicability`; whether their scope is structured is not measured, so
  they inherit `unknown` until it is. That is the fail-safe direction under D4.

---

## Amendment (2026-10-14) — the WHOLE vendor statement, not only its `not_affected` rows

**Status:** ACCEPTED (owner: "go first", 2026-10-14) · implemented by `phase3-vendor-statements`

### The measured case

`CVE-2022-30632` on a Rocky Linux 8.10 release. The drawer showed Red Hat statements for RHEL 9
(`conmon`, not affected), OpenStack 16.2 and Satellite 6, every one correctly `not_applicable` —
and **nothing for RHEL 8**. The operator read that as "Red Hat has not spoken about our release".
Red Hat's live record (`/hydra/rest/securitydata/cve/CVE-2022-30632.json`, read 2026-10-14) says
the opposite for RHEL 8: **fixed** in five packages (`go-toolset`, `git-lfs`, `grafana`,
`grafana-pcp`, `container-tools`, advisories RHSA-2022:5775, 7129, 7519, 7648 and 2023:2758) and
**will not fix** for `osbuild-composer` and `weldr-client`. Not one of those rows says "Not
affected", and `redhat_client.go` turns only `fix_state == "Not affected"` rows into statements
(`package_state` loop) while `affected_release` rows become bare fix versions with no scope and no
voice in the drawer. The RHEL 8 answer existed and was thrown away at the door.

A second measurement from the same day (`scripts/match-census.sh`, 4 941 matches): `binutils` 87
open, `compat-libtiff3` 59, `libtiff` 42, `curl` 26 — scanner-reported packages Red Hat marks
`Will not fix` or `Affected` for RHEL 8. The drawer could not say so, because the words were
never kept. D1 says *external evidence stays evidence*; a statement discarded because of its
STATUS is the same loss as one discarded because of its SCOPE.

### D13 — Every package row is a statement, with its real status

A vendor's per-package, per-product assertion SHALL be kept whatever it asserts. The `Status`
vocabulary becomes a CLOSED set, the OpenVEX statuses plus the three Red Hat states that are not
one of them, so a consumer can switch on it:

| Vendor says (Red Hat `fix_state` / row) | `Status` |
| --- | --- |
| `Not affected` | `not_affected` |
| `Affected` | `affected` |
| `Will not fix` | `will_not_fix` |
| `Fix deferred` | `fix_deferred` |
| `Out of support scope` | `out_of_support` |
| `Under investigation` | `under_investigation` |
| an `affected_release` row (the advisory shipped a fix) | `fixed` |

Uploaded OpenVEX/CSAF already carry `affected`, `fixed`, `under_investigation` verbatim, so the
set is a superset of what reaches the card today; a status outside it is refused at the
constructor, naming the value, so a new vendor vocabulary fails loudly rather than becoming prose.

### D14 — A `fixed` statement carries the advisory and the fixed build

`Applicability` gains two string fields, `Advisory` (e.g. `RHSA-2023:2758`) and `FixedVersion`
(the NEVRA, or the module stream id for a module build), both empty except on `fixed`. They are
part of the statement (D8: immutable, the vendor's), ride the FaultlineEnriched event and the
read APIs, and round-trip through persistence (D10). The `VulnFacts.Fixes` path is unchanged —
EDR-VEX-01's non-goal stands: Red Hat applicability is additive, the fix path is not replaced —
so the verdict engine keeps its input and the drawer gains the statement that explains it.

### D15 — Governance acts on `not_affected` exactly as before; everything else is information

`reactToApplicability` keeps its filter (`Status == not_affected` and `applicable`). A `fixed`,
`will_not_fix`, `affected`, `fix_deferred`, `out_of_support` or `under_investigation` statement
raises **no proposal** and changes **no verdict**: it is shown to the engineer beside Themis's
determination of its scope. This is EDR-VEX-01 D4 restated for a larger vocabulary, and D9 of this
EDR (no change to the auto-accept policy) holds. `scripts/vex-reject-inapplicable.sh` filters on
`status == "not_affected"` before reading applicability, or it would reject a fixed statement.

### D16 — The drawer says what applies, folds what does not, and names silence

The vendor-statements section SHALL (a) list the statements whose applicability is `applicable`
first, each with its status chip, package, scope, and for `fixed` the advisory and build; (b) fold
every other statement under one expandable line, "N statements about other products"; and (c)
when the release is placeable and no statement applies, say so in one sentence — *"No Red Hat
statement covers Rocky Linux 8 for this CVE"* — because D2's distinction between "no statement
exists" and "a statement exists and does not apply" is lost the moment the empty case renders as
nothing. A `not_comparable` release keeps today's chip on every row.

### D17 — One statement per (package, product, status); restatements compared against the set

D7's key gains the status, because Red Hat can list one package as `fixed` in one advisory row
and `will_not_fix` in another product's state. And because the feed now emits N statements per
poll, `repeatsLatestFrom` (which compares a proposal only with the LATEST one from its source)
would re-append every statement on every poll. A statement SHALL be a restatement when it equals
ANY recorded applicability proposal from the same source with the same content, not only the
newest — the bloat the applicability volume would otherwise create is the KN-PROPOSAL-BLOAT-1
shape, and it is prevented here rather than filed.

### Validation criteria (added)

7. The three outcomes have a test each, end to end from a Hydra fixture to the assessment: a RHEL 8
   `fixed` statement on a Rocky 8.10 release reads `applicable` with its advisory; a document whose
   only rows are RHEL 9 / OpenShift reads every statement `not_applicable` and the assessment's
   `applicable` count is zero; a document with no row for the release's family and major yields
   the explicit no-statement case.
8. The safety fixture CVE-2026-33006 stays open: a `fixed` or `will_not_fix` statement raises
   nothing.

### Amendment (2026-10-14, evening) — D12 covers every placeable release, not only RHEL's family

D12 made the release's scope a property of the release, but the only placement rule read the
`.elN` marker of an rpm build, so an Alpine or Debian release had no scope at all: every vendor
statement on its findings read `not_comparable` — a badge that blames the release — and an
Alpine zlib finding listed five Red Hat rows with it. Nothing was ever acted on (a proposal needs a
scope match), so this was noise, not risk; but a user rightly asked why an Alpine SBOM should
assume anything from Red Hat.

**D12a.** A release is placed from what its component STATES: the rpm build marker, or the
`distro=` qualifier an apk/deb purl carries (`alpine-3.24.2` → alpine/3.24, `debian-12` →
debian/12, `ubuntu-22.04` → ubuntu/22.04, the EL clones → enterprise-linux/N). Never a package
name. A Red Hat statement on an Alpine release then reads `not_applicable`, a known different
product, which is the honest state.

**D12b.** The assessment carries the release's own scope, and the drawer folds statements whose
family is not the release's under one closed line. The "no statement covers this release"
sentence (D16) appears only when some statement shares the release's family — RHEL rows on a Rocky
release — never for a vendor that does not cover the release's product at all.

## Amendment (2026-10-16) — a vendor's "will not fix" becomes an `accepted_risk` proposal (VEX-WNF-1)

**Measured reason.** After D13–D17 the per-package census of what Red Hat says for RHEL 8 across the
open CVEs of the scanner-reported packages on the estate read: compat-libtiff3 48 `will_not_fix` +
9 `fix_deferred` of 59; binutils 26 + 46 of 79; libtiff 31 + 7 of 41; curl 1 + 17 of 24. Every one of
those Findings is OPEN CORRECTLY — the vendor acknowledges the flaw and ships no fix — and every one
sits in the queue with nothing to do about it but a person recording `accepted_risk` by hand, over
a hundred times, each time typing the vendor's own words as the reason. D15 made those statements
visible; it left the stance they call for to be re-typed.

### D18 — An applicable `will_not_fix`, `fix_deferred` or `out_of_support` statement raises a system `accepted_risk` proposal

For a Finding whose release the statement covers (`applicable`, the same test as D2 for
`not_affected`), Governance raises a system proposal `vexwnf:<finding>:<package-key>` with stance
**`accepted_risk`**, proposer `system:vex-applicability`, Asserted evidence, and a rationale that
carries the vendor's status and justification verbatim. It is not `not_affected` — the flaw is
real and present — and it is not `deferred`: `deferred` means the enterprise postponed its own
decision, and a vendor's deferral is the vendor's, not the enterprise's. `affected` and
`under_investigation` statements raise nothing (there is no stance to propose), and `fixed` raises
nothing (a fix exists; the verdict engine and the fix list already say so).

### D19 — It is never auto-accepted, and D9 holds

Accepting risk is the enterprise's act. The proposal rests on Asserted evidence, so the shipped
policy (Observed `not_affected` only, EDR-GOVERNANCE-01 D15) cannot touch it, and no policy for it
is added. A person accepts, with a `review_by` date if they want one; `scripts/vex-accept-applicable.sh`
lists these proposals only with `--include-will-not-fix`, kept apart from the `not_affected` ones
because signing them is a different decision.

### D20 — The premise is the vendor's state, and a fix re-surfaces the decision

A Position that accepted a `vexwnf:` proposal rested on "the vendor ships no fix". When a later
enrichment brings an **applicable `fixed` statement** for the same package, that premise is gone:
the disposition watcher re-surfaces the Finding (the RF-2 mark, reason *"the vendor now ships a fix
in <build> (<advisory>)"*) exactly as it does for KEV or an EPSS rise. The Position is not changed;
the question is re-opened, and the upgrade is now the answer. Nothing else about the statement
(a `fix_deferred` turning `will_not_fix`) re-surfaces it: the enterprise's acceptance covered both.

### D21 — The drawer shows the vendor's status on the proposal

The proposal's rationale is the vendor's statement, so the existing proposal row needs no new
field; the status chip D16 already draws beside the statement is the same word the rationale
carries. No API change.

Implementation: `reactToApplicabilityCounted` (the raise, beside the `not_affected` path),
`watchDispositions` (the vendor-fix drift), `scripts/vex-accept-applicable.sh`
(`--include-will-not-fix`). OpenSpec `openspec/changes/archive/2026-11-10-phase3-vendor-will-not-fix`.

### D22 — A new release is judged against its cards when its correlation completes (VEX-RAISE-2, 2026-10-17)

The raises of D15 and D18 — and the version-range rule of EDR-TRUST-01 T5 — ran only on a
`FaultlineEnriched` event. A Finding born after its card was enriched waited for the card's next
enrichment, or for an operator's one-time pass (KN-GO-2). The release-evaluation worker
(EDR-DELIVERY-01 N-M2b) now judges a release's open Findings against their cards as soon as the
release's correlation completes, with the same rules and the same proposal ids (idempotent),
before roll-forward (the deterministic verdict outranks a carried judgement) and before
publish-and-mark (a Knowledge read failure defers the row; "could not look" never reads as "no
proposal"). The one-time pass remains for catch-up after an upgrade that changed a rule.

### D23 — Applicability has a second facet: the statement's PACKAGE must be the Finding's (VEX-GUI-2, 2026-10-17)

`applicability` answers one question — does the vendor's product scope cover this RELEASE — and
the raise rule asks a second before it proposes: is the statement's package one of THIS
Finding's components (`Finding.CoversPackage`, EDR-VEX-01 D4). The drawer showed only the first.
Measured on a fresh Rocky 8 release (VEX-RAISE-2's VM round): 18 Findings carried an
`applicable` `not_affected` or `fix_deferred` statement about a package the Finding does not
hold (`lz4-java` on an `lz4` Finding, `firefox` on an `nss` one), correctly raised nothing, and
read as if the vendor had cleared THIS Finding.

The projection SHALL carry the second facet beside the first: `covers_component`, computed with
the same `CoversPackage` test the raise uses, so the drawer and the raise cannot disagree. The
two facets stay two fields — a statement can apply to the release and still be about another
package, and collapsing that into one word is what produced the misreading. The drawer SHALL
(a) count as "applies here" only statements that are `applicable` AND cover the component; (b)
show an `applicable` statement about another package with the chip *"applies to this release,
other package"*, after the covering ones and before the fold; and (c) say vendor silence —
D16(c) — when NO covering statement applies, naming the other-package statements the vendor
did make, because "the vendor spoke about this product but not this package" is a third thing,
different from both silence and clearance. The raise rule is unchanged.

### D24 — A statement about an rpm SOURCE package covers the binaries built from it (VEX-SRC-1, 2026-10-17)

Red Hat states its position per SOURCE package: `package_state` names `perl`, and the
Finding carries `perl-Carp`, `perl-Encode`, … — the binary sub-packages, each recording
`Source: perl` on its matched component. `CoversPackage` matched the PURL and the bare name
only, so the statement covered nothing and raised nothing: the safe side, and the wrong one,
because the vendor DID speak about exactly these packages.

For a component whose ecosystem is `rpm`, a statement SHALL also cover it when the statement's
package equals the component's SOURCE package name. The rule is confined to rpm because that is
the packaging world where the vendor's unit of statement (the SRPM) and the inventory's unit
(the binary RPM) are different names for one build; it is not extended to language ecosystems,
whose feeds already speak about the package the inventory carries. The guard fixture:
`compat-libtiff3` is its own SRPM, so a statement about `libtiff` must still not cover it — the
join is on the recorded `Source`, never on a name prefix. Applies to the raise (D15, D18) and the
projection's `covers_component` (D23) alike, since both call the one test.

### D25 — A fix build keeps the advisory that shipped it; a reader is shown the installed vendor's first (AI-FIX-DATA-4, 2026-12-21)

**Measured 2026-12-21.** A Rocky Linux 9 release was shown, and its AI recommendation was
grounded on, a Red Hat advisory id for a Rocky package. Themis had read the Rocky advisory to
learn the fix build and dropped the advisory's name on the way: the only advisory id anywhere on
a card was the one on Red Hat's `fixed` statement (D14).

A fix bound SHALL carry the id of the advisory that shipped it when the source that stated the
bound is itself an advisory. On a reconciled fix every id the card's sources gave for that build
is kept, sorted, so the fold stays order-independent; Knowledge chooses none of them. A view
folded before a source carried the id is healed from the card's own Proposals at load, as the
vendor is (EDR-VERDICT-01 D12). The id is a label: it is not on the events, and no verdict,
proposal or priority reads it.

Governance's projection names ONE advisory beside each fix it selects, by what is installed
(owner rule: "if rocky image first try for rocky RLSA, if it doesn't have that then try for
RHSA"), in this order:

1. an advisory of the installed vendor's own series given for the build (`RLSA-`/`RXSA-` for
   Rocky, `ALSA-` for AlmaLinux, `RHSA-` for Red Hat);
2. the same, given for another package of the same source build — a rebuild's advisory names
   the source package and ships its binaries together;
3. a Red Hat advisory: one given for the build, else the one on an applicable `fixed` statement
   that covers a component of the Finding (the earliest id when there are several);
4. whatever a source gave.

This does not make Rocky a second authority (EDR-VEX-01 D11 stands): no statement, status or
applicability comes from it. Only the per-CVE Rocky sweep supplies the id today. The discovery
feed's Rocky and AlmaLinux records are advisories too and are not read for it yet, because
restating every such record would re-propose them all at once (backlog AI-FIX-DATA-5).

### D26 — `not_affected` is proposed only when the vendor settles the WHOLE Finding (VEX-PARTIAL-1, 2026-12-28)

A vendor statement is about one package; a proposal's stance is about the Finding. The raise
proposed `not_affected` as soon as one applicable statement covered any one component. Measured
2026-12-28 on two openssl Findings: a fix build newer than the installed one was on the card, and
the standing proposal still offered to close the Finding.

The `not_affected` proposal SHALL be raised only when every LIVE component is settled. A
component is live when it is installed, its verdict is open, and its claim class is not `scope`
(unknown counts as live). It is settled when an applicable `not_affected` statement names it
(D23, D24) and nothing contradicts that statement:

- no other applicable statement for its package has a different status. A `fixed` one does not
  contradict when its build is of the other kind (module or plain), or is one these files carry;
- no fix build of the same kind and the same EL major, newer than the installed one, is published
  for it. An upstream version number is no contradiction: a distro backport sits below it.

A bare package name speaks for the plain build, not for a module build, which is a separate
product of the vendor. A statement that names the component's PURL speaks for either.

At least one component must be live. A Finding whose components are all withdrawn, already fixed or
in a rebuild set only has nothing for the vendor to clear, and "every live component is settled" is
trivially true of none (added 2026-12-28: three openssl Findings with no installed component read as
settled beside an `affected` statement).

This amends D18: a Finding with one package `not_affected` and another `will_not_fix` now receives
the `accepted_risk` proposal alone. The `accepted_risk` raise is otherwise unchanged. Every doubt
withholds the suggestion; it never decides, and a person can still record `not_affected`.

### D27 — The rule's answer is readable, so a proposal raised before it can be told apart (2026-12-28)

Proposals raised before D26 stand; nothing withdraws a proposal but a person or a policy. The
assessment projection SHALL carry `vendor_not_affected {settles_finding, gap}`, derived at read
time from the one rule of D26, whenever an applicable `not_affected` statement names a component of
the Finding. The decision page shows the gap on a waiting vendor `not_affected`, and
`scripts/vex-accept-applicable.sh` accepts one only when `settles_finding` is true; a missing field
reads as "not settled". Alternatives refused: an automatic rejection by the system (D9, only a
person or a policy decides), and repeating the rule inside the script.
