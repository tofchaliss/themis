# Themis User Guide

| | |
| --- | --- |
| Applies to | Themis 0.5 and later |
| Audience | Security engineers, product owners, PSIRT members, CI engineers, Themis administrators |
| Scope | Using Themis: the web GUI, CI uploads, notifications, daily operations |
| Not in scope | Installing and upgrading Themis: see [`INSTALLATION.md`](../INSTALLATION.md) |

This guide is part of the Themis source tree and is updated with every release. The version of
the running system is shown in the GUI under **Settings**, **General**.

## Contents

1. [What Themis does](#1-what-themis-does)
2. [Words used in this guide](#2-words-used-in-this-guide)
3. [Roles and access](#3-roles-and-access)
4. [Signing in and finding your way](#4-signing-in-and-finding-your-way)
5. [Adding a release](#5-adding-a-release)
6. [Reviewing a release](#6-reviewing-a-release)
7. [Deciding a vulnerability](#7-deciding-a-vulnerability)
8. [Severity and deadlines](#8-severity-and-deadlines)
9. [The Estate: products, projects, releases](#9-the-estate-products-projects-releases)
10. [Comparing, tracking and reporting](#10-comparing-tracking-and-reporting)
11. [PSIRT: early alert, cases, bulletins](#11-psirt-early-alert-cases-bulletins)
12. [AI assistance](#12-ai-assistance)
13. [Publishing VEX documents](#13-publishing-vex-documents)
14. [Image rebuilds](#14-image-rebuilds)
15. [Notifications](#15-notifications)
16. [Uploading from a CI pipeline](#16-uploading-from-a-ci-pipeline)
17. [Settings and administration](#17-settings-and-administration)
18. [Command-line tools](#18-command-line-tools)
19. [Troubleshooting](#19-troubleshooting)
20. [Rules Themis always keeps](#20-rules-themis-always-keeps)
21. [Read more](#21-read-more)

---

## 1. What Themis does

Themis keeps the security picture of the software you ship.

1. A build produces an **SBOM**, the list of every package inside a release.
2. The SBOM is uploaded to Themis, by a CI pipeline or by a person.
3. Themis compares each package with public vulnerability sources (OSV, NVD, Red Hat, Alpine,
   CISA KEV, EPSS, vendor VEX feeds).
4. Each match becomes a **Finding**: "this release contains this CVE".
5. A person, or a rule the company approved, records a **decision** on each Finding.
6. Themis tells people what changed (mail, Microsoft Teams, Jira), can publish a VEX document
   for customers, and can ask the build system for a rebuild.

Two things Themis never does:

- It never deletes a Finding or an uploaded document. A decision is recorded on top.
- It never lets the AI or a vendor statement decide. Both only propose.

## 2. Words used in this guide

| Word | Meaning |
| --- | --- |
| Product | What you ship, for example `example-product`. Created by an administrator. |
| Project | One part of a product, for example one image or one service. |
| Release | One version of a project. Every upload belongs to one release. |
| Estate | All products, projects and releases Themis knows. |
| SBOM | Software Bill of Materials: the package list of a release (CycloneDX or SPDX). |
| Scanner report | The output of a vulnerability scanner for the same release. |
| Evidence | Any uploaded document: SBOM, scanner report, VEX. Evidence is never changed. |
| CVE card | What Themis knows about one CVE: summary, ratings, ranges, fixes, exploit signals. |
| Finding | One CVE on one release. |
| Decision (Position) | What the company says about a Finding. Each new decision adds a version. |
| Proposal | A suggested decision from a rule, a vendor, a sibling release or the AI. |
| Carrier | The package that really contains the flaw. |
| Scope | A package that was only rebuilt together with the carrier. Shown, not counted as the flaw. |
| Original severity | The CVSS rating the source published. |
| Expert severity | The Themis score after its own assessment of the release. |
| Owner-set severity | A severity a product owner set for the product, with a reason. It then counts. |
| Exploit band | How likely an attack is. Critical means CVSS 9 or more **and** listed in KEV. |
| KEV | CISA's list of vulnerabilities that attackers already use. |
| EPSS | The probability that a CVE is exploited in the next 30 days. |
| VEX | A standard document that says whether a product is affected by a CVE. |
| SLA | The number of days allowed to fix a Finding. |
| PSIRT | Product Security Incident Response Team. |

## 3. Roles and access

Access is granted by the **scope** of the key or account you sign in with.

| Scope | Can do |
| --- | --- |
| `read` | See every screen. Ask the AI. Cannot record anything. The top bar shows "(read only)". |
| `admin` | Everything: decide, upload, set severity, rename, withdraw, manage PSIRT, change settings. |
| `product:<id>` | For CI pipelines: upload for one product only. |
| `delivery:callback` | For a build system that reports back to Themis. |

Some actions are for administrators only, and the page says so when you lack the scope:

- setting or removing an owner-set severity,
- renaming or merging a project,
- withdrawing an SBOM,
- opening and working PSIRT cases, adding bulletins, stating PSIRT aliases,
- deleting a watch,
- the **Admin** tab.

Every recorded act carries the name of the signed-in person.

## 4. Signing in and finding your way

### 4.1 Sign in

1. Open the Themis address your administrator gave you, for example `https://<themis-host>/`.
2. Sign in with your user name and password, or with an API key.
3. Your name and scopes show at the top right. **Sign out** is beside them.

If a yellow note at the top says the default password is still in use, an administrator must
change it under **Settings**, **Admin**.

### 4.2 The screen

| Part | What it is |
| --- | --- |
| Left menu | The main screens. **Settings** (the gear) is at the bottom. |
| Top bar | Where you are (breadcrumb), **User guide** (opens this guide in a new tab), **FAQ**, the shade picker, your name. |
| Main area | The screen you picked. |

The left menu:

| Menu item | Use it to |
| --- | --- |
| Overview | Find a CVE, see estate status and risk, read the PSIRT early alert. |
| Estate | Walk product, project, release. Open a release. Manage tags and build settings. |
| SBOM manager | Upload a document and see what a release has on file. |
| Compare | Compare two releases of a project. |
| What's new | The newest CVEs in the estate, and the newest CVEs in the world. |
| Reports | Remediation numbers: open, within SLA, breached, time to decide and fix. |
| Watches | Follow a named set of CVEs or advisories across all releases. |
| PSIRT cases | Investigations of one CVE across products. |
| Settings | Running version, feed health, rebuild policy, PSIRT aliases, Admin. |

### 4.3 Shades

Pick one of three shades at the top right: **Enterprise** (light), **Midnight** (dark),
**Ops night** (darkest). Status colours (critical, high, good) are the same in all three, and
every coloured badge also carries its word.

## 5. Adding a release

A release enters Themis when its first document is uploaded. Most teams let the CI pipeline do
this ([section 16](#16-uploading-from-a-ci-pipeline)). By hand:

### 5.1 Upload in the GUI

1. Open **SBOM manager**.
2. Pick the **Product**, **Project** and **Release**. For something new pick **+ New …** and
   type the name. A name that already exists is refused: pick it from the list instead.
3. Pick the **Kind**: *SBOM or scanner report*, or *VEX*.
4. Choose the file.
5. For a CSV scan report, give the **Scan date**. Themis never assumes "now".
6. Upload. The receipt shows what was read.
7. Wait about a minute. A large SBOM can take a few minutes.

Accepted files:

| File | Read as |
| --- | --- |
| CycloneDX or SPDX JSON | SBOM |
| Trivy, Grype or Cortex output | Scanner report |
| Nessus `.nessus` export | SBOM (the package list the scan found) |
| Nessus CSV export | Scanner report |
| A VEX document (JSON) | VEX |

Rules to remember:

- **SBOM first, scanner report second.** A report uploaded before the SBOM finds no packages
  and is refused.
- **The same file twice is stored once.** The same bytes sent to a different release are
  refused.
- **No SBOM tool yet?** Upload the Nessus `.nessus` export as the SBOM, then the Nessus CSV of
  the same scan as the report. Software installed by hand (outside the package manager) is
  listed too and gets its CVEs from the scan report only.
- **A scan describes the day it ran.** If the host was patched after the scan, the release
  shows the old state until a fresh scan is uploaded.

### 5.2 What a release has on file

The lower card of **SBOM manager**, *Evidence on the selected release*, lists every document:
kind, source, evidence id, fingerprint, filed date and status. Above the list, **SBOM made from**
names the operating system of the newest SBOM, for example "Rocky Linux 9.5".

### 5.3 Withdraw a wrong upload

An SBOM uploaded to the wrong release cannot be deleted, but an administrator can **withdraw**
it:

1. Open **SBOM manager** and pick the release.
2. On the row of the wrong SBOM, press **Withdraw** and write the reason.
3. Themis keeps the document for the record, stops judging the release from it, and closes
   the Findings only that document named.
4. Upload the right SBOM. Decisions already made on CVEs that are still present are kept.

A withdrawal is final.

## 6. Reviewing a release

Open **Estate**, click the product, the project, then the version.

At the top right, **SBOM made from** names the operating system and version of the newest SBOM.
"Red Hat UBI" shows only when the SBOM itself mentions UBI; otherwise such an image reads "Red Hat
Enterprise Linux". Some images have no Linux distribution: the line then says "BusyBox ... (no Linux
distribution)" or "no OS packages in the SBOM". "Not stated in the SBOM" means the document has OS
packages but does not say from which system.

### 6.1 The summary

| Figure | Meaning |
| --- | --- |
| CVEs | Findings on this release. |
| Open | No decision yet. |
| Suppressed | Decided not affected or accepted risk. Kept, not deleted. |
| Cleared | Every installed copy carries the vendor fix. Nobody had to decide. |
| SLA breached | Past the days allowed to fix. |

Two small charts show the Findings by exploit band and by expert severity.

### 6.2 The Vulnerabilities list

One row per CVE, most urgent first.

| Column | Meaning |
| --- | --- |
| CVE | The id, with the exploit band and signals (KEV, public exploit). |
| Original severity | The source's CVSS rating. |
| Expert severity | The Themis score for this release. "prov." means provisional. |
| Decision | Open, the decision, or "cleared, vendor fix". |
| Package | The package, and how many more. |
| Installed | The version installed in the release, beside the fixed version. "+N": more versions are installed (hover to see them). |
| Fixed version | The fixed version of that package, when a source published one. |
| Next SLA | The due date. Red when breached. |

What you can do:

- **Search** by CVE or package.
- **Show**: All, Open, SLA breached.
- **Arrow at the left of a row**: every release that has this CVE, with its decision, who
  decided (MANUAL = a person, AUTO = a rule) and when.
- **Click a row**: the details drawer opens.

A badge **stale** on a row means an earlier decision must be looked at again
([section 7.5](#75-when-a-decision-comes-back)).

### 6.3 The details drawer

The drawer is read only. It shows:

| Section | What it tells you |
| --- | --- |
| What it means here | The AI's plain explanation for these packages (only when AI is on). |
| What Knowledge knows | Summary, exploit signals, affected ranges, published fixes and their vendor. |
| Attribution | Which package carries the flaw, and what is installed here. |
| Matched components | Every matched package, marked *carrier* or *scope*. |
| Decision | The current decision, its rationale, who and when. |
| How Themis got this score | Each rating used, the result, and why a score is provisional. |
| Vendor statements | What the vendor said, and whether it applies to this release. |
| Proposals on record | Suggestions waiting for a person. |
| Similar past decisions | Earlier decisions on similar Findings. No AI is involved. |

Press **Decide…** to open the decision page.

### 6.4 Other cards on the release page

| Card | Use |
| --- | --- |
| What the latest SBOM changed | New, no longer present, unchanged, after the newest upload. |
| Scans | Each scanner report. Open one to see every claim beside what Themis did with it. |
| Rebuild recommendation | Shown when the rebuild policy recommends a rebuild ([section 14](#14-image-rebuilds)). |
| Remediation plan | Ask the AI to group the open Findings into package upgrades. |
| Customer VEX document | Preview, publish or republish ([section 13](#13-publishing-vex-documents)). |
| Publications | What was published, and what is ready to publish. |

### 6.5 Reading a scan report

On the **Scans** card open a report. The counts are:

| Count | Meaning |
| --- | --- |
| Asserted | Claims in the report. |
| Matched | Claims that have a Finding on this release. |
| Decided | Of those, how many carry a decision. |
| No Finding | Claims Themis filtered: version could not be read, out of range, or already fixed by the vendor. The claim stays in the stored report. |

## 7. Deciding a vulnerability

Deciding always happens on the full **decision page**, never in the drawer.

### 7.1 Record a decision

1. Open the Finding and press **Decide…**.
2. Read **The facts** at the right: packages, vendor fix, exploit signals.
3. Pick the **Decision**:

   | Decision | Use it when |
   | --- | --- |
   | Affected | It applies here and needs fixing. |
   | Not affected | The flaw cannot be reached here. Suppresses the Finding. |
   | Mitigated | A compensating control is in place. |
   | Accepted risk | The company carries the risk. Suppresses the Finding until the review date. |
   | Under investigation | Still being looked at. |
   | Deferred | The fix comes in a later release. |

4. Write the **Rationale**. It is required: it is the audit record.
5. For **Accepted risk**, name the **accountable owner**. You may add a disposition (accept,
   transfer, avoid, mitigate later), a link to proof and a **review date**.
6. Press **Record decision**. It is recorded in your name.

To leave the decision to someone else, press **Only propose** instead. The proposal then waits
under *Proposals waiting*.

Nothing is overwritten. A new decision becomes the next version, and the earlier versions stay
in the history.

### 7.2 Proposals

A Finding can carry proposals from four places:

| From | Example |
| --- | --- |
| A version rule | The installed version is outside the affected range. |
| A vendor statement | The vendor says not affected, will not fix, or out of support. |
| A sibling release | Another release of the same project was already decided by a person. |
| The AI | Its reading of the evidence. |

On the decision page, under **Proposals waiting**, press **Accept** or **Reject** on each.
An AI or vendor proposal is never accepted by a rule: a person decides.

A vendor proposal may carry the warning **Does not clear this finding**, with the reason: the
vendor spoke about one package while another is still open, or published a newer fix build. It was
raised by an older version of Themis, which would not suggest it today. Press **Reject** unless
you checked the Finding yourself.

### 7.3 Copy a decision to other releases

On the decision page open the list *other releases of this product that have this CVE*.

1. Tick the releases the decision should also apply to.
2. A release that already has a decision says **will be replaced**. The page asks before it
   replaces anything.
3. A release that has the CVE on a different package is listed but cannot be ticked.
4. Record the decision. It is copied once to each ticked release, in your name.

With nothing ticked the decision stays on this release only.

### 7.4 Ask the AI for a second reading

See [section 12](#12-ai-assistance). The AI's answer goes into the form only when you say so,
and you can change anything before recording.

### 7.5 When a decision comes back

A suppressing decision (not affected, accepted risk) records the facts it rested on. Themis
re-opens the question, without changing the decision, when:

- the CVE enters KEV,
- an exploit becomes public,
- the EPSS probability rises past the configured threshold,
- the review date passes,
- a vendor that said "will not fix" later publishes a fix.

The Finding then shows **stale** and returns to the queue. Record a new decision to answer it.

## 8. Severity and deadlines

### 8.1 Three severities

| Severity | Who sets it | Where it shows |
| --- | --- | --- |
| Original | The source (CVE.org, NVD, the vendor). | Column *Original severity*. |
| Expert | Themis, from the sources and the release's own facts. | Column *Expert severity*. |
| Owner-set | A product owner (administrator), with a reason. | Badge *owner-set*. |

The severity that counts for priority and deadline is the owner-set one when there is one.

A score marked **provisional** is still open on a condition, which the drawer names. A score
is never shown as 0 when it is unknown: it says *unavailable*.

### 8.2 Set the severity for a product (administrator)

On the decision page, card **Severity**:

1. Press **Set severity** (or **Change severity**).
2. Choose how: pick a **level**, or change individual **CVSS metrics**.
3. Themis computes the score and shows it before anything is saved.
4. Write the **Reason**. It is required.
5. Optionally tick other releases of the product that have the same CVE.
6. Save. Priority and deadline use the new severity from now on.

The original score stays visible beside it. If the original later changes, the card says
**Severity to review**. The owner-set severity stays in force until a person keeps it, changes
it or removes it. Every change is in the history.

### 8.3 Deadlines (SLA)

| Severity | Days to fix (default) |
| --- | --- |
| Critical | 7 |
| High | 30 |
| Medium | 90 |
| Low | 180 |

- For a KEV CVE, CISA's due date applies when it is earlier.
- Accepted risk pauses the clock. When the Finding comes back, the clock runs again.
- A Finding cleared by a vendor fix has no running clock.
- A breach changes no decision. It is shown, counted in Reports, and can raise a notification.
- An administrator can change the days through the Governance API (`/api/v1/sla-policy`).

## 9. The Estate: products, projects, releases

**Estate** shows three columns: Products, Projects, Releases. Click a row to open the next
column. Click a version to open its vulnerabilities.

### 9.1 Tags

A tag is a `key:value` label, for example `team:payments` or `env:prod`.

- Set tags from the **…** button of a product, project or release.
- A release also carries its project's and product's tags.
- Tags only filter: Estate, What's new and Reports each have a tag box. A tag never changes a
  priority.
- Three tags are read by the rebuild policy: `rebuild:auto`, `rebuild:ask`, `rebuild:off`
  ([section 14](#14-image-rebuilds)).

### 9.2 Group projects

In the Projects column choose how to show the projects of a product:

| Choice | Result |
| --- | --- |
| as one list | Every project in one list (default). |
| grouped by name before / | Projects named `group/name` are folded under `group`. |
| grouped by a tag key | Projects are folded by the value of that tag. |

Each group shows one severity chart. Click a slice to list that group's Findings at that
severity. Grouping is a view only: nothing about a project changes.

### 9.3 Rename or merge a project (administrator)

1. In Estate, open the **…** of the project and find **Rename project**.
2. Type the new name and press **Rename**. The page asks you to confirm
   "*old* will be renamed to *new*".
3. Only the name changes. Releases, Findings and decisions stay.

If the new name already belongs to another project of the same product, Themis offers to
**merge**: it shows which releases would move, then moves them after you confirm. A version
both projects have is kept twice; the moved one gets the suffix `-merged`.

### 9.4 Build settings

From the **…** button of a product, project or release you also reach the build profile, the
build connection and the rebuild policy ([section 14](#14-image-rebuilds)).

## 10. Comparing, tracking and reporting

### 10.1 Overview

| Card | What it shows |
| --- | --- |
| Find a CVE | Type a CVE id to open its card and the releases it is on. |
| Status | Products, healthy feeds, exploit signals, degraded feeds. |
| Estate risk | All Findings by exploit band and by severity. Click a slice for the list. |
| Quick links | Releases, upload, feed health. |
| PSIRT early alert | See [section 11](#11-psirt-early-alert-cases-bulletins). |

### 10.2 Compare two releases

1. Open **Compare**. Pick the product, the project, the **baseline** and the **candidate**.
2. Read the three lists:

   | List | Meaning |
   | --- | --- |
   | Fixed | On the baseline, no Finding on the candidate. |
   | New | On the candidate only. |
   | Persisting | Open on both: the update did not cover these. |

"Fixed" is proven by the candidate's own evidence. If one side has no evidence, Themis refuses
the comparison and says so. **Narrate this comparison** asks the AI for a short summary.

### 10.3 What's new

- **What's new**: the newest CVEs that entered the estate, with severity, signals, published
  fix and stage. Filter by tag.
- **Latest published**: what the world published in the last days, read live from NVD and not
  stored. Press **Gather** on a row to bring that CVE into Themis.
- **Find a CVE**: opens one CVE's card, with its source ratings and every release it is on.

### 10.4 Watches

A watch follows a named set of CVEs and Red Hat advisories (RHSA) across the whole estate, for
example during a wave of urgent CVEs.

1. Open **Watches**. Type a name and paste the identifiers, with any separator.
2. Press **Create watch**, then open it.
3. Read one table: product, project and version, CVE, state, decision, packages, vendor fix,
   last proof.

| State | Meaning |
| --- | --- |
| open, fix available | Open, and the vendor published a fix. Update, then re-scan to prove it. |
| open, no fix | Open, no vendor fix known. |
| accepted | A person accepted, mitigated or deferred it. |
| fixed | Every copy is cleared by evidence newer than the fix. |
| not affected | No package matches, or a not affected decision stands. |
| unknown | Themis has no card for the CVE yet. Gather it from What's new. |

"Fix available" is the vendor's statement. "Fixed" is proven only by a new SBOM or scan of the
release. A watch only grows: more identifiers can be added, none is dropped. A watch stores
and decides nothing.

### 10.5 Reports

**Reports** shows remediation numbers for the estate and per product:

- open Findings, share within SLA, breached now,
- days to decision, days to remediation, days to resolution,
- open Findings by age.

Type a tag to limit every figure to releases with that tag.

## 11. PSIRT: early alert, cases, bulletins

### 11.1 The early alert (Overview)

The PSIRT card lists new CVEs from the world that **may** hit your components, before Themis
has judged them. It opens on Critical CVEs of the last 30 days.

Drop-downs at the top:

| Drop-down | Choices |
| --- | --- |
| Severity | Critical only, or Critical and High. |
| Window | The number of days. |
| View | Our products, All world, Awaiting investigation, Known exploited, Unscored or incomplete, Recently updated, Newly associated, Bulletins. |
| Product | One product, or all. |
| Engine verdict | What the version check says. |
| Position | What a person or policy decided. |

The engine's verdict and the Position are two different answers and are never mixed.

Each row shows the original score, the CVE, the issue type, the dates, the product and
component it may touch, whether it is in Themis, its triage state and case, and a bulletin.

**How strong is a match?**

| Strength | Meaning |
| --- | --- |
| Themis | The engine matched it, with the version compared. |
| Same package | The package identity is the same. No version compared yet. |
| Confirmed name | An administrator said the source's name means this component. |
| Name only | Only the names look alike. |

Only **Themis** means the version was compared. The other three mean "may be present". Beside
the strength the engine's answer appears when it has one: *Affected*, *Not affected* or
*Cannot tell*. That answer is never a decision.

An administrator can press:

- **Confirm**: this source name means our component, for every CVE and every product.
- **Not ours**: it does not.
- **Check** (on a name-only match): fetch the CVE record and let the engine compare versions.

Notes at the top of the card say when the list is not complete: a source is behind, checks
are waiting, or matching has not finished. "Not covered" is never shown as "no match".

### 11.2 Cases

A case holds the investigation of one CVE across products. A case decides nothing about a
release: only a decision on a Finding does.

**Open a case** (administrator): on a row of the alert, or under **PSIRT cases**, **Open a
case**, with the CVE id and a note.

**Work a case**:

1. Set the **Case owner** and the **State**: Intake, Investigation, Assessment, Remediation
   coordination, Closed.
2. Each product tied to the CVE has a **workstream**: product owner, progress, ticket.
3. Under each workstream the **exposures** list the release, the component, how it came in,
   the engine's answer and the link to the Finding.
4. **Refresh** reads again what the CVE is tied to.

**Close a case**: give the reason (no exposure confirmed, all not affected, remediation in
tickets, duplicate) and the evidence in your words. A workstream that is not done needs an
account with a code: work in tickets, out of support, exposure not confirmed, superseded by
release, covered by position, no action required. A case with no owner cannot be closed.

A closed case can be **reopened** with the new evidence. Every act is in the case **History**.

**Case rule**: on the PSIRT cases page an administrator can switch on *Open cases by rule*.
The table *What happened, and what came of it* shows each signal and its result.

**Customer reports**: a report from a customer is filed through the Governance API
(`/api/v1/psirt/reports`), as a new issue (its case opens at once) or onto an existing one.

### 11.3 Bulletins

The bulletin register holds your team's own write-ups. Pick the view **Bulletins** on the
PSIRT card. Everyone signed in can read. An administrator adds, edits and removes, and every
change is kept in a history with the person's name.

Fields: CVE (empty for a risk with no CVE), vulnerability name, report date, bulletin link,
alert link, additional information, technology area. The type is set by Themis: a bulletin
with a CVE is a *Vulnerability*.

### 11.4 Aliases

**Settings**, **PSIRT aliases** (administrator) lists every "this name means that component"
statement in force, with who, when and why, and each pair's history. **State the opposite**
is the way back from a wrong statement.

## 12. AI assistance

AI is optional. When it is off, its sections simply do not appear.

| Where | What the AI does |
| --- | --- |
| Details drawer, *What it means here* | Explains the CVE for these packages. Not stored. |
| Decision page, **Ask the AI** | Proposes a decision with its reasons. Recorded as a proposal. |
| Release page, **Draft a remediation plan** | Groups open Findings into package upgrades. Not stored. |
| Compare, **Narrate this comparison** | Summarises the comparison. Not stored. |

How to use **Ask the AI**:

1. Press **Ask the AI** on the decision page.
2. Keep working: a local model can take a few minutes.
3. Read the answer. To use it, press **Use this in the form**. Values you already typed are
   replaced only after you confirm.
4. Record it as it is (this accepts the AI's proposal in your name) or change it first (then
   it is your own decision).
5. A saved answer does not change when Themis or the model is updated. Press **Ask the AI
   again** for a fresh one. The page then shows the newest answer; the earlier one stays under
   **Proposals waiting** until you reject it.

The AI first look after an SLA breach (off unless your administrator switched it on):

- Themis asks the AI by itself, once, for a Critical or High Finding that passed its SLA date
  with no decision. It asks nowhere else by itself.
- The answer is an ordinary AI proposal. Nothing is decided: a person still accepts or rejects
  it, and the SLA date and the breach stay as they were.
- The release list shows **AI triaged** on such a row, and the **AI triaged** filter keeps only
  those rows. The decision page says **after SLA breach** beside the proposal.
- A Finding that already has a vendor or rule proposal waiting is not asked about.
- The operations list gets one mail a day with the counts.

Good to know:

- The AI never decides. No rule can accept an AI proposal.
- The model runs on your own infrastructure. Prompts do not leave it.
- An identifier in the answer that was not in the evidence given to the model is highlighted:
  verify it before acting.
- A read-only user may ask and read, never record.

When the AI gives no answer, the page states the reason:

| Shown | Meaning | What to do |
| --- | --- | --- |
| declined honestly | Not enough evidence to answer. This is the safety check working. | Decide yourself; look at similar past decisions. |
| not asked: no carrier | No installed package is evidenced to carry the flaw. | Nothing. |
| AI disabled | AI is switched off. | Ask an administrator. |
| Intelligence unreachable | The AI service did not answer. | Ask an administrator. |
| provider error | The model failed or took too long. | Try again; ask an administrator if it repeats. |
| budget exhausted | The token budget for this period is spent. | Wait for the next period. |
| failed grounding / malformed answer | The model's answer failed a check and was refused. | Try again or decide yourself. |

## 13. Publishing VEX documents

Publishing is always a person's act.

1. Open the release. Find the card **Customer VEX document**.
2. The status says: *none published yet*, matches the published document, or *differs* (the
   decisions changed since the last publication).
3. **Preview** shows the document and records nothing.
4. **Publish** creates it. **Republish** replaces the current one; the earlier one is marked
   superseded and kept.

The **Publications** card lists what was published (format, CVE, decision, delivery) and the
**Publishable queue**: decisions ready to publish, each with a preview.

Formats: CycloneDX-VEX, OpenVEX, CSAF.

## 14. Image rebuilds

Themis can recommend, or request, a rebuild of an image when a rebuild would remove
vulnerabilities. Themis decides whether to ask; your build system builds.

### 14.1 The rebuild policy

**Settings**, **Rebuild policy** holds the policy of the installation. A product or a release
can store its own from the **…** button in Estate; the nearest one applies as a whole.

| Field | Meaning |
| --- | --- |
| Mode | `off`: never. `ask`: recommend, a person starts it. `auto`: request without asking. |
| Floor | The lowest severity that counts. |
| Fix required | Count a Finding only when a fixed version is known. |
| Count known exploited | A KEV Finding counts whatever its severity. |
| Skip decided | Do not count Findings decided not affected or accepted risk. |
| Carrier only | Count only the package that carries the flaw. |
| Cool-down | The shortest time between two requests for one release. |

The mode of a product or release can never be higher than the installation's. A tag can lower
or select the mode for one item: `rebuild:ask`, `rebuild:auto`; `rebuild:off` always wins.
Saving mode `auto` asks you to confirm. Every version of a policy is kept in its history.

### 14.2 Build profile and build connection

| Setting | On | What it holds |
| --- | --- | --- |
| Build connection | Product | The build server address, the jobs the product may start, and each job's parameters with their rules. |
| Build profile | Project or release | A JSON object that tells the build system how to rebuild this image. |

**No secrets in either.** The user and token of the build server stay with the build
connector. A field named like a secret is refused. With no build profile, no rebuild can be
requested.

### 14.3 Start a rebuild (mode ask)

1. Open the release. The **Rebuild recommendation** card appears when the policy recommends
   one, with the components it targets.
2. Press **Start rebuild** and confirm.
3. Themis sends the request to the build side and the card shows the result.

If it says *Not started*, the reason is given: a newer recommendation replaced it, it expired,
the mode changed, or no build profile applies.

After the rebuild, the pipeline uploads the new SBOM to the same release. Themis then shows
what the new SBOM changed. A Finding is closed only by that new evidence.

Setting up the build connector is described in
[`connectors/jenkins-rebuild/README.md`](../connectors/jenkins-rebuild/README.md).

## 15. Notifications

Notifications are off until an administrator switches them on. Each kind goes to an
**audience**, a named list of receivers.

| Channel | What can be sent |
| --- | --- |
| Mail | Release posture after an upload, fix available, decisions, reviews due, rebuild results, the daily PSIRT mail, failed deliveries. |
| Microsoft Teams (webhook) | Release evaluated, SLA breached, review due soon, decision stale, fix available, PSIRT summaries, PSIRT case opened. |
| Jira | A ticket per release that needs work, updated as the release changes. |
| Generic webhook | The same events as signed JSON. |

- The daily PSIRT mail lists, per release, the CVEs newly tied to it, then the day's new
  High and Critical CVEs tied to a release by a name only (these wait for a person on the
  PSIRT page), then the day's new High and Critical CVEs tied to nothing.
- Links in a message open the matching screen in the GUI.
- **Settings**, **Feeds**, **Outbound webhooks** shows each destination's health. A
  destination that keeps failing is paused.

Configuration is in [`INSTALLATION.md`](../INSTALLATION.md) and `deploy/node.env.example`.

## 16. Uploading from a CI pipeline

### 16.1 What the administrator prepares, once

1. Create the product (SBOM manager, or the Registry API).
2. Create a key with the scope `product:<id>` for the pipeline
   ([section 18.1](#181-authadmin-api-keys)). Store the token as a secret in the CI system.
3. Give the pipeline the Themis address and, if Themis uses a private certificate, its root
   certificate.

A `product:<id>` key can create projects and releases under its product, never a product.

### 16.2 The upload

One request files one document. Send the **SBOM first**, then the scanner report.

The simplest form names the build as `project:image:tag`. Themis files it under the project
`project/image` and the release `tag`, and creates both when missing.

```sh
# THEMIS_URL = the Themis address
THEMIS_URL='https://<themis-host>'
# THEMIS_API_KEY = the product key, from the CI secret store
# PRODUCT = the product name, exactly as created in Themis
PRODUCT='example-product'
# BUILD_ID = this build, as project:image:tag
BUILD_ID='project-a:api-server:1.4.0'
# SBOM_FILE = the SBOM the build produced
SBOM_FILE='sbom.cdx.json'
# REPORT_FILE = the scanner report of the same build
REPORT_FILE='scan.json'
# 1. the SBOM
curl -sS --fail-with-body -X POST "$THEMIS_URL/evidence/api/v1/intake?product=$PRODUCT&build_id=$BUILD_ID" -H "X-API-Key: $THEMIS_API_KEY" -H 'Content-Type: application/json' --data-binary @"$SBOM_FILE" -o receipt.json
# 2. the scanner report, same build_id
curl -sS --fail-with-body -X POST "$THEMIS_URL/evidence/api/v1/intake?product=$PRODUCT&build_id=$BUILD_ID" -H "X-API-Key: $THEMIS_API_KEY" -H 'Content-Type: application/json' --data-binary @"$REPORT_FILE"
```

Other forms:

| Parameters | Use |
| --- | --- |
| `product`, `project`, `version`, `create_release=true` | Name the three parts yourself. The project must exist; the version is created. |
| `release_id` | Upload to a release you already know by id. |
| `metadata` | Your own labels: one URL-encoded JSON object of strings. Stored beside the document. |
| `observed_at` | The scan date (RFC 3339), required for a CSV report. |

When `release_id`, `project` or `version` is sent, that place wins and `build_id` is only a
label.

### 16.3 Answers

| Answer | Meaning | What to do |
| --- | --- | --- |
| `201` | Filed. | Nothing. |
| `200`, `created=false` | The same bytes were already filed for this release. | Nothing. |
| `400 no_inventory_for_release` | A report came before the SBOM. | Send the SBOM first. |
| `400 build_id_invalid` | A `build_id` with `:` that is not three non-empty parts, or longer than 256 characters. | Fix the value. |
| `400 metadata_invalid` | `metadata` is not a JSON object of strings. | Fix the value. |
| `401` | The key is missing, wrong, expired or revoked. | Check the secret; create a new key. |
| `403` | The key is not for this product. It never says "product not found". | Check the product name and the key. |
| `404 unknown_release` | The product or project name is wrong. | Fix the name. |
| `409 duplicate_other_release` | The same bytes are filed for another release. | Each release needs its own SBOM. |

The receipt (the JSON answer) carries `release_id`, `evidence_id`, and the counts of what was
read.

## 17. Settings and administration

| Tab | What it holds |
| --- | --- |
| General | The running version (version, commit, date). Quote it when you report a problem. |
| Feeds | Each vulnerability source: tier, status, failures in a row, last success. Outbound webhooks. |
| AI health | How the AI is doing per prompt version: speed, failures, declines, tokens, and how often people accept its proposals. |
| Rebuild policy | The installation's rebuild policy ([section 14](#14-image-rebuilds)). |
| PSIRT aliases | Administrator only ([section 11.4](#114-aliases)). |
| Admin | Administrator only: change the GUI sign-in password. |

**Feeds.** A feed that is behind means some numbers may be missing or old. OSV is always on.
NVD, EPSS and KEV, Red Hat, Alpine and vendor VEX feeds are switched on by an administrator.

**AI health.** Pick a period at the top. A red box names every limit that was passed: a question
cut because it was too long for the model, too many failed calls, slow recommendations, or a
used-up token budget. A green line means all is within the limits. The numbers start on the day
the Intelligence node was updated to the version that measures them.

**First sign-in.** The GUI ships with a default administrator password. Change it under
**Admin** before anything else. Changing it signs out every other browser of that user.

## 18. Command-line tools

These run on the Themis host and are for administrators. Paths and connection settings are in
[`INSTALLATION.md`](../INSTALLATION.md).

### 18.1 `authadmin`: API keys

```sh
# KEY_NAME = a label that says who holds the key
KEY_NAME='ci-example-product'
# KEY_SCOPE = admin | read | product:<id> | delivery:callback
KEY_SCOPE='read'
# KEY_TTL = how long the key lives (720h = 30 days)
KEY_TTL='720h'
./bin/authadmin create-key --name "$KEY_NAME" --scopes "$KEY_SCOPE" --ttl "$KEY_TTL"
```

The token is printed once. Only its hash is stored, so a lost token cannot be read back:
create a new key. `./bin/authadmin revoke-key --id <key-id>` disables a key.

### 18.2 `deliveryctl`: notifications that gave up

```sh
# deliveries that gave up in the last 7 days, newest first
./bin/deliveryctl list-deadletters --since 168h
# INTENT_ID = the id from the list
INTENT_ID='<intent-id>'
# send one again
./bin/deliveryctl retry --id "$INTENT_ID"
# AUDIENCE = a paused webhook destination
AUDIENCE='<audience>'
# set it back to active
./bin/deliveryctl webhook-enable --destination "$AUDIENCE"
```

### 18.3 Scripts

| Script | Use |
| --- | --- |
| `scripts/gf-upload-sbom.sh` | Register a release and upload its SBOM from a shell. |
| `scripts/release-posture.sh` | The posture of one release in the terminal. |
| `scripts/list-open-vulns.sh` | Open vulnerabilities, with a day-over-day difference. |
| `scripts/vm-verify.sh` | One read-only health report of a running installation. |

## 19. Troubleshooting

| What you see | Likely cause | What to do |
| --- | --- | --- |
| The release shows no Findings after an upload. | Matching is still running, or the upload was a report without an SBOM. | Wait a few minutes. Check SBOM manager: the release needs an SBOM. |
| A package you patched still shows as vulnerable. | The SBOM or scan on file is older than the patch. | Upload a fresh SBOM or scan. Compare the version in the drawer with the installed one. |
| Many open rows say the fix is in another stream. | The vendor fixed a different module stream than the one installed. | Decide per product: move to the fixed stream, or record accepted risk with a review date. |
| The same CVE is on many releases. | Each release carries its own copy. | Decide once and copy the decision ([section 7.3](#73-copy-a-decision-to-other-releases)). |
| A decided Finding is back with **stale**. | The facts changed or the review date passed. | Record a new decision ([section 7.5](#75-when-a-decision-comes-back)). |
| Numbers are missing or marked stale. | A feed is behind. | Settings, Feeds. Tell an administrator. |
| The AI box shows a reason instead of an answer. | See the table in [section 12](#12-ai-assistance). | Follow that table. |
| A button is grey. | Your key is read only, or the action needs an administrator. | Hover over the button: it says why. |
| The upload is refused with 409. | The same file is filed for another release. | Upload the SBOM that belongs to this release. |
| The browser warns about the certificate. | Themis uses a private certificate. | Ask the administrator for the root certificate and trust it. |
| No mail or Teams message arrives. | Delivery is off, the destination is paused, or the mail relay refuses the sender. | Settings, Feeds, Outbound webhooks. An administrator runs `deliveryctl list-deadletters`. |

When you report a problem, include: the version from **Settings**, **General**; the release
(product, project, version); the CVE; and the exact message on the screen.

## 20. Rules Themis always keeps

1. Evidence is never edited or deleted. A wrong upload is withdrawn and kept.
2. A Finding is never deleted. Decisions are added on top, each as a new version.
3. Vendor statements and AI answers are proposals. A person, or an approved rule, decides.
4. Every recorded act names the person who did it.
5. Unknown is never shown as zero, and "not checked" is never shown as "not affected".
6. Nothing leaves the installation (mail, Teams, Jira, webhook, rebuild request) unless an
   administrator switched it on.

## 21. Read more

| Document | Content |
| --- | --- |
| [`INSTALLATION.md`](../INSTALLATION.md) | Install, configure, upgrade, switch features on. |
| [`API.md`](../API.md) | The HTTP APIs of every service. |
| [`CHANGELOG.md`](../CHANGELOG.md) | What changed in each version. |
| [`TESTING.md`](../TESTING.md) | How Themis is tested. |
| [`docs/BACKLOG.md`](BACKLOG.md) | Known gaps and planned work. |
| [`docs/engineering/decisions/`](engineering/decisions/) | The reason of record for each design choice. |
