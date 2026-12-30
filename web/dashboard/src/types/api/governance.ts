// Generated from api/governance.openapi.yaml by scripts/gen-api.mjs. Do not edit.

export interface paths {
    "/findings": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Get a Finding by its (Release, Faultline) business key. */
        get: operations["getFindingByKey"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/findings/{id}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Get a Finding by its identity (with Position history + Proposals). */
        get: operations["getFinding"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/findings/{id}/position": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Get a Finding's current (or a specific) Enterprise Position version. */
        get: operations["getPosition"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/watches": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Every Watch (EDR-INCIDENT-01 D2), newest first. A Watch is a named, operator-owned list of CVE and vendor advisory ids whose per-(release, CVE) state is computed on read. Read scope. */
        get: operations["listWatches"];
        put?: never;
        /** Create a Watch from a name and pasted identifiers (CVE-… and RHSA-/RHBA-/RHEA-… ids, any separator, any case). Write scope. Tokens not recognised are returned, never silently dropped; a text with none recognised is refused. The creator is the authenticated key, or `created_by` when the node runs without auth. */
        post: operations["createWatch"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/watches/{watchId}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** One Watch as stored (its identifiers and the CVE set they last resolved to). */
        get: operations["getWatch"];
        put?: never;
        post?: never;
        /** Delete a Watch whole. Admin scope. Nothing else changes - a Watch holds no truth. */
        delete: operations["deleteWatch"];
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/watches/{watchId}/identifiers": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Append identifiers to a Watch (append-only: add, never drop). Write scope. Returns the Watch with how many were new and which tokens were not recognised. */
        post: operations["addWatchIdentifiers"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/watches/{watchId}/status": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** The Watch's table, computed NOW (EDR-INCIDENT-01 D2): one row per (release, CVE) over every release that has a Finding for any watched CVE. State: not_affected (no component matches, or a not_affected Position stands) · open_no_fix · open_fix_available · fixed (every occurrence cleared by evidence) · accepted (accepted_risk / mitigated / deferred stands) · unknown (no card for the CVE, or the advisory resolved to nothing). Nothing is stored but the CVE set the identifiers resolved to. Read scope. 503 when the Knowledge seam is not configured: "cannot tell" must not read as "nothing is affected". */
        get: operations["getWatchStatus"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/psirt/cases": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** The PSIRT cases (EDR-PSIRT-02 D7), one line each: the open ones first, then the newest opening. A case holds one issue across products; until step I9 the issue is the CVE. Read scope. `state` narrows to one case state and `cve` to the case of one CVE. */
        get: operations["listPSIRTCases"];
        put?: never;
        /** A person opens the case of a CVE (EDR-PSIRT-02 D13). Admin scope. The case starts in `intake` with the exposures the CVE has at that moment: one workstream per associated product, one exposure per component of a release. The engine's matches come from Governance's own Findings and the candidates from Knowledge's stored ties; when Knowledge cannot be asked the case opens on the matches alone and `sources` says so. A CVE that is tied to nothing needs `note`: what prompted the case. One issue has one case: a CVE that already has one answers 409 with that case's id, and a closed case is reopened, never doubled. Opening a case decides nothing about any Finding. */
        post: operations["openPSIRTCase"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/psirt/cases/{caseId}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** One PSIRT case whole: what opened it, its owner and state, a workstream per associated product with its exposures, the recorded dispositions and the history. Read scope. */
        get: operations["getPSIRTCase"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/psirt/cases/{caseId}/owner": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Name the person who owns the case. Admin scope. Refused on a closed case (409). */
        post: operations["setPSIRTCaseOwner"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/psirt/cases/{caseId}/state": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Move the case to another of its four open states (`intake`, `investigation`, `assessment`, `remediation_coordination`). Admin scope. The lifecycle says where the investigation stands and may go back. Closing and reopening are acts of their own. */
        post: operations["movePSIRTCase"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/psirt/cases/{caseId}/refresh": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Bring the exposures of an open case in line with the sources as they are now. Admin scope. A product seen for the first time gets a workstream, a new component of a release an exposure; an exposure that is no longer tied is ended and one tied again is in force again. Nothing is deleted, and a Finding once linked stays linked. When Knowledge cannot be asked, the exposures known from it alone are left as they are. */
        post: operations["refreshPSIRTCase"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/psirt/cases/{caseId}/close": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Close the case under the closing guard (EDR-PSIRT-02 D14). Admin scope. Every close carries a `reason` from the closed set and its `evidence` in the case owner's words; a `duplicate` names the case that stays. The exposures are refreshed first. Themis then refuses (409, with everything that stands in the way at once) while the case has no owner, a linked Finding has no decision, a product with a Finding decided `affected` has no ticket linked, or a workstream that is not `done` has no account in `dispositions`. Open tickets do not block. A workstream need not be done: it must be accounted for. */
        post: operations["closePSIRTCase"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/psirt/cases/{caseId}/reopen": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Reopen a closed case on new evidence or a new exposure. Admin scope. It reopens the question, not the record: the case returns to `investigation`, the dispositions in force are marked superseded and kept, every workstream is where it was, and the exposures are refreshed in the same act. */
        post: operations["reopenPSIRTCase"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/psirt/cases/{caseId}/consolidate": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Consolidate a duplicate case into this one (EDR-PSIRT-02 D14). Admin scope. Both cases must be open and about one issue, and this case must be the case of the issue that absorbed the other. This case links what the duplicate holds (a workstream only for a product it has none for, a missing exposure under its own workstream, each link naming the case it came from), and the duplicate closes as `duplicate` of this one. Nothing is moved or deleted. A split of the merge behind it undoes it. */
        post: operations["consolidatePSIRTCase"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/psirt/cases/{caseId}/workstreams/{productId}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Change the workstream of one associated product: its owner, how far the work is, the ticket the remediation lives in. Admin scope. A field left out is left as it is. The states are progress and never a decision; `remediation_linked` needs a ticket. Themis only points at the ticket: the remediation stays in the ticket system. */
        post: operations["changePSIRTWorkstream"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/psirt/cases/{caseId}/workstreams/{productId}/disposition": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Record a new version of the account of one workstream of a CLOSED case. Admin scope. A disposition is never edited: the version before it stays readable, marked superseded. */
        post: operations["correctPSIRTDisposition"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/psirt/issues": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** The Security Issue that holds a CVE in force (EDR-PSIRT-02 D11, step I9), read as GET /psirt/issues/{issueId} reads it. 404 when no issue holds the CVE: an issue is made when a case is opened, so a CVE nobody opened a case on has none. */
        get: operations["getSecurityIssueByCVE"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/psirt/references": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** What the Security Issues and their cases point at, for Knowledge's retention of the PSIRT index (EDR-PSIRT-02 O1, O5; PSIRT-RETAIN-1): every CVE an issue holds in force, every CVE a case or one of its exposures was ever about, and every advisory an issue holds in force. A source record that names one of them is never pruned. A split releases an identifier; a case never does. Read-only, any key. */
        get: operations["getPSIRTReferences"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/psirt/issues/{issueId}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** One Security Issue (EDR-PSIRT-02 D11, D12): every identifier it ever held with who stated it, who joined it and why, the issue it was merged into (`root`), every issue of that family, the merges, the cases, and the joins the sources PROPOSE. A proposal is a source's statement (an advisory names a CVE of the issue) and joins nothing: a person approves it with POST /psirt/issues/{issueId}/identifiers. `proposals_read` is false when Knowledge could not be asked; an unread proposal is never "none". */
        get: operations["getSecurityIssue"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/psirt/issues/{issueId}/identifiers": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Join one identifier (a CVE or a vendor advisory) into the issue: a person's act, admin scope (D12). Nothing joins by itself, also not when an advisory names its CVE: that statement is shown as a proposal, and this is its approval. The reason is required, and the source that stated the identifier is kept beside it. 409 when the issue was merged into another (act on that one), when the issue holds the identifier already, or when another issue holds it: joining it from there is a merge of the two issues. A case of the issue reads a joined CVE from its next refresh. */
        post: operations["joinSecurityIssueIdentifier"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/psirt/issues/{issueId}/identifiers/{identifierId}/split": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Undo one join: the identifier is no longer the issue's (admin scope, D12). The row stays, with who joined it, who split it, when and why. The identifier the issue was founded on (the CVE its case was opened on) was never joined and is never split: 409. */
        post: operations["splitSecurityIssueIdentifier"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/psirt/issues/{issueId}/merges": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Record that another issue (`absorb`) is the same issue as this one: a person's act, admin scope (D12). Nothing is moved: the absorbed issue keeps its identifiers and its case, and every read follows the merge. When both issues have an open case, both stay open and both are counted until a person consolidates them (D14, step I9 part 3). 409 when either issue is already merged into another, or when the two are already one. */
        post: operations["mergeSecurityIssues"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/psirt/issue-merges/{mergeId}/split": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Undo a merge: both issues are as they were before it (admin scope, D12). The merge row stays with who split it, when and why. Answers the issue that had been the survivor. */
        post: operations["splitSecurityIssueMerge"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/psirt/reports/duplicates": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Before a customer report is filed, the existing issues it may be about (EDR-PSIRT-02 D15): cases with an exposure in force on the release or of the component named, cases with a workstream for the product, and earlier reports that named any of them. Read scope. It decides nothing: the person filing chooses a new issue or one of these. */
        get: operations["getPSIRTReportDuplicates"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/psirt/reports": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** File a customer report on the person's decision (EDR-PSIRT-02 D15), admin scope. `issue` is `new`, or the id of the existing issue it belongs to (with `reason`). A new issue opens its case in the same step. On an existing issue, an open case takes the report, a closed one is reopened for it, and an issue with no case waits for a person to open it (`case_required`, listed by GET /psirt/case-required). What the reporter named is placed by D15's matrix: a release yields its product through the Registry; nothing is manufactured from a name; what cannot be placed is kept on the report (`unplaced`). A report-sourced exposure is never an engine match and opens no Finding. */
        post: operations["filePSIRTReport"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/psirt/reports/{reportId}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** One customer report as filed, verbatim, with the issue it went to and what the filing did. Read scope. */
        get: operations["getPSIRTReport"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/psirt/case-required": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** The issues waiting for a person to open their case (D15's third branch), oldest first, with the report that raised each. Read scope. An item leaves this list only when a case takes its report: POST /psirt/issues/{issueId}/case. */
        get: operations["getPSIRTCaseRequired"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/psirt/issues/{issueId}/case": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** A person opens the case of an issue (D13, D15), admin scope: on the CVE or the report the issue was founded on, taking every report that waits on it. When the issue already has a case, that case takes the waiting reports (a closed one is reopened); with none waiting it is 409 with that case. */
        post: operations["openPSIRTCaseOnIssue"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/psirt/cases/{caseId}/report-exposures/{ref}/outcome": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** End one report-sourced exposure (D15, F3), admin scope, with a reason. `disproved`: not reproduced. `corrected`: misreported; name the release (and component) the investigation found, with `identity_source`, to add a replacement, or nothing. `completed`: an exposure awaiting its component gets one (`component` and `identity_source` required). The exposure as reported is never rewritten: it is marked and linked to its replacement. No verdict, Finding or Position changes. */
        post: operations["recordPSIRTReportOutcome"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/psirt/triage": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** The triage state of CVEs (EDR-PSIRT-02 D7): whether a person has picked the item up. It is its own state and says nothing about a case, a workstream or a decision. Read scope. With `cves` (comma-separated) the answer has one row for each, in the order asked, and a CVE nobody has touched reads `awaiting_triage`; without it, every CVE a person has set a state for. */
        get: operations["listPSIRTTriage"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/psirt/triage/{cve}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        /** Set the triage state of one CVE. Admin scope. Every setting is kept; the newest is the one in force. It changes no case, no workstream and no decision. */
        put: operations["setPSIRTTriage"];
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/psirt/overview": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** What Governance holds about the CVEs of the PSIRT Overview (EDR-PSIRT-02 D8), in one read of stored rows: for each CVE asked, its triage state, its case when it has one, and its Findings, each with the release and the authorised Position (absent while nobody has decided). Beside them the case counters, which count every case and not only the CVEs asked. The Position is Governance's own word and is never the engine's version verdict: the two are kept apart. Read scope. `cves` is comma-separated, at most 200; without it only the counters are answered. */
        get: operations["getPSIRTOverview"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/psirt/case-rule": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** The rule that opens a PSIRT case without a person (EDR-PSIRT-02 D13), and its earlier settings. Read scope. The rule is off until a person switches it on (version 0 = never set). It opens a case only for a match the engine confirmed, on what happens after it was switched on: a new match, a CVE becoming known exploited, a severity rising to High or Critical. It never looks at what was already there, and it never closes or downgrades a case. */
        get: operations["getPSIRTCaseRule"];
        /** Set the rule. Admin scope. Every setting is kept and the newest is in force from that moment. A rule that is on names at least one trigger. */
        put: operations["putPSIRTCaseRule"];
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/psirt/case-signals": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** What happened to the CVEs a case or the rule looked at, newest first, and what came of each: the rule opened a case, an open case was brought in line, a closed case was reopened on a new exposure or shown the change, or nothing with the reason. Read scope. A signal is recorded only while the CVE has a case or the rule is on. */
        get: operations["listPSIRTCaseSignals"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/findings/{id}/scope-targets": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Preview who a decision of the given scope on this Finding would reach now (EDR-SYNC-01 D7): the same CVE, the same component, undecided, on the releases of the same project or product. Read scope. 503 when no Registry seam is configured (the owners cannot be resolved, and "nobody" must not be answered for "cannot tell"). */
        get: operations["getScopeTargets"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/findings/{id}/proposals": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Raise a Governance Proposal against a Finding (proposer only, no authority). */
        post: operations["raiseProposal"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/findings/{id}/proposals/{proposalId}/accept": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Accept a proposal, establishing a new Enterprise Position (authorized decider only). */
        post: operations["acceptProposal"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/findings/{id}/proposals/{proposalId}/reject": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Reject a proposal (authorized decider only). */
        post: operations["rejectProposal"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/findings/{id}/resolve": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Close a Finding's concern (reopenable). */
        post: operations["resolveFinding"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/findings/{id}/reopen": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Reopen a Monitoring/Resolved Finding for further investigation. */
        post: operations["reopenFinding"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/findings/{id}/archive": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Archive a Finding (terminal — release retired). */
        post: operations["archiveFinding"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/findings/{id}/commissions": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Commission governed AI-runtime work against a Finding BEFORE it runs (EDR-HARNESS-01 D-C-1). An authenticated human authority act: records the exact method and deployment identities the runtime must execute under; changes no investigation stage. Returns the Themis-minted commission id the runtime carries verbatim. */
        post: operations["commissionFinding"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/findings/{id}/commissions/{commissionId}/withdraw": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Withdraw a commission (forward-only, D-C-3). Historical executions under it stay inspectable evidence; future proposals citing it are refused. */
        post: operations["withdrawCommission"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/findings/{id}/recommend": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** On-demand — ask the Intelligence Gateway for an advisory position recommendation. Records an AI proposal (never auto-accepted); AI absence/failure yields 204. */
        post: operations["recommendPosition"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/findings/{id}/assessment": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Domain Projection - everything needed to assess one Finding: the release-scoped concern plus what is known about the CVE it rests on (EDR-TRUST-01 T10). Named for the business view, never for a consumer; a dashboard, a report and the AI Runtime all read the same projection. Deterministic and self-contained, so it replays as a test fixture. The knowledge half is best-effort - an unreachable Knowledge degrades to the Finding alone rather than failing the projection. */
        get: operations["getFindingAssessment"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/findings/{id}/severity": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** The severity of one Finding as a person decides it (EDR-SCORING-01 section 7.1): the original score and vector, the owner-set severity in force (if any) and the history of every owner-set severity. Read scope. */
        get: operations["getFindingSeverity"];
        /** Set the owner-set severity of one Finding (OS1-OS4). Admin only. The body gives a reason and exactly one of a level or a changed CVSS 3.0 / 3.1 vector; Themis computes the score either way. From the moment it is saved the owner-set score is what priority, the remediation deadline and the lists read; the original is kept beside it. `apply_to` sets the same on other Findings of the same CVE in the same product, all or nothing; one that already has an owner-set severity is replaced (its record stays in the history). */
        put: operations["setFindingSeverity"];
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/findings/{id}/severity/remove": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Remove the owner-set severity of one Finding (OS2). Admin only. The original score counts again; the record stays in the history. 404 when there is none to remove. */
        post: operations["removeFindingSeverity"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/findings/{id}/severity/keep": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Keep the owner-set severity after the original changed (OS6). Admin only. The severity is not touched; the record notes who kept it and when, and the original they saw becomes what the next change is measured against. 404 when there is none in force, 409 when the original did not change. */
        post: operations["keepFindingSeverity"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/findings/{id}/severity/preview": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Compute what a level or a changed vector would give on this Finding. Records nothing. Read scope. */
        post: operations["previewFindingSeverity"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/findings/{id}/severity/targets": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** The pick list of an owner-set severity (OS3): every other Finding of the same CVE in the same product, with the owner-set severity it carries now. Never another product. 503 when no Registry seam is configured. */
        get: operations["getFindingSeverityTargets"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/findings/{id}/score": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** How Themis got this score (EDR-SCORING-01 S4, shadow): the Finding roll-up and, per current component, the newest ComponentAssessment revision with its complete candidate snapshot (every source publication with its applicability, class, disposition and reason; the identity roles; outcome, conditions, score status; metrics with state; CR / IR / AR with level), plus the revision history. Read only. Nothing reads these numbers for priority or SLA yet. 200 with no rollup means "not yet assessed". */
        get: operations["getFindingScore"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/releases/{releaseId}/posture": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** List all Findings + current Positions for a Release (posture rollup). */
        get: operations["getReleasePosture"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/releases/{releaseId}/upload-outcome": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** What the Release's most recent new SBOM changed (EDR-REMEDIATION-01 D3) — new, reappeared, no longer present and unchanged, against the SBOM filed immediately before it. A report, never a state. 404 when no outcome has been stated for this Release yet. */
        get: operations["getReleaseUploadOutcome"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/releases/{releaseId}/compare/{candidateId}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Diff two releases' postures by CVE — fixed / new / persisting (EDR-GOVERNANCE-01 D16, IDEA-1's read half). "Fixed" is absence proven by new evidence, so the read refuses (422) when either release has no evidence filed, and refuses (502) when Evidence cannot be asked — it never fails open. */
        get: operations["compareReleases"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/events/release-evaluated": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Cursor read of the release-evaluated event feed (EDR-DELIVERY-01 M2-4). Rows strictly after the `after` sequence, in sequence order; `limit` defaults to 100 and is clamped to 500. At-least-once — a subscriber deduplicates on `event_id` and stores `next` as its cursor. Read scope. */
        get: operations["getReleaseEvaluatedEvents"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/metrics/remediation": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Remediation metrics (EDR-REMEDIATION-01 D6), estate-wide and per Product: open Findings by age band and severity, the share within SLA and the number breached now, mean time to decision, and two remediation measures kept apart — time to remediation (creation to the first evaluated SBOM that no longer carried it, counted only when a person decided afterwards, D8 Q4) and time to resolution (creation to a person resolving it). Read scope. */
        get: operations["getRemediationMetrics"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/sla-policy": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** The SLA policy (EDR-REMEDIATION-01 D1) - days to fix per severity bucket with an enforce switch, for the estate and any per-Product overrides. With nothing stored the estate reads the shipped defaults (7 / 30 / 90 / 180 days, all enforced). Read scope. */
        get: operations["getSLAPolicy"];
        /** Store the estate SLA policy (scope omitted or empty) or one Product's override (scope = the Product id). Admin scope only. A deadline already running for a Finding moves with the policy, because the due date is derived, never stored; the frozen severity bucket does not move (D8 Q1). */
        put: operations["putSLAPolicy"];
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/ai-triage": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** The AI first look at Findings that breached their SLA (EDR-AITRIAGE-01) - whether the worker is on, its daily limit and how much of it the last 24 hours used, how many breached Critical and High Findings still wait, and the recorded outcomes. Each (Finding, SLA period) has at most one outcome - `proposed` (an AI proposal was raised; a person still decides it), `skipped` or `no_answer`, each with its reason. Read-only, and readable with the worker off. Read scope. */
        get: operations["getAITriage"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/rebuild-policy": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** The installation rebuild policy (EDR-REBUILD-01 D2) - the fixed-field record that says when an image rebuild is worth asking for. With nothing stored it reads the shipped defaults at version 0. Read scope. Step R1 stores the record only - nothing is evaluated against a Release and no build is asked for yet. */
        get: operations["getRebuildPolicy"];
        /** Store a new version of the installation rebuild policy. Admin scope only, and the change must name its actor (D9). Every field is required - a switch left out is refused, never read as off. Each change adds one to the version and is kept in the history. */
        put: operations["putRebuildPolicy"];
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/rebuild-policy/history": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Every stored version of the installation rebuild policy, newest first, with who changed it and when (EDR-REBUILD-01 D9). Empty when the policy was never set. Read scope. */
        get: operations["getRebuildPolicyHistory"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/rebuild-policies": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Every rebuild policy in force in the installation on one page (EDR-REBUILD-01 D11 item 3) - the installation policy first, then the Product policies, then the Release policies. Read scope. */
        get: operations["listRebuildPolicies"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/products/{productId}/rebuild-policy": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** The rebuild policy stored for this Product (EDR-REBUILD-01 D11). 404 when the Product has none and takes the installation policy. Read scope. */
        get: operations["getProductRebuildPolicy"];
        /** Store a new version of this Product's rebuild policy. The record is whole - it takes no single field from the level above (D11 item 2). Admin scope, or that Product's own `product:<id>` key. The change must name its actor and carry every field. A Product policy can lower the mode and can never lift it above the installation policy's (D17). */
        put: operations["putProductRebuildPolicy"];
        post?: never;
        /** Remove this Product's rebuild policy, so the Product takes the installation policy again. Admin scope, or that Product's own `product:<id>` key. The removal is kept in the history with its actor. 404 when there is none. */
        delete: operations["deleteProductRebuildPolicy"];
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/products/{productId}/rebuild-policy/history": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Every version of this Product's rebuild policy, newest first, removals included. Read scope. */
        get: operations["getProductRebuildPolicyHistory"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/releases/{releaseId}/rebuild-policy": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** The rebuild policy stored for this Release (EDR-REBUILD-01 D11). 404 when the Release has none and takes its Product's policy or the installation policy. Read scope. */
        get: operations["getReleaseRebuildPolicy"];
        /** Store a new version of this Release's rebuild policy. The record is whole - it takes no single field from the level above (D11 item 2). Admin scope, or the `product:<id>` key of the Product that owns the Release. The change must name its actor and carry every field. A Release policy can lower the mode and can never lift it above the installation policy's (D17). */
        put: operations["putReleaseRebuildPolicy"];
        post?: never;
        /** Remove this Release's rebuild policy, so the Release takes its Product's policy or the installation policy again. Admin scope, or the `product:<id>` key of the Product that owns the Release. The removal is kept in the history with its actor. 404 when there is none. */
        delete: operations["deleteReleaseRebuildPolicy"];
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/releases/{releaseId}/rebuild-policy/history": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Every version of this Release's rebuild policy, newest first, removals included. Read scope. */
        get: operations["getReleaseRebuildPolicyHistory"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/releases/{releaseId}/rebuild-policy/in-force": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** The rebuild policy that applies to this Release and the level it comes from - the Release's own, else its Product's, else the installation's (EDR-REBUILD-01 D11 item 3) - with the highest mode the policies allow (D17). 503 when the Release's Product cannot be read from Registry - the installation policy is never shown in place of a Product policy that could not be looked up. Read scope. */
        get: operations["getReleaseRebuildPolicyInForce"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/releases/{releaseId}/rebuild-evaluation": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** What the rebuild policy says about this Release right now (EDR-REBUILD-01 step R2, part 1) - a dry run. It applies the policy in force, the tags (D4) and the effective mode (D17) to the facts on record and lists the components that count and why (D34). It stores nothing, publishes nothing and starts no build. 503 when the Release's Product or tags cannot be read from Registry. When Knowledge cannot be asked the read still answers, with `fix_verdicts_read` false and every fix unknown (D30). Read scope. */
        get: operations["getReleaseRebuildEvaluation"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/releases/{releaseId}/rebuild-decisions": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** The rebuild triggers of this Release and how each ended (EDR-REBUILD-01 step R2, part 2), newest first. A trigger is a new SBOM that was judged, or a fix that became available (D3). Each one is judged once. It ends in `none` with the reason, or in `recommend` or `request` with the recorded decision and its frozen facts (D27, D29). A trigger not judged yet reads `settled` false. Reading starts nothing. Read scope. */
        get: operations["getReleaseRebuildDecisions"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/releases/{releaseId}/rebuild-recommendation": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** The newest rebuild recommendation of this Release, in whatever state it is (EDR-REBUILD-01 step R4). 404 when the Release never had one. Reading starts nothing. Read scope. */
        get: operations["getReleaseRebuildRecommendation"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/rebuild-recommendations/{decisionId}/approve": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Start the rebuild a recommendation asks for (mode `ask`; EDR-REBUILD-01 D15, D22, D45, D46). Only the standing recommendation of a Release can be approved, only inside its 7 days, and only while the effective mode is exactly `ask`. The approval publishes `governance.rebuild_requested.v1` with the frozen facts and the approval; it evaluates nothing and builds nothing itself. Needs a named actor and a key that is `admin` or `product:<id>` of the Release's own Product. */
        post: operations["approveRebuildRecommendation"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/faultlines/{faultlineId}/findings": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /**
         * Every release's Finding for one Faultline (one CVE), as posture rows (EDR-GUI-02 D13).
         * @description The cross-release read behind the GUI's per-CVE releases dropdown: one row per release the CVE is filed under, each the same row that release's posture serves (priority, SLA, components, decision), plus release_id, decided_by_kind and decided_at. Read scope. An unknown Faultline answers an empty list. Release names are Registry's, not here.
         */
        get: operations["getFaultlineFindings"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/faultlines/{faultlineId}/blast-radius": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** List the Releases affected by a Faultline (blast-radius rollup). */
        get: operations["getBlastRadius"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
}
export type webhooks = Record<string, never>;
export interface components {
    schemas: {
        FindingView: {
            id?: string;
            release_id?: string;
            faultline_id?: string;
            cve?: string;
            stage?: string;
            components?: components["schemas"]["Component"][];
            current_position?: components["schemas"]["PositionView"];
            disposition_stale?: components["schemas"]["DispositionStale"];
            positions?: components["schemas"]["PositionView"][];
            proposals?: components["schemas"]["ProposalView"][];
            /** @description Authority records for governed AI-runtime work against this Finding (EDR-HARNESS-01). Append-only; open or withdrawn. Never served to the runtime's model (the harness read door projects them out). */
            commissions?: components["schemas"]["CommissionView"][];
        };
        CommissionView: {
            id?: string;
            skill?: string;
            composition_sha256?: string;
            anchor?: string;
            artifact_sha256?: string;
            commissioned_kind?: string;
            commissioned_id?: string;
            premise_stage?: string;
            premise_position_version?: number;
            rationale?: string;
            /** Format: date-time */
            raised_at?: string;
            /** @description open | withdrawn */
            state?: string;
            withdrawn_kind?: string;
            withdrawn_id?: string;
            /** Format: date-time */
            withdrawn_at?: string;
            withdrawal_rationale?: string;
        };
        CommissionRequest: {
            /** @description runtime method name@version (opaque to Themis) */
            skill: string;
            composition_sha256: string;
            /** @description runtime deployment name@version (opaque to Themis) */
            anchor: string;
            artifact_sha256: string;
            rationale?: string;
            /** @description DEVELOPMENT commissioner identity, used only when inbound auth is disabled (recorded with a `dev:` prefix). Ignored when the request is authenticated: the recorded actor is derived from the API key's principal as `key:<key-id>` (EDR-SECURITY-01 D10). */
            actor_id?: string;
        };
        CommissionResponse: {
            commission_id?: string;
        };
        WithdrawCommissionRequest: {
            rationale?: string;
            /** @description DEVELOPMENT identity; ignored when authenticated. */
            actor_id?: string;
        };
        /** @description harness-execution/v1 — the immutable evidence a proposal rests on when its basis is a commissioned AI-runtime execution (EDR-HARNESS-01 D-I-5). Every field was DERIVED by Themis's own intake CLI from the runtime record; Governance validates the shape and the correspondence to the cited commission, and never re-reads the runtime record. */
        HarnessExecutionEvidence: {
            commission_id: string;
            anchor_hash: string;
            anchor: string;
            anchor_state_at_intake: string;
            task_id: string;
            /** Format: int64 */
            artifact_bound_seq: number;
            artifact_object_id: string;
            verified_member_path: string;
            verified_member_sha256: string;
            skill: string;
            skill_composition_sha256: string;
            contract: string;
            contract_sha256: string;
            contract_state_at_intake: string;
            /** @description consistent-pass */
            reconstruction: string;
            /** @description l5-witnessed (Position-eligible) */
            production_witness: string;
            constitution_hash: string;
            harness_module: string;
            delegation_count: number;
            delegation_seqs: number[];
            /** @description Identifiers from the RECORDED Finding bytes the execution read (dependency PURL, CVE); Business-Verified against the Finding. */
            business_refs: string[];
        };
        /** @description Present when the current SUPPRESSING Position has been re-surfaced (EDR-GOVERNANCE-01 D14, RF-2): its premise drifted (KEV, a public exploit, an EPSS rise) or its review-by date passed, and nobody has re-decided since. While present, residual_priority equals effective_priority — the Finding is back in the queue — and `reason` says why in words. A new accepted proposal clears it. Absent = not re-surfaced. */
        DispositionStale: {
            /** Format: date-time */
            since: string;
            reason: string;
        };
        PositionView: {
            version?: number;
            stance?: string;
            rationale?: string;
            actor_kind?: string;
            actor_id?: string;
            accepted_proposal_id?: string;
            faultline_ref?: string;
            /** Format: date-time */
            established_at?: string;
            /**
             * Format: date-time
             * @description The date this decision asked to be revisited; absent when none was agreed.
             */
            review_by?: string;
            /** @description The accountable owner of an accepted risk (EDR-REMEDIATION-01 D2); absent when none. */
            owner?: string;
            /**
             * @description How an accepted risk is handled (D2); absent when not stated.
             * @enum {string}
             */
            treatment?: "accept" | "transfer" | "avoid" | "mitigate_later";
            /** @description Reference (URL or document id) to the justification (D2). Stored as text, never fetched. */
            proof?: string;
            /**
             * @description How wide the decider said this decision reaches (EDR-SYNC-01 D1); release when not stated.
             * @enum {string}
             */
            scope?: "release" | "project" | "product";
            /** @description Set on a Position Governance applied from a scoped decision elsewhere (D3): the Finding the person decided on. Absent on a Position the person established directly. */
            propagated_from_finding_id?: string;
            /** @description The source Position's version, beside propagated_from_finding_id. */
            propagated_from_version?: number;
        };
        /** @description Who a decision of the given scope on this Finding would reach NOW (EDR-SYNC-01 D7): the preview shown before the person clicks. Findings born later are reached at their evaluation and are not counted here. */
        ScopeTargetsView: {
            finding_id?: string;
            /** @enum {string} */
            scope?: "release" | "project" | "product";
            count?: number;
            /** @description How many distinct projects the targets span. */
            projects?: number;
            /** @description Only with `all=true` - how many of the targets a decision can be copied to. */
            copyable?: number;
            /** @description Only with `all=true` - how many of the copyable targets carry a decision a copy would replace. */
            decided?: number;
            targets?: components["schemas"]["ScopeTargetView"][];
        };
        ScopeTargetView: {
            finding_id?: string;
            release_id?: string;
            product_id?: string;
            project_id?: string;
            /** @description The product's name as Registry holds it (blank when unknown) — what a person reads; the ids above are what scope is decided on. */
            product_name?: string;
            project_name?: string;
            /** @description The target release's version. */
            version?: string;
            /**
             * @description artifact = the same purls; component = the same packages at other versions (EDR-ROLLFORWARD-01 D3). vulnerability (only with `all=true`) = the same CVE on a different component: listed, never copied to.
             * @enum {string}
             */
            level?: "artifact" | "component" | "vulnerability";
            /** @description Only with `all=true`: the decision this Finding carries now. Absent when it has none. A copy to it adds a new Position version; this one stays in the history. */
            decision?: {
                stance?: string;
                decided_by_kind?: string;
                decided_by_id?: string;
                /** Format: date-time */
                decided_at?: string;
            };
        };
        ProposalView: {
            id?: string;
            /**
             * @description Present only on `GET /findings/{id}` and on the Finding inside `GET /findings/{id}/assessment`, and only when nobody asked for this proposal - `sla_breach` says the AI first look after an SLA breach raised it (EDR-AITRIAGE-01 D10). Absent for a proposal a person, a rule or a person's "Ask the AI" click raised.
             * @enum {string}
             */
            origin?: "sla_breach";
            proposer_kind?: string;
            proposer_id?: string;
            stance?: string;
            rationale?: string;
            /** Format: date-time */
            raised_at?: string;
            status?: string;
            decided_kind?: string;
            decided_id?: string;
            /** @description The commission the cited execution ran under (EDR-HARNESS-01); empty for non-harness proposals. */
            commission_id?: string;
            harness_evidence?: components["schemas"]["HarnessExecutionEvidence"];
            /**
             * @description The trust class of the evidence this proposal rests on (EDR-TRUST-01 T2/T3) — `observed`, `asserted` or `inferred`. It is the field the constitutional check (T4) turns on: an `inferred` proposal can never be auto-accepted by any policy.
             *     Surfaced because a human exercising the decision T4 reserves for them was shown two proposals that looked equally authoritative, with nothing to say that one rested on re-derivable fact and the other on a model's reasoning. A guarantee nobody can see is one nobody can act on. Additive/optional on v1 — an older client ignores it.
             */
            evidence_trust?: string;
        };
        FixedVersion: {
            /** @description The package the fix is published for — the SOURCE package for distro components. */
            package?: string;
            version?: string;
            /** @description The world the fix is published in (rpm | apk | pypi | ...), as the feed stated it; empty when the source did not say. Carried so a consumer can pair each fix with the occurrence it actually applies to (EDR-VERDICT-01 D8 - "update the RPM" and "upgrade the pip install" are different work) without guessing from version shape. */
            ecosystem?: string;
            /** @description The rpm vendor that built this fix (redhat, rocky, almalinux), when the source said. Absent when not stated or when the fix is not an rpm build. A module build of one vendor is not comparable with another vendor's (EDR-VERDICT-01 D12); shown so a reader can tell whose build a bound is. */
            vendor?: string;
        };
        Component: {
            purl?: string;
            name?: string;
            version?: string;
            ecosystem?: string;
            /** @description The upstream SOURCE-package name for distro components (python3-pyyaml -> PyYAML); empty for non-distro. It is the only key that joins a component to its published fix, because feeds attribute fixes to the source package while a PURL carries the binary one, and neither is derivable from the other (AI-GROUND-1). */
            source?: string;
            /**
             * @description Why this component matched (EDR-CORRELATION-01 D3): `carrier` - evidence says it carries the flaw; `scope` - it was in a distro advisory's rebuild set with no such evidence; empty - unknown, which every consumer treats as `carrier`.
             *     A module-stream advisory rebuilds every RPM in the stream and lists them all as affected, so without this a CPython flaw reads as a vulnerability of python3-pyyaml. The component is kept either way - replacing a superseded build is real work - but an upgrade plan and the AI's grounding use carriers only.
             */
            claim_class?: string;
            /** @description Which engine produced this match (KN-SCAN-2): `discovery` - feed correlation against the release inventory, including the re-discovery sweep; `scanner/<name>` - an uploaded scanner report (bare `scanner` when the report names no engine); empty - unknown (the match predates the field). Display provenance ONLY - it never enters a decision, a policy, or the AI's grounding; authority stays with the trust class and the source tier. */
            detection_origin?: string;
            /**
             * @description The occurrence verdict, mirrored from Knowledge (EDR-VERDICT-01 D2/D5): `cleared_vendor_fix` - the installed build provably carries the vendor's fix; `open` or absent - a live occurrence (absent = the row predates the field, which reads as open - the fail-safe direction). This is the MACHINE's "handled"; a human's "handled" is the Position, and the two never mix.
             * @enum {string}
             */
            verdict_state?: "open" | "cleared_vendor_fix";
            /**
             * @description Evidence strength behind a clearance (EDR-VERDICT-01 D3, EDR-TRUST-01 vocabulary): `observed` - direct evidence (the component's own version against the vendor bound, or an explicit SBOM ownership relationship); `inferred` - a same-inventory match Themis worked out itself, always labeled as such. Present only when cleared.
             * @enum {string}
             */
            verdict_grade?: "observed" | "inferred";
            /** @description Plain-language premise of the verdict (e.g. "vendor fix 0:39.2.0-9.el8_10 present"), stated by Knowledge and rendered verbatim - a clearance nobody can read the reason for is one nobody can audit. */
            verdict_reason?: string;
            /**
             * @description The closed reason code Knowledge states beside the verdict (EDR-PSIRT-02 O8), mirrored as-is. Absent on a row mirrored before the code existed, until Knowledge announces a verdict for it again.
             * @enum {string}
             */
            verdict_reason_code?: "vendor_fix_present" | "out_of_range" | "below_vendor_fix" | "in_range" | "source_matched" | "version_unreadable" | "no_range" | "no_range_for_world";
            /**
             * @description The engine's word about this component's version (EDR-PSIRT-02 D5), read from `verdict_reason_code`: `affected`, `not_affected`, `cannot_tell` (the engine looked and could not decide - an open occurrence that is NOT stated as affected), or `unknown` when no code is recorded. A cleared row with no code reads `not_affected`. It is a fact about software and never a Position.
             * @enum {string}
             */
            version_status?: "affected" | "not_affected" | "cannot_tell" | "unknown";
        };
        /** @description One owner-set severity (EDR-SCORING-01 section 7.1). */
        OwnerSeverity: {
            /**
             * @description How it was given - a picked level, or changed CVSS metric values.
             * @enum {string}
             */
            kind: "level" | "vector";
            /**
             * @description The picked level, or the CVSS rating of the computed score for a vector.
             * @enum {string}
             */
            level: "none" | "low" | "medium" | "high" | "critical";
            /** @description The changed vector; absent for a level (a level has no vector). */
            vector?: string;
            /**
             * Format: double
             * @description The score Themis computed (0.0 - 10.0).
             */
            score: number;
            /**
             * Format: double
             * @description The original score when this was set; absent when there was none.
             */
            original_score?: number;
            reason: string;
            set_by: string;
            /** Format: date-time */
            set_at: string;
            /** @description The Finding this came from, when it came through the pick list or with a copied decision. */
            picked_from?: string;
            /** @description The vector selected for the original when this was set. */
            original_vector?: string;
            /** @description Present on the severity in force when the original changed since it was set or last kept (OS6): what changed, in words. The severity stays in force until a person keeps it, changes it or removes it. */
            review_reason?: string;
            /**
             * Format: date-time
             * @description When a person last kept it after the original changed.
             */
            kept_at?: string;
            kept_by?: string;
            /**
             * Format: date-time
             * @description History only - when it stopped being in force.
             */
            ended_at?: string;
            ended_by?: string;
            /** @enum {string} */
            end_cause?: "replaced" | "removed";
        };
        FindingSeverity: {
            finding_id: string;
            cve: string;
            /**
             * Format: double
             * @description The original score (source Base), unchanged by any owner-set severity.
             */
            original_score?: number;
            original_severity?: string;
            /** @description The vector Themis selected for the original, where one exists. The form for changed metrics starts from it. */
            original_vector?: string;
            owner?: components["schemas"]["OwnerSeverity"];
            history: components["schemas"]["OwnerSeverity"][];
        };
        SetSeverityRequest: {
            actor_id: string;
            /** @description Required - why this severity is right for the product. */
            reason: string;
            /** @description none | low | medium | high | critical. The score is the original moved into the level's band by the shortest way. Give this or `vector`, not both. */
            level?: string;
            /** @description A CVSS 3.0 / 3.1 vector with the changed metric values. The calculator scores it. */
            vector?: string;
            /** @description Other Finding ids to set the same severity on (GET .../severity/targets lists them). Each must be a Finding of the same CVE in the same product, or the whole request is refused (400) and nothing is recorded. */
            apply_to?: string[];
        };
        SetSeverityResult: {
            /** @description How many Findings got the severity, this one included. */
            applied: number;
            /** @description How many of them already had an owner-set severity. */
            replaced: number;
            severity: components["schemas"]["FindingSeverity"];
        };
        SeverityPreview: {
            /** @enum {string} */
            kind: "level" | "vector";
            level: string;
            /** Format: double */
            score: number;
            vector?: string;
            /** Format: double */
            original_score?: number;
        };
        SeverityTarget: {
            finding_id: string;
            release_id: string;
            product_id?: string;
            project_id?: string;
            product_name?: string;
            project_name?: string;
            version?: string;
            owner?: components["schemas"]["OwnerSeverity"];
        };
        SeverityTargets: {
            finding_id: string;
            count: number;
            /** @description How many of the targets carry an owner-set severity now. */
            with_owner_severity: number;
            targets: components["schemas"]["SeverityTarget"][];
        };
        FindingScore: {
            finding_id: string;
            cve: string;
            rollup?: components["schemas"]["FindingScoreRollup"];
            components: components["schemas"]["ComponentScoreRevision"][];
            history: components["schemas"]["ScoreRevisionSummary"][];
        };
        FindingScoreRollup: {
            revision: number;
            cause: string;
            /** Format: date-time */
            recorded_at: string;
            /** @description The roll-up (EDR 6): state (no_components, no_carrier, no_open_occurrences, unavailable, scored), score and band, score_status, contributors, at_maximum, scoring_coverage and assessment_finality ({numerator, denominator, value}), unassessed components with their reason. */
            snapshot: {
                [key: string]: unknown;
            };
        };
        ComponentScoreRevision: {
            purl: string;
            revision: number;
            cause: string;
            /** Format: date-time */
            recorded_at: string;
            /** @description The complete ComponentAssessment snapshot (EDR 8.1): eligibility, outcome, conditions, diagnostic flags, score status and unscored reason, the three scores and the assessment vector, contributing and competing identities, relations, representative, identity roles, every candidate with its disposition, reason and contribution, temporal metrics with state, CR / IR / AR with level, and the policy and calculator versions. */
            snapshot: {
                [key: string]: unknown;
            };
        };
        ScoreRevisionSummary: {
            purl: string;
            revision: number;
            cause: string;
            score_status: string;
            /** Format: double */
            score?: number;
            /** Format: date-time */
            recorded_at: string;
        };
        FindingAssessment: {
            finding?: components["schemas"]["FindingView"];
            knowledge?: components["schemas"]["FaultlineKnowledge"];
            /** @description The RELEASE'S own product placement (EDR-VEX-02 D12), the side every vendor statement below was compared against: `enterprise-linux 8` for RHEL and its rebuilds, `alpine 3.20`, `debian 12`. Absent when the release could not be placed (every statement then reads `not_comparable`). Lets a consumer fold statements about other product families and say "no statement covers this release" only when the vendor speaks about the release's own family. */
            release_scope?: {
                family?: string;
                major?: string;
            };
            /** @description The card's vendor VEX statements, each beside Themis's own determination of whether it covers THIS release (EDR-VEX-02 D2). Present so a BLOCKED statement still reaches the reviewer: a statement whose scope does not cover the release raises no Proposal, and without this it would vanish from the view rather than being visibly inapplicable. */
            vendor_statements?: components["schemas"]["VendorStatement"][];
            vendor_not_affected?: components["schemas"]["VendorNotAffected"];
            attribution?: components["schemas"]["Attribution"];
        };
        /** @description Whether the vendor's `not_affected` statements settle the WHOLE Finding (EDR-VEX-02 D26/D27), by the same rule that decides if a proposal is raised. Present only when an applicable `not_affected` statement names a component of this Finding. A waiting vendor proposal beside `settles_finding: false` was raised before the rule existed and would not be raised today. Read-only and advisory; it decides nothing. */
        VendorNotAffected: {
            settles_finding: boolean;
            /** @description What stands in the way, in plain language. Absent when `settles_finding` is true. */
            gap?: string;
        };
        /** @description BOTH SIDES of the carrier question for this Finding (EDR-ATTRIBUTION-01 D10/D11/D14): what the card says carries the flaw, what is installed here, and whether Themis could relate the two. A read-time PROJECTION over facts both contexts already hold — no column, no event, nothing stored (D3). Absent when Knowledge's enrichment was unavailable when the projection was built. */
        Attribution: {
            /**
             * @description `attributed` — at least one installed component acts as a carrier (unknown counts as carrier: absence of attribution evidence must never hide a live vulnerability). `unresolved` — the Attribution Gap: components ARE recorded and every one is scope-class, so nothing installed is evidenced to carry the flaw. An OBSERVATION about the evidence, never a verdict that the release is unaffected — the measured proof is a `requests` flaw whose only components are python3-ply and python3-pyyaml, legitimate bystanders every one. `no_components` — the Finding lists no components at all, which is not a gap.
             * @enum {string}
             */
            status?: "attributed" | "unresolved" | "no_components";
            /** @description The products the card's sources say carry the flaw, verbatim. EMPTY means no source named one, which is a materially different gap from "carrier named, none matched" — the two are counted apart deliberately. */
            carriers?: string[];
            /** @description The installed components this Finding matched, by name — the other side. */
            components?: string[];
            /** @description Why the two sides could not be related, in plain language. Per-Finding DATA, and populated only when status is `unresolved`. What evidence would RESOLVE the gap is deliberately NOT here: it is identical on every instance, so it is documentation (EDR-ATTRIBUTION-01), and a field whose value never varies carries no information. */
            unresolved_because?: string[];
        };
        /** @description One vendor statement as EVIDENCE, beside Themis's separate conclusion. The three concepts never collapse into one field: `status`/`justification` are the vendor's own words, verbatim; `scope_family`/`scope_major` are the product the VENDOR said it covers; and `applicability` is Themis's determination. Nothing here rewrites the vendor's statement. */
        VendorStatement: {
            package?: string;
            /**
             * @description The VENDOR'S assertion, from the closed set (EDR-VEX-02 D13). Never carries Themis's conclusion. Only an applicable `not_affected` can have become a Proposal (D15); every other status is information for the engineer.
             * @enum {string}
             */
            status?: "not_affected" | "affected" | "fixed" | "under_investigation" | "will_not_fix" | "fix_deferred" | "out_of_support";
            /** @description The vendor's stated reason, verbatim. */
            justification?: string;
            /** @description On a `fixed` statement, the advisory that shipped the fix (D14). Absent otherwise. */
            advisory?: string;
            /** @description On a `fixed` statement, the build the advisory shipped. Absent otherwise. */
            fixed_version?: string;
            /** @description Product family the vendor scoped it to, e.g. `enterprise-linux`. Empty = no readable scope. */
            scope_family?: string;
            /** @description Major version of that family, e.g. `8`. Empty = no readable scope. */
            scope_major?: string;
            /** @description The SECOND facet the raise rule asks (EDR-VEX-02 D23): whether the statement's `package` is one of this Finding's components, by the same test the raise uses. An `applicable` statement with `covers_component: false` applies to the release and is about another package — it clears nothing here and was never proposed. */
            covers_component?: boolean;
            /**
             * @description THEMIS'S determination for this release's PRODUCT SCOPE. Only `applicable` can have become a Proposal — and only when `covers_component` is also true; every other value is non-clearing. `not_applicable` — the vendor's scope was positively established and does not cover this release. A product mismatch, never uncertainty. `unknown` — the VENDOR'S STATEMENT could not be placed: no CPE, or one that cannot be classified. A feed-quality gap from which nothing follows. `not_comparable` — the vendor's scope WAS placed, but this RELEASE could not be, so no comparison is possible. The measured case is a Maven or PyPI component, which carries no distribution build, against a perfectly clear Red Hat product scope. The last two were one value until 2026-09-21, and separating them is the point: a reviewer dismisses "the vendor spoke about a builder image and this is a Java library" instantly, while an unreadable CPE permits no conclusion at all. Because `not_comparable` describes the release rather than the statement, it appears identically on EVERY statement of an affected Finding — that repetition is the signal.
             * @enum {string}
             */
            applicability?: "applicable" | "not_applicable" | "unknown" | "not_comparable";
        };
        /** @description What Knowledge knows about the CVE, read over its read API. Absent fields mean the enrichment was unavailable when the projection was built. */
        FaultlineKnowledge: {
            faultline_id?: string;
            cve?: string;
            /** @description The winning source's short account of WHAT the CVE is, carried from Knowledge's reconciled view — so the human judging a proposal and the AI grounding on this projection read the same sentence. Descriptive only; nothing decides on it. */
            summary?: string;
            severity?: string;
            cvss_score?: number;
            epss?: number;
            kev?: boolean;
            exploit_public?: boolean;
            affected_ranges?: string[];
            /** @description The products the card's sources say CARRY the flaw (EDR-CORRELATION-01 D4), read from Knowledge unchanged. Governance classifies nothing with them — Knowledge already matched this Finding's components against exactly this list and the result is each component's claim class. See `attribution` for the derived, per-Finding answer. */
            carrier_products?: string[];
            /** @description Fix versions published for THIS Finding's components — selected from the card, not the card's flat cross-package union (EDR-TRUST-01 T9). Empty when the card holds fixes that cannot be attributed to this component; see unattributed_fixes. */
            fixed_versions?: string[];
            /** @description The same selection with package attribution intact. */
            fixes?: {
                /** @description The ONE advisory shown beside this fix, chosen by what is installed (EDR-VEX-02 D25): the installed vendor's own series first (a Rocky package gets its RLSA), else the Red Hat advisory. Absent when no source named one. It decides nothing. */
                advisory?: string;
                package?: string;
                version?: string;
                /** @description The rpm vendor that built this fix (redhat, rocky, almalinux), when Knowledge states one (EDR-VERDICT-01 D12). Absent when not stated. Shown only. */
                vendor?: string;
            }[];
            /** @description How many of the card's fix versions could NOT be tied to this Finding's components. Non-zero with an empty fixed_versions means "fixes exist but none is attributable here" — materially different from "no fix published", and the two must not be confused by a consumer. */
            unattributed_fixes?: number;
            /**
             * @description Trust class of the sources contributing the ranges (EDR-TRUST-01 T2/T3).
             * @enum {string}
             */
            range_trust?: "observed" | "asserted" | "inferred";
        };
        /** @description The cross-release posture diff (D16). fixed rows carry the BASELINE's state (a fix closes the question forward, it never rewrites history); new and persisting carry the CANDIDATE's. Each bucket is sorted by residual_priority then effective_priority, descending. */
        ReleaseComparison: {
            baseline_release_id?: string;
            candidate_release_id?: string;
            fixed?: components["schemas"]["PostureEntry"][];
            new?: components["schemas"]["PostureEntry"][];
            persisting?: components["schemas"]["PostureEntry"][];
        };
        ReleaseEvaluatedEventsPage: {
            items: components["schemas"]["ReleaseEvaluatedEvent"][];
            /**
             * Format: int64
             * @description The cursor for the following call — the last item's seq, or the caller's own cursor when the page is empty.
             */
            next: number;
        };
        ReleaseEvaluatedEvent: {
            /** Format: int64 */
            seq: number;
            /** @description The bus envelope id of the same fact — the subscriber's dedup key. */
            event_id: string;
            /** @description governance.release_evaluated */
            name: string;
            /** Format: date-time */
            occurred_at: string;
            /** @description The governance.release_evaluated.v1 payload exactly as published. */
            body: {
                [key: string]: unknown;
            };
        };
        UploadOutcome: {
            /** @description The SBOM this outcome describes. */
            sbom_id: string;
            /** Format: date-time */
            evaluated_at: string;
            new: number;
            reappeared: number;
            /** @description Open Findings none of whose components is in this SBOM. They stay open with their Positions. */
            no_longer_present: number;
            unchanged: number;
            /** @description Findings in neither SBOM (e.g. from a scanner report), or resolved / archived. */
            not_judged: number;
            new_cves?: string[];
            reappeared_cves?: string[];
            no_longer_present_cves?: string[];
            /** @description False on the Release's first SBOM, where everything present is new. */
            has_baseline: boolean;
        };
        MeanDays: {
            mean_days: number;
            /** @description How many Findings the mean is over; 0 means no sample (mean_days is then 0). */
            count: number;
        };
        RemediationMetrics: {
            /** @description The Product name; empty for the estate. */
            scope: string;
            open: number;
            /** @description Age band (0-7, 8-30, 31-90, over-90 days) to severity bucket to count. */
            open_by_age: {
                [key: string]: {
                    [key: string]: number;
                };
            };
            sla_applicable: number;
            within_sla: number;
            breached_now: number;
            within_sla_share: number;
            time_to_decision: components["schemas"]["MeanDays"];
            time_to_remediation: components["schemas"]["MeanDays"];
            time_to_resolution: components["schemas"]["MeanDays"];
        };
        RemediationReport: {
            /** Format: date-time */
            generated_at: string;
            estate: components["schemas"]["RemediationMetrics"];
            products: components["schemas"]["RemediationMetrics"][];
            /** @description The Registry could not be read; only the estate figures are given. */
            products_unavailable: boolean;
            /** @description Findings whose release the Registry estate does not list. */
            unattributed: number;
        };
        SLATarget: {
            /** @description Days to fix, counted from the start of the SLA period. */
            days: number;
            /** @description When false the bucket has no deadline (state not_applicable). */
            enforce: boolean;
        };
        SLAPolicyPut: {
            /** @description Empty or omitted = the estate policy; otherwise the Product id this override is for. */
            scope?: string;
            critical: components["schemas"]["SLATarget"];
            high: components["schemas"]["SLATarget"];
            medium: components["schemas"]["SLATarget"];
            low: components["schemas"]["SLATarget"];
            /** @description The person changing the policy, recorded beside it. */
            updated_by: string;
        };
        SLAPolicyRecord: {
            scope: string;
            critical: components["schemas"]["SLATarget"];
            high: components["schemas"]["SLATarget"];
            medium: components["schemas"]["SLATarget"];
            low: components["schemas"]["SLATarget"];
            /**
             * Format: date-time
             * @description Absent for the shipped defaults (nothing stored yet).
             */
            updated_at?: string;
            updated_by?: string;
        };
        SLAPolicySet: {
            estate: components["schemas"]["SLAPolicyRecord"];
            overrides: components["schemas"]["SLAPolicyRecord"][];
        };
        AITriageStatus: {
            /** @description The worker's one switch (THEMIS_GOVERNANCE_AI_TRIAGE_ENABLED). */
            enabled: boolean;
            /** @description Most asks per rolling 24 hours. */
            daily_limit: number;
            /** @description Asks the last 24 hours hold (proposed + no_answer). A skip is not an ask. */
            asked_in_window: number;
            /** @description Breached Critical and High Findings that still wait for their first look. */
            waiting: number;
            /** Format: date-time */
            since: string;
            counts: components["schemas"]["AITriageCounts"];
            outcomes: components["schemas"]["AITriageOutcome"][];
        };
        /** @description The AI first look this Finding got after it breached its SLA (EDR-AITRIAGE-01 D10) - the newest recorded outcome. Absent when the worker never looked. `proposed` means an AI proposal waits or waited on the Finding; it is never a decision. */
        AITriageMark: {
            /** @enum {string} */
            outcome: "proposed" | "skipped" | "no_answer";
            reason?: string;
            proposal_id?: string;
            /** Format: date-time */
            recorded_at: string;
        };
        /** @description Outcomes recorded since `since`, by outcome. */
        AITriageCounts: {
            proposed: number;
            skipped: number;
            no_answer: number;
        };
        AITriageOutcome: {
            finding_id: string;
            release_id: string;
            cve: string;
            /** @description The Finding's SLA severity bucket (critical | high). */
            bucket: string;
            /**
             * Format: date-time
             * @description Start of the SLA period this outcome belongs to.
             */
            period_start: string;
            /** @enum {string} */
            outcome: "proposed" | "skipped" | "no_answer";
            /** @description For `skipped` - system_proposal_open | ai_proposal_exists. For `no_answer` - the AI Gateway's reason (insufficient, no_subject, ...) or stance_not_allowed. */
            reason?: string;
            detail?: string;
            /** @description For `proposed` - the AI proposal the breach worker asked for. This is the record that the proposal was started by an SLA breach and not by a person. */
            proposal_id?: string;
            /** Format: date-time */
            recorded_at: string;
        };
        RebuildPolicyPut: {
            /** @description Count a Finding only when a fixed version is known for its component. */
            fix_required: boolean;
            /**
             * @description The lowest severity that counts.
             * @enum {string}
             */
            severity_floor: "low" | "medium" | "high" | "critical";
            /** @description Count a known-exploited Finding whatever its severity. */
            count_known_exploited: boolean;
            /** @description Do not count a Finding decided not_affected or accepted_risk. */
            skip_decided: boolean;
            /** @description Do not count scope-class components; unknown counts as carrier. */
            carrier_only: boolean;
            /**
             * Format: int64
             * @description The shortest time between two rebuild requests for one Release. 0 = none.
             */
            cool_down_seconds: number;
            /**
             * @description off = no rebuild is asked for; ask = a person is told and a person starts the build; auto = the request is sent without asking.
             * @enum {string}
             */
            mode: "off" | "ask" | "auto";
            /** @description The person changing the policy, recorded with the version. */
            updated_by: string;
        };
        RebuildPolicyRecord: {
            /**
             * @description The level this policy sits at (D11).
             * @enum {string}
             */
            scope_kind: "installation" | "product" | "release";
            /** @description Empty for the installation policy; otherwise the Product id or the Release id. */
            scope_id: string;
            /** @description Only in a history: true on the entry that records the removal of a Product or Release policy. Its values are the removed policy's, its actor and time the removal's. */
            removed?: boolean;
            /** @description Counts the changes from 1. 0 = nothing stored, the shipped defaults are in force. */
            version: number;
            /** @description Count a Finding only when a fixed version is known for its component. */
            fix_required: boolean;
            /**
             * @description The lowest severity that counts.
             * @enum {string}
             */
            severity_floor: "low" | "medium" | "high" | "critical";
            /** @description Count a known-exploited Finding whatever its severity. */
            count_known_exploited: boolean;
            /** @description Do not count a Finding decided not_affected or accepted_risk. */
            skip_decided: boolean;
            /** @description Do not count scope-class components; unknown counts as carrier. */
            carrier_only: boolean;
            /**
             * Format: int64
             * @description The shortest time between two rebuild requests for one Release. 0 = none.
             */
            cool_down_seconds: number;
            /**
             * @description off = no rebuild is asked for; ask = a person is told and a person starts the build; auto = the request is sent without asking.
             * @enum {string}
             */
            mode: "off" | "ask" | "auto";
            /**
             * Format: date-time
             * @description Absent for the shipped defaults (nothing stored yet).
             */
            updated_at?: string;
            updated_by?: string;
        };
        RebuildPolicyInForce: {
            release_id: string;
            /** @description The Product that owns the Release, as Registry names it. */
            product_id: string;
            policy: components["schemas"]["RebuildPolicyRecord"];
            /**
             * @description The installation policy's mode - the ceiling nothing below can lift (D17).
             * @enum {string}
             */
            installation_mode: "off" | "ask" | "auto";
            /**
             * @description The highest mode the policies allow for this Release - the lower of the installation policy's mode and the mode of the policy in force.
             * @enum {string}
             */
            mode_ceiling: "off" | "ask" | "auto";
            /**
             * @description Which of the two set mode_ceiling.
             * @enum {string}
             */
            mode_set_by: "installation" | "policy";
            /** @description Whether the Release's tags were read. When true, `tag`, `effective_mode` and `effective_mode_set_by` are present. A tag can only lower mode_ceiling, and a Release with no rebuild tag takes no part at all (D4, D17). */
            tags_applied: boolean;
            /** @description The Project of the Release. Present when tags_applied is true. */
            project_id?: string;
            tag?: components["schemas"]["RebuildTagMode"];
            /**
             * @description The mode that applies to this Release - the lowest of the installation mode, the mode of the policy in force and the tag (D17).
             * @enum {string}
             */
            effective_mode?: "off" | "ask" | "auto";
            /**
             * @description Which of the three set effective_mode. `tag` also covers a Release with no rebuild tag at all - the missing tag is what keeps it out.
             * @enum {string}
             */
            effective_mode_set_by?: "installation" | "policy" | "tag";
        };
        /** @description What the tags of the Release, its Project and its Product say (D4, D17). */
        RebuildTagMode: {
            /**
             * @description `off` when `rebuild:off` sits on any level or when no rebuild tag exists; otherwise from the nearest level carrying `rebuild:ask` or `rebuild:auto`.
             * @enum {string}
             */
            mode: "off" | "ask" | "auto";
            /** @description The tag that decided. Absent when no rebuild tag exists on any level. */
            tag?: string;
            /**
             * @description Where that tag sits.
             * @enum {string}
             */
            level?: "release" | "project" | "product";
        };
        RebuildEvaluation: {
            release_id: string;
            product_id: string;
            project_id: string;
            /** Format: date-time */
            evaluated_at: string;
            policy: components["schemas"]["RebuildPolicyRecord"];
            /** @enum {string} */
            installation_mode: "off" | "ask" | "auto";
            /** @enum {string} */
            mode_ceiling: "off" | "ask" | "auto";
            tag: components["schemas"]["RebuildTagMode"];
            /** @enum {string} */
            effective_mode: "off" | "ask" | "auto";
            /** @enum {string} */
            effective_mode_set_by: "installation" | "policy" | "tag";
            /**
             * @description What the policy would do now. `recommend` - mode ask and at least one component counts, a person decides. `request` - mode auto and at least one counts. `none` - nothing counts, or the effective mode is off. Nothing is sent in any case.
             * @enum {string}
             */
            outcome: "none" | "recommend" | "request";
            /** @description The open component occurrences of open Findings the policy looked at. */
            considered: number;
            /** @description The occurrences that did not count, by the first rule that left each out. */
            skipped: {
                /** @description The Finding's Position is not_affected or accepted_risk (skip_decided). */
                decided: number;
                /** @description A scope-class component (carrier_only). */
                scope_component: number;
                /** @description No fixed version applies to the occurrence (fix_required). */
                no_fix: number;
                /** @description Themis could not tell whether the occurrence is below a fixed version (fix_required). Unknown is not a known fix (D30). */
                fix_unknown: number;
                /** @description Severe enough to count, and the fix exists only as a build of another module stream, which a rebuild does not pick up (fix_required). Each one is listed in `other_stream`. */
                fix_other_stream: number;
                /** @description Below the severity floor and not counted as known exploited. */
                below_floor: number;
            };
            /** @description False when Knowledge could not be asked. Every fix then reads unknown, so nothing counts while fix_required is on. */
            fix_verdicts_read: boolean;
            targeted: components["schemas"]["RebuildTargetEntry"][];
            /** @description The components that would count, were their fix not published only for another module stream. They are NOT targeted and never part of a request - switching a module stream is a person's change, not a rebuild. Listed so that a person can act. `fixed_versions` are the builds of the other stream. */
            other_stream: components["schemas"]["RebuildTargetEntry"][];
        };
        RebuildTriggerList: {
            items: components["schemas"]["RebuildTriggerRecord"][];
        };
        /** @description One rebuild trigger of a Release and how it ended. */
        RebuildTriggerRecord: {
            /** @description The id of the event that caused the judgement (D27). */
            trigger_id: string;
            trigger_source: string;
            /** @enum {string} */
            trigger_type: "new_sbom" | "fix_available" | "cycle_closed" | "mode_changed";
            release_id: string;
            /** Format: date-time */
            received_at: string;
            /** @description False while the trigger waits to be judged. The fields below are then absent or zero. */
            settled: boolean;
            /** Format: date-time */
            settled_at?: string;
            /** @enum {string} */
            outcome?: "none" | "recommend" | "request" | "unchanged";
            /**
             * @description Set with outcome `none`. `mode_off` - the effective mode of the Release is off (no rebuild tag, or a level says off). `nothing_counts` - the mode allows a rebuild and no component counts. `gave_up` - the Release could not be judged for 24 hours and the trigger was closed unjudged.
             * @enum {string}
             */
            reason?: "mode_off" | "nothing_counts" | "gave_up" | "cycle_open";
            /** @enum {string} */
            effective_mode?: "off" | "ask" | "auto";
            /** @enum {string} */
            effective_mode_set_by?: "installation" | "policy" | "tag";
            considered: number;
            targeted_count: number;
            decision?: components["schemas"]["RebuildDecision"];
        };
        /** @description One recorded rebuild decision with the facts frozen as they were read (D29). It is also what `governance.rebuild_recommended.v1` and `governance.rebuild_requested.v1` carry. A decision starts no build. */
        RebuildDecision: {
            decision_id: string;
            /** @enum {string} */
            outcome: "recommend" | "request";
            /**
             * @description Why the outcome is `recommend`. `mode_ask` - the effective mode is ask, a person decides. `no_build_profile` - no build profile applies to the Release, own or inherited, so no build could be asked for whatever the mode (D10 item 6). Absent on a request.
             * @enum {string}
             */
            recommend_reason?: "mode_ask" | "no_build_profile";
            /** @description The build profile that applied to the Release, copied as stored and frozen on the decision (D10). Themis does not read inside it. Absent when no profile applied. */
            build?: {
                [key: string]: unknown;
            };
            /** @description Names that profile (D16). Present exactly when `build` is. */
            build_profile?: {
                /** @enum {string} */
                scope: "project" | "release";
                revision: number;
                sha256: string;
            };
            /** Format: date-time */
            decided_at: string;
            product_id: string;
            project_id: string;
            /** @enum {string} */
            installation_mode: "off" | "ask" | "auto";
            /** @enum {string} */
            effective_mode: "ask" | "auto";
            /** @enum {string} */
            effective_mode_set_by: "installation" | "policy" | "tag";
            /** @description The rebuild tag that applied. */
            tag: string;
            /** @description Where that tag was read (release, project or product). */
            tag_level: string;
            /** @description The policy in force as the decision read it - which record, which version, its values. */
            policy: {
                /** @enum {string} */
                scope_kind: "installation" | "product" | "release";
                scope_id: string;
                version: number;
                fix_required: boolean;
                severity_floor: string;
                count_known_exploited: boolean;
                skip_decided: boolean;
                carrier_only: boolean;
                /** Format: int64 */
                cool_down_seconds: number;
                /** @enum {string} */
                mode: "off" | "ask" | "auto";
            };
            considered: number;
            /** @description How many occurrences did not count, by reason. */
            skipped: {
                [key: string]: number;
            };
            targeted: components["schemas"]["RebuildTargetEntry"][];
            other_stream: components["schemas"]["RebuildTargetEntry"][];
            /** @description Decision id of the recommendation this one replaced (D45 item 4). Absent when it replaced none. */
            supersedes?: string;
        };
        /** @description What an approval recorded (EDR-REBUILD-01 D15, D22, D46): who, with which key, when, and the inputs of the effective mode it rested on. A key is a credential, not a person; the actor name is what the caller stated. */
        RebuildApproval: {
            actor: string;
            key_name: string;
            key_scopes: string[];
            /** Format: date-time */
            approved_at: string;
            /** @description The versions of the three policy records that were checked; 0 where none is stored. */
            policy_versions: {
                installation: number;
                product: number;
                release: number;
            };
            tag: string;
            tag_level: string;
            /** Format: date-time */
            tags_read_at: string;
        };
        /** @description A rebuild recommendation with its state (EDR-REBUILD-01 D41, D44). A recommendation is a rebuild decision with outcome `recommend`; its decision id is its identity (D27). A Release has at most one in state `standing`, and only that one can be approved. */
        RebuildRecommendation: {
            decision: components["schemas"]["RebuildDecision"];
            /**
             * @description `standing` - open, waiting for a person. `approved` - a person approved it and the request was published. `superseded` - a later trigger gave a different result. `expired` - 7 days passed with no answer; a standing one past `expires_at` reads `expired` here even before the sweep recorded it. `withdrawn` - a later trigger found nothing to ask for, or the mode is no longer `ask`.
             * @enum {string}
             */
            state: "standing" | "approved" | "superseded" | "expired" | "withdrawn";
            /** Format: date-time */
            state_at: string;
            /**
             * Format: date-time
             * @description The decision time plus 7 days (D15 item 4).
             */
            expires_at: string;
            /** @description True for a standing recommendation inside its 7 days that has a build profile. The approval itself checks the mode again (D45). */
            can_approve: boolean;
            superseded_by?: string;
            approval?: components["schemas"]["RebuildApproval"];
            /** @description Set in state `approved`. True once Governance heard the rebuild cycle close. */
            cycle_closed?: boolean;
        };
        RebuildApprovalRequest: {
            /** @description The person who approves (D22). Required; the AI can never approve. */
            actor_id: string;
        };
        RebuildApprovalAnswer: {
            /**
             * @description `approved` - the request was published. `not_standing` - this decision is not the standing recommendation; `standing_decision_id` names the one that is. `expired` - past its 7 days. `withdrawn` - the mode in force is no longer `ask`; the recommendation was withdrawn, the Release is judged again, and this call started no build. `no_build_profile` - no build profile applies, so nothing could be asked; the recommendation stays standing.
             * @enum {string}
             */
            result: "approved" | "not_standing" | "expired" | "withdrawn" | "no_build_profile";
            decision_id: string;
            release_id: string;
            /** @enum {string} */
            state: "standing" | "approved" | "superseded" | "expired" | "withdrawn";
            standing_decision_id?: string;
            /** @enum {string} */
            effective_mode?: "off" | "ask" | "auto";
        };
        /** @description One counted component of one Finding (D34). The pair finding_id + purl is unique. */
        RebuildTargetEntry: {
            finding_id: string;
            cve: string;
            purl: string;
            current_version: string;
            /** @description The vendor fix bounds the installed version is below, as Knowledge recorded them. Empty only when fix_required is off and no fix is known. */
            fixed_versions: string[];
            /** @description Where the fix comes from. `knowledge_verdict` - the bound Knowledge recorded on the occurrence verdict. Absent when no fix is known. */
            fix_source?: string;
            /** @description The severity bucket the policy compared with its floor; empty with no severity evidence. */
            severity: string;
            /**
             * @description Where the severity came from - the score priority and the SLA read, or the one a person set. The calculated component assessment is in shadow and is not read.
             * @enum {string}
             */
            score_source: "base_score" | "owner_set";
            /** @description That score on the 0-100 scale. */
            score: number;
            known_exploited: boolean;
            /**
             * @description `scope` can occur only while carrier_only is off.
             * @enum {string}
             */
            claim_class: "carrier" | "unknown" | "scope";
            /** @description `none`, or the stance in force. */
            position: string;
            counted_because: ("severity_floor" | "known_exploited")[];
            assessment: {
                /**
                 * @description D35. `not_assessed` - the component assessment's severity was not used. `not_eligible` - a scope-class component. `assessed` does not occur while the assessment is in shadow.
                 * @enum {string}
                 */
                state: "assessed" | "not_assessed" | "not_eligible";
            };
        };
        SLAAcceptancePeriod: {
            /** Format: date-time */
            start: string;
            /**
             * Format: date-time
             * @description Absent while the acceptance still holds.
             */
            end?: string;
            position_version: number;
        };
        /** @description The Finding's remediation clock (EDR-REMEDIATION-01 D1). Derived on every read, never stored; a breach changes nothing about the Finding (S1). Restarting after an acceptance never hides elapsed time: age_days and days_under_acceptance count from creation (S2). */
        SLAStatus: {
            /**
             * @description within / due_soon (inside 7 days) / breached while running; paused under a valid accepted_risk or deferred Position; met / missed once a not_affected or mitigated Position, or the resolved / archived stage, stopped it; not_applicable with no severity and no CISA date, or an unenforced bucket.
             * @enum {string}
             */
            state: "within" | "due_soon" | "breached" | "paused" | "met" | "missed" | "not_applicable";
            /** @description The severity bucket frozen when the Finding first had a score (D8 Q1). */
            bucket: string;
            /** @description Today's bucket from the current base score. */
            current_bucket?: string;
            /** @description Severity changed since the clock started; the deadline still follows `bucket`. */
            bucket_changed: boolean;
            /** Format: date-time */
            period_start: string;
            /**
             * Format: date-time
             * @description Absent when paused or not applicable.
             */
            due?: string;
            /** @description Whole days to `due`; negative when breached. */
            days_left?: number;
            /** @description CISA's KEV due date was earlier than the policy's and is the deadline. */
            kev_due_applied: boolean;
            /** Format: date-time */
            stopped_at?: string;
            /** @description Whole days since the Finding was created. */
            age_days: number;
            /** @description Whole days spent under a valid acceptance, all periods summed. */
            days_under_acceptance: number;
            acceptance_periods?: components["schemas"]["SLAAcceptancePeriod"][];
        };
        PostureEntry: {
            finding_id?: string;
            /** @description The Release this Finding is filed under. Always set; it matters on the cross-release read (GET /faultlines/{faultlineId}/findings), where rows come from many releases. */
            release_id?: string;
            /** @description Who established the current Position (absent when none): `human` (a named person) or `policy` / `system` (a rule). The GUI shows MANUAL / AUTO (EDR-GUI-02 D13). An AI or vendor proposal is never a decider: it waits for a person. */
            decided_by_kind?: string;
            /**
             * Format: date-time
             * @description When the current Position was established (absent when none).
             */
            decided_at?: string;
            /**
             * Format: double
             * @description The source's own CVSS Base score from the newest stored assessment (EDR-SCORING-01) - the highest over the open carrier components, else over every current component. Absent when this Finding has no assessment yet.
             */
            original_score?: number;
            /** @description The CVSS qualitative rating of original_score (critical | high | medium | low | none). */
            original_severity?: string;
            /**
             * Format: double
             * @description Themis's score after the assessment - the roll-up's highest Environmental score. Present only when score_state is scored.
             */
            expert_score?: number;
            /** @description The CVSS qualitative rating of expert_score. */
            expert_severity?: string;
            /** @description final or provisional when expert_score is set (EDR-SCORING-01 D5). */
            expert_status?: string;
            /** @description The owner-set severity in force (EDR-SCORING-01 section 7.1); absent when none. While it is set, base_score and both priorities are computed from its score, and original_score still shows what the source said. */
            owner_severity?: components["schemas"]["OwnerSeverity"];
            /** @description The assessment roll-up state (scored | no_components | no_carrier | no_open_occurrences | unavailable); absent when no assessment is stored. */
            score_state?: string;
            faultline_id?: string;
            cve?: string;
            stage?: string;
            stance?: string;
            has_position?: boolean;
            /** @description The current Position's version when has_position (absent/0 otherwise) - the handle a release-scoped snapshot records so its staleness is exactly computable (EDR-COMMUNICATION-01 D13.2). */
            position_version?: number;
            /** @description The current Position's own rationale (absent when none) - carried onto a release rollup's statements as status notes (EDR-COMMUNICATION-01 D13). */
            position_rationale?: string;
            disposition_stale?: components["schemas"]["DispositionStale"];
            sla?: components["schemas"]["SLAStatus"];
            ai_triage?: components["schemas"]["AITriageMark"];
            /** @description The release components this Finding was opened for, each carrying the SOURCE package a fix is published under. Present on the rollup so a release-scoped consumer can group by "what do I upgrade" without one read per Finding (EDR-TRUST-01 T10 — the projection is a reusable business view, and the grouping is a GROUP BY, not reasoning). */
            components?: components["schemas"]["Component"][];
            /** @description Knowledge's EXPLOITABILITY band (critical | high+ | high | elevated | informational) — not raw CVSS. `critical` means CVSS>=9 AND KEV-listed; `high+` means CVSS>=9 with a public exploit. Carried here so "which of these are critical?" is one read (DASH-2) rather than one Knowledge call per Faultline. */
            band?: string;
            /** @description Fix versions published for THIS Finding's own components — selected, never the card's cross-package union, which is what led a recommendation to cite another package's version (AI-GROUND-1). Empty means none is attributable to these components. */
            fixes?: components["schemas"]["FixedVersion"][];
            /** @description CVE-intrinsic composite priority (0-100), from Knowledge (C6). */
            base_score?: number;
            /** @description Enterprise blast-radius amplification (1.0-2.0x) from the estate graph (C2); 1.0 when the estate is empty/unreachable. */
            blast_multiplier?: number;
            /** @description base_score x blast_multiplier - how bad this is here, INDEPENDENT of what was decided about it (EDR-GOVERNANCE-01 D14). NOT clamped (D17/GOV-15): a ranking number, not a percentage - range 0-200 (multiplier saturates at 2.0x). A clamp is not order-preserving, and at a saturated estate it flattened every base >= 50 to 100. */
            effective_priority?: number;
            /** @description effective_priority x stance_weight(stance) - the number to SORT a triage queue by (D14). Unclamped like effective_priority (D17); weight <= 1.0 keeps it <= effective. not_affected and accepted_risk weigh 0, mitigated 0.5 (configurable), deferred 0.9, and affected / under_investigation / no-position 1.0. A dispositioned Finding drops out of the queue without losing the intrinsic severity that effective_priority still reports. */
            residual_priority?: number;
            /**
             * @description Trust class of the evidence the current Position rested on, when weaker than 'observed' (EDR-TRUST-01 T12) - e.g. an acceptance leaning on a vendor's Asserted not_affected. Absent means no Position, or one resting on observed evidence. Derived from the accepted proposal, never stored as state.
             * @enum {string}
             */
            reservation?: "asserted" | "inferred";
            /** @description How many CARRIER occurrences are still open (EDR-VERDICT-01 D7) - the number that decides queue membership. Scope-class rows never count. When components exist and this reads 0, every carrier is cleared by a vendor fix and effective_priority / residual_priority read 0 - the Finding has left the ranked queue without any row being deleted. One live carrier keeps FULL urgency however many cleared rows sit beside it: priorities are never discounted proportionally. */
            open_carriers?: number;
        };
        RaiseProposalRequest: {
            stance: string;
            rationale?: string;
            /** @description human | ai (defaults to human). system/policy are internal only. */
            proposer_kind?: string;
            proposer_id?: string;
            evidence?: components["schemas"]["HarnessExecutionEvidence"];
            /** @description With `evidence`: the trust class the intake DERIVED from the execution facts (always `inferred` for harness-execution/v1). Governance refuses a class other than the derived one (D-I-5) — trust is a property of evidence, never an assertion. */
            evidence_trust?: string;
        };
        RaiseProposalResponse: {
            proposal_id?: string;
        };
        /** @description One identifier an issue holds or held, with who stated it and who joined it. */
        SecurityIssueIdentifier: {
            /**
             * Format: int64
             * @description What POST .../identifiers/{identifierId}/split names.
             */
            id: number;
            /** @enum {string} */
            kind: "cve" | "advisory";
            key: string;
            /** @description Who stated the identifier. `case` for the CVE a case was opened on, `person` when the person states it, else the source key (e.g. redhat). */
            source: string;
            /** @description What the source said, e.g. "redhat RHSA-2026:0001 names CVE-2026-0001". */
            statement?: string;
            /** @description The identifier the issue was founded on. Not a join; never split. */
            founding: boolean;
            joined_by: string;
            /** Format: date-time */
            joined_at: string;
            reason?: string;
            in_force: boolean;
            ended_by?: string;
            /** Format: date-time */
            ended_at?: string;
            ended_reason?: string;
        };
        SecurityIssue: {
            id: string;
            created_by: string;
            /** Format: date-time */
            created_at: string;
            identifiers: components["schemas"]["SecurityIssueIdentifier"][];
        };
        SecurityIssueMerge: {
            /**
             * Format: int64
             * @description What POST /psirt/issue-merges/{mergeId}/split names.
             */
            id: number;
            survivor: string;
            absorbed: string;
            by: string;
            /** Format: date-time */
            at: string;
            reason: string;
            in_force: boolean;
            split_by?: string;
            /** Format: date-time */
            split_at?: string;
            split_reason?: string;
        };
        /** @description A join a source states and no person has approved: a record that names a CVE of the issue. `held_by` names the issue that holds the identifier already; joining it is then a merge of the two issues. */
        SecurityIssueProposal: {
            /** @enum {string} */
            kind: "advisory";
            key: string;
            source: string;
            statement: string;
            names_cve: string;
            severity?: string;
            /** Format: date-time */
            published_at?: string;
            held_by?: string;
        };
        PSIRTReferences: {
            /** @description CVE ids, sorted, each once. */
            cves: string[];
            /** @description Advisories by the source that published them and their id, sorted. */
            advisories: components["schemas"]["PSIRTAdvisoryRef"][];
        };
        PSIRTAdvisoryRef: {
            source: string;
            key: string;
        };
        SecurityIssueView: {
            issue: components["schemas"]["SecurityIssue"];
            /** @description The issue this one was merged into, followed to the end; its own id when it was merged into none. */
            root: string;
            /** @description The root and every issue merged into it, the root first. */
            family: components["schemas"]["SecurityIssue"][];
            /** @description Every merge, in force or split, that names an issue of the family. */
            merges: components["schemas"]["SecurityIssueMerge"][];
            cases: components["schemas"]["PSIRTCaseSummary"][];
            /** @description The CVEs in force across the family. */
            cves: string[];
            /** @description The open cases of the family. More than one is a pair a merge left, for a person to consolidate. */
            open_cases: number;
            proposals: components["schemas"]["SecurityIssueProposal"][];
            proposals_read: boolean;
            proposals_error?: string;
        };
        SecurityIssueJoin: {
            /** @enum {string} */
            kind: "cve" | "advisory";
            key: string;
            /** @description Who stated the identifier; `person` when the person states it. */
            source: string;
            statement?: string;
            reason: string;
            /** @description DEVELOPMENT identity; ignored when authenticated. */
            actor_id?: string;
        };
        SecurityIssueSplit: {
            reason: string;
            /** @description DEVELOPMENT identity; ignored when authenticated. */
            actor_id?: string;
        };
        SecurityIssueMergeInput: {
            /** @description The issue that is the same as this one. */
            absorb: string;
            reason: string;
            /** @description DEVELOPMENT identity; ignored when authenticated. */
            actor_id?: string;
        };
        /** @description What the case was opened on: a CVE (`cve`, the key is the CVE id), or a customer report that founded an issue with no CVE (`report`, the key is the report id; step I9 part 2). */
        PSIRTIssue: {
            /** @enum {string} */
            kind: "cve" | "report";
            key: string;
        };
        PSIRTCaseSummary: {
            id: string;
            /** @description The Security Issue the case is about (step I9). `issue` stays the CVE the case was opened on. */
            issue_id?: string;
            issue: components["schemas"]["PSIRTIssue"];
            /** @enum {string} */
            state: "intake" | "investigation" | "assessment" | "remediation_coordination" | "closed";
            /** @description The person who owns the case; empty while nobody has taken it. */
            owner: string;
            /** @enum {string} */
            opened_how: "person" | "rule";
            /** Format: date-time */
            opened_at: string;
            /** @enum {string} */
            closed_reason?: "no_exposure_confirmed" | "all_not_affected" | "remediation_in_tickets" | "duplicate";
            /** Format: date-time */
            closed_at?: string;
            /** Format: date-time */
            updated_at: string;
            /** @description The associated products. */
            workstreams: number;
            workstreams_not_done: number;
            /** @description The exposures in force. */
            exposures: number;
            /** @description The Findings those exposures link. */
            findings: number;
        };
        /** @description What opened the case (EDR-PSIRT-02 D13). A later change to the value a rule read never closes or downgrades the case. */
        PSIRTCaseOpening: {
            /** @enum {string} */
            how: "person" | "rule";
            by: string;
            /** Format: date-time */
            at: string;
            /**
             * @description What the issue was tied to at that moment; `report` for a case opened on a customer report.
             * @enum {string}
             */
            on: "match" | "candidate" | "nothing" | "report";
            note?: string;
            rule?: string;
            /** @enum {string} */
            trigger?: "severity" | "known_exploited";
            value?: string;
            read_from?: string;
        };
        PSIRTCaseClosure: {
            /** @enum {string} */
            reason: "no_exposure_confirmed" | "all_not_affected" | "remediation_in_tickets" | "duplicate";
            evidence: string;
            /** @description The case that stays, for a duplicate. */
            duplicate_of?: string;
            by: string;
            /** Format: date-time */
            at: string;
        };
        /** @description One component of one release in a case. A candidate has no Finding, and that is not a missing row: an exposure without a Finding is not an affected release. Only a Position says a release is affected. */
        PSIRTExposure: {
            /** @description The CVE of the case's issue the exposure came from (step I9); an issue can hold several. */
            cve?: string;
            release_id: string;
            /** @description The component's purl, or `name:<name>` when the SBOM gives none. */
            component_key: string;
            component_name?: string;
            component_purl?: string;
            /**
             * @description How it came in: `match` the engine's own, version-aware match; `identity` the source names the same package; `alias` a name a person confirmed; `name` the names are alike and nothing more. The last three say "may be present". `report`: a customer report named it (step I9 part 2); never an engine match, version `unknown`, no Finding.
             * @enum {string}
             */
            evidence: "match" | "identity" | "alias" | "name" | "report";
            /**
             * @description The engine's word about the version (EDR-PSIRT-02 D5). `cannot_tell`: the engine looked and could not decide. `unknown`: it has not answered. Never a Position.
             * @enum {string}
             */
            version_status: "affected" | "not_affected" | "cannot_tell" | "unknown";
            /** @description The Finding of this CVE on this release, once there is one. It stays once linked. */
            finding_id?: string;
            in_force: boolean;
            /** Format: date-time */
            added_at: string;
            /**
             * Format: date-time
             * @description When the tie stopped being in force. The row is kept.
             */
            ended_at?: string;
            /** @description A report-sourced exposure's own reference in the case (`<report id>.<n>`); empty for the engine's and the candidates'. An outcome names the exposure by it. */
            ref?: string;
            /** @description The report the exposure came from. */
            report_id?: string;
            /**
             * @description How a report-sourced exposure ended (D15, F3); absent while open. `confirmed` is the engine's (it matched the component on the release; the report evidence stays as how it was found). The other three are a person's, with a reason. The exposure as reported is never rewritten.
             * @enum {string}
             */
            outcome?: "confirmed" | "corrected" | "disproved" | "completed";
            outcome_by?: string;
            /** Format: date-time */
            outcome_at?: string;
            outcome_reason?: string;
            /** @description The reference of the report exposure this one corrected or completed. */
            replaces?: string;
            /** @description The reference of the exposure that corrected or completed this one. */
            replaced_by?: string;
            /** @description Who says the component is this one, for a replacement (an SBOM, a scanner report, an inventory, a person). */
            identity_source?: string;
            /** @description The case a consolidation linked this exposure in from (EDR-PSIRT-02 D14); absent when it was raised on this case. */
            linked_from?: string;
        };
        /** @description The work for one associated product. Its states are progress and never a decision, and a workstream confirms nothing about the product. */
        PSIRTWorkstream: {
            product_id: string;
            product_name: string;
            owner: string;
            /** @enum {string} */
            state: "open" | "assessed" | "remediation_linked" | "done";
            /** @description The ticket the remediation lives in. Themis only points at it. */
            ticket: string;
            /** Format: date-time */
            added_at: string;
            exposures: components["schemas"]["PSIRTExposure"][];
        };
        /** @description The case owner's account of a workstream that was not done when the case closed (EDR-PSIRT-02 D14). A closure record, never the workstream's state, and never edited. */
        PSIRTDisposition: {
            product_id: string;
            version: number;
            /**
             * @description The code from the closed set (gate F2). Absent on an account recorded before the codes existed: it is never guessed.
             * @enum {string}
             */
            code?: "work_in_tickets" | "out_of_support" | "exposure_not_confirmed" | "superseded_by_release" | "covered_by_position" | "no_action_required";
            /** @enum {string} */
            state_at_close: "open" | "assessed" | "remediation_linked" | "done";
            reason: string;
            evidence_refs: string[];
            /** @description Who supplied the reason, when it was not the case owner. */
            source?: string;
            recorded_by: string;
            /** Format: date-time */
            recorded_at: string;
            /** Format: date-time */
            superseded_at?: string;
            current: boolean;
        };
        PSIRTCaseEvent: {
            seq: number;
            /** Format: date-time */
            at: string;
            actor: string;
            /** @description opened, owner_set, state_moved, workstream_added, workstream_owner_set, workstream_state_moved, ticket_linked, exposure_added, exposure_ended, exposure_back, finding_linked, closed, reopened or disposition_recorded. */
            kind: string;
            product_id?: string;
            from?: string;
            to?: string;
            note?: string;
        };
        PSIRTCase: {
            id: string;
            /** @description The Security Issue the case is about (step I9). `issue` stays the CVE the case was opened on. */
            issue_id?: string;
            issue: components["schemas"]["PSIRTIssue"];
            /** @enum {string} */
            state: "intake" | "investigation" | "assessment" | "remediation_coordination" | "closed";
            owner: string;
            opening: components["schemas"]["PSIRTCaseOpening"];
            closure?: components["schemas"]["PSIRTCaseClosure"];
            workstreams: components["schemas"]["PSIRTWorkstream"][];
            dispositions: components["schemas"]["PSIRTDisposition"][];
            history: components["schemas"]["PSIRTCaseEvent"][];
            version: number;
            /** @description On a read of one open case: the other open cases about the same issue, the pair a merge left (EDR-PSIRT-02 D14). A person consolidates them; until then both stay open and both say so. */
            open_duplicates?: components["schemas"]["PSIRTCaseRef"][];
        };
        PSIRTCaseRef: {
            id: string;
            issue_id?: string;
            /** @enum {string} */
            state: "intake" | "investigation" | "assessment" | "remediation_coordination" | "closed";
            owner?: string;
        };
        PSIRTCaseConsolidate: {
            /** @description The case that closes into this one. */
            duplicate_case: string;
            reason: string;
            /** @description DEVELOPMENT identity; ignored when authenticated. */
            actor_id?: string;
        };
        /** @description What the read of the sources behind this answer could not do. What could not be read is left as it was and is never read as "nothing there". */
        PSIRTCaseSources: {
            /** @description False when Knowledge's stored ties were not asked or did not answer. */
            candidates_read: boolean;
            candidates_error?: string;
            /** @description Findings of the issue whose release has no product Themis could name, so no workstream could take them. */
            unplaced_findings: string[];
        };
        PSIRTCaseResult: {
            case: components["schemas"]["PSIRTCase"];
            sources: components["schemas"]["PSIRTCaseSources"];
        };
        PSIRTCaseExists: {
            title: string;
            detail: string;
            case_id: string;
            state: string;
        };
        /** @description Everything that stands in the way of the close, at once. */
        PSIRTCaseCloseRefused: {
            title: string;
            detail: string;
            no_owner: boolean;
            undecided_findings: string[];
            /** @description Product ids with a Finding decided `affected` and no ticket linked. */
            products_without_ticket: string[];
            /** @description Product ids whose workstream is not done and has no account in `dispositions`. */
            workstreams_unaccounted: string[];
        };
        PSIRTReportDuplicate: {
            issue_id: string;
            /** @description The issue's case; absent when it has none. */
            case_id?: string;
            case_state?: string;
            /** @description The case's CVE or report, or the earlier report's title. */
            label: string;
            why: ("release" | "product" | "component" | "earlier report")[];
        };
        PSIRTReportInput: {
            title: string;
            /** @description What the reporter said, verbatim. */
            body: string;
            reporter?: string;
            /** Format: date-time */
            received_at?: string;
            product_id?: string;
            release_id?: string;
            component?: string;
            /** @description `new`, or the id of the existing issue the report belongs to. */
            issue: string;
            /** @description Why it belongs to that issue; required for an existing issue. */
            reason?: string;
            /** @description The owner of a new case; may be empty. */
            owner?: string;
            /** @description DEVELOPMENT identity; ignored when authenticated. */
            actor_id?: string;
        };
        PSIRTReport: {
            id: string;
            title: string;
            body: string;
            reporter?: string;
            /** Format: date-time */
            received_at?: string;
            product_id?: string;
            release_id?: string;
            component?: string;
            /** @description What the reporter named that could not be placed, verbatim (D15 rule 2). */
            unplaced: string[];
            issue_id: string;
            /** @enum {string} */
            effect: "new_case" | "attached" | "reopened" | "case_required";
            filed_by: string;
            /** Format: date-time */
            filed_at: string;
        };
        PSIRTReportFiled: {
            report: components["schemas"]["PSIRTReport"];
            case?: components["schemas"]["PSIRTCase"];
        };
        PSIRTCaseRequired: {
            issue_id: string;
            report_id: string;
            title: string;
            raised_by: string;
            /** Format: date-time */
            raised_at: string;
        };
        PSIRTIssueCaseOpen: {
            owner?: string;
            /** @description What prompted the case; a report's title when the issue was founded on one. */
            note?: string;
            /** @description DEVELOPMENT identity; ignored when authenticated. */
            actor_id?: string;
        };
        PSIRTReportOutcome: {
            /** @enum {string} */
            outcome: "corrected" | "disproved" | "completed";
            reason: string;
            release_id?: string;
            component?: string;
            identity_source?: string;
            /** @description DEVELOPMENT identity; ignored when authenticated. */
            actor_id?: string;
        };
        PSIRTCaseOpen: {
            cve: string;
            owner?: string;
            /** @description What prompted the case. Required when the CVE is tied to nothing. */
            note?: string;
            /** @description DEVELOPMENT identity; ignored when authenticated. */
            actor_id?: string;
        };
        PSIRTCaseAct: {
            /** @description DEVELOPMENT identity; ignored when authenticated. */
            actor_id?: string;
        };
        PSIRTCaseOwnerSet: {
            owner: string;
            /** @description DEVELOPMENT identity; ignored when authenticated. */
            actor_id?: string;
        };
        PSIRTCaseMove: {
            /** @enum {string} */
            state: "intake" | "investigation" | "assessment" | "remediation_coordination";
            note?: string;
            /** @description DEVELOPMENT identity; ignored when authenticated. */
            actor_id?: string;
        };
        PSIRTCaseReopen: {
            /** @description The new evidence or the new exposure. */
            reason: string;
            /** @description DEVELOPMENT identity; ignored when authenticated. */
            actor_id?: string;
        };
        PSIRTWorkstreamChange: {
            owner?: string;
            /** @enum {string} */
            state?: "open" | "assessed" | "remediation_linked" | "done";
            ticket?: string;
            note?: string;
            /** @description DEVELOPMENT identity; ignored when authenticated. */
            actor_id?: string;
        };
        PSIRTDispositionInput: {
            /** @description Required inside a close; taken from the path on a correction. */
            product_id?: string;
            /**
             * @description The classification, from the closed set (gate F2, EDR-PSIRT-02 D14). work_in_tickets, superseded_by_release and covered_by_position must cite what they rest on in evidence_refs.
             * @enum {string}
             */
            code: "work_in_tickets" | "out_of_support" | "exposure_not_confirmed" | "superseded_by_release" | "covered_by_position" | "no_action_required";
            reason: string;
            /** @description What it rests on - a ticket, a Finding, a report. */
            evidence_refs?: string[];
            source?: string;
            /** @description DEVELOPMENT identity; ignored when authenticated. Read on a correction only. */
            actor_id?: string;
        };
        PSIRTCaseClose: {
            /** @enum {string} */
            reason: "no_exposure_confirmed" | "all_not_affected" | "remediation_in_tickets" | "duplicate";
            /** @description Why the case can close, in the case owner's words. */
            evidence: string;
            duplicate_of?: string;
            /** @description One account for each workstream that is not done. */
            dispositions?: components["schemas"]["PSIRTDispositionInput"][];
            /** @description DEVELOPMENT identity; ignored when authenticated. */
            actor_id?: string;
        };
        PSIRTCaseRuleVersion: {
            /** @description 0 while nobody has ever set the rule. */
            version: number;
            enabled: boolean;
            /** @description A match whose severity is Critical or High. The owner-set severity is read when a person set one, else the original score. */
            on_severity: boolean;
            /** @description A match of a known exploited CVE, whatever the score. */
            on_known_exploited: boolean;
            set_by?: string;
            /** Format: date-time */
            set_at?: string;
            note?: string;
        };
        PSIRTCaseRule: {
            in_force: components["schemas"]["PSIRTCaseRuleVersion"];
            /** @description The settings, newest first. */
            history: components["schemas"]["PSIRTCaseRuleVersion"][];
        };
        PSIRTCaseRuleSet: {
            enabled: boolean;
            on_severity?: boolean;
            on_known_exploited?: boolean;
            note?: string;
            /** @description DEVELOPMENT identity; ignored when authenticated. */
            actor_id?: string;
        };
        PSIRTCaseSignal: {
            /** Format: int64 */
            id: number;
            cve: string;
            /** @description The Finding of a new match. */
            finding_id?: string;
            /** @enum {string} */
            kind: "match" | "known_exploited" | "severity";
            from?: string;
            to?: string;
            /** Format: date-time */
            noted_at: string;
            settled: boolean;
            /** Format: date-time */
            settled_at?: string;
            /** @enum {string} */
            outcome?: "opened" | "refreshed" | "reopened" | "noted" | "none";
            reason?: string;
            case_id?: string;
        };
        PSIRTTriage: {
            cve: string;
            /** @enum {string} */
            state: "awaiting_triage" | "under_investigation" | "triaged";
            /** @description Absent while nobody has set a state. */
            set_by?: string;
            /** Format: date-time */
            set_at?: string;
            note?: string;
        };
        PSIRTOverview: {
            /** @description One row for each CVE asked, in the order asked. */
            issues: components["schemas"]["PSIRTOverviewIssue"][];
            counters: components["schemas"]["PSIRTOverviewCounters"];
        };
        PSIRTOverviewIssue: {
            cve: string;
            triage: components["schemas"]["PSIRTTriage"];
            case?: components["schemas"]["PSIRTOverviewCase"];
            /** @description The Findings of the CVE, one per release that carries it. Empty means Governance holds no Finding for it, which is "no Finding" and never "not affected". */
            findings: components["schemas"]["PSIRTOverviewFinding"][];
        };
        /** @description The case of the issue. Absent when the issue has none. */
        PSIRTOverviewCase: {
            id: string;
            /** @enum {string} */
            state: "intake" | "investigation" | "assessment" | "remediation_coordination" | "closed";
        };
        PSIRTOverviewFinding: {
            finding_id: string;
            release_id: string;
            /** @description The lifecycle stage of the Finding (identified, under_investigation, position_established, monitoring, resolved, archived). */
            stage: string;
            /** @description The stance of the authorised Position in force (not_affected, accepted_risk, and so on). Absent while the Finding is undecided. */
            position?: string;
        };
        /** @description The case counters of the Overview, each its own measure (EDR-PSIRT-02 D8). Until issue consolidation (step I9) one issue has one case, so the first two agree. */
        PSIRTOverviewCounters: {
            /** @description The case records that are not closed. */
            open_cases: number;
            /** @description The distinct issues that have at least one case that is not closed. */
            issues_with_open_case: number;
            /** @description The cases in the state remediation_coordination. */
            in_remediation_coordination: number;
        };
        PSIRTTriageSet: {
            /** @enum {string} */
            state: "awaiting_triage" | "under_investigation" | "triaged";
            note?: string;
            /** @description DEVELOPMENT identity; ignored when authenticated. */
            actor_id?: string;
        };
        WatchCreate: {
            name: string;
            /** @description Pasted text - CVE and advisory ids separated by whitespace, commas or semicolons. */
            identifiers: string;
            /** @description Who creates it, used only when the node runs without auth (the key wins otherwise). */
            created_by?: string;
            /** @description The D2a flag; recorded, not yet acted on. */
            notify?: boolean;
        };
        WatchIdentifiersAdd: {
            identifiers: string;
        };
        WatchView: {
            id: string;
            name: string;
            created_by: string;
            /** Format: date-time */
            created_at: string;
            identifiers: string[];
            /** @description The CVE set the identifiers resolved to at the last status read. */
            resolved_cves: string[];
            /** Format: date-time */
            resolved_at?: string;
            notify: boolean;
        };
        WatchCreated: {
            watch: components["schemas"]["WatchView"];
            /** @description How many identifiers were new. */
            added: number;
            /** @description Tokens that are neither a CVE nor a known advisory id form. */
            rejected: string[];
        };
        WatchIdentifierView: {
            id: string;
            /** @enum {string} */
            kind: "cve" | "advisory" | "";
            cves: string[];
            resolved: boolean;
        };
        WatchRowView: {
            release_id?: string;
            product_id?: string;
            project_id?: string;
            product_name?: string;
            project_name?: string;
            version?: string;
            cve: string;
            faultline_id?: string;
            finding_id?: string;
            /** @enum {string} */
            state: "not_affected" | "open_no_fix" | "open_fix_available" | "fixed" | "accepted" | "unknown";
            /** @description The standing Position's stance, blank when undecided. */
            stance?: string;
            /** @description The open components' package names. */
            packages: string[];
            /** @description The recorded fix versions that apply to those packages. */
            fixes: string[];
            /**
             * Format: date-time
             * @description When the release's newest evidence was filed - the last proof.
             */
            last_evidence_at?: string;
            last_evidence_kind?: string;
        };
        WatchStatusView: {
            watch: components["schemas"]["WatchView"];
            /** Format: date-time */
            generated_at: string;
            identifiers: components["schemas"]["WatchIdentifierView"][];
            rows: components["schemas"]["WatchRowView"][];
            /** @description Rows per state. */
            counts: {
                [key: string]: number;
            };
            /** @description The D5 sentence - fix available is the vendor's statement; patched is proven only by new evidence. */
            note?: string;
        };
        DecisionRequest: {
            /** @description The DEVELOPMENT decider identity, used only when inbound auth is disabled, where it is recorded with a `dev:` prefix marking it unverified. When the request is authenticated it is IGNORED and the recorded actor is derived from the API key's principal as `key:<key-id>` — a value the server cannot verify must never overwrite one it can (EDR-SECURITY-01 D10). The `dev:` marker is applied to whatever arrives, so sending `key:…` yields `dev:key:…` and cannot forge authenticated provenance. */
            actor_id: string;
            /** @description human (default). Only a human decider is accepted via the API. */
            actor_kind?: string;
            /**
             * Format: date-time
             * @description Optional review-by date for a SUPPRESSING decision (not_affected / accepted_risk). When set, the disposition sweep re-surfaces the Finding once it passes — the time-based counterpart to signal drift (GOV-14b). An accepted risk with no signal movement is not thereby still acceptable: the compensating control may be gone, the component may have moved, the person who accepted it may have left. Absent means NO date was agreed, which is not the same as "never expires" — nothing invents a deadline the decider did not set. Fourteen days before it, governance.review_due_soon.v1 is announced once.
             */
            review_by?: string;
            /** @description The accountable owner of the risk (EDR-REMEDIATION-01 D2) — often not the person accepting it. REQUIRED when a person accepts an accepted_risk proposal (D8 Q3; 400 otherwise). Allowed only on accepted_risk and deferred. */
            owner?: string;
            /**
             * @description How the accepted risk is being handled (D2). Allowed only on accepted_risk and deferred.
             * @enum {string}
             */
            treatment?: "accept" | "transfer" | "avoid" | "mitigate_later";
            /** @description A reference (URL or document id) to the justification (D2). Stored as text, never fetched. Allowed only on accepted_risk and deferred. Changing the owner, treatment or proof later is a new Position version: raise a proposal with the same stance and accept it with the new terms. */
            proof?: string;
            /**
             * @description How wide this decision reaches (EDR-SYNC-01 D1). `release` (default) is this Finding only. `project` / `product` make Governance establish the SAME Position, recorded against the same decider, on every Finding of the same CVE that carries the same component (same purls, or the same packages at other versions) on the releases of the same project / of every project of the same product — within a sweep (minutes), and on Findings that open later. A different component is never synced; a Finding that already has a Position is never overwritten. GET /findings/{id}/scope-targets previews who it reaches.
             * @enum {string}
             */
            scope?: "release" | "project" | "product";
            /** @description Finding ids this decision is copied to, once (EDR-SYNC-01 D9, D11). Each must be another Finding of the same CVE in the same product that carries the same component; one that is not refuses the whole request (400) and nothing is recorded. Governance establishes the SAME Position on each, recorded against the same decider, within a sweep (about a minute). A target that already has a Position gets a new version (the earlier one stays in the history). One-time: later Findings and later changes of this decision do not follow. Not allowed together with scope `project` / `product` (400). GET /findings/{id}/scope-targets?scope=product&all=true lists what can be picked. */
            copy_to?: string[];
        };
        Problem: {
            title?: string;
            detail?: string;
        };
    };
    responses: {
        /** @description Error. */
        Problem: {
            headers: {
                [name: string]: unknown;
            };
            content: {
                "application/json": components["schemas"]["Problem"];
            };
        };
    };
    parameters: {
        SecurityIssueId: string;
        PSIRTCaseId: string;
        PSIRTProductId: string;
        WatchId: string;
        FindingId: string;
        ProposalId: string;
    };
    requestBodies: never;
    headers: never;
    pathItems: never;
}
export type $defs = Record<string, never>;
export interface operations {
    getFindingByKey: {
        parameters: {
            query: {
                release: string;
                faultline: string;
            };
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["FindingView"];
                };
            };
            404: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
        };
    };
    getFinding: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["parameters"]["FindingId"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["FindingView"];
                };
            };
            404: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
        };
    };
    getPosition: {
        parameters: {
            query?: {
                version?: number;
            };
            header?: never;
            path: {
                id: components["parameters"]["FindingId"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["PositionView"];
                };
            };
            404: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
        };
    };
    listWatches: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["WatchView"][];
                };
            };
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    createWatch: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["WatchCreate"];
            };
        };
        responses: {
            /** @description Created. */
            201: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["WatchCreated"];
                };
            };
            400: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    getWatch: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                watchId: components["parameters"]["WatchId"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["WatchView"];
                };
            };
            404: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    deleteWatch: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                watchId: components["parameters"]["WatchId"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Deleted. */
            204: {
                headers: {
                    [name: string]: unknown;
                };
                content?: never;
            };
            403: components["responses"]["Problem"];
            404: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    addWatchIdentifiers: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                watchId: components["parameters"]["WatchId"];
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["WatchIdentifiersAdd"];
            };
        };
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["WatchCreated"];
                };
            };
            400: components["responses"]["Problem"];
            404: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    getWatchStatus: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                watchId: components["parameters"]["WatchId"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["WatchStatusView"];
                };
            };
            404: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    listPSIRTCases: {
        parameters: {
            query?: {
                state?: "intake" | "investigation" | "assessment" | "remediation_coordination" | "closed";
                cve?: string;
            };
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["PSIRTCaseSummary"][];
                };
            };
            400: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    openPSIRTCase: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["PSIRTCaseOpen"];
            };
        };
        responses: {
            /** @description Created. */
            201: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["PSIRTCaseResult"];
                };
            };
            400: components["responses"]["Problem"];
            403: components["responses"]["Problem"];
            /** @description The CVE already has a case. */
            409: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["PSIRTCaseExists"];
                };
            };
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    getPSIRTCase: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                caseId: components["parameters"]["PSIRTCaseId"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["PSIRTCase"];
                };
            };
            404: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    setPSIRTCaseOwner: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                caseId: components["parameters"]["PSIRTCaseId"];
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["PSIRTCaseOwnerSet"];
            };
        };
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["PSIRTCase"];
                };
            };
            400: components["responses"]["Problem"];
            403: components["responses"]["Problem"];
            404: components["responses"]["Problem"];
            409: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    movePSIRTCase: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                caseId: components["parameters"]["PSIRTCaseId"];
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["PSIRTCaseMove"];
            };
        };
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["PSIRTCase"];
                };
            };
            400: components["responses"]["Problem"];
            403: components["responses"]["Problem"];
            404: components["responses"]["Problem"];
            409: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    refreshPSIRTCase: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                caseId: components["parameters"]["PSIRTCaseId"];
            };
            cookie?: never;
        };
        requestBody?: {
            content: {
                "application/json": components["schemas"]["PSIRTCaseAct"];
            };
        };
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["PSIRTCaseResult"];
                };
            };
            400: components["responses"]["Problem"];
            403: components["responses"]["Problem"];
            404: components["responses"]["Problem"];
            409: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    closePSIRTCase: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                caseId: components["parameters"]["PSIRTCaseId"];
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["PSIRTCaseClose"];
            };
        };
        responses: {
            /** @description Closed. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["PSIRTCaseResult"];
                };
            };
            400: components["responses"]["Problem"];
            403: components["responses"]["Problem"];
            404: components["responses"]["Problem"];
            /** @description The closing guard refused, or the case is closed already. */
            409: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["PSIRTCaseCloseRefused"];
                };
            };
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    reopenPSIRTCase: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                caseId: components["parameters"]["PSIRTCaseId"];
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["PSIRTCaseReopen"];
            };
        };
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["PSIRTCaseResult"];
                };
            };
            400: components["responses"]["Problem"];
            403: components["responses"]["Problem"];
            404: components["responses"]["Problem"];
            409: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    consolidatePSIRTCase: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                caseId: components["parameters"]["PSIRTCaseId"];
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["PSIRTCaseConsolidate"];
            };
        };
        responses: {
            /** @description OK, the surviving case. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["PSIRTCase"];
                };
            };
            400: components["responses"]["Problem"];
            403: components["responses"]["Problem"];
            404: components["responses"]["Problem"];
            409: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    changePSIRTWorkstream: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                caseId: components["parameters"]["PSIRTCaseId"];
                productId: components["parameters"]["PSIRTProductId"];
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["PSIRTWorkstreamChange"];
            };
        };
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["PSIRTCase"];
                };
            };
            400: components["responses"]["Problem"];
            403: components["responses"]["Problem"];
            404: components["responses"]["Problem"];
            409: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    correctPSIRTDisposition: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                caseId: components["parameters"]["PSIRTCaseId"];
                productId: components["parameters"]["PSIRTProductId"];
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["PSIRTDispositionInput"];
            };
        };
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["PSIRTCase"];
                };
            };
            400: components["responses"]["Problem"];
            403: components["responses"]["Problem"];
            404: components["responses"]["Problem"];
            409: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    getSecurityIssueByCVE: {
        parameters: {
            query: {
                cve: string;
            };
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["SecurityIssueView"];
                };
            };
            400: components["responses"]["Problem"];
            404: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    getPSIRTReferences: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["PSIRTReferences"];
                };
            };
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    getSecurityIssue: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                issueId: components["parameters"]["SecurityIssueId"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["SecurityIssueView"];
                };
            };
            404: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    joinSecurityIssueIdentifier: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                issueId: components["parameters"]["SecurityIssueId"];
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["SecurityIssueJoin"];
            };
        };
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["SecurityIssueView"];
                };
            };
            400: components["responses"]["Problem"];
            403: components["responses"]["Problem"];
            404: components["responses"]["Problem"];
            409: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    splitSecurityIssueIdentifier: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                issueId: components["parameters"]["SecurityIssueId"];
                identifierId: number;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["SecurityIssueSplit"];
            };
        };
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["SecurityIssueView"];
                };
            };
            400: components["responses"]["Problem"];
            403: components["responses"]["Problem"];
            404: components["responses"]["Problem"];
            409: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    mergeSecurityIssues: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                issueId: components["parameters"]["SecurityIssueId"];
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["SecurityIssueMergeInput"];
            };
        };
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["SecurityIssueView"];
                };
            };
            400: components["responses"]["Problem"];
            403: components["responses"]["Problem"];
            404: components["responses"]["Problem"];
            409: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    splitSecurityIssueMerge: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                mergeId: number;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["SecurityIssueSplit"];
            };
        };
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["SecurityIssueView"];
                };
            };
            400: components["responses"]["Problem"];
            403: components["responses"]["Problem"];
            404: components["responses"]["Problem"];
            409: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    getPSIRTReportDuplicates: {
        parameters: {
            query?: {
                product_id?: string;
                release_id?: string;
                component?: string;
            };
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["PSIRTReportDuplicate"][];
                };
            };
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    filePSIRTReport: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["PSIRTReportInput"];
            };
        };
        responses: {
            /** @description Filed. */
            201: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["PSIRTReportFiled"];
                };
            };
            400: components["responses"]["Problem"];
            403: components["responses"]["Problem"];
            404: components["responses"]["Problem"];
            409: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    getPSIRTReport: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                reportId: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["PSIRTReport"];
                };
            };
            404: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    getPSIRTCaseRequired: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["PSIRTCaseRequired"][];
                };
            };
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    openPSIRTCaseOnIssue: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                issueId: components["parameters"]["SecurityIssueId"];
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["PSIRTIssueCaseOpen"];
            };
        };
        responses: {
            /** @description Opened, or the existing case took the waiting reports. */
            201: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["PSIRTCaseResult"];
                };
            };
            400: components["responses"]["Problem"];
            403: components["responses"]["Problem"];
            404: components["responses"]["Problem"];
            /** @description The issue has a case and no report waits. */
            409: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["PSIRTCaseExists"];
                };
            };
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    recordPSIRTReportOutcome: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                caseId: components["parameters"]["PSIRTCaseId"];
                ref: string;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["PSIRTReportOutcome"];
            };
        };
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["PSIRTCase"];
                };
            };
            400: components["responses"]["Problem"];
            403: components["responses"]["Problem"];
            404: components["responses"]["Problem"];
            409: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    listPSIRTTriage: {
        parameters: {
            query?: {
                cves?: string;
            };
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["PSIRTTriage"][];
                };
            };
            400: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    setPSIRTTriage: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                cve: string;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["PSIRTTriageSet"];
            };
        };
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["PSIRTTriage"];
                };
            };
            400: components["responses"]["Problem"];
            403: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    getPSIRTOverview: {
        parameters: {
            query?: {
                cves?: string;
            };
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["PSIRTOverview"];
                };
            };
            400: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    getPSIRTCaseRule: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["PSIRTCaseRule"];
                };
            };
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    putPSIRTCaseRule: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["PSIRTCaseRuleSet"];
            };
        };
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["PSIRTCaseRule"];
                };
            };
            400: components["responses"]["Problem"];
            403: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    listPSIRTCaseSignals: {
        parameters: {
            query?: {
                cve?: string;
                limit?: number;
            };
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["PSIRTCaseSignal"][];
                };
            };
            400: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    getScopeTargets: {
        parameters: {
            query: {
                scope: "release" | "project" | "product";
                /** @description The pick list of a decision copy (EDR-SYNC-01 D10). With `all=true` (scope must be `product`) the answer lists EVERY other Finding of the same CVE in the same product, decided or not, each with its level (`vulnerability` = a different component, cannot be copied to) and the decision it carries now. */
                all?: boolean;
            };
            header?: never;
            path: {
                id: components["parameters"]["FindingId"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["ScopeTargetsView"];
                };
            };
            400: components["responses"]["Problem"];
            404: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    raiseProposal: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["parameters"]["FindingId"];
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["RaiseProposalRequest"];
            };
        };
        responses: {
            /** @description Created. */
            201: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["RaiseProposalResponse"];
                };
            };
            400: components["responses"]["Problem"];
            404: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
        };
    };
    acceptProposal: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["parameters"]["FindingId"];
                proposalId: components["parameters"]["ProposalId"];
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["DecisionRequest"];
            };
        };
        responses: {
            /** @description Accepted. */
            204: {
                headers: {
                    [name: string]: unknown;
                };
                content?: never;
            };
            400: components["responses"]["Problem"];
            403: components["responses"]["Problem"];
            404: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
        };
    };
    rejectProposal: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["parameters"]["FindingId"];
                proposalId: components["parameters"]["ProposalId"];
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["DecisionRequest"];
            };
        };
        responses: {
            /** @description Rejected. */
            204: {
                headers: {
                    [name: string]: unknown;
                };
                content?: never;
            };
            400: components["responses"]["Problem"];
            403: components["responses"]["Problem"];
            404: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
        };
    };
    resolveFinding: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["parameters"]["FindingId"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Resolved. */
            204: {
                headers: {
                    [name: string]: unknown;
                };
                content?: never;
            };
            409: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
        };
    };
    reopenFinding: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["parameters"]["FindingId"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Reopened. */
            204: {
                headers: {
                    [name: string]: unknown;
                };
                content?: never;
            };
            409: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
        };
    };
    archiveFinding: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["parameters"]["FindingId"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Archived. */
            204: {
                headers: {
                    [name: string]: unknown;
                };
                content?: never;
            };
            409: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
        };
    };
    commissionFinding: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["parameters"]["FindingId"];
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["CommissionRequest"];
            };
        };
        responses: {
            /** @description Created. */
            201: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["CommissionResponse"];
                };
            };
            400: components["responses"]["Problem"];
            404: components["responses"]["Problem"];
            409: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
        };
    };
    withdrawCommission: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["parameters"]["FindingId"];
                commissionId: string;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["WithdrawCommissionRequest"];
            };
        };
        responses: {
            /** @description Withdrawn. */
            204: {
                headers: {
                    [name: string]: unknown;
                };
                content?: never;
            };
            400: components["responses"]["Problem"];
            404: components["responses"]["Problem"];
            409: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
        };
    };
    recommendPosition: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["parameters"]["FindingId"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description An advisory AI proposal was recorded. */
            201: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["RaiseProposalResponse"];
                };
            };
            /** @description No proposal (AI disabled, unavailable, or declined) — a safe outcome. */
            204: {
                headers: {
                    [name: string]: unknown;
                };
                content?: never;
            };
            404: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
        };
    };
    getFindingAssessment: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["parameters"]["FindingId"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["FindingAssessment"];
                };
            };
            404: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
        };
    };
    getFindingSeverity: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["parameters"]["FindingId"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["FindingSeverity"];
                };
            };
            404: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    setFindingSeverity: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["parameters"]["FindingId"];
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["SetSeverityRequest"];
            };
        };
        responses: {
            /** @description Saved. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["SetSeverityResult"];
                };
            };
            400: components["responses"]["Problem"];
            403: components["responses"]["Problem"];
            404: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    removeFindingSeverity: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["parameters"]["FindingId"];
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    actor_id: string;
                };
            };
        };
        responses: {
            /** @description Removed. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["FindingSeverity"];
                };
            };
            400: components["responses"]["Problem"];
            403: components["responses"]["Problem"];
            404: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    keepFindingSeverity: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["parameters"]["FindingId"];
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    actor_id: string;
                };
            };
        };
        responses: {
            /** @description Kept. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["FindingSeverity"];
                };
            };
            400: components["responses"]["Problem"];
            403: components["responses"]["Problem"];
            404: components["responses"]["Problem"];
            409: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    previewFindingSeverity: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["parameters"]["FindingId"];
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    level?: string;
                    vector?: string;
                };
            };
        };
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["SeverityPreview"];
                };
            };
            400: components["responses"]["Problem"];
            404: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    getFindingSeverityTargets: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["parameters"]["FindingId"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["SeverityTargets"];
                };
            };
            404: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    getFindingScore: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: components["parameters"]["FindingId"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["FindingScore"];
                };
            };
            404: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    getReleasePosture: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                releaseId: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["PostureEntry"][];
                };
            };
            500: components["responses"]["Problem"];
        };
    };
    getReleaseUploadOutcome: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                releaseId: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["UploadOutcome"];
                };
            };
            404: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    compareReleases: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                /** @description The baseline release (the one that shipped). */
                releaseId: string;
                /** @description The candidate release (the build that claims to fix things). */
                candidateId: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["ReleaseComparison"];
                };
            };
            422: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
            502: components["responses"]["Problem"];
        };
    };
    getReleaseEvaluatedEvents: {
        parameters: {
            query?: {
                /** @description The sequence cursor; everything later than it is returned. Omitted = from the start. */
                after?: number;
                /** @description Page size; default 100, values above 500 are clamped. */
                limit?: number;
            };
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["ReleaseEvaluatedEventsPage"];
                };
            };
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    getRemediationMetrics: {
        parameters: {
            query?: {
                /** @description Keep only this Product (id or name, case-insensitive). The estate figures always cover everything. */
                product?: string;
                /** @description Keep only Findings on releases carrying this tag in their effective tags (EDR-REMEDIATION-01 D7: tags filter, never weight). Applies to the estate figures too. 503 when the Registry estate cannot be read. */
                tag?: string;
            };
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["RemediationReport"];
                };
            };
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    getSLAPolicy: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["SLAPolicySet"];
                };
            };
            500: components["responses"]["Problem"];
        };
    };
    putSLAPolicy: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["SLAPolicyPut"];
            };
        };
        responses: {
            /** @description Stored. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["SLAPolicyRecord"];
                };
            };
            400: components["responses"]["Problem"];
            403: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
        };
    };
    getAITriage: {
        parameters: {
            query?: {
                /** @description Outcomes recorded at or after this time. Default - the last 24 hours. */
                since?: string;
                /** @description Most outcomes to list, newest first. Default 100, at most 1000. */
                limit?: number;
            };
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["AITriageStatus"];
                };
            };
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    getRebuildPolicy: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["RebuildPolicyRecord"];
                };
            };
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    putRebuildPolicy: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["RebuildPolicyPut"];
            };
        };
        responses: {
            /** @description Stored. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["RebuildPolicyRecord"];
                };
            };
            400: components["responses"]["Problem"];
            403: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    getRebuildPolicyHistory: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["RebuildPolicyRecord"][];
                };
            };
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    listRebuildPolicies: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["RebuildPolicyRecord"][];
                };
            };
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    getProductRebuildPolicy: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                productId: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["RebuildPolicyRecord"];
                };
            };
            404: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    putProductRebuildPolicy: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                productId: string;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["RebuildPolicyPut"];
            };
        };
        responses: {
            /** @description Stored. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["RebuildPolicyRecord"];
                };
            };
            400: components["responses"]["Problem"];
            403: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    deleteProductRebuildPolicy: {
        parameters: {
            query: {
                /** @description The person removing the policy, recorded with the removal. */
                updated_by: string;
            };
            header?: never;
            path: {
                productId: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Removed. The body is the history entry of the removal. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["RebuildPolicyRecord"];
                };
            };
            400: components["responses"]["Problem"];
            403: components["responses"]["Problem"];
            404: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    getProductRebuildPolicyHistory: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                productId: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["RebuildPolicyRecord"][];
                };
            };
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    getReleaseRebuildPolicy: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                releaseId: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["RebuildPolicyRecord"];
                };
            };
            404: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    putReleaseRebuildPolicy: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                releaseId: string;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["RebuildPolicyPut"];
            };
        };
        responses: {
            /** @description Stored. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["RebuildPolicyRecord"];
                };
            };
            400: components["responses"]["Problem"];
            403: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    deleteReleaseRebuildPolicy: {
        parameters: {
            query: {
                /** @description The person removing the policy, recorded with the removal. */
                updated_by: string;
            };
            header?: never;
            path: {
                releaseId: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Removed. The body is the history entry of the removal. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["RebuildPolicyRecord"];
                };
            };
            400: components["responses"]["Problem"];
            403: components["responses"]["Problem"];
            404: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    getReleaseRebuildPolicyHistory: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                releaseId: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["RebuildPolicyRecord"][];
                };
            };
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    getReleaseRebuildPolicyInForce: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                releaseId: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["RebuildPolicyInForce"];
                };
            };
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    getReleaseRebuildEvaluation: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                releaseId: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["RebuildEvaluation"];
                };
            };
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    getReleaseRebuildDecisions: {
        parameters: {
            query?: {
                /** @description How many triggers to return. Default 20, at most 200. */
                limit?: number;
            };
            header?: never;
            path: {
                releaseId: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["RebuildTriggerList"];
                };
            };
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    getReleaseRebuildRecommendation: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                releaseId: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["RebuildRecommendation"];
                };
            };
            404: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    approveRebuildRecommendation: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                decisionId: string;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["RebuildApprovalRequest"];
            };
        };
        responses: {
            /** @description Approved; the request was published. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["RebuildApprovalAnswer"];
                };
            };
            400: components["responses"]["Problem"];
            403: components["responses"]["Problem"];
            404: components["responses"]["Problem"];
            /** @description Not approved, and nothing was started. `result` says why, and `standing_decision_id` names the recommendation that can be approved, when one can. */
            409: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["RebuildApprovalAnswer"];
                };
            };
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    getFaultlineFindings: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                faultlineId: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["PostureEntry"][];
                };
            };
            500: components["responses"]["Problem"];
        };
    };
    getBlastRadius: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                faultlineId: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": string[];
                };
            };
            500: components["responses"]["Problem"];
        };
    };
}
