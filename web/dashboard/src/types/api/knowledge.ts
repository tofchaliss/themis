// Generated from api/knowledge.openapi.yaml by scripts/gen-api.mjs. Do not edit.

export interface paths {
    "/faultlines": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Get a Faultline by canonical CVE. */
        get: operations["getFaultlineByCVE"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/faultlines/by-advisory": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** The cards whose vendor statements carry an advisory id (EDR-INCIDENT-01 D2), in CVE order. The alias is the `advisory` of a `fixed` statement (EDR-VEX-02 D14), so an advisory Themis has not seen on any card is an empty list - a Watch then says "unknown" rather than guessing. 503 when the lookup is not wired. */
        get: operations["getFaultlinesByAdvisory"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/faultlines/recent": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** The newest CARDED Faultlines by card-creation time, newest first (GUI-16). A pure read over the estate's own cards — never a mirror of the world's CVE feed (EDR-KNOWLEDGE-01 D5). `limit` defaults to 50 and is clamped at 200. */
        get: operations["getRecentFaultlines"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/faultlines/published-recently": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** CVEs the world published in the last `days` days (default 7, clamped at 30), fetched LIVE from the per-CVE source and shown, never stored (GUI-16 layer 2; "Gathering Is Not Knowing", EDR-KNOWLEDGE-01 D5). Each row says whether the estate already holds a card; an operator's gather on a row is the one act that creates one. 503 when no source is wired. */
        get: operations["getPublishedRecently"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/psirt/alerts": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** The PSIRT early alert (EDR-PSIRT-01 P2): CVEs the world published in the last `days` days (default 7, clamped at 30) with an original (source) score at or above `min_severity` (critical | high | medium | low; default high), each with the product components it MAY hit. Read from the STORED world index (EDR-PSIRT-02 I1) and the STORED ties to the estate's components (I3): the read walks no source and no inventory and compares no name. Each match states its strength (`rung` 1 to 4, EDR-PSIRT-02 D4): only rung 1 is the engine's own, version-aware match; rungs 2 to 4 say "may be present" and compare no version. `matching` says when the background matching last completed and which releases it could not check — a release not checked is never "nothing found". `fed` says whether this node's ingest worker is on, and `coverage` what each source's worker has stored — a list is never complete beyond its coverage. The read asks no source anything: what NVD left without a score or names is asked of CVE.org by a background queue (EDR-PSIRT-02 I2), and `enrichment` says how many stored records still wait for that answer. No Themis score: the team assesses after the alert and the engine decides. A CVE no source has scored is listed at a floor only when a vendor rated its advisory with a severity word (`vendor_severity`, EDR-PSIRT-02 I7; "important" counts as high, "moderate" as medium): the word is the rating of the whole advisory, so an upper bound for each CVE it names, and a score always wins over it. `named_only` says that no source holds the CVE's own record yet and the row exists because an advisory names the identifier; its `published` is then the advisory's date. `min_severity=unscored` lists the CVEs no source has scored yet (a vendor's word is not a score, so those stay listed there too) and the ones whose record still waits for its second source (`incomplete`). `window` says which date the `days` count: `published` (the default; when the world published the CVE), `updated` (a source changed its record after publishing it) or `associated` (the CVE was first tied to one of the estate's components, whenever it was published). `known_exploited` is stated only for a CVE the estate holds a card for: for any other CVE it is absent, which is "not stated", never "no" (EDR-PSIRT-02 D8). 503 when the alert is not wired; 502 when the index cannot be read. */
        get: operations["getPSIRTAlerts"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/psirt/aliases": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** The alias list (EDR-PSIRT-02 D6): the statements in force about which source name means which of our components, newest first. An alias is about names and about no CVE; it is never an issue correlation (D12). With `history=true` the ended statements are listed too. 503 when no alias list is wired on this node. */
        get: operations["listPSIRTAliases"];
        put?: never;
        /** State an alias (admin only, EDR-PSIRT-02 D6): `confirmed` raises every tie of the pair to rung 3, `rejected` removes the pair from the name rung, `proposed` only records it. A later statement about the same pair ends the one in force; nothing is rewritten or deleted. The actor is the authenticated key, never a field of the body. A reason is required. 400 on an invalid statement, 403 for a key without the admin scope (a product-scoped key included), 503 when no alias list is wired. */
        post: operations["setPSIRTAlias"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/psirt/associations": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** The stored ties in force of ONE CVE (EDR-PSIRT-02 D4), one row per component of a release: the row the alert groups into a match, ungrouped. Read by Governance when a PSIRT case gathers the exposures of its issue (step I5). It reads stored rows only and asks no source. `kind` is the rung by name; only `match` is the engine's own, version-aware match, the other three say "may be present". `version_status` is the engine's word about the version and never a Position. A CVE that is not in the world index, or that is tied to nothing, answers an empty list. 400 when `cve` is missing or not a CVE id; 503 when the alert is not wired; 502 when the ties cannot be read. */
        get: operations["getPSIRTAssociations"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/psirt/records": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** The source records in force that name ONE CVE (EDR-PSIRT-02 step I9): the CVE's own records (CVE.org, NVD) and every vendor advisory that names it, each with that source's own words. Read by Governance to PROPOSE joins into a Security Issue (D12): a record that names a CVE is that source's statement, never a join. Stored rows only, no source asked. A CVE that is not in the world index answers an empty list. 400 when `cve` is missing or not a CVE id; 503 when the alert is not wired; 502 when the records cannot be read. */
        get: operations["getPSIRTRecords"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/psirt/associations/{id}/announce": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Tell one tie's current state again (admin only, EDR-PSIRT-02 D9 operation 1). A state a tie enters is told once, ever: a tie that flaps or comes back from retirement tells nothing twice. This is the one way out, for a tie whose exposure changed in a way the engine cannot see: it records a new entry with who asked and the required reason, and publishes `knowledge.psirt_associated` once more, marked as told again. Never a rule and never a sweep: one tie per call. The actor is the authenticated key. 400 when the reason is missing, 403 for a key without the admin scope, 404 when no tie has the id, 409 when the tie is retired, 503 when it is not wired on this node. */
        post: operations["reannouncePSIRTAssociation"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/psirt/checks": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Check a name match now (admin only, EDR-PSIRT-02 D5): a match on rung 4 says only that two names are alike, so nothing is fetched for it until a person asks. This call records the request on every rung-4 match in force of the CVE and the component identity, fetches the CVE's card from the gather sources if there is none, and lets the engine give the version verdict against the inventory each release is judged from. Fetching is never judging, and the answer is never a Position: "affected" and "cannot tell" are recorded as an occurrence, which opens a Finding over the path every match takes; "not affected" opens nothing and is kept on the match. The actor is the authenticated key, never a field of the body. 400 when the CVE or the component is missing, 403 for a key without the admin scope (a product-scoped key included), 404 when no rung-4 match in force names the pair, 409 when this process does not assess (the verdict fence), 503 when no check is wired on this node. */
        post: operations["checkPSIRTMatch"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/psirt/bulletins": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** The PSIRT bulletin register (EDR-PSIRT-01 revision 3): every live bulletin, newest report date first. A bulletin is what an admin wrote about an issue (an id, a title, links, a note, at most one CVE), so storing it keeps EDR-KNOWLEDGE-01 D5. 503 when no register is wired on this node. */
        get: operations["listBulletins"];
        put?: never;
        /** Add a bulletin (admin only, R2). The report date defaults to today. 400 on invalid input, 403 for a non-admin key, 409 when a live bulletin already has this bulletin ID or CVE. */
        post: operations["createBulletin"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/psirt/bulletins/{id}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        /** Replace a bulletin's fields (admin only). An absent report date keeps the one it had. The change is kept in the bulletin's history. */
        put: operations["updateBulletin"];
        post?: never;
        /** Remove a bulletin from the register (admin only). It is a tombstone: its history stays readable. */
        delete: operations["removeBulletin"];
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/psirt/bulletins/{id}/history": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Every change of one bulletin, oldest first, a removed one included. */
        get: operations["getBulletinHistory"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/faultlines/{id}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Get a Faultline by its identity. */
        get: operations["getFaultlineById"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/faultlines/{id}/releases": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** List the releases affected by a Faultline (rollup projection). */
        get: operations["getFaultlineReleases"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/faultlines/{id}/ratings": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /**
         * Source CVSS ratings of a Faultline's CVE, one row per publication (EDR-SCORING-01 S2).
         * @description Source truth only. Every publication any source carried for this CVE, with its derived status (active, superseded, withdrawn), Themis's own validation of its vector, and its assessment identity under the latest grouping. Nothing here is selected or decided; selection belongs to Governance. 503 when this node records no ratings.
         */
        get: operations["getFaultlineRatings"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/faultlines/gather": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /**
         * On-demand fetch of ONE CVE's facts through the wired per-CVE sources (G-AI-1).
         * @description The explicit, operator-triggered half of "the AI asks, the feeds gather": consults each wired per-CVE source (NVD, and Red Hat's Security Data since EDR-INCIDENT-01 D4 — so today's advisory bounds reach a card now, not after the next sweep) for a CVE the scheduled feeds may not have ingested yet, and folds what they return as ORDINARY source Proposals - same ACLs, same reconciliation precedence, same "Gathering Is Not Knowing" boundary as any feed. Unlike the scheduled sweeps this needs no enable flag: the authenticated POST is the opt-in. A write-scoped key is required (it records Proposals). When the CVE has a card afterwards and that card states no version range, the CVE.org record of the CVE is asked last, as a gap filler (EDR-PSIRT-02 section 16): the affected versions its CNA states are folded as CVE.org's own Proposal, and `cveorg` is then one of the reported sources. It is not asked about a card that states a range.
         */
        post: operations["gatherCVE"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/verdict-fence": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** The judging-generation fence (EDR-PSIRT-02 D9): the generation that is authoritative for this estate, whether a person holds it there (pinned), the generation this binary implements and what it decided at startup, and the newest deliberate changes. A verdict is committed only by a binary whose generation equals the fence. 503 when no fence is wired on this node. */
        get: operations["getVerdictFence"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/verdict-fence/lower": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Roll the estate back to an older judging generation and hold it there (admin only, EDR-PSIRT-02 D9). The fence is set to `to_generation` and pinned: from this commit onward only a binary at exactly that generation commits verdicts, and no starting binary advances the fence. It applies only if the fence is still at `expected_generation` when the row is locked, and it never raises. The change and its audit row are one transaction; a refused change writes nothing. The actor is the authenticated key, never a field of the body. 400 on a request without a reason or a usable generation, 403 for a key without the admin scope, 409 when the fence is not at the expected generation or the change would raise it, 503 when no fence is wired. */
        post: operations["lowerVerdictFence"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/verdict-fence/unpin": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Clear the pin (admin only, EDR-PSIRT-02 D9): the generation stays where it is, and the next START of a binary above it advances the fence. A running node does not re-read the fence, so the node that should assess again is restarted. Audited like the lowering. 400 without a reason, 403 without the admin scope, 409 when the fence is not at the expected generation or is not pinned, 503 when no fence is wired. */
        post: operations["unpinVerdictFence"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/feeds": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Tier-aware feed-health snapshot (signals_stale flag + per-feed status). */
        get: operations["getFeedHealth"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/sanity": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /**
         * The fan-out guard's standing flags (KN-SANITY-1).
         * @description Components whose discovery answered a version Themis cannot parse with at least the configured number of distinct CVEs — the shape of a false-positive class. Measurements with a name on them; nothing here was dropped or decided. Empty with header `X-Themis-Sanity: not-wired` when the guard is not configured.
         */
        get: operations["getSanityFlags"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/releases/{releaseId}/fix-verdicts": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /**
         * For every live occurrence of one release, whether a published fix exists that the install has not picked up (EDR-REBUILD-01 D19, D30).
         * @description Serves the RECORDED occurrence verdict, so a consumer in another context never orders version strings itself. `fix` is `known` when the occurrence is open and below at least one vendor bound for its own package and world, `other_stream` when every such bound is a build of another module stream (a fix exists, a rebuild does not pick it up), `none` when there is nothing to pick up (already cleared, or compared with no bound on record), and `unknown` when Themis could not compare (an ecosystem the fixed-verdict does not cover, or an rpm build that names no EL stream). Unknown is not a known fix. Read-only; a release with no match is an empty list. 503 when the read is not wired.
         */
        get: operations["getReleaseFixVerdicts"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/scanner-reports/{evidenceId}/unresolved": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /**
         * Components a scanner report NAMED but whose identity could not be established.
         * @description EDR-IDENTITY-01 D6. An observation whose purl is absent or unusable is resolved onto the release's own component when exactly one matches by name+version; anything else abstains and is reported here. These observations do NOT reach the Governance posture, so they are neither findings nor bystanders — they are evidence Themis holds and cannot yet identify.
         *
         *     Recomputed on demand from immutable evidence rather than stored: D5 deliberately keeps the observed identifier out of Knowledge's rows, so this reads the report and the release inventory back through the SAME code path the ingest uses. The answer therefore cannot drift from the behaviour it describes.
         */
        get: operations["getUnresolvedComponents"];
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
        PublishedCVE: {
            cve: string;
            /** Format: date-time */
            published: string;
            summary?: string;
            severity?: string;
            cvss_score?: number;
            /** @description Whether the estate already holds a card for this CVE. */
            carded: boolean;
            /**
             * Format: date-time
             * @description When the source last changed its record (NVD lastModified). Absent when the source states none; never the time Themis fetched it (EDR-PSIRT-01 P1).
             */
            modified?: string;
            /** @description The CWE ids the source states for the flaw, normalized ("CWE-787"), sorted by number. NVD placeholders such as NVD-CWE-noinfo are not CWE ids and are left out. */
            cwes?: string[];
            /** @description A short issue-type word from Themis's fixed CWE table (EDR-PSIRT-01 choice 6, table version in issue_type_table), for example "Code execution" or "Denial of service"; "Other" for CWEs the table does not map. Absent when the source states no CWE. A display label only: nothing decides on it. Always show the cwes beside it. */
            issue_type?: string;
            /** @description The version of the CWE-to-issue-type table that produced issue_type. */
            issue_type_table?: string;
            /** @description The application products the source says carry the flaw (NVD CPE application parts). Empty for a record NVD has not analysed yet. The PSIRT alert matches these names against product component names (EDR-PSIRT-01 Q1). */
            affected_products?: string[];
        };
        PSIRTAlerts: {
            alerts: components["schemas"]["PSIRTAlert"][];
            /**
             * @description Which date the days of this answer count (EDR-PSIRT-02 D8).
             * @enum {string}
             */
            window?: "published" | "updated" | "associated";
            /** @description No matching runs on this node, or it has not completed since the node started and its last try failed (Registry or Evidence unreachable). Rows are still listed, with the matches that are stored, but the page must not read "no product hit". */
            estate_unavailable: boolean;
            /** @description Whether the PSIRT ingest worker is switched on for this node (THEMIS_PSIRT_INGEST_ENABLED). False means the list is only what an earlier run stored, possibly nothing: the page must say it is not fed, never "no alerts". */
            fed: boolean;
            /** @description Per source, what the worker has stored and how it is doing. A window that reaches outside a source's covered range is not covered there, which is never "no match". */
            coverage: components["schemas"]["PSIRTSourceCoverage"][];
            enrichment?: components["schemas"]["PSIRTEnrichment"];
            matching?: components["schemas"]["PSIRTMatching"];
            /** @description The version of the CWE-to-issue-type table behind every issue_type. */
            issue_type_table: string;
        };
        /** @description The background matching (EDR-PSIRT-02 I3) that ties the world index to the estate's components and stores each tie. Absent when no matching is wired on this node. */
        PSIRTMatching: {
            /**
             * Format: date-time
             * @description When the last complete pass ended. Absent when none completed since the node started.
             */
            last_success_at?: string;
            /** @description The last pass's error. Absent when the last pass was good. */
            last_error?: string;
            /** @description How many releases the estate had at the last complete pass. */
            releases: number;
            /** @description How many of them the pass could read. */
            checked: number;
            /** @description The releases the pass could not read. Their stored matches stay as they were, and none of them reads as "nothing found" (D4: no match is not proof of absence). */
            not_checked: components["schemas"]["PSIRTReleaseNotChecked"][];
        };
        PSIRTReleaseNotChecked: {
            release_id: string;
            product_id: string;
            product_name: string;
            /** @enum {string} */
            reason: "no_sbom" | "inventory_unreadable";
        };
        /** @description One statement about a pair of names (EDR-PSIRT-02 D6). It is never rewritten: a later statement about the same pair ends it, and both stay. */
        PSIRTAlias: {
            /** Format: int64 */
            id: number;
            /** @description The source's vendor in normal form; empty for a package name with no vendor. */
            source_vendor: string;
            /** @description The source's product or package name in normal form. */
            source_name: string;
            /** @description Our side: the component's package identity ("type/namespace/name", no version) when it has a purl, else "name:" and its normalized name. */
            component_identity: string;
            /** @enum {string} */
            state: "proposed" | "confirmed" | "rejected";
            /** @description Who said it, resolved by the server: "key:" and the key id, or "dev:unauthenticated" on a node with auth off. A statement made through the dashboard adds the signed-in person as the key's statement: "key:<id> operator:<name>" (PSIRT-BULLETIN-ACTOR-1). */
            actor_id: string;
            /** Format: date-time */
            set_at: string;
            reason: string;
            /** Format: date-time */
            ended_at?: string;
            ended_by?: string;
            end_cause?: string;
        };
        PSIRTAliasInput: {
            source_vendor?: string;
            source_name: string;
            /** @description A package identity, a purl (its version is dropped) or "name:<name>". */
            component_identity: string;
            /** @enum {string} */
            state: "proposed" | "confirmed" | "rejected";
            reason: string;
        };
        PSIRTAliasResult: {
            alias: components["schemas"]["PSIRTAlias"];
            /** @description Whether the stored matches already follow the statement. False when the background matching has not completed since the node started: its next pass applies it. */
            matches_updated: boolean;
        };
        PSIRTReannounceInput: {
            /** @description Why the state is told again. Required, kept with the entry. */
            reason: string;
        };
        /** @description The knowledge.psirt_associated event a request to tell a state again published. */
        PSIRTAnnouncement: {
            /** Format: int64 */
            association_id: number;
            release_id: string;
            faultline_id?: string;
            cve: string;
            /** @enum {string} */
            association_state: "match" | "candidate";
            rung: number;
            state_key: string;
            evidence?: string;
            /** @enum {string} */
            version_status: "affected" | "not_affected" | "cannot_tell" | "unknown";
            /** Format: date-time */
            occurred_at: string;
        };
        PSIRTCheckInput: {
            cve: string;
            /** @description The component's version-free identity, as the match states it. */
            component_identity: string;
        };
        /** @description What one check did. The counts are per stored match (one per release that holds the component), and they cover every match of the CVE the engine is asked about, not only the ones just requested. */
        PSIRTCheckResult: {
            /** @description Stored matches of the CVE the engine looked at. */
            matches: number;
            /** @description 1 when the sources were asked for the CVE's card, 0 when it was there. */
            fetched: number;
            affected: number;
            not_affected: number;
            cannot_tell: number;
            /** @description Matches with no answer yet; each says why in the alert (`pending`). */
            waiting: number;
        };
        /** @description The enrichment queue (EDR-PSIRT-02 D3.7). A stored record NVD left without a score or without affected names waits here until the source was asked about its CVE in the background. A waiting record is listed as NVD gave it, and one without a score is not an alert yet, so the list is not complete while `pending` is above zero. */
        PSIRTEnrichment: {
            /** @description The source the queue asks (cveorg). */
            source: string;
            /** @description Stored records that still wait for a first answer. */
            pending: number;
            /** @description Waiting records whose last lookup failed; each is tried again later. */
            failing: number;
            /**
             * Format: date-time
             * @description When a pass of the queue last ended without an error.
             */
            last_success_at?: string;
            /** @description The last pass's error; absent when the last pass was good. */
            last_error?: string;
        };
        PSIRTSourceCoverage: {
            source: string;
            /**
             * @description not_started: no slice stored yet. ok: stored up to date. behind: the last stored slice is older than two poll intervals. failing: the last run failed (last_error).
             * @enum {string}
             */
            status: "not_started" | "ok" | "behind" | "failing";
            /**
             * Format: date-time
             * @description Start of the publish-date range stored to the end of every slice.
             */
            covered_from?: string;
            /**
             * Format: date-time
             * @description End of that range. CVEs published after it are not in the list yet.
             */
            covered_up_to?: string;
            /**
             * Format: date-time
             * @description How far the source's later changes (a score, a rejection) have been stored.
             */
            changes_up_to?: string;
            /** Format: date-time */
            last_success_at?: string;
            last_error?: string;
        };
        PSIRTAlertSource: {
            source: string;
            /** @description The source's own id for its record (for NVD the CVE id; for a vendor its advisory id). */
            source_id: string;
            /** @description The source's own status for the record (published | rejected | withdrawn). */
            status: string;
            /** @description That source's own score; absent when it stated none. Never merged with another's. */
            score?: number;
            severity?: string;
            /** Format: date-time */
            published?: string;
            /** Format: date-time */
            modified?: string;
            /**
             * Format: date-time
             * @description When Themis first read this version of the record. Never the same thing as published.
             */
            first_seen_at?: string;
            /**
             * Format: date-time
             * @description When Themis last read it unchanged.
             */
            last_seen_at?: string;
        };
        PSIRTAlert: {
            cve: string;
            /** Format: date-time */
            published: string;
            /**
             * Format: date-time
             * @description The source's last change; absent when not stated.
             */
            modified?: string;
            summary?: string;
            /** @description The highest source CVSS Base score seen (owner choice A). */
            original_score: number;
            /** @description The CVSS qualitative rating of original_score. */
            original_severity: string;
            /** @description Which stored source stated original_score, the highest of the line (nvd, cveorg). */
            score_source: string;
            /** @description The highest severity word a live source record states WITHOUT a score, as the source wrote it in lower case (a vendor's "critical", "important", "moderate", "low"). It is the rating of the vendor's advisory, so for each CVE the advisory names it is an upper bound, and it is never turned into a score. Absent when no record states one. */
            vendor_severity?: string;
            /** @description The source that stated vendor_severity (for example redhat). */
            vendor_severity_source?: string;
            /** @description True when no source holds this CVE's own record and the row exists because a vendor advisory names the identifier (EDR-PSIRT-02 D2). `published` is then the advisory's date, not the CVE's. Absent when a source holds the CVE's own record. */
            named_only?: boolean;
            /** @description The stored source records that name this CVE, each with its own score (EDR-PSIRT-02 D2). */
            sources: components["schemas"]["PSIRTAlertSource"][];
            /** @description The source that first named this CVE identifier to Themis. */
            first_named_by?: string;
            /**
             * Format: date-time
             * @description When Themis saw that.
             */
            first_named_at?: string;
            cwes?: string[];
            /** @description Short issue-type word from the fixed CWE table; absent when no CWE is stated. */
            issue_type?: string;
            /** @description The normalized affected names the match used (NVD CPE products, CVE.org CNA affected). */
            affected_products?: string[];
            /** @description The product components the CVE may hit. Empty means no name matched, never "not affected". */
            matches: components["schemas"]["PSIRTMatch"][];
            /** @description Whether the estate already holds a card for this CVE (it is already in the engine). */
            carded: boolean;
            /** @description Whether the card's reconciled exploit signals say the CVE is known exploited. Stated only when `carded` is true: Themis gathers exploit signals for carded CVEs only, so for any other CVE the field is absent, which is "not stated", never "no". */
            known_exploited?: boolean;
            /** @description True when the stored record of this CVE still waits for its second source: a score or the affected names may still arrive. Absent when nothing is waited for. */
            incomplete?: boolean;
            bulletin?: components["schemas"]["BulletinRef"];
        };
        BulletinInput: {
            /** @description The team's bulletin number (at most 64 characters). */
            bulletin_id: string;
            /** @description At most 300 characters. */
            title: string;
            /** @description The bulletin's page (an absolute http or https link), or empty. */
            bulletin_url?: string;
            /** @description The TSN or alert page (an absolute http or https link), or empty. */
            alert_url?: string;
            /** @description Free text, at most 4000 characters. */
            note?: string;
            /** @description The one CVE the bulletin is about, or empty for a risk with no CVE. */
            cve?: string;
            /**
             * Format: date
             * @description The day it was reported; absent means today on a create, unchanged on an edit.
             */
            report_date?: string;
        };
        Bulletin: {
            id: string;
            bulletin_id: string;
            title: string;
            bulletin_url: string;
            alert_url: string;
            note: string;
            cve: string;
            /** Format: date */
            report_date: string;
            /** @description Derived (R6), never typed. Vulnerability when a CVE is given, Risk when not. */
            type: string;
            /** Format: date-time */
            created_at: string;
            created_by: string;
            /** Format: date-time */
            updated_at: string;
            updated_by: string;
        };
        BulletinChange: {
            /** Format: date-time */
            at: string;
            /** @description "key:" and the key id that made the change, or "unauthenticated" on a node with auth off. A change made through the dashboard adds the signed-in person as the key's statement: "key:<id> operator:<name>" (PSIRT-BULLETIN-ACTOR-1). */
            actor: string;
            /** @description created | updated | removed. */
            action: string;
            before?: components["schemas"]["Bulletin"];
            after?: components["schemas"]["Bulletin"];
        };
        BulletinRef: {
            id: string;
            bulletin_id: string;
            title: string;
            bulletin_url: string;
        };
        PSIRTRecords: {
            cve: string;
            records: components["schemas"]["PSIRTRecord"][];
        };
        /** @description One source record in force that names the CVE, in that source's own words. */
        PSIRTRecord: {
            /** @description The source key, e.g. cveorg, nvd, redhat. */
            source: string;
            /** @description The source's own id for the record. For the CVE's own record, the CVE id; for an advisory, its id. */
            source_id: string;
            /** @description True when the record is the CVE's own record (its id is the CVE), false for a record that names the CVE among others, such as a vendor advisory. */
            own: boolean;
            status: string;
            /**
             * Format: double
             * @description That source's own score; absent when it states none.
             */
            score?: number;
            /** @description That source's own severity word; absent when it states none. */
            severity?: string;
            /** Format: date-time */
            published_at?: string;
            /** Format: date-time */
            modified_at?: string;
        };
        PSIRTAssociations: {
            cve: string;
            ties: components["schemas"]["PSIRTTie"][];
        };
        /** @description One stored tie of a CVE to one component of one release. */
        PSIRTTie: {
            /**
             * Format: int64
             * @description The tie's own id, stable for its whole life (EDR-PSIRT-02 D9). What POST /psirt/associations/{id}/announce names.
             */
            association_id?: number;
            release_id: string;
            product_id: string;
            product_name: string;
            /** @description The component's key within the release - its purl, or `name:<name>` when the SBOM gives none. */
            component_key: string;
            component_name?: string;
            component_purl?: string;
            /** @description The component's version-free identity. */
            component_identity?: string;
            rung: number;
            /** @enum {string} */
            kind: "match" | "identity" | "alias" | "name";
            /** @enum {string} */
            version_status: "affected" | "not_affected" | "cannot_tell" | "unknown";
            /** @enum {string} */
            reason_code?: "vendor_fix_present" | "out_of_range" | "below_vendor_fix" | "in_range" | "source_matched" | "version_unreadable" | "no_range" | "no_range_for_world";
            /**
             * @description Why the engine has not answered yet; absent when it has, and on rung 1.
             * @enum {string}
             */
            pending?: "card" | "card_not_found" | "card_failed" | "inventory" | "identity" | "person";
            /** Format: date-time */
            first_associated_at: string;
        };
        /** @description One product component a CVE is tied to, and how strongly (EDR-PSIRT-02 D4). The same component in several releases of a product is one match, with the releases beside it. */
        PSIRTMatch: {
            product_id: string;
            product_name: string;
            component: string;
            /** @description What tied the CVE to the component: "themis" when the Themis engine already filed it against a release of the product (exact, version-aware); a package identity ("type/namespace/name") on rung 2; otherwise the source name that matched ("vendor:product" for an alias or for a match on a path's last segment). */
            matched_on: string;
            /** @description The strength of the tie: 1 the engine's own match, 2 the source states the same package identity, 3 a person confirmed the name, 4 the names are alike and nothing more. Rungs 2 to 4 say "may be present", never "affected". */
            rung: number;
            /**
             * @description The rung by name.
             * @enum {string}
             */
            kind: "match" | "identity" | "alias" | "name";
            /** @description The component's version-free identity, our side of an alias statement. */
            component_identity?: string;
            /** @description The source's vendor of the name that matched (rungs 3 and 4), the source side of an alias statement. */
            source_vendor?: string;
            /** @description The source's product or package name that matched (rungs 3 and 4). */
            source_name?: string;
            /** @description The releases of the product that hold the tie. */
            release_ids: string[];
            /**
             * Format: date-time
             * @description When Themis first stored the tie; never the CVE's publish date.
             */
            first_associated_at?: string;
            /**
             * @description The engine's word about the version these releases hold (EDR-PSIRT-02 D5): `affected`, `not_affected`, `cannot_tell` (the engine looked and could not decide; never counted as affected), or `unknown` while the engine has not answered. It is read from `reason_code` and is never a Position. On rung 1 it is the verdict of the engine's own match. Releases of one component with different answers are different matches.
             * @enum {string}
             */
            version_status?: "affected" | "not_affected" | "cannot_tell" | "unknown";
            /**
             * @description The closed reason code of that verdict (O8); absent while there is none.
             * @enum {string}
             */
            reason_code?: "vendor_fix_present" | "out_of_range" | "below_vendor_fix" | "in_range" | "source_matched" | "version_unreadable" | "no_range" | "no_range_for_world";
            /**
             * @description Why the engine has not answered yet: `card` the CVE's card is not fetched yet, `card_not_found` no source has a usable record yet (asked again later), `card_failed` a source could not be asked (asked again later), `inventory` Knowledge does not hold an inventory of the release with this component yet, `identity` the SBOM gives the component no purl to file it under, `person` a name-only match nobody asked to check. Absent when there is an answer, and on rung 1.
             * @enum {string}
             */
            pending?: "card" | "card_not_found" | "card_failed" | "inventory" | "identity" | "person";
            /**
             * Format: date-time
             * @description When the engine last answered for one of the releases (rungs 2 to 4).
             */
            checked_at?: string;
            /** @description A person asked to check this name match. */
            check_requested?: boolean;
        };
        RecentFaultline: {
            /**
             * Format: date-time
             * @description When the card was created — the moment the CVE entered the estate's knowledge.
             */
            created_at: string;
            card: components["schemas"]["FaultlineView"];
        };
        FaultlineView: {
            id?: string;
            cve?: string;
            stage?: string;
            view?: components["schemas"]["EnterpriseView"];
            proposals?: components["schemas"]["ProposalProvenance"][];
        };
        EnterpriseView: {
            severity?: string;
            /** @description The winning source's short account of WHAT this vulnerability is (e.g. NVD's English description or OSV's summary), chosen by the same precedence rule as the headline severity but in an independent race. Bounded at ingestion. Descriptive only — no verdict consumes it, and it carries no trust class for exactly that reason. */
            summary?: string;
            /** @description Which source won the summary (explainability, mirrors severity_source). */
            summary_source?: string;
            cvss_score?: number;
            cvss_vector?: string;
            severity_source?: string;
            affected_ranges?: string[];
            /** @description The same ranges WITH the ecosystem and package each was published for (KN-RANGE-ECO-1). A consumer judging ONE component selects the statements of its ecosystem (and package, when named); a statement with no ecosystem applies to all; a card with no statements is judged on `affected_ranges` as before. */
            affected_range_statements?: components["schemas"]["RangeStatement"][];
            /** @description Flat union of every fix version on the card, across ALL affected packages. Use it for "is a fix published?" and NEVER to decide about one component — a version here may belong to a different package entirely. Use `fixes` for that. */
            fixed_versions?: string[];
            /** @description Fix versions ATTRIBUTED to the package each applies to. One CVE routinely affects many packages (a RHEL module advisory can name hundreds), and only this form can answer "what fixes MY component?". `package` is absent when the source did not say — NVD's CPE data and scanner reports state a fix without naming the package — and an unattributed fix must never satisfy a per-component verdict. */
            fixes?: components["schemas"]["FixedVersion"][];
            epss?: number;
            kev?: boolean;
            /**
             * Format: date
             * @description When CISA listed the CVE in its Known Exploited Vulnerabilities catalogue (EDR-REMEDIATION-01 D5). Absent when not stated.
             */
            kev_added?: string;
            /**
             * Format: date
             * @description CISA's remediation due date for the CVE. Absent when not stated. Governance's SLA takes the earlier of this and its own deadline.
             */
            kev_due?: string;
            /** @description CISA marks the CVE as known to be used in ransomware campaigns. */
            kev_ransomware?: boolean;
            exploit_public?: boolean;
            /** @description Deterministic exploitability level (critical | high+ | high | elevated | informational). */
            priority?: string;
            /** @description CVE-intrinsic composite priority score, 0-100 (severity baseline + EPSS + KEV; excludes release-scoped blast). */
            score?: number;
            /**
             * @description Trust class of the sources that contributed the affected ranges / fixed versions (EDR-TRUST-01 T2/T3). Absent when no range evidence contributed. Per field-group, not per card - a vendor statement elsewhere must not downgrade public ranges.
             * @enum {string}
             */
            range_trust?: "observed" | "asserted" | "inferred";
            /** @description The products the flaw-describing sources say CARRY the flaw (EDR-CORRELATION-01 D4) — the union across sources, normalized. This is the OTHER SIDE of a correlation: a component matched against these is a `carrier`, one that matched none is `scope` (it was in the rebuild set). Carried on the read API so a consuming context can NAME the carrier when no component matched it, instead of leaving a reviewer to infer the fact from a claim class (EDR-ATTRIBUTION-01 D10). Empty means no source named a carrier at all, which is a materially different gap from "carrier named, none matched". */
            carrier_products?: string[];
            /** @description Vendor VEX applicability statements held on the card (carried, not applied — Governance decides whether to honor a not_affected for a release). */
            applicabilities?: components["schemas"]["Applicability"][];
        };
        SourceRatings: {
            cve: string;
            observations: components["schemas"]["SourceObservation"][];
            ratings: components["schemas"]["SourceRating"][];
        };
        /** @description A source's own timestamp kept as received, its UTC reading, and how it was read. */
        SourceTime: {
            original?: string;
            /** Format: date-time */
            instant?: string;
            /** @enum {string} */
            interpretation?: "zone_stated" | "zone_assumed_utc" | "unparseable";
        };
        SourceObservation: {
            id: string;
            source: string;
            feed: string;
            document_ref: string;
            revision?: string;
            /** @description The canonical content fingerprint; identifies the revision when the source states none. */
            fingerprint?: string;
            updated_at?: components["schemas"]["SourceTime"];
            complete: boolean;
            applicability?: string[];
            severity_word?: string;
            /** Format: date-time */
            first_observed_at: string;
        };
        SourceRating: {
            id: string;
            observation_id: string;
            source: string;
            feed: string;
            assessor: string;
            /** @description The assessor under the linking policy's alias table (one key per organisation, e.g. nvd@nist.gov and NVD both read nvd). Consumers compare assessors by this key. */
            assessor_key?: string;
            publisher?: string;
            nvd_type?: string;
            cvss_version: string;
            vector: string;
            stated_score?: number;
            severity_word?: string;
            asserted_context?: string;
            inherited_context?: string;
            effective_context?: string;
            /** Format: date-time */
            recorded_at: string;
            /** @enum {string} */
            status: "active" | "superseded" | "withdrawn";
            status_event?: components["schemas"]["SourceRatingEvent"];
            validation?: components["schemas"]["RatingValidation"];
            identity?: components["schemas"]["AssessmentIdentity"];
        };
        SourceRatingEvent: {
            /** @enum {string} */
            kind: "superseded" | "withdrawn";
            caused_by: string;
            replaced_by?: string;
            source_time?: components["schemas"]["SourceTime"];
            /** Format: date-time */
            learned_at: string;
        };
        RatingValidation: {
            calculator_version: string;
            spec_version?: string;
            /** @enum {string} */
            result: "valid" | "invalid_vector" | "unsupported_cvss_version";
            reason?: string;
            base_score?: number;
            temporal_score?: number;
            /** @enum {string} */
            stated_comparison?: "equal" | "differs" | "not_stated";
            /** Format: date-time */
            validated_at?: string;
        };
        AssessmentIdentity: {
            key: string;
            linked?: boolean;
            ambiguous_link?: boolean;
        };
        FixedVersion: {
            package?: string;
            version?: string;
            /** @description Canonical ecosystem the fix was published for (rpm, apk, npm, ...). Absent when the source did not say; a consumer must treat an absent ecosystem as matching any component (only positive evidence of mismatch excludes). */
            ecosystem?: string;
            /** @description The rpm vendor that built this fix (redhat, rocky, almalinux), when the source said. Absent when not stated or when the fix is not an rpm build. A module build of one vendor is not comparable with another vendor's (EDR-VERDICT-01 D12); shown so a reader can tell whose build a bound is. */
            vendor?: string;
            /** @description The advisory that shipped this build, when the source that stated the bound is itself an advisory (EDR-VEX-02 D25): `RLSA-…`, `ALSA-…`, `RHSA-…`. Several ids are joined by ",", sorted — a plain build republished by a rebuild has one per vendor. Absent when no source named one. Shown only; decides nothing. */
            advisory?: string;
        };
        FixVerdict: {
            faultline_id: string;
            cve: string;
            purl: string;
            /** @description The component version the occurrence was judged with. */
            version: string;
            ecosystem: string;
            /** @description The recorded occurrence verdict (`open` or `cleared_vendor_fix`). */
            state: string;
            /**
             * @description `other_stream` - the occurrence is below vendor bounds, and every one of them is a build of another module stream, which a plain update or rebuild never reaches.
             * @enum {string}
             */
            fix: "known" | "other_stream" | "none" | "unknown";
            /** @description The vendor fix bounds the open occurrence is below; empty unless `fix` is `known`. */
            behind: string[];
        };
        SanityFlag: {
            release_id: string;
            purl: string;
            version?: string;
            ecosystem?: string;
            /** @description Distinct CVEs the feed returned for this component in one discovery. */
            cves: number;
            reason: string;
            /** Format: date-time */
            flagged_at: string;
        };
        RangeStatement: {
            /** @description Canonical ecosystem key (rpm, apk, deb, go, pypi, npm, ...); absent when the source did not say. */
            ecosystem?: string;
            /** @description The package the range was published for; absent when the source did not say. */
            package?: string;
            range: string;
        };
        Applicability: {
            package?: string;
            /**
             * @description The VENDOR'S assertion, from the closed set (EDR-VEX-02 D13): the OpenVEX four plus Red Hat's `will_not_fix`, `fix_deferred` and `out_of_support`. Never carries Themis's determination.
             * @enum {string}
             */
            status?: "not_affected" | "affected" | "fixed" | "under_investigation" | "will_not_fix" | "fix_deferred" | "out_of_support";
            justification?: string;
            /** @description On a `fixed` statement, the advisory that shipped the fix (D14). Absent otherwise. */
            advisory?: string;
            /** @description On a `fixed` statement, the build the advisory shipped (a NEVRA or a module stream id). Absent otherwise. */
            fixed_version?: string;
            /** @description The product FAMILY the vendor said this statement covers, classified from the source document's structured CPE (EDR-VEX-02 D5) — e.g. `enterprise-linux` for Red Hat Enterprise Linux and its 1:1 rebuilds. Part of the vendor's statement, NOT a conclusion about it. Empty means the vendor supplied no readable scope, which a consumer MUST read as applicability `unknown` (epistemic uncertainty), never as a product mismatch. */
            scope_family?: string;
            /** @description The major version of that family, e.g. `8`. Empty carries the same meaning as an empty `scope_family`. */
            scope_major?: string;
        };
        ProposalProvenance: {
            source?: string;
            kind?: string;
            /** Format: date-time */
            observed_at?: string;
        };
        FeedHealthReport: {
            /** @description True when any Tier-1 (critical) feed is stale — the platform's signals are unreliable. */
            signals_stale?: boolean;
            feeds?: components["schemas"]["FeedHealthEntry"][];
            /** @description Sources of Tier-2 feeds currently failing (degraded, non-blocking). */
            degraded_feeds?: string[];
        };
        FeedHealthEntry: {
            source?: string;
            tier?: number;
            /** @description healthy | stale | degraded | informational. */
            status?: string;
            consecutive_failures?: number;
            /** Format: date-time */
            last_success_at?: string | null;
        };
        /** @description The fence row and what this process made of it. A node that started before any process seeded the fence answers with `seeded` false and no generation. */
        VerdictFence: {
            /** @description False while no process has started on this database. */
            seeded: boolean;
            /** @description The generation that is authoritative for the estate. */
            generation?: number;
            /** @description True when a person set the generation deliberately. The estate is then held at it: nothing advances, and only a binary at exactly that generation assesses. */
            pinned?: boolean;
            /**
             * Format: date-time
             * @description When the generation last moved.
             */
            advanced_at?: string;
            pinned_by?: string;
            /** Format: date-time */
            pinned_at?: string;
            pinned_reason?: string;
            /** @description The generation this binary implements. */
            implemented_generation: number;
            /**
             * @description What this process decided when it started. `advance` means it moved the fence to its own generation and assesses; `refuse` means it serves reads and judges nothing.
             * @enum {string}
             */
            startup?: "assess" | "advance" | "refuse";
            /** @description Whether this process runs its assessment workers. */
            assesses: boolean;
            /** @description The newest deliberate changes, newest first. */
            audit: components["schemas"]["VerdictFenceAudit"][];
        };
        VerdictFenceAudit: {
            /** Format: int64 */
            id: number;
            /** @enum {string} */
            action: "lowered" | "unpinned";
            from_generation: number;
            to_generation: number;
            /** @description Whether the fence was pinned after the change. */
            pinned: boolean;
            actor_id: string;
            reason: string;
            /** Format: date-time */
            at: string;
        };
        VerdictFenceLowerInput: {
            /** @description The generation the operator saw. The change applies only if it still stands. */
            expected_generation: number;
            /** @description The generation to hold the estate at. Never above the current one. */
            to_generation: number;
            reason: string;
        };
        VerdictFenceUnpinInput: {
            expected_generation: number;
            reason: string;
        };
        Problem: {
            title?: string;
            detail?: string;
        };
        UnresolvedComponentsReport: {
            evidence_id: string;
            release_id: string;
            /** @description Observations that reached an identity — either their own or an unambiguous twin's. */
            resolved: number;
            /** @description Observations retained and counted, with no identity established. */
            unresolved: number;
            components: components["schemas"]["UnresolvedComponent"][];
        };
        UnresolvedComponent: {
            name: string;
            version: string;
            ecosystem?: string;
            /** @description Which scanner engine observed it (`scanner/<name>`). */
            origin?: string;
            /** @description The identifier the report offered, verbatim and unmodified — empty when it offered none. Never synthesized: EDR-IDENTITY-01 D3 forbids manufacturing a purl, because a purl TYPE is an ecosystem claim. */
            observed_purl?: string;
            /**
             * @description `no_candidate` — nothing on the release matches this name+version (the common case is a scanner-only release, which has no SBOM and therefore never a twin). `ambiguous` — several distinct identities match, which is exactly where a guess would be wrong, so no tie-break is invented.
             * @enum {string}
             */
            reason: "no_candidate" | "ambiguous";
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
    parameters: never;
    requestBodies: never;
    headers: never;
    pathItems: never;
}
export type $defs = Record<string, never>;
export interface operations {
    getFaultlineByCVE: {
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
                    "application/json": components["schemas"]["FaultlineView"];
                };
            };
            400: components["responses"]["Problem"];
            404: components["responses"]["Problem"];
        };
    };
    getFaultlinesByAdvisory: {
        parameters: {
            query: {
                id: string;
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
                    "application/json": components["schemas"]["FaultlineView"][];
                };
            };
            400: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    getRecentFaultlines: {
        parameters: {
            query?: {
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
                    "application/json": components["schemas"]["RecentFaultline"][];
                };
            };
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    getPublishedRecently: {
        parameters: {
            query?: {
                days?: number;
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
                    "application/json": components["schemas"]["PublishedCVE"][];
                };
            };
            502: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    getPSIRTAlerts: {
        parameters: {
            query?: {
                days?: number;
                /** @description critical, high (the default), medium, low or unscored. */
                min_severity?: string;
                /** @description published (the default), updated or associated. */
                window?: string;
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
                    "application/json": components["schemas"]["PSIRTAlerts"];
                };
            };
            502: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    listPSIRTAliases: {
        parameters: {
            query?: {
                history?: boolean;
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
                    "application/json": components["schemas"]["PSIRTAlias"][];
                };
            };
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    setPSIRTAlias: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["PSIRTAliasInput"];
            };
        };
        responses: {
            /** @description Recorded. */
            201: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["PSIRTAliasResult"];
                };
            };
            400: components["responses"]["Problem"];
            403: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    getPSIRTAssociations: {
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
                    "application/json": components["schemas"]["PSIRTAssociations"];
                };
            };
            400: components["responses"]["Problem"];
            502: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    getPSIRTRecords: {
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
                    "application/json": components["schemas"]["PSIRTRecords"];
                };
            };
            400: components["responses"]["Problem"];
            502: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    reannouncePSIRTAssociation: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: number;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["PSIRTReannounceInput"];
            };
        };
        responses: {
            /** @description Told again. The event that was published. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["PSIRTAnnouncement"];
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
    checkPSIRTMatch: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["PSIRTCheckInput"];
            };
        };
        responses: {
            /** @description Checked. The counts say what the engine answered and what still waits. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["PSIRTCheckResult"];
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
    listBulletins: {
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
                    "application/json": components["schemas"]["Bulletin"][];
                };
            };
            503: components["responses"]["Problem"];
        };
    };
    createBulletin: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["BulletinInput"];
            };
        };
        responses: {
            /** @description Created. */
            201: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["Bulletin"];
                };
            };
            400: components["responses"]["Problem"];
            403: components["responses"]["Problem"];
            409: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    updateBulletin: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["BulletinInput"];
            };
        };
        responses: {
            /** @description OK. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["Bulletin"];
                };
            };
            400: components["responses"]["Problem"];
            403: components["responses"]["Problem"];
            404: components["responses"]["Problem"];
            409: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    removeBulletin: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Removed. */
            204: {
                headers: {
                    [name: string]: unknown;
                };
                content?: never;
            };
            403: components["responses"]["Problem"];
            404: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    getBulletinHistory: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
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
                    "application/json": components["schemas"]["BulletinChange"][];
                };
            };
            503: components["responses"]["Problem"];
        };
    };
    getFaultlineById: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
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
                    "application/json": components["schemas"]["FaultlineView"];
                };
            };
            404: components["responses"]["Problem"];
        };
    };
    getFaultlineReleases: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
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
        };
    };
    getFaultlineRatings: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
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
                    "application/json": components["schemas"]["SourceRatings"];
                };
            };
            404: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    gatherCVE: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    /** @description The CVE id to gather (e.g. CVE-2026-12345). */
                    cve: string;
                };
            };
        };
        responses: {
            /** @description The gather ran; each wired source reports found / recorded / withdrawn / error independently. found=false everywhere is an honest answer (the world has nothing yet), not a failure. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": {
                        cve: string;
                        /** @description The card the facts folded into, when one exists after the gather. */
                        faultline_id?: string;
                        sources: {
                            source: string;
                            found?: boolean;
                            /** @description a NEW Proposal folded; a restatement reads false */
                            recorded?: boolean;
                            withdrawn?: boolean;
                            /** @description per-source failure - reported, never fatal to the gather */
                            error?: string;
                        }[];
                    };
                };
            };
            400: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
            /** @description No per-CVE source is wired on this node. */
            503: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["Problem"];
                };
            };
        };
    };
    getVerdictFence: {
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
                    "application/json": components["schemas"]["VerdictFence"];
                };
            };
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    lowerVerdictFence: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["VerdictFenceLowerInput"];
            };
        };
        responses: {
            /** @description Lowered and pinned. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["VerdictFence"];
                };
            };
            400: components["responses"]["Problem"];
            403: components["responses"]["Problem"];
            409: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    unpinVerdictFence: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["VerdictFenceUnpinInput"];
            };
        };
        responses: {
            /** @description Unpinned. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["VerdictFence"];
                };
            };
            400: components["responses"]["Problem"];
            403: components["responses"]["Problem"];
            409: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    getFeedHealth: {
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
                    "application/json": components["schemas"]["FeedHealthReport"];
                };
            };
        };
    };
    getSanityFlags: {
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
                    "application/json": components["schemas"]["SanityFlag"][];
                };
            };
        };
    };
    getReleaseFixVerdicts: {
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
                    "application/json": components["schemas"]["FixVerdict"][];
                };
            };
            400: components["responses"]["Problem"];
            500: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    getUnresolvedComponents: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                /** @description The scanner-report evidence id returned by the upload. */
                evidenceId: string;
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
                    "application/json": components["schemas"]["UnresolvedComponentsReport"];
                };
            };
            /** @description No such evidence document. */
            404: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["Problem"];
                };
            };
            /** @description The document is not a scanner report, so it has no observations to resolve. */
            409: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["Problem"];
                };
            };
            500: components["responses"]["Problem"];
        };
    };
}
