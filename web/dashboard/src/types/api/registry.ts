// Generated from api/registry.openapi.yaml by scripts/gen-api.mjs. Do not edit.

export interface paths {
    "/products": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /**
         * List products, optionally filtered by exact name.
         * @description The entry point for a human or a GUI (DASH-1). Without this, a release's posture is unreachable unless the caller already holds the UUID that `POST /releases` printed — which is exactly the coupling a read API exists to remove.
         */
        get: operations["listProducts"];
        put?: never;
        /**
         * Register a product; returns a stable Product ID.
         * @description Find-or-create (EDR-INTAKE-01 B4): uniqueness is enforced by the database on `lower(name)`, so registering a name that already exists returns the EXISTING id with `200` rather than failing or forking a second Product. Two concurrent callers get one row. The stored casing is the first caller's.
         */
        post: operations["registerProduct"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/products/{id}/projects": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** List the projects under a product. */
        get: operations["listProjectsOfProduct"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/projects/{id}/releases": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** List the releases under a project. */
        get: operations["listReleasesOfProject"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/projects": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /**
         * Register a project under a product; returns a stable Project ID.
         * @description Find-or-create (EDR-INTAKE-01 B4): unique on `(product_id, lower(name))`, so the same project name already registered under this product returns the EXISTING id with `200`. The same name under a DIFFERENT product is a different Project.
         */
        post: operations["registerProject"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/releases": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** List the releases of a project. */
        get: operations["listReleases"];
        put?: never;
        /**
         * Register a release under a project; returns a stable Release ID.
         * @description Find-or-create (EDR-INTAKE-01 B4): unique on `(project_id, version)`, so re-registering a version returns the EXISTING id with `200` — two bots building one version at the same moment get one Release. Version matching is EXACT, never case-folded: a version is a machine build string whose case Themis does not own, so `r1917.256` and `R1917.256` are two Releases.
         */
        post: operations["registerRelease"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/releases/{id}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Get a release by ID. */
        get: operations["getRelease"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/projects/{id}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Get a project by ID (the upward hop of the name chain — release -> project -> product). */
        get: operations["getProject"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        /**
         * Rename a project. Admin key only.
         * @description Changes the project's NAME and nothing else (EDR-KERNEL-01 D5). Every other context refers to a project by its id and reads the name live from Registry, so findings, decisions, watches and tickets keep pointing at the same project. The name stays unique per product, case folded: a name another project of the same product already carries is `409`, and nothing changes. A change of case only (`alpha` → `Alpha`) is allowed. A CI job that finds-or-creates the project by name must be changed to the new name, or its next upload registers a new project under the old one.
         */
        patch: operations["renameProject"];
        trace?: never;
    };
    "/products/{id}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Get a product by ID (the top of the name chain). */
        get: operations["getProduct"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/customers": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Register a customer; returns a stable Customer ID. */
        post: operations["registerCustomer"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/products/{id}/microservices": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Register a microservice under a product; returns a stable Microservice ID. */
        post: operations["registerMicroservice"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/microservices/{id}/deployments": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /** Register a deployment of a microservice for a customer; returns a stable Deployment ID. */
        post: operations["registerDeployment"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/products/{id}/requirements": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** A product's CVSS security requirements (CR / IR / AR) — current record and history, newest first (EDR-SCORING-01 S3). */
        get: operations["getProductRequirements"];
        put?: never;
        /**
         * Record a change of a product's security requirements, with a reason and an actor. Admin, or a key scoped to the owning product.
         * @description Append-only: the change is a new record and the earlier ones stay. X means this level states nothing, so the metric falls through to the next level (Release, then Project, then Product). Scores are recalculated by Governance as new revisions; nothing is changed silently.
         */
        post: operations["postProductRequirements"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/projects/{id}/merge": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /**
         * Move every release of this project under another project of the same product. Admin key only.
         * @description EDR-KERNEL-01 D6. The project in the path is the SOURCE; `into` is the TARGET. Every release of the source moves under the target, the source's own tags are removed with it, and the emptied source row is removed. One audit row records the source's id and name, the moved releases, the settings that stopped applying and the person. Findings, decisions and watches are keyed by release, so they follow with no other change. When both projects have a release of the same version, the source's release moves under a new version `<version>-merged` (then `-merged-2`, …) and both builds are kept (D6 C1b, owner 2026-12-21); `clashes` lists those versions and each moved release names its `new_version`. Refused (`409`) when the projects belong to different products. `dry_run` answers the same body and writes nothing. A CI job that sends the source's name must be changed to the target's, or its next upload registers a new project under the old name.
         */
        post: operations["mergeProject"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/projects/{id}/requirements": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** A project's CVSS security requirements (CR / IR / AR) — current record and history, newest first (EDR-SCORING-01 S3). */
        get: operations["getProjectRequirements"];
        put?: never;
        /**
         * Record a change of a project's security requirements, with a reason and an actor. Admin, or a key scoped to the owning product.
         * @description Append-only: the change is a new record and the earlier ones stay. X means this level states nothing, so the metric falls through to the next level (Release, then Project, then Product). Scores are recalculated by Governance as new revisions; nothing is changed silently.
         */
        post: operations["postProjectRequirements"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/releases/{id}/requirements": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** A release's CVSS security requirements (CR / IR / AR) — current record and history, newest first (EDR-SCORING-01 S3). */
        get: operations["getReleaseRequirements"];
        put?: never;
        /**
         * Record a change of a release's security requirements, with a reason and an actor. Admin, or a key scoped to the owning product.
         * @description Append-only: the change is a new record and the earlier ones stay. X means this level states nothing, so the metric falls through to the next level (Release, then Project, then Product). Scores are recalculated by Governance as new revisions; nothing is changed silently.
         */
        post: operations["postReleaseRequirements"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/releases/{id}/requirements/resolved": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** CR / IR / AR resolved for a release, each metric on its own (Release, then Project, then Product, then X), with the level it came from. */
        get: operations["getReleaseResolvedRequirements"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/products/{id}/build-connection": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** A product's build connection - the current value and every earlier one, newest first (EDR-REBUILD-01 D47). `current` is absent when the product has none. */
        get: operations["getProductBuildConnection"];
        /** Store a new build connection for this product, as its next revision. Admin, or a key scoped to the product. One product has one build server. The connection holds no secret: the credential of the build server stays with the build connector. */
        put: operations["putProductBuildConnection"];
        post?: never;
        /** Remove this product's build connection. The removal is kept in the history with its actor. A build connector then starts no build for the product. Admin, or a key scoped to the product. 404 when the product has none. */
        delete: operations["deleteProductBuildConnection"];
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/build-connections": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** The build connection in force of every product that has one (EDR-REBUILD-01 D47). This is what a build connector reads: it takes the entries whose server is its own. */
        get: operations["listBuildConnections"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/projects/{id}/build-profile": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** A project's own build profile - the current value and every earlier one, newest first (EDR-REBUILD-01 D10, D16). `current` is absent when the project states none. */
        get: operations["getProjectBuildProfile"];
        /** Store a new build profile for this project, as its next revision. Admin, or a key scoped to the owning product. The profile must be a JSON object of at most 16 KiB and 5 levels, with no key named like a secret (password, token, secret, api_key, credential). */
        put: operations["putProjectBuildProfile"];
        post?: never;
        /** Remove this project's build profile. The removal is kept in the history with its actor. Admin, or a key scoped to the owning product. 404 when the project states none. */
        delete: operations["deleteProjectBuildProfile"];
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/releases/{id}/build-profile": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** A release's own build profile - the current value and every earlier one, newest first (EDR-REBUILD-01 D10, D16). `current` is absent when the release states none. */
        get: operations["getReleaseBuildProfile"];
        /** Store a new build profile for this release, as its next revision. Admin, or a key scoped to the owning product. The profile must be a JSON object of at most 16 KiB and 5 levels, with no key named like a secret (password, token, secret, api_key, credential). */
        put: operations["putReleaseBuildProfile"];
        post?: never;
        /** Remove this release's build profile. The removal is kept in the history with its actor. Admin, or a key scoped to the owning product. 404 when the release states none. */
        delete: operations["deleteReleaseBuildProfile"];
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/releases/{id}/build-profile/resolved": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** The build profile that applies to this release and where it comes from: the release's own, else its project's (EDR-REBUILD-01 D10). The release's own replaces the project's as a whole; nothing is merged. `found` is false when neither states one. */
        get: operations["getReleaseResolvedBuildProfile"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/products/{id}/tags": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** A product's own and effective tags (EDR-REMEDIATION-01 D7 — filters only, never a weight). */
        get: operations["getProductTags"];
        /** Replace a product's own tags. Admin, or a key scoped to the owning product. */
        put: operations["putProductTags"];
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/projects/{id}/tags": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** A project's own and effective tags (EDR-REMEDIATION-01 D7 — filters only, never a weight). */
        get: operations["getProjectTags"];
        /** Replace a project's own tags. Admin, or a key scoped to the owning product. */
        put: operations["putProjectTags"];
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/releases/{id}/tags": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** A release's own and effective tags (EDR-REMEDIATION-01 D7 — filters only, never a weight). */
        get: operations["getReleaseTags"];
        /** Replace a release's own tags. Admin, or a key scoped to the owning product. */
        put: operations["putReleaseTags"];
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/tagged-releases": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Every release whose effective tags carry the tag (own, project's or product's) — EDR-REMEDIATION-01 D7. */
        get: operations["listTaggedReleases"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/releases/{id}/blast-radius": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Count the unique customers a release reaches through the estate graph. */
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
        RegisterProductRequest: {
            name: string;
        };
        RegisterProjectRequest: {
            product_id: string;
            name: string;
        };
        MergeProjectRequest: {
            /** @description The id of the project that stays. */
            into: string;
            /** @description The person who asks for the merge (the dashboard checks it is the signed-in operator). */
            actor_id: string;
            /** @description Answer what the merge would do and write nothing. */
            dry_run?: boolean;
        };
        MergeProjectRef: {
            id: string;
            product_id: string;
            name: string;
        };
        MergeRelease: {
            id: string;
            version: string;
            /** @description Set when the target already has `version`: the release moves under this name (`<version>-merged`, then `-merged-2`, …) so both builds are kept (D6 C1b, 2026-12-21). */
            new_version?: string;
        };
        ProjectMergeView: {
            source: components["schemas"]["MergeProjectRef"];
            target: components["schemas"]["MergeProjectRef"];
            /** @description The releases that moved (dry run - would move), by version. */
            moved: components["schemas"]["MergeRelease"][];
            /** @description Versions both projects have. Each such source release moves under its `new_version`. */
            clashes: string[];
            /** @description The source project's own tags, removed with it. The target's own tags stay. */
            dropped_tags: string[];
            /** @description The source project had its own CR/IR/AR, which no longer applies. */
            dropped_requirements: boolean;
            /** @description The source project had its own build profile, which no longer applies. */
            dropped_build_profile: boolean;
            actor: string;
            /** Format: date-time */
            at: string;
            dry_run: boolean;
        };
        RenameProjectRequest: {
            name: string;
        };
        RegisterReleaseRequest: {
            project_id: string;
            version: string;
        };
        RegisterResponse: {
            id: string;
        };
        FindOrCreateResponse: {
            /** @description The surviving row's id — the existing one when `created` is false. */
            id: string;
            /** @description true when THIS request created the row (`201`), false when it already existed (`200`). It carries the same answer as the status code, so a client that reads one and a client that reads the other cannot be told different stories. */
            created: boolean;
        };
        Release: {
            id?: string;
            project_id?: string;
            version?: string;
        };
        /** @enum {string} */
        RequirementValue: "H" | "M" | "L" | "X";
        RequirementChange: {
            cr?: components["schemas"]["RequirementValue"];
            ir?: components["schemas"]["RequirementValue"];
            ar?: components["schemas"]["RequirementValue"];
            /** @description Why the requirements change. Required. */
            reason: string;
            /** @description Who decided the change. Required. */
            actor: string;
        };
        RequirementRecord: {
            /** @enum {string} */
            level: "product" | "project" | "release";
            entity_id: string;
            cr: components["schemas"]["RequirementValue"];
            ir: components["schemas"]["RequirementValue"];
            ar: components["schemas"]["RequirementValue"];
            reason: string;
            actor: string;
            /** @description The API key that recorded the change, when auth is on. */
            via?: string;
            /** Format: date-time */
            recorded_at: string;
        };
        RequirementHistory: {
            current?: components["schemas"]["RequirementRecord"];
            history: components["schemas"]["RequirementRecord"][];
        };
        ResolvedRequirement: {
            value: components["schemas"]["RequirementValue"];
            /**
             * @description The level the value came from; default when no level states it (X).
             * @enum {string}
             */
            level: "release" | "project" | "product" | "default";
        };
        ResolvedRequirements: {
            cr: components["schemas"]["ResolvedRequirement"];
            ir: components["schemas"]["ResolvedRequirement"];
            ar: components["schemas"]["ResolvedRequirement"];
            release?: components["schemas"]["RequirementRecord"];
            project?: components["schemas"]["RequirementRecord"];
            product?: components["schemas"]["RequirementRecord"];
        };
        /** @description The check of one job parameter. The build connector applies it. */
        BuildConnectionParameter: {
            /** @enum {string} */
            rule: "branch" | "image_tag" | "registry_path" | "enum" | "bool" | "int" | "text";
            /** @description Longest value accepted, at most 1024. 0 or absent takes the rule's own limit. */
            max_len?: number;
            required?: boolean;
            /** @description The accepted values. Rule enum only. */
            values?: string[];
        };
        BuildConnectionJob: {
            /** @description Every parameter the job takes, by name. One not named is refused. */
            parameters: {
                [key: string]: components["schemas"]["BuildConnectionParameter"];
            };
        };
        /** @description Which build server builds a product's images, which jobs on it the product may start, and which parameters each job takes. No secret. */
        BuildConnection: {
            /** @description The build server, https or http, no user or query. With http the credential of the build server travels unprotected between the connector and that server. */
            server_url: string;
            /** @description The jobs the product may start, by name (folders with "/"). 1 to 50. */
            jobs: {
                [key: string]: components["schemas"]["BuildConnectionJob"];
            };
        };
        BuildConnectionPut: {
            connection: components["schemas"]["BuildConnection"];
            /** @description Who made the change. Required. */
            actor: string;
        };
        /** @description One recorded change of a build connection. Records are never edited. */
        BuildConnectionRecord: {
            product_id: string;
            /** @description Counts the changes of this product's connection from 1. */
            revision: number;
            /** @description True on the record that took the connection away; it carries no connection. */
            removed: boolean;
            connection?: components["schemas"]["BuildConnection"];
            /** @description Hex SHA-256 of the stored connection bytes. Absent on a removal. */
            sha256?: string;
            actor: string;
            /** @description The name of the API key that made the change, when auth is on. */
            via?: string;
            /** Format: date-time */
            recorded_at: string;
        };
        BuildConnectionHistory: {
            current?: components["schemas"]["BuildConnectionRecord"];
            history: components["schemas"]["BuildConnectionRecord"][];
        };
        BuildConnectionList: {
            connections: components["schemas"]["BuildConnectionRecord"][];
        };
        /** @description The build profile itself: a JSON object Themis stores and passes on without reading inside it. Served byte for byte as stored (compact form, keys in the order written). */
        BuildProfile: {
            [key: string]: unknown;
        };
        BuildProfilePut: {
            profile: components["schemas"]["BuildProfile"];
            /** @description Who made the change. Required. */
            actor: string;
        };
        /** @description One recorded change of a build profile. Records are never edited. */
        BuildProfileRecord: {
            /** @enum {string} */
            level: "project" | "release";
            entity_id: string;
            /** @description Counts the changes of this entity's profile from 1. */
            revision: number;
            /** @description True on the record that took the profile away; it carries no profile. */
            removed: boolean;
            profile?: components["schemas"]["BuildProfile"];
            /** @description Hex SHA-256 of the stored profile bytes. Absent on a removal. */
            sha256?: string;
            actor: string;
            /** @description The name of the API key that made the change, when auth is on. */
            via?: string;
            /** Format: date-time */
            recorded_at: string;
        };
        BuildProfileHistory: {
            current?: components["schemas"]["BuildProfileRecord"];
            history: components["schemas"]["BuildProfileRecord"][];
        };
        ResolvedBuildProfile: {
            release_id: string;
            project_id: string;
            /** @description False when neither the release nor its project states a profile. */
            found: boolean;
            /**
             * @description Where the profile in force is stored. Absent when none is found.
             * @enum {string}
             */
            scope?: "project" | "release";
            record?: components["schemas"]["BuildProfileRecord"];
        };
        TagSet: {
            /** @description The entity's own tags. */
            tags: string[];
            /** @description Own tags plus the parents' (a release adds its project's and product's). */
            effective: string[];
        };
        TagsPut: {
            /** @description Lower-cased, 1–64 characters of a-z, 0-9 and the marks colon, dot, underscore, slash, hyphen; at most 20. Replaces the set. */
            tags: string[];
        };
        ProductView: {
            id?: string;
            name?: string;
            tags?: string[];
        };
        ProjectView: {
            id?: string;
            product_id?: string;
            name?: string;
            tags?: string[];
        };
        ReleaseView: {
            id?: string;
            project_id?: string;
            version?: string;
            tags?: string[];
        };
        RegisterCustomerRequest: {
            name: string;
        };
        RegisterMicroserviceRequest: {
            name: string;
        };
        RegisterDeploymentRequest: {
            customer_id: string;
            environment: string;
        };
        BlastRadius: {
            release_id: string;
            unique_customers: number;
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
    parameters: never;
    requestBodies: never;
    headers: never;
    pathItems: never;
}
export type $defs = Record<string, never>;
export interface operations {
    listProducts: {
        parameters: {
            query?: {
                /** @description Exact product name. Absent = all products. */
                name?: string;
                /** @description Keep only entries carrying this tag in their effective tags (own plus parents'). EDR-REMEDIATION-01 D7. */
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
                    "application/json": components["schemas"]["ProductView"][];
                };
            };
        };
    };
    registerProduct: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["RegisterProductRequest"];
            };
        };
        responses: {
            /** @description Already registered — the existing id, unchanged. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["FindOrCreateResponse"];
                };
            };
            /** @description Registered. */
            201: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["FindOrCreateResponse"];
                };
            };
            400: components["responses"]["Problem"];
            /** @description A product-scoped key may name only its own product (any case), which returns `200` with its existing id; it never creates a product, and every other name is this same `403` whether or not that product exists. */
            403: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["Problem"];
                };
            };
        };
    };
    listProjectsOfProduct: {
        parameters: {
            query?: {
                /** @description Exact project name. */
                name?: string;
                /** @description Keep only entries carrying this tag in their effective tags (own plus parents'). EDR-REMEDIATION-01 D7. */
                tag?: string;
            };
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
                    "application/json": components["schemas"]["ProjectView"][];
                };
            };
            404: components["responses"]["Problem"];
        };
    };
    listReleasesOfProject: {
        parameters: {
            query?: {
                /** @description Exact release version — completes the product/project/version traversal a human actually has. */
                version?: string;
                /** @description Keep only entries carrying this tag in their effective tags (own plus parents'). EDR-REMEDIATION-01 D7. */
                tag?: string;
            };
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
                    "application/json": components["schemas"]["ReleaseView"][];
                };
            };
            404: components["responses"]["Problem"];
        };
    };
    registerProject: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["RegisterProjectRequest"];
            };
        };
        responses: {
            /** @description Already registered — the existing id, unchanged. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["FindOrCreateResponse"];
                };
            };
            /** @description Registered. */
            201: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["FindOrCreateResponse"];
                };
            };
            400: components["responses"]["Problem"];
            /** @description A product-scoped key may register only under its own product. Another product, a product that does not exist and an empty id are one byte-identical answer, so the refusal says nothing about the rest of the estate. */
            403: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["Problem"];
                };
            };
            422: components["responses"]["Problem"];
        };
    };
    listReleases: {
        parameters: {
            query: {
                project: string;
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
                    "application/json": components["schemas"]["Release"][];
                };
            };
            400: components["responses"]["Problem"];
        };
    };
    registerRelease: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["RegisterReleaseRequest"];
            };
        };
        responses: {
            /** @description Already registered — the existing id, unchanged. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["FindOrCreateResponse"];
                };
            };
            /** @description Registered. */
            201: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["FindOrCreateResponse"];
                };
            };
            400: components["responses"]["Problem"];
            /** @description A product-scoped key may register only under a project its own product owns. A foreign project and a project that does not exist are one byte-identical answer. */
            403: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["Problem"];
                };
            };
            422: components["responses"]["Problem"];
        };
    };
    getRelease: {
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
                    "application/json": components["schemas"]["Release"];
                };
            };
            404: components["responses"]["Problem"];
        };
    };
    getProject: {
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
                    "application/json": components["schemas"]["ProjectView"];
                };
            };
            404: components["responses"]["Problem"];
        };
    };
    renameProject: {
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
                "application/json": components["schemas"]["RenameProjectRequest"];
            };
        };
        responses: {
            /** @description Renamed (or the name was already this one); the project as it is now. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["ProjectView"];
                };
            };
            400: components["responses"]["Problem"];
            /** @description A key that is not admin. Renaming is an estate decision, not a CI bot's. */
            403: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["Problem"];
                };
            };
            404: components["responses"]["Problem"];
            /** @description Another project of the same product already has this name (case folded). */
            409: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["Problem"];
                };
            };
        };
    };
    getProduct: {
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
                    "application/json": components["schemas"]["ProductView"];
                };
            };
            404: components["responses"]["Problem"];
        };
    };
    registerCustomer: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["RegisterCustomerRequest"];
            };
        };
        responses: {
            /** @description Registered. */
            201: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["RegisterResponse"];
                };
            };
            400: components["responses"]["Problem"];
            /** @description Customers belong to no single product: only an admin key may register one. */
            403: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["Problem"];
                };
            };
        };
    };
    registerMicroservice: {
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
                "application/json": components["schemas"]["RegisterMicroserviceRequest"];
            };
        };
        responses: {
            /** @description Registered. */
            201: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["RegisterResponse"];
                };
            };
            400: components["responses"]["Problem"];
            /** @description A product-scoped key may register only under its own product (same answer for a foreign or missing product). */
            403: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["Problem"];
                };
            };
            422: components["responses"]["Problem"];
        };
    };
    registerDeployment: {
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
                "application/json": components["schemas"]["RegisterDeploymentRequest"];
            };
        };
        responses: {
            /** @description Registered. */
            201: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["RegisterResponse"];
                };
            };
            400: components["responses"]["Problem"];
            /** @description A deployment links a product's microservice to a customer, which spans products: only an admin key may register one. */
            403: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["Problem"];
                };
            };
            422: components["responses"]["Problem"];
        };
    };
    getProductRequirements: {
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
                    "application/json": components["schemas"]["RequirementHistory"];
                };
            };
            404: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    postProductRequirements: {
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
                "application/json": components["schemas"]["RequirementChange"];
            };
        };
        responses: {
            /** @description Recorded. */
            201: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["RequirementRecord"];
                };
            };
            400: components["responses"]["Problem"];
            403: components["responses"]["Problem"];
            404: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    mergeProject: {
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
                "application/json": components["schemas"]["MergeProjectRequest"];
            };
        };
        responses: {
            /** @description Merged, or (dry run) what the merge would do. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["ProjectMergeView"];
                };
            };
            400: components["responses"]["Problem"];
            /** @description A key that is not admin. A merge is an estate decision, not a CI bot's. */
            403: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["Problem"];
                };
            };
            404: components["responses"]["Problem"];
            /** @description They belong to different products. Nothing changed. */
            409: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["Problem"];
                };
            };
            503: components["responses"]["Problem"];
        };
    };
    getProjectRequirements: {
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
                    "application/json": components["schemas"]["RequirementHistory"];
                };
            };
            404: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    postProjectRequirements: {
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
                "application/json": components["schemas"]["RequirementChange"];
            };
        };
        responses: {
            /** @description Recorded. */
            201: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["RequirementRecord"];
                };
            };
            400: components["responses"]["Problem"];
            403: components["responses"]["Problem"];
            404: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    getReleaseRequirements: {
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
                    "application/json": components["schemas"]["RequirementHistory"];
                };
            };
            404: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    postReleaseRequirements: {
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
                "application/json": components["schemas"]["RequirementChange"];
            };
        };
        responses: {
            /** @description Recorded. */
            201: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["RequirementRecord"];
                };
            };
            400: components["responses"]["Problem"];
            403: components["responses"]["Problem"];
            404: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    getReleaseResolvedRequirements: {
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
                    "application/json": components["schemas"]["ResolvedRequirements"];
                };
            };
            404: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    getProductBuildConnection: {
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
                    "application/json": components["schemas"]["BuildConnectionHistory"];
                };
            };
            404: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    putProductBuildConnection: {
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
                "application/json": components["schemas"]["BuildConnectionPut"];
            };
        };
        responses: {
            /** @description Stored. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["BuildConnectionRecord"];
                };
            };
            400: components["responses"]["Problem"];
            403: components["responses"]["Problem"];
            404: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    deleteProductBuildConnection: {
        parameters: {
            query: {
                /** @description The person removing the connection, recorded with the removal. */
                actor: string;
            };
            header?: never;
            path: {
                id: string;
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
                    "application/json": components["schemas"]["BuildConnectionRecord"];
                };
            };
            400: components["responses"]["Problem"];
            403: components["responses"]["Problem"];
            404: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    listBuildConnections: {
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
                    "application/json": components["schemas"]["BuildConnectionList"];
                };
            };
            503: components["responses"]["Problem"];
        };
    };
    getProjectBuildProfile: {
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
                    "application/json": components["schemas"]["BuildProfileHistory"];
                };
            };
            404: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    putProjectBuildProfile: {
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
                "application/json": components["schemas"]["BuildProfilePut"];
            };
        };
        responses: {
            /** @description Stored. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["BuildProfileRecord"];
                };
            };
            400: components["responses"]["Problem"];
            403: components["responses"]["Problem"];
            404: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    deleteProjectBuildProfile: {
        parameters: {
            query: {
                /** @description The person removing the profile, recorded with the removal. */
                actor: string;
            };
            header?: never;
            path: {
                id: string;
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
                    "application/json": components["schemas"]["BuildProfileRecord"];
                };
            };
            400: components["responses"]["Problem"];
            403: components["responses"]["Problem"];
            404: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    getReleaseBuildProfile: {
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
                    "application/json": components["schemas"]["BuildProfileHistory"];
                };
            };
            404: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    putReleaseBuildProfile: {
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
                "application/json": components["schemas"]["BuildProfilePut"];
            };
        };
        responses: {
            /** @description Stored. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["BuildProfileRecord"];
                };
            };
            400: components["responses"]["Problem"];
            403: components["responses"]["Problem"];
            404: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    deleteReleaseBuildProfile: {
        parameters: {
            query: {
                /** @description The person removing the profile, recorded with the removal. */
                actor: string;
            };
            header?: never;
            path: {
                id: string;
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
                    "application/json": components["schemas"]["BuildProfileRecord"];
                };
            };
            400: components["responses"]["Problem"];
            403: components["responses"]["Problem"];
            404: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    getReleaseResolvedBuildProfile: {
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
                    "application/json": components["schemas"]["ResolvedBuildProfile"];
                };
            };
            404: components["responses"]["Problem"];
            503: components["responses"]["Problem"];
        };
    };
    getProductTags: {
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
                    "application/json": components["schemas"]["TagSet"];
                };
            };
            404: components["responses"]["Problem"];
        };
    };
    putProductTags: {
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
                "application/json": components["schemas"]["TagsPut"];
            };
        };
        responses: {
            /** @description Stored. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["TagSet"];
                };
            };
            400: components["responses"]["Problem"];
            403: components["responses"]["Problem"];
            404: components["responses"]["Problem"];
        };
    };
    getProjectTags: {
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
                    "application/json": components["schemas"]["TagSet"];
                };
            };
            404: components["responses"]["Problem"];
        };
    };
    putProjectTags: {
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
                "application/json": components["schemas"]["TagsPut"];
            };
        };
        responses: {
            /** @description Stored. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["TagSet"];
                };
            };
            400: components["responses"]["Problem"];
            403: components["responses"]["Problem"];
            404: components["responses"]["Problem"];
        };
    };
    getReleaseTags: {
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
                    "application/json": components["schemas"]["TagSet"];
                };
            };
            404: components["responses"]["Problem"];
        };
    };
    putReleaseTags: {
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
                "application/json": components["schemas"]["TagsPut"];
            };
        };
        responses: {
            /** @description Stored. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["TagSet"];
                };
            };
            400: components["responses"]["Problem"];
            403: components["responses"]["Problem"];
            404: components["responses"]["Problem"];
        };
    };
    listTaggedReleases: {
        parameters: {
            query: {
                tag: string;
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
                    "application/json": components["schemas"]["ReleaseView"][];
                };
            };
            400: components["responses"]["Problem"];
        };
    };
    getBlastRadius: {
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
                    "application/json": components["schemas"]["BlastRadius"];
                };
            };
            400: components["responses"]["Problem"];
        };
    };
}
