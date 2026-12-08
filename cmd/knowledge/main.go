// Command knowledge runs the Knowledge bounded context as an independent service: the
// Faultline read API, the transactional-outbox relay (publishing Faultline facts), and a bus
// reader on the Evidence stream that drives correlation (EvidenceRegistered → correlate a
// release's inventory against discovered vulnerabilities). Composition (adapters -> app
// ports) lives in internal/knowledge/adapters/wiring so the binary and tests share wiring.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/golang-migrate/migrate/v4"
	_ "github.com/golang-migrate/migrate/v4/database/postgres"
	_ "github.com/golang-migrate/migrate/v4/source/file"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/themis-project/themis/internal/kernel/event"
	"github.com/themis-project/themis/internal/knowledge/adapters/feed"
	"github.com/themis-project/themis/internal/knowledge/adapters/inbound"
	"github.com/themis-project/themis/internal/knowledge/adapters/store"
	"github.com/themis-project/themis/internal/knowledge/adapters/wiring"
	"github.com/themis-project/themis/internal/knowledge/app"
	"github.com/themis-project/themis/internal/platform/auth"
	"github.com/themis-project/themis/internal/platform/eventbus"
	"github.com/themis-project/themis/internal/platform/health"
	"github.com/themis-project/themis/internal/platform/observability"
)

// config is read from the environment. Every option is documented here (the
// self-documented-config convention); there is no separate config reference.
type config struct {
	dsn            string // THEMIS_DATABASE_DSN — Postgres DSN (required).
	dbPoolMax      int    // THEMIS_DB_POOL_MAX — the most connections this node holds on its own database (default 8). pgx would otherwise size the pool by the CPU count, and on a large host the nodes together asked Postgres for more connections than it allows (OPS-PGPOOL-1). The bus and auth pools are bounded at 3 each.
	addr           string // THEMIS_KNOWLEDGE_ADDR — listen address (default ":8085"; NOT :8082, which is Registry).
	migrate        bool   // THEMIS_KNOWLEDGE_MIGRATE=1 — apply the knowledge migrations on startup.
	devPurge       bool   // THEMIS_KNOWLEDGE_DEV_PURGE=1 — expose DELETE /dev/knowledge (dev only).
	migrationsPath string // THEMIS_KNOWLEDGE_MIGRATIONS — path to the knowledge migrations dir.
	evidenceURL    string // THEMIS_EVIDENCE_URL — Evidence read-API base URL (inventory source; default "http://localhost:8081").
	osvURL         string // THEMIS_OSV_URL — OSV query base URL (lazy discovery; default "https://api.osv.dev").
	readAPIKey     string // THEMIS_API_KEY — sent as X-API-Key on the Evidence READS (inventory, uploaded document, identity candidates). Required where the Evidence node runs with auth on, or every read answers 401 and an uploaded SBOM correlates to nothing. A read-scoped key is enough — this node writes to no peer. Empty = unauthenticated reads (auth-off dev). TRIMMED at read time (as well as inside the client): a key pasted into a unit file arrives with invisible whitespace. Never logged.

	nvdEnabled       bool          // THEMIS_NVD_ENABLED=1 — enable the scheduled NVD modified-since watch (enriches already-carded CVEs with authoritative CVSS/severity; default off).
	nvdURL           string        // THEMIS_NVD_URL — NVD 2.0 CVE API base URL (empty → the client default, services.nvd.nist.gov).
	nvdAPIKey        string        // THEMIS_NVD_API_KEY — NVD API key (higher rate limit; optional).
	nvdDiscovery     bool          // THEMIS_NVD_DISCOVERY=1 — add NVD to correlation discovery: a per-component, CPE-product-gated keyword query so a CVE only NVD's CPE data covers still yields a finding (A2). Default off (external NVD call per component at correlation time; an NVD API key is strongly recommended for large inventories — NVD throttles).
	nvdStaleAfter    time.Duration // THEMIS_NVD_STALE_AFTER — how long a card's NVD facts stay fresh before the sweep revisits it (Go duration, default 168h). Revisiting is what catches revised scores and CVEs withdrawn upstream; an enrich-once sweep is correct on the day it runs and quietly stale months later.
	nvdBackfillLimit int           // THEMIS_NVD_BACKFILL_LIMIT — carded CVEs enriched per sweep (default 200). Cost is one small request per CVE, so this bounds a sweep to a predictable duration; a large estate drains over successive sweeps.
	nvdPollInterval  time.Duration // THEMIS_NVD_POLL_INTERVAL — Go duration between watch polls (default 6h; falls back to 6h if unparseable).
	// THEMIS_REATTRIBUTE_INTERVAL — Go duration between re-attribution sweeps (default 6h).
	// The sweep re-asks the discovery feeds about components already in the estate so cards
	// folded before fix-attribution existed gain it (KN-FIX-2). It is self-terminating: once
	// everything is attributed it finds nothing and writes nothing, so the cadence is cheap.
	reattributeInterval time.Duration

	// KN-RECOR-1 re-discovery sweep: DEFAULT ON (like re-attribution, it rides the always-on
	// discovery source; the blind spot it closes — a CVE published after a release's last
	// upload staying invisible — must not be opt-in). THEMIS_REDISCOVERY_ENABLED=0 disables.
	rediscoveryEnabled    bool          // THEMIS_REDISCOVERY_ENABLED — "0" disables (default on).
	rediscoveryInterval   time.Duration // THEMIS_REDISCOVERY_INTERVAL — loop tick (default 1h).
	rediscoveryStaleAfter time.Duration // THEMIS_REDISCOVERY_STALE_AFTER — how old a release's last discovery may grow (default 24h).
	rediscoveryLimit      int           // THEMIS_REDISCOVERY_LIMIT — releases per sweep (default 3); a large estate drains across ticks.
	// THEMIS_VERDICT_INFERRED_BRIDGE — "0" switches OFF the ownership bridge's guess grade
	// (EDR-VERDICT-01 D4 strict mode: only explicit SBOM ownership evidence may clear a
	// language-package occurrence). Default on.
	verdictInferredBridgeOff bool
	// THEMIS_CORRELATION_FANOUT_SUSPECT_AT — the fan-out guard (KN-SANITY-1): a component whose
	// discovery returns at least this many distinct CVEs for a version Themis cannot parse is
	// flagged (GET /sanity, match-census.sh). Default 50; 0 disables. It drops nothing.
	fanoutSuspectAt    int
	reverdictInterval  time.Duration // THEMIS_REVERDICT_INTERVAL — catch-up sweep cadence (default 12h; the nudge path is the real latency).
	reverdictBatch     int           // THEMIS_REVERDICT_BATCH — stale rows re-judged per sweep (default 200); a large estate drains across nudges/ticks.
	reclassifyInterval time.Duration // THEMIS_RECLASSIFY_INTERVAL — claim-class catch-up cadence (default 6h); the inline carrier-change trigger carries new evidence, so this drains history and rule changes.
	reclassifyBatch    int           // THEMIS_RECLASSIFY_BATCH — stale CARDS re-announced per sweep (default 100); the loop keeps sweeping while a batch comes back full.
	// The three bounds of the assessment commit protocol (EDR-PSIRT-02 D9). A value that is set
	// and is not usable STOPS the node: a bound nobody can state is not a bound.
	assessmentLockTimeout string // THEMIS_KNOWLEDGE_ASSESSMENT_LOCK_TIMEOUT — how long one assessment waits for a lock before it discards and recomputes (default 2s). 0 (wait forever) is refused.
	assessmentDiscards    string // THEMIS_KNOWLEDGE_ASSESSMENT_MAX_DISCARDS — consecutive discards of one occurrence before it is left to the re-verdict sweep (default 3; minimum 1).
	inputLockTimeout      string // THEMIS_KNOWLEDGE_INPUT_LOCK_TIMEOUT — how long a writer of a card, an inventory stamp or the fence waits for its row before it tries again (default 5s; three tries). Also bounds the inbox unit of work. 0 is refused.

	sigEnabled      bool          // THEMIS_EPSSKEV_ENABLED=1 — enable the scheduled exploit-signal enrichment sweep (EPSS/KEV/ExploitDB → already-carded CVEs; default off).
	epssURL         string        // THEMIS_EPSS_URL — FIRST.org EPSS gzip-CSV URL (default the current-scores feed; empty skips EPSS).
	kevURL          string        // THEMIS_KEV_URL — CISA KEV JSON catalog URL (default; empty skips KEV).
	exploitDBURL    string        // THEMIS_EXPLOITDB_URL — ExploitDB files_exploits.csv URL (default; empty skips ExploitDB).
	sigPollInterval time.Duration // THEMIS_EPSSKEV_POLL_INTERVAL — Go duration between enrichment sweeps (default 24h; falls back to 24h if unparseable).

	redhatEnabled      bool          // THEMIS_REDHAT_ENABLED=1 — enable the scheduled Red Hat vendor feed (per-CVE vendor severity + not_affected applicability on already-carded CVEs; covers RHEL/Rocky/Alma; default off).
	redhatURL          string        // THEMIS_REDHAT_URL — Red Hat Security Data API base URL (empty → the public Hydra default; no API key needed).
	redhatChangesURL   string        // THEMIS_REDHAT_CHANGES_URL — per-CVE VEX changes.csv the D10 modified-since gate reads (empty → Red Hat's public VEX change log). The gate fails open to a full sweep, so it has no enable switch of its own.
	redhatPollInterval time.Duration // THEMIS_REDHAT_POLL_INTERVAL — Go duration between Red Hat sweeps (default 12h; falls back to 12h if unparseable).

	cveorgEnabled      bool          // THEMIS_CVEORG_ENABLED=1 — enable the scheduled CVE.org feed (CNA + ADP CVSS ratings of already-carded CVEs, recorded as source ratings only; EDR-SCORING-01 S2; default off).
	registryURL        string        // THEMIS_REGISTRY_URL — Registry read-API base URL: names the products for the PSIRT early alert's name match (EDR-PSIRT-01 P2; default "http://localhost:8082"; empty ⇒ the alert lists world CVEs with estate_unavailable set). Reads with THEMIS_API_KEY.
	cveorgURL          string        // THEMIS_CVEORG_URL — CVE Services API base URL (empty → the public cveawg.mitre.org/api default; no API key needed).
	cveorgPollInterval time.Duration // THEMIS_CVEORG_POLL_INTERVAL — Go duration between CVE.org sweeps (default 24h; falls back to 24h if unparseable).

	psirtIngestEnabled bool          // THEMIS_PSIRT_INGEST_ENABLED=1 — run the worker that stores the world's CVE records for the PSIRT index (EDR-PSIRT-02 I1; default off: no silent outbound calls). It walks NVD in one-day slices with THEMIS_NVD_URL / THEMIS_NVD_API_KEY (a key is needed in practice: without one NVD allows 5 calls in 30 seconds). Off ⇒ GET /psirt/alerts answers fed=false with whatever an earlier run stored.
	psirtAdvisories    []string      // THEMIS_PSIRT_ADVISORIES — the vendors whose security advisories are read into the PSIRT index as one more source (EDR-PSIRT-02 I7), comma-separated; "redhat" is the one known. Empty (the default) reads none: it is another outbound host. It runs only with THEMIS_PSIRT_INGEST_ENABLED=1 and reads the list under THEMIS_REDHAT_URL.
	psirtBackfillDays  int           // THEMIS_PSIRT_BACKFILL_DAYS — how many days back the worker's FIRST run reaches (default 30). Only the first run reads it; a longer history is a separate, operator-started run.
	psirtLookbackDays  int           // THEMIS_PSIRT_RECONCILE_LOOKBACK_DAYS — how many days the once-a-day reconcile walks again, to catch a late change (default 3).
	psirtEnrichLimit   int           // THEMIS_PSIRT_ENRICH_LIMIT — how many waiting records one pass of the PSIRT enrichment queue asks CVE.org about (default 2000; EDR-PSIRT-02 I2). The queue runs under THEMIS_PSIRT_INGEST_ENABLED and asks THEMIS_CVEORG_URL, at most five lookups a second; a pass that leaves records due is followed by the next after a few seconds.
	psirtGatherLimit   int           // THEMIS_PSIRT_GATHER_LIMIT — how many CVE cards one background pass fetches for PSIRT matches whose strength fetches by itself: "Same package" and "Confirmed name" (EDR-PSIRT-02 D5, step I4 part 2; default 20; "0" or "off" = no automatic fetch). Each fetch asks every gather source (NVD, Red Hat) once for one CVE. It runs only with THEMIS_PSIRT_INGEST_ENABLED=1, the opt-in for outbound calls on the PSIRT path. A person's "Check" of a name-only match fetches whatever this says. A CVE no source has yet is asked again after 12h, then at doubling waits up to 7 days; a source that failed after 15m, doubling up to 12h.
	psirtWarmInterval  time.Duration // THEMIS_PSIRT_WARM_INTERVAL — how often Knowledge prepares the answer of the Overview's opening view of the PSIRT alert ahead of a page read (default 4m; "0" or "off" disables; backlog PSIRT-COLD-READ-1). Keep it under 5m, which is how long an answer is kept; a longer period leaves gaps in which the first reader computes it.
	psirtMatchInterval time.Duration // THEMIS_PSIRT_MATCH_INTERVAL — how often the background matching walks the product inventories, ties the world index to their components and stores each tie with its strength (EDR-PSIRT-02 I3; default 10m; "0" or "off" disables — the alert then shows only the ties an earlier pass stored and says estate_unavailable). It reads Registry (THEMIS_REGISTRY_URL) and Evidence with THEMIS_API_KEY and writes only Knowledge's own tables.
	governanceURL      string        // THEMIS_GOVERNANCE_URL — Governance read-API base URL, asked what its Security Issues and cases point at before the PSIRT index is pruned (PSIRT-RETAIN-1; default "http://localhost:8083"; empty ⇒ nothing is ever pruned). Reads with THEMIS_API_KEY.
	psirtRetainMonths  int           // THEMIS_PSIRT_RETAIN_MONTHS — how many months a PSIRT index row nothing points at is kept (EDR-PSIRT-02 O1; default 13; "0" or "off" keeps everything). Once a day a pass removes the source records whose last activity (published, modified or last read) is older, with every version, and the index lines only they name — never a line with a tie, a card, a card fetch, or a CVE or advisory a Security Issue or case points at, nor a record that names one. When Governance cannot be asked the pass removes nothing.
	psirtHistoryFrom   time.Time     // THEMIS_PSIRT_HISTORY_FROM — a day (YYYY-MM-DD) starts the operator's one-time history run (EDR-PSIRT-02 O6; PSIRT-BACKFILL-1, PSIRT-IDENTITY-BACKFILL-1). Runs only with THEMIS_PSIRT_INGEST_ENABLED=1, after each worker run: first every stored CVE.org record is put back into the enrichment queue once (so its package identity is stored), then NVD is read back from the oldest stored day to this day, one day slice at a time, newest first, 60 days per run and the next run a minute later until the day is reached. Its progress line is "psirt history run". Empty (the default) or unreadable ⇒ no history run; a day already covered does nothing.
	psirtPollInterval  time.Duration // THEMIS_PSIRT_POLL_INTERVAL — Go duration between worker runs (default 12h; falls back to 12h if unparseable). A failed run is tried again sooner, from one minute doubling up to this.

	alpineEnabled      bool          // THEMIS_ALPINE_ENABLED=1 — enable the scheduled Alpine secdb feed (branch-DB fetch, fixed apk version bounds folded onto already-carded CVEs; EDR-VEX-01 D7; default off).
	alpineURL          string        // THEMIS_ALPINE_URL — Alpine secdb base URL (empty → the public secdb.alpinelinux.org default).
	alpineBranches     []string      // THEMIS_ALPINE_BRANCHES — comma-separated secdb branches to sweep (e.g. v3.20,v3.21). A branch absent upstream 404s harmlessly, so the default over-covers; set it to the branches your estate actually ships.
	alpinePollInterval time.Duration // THEMIS_ALPINE_POLL_INTERVAL — Go duration between Alpine sweeps (default 12h; falls back to 12h if unparseable).

	rockyEnabled       bool          // THEMIS_ROCKY_ENABLED=1 — enable BOTH Rocky errata sweeps: the RXSA walk (SIG/Rocky-exclusive fixed NEVRAs; EDR-VEX-01 D11) and the per-CVE RLSA fix-bound sweep (KN-MODULE-4 — the only source stating a MODULAR package's fix as a real build). Default off.
	rockyURL           string        // THEMIS_ROCKY_URL — Rocky errata (Apollo) base URL (empty → the public errata.rockylinux.org default; no API key needed).
	rockyPollInterval  time.Duration // THEMIS_ROCKY_POLL_INTERVAL — Go duration between Rocky sweeps, both RXSA and RLSA (default 12h; falls back to 12h if unparseable).
	rockyBackfillLimit int           // THEMIS_ROCKY_BACKFILL_LIMIT — carded CVEs the RLSA fix-bound sweep visits per run (default 200). One small request per CVE, so this bounds a sweep to a predictable duration; a large estate drains over successive sweeps. Raise it to drain a backlog in one pass.

	vexfeedEnabled      bool          // THEMIS_VEXFEED_ENABLED=1 — enable the generic CSAF-VEX vendor feed (per-CVE not_affected applicability on already-carded CVEs; default off).
	vexfeedURLs         []string      // THEMIS_VEXFEED_URLS — comma-separated CSAF-VEX directory base URLs (per-CVE files at /<year>/cve-<id>.json).
	vexfeedPollInterval time.Duration // THEMIS_VEXFEED_POLL_INTERVAL — Go duration between CSAF-VEX sweeps (default 12h; falls back to 12h if unparseable).

	busDSN            string // THEMIS_BUS_DATABASE_DSN — DSN of the platform `bus` database. When set, the relay publishes and the reader drains the Evidence stream; when empty, a logging publisher is used and the reader is disabled (single-context dev).
	busMigrate        bool   // THEMIS_BUS_MIGRATE=1 — apply the bus migrations on startup (dev convenience).
	busMigrationsPath string // THEMIS_BUS_MIGRATIONS — path to the bus migrations dir (default internal/platform/eventbus/migrations).

	authDSN      string // THEMIS_AUTH_DATABASE_DSN — DSN of the shared `auth` database (api_keys). When set, inbound /api/v1 requests require a valid X-API-Key (EDR-SECURITY-01); when empty, auth is disabled (dev) unless THEMIS_AUTH_REQUIRED=1.
	authRequired bool   // THEMIS_AUTH_REQUIRED=1 — hard-fail startup when THEMIS_AUTH_DATABASE_DSN is empty (production guard so a node can never boot open).
}

func loadConfig() config {
	return config{
		dsn:            os.Getenv("THEMIS_DATABASE_DSN"),
		dbPoolMax:      health.PoolMax(os.Getenv(health.PoolMaxEnv)),
		addr:           envDefault("THEMIS_KNOWLEDGE_ADDR", ":8085"),
		migrate:        os.Getenv("THEMIS_KNOWLEDGE_MIGRATE") == "1",
		devPurge:       os.Getenv("THEMIS_KNOWLEDGE_DEV_PURGE") == "1",
		migrationsPath: envDefault("THEMIS_KNOWLEDGE_MIGRATIONS", "internal/knowledge/adapters/store/migrations"),
		evidenceURL:    envDefault("THEMIS_EVIDENCE_URL", "http://localhost:8081"),
		osvURL:         envDefault("THEMIS_OSV_URL", "https://api.osv.dev"),
		readAPIKey:     strings.TrimSpace(os.Getenv("THEMIS_API_KEY")),

		nvdEnabled:            os.Getenv("THEMIS_NVD_ENABLED") == "1",
		nvdURL:                os.Getenv("THEMIS_NVD_URL"),
		nvdAPIKey:             os.Getenv("THEMIS_NVD_API_KEY"),
		nvdDiscovery:          os.Getenv("THEMIS_NVD_DISCOVERY") == "1",
		nvdBackfillLimit:      envIntDefault("THEMIS_NVD_BACKFILL_LIMIT", app.DefaultBackfillLimit),
		nvdStaleAfter:         parseDurationDefault(os.Getenv("THEMIS_NVD_STALE_AFTER"), app.DefaultStaleAfter),
		nvdPollInterval:       parseDurationDefault(os.Getenv("THEMIS_NVD_POLL_INTERVAL"), 6*time.Hour),
		reattributeInterval:   parseDurationDefault(os.Getenv("THEMIS_REATTRIBUTE_INTERVAL"), 6*time.Hour),
		rediscoveryEnabled:    os.Getenv("THEMIS_REDISCOVERY_ENABLED") != "0",
		rediscoveryInterval:   parseDurationDefault(os.Getenv("THEMIS_REDISCOVERY_INTERVAL"), time.Hour),
		rediscoveryStaleAfter: parseDurationDefault(os.Getenv("THEMIS_REDISCOVERY_STALE_AFTER"), app.DefaultRediscoveryStaleAfter),
		// The default is resolved HERE, not left to the service's internal fallback: this value
		// is what the startup line logs, and a log that says 0 while the service means 3 is the
		// misleading-telemetry class NVD-WATCH-1 exists to prevent (measured live 2026-08-13:
		// the first deployed startup line printed releases_per_sweep=0).
		rediscoveryLimit: envIntDefault("THEMIS_REDISCOVERY_LIMIT", app.DefaultRediscoveryLimit),

		verdictInferredBridgeOff: os.Getenv("THEMIS_VERDICT_INFERRED_BRIDGE") == "0",
		fanoutSuspectAt:          envIntDefault("THEMIS_CORRELATION_FANOUT_SUSPECT_AT", 50),
		reverdictInterval:        parseDurationDefault(os.Getenv("THEMIS_REVERDICT_INTERVAL"), app.DefaultReverdictInterval),
		reverdictBatch:           envIntDefault("THEMIS_REVERDICT_BATCH", app.DefaultReverdictBatch),
		reclassifyInterval:       parseDurationDefault(os.Getenv("THEMIS_RECLASSIFY_INTERVAL"), app.DefaultReclassifyInterval),
		reclassifyBatch:          envIntDefault("THEMIS_RECLASSIFY_BATCH", app.DefaultReclassifyBatch),
		assessmentLockTimeout:    os.Getenv("THEMIS_KNOWLEDGE_ASSESSMENT_LOCK_TIMEOUT"),
		assessmentDiscards:       os.Getenv("THEMIS_KNOWLEDGE_ASSESSMENT_MAX_DISCARDS"),
		inputLockTimeout:         os.Getenv("THEMIS_KNOWLEDGE_INPUT_LOCK_TIMEOUT"),

		sigEnabled:      os.Getenv("THEMIS_EPSSKEV_ENABLED") == "1",
		epssURL:         envDefault("THEMIS_EPSS_URL", "https://epss.cyentia.com/epss_scores-current.csv.gz"),
		kevURL:          envDefault("THEMIS_KEV_URL", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"),
		exploitDBURL:    envDefault("THEMIS_EXPLOITDB_URL", "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"),
		sigPollInterval: parseDurationDefault(os.Getenv("THEMIS_EPSSKEV_POLL_INTERVAL"), 24*time.Hour),

		redhatEnabled:      os.Getenv("THEMIS_REDHAT_ENABLED") == "1",
		redhatURL:          os.Getenv("THEMIS_REDHAT_URL"),
		redhatChangesURL:   os.Getenv("THEMIS_REDHAT_CHANGES_URL"),
		redhatPollInterval: parseDurationDefault(os.Getenv("THEMIS_REDHAT_POLL_INTERVAL"), 12*time.Hour),

		cveorgEnabled:      os.Getenv("THEMIS_CVEORG_ENABLED") == "1",
		cveorgURL:          os.Getenv("THEMIS_CVEORG_URL"),
		registryURL:        envDefault("THEMIS_REGISTRY_URL", "http://localhost:8082"),
		cveorgPollInterval: parseDurationDefault(os.Getenv("THEMIS_CVEORG_POLL_INTERVAL"), 24*time.Hour),

		psirtIngestEnabled: os.Getenv("THEMIS_PSIRT_INGEST_ENABLED") == "1",
		psirtAdvisories:    advisoryVendors(os.Getenv("THEMIS_PSIRT_ADVISORIES")),
		psirtBackfillDays:  envIntDefault("THEMIS_PSIRT_BACKFILL_DAYS", app.DefaultPSIRTBackfillDays),
		psirtLookbackDays:  envIntDefault("THEMIS_PSIRT_RECONCILE_LOOKBACK_DAYS", app.DefaultPSIRTReconcileLookbackDays),
		psirtEnrichLimit:   envIntDefault("THEMIS_PSIRT_ENRICH_LIMIT", app.DefaultPSIRTEnrichLimit),
		psirtGatherLimit:   envCountOrOff("THEMIS_PSIRT_GATHER_LIMIT", app.DefaultPSIRTGatherLimit),
		psirtWarmInterval:  loopInterval(os.Getenv("THEMIS_PSIRT_WARM_INTERVAL"), defaultPSIRTWarmInterval),
		psirtMatchInterval: loopInterval(os.Getenv("THEMIS_PSIRT_MATCH_INTERVAL"), defaultPSIRTMatchInterval),
		psirtPollInterval:  parseDurationDefault(os.Getenv("THEMIS_PSIRT_POLL_INTERVAL"), 12*time.Hour),
		governanceURL:      envDefault("THEMIS_GOVERNANCE_URL", "http://localhost:8083"),
		psirtHistoryFrom:   historyDay(os.Getenv("THEMIS_PSIRT_HISTORY_FROM")),
		psirtRetainMonths:  envCountOrOff("THEMIS_PSIRT_RETAIN_MONTHS", app.DefaultPSIRTRetainMonths),

		alpineEnabled:      os.Getenv("THEMIS_ALPINE_ENABLED") == "1",
		alpineURL:          os.Getenv("THEMIS_ALPINE_URL"),
		alpineBranches:     splitCSV(envDefault("THEMIS_ALPINE_BRANCHES", "v3.18,v3.19,v3.20,v3.21,v3.22")),
		alpinePollInterval: parseDurationDefault(os.Getenv("THEMIS_ALPINE_POLL_INTERVAL"), 12*time.Hour),

		rockyEnabled:       os.Getenv("THEMIS_ROCKY_ENABLED") == "1",
		rockyURL:           os.Getenv("THEMIS_ROCKY_URL"),
		rockyPollInterval:  parseDurationDefault(os.Getenv("THEMIS_ROCKY_POLL_INTERVAL"), 12*time.Hour),
		rockyBackfillLimit: envIntDefault("THEMIS_ROCKY_BACKFILL_LIMIT", app.DefaultBackfillLimit),

		vexfeedEnabled:      os.Getenv("THEMIS_VEXFEED_ENABLED") == "1",
		vexfeedURLs:         splitCSV(os.Getenv("THEMIS_VEXFEED_URLS")),
		vexfeedPollInterval: parseDurationDefault(os.Getenv("THEMIS_VEXFEED_POLL_INTERVAL"), 12*time.Hour),

		busDSN:            os.Getenv("THEMIS_BUS_DATABASE_DSN"),
		busMigrate:        os.Getenv("THEMIS_BUS_MIGRATE") == "1",
		busMigrationsPath: envDefault("THEMIS_BUS_MIGRATIONS", eventbus.DefaultMigrationsPath),

		authDSN:      os.Getenv("THEMIS_AUTH_DATABASE_DSN"),
		authRequired: os.Getenv("THEMIS_AUTH_REQUIRED") == "1",
	}
}

func main() {
	cfg := loadConfig()
	ctx := context.Background()

	logger, shutdownObs, err := observability.Setup(ctx, observability.ConfigFromEnv("knowledge"))
	if err != nil {
		log.Fatalf("knowledge: observability: %v", err)
	}
	defer func() { _ = shutdownObs(context.Background()); _ = logger.Sync() }()

	if cfg.dsn == "" {
		logger.Error("startup aborted: THEMIS_DATABASE_DSN is required")
		os.Exit(1)
	}
	if cfg.migrate {
		if err := applyMigrations(cfg.dsn, cfg.migrationsPath); err != nil {
			logger.Error("migrate failed", observability.Err(err))
			os.Exit(1)
		}
	}

	pool, err := health.OpenPool(ctx, cfg.dsn, cfg.dbPoolMax)
	if err != nil {
		logger.Error("db pool failed", observability.Err(err))
		os.Exit(1)
	}
	defer pool.Close()
	logger.Info("db pool bounded", observability.Int("max_conns", cfg.dbPoolMax), observability.Int("side_pool_max_conns", health.SidePoolMax))

	busPool, closeBus := openBus(ctx, cfg, logger)
	defer closeBus()

	var publisher store.Publisher = logPublisher{logger}
	if busPool != nil {
		publisher = eventbus.NewPublisher(busPool)
	}

	bounds, err := assessmentBounds(cfg)
	if err != nil {
		logger.Error("startup aborted: an assessment bound is not usable", observability.Err(err))
		os.Exit(1)
	}

	kn := wiring.Wire(pool, cfg.evidenceURL, cfg.osvURL, cfg.readAPIKey, publisher, wiring.NVDConfig{
		Enabled:       cfg.nvdEnabled,
		BackfillLimit: cfg.nvdBackfillLimit,
		StaleAfter:    cfg.nvdStaleAfter,
		BaseURL:       cfg.nvdURL,
		APIKey:        cfg.nvdAPIKey,
		Discovery:     cfg.nvdDiscovery,
		// 180s, not 60s. A single 2000-record NVD page was measured at 5.2 MB / 83.6 seconds on
		// 2026-08-07 — server-side generation time, not throttling — so the old 60s ceiling
		// killed the request mid-body and failed the whole poll.
		HTTP: &http.Client{Timeout: 180 * time.Second},
	}, wiring.SignalsConfig{
		Enabled:      cfg.sigEnabled,
		EPSSURL:      cfg.epssURL,
		KEVURL:       cfg.kevURL,
		ExploitDBURL: cfg.exploitDBURL,
		HTTP:         &http.Client{Timeout: 120 * time.Second},
	}, wiring.RedHatConfig{
		Enabled:    cfg.redhatEnabled,
		BaseURL:    cfg.redhatURL,
		ChangesURL: cfg.redhatChangesURL,
		// 60s, not 30s: beside the small per-CVE docs, the D10 gate fetches the whole VEX
		// changes.csv (~3.6 MB measured 2026-08-27) once per sweep.
		HTTP: &http.Client{Timeout: 60 * time.Second},
	}, wiring.AlpineConfig{
		Enabled:  cfg.alpineEnabled,
		BaseURL:  cfg.alpineURL,
		Branches: cfg.alpineBranches,
		// 60s, not 30s: a sweep fetches whole branch DBs (a few MB each), not one small per-CVE doc.
		HTTP: &http.Client{Timeout: 60 * time.Second},
	}, wiring.RockyConfig{
		Enabled:       cfg.rockyEnabled,
		BaseURL:       cfg.rockyURL,
		BackfillLimit: cfg.rockyBackfillLimit,
		// 120s, not 30s: the RXSA page is small (335 KB measured 2026-08-27) but the errata
		// service can be slow to first byte, and the first live sweep hit the 30s ceiling
		// mid-handshake from a slower egress — the NVD lesson again: server/network time,
		// not payload size, so the fix is patience, not a smaller page.
		HTTP: &http.Client{Timeout: 120 * time.Second},
	}, wiring.VexfeedConfig{
		Enabled:  cfg.vexfeedEnabled,
		BaseURLs: cfg.vexfeedURLs,
		HTTP:     &http.Client{Timeout: 30 * time.Second},
	}, wiring.RediscoveryConfig{
		StaleAfter: cfg.rediscoveryStaleAfter,
		Limit:      cfg.rediscoveryLimit,
	}, wiring.VerdictConfig{
		DisableInferredBridge: cfg.verdictInferredBridgeOff,
		FanoutSuspectAt:       cfg.fanoutSuspectAt,
		ReverdictBatch:        cfg.reverdictBatch,
		ReclassifyBatch:       cfg.reclassifyBatch,
		AssessmentLockTimeout: bounds.assessment,
		InputLockTimeout:      bounds.input,
		MaxDiscards:           bounds.discards,
	}, wiring.CVEOrgConfig{
		Enabled: cfg.cveorgEnabled,
		BaseURL: cfg.cveorgURL,
		HTTP:    &http.Client{Timeout: 30 * time.Second},
	}, wiring.PSIRTConfig{
		RegistryURL: cfg.registryURL,
		CVEOrgURL:   cfg.cveorgURL,
		HTTP:        &http.Client{Timeout: 30 * time.Second},

		IngestEnabled:         cfg.psirtIngestEnabled,
		RedHatAdvisories:      slices.Contains(cfg.psirtAdvisories, feed.RedHatAdvisorySourceName),
		BackfillDays:          cfg.psirtBackfillDays,
		ReconcileLookbackDays: cfg.psirtLookbackDays,
		PollInterval:          cfg.psirtPollInterval,
		EnrichLimit:           cfg.psirtEnrichLimit,
		GatherLimit:           cfg.psirtGatherLimit,
		GovernanceURL:         cfg.governanceURL,
		RetainMonths:          cfg.psirtRetainMonths,
		HistoryFrom:           cfg.psirtHistoryFrom,
	})

	// Whether the Evidence read seam carries a credential is the difference between a working
	// pipeline and a 401 loop on an auth-enabled estate, so it is said once at startup — as a
	// BOOLEAN. The key itself is never logged.
	logger.Info("evidence read seam",
		observability.String("evidence_url", cfg.evidenceURL),
		observability.Bool("api_key_set", cfg.readAPIKey != ""))

	// The judging-generation fence (EDR-PSIRT-02 D9), BEFORE any worker. The binary's generation
	// is a claim; the fence row is the authority. A process the fence refuses still starts and
	// serves reads — it judges nothing, because the estate is on other judging logic.
	assesses := startFence(ctx, kn.Fence, logger.Component("verdict-fence"))
	logger.Info("assessment bounds (EDR-PSIRT-02 D9)",
		observability.String("assessment_lock_timeout", bounds.assessment.String()),
		observability.String("input_lock_timeout", bounds.input.String()),
		observability.Int("max_discards", kn.Reverdict.MaxDiscards()))

	go relayLoop(kn.Relay, logger.Component("relay"))

	// The re-verdict loop (EDR-VERDICT-01 D6): the interval is the catch-up backstop; the
	// fix-folding feed loops below Nudge() it the moment a tick folds something, so real card
	// news reaches existing match rows in seconds, not half a day.
	// The D6 ingest reporter (EDR-IDENTITY-01): the app ring never logs, so the per-ingest
	// outcome counts leave through a port and land here, where the logger lives.
	kn.Scanner.WithIngestReporter(ingestLogger{logger.Component("scanner-ingest")})
	// OBS-CORR-1: a long correlation says where it is. The app reports every component; this
	// reporter turns that into one line per 50 components or 30 s, plus the last.
	kn.Correlation.WithProgressReporter(newProgressLogger(logger.Component("correlation"), 50, 30*time.Second))
	if assesses {
		go reverdictLoop(kn.Reverdict, cfg.reverdictInterval, logger.Component("reverdict"))
		logger.Info("re-verdict sweep enabled (EDR-VERDICT-01 D6)",
			observability.String("interval", cfg.reverdictInterval.String()),
			observability.Int("rows_per_sweep", cfg.reverdictBatch))
	}
	go reclassifyLoop(kn.Reclassify, cfg.reclassifyInterval, logger.Component("reclassify"))
	go retireLoop(kn.Retire, logger.Component("retire"))

	// Re-attribution (KN-FIX-2). Always on: it needs no feed the node is not already using.
	if kn.Reattribute != nil {
		go reattributeLoop(kn.Reattribute, cfg.reattributeInterval, logger.Component("reattribute"), kn.Reverdict.Nudge)
	}

	// The one-time range repair (KN-GO-3). Opt-in, runs once, says what it did; the operator
	// who set the variable is waiting for exactly these two numbers.
	if os.Getenv("THEMIS_KNOWLEDGE_REPAIR_RANGES") == "1" {
		go func() {
			rl := logger.Component("range-repair")
			rl.Info("range repair starting (THEMIS_KNOWLEDGE_REPAIR_RANGES=1)")
			res, err := kn.RangeRepair.Run(ctx)
			if err != nil {
				rl.Error("range repair aborted", observability.Err(err),
					observability.Int("cards", res.Cards), observability.Int("repaired", res.Repaired))
				return
			}
			rl.Info("range repair done — unset THEMIS_KNOWLEDGE_REPAIR_RANGES before the next restart",
				observability.Int("cards", res.Cards), observability.Int("repaired", res.Repaired))
		}()
	}

	if !assesses {
		// Re-discovery records verdicts for the CVEs it finds, so it is an assessment worker.
		logger.Warn("re-discovery sweep NOT started: this process does not assess (verdict fence)")
	} else if cfg.rediscoveryEnabled {
		go rediscoveryLoop(kn.Rediscovery, cfg.rediscoveryInterval, logger.Component("rediscovery"))
		logger.Info("re-discovery sweep enabled (KN-RECOR-1)",
			observability.String("interval", cfg.rediscoveryInterval.String()),
			observability.String("stale_after", cfg.rediscoveryStaleAfter.String()),
			observability.Int("releases_per_sweep", cfg.rediscoveryLimit))
	} else {
		logger.Warn("re-discovery sweep DISABLED — a CVE published after a release's last upload will not reach its inventory until the next upload")
	}

	// Scheduled NVD enrichment (D5/D5a): fetches each carded CVE by id and folds authoritative
	// CVSS/severity onto its card. Off unless THEMIS_NVD_ENABLED=1.
	if kn.Backfill != nil {
		go backfillLoop("nvd", kn.Backfill, kn.Health, cfg.nvdPollInterval, logger.Component("nvd"), kn.Reverdict.Nudge)
		logger.Info("nvd per-CVE enrichment enabled",
			observability.String("interval", cfg.nvdPollInterval.String()),
			observability.Int("cves_per_sweep", cfg.nvdBackfillLimit),
			observability.String("stale_after", cfg.nvdStaleAfter.String()))
	}

	// Scheduled exploit-signal enrichment (D5): folds EPSS/KEV/public-exploit onto already-carded
	// CVEs. Off unless THEMIS_EPSSKEV_ENABLED=1.
	if kn.Signals != nil {
		go signalLoop(kn.Signals, kn.Health, cfg.sigPollInterval, logger.Component("signals"))
		logger.Info("exploit-signal enrichment enabled", observability.String("interval", cfg.sigPollInterval.String()))
	}

	// Scheduled Red Hat vendor feed (D5, parity B3): folds vendor severity + not_affected
	// applicability onto already-carded CVEs (covers RHEL/Rocky/Alma). Off unless THEMIS_REDHAT_ENABLED=1.
	if kn.RedHat != nil {
		go redhatLoop(kn.RedHat, kn.Health, cfg.redhatPollInterval, logger.Component("redhat"), kn.Reverdict.Nudge)
		logger.Info("red hat vendor feed enabled", observability.String("interval", cfg.redhatPollInterval.String()))
	}

	// Scheduled CVE.org feed (EDR-SCORING-01 S2): records the CNA's and every ADP's CVSS ratings
	// of already-carded CVEs as source truth. No Proposal, so no headline changes. Off unless
	// THEMIS_CVEORG_ENABLED=1.
	if kn.CVEOrg != nil {
		go cveorgLoop(kn.CVEOrg, kn.Health, cfg.cveorgPollInterval, logger.Component("cveorg"))
		logger.Info("cve.org feed enabled", observability.String("interval", cfg.cveorgPollInterval.String()))
	}

	// Scheduled Alpine secdb feed (D5, EDR-VEX-01 D7): folds fixed apk version bounds onto
	// already-carded CVEs — the one distro that had correlation but no vendor fix data (GUI-2).
	// Off unless THEMIS_ALPINE_ENABLED=1.
	if kn.Alpine != nil {
		go alpineLoop(kn.Alpine, kn.Health, cfg.alpinePollInterval, logger.Component("alpine"), kn.Reverdict.Nudge)
		logger.Info("alpine secdb feed enabled",
			observability.Int("branches", len(cfg.alpineBranches)), observability.String("interval", cfg.alpinePollInterval.String()))
	}

	// Scheduled Rocky RXSA errata feed (D5, EDR-VEX-01 D11): folds SIG/Rocky-exclusive fixed
	// NEVRAs onto already-carded CVEs — the one Rocky gap the clone-covering Red Hat feed cannot
	// reach (GUI-5). Off unless THEMIS_ROCKY_ENABLED=1.
	if kn.Rocky != nil {
		go rockyLoop(kn.Rocky, kn.Health, cfg.rockyPollInterval, logger.Component("rocky"), kn.Reverdict.Nudge)
		logger.Info("rocky rxsa errata feed enabled", observability.String("interval", cfg.rockyPollInterval.String()))
	}
	// The per-CVE RLSA fix-bound sweep (KN-MODULE-4), on the same flag and cadence as the RXSA
	// walk above. RLSA is the only source stating a MODULAR package's fix as a real build — Red
	// Hat's CVE record gives the module stream name, which bounds nothing — so without this a
	// PATCHED modular build can never clear the vendor-fix verdict.
	if kn.RockyErrata != nil {
		go backfillLoop("rocky-errata", kn.RockyErrata, kn.Health, cfg.rockyPollInterval,
			logger.Component("rocky-errata"), kn.Reverdict.Nudge)
		logger.Info("rocky rlsa fix-bound sweep enabled",
			observability.String("interval", cfg.rockyPollInterval.String()),
			observability.Int("cves_per_sweep", cfg.rockyBackfillLimit))
	}

	// Scheduled generic CSAF-VEX vendor feed (D5, parity B4): folds not_affected applicability from
	// the configured vendor feeds onto already-carded CVEs. Off unless THEMIS_VEXFEED_ENABLED=1.
	if kn.Vexfeed != nil {
		go vexfeedLoop(kn.Vexfeed, kn.Health, cfg.vexfeedPollInterval, logger.Component("vexfeed"))
		logger.Info("csaf-vex vendor feed enabled",
			observability.Int("bases", len(cfg.vexfeedURLs)), observability.String("interval", cfg.vexfeedPollInterval.String()))
	}

	// The PSIRT ingest worker (EDR-PSIRT-02 I1): stores the world's CVE records so the PSIRT
	// alert reads a stored index instead of walking NVD on a page view. Off unless
	// THEMIS_PSIRT_INGEST_ENABLED=1 — and said so either way, because "not fed" and "nothing
	// published" must not look alike.
	if kn.PSIRTIngest != nil {
		go psirtIngestLoop(kn.PSIRTIngest, kn.PSIRTHistory, "psirt-nvd", cfg.psirtPollInterval, logger.Component("psirt-ingest"))
		if kn.PSIRTHistory != nil {
			logger.Info("psirt history run enabled", observability.String("back_to", cfg.psirtHistoryFrom.Format("2006-01-02")))
		} else if raw := strings.TrimSpace(os.Getenv("THEMIS_PSIRT_HISTORY_FROM")); raw != "" {
			logger.Warn("THEMIS_PSIRT_HISTORY_FROM is not a day (YYYY-MM-DD); no history run", observability.String("value", raw))
		}
		logger.Info("psirt ingest worker enabled",
			observability.String("interval", cfg.psirtPollInterval.String()),
			observability.Int("backfill_days", cfg.psirtBackfillDays),
			observability.Int("reconcile_lookback_days", cfg.psirtLookbackDays),
			observability.Bool("nvd_api_key_set", strings.TrimSpace(cfg.nvdAPIKey) != ""))
		// The enrichment queue (I2) runs under the same switch: it fills what NVD left open, so
		// it has nothing to do on a node whose index is not fed.
		go psirtEnrichLoop(kn.PSIRTEnrich, cfg.psirtEnrichLimit, logger.Component("psirt-enrich"))
		logger.Info("psirt enrichment queue enabled", observability.Int("limit_per_pass", cfg.psirtEnrichLimit))
		// Vendor advisories as one more source (I7): its own opt-in, because it is another
		// outbound host. A name the node does not know is said, never read as "off".
		if kn.PSIRTAdvisories != nil {
			go psirtIngestLoop(kn.PSIRTAdvisories, nil, "psirt-redhat", cfg.psirtPollInterval, logger.Component("psirt-advisories"))
			logger.Info("psirt vendor advisories enabled", observability.String("vendor", feed.RedHatAdvisorySourceName),
				observability.String("interval", cfg.psirtPollInterval.String()))
		} else {
			logger.Info("psirt vendor advisories DISABLED — no advisory starts an alert (set THEMIS_PSIRT_ADVISORIES=redhat)")
		}
		for _, v := range cfg.psirtAdvisories {
			if v != feed.RedHatAdvisorySourceName {
				logger.Warn("THEMIS_PSIRT_ADVISORIES names a vendor this node cannot read; it is ignored",
					observability.String("vendor", v), observability.String("known", feed.RedHatAdvisorySourceName))
			}
		}
	} else {
		logger.Info("psirt ingest worker DISABLED — the PSIRT alert lists only what an earlier run stored (set THEMIS_PSIRT_INGEST_ENABLED=1)")
	}

	// The background matching (EDR-PSIRT-02 I3): ties the world index to the products'
	// components and stores each tie, so that a page read walks no inventory.
	if cfg.psirtMatchInterval > 0 {
		// What follows a match (step I4 part 2) runs after each matching pass: the cards the
		// matches wait for are fetched and the engine judges them. It records verdicts, so a
		// process the verdict fence holds out ties and does not judge.
		judge := kn.PSIRTJudge
		if !assesses {
			judge = nil
			logger.Warn("psirt matches are NOT judged: this process does not assess (verdict fence); the matching still runs")
		} else {
			logger.Info("psirt matches are judged after each matching pass",
				observability.Int("card_fetches_per_pass", kn.PSIRTGatherLimit),
				observability.Bool("automatic_fetch", kn.PSIRTGatherLimit > 0))
		}
		go psirtMatchLoop(kn.PSIRTMatch, judge, kn.PSIRTNudged, cfg.psirtMatchInterval, logger.Component("psirt-match"))
		logger.Info("psirt matching enabled", observability.String("interval", cfg.psirtMatchInterval.String()))
	} else {
		logger.Info("psirt matching DISABLED — the PSIRT alert shows only the matches an earlier pass stored (THEMIS_PSIRT_MATCH_INTERVAL)")
	}

	// The retention of the PSIRT index (PSIRT-RETAIN-1): once a day, and only with Governance's
	// references in hand.
	if kn.PSIRTRetain != nil {
		go psirtRetainLoop(kn.PSIRTRetain, logger.Component("psirt-retain"))
		logger.Info("psirt index retention enabled", observability.Int("months", cfg.psirtRetainMonths),
			observability.String("governance_url", cfg.governanceURL))
	} else {
		logger.Info("psirt index retention DISABLED — nothing is pruned (THEMIS_PSIRT_RETAIN_MONTHS, THEMIS_GOVERNANCE_URL)")
	}

	// The answer of the Overview's opening view is prepared ahead of a page read
	// (PSIRT-COLD-READ-1).
	if cfg.psirtWarmInterval > 0 {
		go psirtWarmLoop(kn.PSIRTWarm, cfg.psirtWarmInterval, logger.Component("psirt-warm"))
		logger.Info("psirt alert warm-up enabled", observability.String("interval", cfg.psirtWarmInterval.String()))
	} else {
		logger.Info("psirt alert warm-up DISABLED — the first page read computes the answer itself (THEMIS_PSIRT_WARM_INTERVAL)")
	}

	// The bus reader drives correlation off the Evidence stream (EB-07/08). Without a bus it
	// is disabled — correlation then only runs via direct calls (dev).
	if busPool != nil && !assesses {
		// Correlation and scanner intake record verdicts. The cursor does not move while the
		// reader is off, so every envelope waits on the bus for a process that may judge it.
		logger.Warn("evidence-stream reader NOT started: this process does not assess (verdict fence); uploads wait on the bus")
	} else if busPool != nil {
		reader := inbound.Subscription.NewReader(busPool, logger.Component("reader"),
			// A committed envelope may be a new SBOM whose correlation just completed: the
			// matching is asked for a pass now, so the new inventory meets the index today
			// (EDR-PSIRT-02 D5 item 4). After the commit, or the pass would not see the rows.
			store.NewInboxConsumer(pool, kn.Consumer).WithLockTimeout(bounds.input).WithAfterCommit(kn.PSIRTNudge))
		go readerLoop(reader, logger.Component("reader"))
		logger.Info("evidence-stream reader enabled")
	} else {
		logger.Info("event bus not configured; correlation reader disabled")
	}

	router := chi.NewRouter()
	router.Use(observability.RequestLogger(logger))
	// Operational metrics, OUTSIDE the authenticated /api/v1 group: this is data for the
	// platform's own scraper, carries no business content, and gating it would mean handing
	// scrape credentials to monitoring.
	router.Handle("/metrics", observability.Default().Handler())
	// Liveness + readiness, outside /api/v1 like /metrics (R6/F5): /healthz says the process
	// serves; /readyz says it can actually answer — DB reachable, migrations present, and the
	// stored credential still valid on a FRESH connection (pooled connections survive a
	// password rotation, so every node reports healthy until they all fail at the next restart).
	credWatch := health.NewCredentialWatch(health.PgxDialer(cfg.dsn), 0, func(err error) {
		logger.Error("db credentials are STALE: fresh connections fail; pooled connections keep serving until the next restart", observability.Err(err))
	})
	go credWatch.Run(ctx)
	router.Get("/healthz", health.Healthz())
	router.Get("/readyz", health.Readyz(
		health.PoolCheck("db", pool),
		health.ExecCheck("migrations", pool, "SELECT version FROM schema_migrations LIMIT 1"),
		credWatch.Check("db-credentials"),
	))
	closeAuth := authedMount(ctx, router, cfg, logger, kn.Handler)
	defer closeAuth()
	if cfg.devPurge {
		router.Delete("/dev/knowledge", func(w http.ResponseWriter, r *http.Request) {
			if err := kn.Store.Purge(r.Context()); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		})
		logger.Info("DEV purge route enabled (DELETE /dev/knowledge)")
	}

	logger.Info("listening", observability.String("addr", cfg.addr))
	if err := http.ListenAndServe(cfg.addr, router); err != nil {
		logger.Error("server failed", observability.Err(err))
		os.Exit(1)
	}
}

// relayLoop drains the transactional outbox on a fixed cadence, publishing Faultline facts.
func relayLoop(relay *store.Relay, logger *observability.Logger) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		if _, err := relay.DeliverPending(context.Background()); err != nil {
			logger.Error("relay failed", observability.Err(err))
		}
	}
}

// recordFeed records a scheduled feed poll's outcome into feed-health (B1): a success when
// pollErr is nil, otherwise a failure, tagged with the source's intelligence tier. A recording
// error is logged, never fatal — health is observability, not the pipeline.
func recordFeed(health *app.FeedHealthService, source string, pollErr error, logger *observability.Logger) {
	var rerr error
	if pollErr != nil {
		rerr = health.RecordFailure(context.Background(), source, feed.TierFor(source))
	} else {
		rerr = health.RecordSuccess(context.Background(), source, feed.TierFor(source))
	}
	if rerr != nil {
		logger.Error("record feed health failed", observability.String("source", source), observability.Err(rerr))
	}
}

// watchLoop runs the scheduled NVD modified-since watch: one poll shortly after startup, then
// every interval. It enriches already-carded CVEs with authoritative NVD CVSS/severity; a
// failure is logged and retried next tick (the watermark only advances on a clean pass).
// rediscoveryLoop re-runs the discovery fan-out for the stalest correlated releases
// (KN-RECOR-1), so a CVE published after a release's last upload still reaches its inventory
// — the static-estate blind spot where every dashboard stayed green while the estate went
// blind. Bounded per sweep and idempotent end to end (correlation converges; matches dedup),
// so the cadence is cheap on a quiet estate.
func rediscoveryLoop(rs *app.RediscoveryService, interval time.Duration, logger *observability.Logger) {
	sweep := func() {
		swept, matches, err := rs.Sweep(context.Background())
		if err != nil {
			logger.Error("re-discovery sweep failed", observability.Err(err))
			return
		}
		// Logged on every sweep including zero: "nothing was stale" and "the sweep stopped
		// working" must not look alike (the NVD-WATCH-1 reasoning). A non-zero match count is
		// the headline event — a CVE reached inventory nobody re-uploaded.
		logger.Info("re-discovery sweep complete",
			observability.Int("releases", swept), observability.Int("new_matches", matches))
	}
	sweep()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for range ticker.C {
		sweep()
	}
}

// ingestLogger surfaces the outcome of one scanner-report ingest (EDR-IDENTITY-01 D6).
//
// Every count on one line, on every ingest including a clean one. Two of these were invisible
// before: `unresolved` did not exist, and `skipped` was computed and never logged at all
// (KN-SCAN-OBS-1) — so a report that half-translated looked exactly like one that fully
// ingested. A non-zero `unresolved` is the headline: those observations named a component whose
// identity could not be established, they are NOT bystanders, and they do not reach the posture.
// progressLogger is the correlation progress reporter (OBS-CORR-1). A 555-component SBOM took
// ~4.5 min to correlate on the estate, and for that whole time the bus cursor stood still —
// it advances only when Handle returns — so an operator comparing the cursor with max(seq) saw
// a stall. One line every `every` components or `interval`, whichever first, and always the
// last component, names the release, the evidence and done/total, so a running correlation
// reads as running.
type progressLogger struct {
	log      *observability.Logger
	every    int
	interval time.Duration
	mu       sync.Mutex
	last     map[string]time.Time // per (release, evidence): when the last line went out
	now      func() time.Time
}

func newProgressLogger(log *observability.Logger, every int, interval time.Duration) *progressLogger {
	if every <= 0 {
		every = 50
	}
	if interval <= 0 {
		interval = 30 * time.Second
	}
	return &progressLogger{log: log, every: every, interval: interval, last: map[string]time.Time{}, now: time.Now}
}

func (l *progressLogger) CorrelationProgress(p app.CorrelationProgress) {
	key := p.ReleaseID + "|" + p.EvidenceID
	now := l.now()
	l.mu.Lock()
	first := p.Done == 1
	due := p.Done == p.Total || p.Done%l.every == 0 || now.Sub(l.last[key]) >= l.interval
	if first {
		l.last[key] = now // the first component starts the clock; it is not itself a line
		due = p.Done == p.Total
	}
	if due {
		l.last[key] = now
		if p.Done == p.Total {
			delete(l.last, key)
		}
	}
	l.mu.Unlock()
	if !due {
		return
	}
	l.log.Info("correlation progress",
		observability.String("release_id", p.ReleaseID),
		observability.String("evidence_id", p.EvidenceID),
		observability.Int("done", p.Done),
		observability.Int("total", p.Total),
		observability.Int("matches", p.Matches),
		observability.Bool("complete", p.Done == p.Total))
}

type ingestLogger struct{ log *observability.Logger }

func (l ingestLogger) ScannerIngest(releaseID, evidenceID string, recorded, items, skipped, unresolved int) {
	l.log.Info("scanner report ingested",
		observability.String("release_id", releaseID),
		observability.String("evidence_id", evidenceID),
		observability.Int("recorded", recorded),
		observability.Int("items", items),
		observability.Int("skipped", skipped),
		observability.Int("unresolved", unresolved))
}

// retireLoop runs the duplicate-identity repair once at startup and then leaves it alone
// (KN-SCAN-4(b)).
//
// Deliberately NOT on a ticker. This is a REPAIR of a bounded, measured population — 87 rows of
// one component, every one with its canonical twin already recorded — not a standing
// reconciliation. The forward fix (EDR-IDENTITY-01) means no new duplicates of this shape are
// created, so a recurring sweep would query for work that cannot appear. It drains while batches
// come back full, then stops; the listing excludes retired rows, so a restart re-runs it for
// free and finds nothing.
func retireLoop(rs *app.RetireService, logger *observability.Logger) {
	time.Sleep(40 * time.Second) // after the other two sweeps' settle windows
	for {
		retired, full, err := rs.Sweep(context.Background())
		if err != nil {
			logger.Error("duplicate-identity repair failed", observability.Err(err))
			return
		}
		// Logged including zero: on a healthy estate this says "nothing to repair", which is
		// the answer an operator wants after deploying a repair.
		logger.Info("duplicate-identity repair complete", observability.Int("retired", retired))
		if !full || retired == 0 {
			return
		}
	}
}

// reverdictLoop re-judges match rows whose verdict stamps lag — their card's version (new data)
// or the judgement-logic generation (new code, KN-VERDICT-2) — (EDR-VERDICT-01 D6):
// on the interval (the catch-up backstop that drains history — every pre-feature row starts at
// stamp 0), and immediately when a fix-folding feed loop nudges it after a tick that folded
// something. The sweep is self-targeting via the stamps and idempotent, so an extra wake-up is
// one cheap query; the vexfeed and signal loops do not nudge because they never fold fixes.
func reverdictLoop(rs *app.ReverdictService, interval time.Duration, logger *observability.Logger) {
	// One wake-up DRAINS rather than taking a single batch (KN-REVERDICT-1, measured
	// 2026-09-17). The generation stamp exists so a shipped verdict-rule change re-judges
	// promptly, and a single batch per tick defeats that: on the 12h default, 200 rows twice a
	// day is ~4 days for a 1569-row estate and far longer for a real one. The VM's 2m interval
	// masked it completely.
	//
	// The loop requires PROGRESS, not merely a full batch. Rows whose release is skipped (its
	// Evidence inventory unreadable) stay stale and UNSTAMPED, so a release that sorts early
	// with a batch's worth of rows would otherwise refill the same batch forever — a hot spin
	// during an Evidence outage, which is exactly when not to be hammering it. `rejudged > 0`
	// guarantees the stale set strictly shrinks, so the drain terminates.
	sweep := func() {
		for {
			report, err := rs.SweepBatch(context.Background())
			rejudged, changed, full := report.Rejudged, report.Changed, report.Full
			if errors.Is(err, app.ErrAssessmentFenced) {
				// The fence moved while this process was running: a newer binary advanced it, or
				// a person lowered it. Nothing was committed. This process keeps serving reads
				// and its sweeps keep saying so until it is replaced or restarted.
				logger.Error("re-verdict sweep REFUSED by the verdict fence: this binary's judging generation is not the estate's; nothing was written",
					observability.Err(err), observability.Int("generation", rs.Generation()))
				return
			}
			if err != nil {
				logger.Error("re-verdict sweep failed", observability.Err(err))
				return
			}
			if report.Discarded > 0 {
				// Rows whose inputs kept moving, or whose locks were not granted, MaxDiscards
				// times in a row (EDR-PSIRT-02 D9). They stay stale; the next sweep judges them
				// against whatever is current then. Persistent discards mean something holds
				// locks for seconds, which is the thing to look at.
				logger.Warn("re-verdict sweep left rows to the next sweep (assessment discarded)",
					observability.Int("discarded", report.Discarded), observability.Int("max_discards", rs.MaxDiscards()))
			}
			// Logged on every sweep including zero: "everything is current" and "the sweep
			// stopped working" must not look alike (NVD-WATCH-1). A non-zero `changed` is the
			// headline — an existing occurrence's verdict actually flipped (a clearance landing
			// on history is exactly the KN-VERDICT-1 event this loop exists for).
			logger.Info("re-verdict sweep complete",
				observability.Int("rejudged", rejudged), observability.Int("changed", changed),
				observability.Int("generation", rs.Generation()))
			if !full || rejudged == 0 {
				return
			}
		}
	}
	time.Sleep(20 * time.Second) // let the service settle before draining history
	sweep()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			sweep()
		case <-rs.NudgeC():
			sweep()
		}
	}
}

// reclassifyLoop re-announces the recorded matches of cards whose claim-class stamps lag
// (EDR-CORRELATION-01 D3/D4, KN-CLAIM-1). There is no nudge path: new carrier evidence is
// emitted INLINE by the fold that brought it, so this loop exists for the two things no fold
// signals — history (every pre-stamp card starts at generation 0) and a change to the
// classification rules themselves, which advances no card version and folds nothing.
//
// While a sweep comes back FULL there is more to drain, so it sweeps again immediately instead
// of waiting out the interval. That terminates because each batch stamps the cards it read, so
// the stale set strictly shrinks; a rule-generation bump therefore drains in consecutive
// sweeps rather than over days of interval ticks.
func reclassifyLoop(rs *app.ReclassifyService, interval time.Duration, logger *observability.Logger) {
	drain := func() {
		for {
			cards, occurrences, full, err := rs.Sweep(context.Background())
			if err != nil {
				logger.Error("re-classification sweep failed", observability.Err(err))
				return
			}
			// Logged on every sweep including zero: "everything is current" and "the sweep
			// stopped working" must not look alike (NVD-WATCH-1).
			logger.Info("re-classification sweep complete",
				observability.Int("cards", cards), observability.Int("occurrences", occurrences),
				observability.Int("generation", rs.Generation()))
			if !full {
				return
			}
		}
	}
	time.Sleep(30 * time.Second) // after the re-verdict sweep's own settle window
	drain()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for range ticker.C {
		drain()
	}
}

// reattributeLoop re-asks the discovery feeds about components already in the estate, so cards
// folded before fix-attribution existed gain it without waiting for a new SBOM (KN-FIX-2).
//
// It runs on the same cadence as the NVD sweep because it drains the same way: bounded per run,
// idempotent (the aggregate drops verbatim restatements), and self-terminating — once every card
// is attributed the query returns nothing and the sweep writes nothing. It is not gated behind a
// feature flag because it rides the always-on OSV discovery source, not an opt-in feed.
func reattributeLoop(rs *app.ReattributeService, interval time.Duration, logger *observability.Logger, nudge func()) {
	sweep := func() {
		n, err := rs.Sweep(context.Background())
		if err != nil {
			logger.Error("re-attribution sweep failed", observability.Err(err))
			return
		}
		// Logged on every sweep including zero: "everything is attributed" and "the sweep stopped
		// working" must not look alike (the same reasoning as NVD-WATCH-1).
		logger.Info("re-attribution sweep complete", observability.Int("folded", n))
		if n > 0 {
			// The immediate re-verdict path (EDR-VERDICT-01 D6): a fold that changed a card
			// made that card's match rows stale, and the nudged sweep finds exactly those
			// rows via their stamps. Coalescing and non-blocking.
			nudge()
		}
	}
	sweep()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for range ticker.C {
		sweep()
	}
}

// backfillLoop runs a per-CVE enrichment sweep on a fixed cadence (D5a). `source` names the
// feed in logs, health and metrics — NVD and the Rocky RLSA fix-bound sweep (KN-MODULE-4) share
// this loop because they share the shape: per-CVE, staleness-bounded, capped per sweep.
//
// Simpler than the window walk it replaces, because there is no window: each run asks the store
// which carded CVEs still lack an NVD Proposal, fetches those by id, and stops at the cap. There
// is no watermark to advance and therefore no way to skip — the queue IS the state, and a CVE
// stays on it until it is enriched.
func backfillLoop(source string, bf *app.BackfillService, health *app.FeedHealthService, interval time.Duration, logger *observability.Logger, nudge func()) {
	sweep := func() {
		n, err := bf.Enrich(context.Background())
		if err != nil {
			logger.Error(source+" enrichment sweep failed", observability.Err(err))
			recordFeed(health, source, err, logger)
			observability.Default().RecordFeedPoll(source, observability.FeedPollFailed)
			return
		}
		recordFeed(health, source, nil, logger)
		// Logged on EVERY sweep including a zero fold: an estate with nothing left to enrich and
		// a feed that has stopped working must not look alike (NVD-WATCH-1).
		logger.Info(source+" enrichment sweep complete", observability.Int("folded", n))
		if n > 0 {
			nudge() // immediate re-verdict on real card news (EDR-VERDICT-01 D6)
		}
		observability.Default().RecordFeedPoll(source, observability.FeedPollComplete)
		observability.Default().RecordFeedRecords(source, observability.FeedRecordsFolded, n)
	}
	time.Sleep(15 * time.Second) // let the service settle before the first sweep
	sweep()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for range ticker.C {
		sweep()
	}
}

// psirtIngestLoop runs the PSIRT ingest worker: one run shortly after startup, then one per
// interval. A failed run leaves its checkpoint where it was, so the next run starts at the same
// slice; it is tried again sooner (one minute, doubling up to the interval), never skipped.
// Every run is logged, a quiet one included: "nothing new" and "stopped working" must not look
// alike (the NVD-WATCH-1 reasoning).
func psirtIngestLoop(svc *app.PSIRTIngestService, history *app.PSIRTHistoryService, source string, interval time.Duration, logger *observability.Logger) {
	failures := 0
	time.Sleep(20 * time.Second) // let the service settle before the first run
	for {
		rep, err := svc.RunOnce(context.Background())
		fields := []observability.Field{
			observability.Int("slices", rep.Slices), observability.Int("read", rep.Read),
			observability.Int("created", rep.Created), observability.Int("revised", rep.Revised),
			observability.Int("unchanged", rep.Unchanged), observability.Int("history", rep.History+rep.Repeated),
			observability.Int("skipped_not_in_range", rep.Skipped),
			observability.Bool("first_backfill", rep.FirstBackfill), observability.Bool("reconciled", rep.Reconciled),
			observability.String("published_up_to", rep.PublishedUpTo.Format(time.RFC3339)),
			observability.String("changes_up_to", rep.ChangesUpTo.Format(time.RFC3339)),
		}
		if err != nil {
			failures++
			logger.Error("psirt ingest run failed; the checkpoint stays and the slice is tried again",
				append(fields, observability.Err(err), observability.Int("consecutive_failures", failures))...)
			observability.Default().RecordFeedPoll(source, observability.FeedPollFailed)
		} else {
			failures = 0
			logger.Info("psirt ingest run complete", fields...)
			observability.Default().RecordFeedPoll(source, observability.FeedPollComplete)
			observability.Default().RecordFeedRecords(source, observability.FeedRecordsFolded, rep.Created+rep.Revised)
		}
		wait := app.NextIngestDelay(interval, failures)
		// The history run goes after a good forward run, in the same loop, so the two walks
		// never write at once; while days remain, the next run comes a minute later.
		if history != nil && err == nil && psirtHistoryStep(history, logger) {
			wait = time.Minute
		}
		time.Sleep(wait)
	}
}

// psirtHistoryStep does one history run and writes its progress line. It reports whether days
// remain (or the run failed and should be tried again soon).
func psirtHistoryStep(history *app.PSIRTHistoryService, logger *observability.Logger) bool {
	rep, err := history.RunOnce(context.Background())
	fields := []observability.Field{
		observability.String("back_to", rep.Target.Format("2006-01-02")),
		observability.String("covered_from", rep.CoveredFrom.Format(time.RFC3339)),
		observability.Int("days_left", rep.DaysLeft), observability.Int("slices", rep.Slices),
		observability.Int("read", rep.Read), observability.Int("created", rep.Created), observability.Int("revised", rep.Revised),
		observability.Int("cveorg_requeued", rep.IdentityRequeued),
		observability.String("cveorg_requeued_at", rep.IdentityRequeuedAt.Format(time.RFC3339)),
	}
	switch {
	case err != nil:
		logger.Error("psirt history run failed; the covered start stays and the slice is read again", append(fields, observability.Err(err))...)
		return true
	case rep.Waiting:
		return false
	case rep.Slices > 0 || rep.IdentityRequeued > 0:
		logger.Info("psirt history run", append(fields, observability.Bool("done", rep.Done))...)
	}
	return !rep.Done
}

// historyDay reads THEMIS_PSIRT_HISTORY_FROM: a day, YYYY-MM-DD. Empty or unreadable is zero
// (no history run; the caller says so).
func historyDay(raw string) time.Time {
	d, err := time.Parse("2006-01-02", strings.TrimSpace(raw))
	if err != nil {
		return time.Time{}
	}
	return d
}

// advisoryVendors reads THEMIS_PSIRT_ADVISORIES: vendor names, comma-separated, in lower case,
// each once. Empty reads none.
func advisoryVendors(raw string) []string {
	var out []string
	for _, v := range strings.Split(raw, ",") {
		if v = strings.ToLower(strings.TrimSpace(v)); v != "" && !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}

// defaultPSIRTWarmInterval is under the five minutes an alert answer is kept, so the answer of
// the Overview's opening view never runs out between two warm-ups.
const defaultPSIRTWarmInterval = 4 * time.Minute

// psirtWarmTimeout bounds one warm-up: a read that hangs must not hold the next one back
// for ever.
const psirtWarmTimeout = 5 * time.Minute

// defaultPSIRTMatchInterval is how often the background matching runs. A new SBOM or a new
// world record shows its ties after at most this long.
const defaultPSIRTMatchInterval = 10 * time.Minute

// psirtMatchTimeout bounds one matching pass: a walk that hangs must not hold the next one
// back for ever. A pass that ran out of time changes nothing.
const psirtMatchTimeout = 10 * time.Minute

// loopInterval reads the period of a background loop: "0" or "off" disables the loop, anything
// that is not a duration above zero selects the default.
func loopInterval(value string, def time.Duration) time.Duration {
	switch v := strings.ToLower(strings.TrimSpace(value)); v {
	case "0", "off":
		return 0
	default:
		return parseDurationDefault(v, def)
	}
}

// psirtMatchLoop runs the background matching on a period (EDR-PSIRT-02 I3), and after each
// pass what follows a match (step I4 part 2; judge is nil in a process that does not assess).
// A nudge runs the next pass now: a new SBOM was correlated, or a name was confirmed. It logs
// every pass that changed something, the first pass, the first failure and the first success
// after failures: a pass that finds everything as it was every few minutes is not news.
func psirtMatchLoop(match func(context.Context) (app.CandidatePassReport, error), judge func(context.Context) (app.JudgeReport, error),
	nudged <-chan struct{}, interval time.Duration, logger *observability.Logger) {
	time.Sleep(10 * time.Second) // let the HTTP clients' peers come up after a common restart
	first, failing, judgeFailing := true, false, false
	for {
		started := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), psirtMatchTimeout)
		rep, err := match(ctx)
		took := time.Since(started)
		switch {
		case err != nil && !failing:
			logger.Warn("psirt matching pass failed; the stored matches stay as they were",
				observability.Err(err), observability.Int("took_ms", int(took.Milliseconds())))
		case err == nil && (first || failing || rep.Created+rep.Changed+rep.Retired > 0):
			logger.Info("psirt matching pass complete",
				observability.Int("releases", rep.Releases), observability.Int("checked", rep.Checked),
				observability.Int("not_checked", rep.NotChecked), observability.Int("components", rep.Components),
				observability.Int("lines", rep.Lines), observability.Int("ties", rep.Ties),
				observability.Int("created", rep.Created), observability.Int("changed", rep.Changed),
				observability.Int("retired", rep.Retired), observability.Int("took_ms", int(took.Milliseconds())))
		}
		// The judging works on the stored matches, so it runs also when this walk failed.
		if judge != nil {
			judgeFailing = psirtJudgePass(ctx, judge, first, judgeFailing, logger)
		}
		cancel()
		first, failing = false, err != nil
		// At least a short pause, so a pass slower than the period does not run without a break,
		// and so a burst of uploads is a few passes and not one per SBOM.
		time.Sleep(10 * time.Second)
		select {
		case <-time.After(max(interval-time.Since(started), 0)):
		case <-nudged:
		}
	}
}

// psirtJudgePass runs one judging pass and logs it when it did something, on the first pass,
// on the first failure and on the first success after failures. It returns whether it failed.
func psirtJudgePass(ctx context.Context, judge func(context.Context) (app.JudgeReport, error), first, failing bool, logger *observability.Logger) bool {
	started := time.Now()
	rep, err := judge(ctx)
	fields := []observability.Field{
		observability.Int("matches", rep.Ties), observability.Int("cards_fetched", rep.Fetched),
		observability.Int("affected", rep.Affected), observability.Int("not_affected", rep.NotAffected),
		observability.Int("cannot_tell", rep.CannotTell), observability.Int("waiting", rep.Waiting),
		observability.Int("discarded", rep.Discarded), observability.Int("changed", rep.Changed),
		observability.Int("took_ms", int(time.Since(started).Milliseconds())),
	}
	switch {
	case errors.Is(err, app.ErrAssessmentFenced):
		// The fence moved while this process was running. Nothing was committed for the match
		// it stopped at; the passes keep saying so until the process is replaced or restarted.
		logger.Error("psirt judging REFUSED by the verdict fence: this binary's judging generation is not the estate's",
			append(fields, observability.Err(err))...)
	case err != nil && !failing:
		logger.Warn("psirt judging pass failed; what it judged before the failure is stored", append(fields, observability.Err(err))...)
	case err == nil && (first || failing || rep.Changed+rep.Fetched+rep.Discarded > 0):
		logger.Info("psirt judging pass complete", fields...)
	}
	return err != nil
}

// psirtWarmLoop prepares the PSIRT alert on a period (PSIRT-COLD-READ-1). It logs the first
// warm-up with the time it took, and after that only a change: the first failure, and the
// first success after failures. A warm-up that works every few minutes is not news, and one
// that fails every few minutes says it once.
func psirtWarmLoop(warm func(context.Context) error, interval time.Duration, logger *observability.Logger) {
	time.Sleep(10 * time.Second) // let the HTTP clients' peers come up after a common restart
	first, failing := true, false
	for {
		started := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), psirtWarmTimeout)
		err := warm(ctx)
		cancel()
		took := time.Since(started)
		switch {
		case err != nil && !failing:
			logger.Warn("psirt alert warm-up failed; a page read does the work itself until it works again",
				observability.Err(err), observability.Int("took_ms", int(took.Milliseconds())))
		case err == nil && (first || failing):
			logger.Info("psirt alert warm-up complete", observability.Int("took_ms", int(took.Milliseconds())))
		}
		first, failing = false, err != nil
		// At least a short pause, so a walk slower than the period does not run without a break.
		time.Sleep(max(interval-took, 10*time.Second))
	}
}

// Waits of the PSIRT enrichment loop.
const (
	// psirtEnrichMore is the wait before the next pass when the last one used its whole limit:
	// records are still due, and the queue should drain at the source's pace, not the poll's.
	psirtEnrichMore = 5 * time.Second
	// psirtEnrichIdle is the wait when a pass found less than its limit. New waiting records
	// arrive only with an ingest run, and looking costs one small query.
	psirtEnrichIdle = 5 * time.Minute
	// psirtEnrichMaxWait bounds the wait after failed passes.
	psirtEnrichMaxWait = time.Hour
)

// psirtEnrichLoop runs the PSIRT enrichment queue (EDR-PSIRT-02 I2): pass after pass while
// records are due, then a look every few minutes. A failed pass leaves its records waiting,
// each with its error and a later due time, and is tried again after a wait that doubles from
// one minute. A pass that asked about nothing is not logged: an empty queue every five minutes
// is not news, and the queue length is on every alert read.
// psirtRetainLoop prunes the PSIRT index once a day, the first time ten minutes after start. A
// failed pass removed nothing (one transaction, or Governance unread) and waits for the next day.
func psirtRetainLoop(svc *app.PSIRTRetainService, logger *observability.Logger) {
	time.Sleep(10 * time.Minute)
	for {
		rep, err := svc.RunOnce(context.Background())
		if err != nil {
			logger.Error("psirt retention pass failed; nothing was pruned", observability.Err(err))
		} else {
			logger.Info("psirt retention pass complete",
				observability.String("cutoff", rep.Cutoff.Format(time.RFC3339)),
				observability.Int("records_removed", rep.Records), observability.Int("versions_removed", rep.Statements),
				observability.Int("lines_removed", rep.Lines))
		}
		time.Sleep(24 * time.Hour)
	}
}

func psirtEnrichLoop(svc *app.PSIRTEnrichService, limit int, logger *observability.Logger) {
	const source = "psirt-cveorg"
	failures := 0
	time.Sleep(40 * time.Second) // after the first ingest run has had time to start storing
	for {
		rep, err := svc.RunOnce(context.Background())
		fields := []observability.Field{
			observability.Int("asked", rep.Picked), observability.Int("answered", rep.Answered),
			observability.Int("not_found", rep.NotFound), observability.Int("failed", rep.Failed),
			observability.Int("done", rep.Done), observability.Int("recheck_later", rep.Recheck),
			observability.Int("stored_new", rep.Created), observability.Int("stored_revised", rep.Revised),
			observability.Int("still_waiting", rep.Waiting),
		}
		// The queue gauge follows every pass that could count the queue, empty ones included
		// (PSIRT-ENRICH-METRIC-1); a pass that could not count leaves the last value.
		if err == nil || rep.Queue != (app.EnrichCounts{}) {
			observability.Default().SetPSIRTEnrichQueue(rep.Queue.Pending, rep.Queue.Recheck, rep.Queue.Failing)
		}
		wait := psirtEnrichIdle
		switch {
		case err != nil:
			failures++
			logger.Error("psirt enrichment pass failed; the records wait and are asked again",
				append(fields, observability.Err(err), observability.Int("consecutive_failures", failures))...)
			observability.Default().RecordFeedPoll(source, observability.FeedPollFailed)
			wait = app.NextIngestDelay(psirtEnrichMaxWait, failures)
		case rep.Picked > 0:
			failures = 0
			logger.Info("psirt enrichment pass complete", fields...)
			observability.Default().RecordFeedPoll(source, observability.FeedPollComplete)
			observability.Default().RecordFeedRecords(source, observability.FeedRecordsFolded, rep.Created+rep.Revised)
			if rep.Picked >= limit {
				wait = psirtEnrichMore
			}
		default:
			failures = 0
		}
		time.Sleep(wait)
	}
}

// signalLoop runs the scheduled exploit-signal enrichment: one sweep shortly after startup,
// then every interval. It folds EPSS/KEV/public-exploit onto already-carded CVEs; a failure is
// logged and retried next tick (the sweep is idempotent).
func signalLoop(sig *app.SignalEnrichmentService, health *app.FeedHealthService, interval time.Duration, logger *observability.Logger) {
	sweep := func() {
		n, err := sig.Enrich(context.Background())
		if err != nil {
			logger.Error("exploit-signal enrichment failed", observability.Err(err))
			recordFeed(health, "epsskev", err, logger)
			return
		}
		recordFeed(health, "epsskev", nil, logger)
		if n > 0 {
			logger.Info("exploit-signal enrichment folded", observability.Int("folded", n))
		}
	}
	time.Sleep(20 * time.Second) // let the service settle; the bulk feeds are large
	sweep()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for range ticker.C {
		sweep()
	}
}

// cveorgLoop runs the scheduled CVE.org feed: one sweep shortly after startup, then every
// interval. A failure is logged, recorded on feed health and retried next tick.
func cveorgLoop(svc *app.CVEOrgEnrichmentService, health *app.FeedHealthService, interval time.Duration, logger *observability.Logger) {
	sweep := func() {
		n, err := svc.Enrich(context.Background())
		if err != nil {
			logger.Error("cve.org sweep failed", observability.Err(err))
			recordFeed(health, "cveorg", err, logger)
			return
		}
		recordFeed(health, "cveorg", nil, logger)
		logger.Info("cve.org sweep recorded", observability.Int("records", n))
	}
	time.Sleep(35 * time.Second) // let the service settle; per-CVE fetches scale with the card set
	sweep()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for range ticker.C {
		sweep()
	}
}

// redhatLoop runs the scheduled Red Hat vendor feed: one sweep shortly after startup, then every
// interval. It folds vendor severity + not_affected applicability onto already-carded CVEs
// (relevance-bounded, per-CVE Hydra fetch); a failure is logged and retried next tick (the sweep
// is idempotent). A CVE Red Hat does not track is skipped inside the sweep, not an error.
func redhatLoop(rh *app.RedHatEnrichmentService, health *app.FeedHealthService, interval time.Duration, logger *observability.Logger, nudge func()) {
	sweep := func() {
		n, err := rh.Enrich(context.Background())
		if err != nil {
			logger.Error("red hat enrichment failed", observability.Err(err))
			recordFeed(health, "redhat", err, logger)
			return
		}
		recordFeed(health, "redhat", nil, logger)
		if n > 0 {
			logger.Info("red hat enrichment folded", observability.Int("folded", n))
			nudge() // immediate re-verdict on real card news (EDR-VERDICT-01 D6)
		}
	}
	time.Sleep(25 * time.Second) // let the service settle; per-CVE fetches scale with the card set
	sweep()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for range ticker.C {
		sweep()
	}
}

// alpineLoop runs the scheduled Alpine secdb feed: one sweep shortly after startup, then every
// interval. It fetches the configured branch DBs and folds fixed apk version bounds onto
// already-carded CVEs (the D5 filter is inside the client — uncarded records are discarded in
// memory); a failure is logged and retried next tick (the sweep is idempotent).
func alpineLoop(al *app.AlpineEnrichmentService, health *app.FeedHealthService, interval time.Duration, logger *observability.Logger, nudge func()) {
	sweep := func() {
		n, err := al.Enrich(context.Background())
		if err != nil {
			logger.Error("alpine enrichment failed", observability.Err(err))
			recordFeed(health, "alpine", err, logger)
			return
		}
		recordFeed(health, "alpine", nil, logger)
		if n > 0 {
			logger.Info("alpine enrichment folded", observability.Int("folded", n))
			nudge() // immediate re-verdict on real card news (EDR-VERDICT-01 D6)
		}
	}
	time.Sleep(25 * time.Second) // let the service settle; branch DBs are fetched whole
	sweep()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for range ticker.C {
		sweep()
	}
}

// rockyLoop runs the scheduled Rocky RXSA errata feed: one sweep shortly after startup, then
// every interval. It walks the (tiny) RXSA advisory set and folds source-package fixed NEVRAs
// onto already-carded CVEs (the D5 filter is inside the client — uncarded records are discarded
// in memory); a failure is logged and retried next tick (the sweep is idempotent).
func rockyLoop(rk *app.RockyEnrichmentService, health *app.FeedHealthService, interval time.Duration, logger *observability.Logger, nudge func()) {
	sweep := func() {
		n, err := rk.Enrich(context.Background())
		if err != nil {
			logger.Error("rocky enrichment failed", observability.Err(err))
			recordFeed(health, "rocky", err, logger)
			return
		}
		recordFeed(health, "rocky", nil, logger)
		if n > 0 {
			logger.Info("rocky enrichment folded", observability.Int("folded", n))
			nudge() // immediate re-verdict on real card news (EDR-VERDICT-01 D6)
		}
	}
	time.Sleep(25 * time.Second) // let the service settle; the advisory set is walked whole
	sweep()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for range ticker.C {
		sweep()
	}
}

// vexfeedLoop runs the scheduled generic CSAF-VEX vendor feed: one sweep shortly after startup,
// then every interval. It folds not_affected applicability from the configured vendor feeds onto
// already-carded CVEs; a failure is logged and retried next tick (the sweep is idempotent).
func vexfeedLoop(vf *app.VexEnrichmentService, health *app.FeedHealthService, interval time.Duration, logger *observability.Logger) {
	sweep := func() {
		n, err := vf.Enrich(context.Background())
		if err != nil {
			logger.Error("csaf-vex enrichment failed", observability.Err(err))
			recordFeed(health, "vexfeed", err, logger)
			return
		}
		recordFeed(health, "vexfeed", nil, logger)
		if n > 0 {
			logger.Info("csaf-vex enrichment folded", observability.Int("folded", n))
		}
	}
	time.Sleep(30 * time.Second) // let the service settle; per-CVE fetches scale with the card set
	sweep()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for range ticker.C {
		sweep()
	}
}

// readerLoop drains the subscribed stream on a fixed cadence. A poison halt (D8) stops the
// loop loudly rather than silent-skipping — the reader has already alerted.
func readerLoop(reader *eventbus.Reader, logger *observability.Logger) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		if _, err := reader.Drain(context.Background()); err != nil {
			logger.Error("reader drain failed", observability.Err(err))
			if reader.Halted() {
				logger.Error("stream halted — reader loop stopping until restart")
				return
			}
		}
	}
}

// openBus opens the pool on the `bus` database (optionally migrating it), or returns nil when
// no bus DSN is configured. The returned cleanup closes the pool (a no-op when nil).
func openBus(ctx context.Context, cfg config, logger *observability.Logger) (*pgxpool.Pool, func()) {
	if cfg.busDSN == "" {
		return nil, func() {}
	}
	if cfg.busMigrate {
		if err := applyMigrations(cfg.busDSN, cfg.busMigrationsPath); err != nil {
			logger.Error("bus migrate failed", observability.Err(err))
			os.Exit(1)
		}
	}
	busPool, err := health.OpenPool(ctx, cfg.busDSN, health.SidePoolMax)
	if err != nil {
		logger.Error("bus pool failed", observability.Err(err))
		os.Exit(1)
	}
	logger.Info("event bus connected")
	return busPool, busPool.Close
}

// authedMount mounts the API under the authenticated group when THEMIS_AUTH_DATABASE_DSN is
// set (RequireAPIKey then the method-based RequireWriteScope — EDR-SECURITY-01 D1/D4);
// otherwise it mounts open with a warning (single-context dev). THEMIS_AUTH_REQUIRED=1
// hard-fails when the DSN is unset so a production node can never boot open. The returned
// cleanup closes the auth pool (a no-op when auth is disabled).
func authedMount(ctx context.Context, router chi.Router, cfg config, logger *observability.Logger, handler http.Handler) func() {
	if cfg.authDSN == "" {
		if cfg.authRequired {
			logger.Error("startup aborted: THEMIS_AUTH_REQUIRED=1 but THEMIS_AUTH_DATABASE_DSN is empty")
			os.Exit(1)
		}
		logger.Warn("AUTH DISABLED — set THEMIS_AUTH_DATABASE_DSN to require X-API-Key (dev only)")
		router.Mount("/api/v1", handler)
		return func() {}
	}
	authn, closeAuth, err := auth.Open(ctx, cfg.authDSN)
	if err != nil {
		logger.Error("auth store failed", observability.Err(err))
		os.Exit(1)
	}
	router.Group(func(r chi.Router) {
		r.Use(authn.RequireAPIKey)
		r.Use(auth.RequireWriteScope)
		r.Mount("/api/v1", handler)
	})
	logger.Info("API-key auth enabled (X-API-Key)")
	return closeAuth
}

func applyMigrations(dsn, path string) error {
	m, err := migrate.New("file://"+path, dsn)
	if err != nil {
		return err
	}
	defer func() { _, _ = m.Close() }()
	if err := m.Up(); err != nil && err != migrate.ErrNoChange {
		return err
	}
	return nil
}

// envIntDefault reads an int knob, falling back to def when unset or unparseable.
func envIntDefault(key string, def int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return def
}

// envCountOrOff reads a count where "0" and "off" are a choice (the thing is switched off) and
// not a typo: unset or unreadable keeps the default, a negative number too.
func envCountOrOff(key string, def int) int {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	if v == "off" {
		return 0
	}
	if n, err := strconv.Atoi(v); err == nil && n >= 0 {
		return n
	}
	return def
}

func envDefault(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// parseDurationDefault parses a Go duration string, falling back to def when empty or invalid.
// assessmentBoundsConfig is the three bounds of the assessment commit protocol, parsed.
type assessmentBoundsConfig struct {
	assessment, input time.Duration
	discards          int
}

// assessmentBounds reads the three bounds (EDR-PSIRT-02 D9). Unset means the default. A value
// that is set must be usable — a positive duration, a count of 1 or more — or the node does not
// start: silently falling back would run the estate on a bound nobody chose, and 0 would mean
// "wait forever", which the contract refuses.
func assessmentBounds(cfg config) (assessmentBoundsConfig, error) {
	b := assessmentBoundsConfig{
		assessment: store.DefaultAssessmentLockTimeout, input: store.DefaultInputLockTimeout,
		discards: app.DefaultMaxDiscards,
	}
	for _, d := range []struct {
		name, raw string
		into      *time.Duration
	}{
		{"THEMIS_KNOWLEDGE_ASSESSMENT_LOCK_TIMEOUT", cfg.assessmentLockTimeout, &b.assessment},
		{"THEMIS_KNOWLEDGE_INPUT_LOCK_TIMEOUT", cfg.inputLockTimeout, &b.input},
	} {
		raw := strings.TrimSpace(d.raw)
		if raw == "" {
			continue
		}
		v, err := time.ParseDuration(raw)
		if err != nil || v < time.Millisecond {
			return b, fmt.Errorf("%s=%q: want a duration of 1ms or more, such as 2s (0 would wait forever and is refused)", d.name, raw)
		}
		*d.into = v
	}
	if raw := strings.TrimSpace(cfg.assessmentDiscards); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			return b, fmt.Errorf("THEMIS_KNOWLEDGE_ASSESSMENT_MAX_DISCARDS=%q: want a whole number of 1 or more", raw)
		}
		b.discards = n
	}
	return b, nil
}

// startFence runs the fence's startup act and says, once and loudly, what this process may do.
// It returns whether the process runs its assessment workers. A fence that cannot be read stops
// the node: a process that does not know the estate's generation must not guess it.
func startFence(ctx context.Context, fence *app.FenceService, logger *observability.Logger) bool {
	status, err := fence.Startup(ctx)
	if err != nil {
		logger.Error("startup aborted: the verdict fence could not be read or advanced", observability.Err(err))
		os.Exit(1)
	}
	fields := []observability.Field{
		observability.Int("fence_generation", status.Fence.Generation),
		observability.Bool("pinned", status.Fence.Pinned),
		observability.Int("implemented_generation", status.Implemented),
		observability.String("startup", string(status.Startup)),
	}
	if status.Assesses {
		logger.Info("verdict fence: this process assesses", fields...)
		return true
	}
	if status.Fence.Pinned {
		fields = append(fields, observability.String("pinned_by", status.Fence.PinnedBy),
			observability.String("pinned_reason", status.Fence.PinnedReason))
	}
	logger.Error("verdict fence: this process does NOT assess. It serves reads and judges nothing: no correlation, no scanner intake, no re-verdict, no re-discovery. The estate is on another judging generation (GET /api/v1/verdict-fence)", fields...)
	return false
}

func parseDurationDefault(s string, def time.Duration) time.Duration {
	if d, err := time.ParseDuration(s); err == nil && d > 0 {
		return d
	}
	return def
}

// splitCSV splits a comma-separated env value into trimmed, non-empty entries.
func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

type logPublisher struct{ logger *observability.Logger }

func (p logPublisher) Publish(_ context.Context, env event.Envelope) error {
	p.logger.Info("published envelope",
		observability.String("id", env.ID), observability.String("type", env.Type),
		observability.String("subject", env.Subject))
	return nil
}
