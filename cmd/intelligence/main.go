// Command intelligence runs the Intelligence Gateway as an independent service
// (EDR-INTELLIGENCE-01): the reactive AI-enrichment surface. It serves the synchronous invoke
// API (POST /api/v1/capabilities/{id}/invoke), grounding each capability from the Governance
// FindingAssessment projection — its ONLY business read (EDR-TRUST-01 T10; the runtime no
// longer reads Knowledge or assembles its own context) — and running the Knowledge → LLM plan
// over Ollama.
//
// When THEMIS_DATABASE_DSN is set it also owns the Operational Semantic Index (KS2, Δ3a): its
// only datastore, a derived + rebuildable vector index over the enterprise's own past
// Positions. A bus reader (gated on THEMIS_BUS_DATABASE_DSN) drains Governance Position events
// to keep it fresh; the in-memory index is loaded from the store on boot. With no store DSN the
// Gateway is stateless (semantic precedent disabled; the exact-CVE fallback still grounds), part
// of the optional AI plane. Composition lives in internal/intelligence/adapters/wiring.
package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/golang-migrate/migrate/v4"
	_ "github.com/golang-migrate/migrate/v4/database/postgres"
	_ "github.com/golang-migrate/migrate/v4/source/file"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/themis-project/themis/internal/intelligence/adapters/inbound"
	"github.com/themis-project/themis/internal/intelligence/adapters/store"
	"github.com/themis-project/themis/internal/intelligence/adapters/wiring"
	"github.com/themis-project/themis/internal/platform/auth"
	"github.com/themis-project/themis/internal/platform/eventbus"
	"github.com/themis-project/themis/internal/platform/health"
	"github.com/themis-project/themis/internal/platform/observability"
)

// config is read from the environment; every option is documented here (the
// self-documented-config convention, R2) and in deploy/node.env.example.
type config struct {
	addr          string // THEMIS_INTELLIGENCE_ADDR — listen address (default ":8086").
	governanceURL string // THEMIS_GOVERNANCE_URL — Governance read-API base URL.
	ollamaURL     string // THEMIS_OLLAMA_URL — Ollama (OpenAI-compatible) base URL (LLM + embedder).
	model         string // THEMIS_INTELLIGENCE_MODEL — pinned LLM model (default "llama3.1:8b").
	// Router tiers (phase3-intelligence-router; both optional, empty = unconfigured):
	escalationModel string        // THEMIS_INTELLIGENCE_MODEL_ESCALATION — LARGER model an honest `insufficient` retries on once (G-AI-2b).
	economyModel    string        // THEMIS_INTELLIGENCE_MODEL_ECONOMY — SMALLER model a nearly-spent budget window degrades to (G-AI-4).
	degradePct      float64       // THEMIS_INTELLIGENCE_BUDGET_DEGRADE_PCT — degrade low-water mark as a fraction of the window ceiling (default 0.20).
	useFake         bool          // THEMIS_INTELLIGENCE_PROVIDER=fake — dev/CI provider + embedder (no model).
	apiKey          string        // THEMIS_LLM_API_KEY — optional bearer token for an authenticated server.
	respFormat      string        // THEMIS_LLM_RESPONSE_FORMAT — structured-output mode (json_object|json_schema|text|none).
	llmTimeout      time.Duration // THEMIS_LLM_TIMEOUT — provider HTTP client timeout (Go duration, default 60s). Raise for a slower/larger local model whose grounded recommend exceeds 60s (else the call aborts with provider_error → an "insufficient" 204).

	// Δ3a Operational Semantic Index (semantic precedent, RC-1). Optional — empty DSN = stateless.
	dsn            string  // THEMIS_DATABASE_DSN — the Intelligence store DSN (position_embeddings + inbox). Empty ⇒ semantic precedent disabled (exact-CVE fallback only).
	dbPoolMax      int     // THEMIS_DB_POOL_MAX — the most connections this node holds on its own database (default 8). pgx would otherwise size the pool by the CPU count, and on a large host the nodes together asked Postgres for more connections than it allows (OPS-PGPOOL-1). The bus and auth pools are bounded at 3 each.
	migrate        bool    // THEMIS_INTELLIGENCE_MIGRATE=1 — apply the intelligence store migrations on startup.
	migrationsPath string  // THEMIS_INTELLIGENCE_MIGRATIONS — path to the intelligence migrations dir.
	embedModel     string  // THEMIS_INTELLIGENCE_EMBED_MODEL — embedding model (default "nomic-embed-text"); ignored with the fake provider.
	topK           int     // THEMIS_INTELLIGENCE_PRECEDENT_TOPK — semantic precedents retrieved per recommendation (default 5).
	minScore       float64 // THEMIS_INTELLIGENCE_PRECEDENT_MIN_SCORE — least similarity (between 0 and 1) a past decision on another CVE needs to be used (AI-RAG-1). Unset = no minimum.
	// THEMIS_INTELLIGENCE_BUDGET_TOKENS / _WINDOW — D4's per-capability spend ceiling. Both must
	// be > 0 to enforce; unset = unlimited, which is today's behaviour and the safe default: a
	// budget switched on by accident refuses recommendations, and a refusal reads downstream as
	// the AI being unavailable (D13).
	budgetTokens int
	maxRunTokens int // THEMIS_INTELLIGENCE_MAX_RUN_TOKENS — per-run (per-invocation) token ceiling across retries + escalation (G-AI-4); 0/unset = unlimited (the load-bearing default).
	budgetWindow time.Duration
	logRetention time.Duration
	// Δ4b autonomous plane (D-Δ4b-3/4). The pool's EXISTENCE is the enable switch: unset ⇒ the
	// autonomous sweep never runs. A hard isolation wall from the reactive budget.
	autoBudgetTokens int           // THEMIS_INTELLIGENCE_AUTO_BUDGET_TOKENS — the autonomous pool ceiling per window. Unset/0 = the autonomous sweep is DISABLED (not unlimited: nobody asked, so off).
	autoBudgetWindow time.Duration // THEMIS_INTELLIGENCE_AUTO_BUDGET_WINDOW — the pool's window.
	autoCadence      time.Duration // THEMIS_INTELLIGENCE_AUTO_CADENCE — how often the sweep runs (default 12h). Only matters when the pool is configured.
	// AUTO-VOL-1 volume controls. Unset (0) ⇒ the code defaults apply (0.75 cosine / 0.5 overlap /
	// 20 per pass); AUTO_MAX_PER_PASS < 0 ⇒ explicitly uncapped.
	autoMinScore    float64 // THEMIS_INTELLIGENCE_AUTO_MIN_SCORE — minimum cosine a precedent must clear to be advised on.
	autoMinOverlap  float64 // THEMIS_INTELLIGENCE_AUTO_MIN_OVERLAP — minimum release-overlap a precedent must clear.
	autoMaxPerPass  int     // THEMIS_INTELLIGENCE_AUTO_MAX_PER_PASS — hard cap on proposals per sweep (<0 = uncapped).
	maxP95Seconds   int     // THEMIS_INTELLIGENCE_MAX_P95_SECONDS — AI health page: warn when 95 of 100 recommendations take longer (default 30).
	maxErrorPercent int     // THEMIS_INTELLIGENCE_MAX_ERROR_PERCENT — AI health page: warn when a larger share of calls fails (default 2).
	registryURL     string  // THEMIS_REGISTRY_URL — Registry read-API base URL, for the autonomous sweep to enumerate releases.
	nodeAPIKey      string  // THEMIS_API_KEY — this node's own Themis credential, sent as X-API-Key on EVERY inter-service call: the Governance projection + precedent READS, the Registry estate walk, and the autonomous proposal PUSH. A read-scoped key serves the reads; where the autonomous sweep is enabled the key must be write-capable (the push is a POST). Empty = inter-service calls are unauthenticated (auth-off dev). NOT the model-server token (THEMIS_LLM_API_KEY). Never logged. // THEMIS_INTELLIGENCE_LOG_RETENTION — how long the Δ4a invocation log is kept before the age-based prune (0 = no pruning). The golden set promoted from it is durable and untouched.
	rebuild         bool    // THEMIS_INTELLIGENCE_REBUILD=1 — purge the index + reset the bus cursor on boot, re-embedding every past Position from the stream (use after an embedding-model change).

	busDSN            string // THEMIS_BUS_DATABASE_DSN — DSN of the platform `bus` database. Set ⇒ the reader drains Governance Position events to populate the index; empty ⇒ no population (single-context dev).
	busMigrate        bool   // THEMIS_BUS_MIGRATE=1 — apply the bus migrations on startup (dev convenience).
	busMigrationsPath string // THEMIS_BUS_MIGRATIONS — path to the bus migrations dir (default internal/platform/eventbus/migrations).

	authDSN      string // THEMIS_AUTH_DATABASE_DSN — DSN of the shared `auth` database (api_keys). When set, inbound /api/v1 requests require a valid X-API-Key (EDR-SECURITY-01); when empty, auth is disabled (dev) unless THEMIS_AUTH_REQUIRED=1.
	authRequired bool   // THEMIS_AUTH_REQUIRED=1 — hard-fail startup when THEMIS_AUTH_DATABASE_DSN is empty (production guard so a node can never boot open).
}

func loadConfig() config {
	return config{
		addr:          envDefault("THEMIS_INTELLIGENCE_ADDR", ":8086"),
		governanceURL: envDefault("THEMIS_GOVERNANCE_URL", "http://localhost:8083"),
		ollamaURL:     envDefault("THEMIS_OLLAMA_URL", "http://localhost:11434"),
		model:         envDefault("THEMIS_INTELLIGENCE_MODEL", "llama3.1:8b"),
		useFake:       os.Getenv("THEMIS_INTELLIGENCE_PROVIDER") == "fake",
		apiKey:        os.Getenv("THEMIS_LLM_API_KEY"),
		respFormat:    os.Getenv("THEMIS_LLM_RESPONSE_FORMAT"),
		llmTimeout:    envDurationDefault("THEMIS_LLM_TIMEOUT", 60*time.Second),

		dsn:              os.Getenv("THEMIS_DATABASE_DSN"),
		dbPoolMax:        health.PoolMax(os.Getenv(health.PoolMaxEnv)),
		migrate:          os.Getenv("THEMIS_INTELLIGENCE_MIGRATE") == "1",
		migrationsPath:   envDefault("THEMIS_INTELLIGENCE_MIGRATIONS", "internal/intelligence/adapters/store/migrations"),
		embedModel:       envDefault("THEMIS_INTELLIGENCE_EMBED_MODEL", "nomic-embed-text"),
		topK:             envIntDefault("THEMIS_INTELLIGENCE_PRECEDENT_TOPK", 5),
		minScore:         envFloatDefault("THEMIS_INTELLIGENCE_PRECEDENT_MIN_SCORE", 0),
		budgetTokens:     envIntDefault("THEMIS_INTELLIGENCE_BUDGET_TOKENS", 0),
		maxRunTokens:     envIntDefault("THEMIS_INTELLIGENCE_MAX_RUN_TOKENS", 0),
		escalationModel:  os.Getenv("THEMIS_INTELLIGENCE_MODEL_ESCALATION"),
		economyModel:     os.Getenv("THEMIS_INTELLIGENCE_MODEL_ECONOMY"),
		degradePct:       envFloatDefault("THEMIS_INTELLIGENCE_BUDGET_DEGRADE_PCT", 0),
		budgetWindow:     envDurationDefault("THEMIS_INTELLIGENCE_BUDGET_WINDOW", 0),
		logRetention:     envDurationDefault("THEMIS_INTELLIGENCE_LOG_RETENTION", 0),
		autoBudgetTokens: envIntDefault("THEMIS_INTELLIGENCE_AUTO_BUDGET_TOKENS", 0),
		autoBudgetWindow: envDurationDefault("THEMIS_INTELLIGENCE_AUTO_BUDGET_WINDOW", 24*time.Hour),
		autoCadence:      envDurationDefault("THEMIS_INTELLIGENCE_AUTO_CADENCE", 12*time.Hour),
		autoMinScore:     envFloatDefault("THEMIS_INTELLIGENCE_AUTO_MIN_SCORE", 0),
		autoMinOverlap:   envFloatDefault("THEMIS_INTELLIGENCE_AUTO_MIN_OVERLAP", 0),
		autoMaxPerPass:   envSignedIntDefault("THEMIS_INTELLIGENCE_AUTO_MAX_PER_PASS", 0),
		maxP95Seconds:    envIntDefault("THEMIS_INTELLIGENCE_MAX_P95_SECONDS", 0),
		maxErrorPercent:  envIntDefault("THEMIS_INTELLIGENCE_MAX_ERROR_PERCENT", 0),
		registryURL:      envDefault("THEMIS_REGISTRY_URL", "http://localhost:8082"),
		nodeAPIKey:       strings.TrimSpace(os.Getenv("THEMIS_API_KEY")),
		rebuild:          os.Getenv("THEMIS_INTELLIGENCE_REBUILD") == "1",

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

	logger, shutdownObs, err := observability.Setup(ctx, observability.ConfigFromEnv("intelligence"))
	if err != nil {
		log.Fatalf("intelligence: observability: %v", err)
	}
	defer func() { _ = shutdownObs(context.Background()); _ = logger.Sync() }()

	// Optional Operational Semantic Index store (Δ3a). An empty DSN keeps the Gateway stateless.
	var st *store.Store
	var pool *pgxpool.Pool
	if cfg.dsn != "" {
		if cfg.migrate {
			if err := applyMigrations(cfg.dsn, cfg.migrationsPath); err != nil {
				logger.Error("migrate failed", observability.Err(err))
				os.Exit(1)
			}
		}
		pool, err = health.OpenPool(ctx, cfg.dsn, cfg.dbPoolMax)
		if err != nil {
			logger.Error("db pool failed", observability.Err(err))
			os.Exit(1)
		}
		defer pool.Close()
		logger.Info("db pool bounded", observability.Int("max_conns", cfg.dbPoolMax), observability.Int("side_pool_max_conns", health.SidePoolMax))
		st = store.New(pool)
	} else {
		logger.Warn("THEMIS_DATABASE_DSN not set — semantic precedent (RC-1) disabled; exact-CVE fallback only")
	}

	busPool, closeBus := openBus(ctx, cfg, logger)
	defer closeBus()

	intel, err := wiring.Wire(wiring.Config{
		GovernanceURL:   cfg.governanceURL,
		OllamaURL:       cfg.ollamaURL,
		Model:           cfg.model,
		EscalationModel: cfg.escalationModel,
		EconomyModel:    cfg.economyModel,
		UseFake:         cfg.useFake,
		APIKey:          cfg.apiKey,
		ResponseFormat:  cfg.respFormat,
		Logger:          logger,
		HTTPClient:      &http.Client{Timeout: cfg.llmTimeout},
		// The SAME duration drives the Gateway's per-invocation deadline. Two deadlines on one
		// call and the shorter wins, so setting only the HTTP client left every invocation
		// capped at the Gateway's hard-coded 60s and made THEMIS_LLM_TIMEOUT inert above 60s.
		ProviderTimeout:        cfg.llmTimeout,
		Store:                  st,
		EmbedModel:             cfg.embedModel,
		TopK:                   cfg.topK,
		PrecedentMinScore:      cfg.minScore,
		BudgetTokens:           cfg.budgetTokens,
		MaxRunTokens:           cfg.maxRunTokens,
		BudgetWindow:           cfg.budgetWindow,
		BudgetDegradeFraction:  cfg.degradePct,
		AutoBudgetTokens:       cfg.autoBudgetTokens,
		AutoBudgetWindow:       cfg.autoBudgetWindow,
		AutoMinScore:           cfg.autoMinScore,
		AutoMinOverlap:         cfg.autoMinOverlap,
		AutoMaxPerPass:         cfg.autoMaxPerPass,
		RegistryURL:            cfg.registryURL,
		NodeAPIKey:             cfg.nodeAPIKey,
		MonitorMaxP95Seconds:   cfg.maxP95Seconds,
		MonitorMaxErrorPercent: cfg.maxErrorPercent,
	})
	if err != nil {
		logger.Error("wire failed", observability.Err(err))
		os.Exit(1)
	}

	// Boot-load the in-memory index from the persisted embeddings, optionally rebuilding first
	// (purge + cursor reset → re-embed from scratch, e.g. after an embedding-model change).
	if st != nil {
		if cfg.rebuild {
			if err := rebuildIndex(ctx, st, busPool); err != nil {
				logger.Error("index rebuild failed", observability.Err(err))
				os.Exit(1)
			}
			logger.Info("index rebuild requested — purged store + reset bus cursor; re-embedding from the stream")
		}
		records, err := st.LoadAll(ctx)
		if err != nil {
			logger.Error("index load failed", observability.Err(err))
			os.Exit(1)
		}
		intel.Index.Load(records)
		logger.Info("operational semantic index loaded", observability.Int("embeddings", len(records)))

		// The one-time AI-RF-4 prune: rows an index populated before 2026-10-14 still holds for
		// Findings a POLICY decided. Opt-in, runs once, says what it did.
		if os.Getenv("THEMIS_INTELLIGENCE_PRUNE_RULE_PRECEDENTS") == "1" {
			pl := logger.Component("precedent-prune")
			pl.Info("precedent prune starting (THEMIS_INTELLIGENCE_PRUNE_RULE_PRECEDENTS=1)")
			checked, pruned, err := inbound.PruneRulePositions(ctx, records, intel.Precedents, st, intel.Index)
			if err != nil {
				pl.Error("precedent prune aborted", observability.Err(err),
					observability.Int("checked", checked), observability.Int("pruned", pruned))
			} else {
				pl.Info("precedent prune done — unset THEMIS_INTELLIGENCE_PRUNE_RULE_PRECEDENTS before the next restart",
					observability.Int("checked", checked), observability.Int("pruned", pruned))
			}
		}
	}

	// The bus reader populates the index from Governance Position events (Δ3a R6). It needs both
	// the bus pool (source) and the store pool (exactly-once inbox target).
	if busPool != nil && pool != nil && intel.Consumer != nil {
		reader := inbound.Subscription.NewReader(busPool, logger.Component("reader"),
			store.NewInboxConsumer(pool, intel.Consumer))
		go readerLoop(reader, logger.Component("reader"))
		logger.Info("governance position-stream reader enabled (index population)")

		// A SECOND reader on the Knowledge stream keeps the index fresh when a Faultline's
		// severity moves (Δ3a). Severity is half the embedded subject text, so without this the
		// index only ever refreshed on Position events — never wrong, but silently ageing.
		// Its own reader because the bus cursor is per (consumer, stream).
		knReader := inbound.FaultlineSubscription.NewReader(busPool, logger.Component("reader-knowledge"),
			store.NewInboxConsumer(pool, intel.Consumer))
		go readerLoop(knReader, logger.Component("reader-knowledge"))
		logger.Info("knowledge enrichment-stream reader enabled (index freshness)")
	} else {
		logger.Info("index population reader disabled (needs THEMIS_BUS_DATABASE_DSN + THEMIS_DATABASE_DSN)")
	}

	// Δ4a invocation-log retention (D-Δ4a-5): the capture log is disposable, capped by age. The
	// golden set promoted from it is durable and never pruned here. Only when a store exists.
	if pool != nil && cfg.logRetention > 0 {
		st := store.New(pool)
		go func() {
			tick := time.NewTicker(6 * time.Hour)
			defer tick.Stop()
			for {
				cutoff := time.Now().Add(-cfg.logRetention)
				if n, err := st.PruneInvocations(ctx, cutoff); err != nil {
					logger.Error("invocation-log prune failed", observability.Err(err))
				} else if n > 0 {
					logger.Info("pruned invocation log", observability.Int("count", int(n)))
				}
				select {
				case <-ctx.Done():
					return
				case <-tick.C:
				}
			}
		}()
		logger.Info("invocation-log retention enabled", observability.String("retention", cfg.logRetention.String()))
	}

	// Δ4b autonomous plane (D-Δ4b-3): the cross-release-consistency analyst on a cadence, when a
	// pool is configured (the pool IS the enable switch). Default OFF. It raises advisory `ai`
	// proposals Governance can never auto-accept (the group-1 tripwire) — autonomy of generation,
	// never of authority.
	if intel.Sweep != nil && intel.Sweep.Enabled() {
		go func() {
			tick := time.NewTicker(cfg.autoCadence)
			defer tick.Stop()
			for {
				res, err := intel.Sweep.Run(ctx)
				if err != nil {
					logger.Error("autonomous sweep failed", observability.Err(err))
				} else if res.Proposed > 0 || res.Paused || res.Capped {
					logger.Info("autonomous sweep",
						observability.Int("proposed", res.Proposed), observability.Int("examined", res.Examined),
						observability.Int("skipped", res.Skipped), observability.Bool("paused", res.Paused),
						observability.Bool("capped", res.Capped))
				}
				select {
				case <-ctx.Done():
					return
				case <-tick.C:
				}
			}
		}()
		logger.Info("autonomous consistency analyst enabled",
			observability.String("cadence", cfg.autoCadence.String()),
			observability.String("min_score", strconv.FormatFloat(effectiveAutoFloat(cfg.autoMinScore, 0.75), 'f', 2, 64)),
			observability.String("min_overlap", strconv.FormatFloat(effectiveAutoFloat(cfg.autoMinOverlap, 0.5), 'f', 2, 64)),
			observability.Int("max_per_pass", effectiveAutoCap(cfg.autoMaxPerPass)))
	} else {
		logger.Info("autonomous plane disabled (set THEMIS_INTELLIGENCE_AUTO_BUDGET_TOKENS to enable)")
	}

	router := chi.NewRouter()
	router.Use(observability.RequestLogger(logger))
	// Operational metrics, OUTSIDE the authenticated /api/v1 group: this is data for the
	// platform's own scraper, carries no business content, and gating it would mean handing
	// scrape credentials to monitoring.
	router.Handle("/metrics", observability.Default().Handler())
	// Liveness + readiness, outside /api/v1 like /metrics (R6/F5). The Intelligence node's
	// vector store is OPTIONAL (semantic precedent off ⇒ no DSN), so readiness carries DB
	// checks only when a pool exists — a Gateway with no store is ready by construction.
	router.Get("/healthz", health.Healthz())
	var readyChecks []health.Check
	if pool != nil {
		credWatch := health.NewCredentialWatch(health.PgxDialer(cfg.dsn), 0, func(err error) {
			logger.Error("db credentials are STALE: fresh connections fail; pooled connections keep serving until the next restart", observability.Err(err))
		})
		go credWatch.Run(ctx)
		readyChecks = append(readyChecks,
			health.PoolCheck("db", pool),
			credWatch.Check("db-credentials"))
	}
	router.Get("/readyz", health.Readyz(readyChecks...))
	closeAuth := authedMount(ctx, router, cfg, logger, intel.Handler)
	defer closeAuth()

	// Whether the inter-service calls carry a credential is the difference between a working
	// Gateway and a Gateway that can only report no-grounding on an auth-enabled estate, so it
	// is said once at startup — as a BOOLEAN. The key itself is never logged.
	logger.Info("governance/registry inter-service seams",
		observability.String("governance_url", cfg.governanceURL),
		observability.String("registry_url", cfg.registryURL),
		observability.Bool("api_key_set", cfg.nodeAPIKey != ""))

	logger.Info("listening",
		observability.String("addr", cfg.addr),
		observability.Bool("fake_provider", cfg.useFake),
		observability.String("model", cfg.model),
		observability.Bool("semantic_precedent", st != nil),
		observability.String("precedent_min_score", strconv.FormatFloat(cfg.minScore, 'g', -1, 64)))
	if err := http.ListenAndServe(cfg.addr, router); err != nil {
		logger.Error("server failed", observability.Err(err))
		os.Exit(1)
	}
}

// rebuildIndex purges the store (embeddings + the inbox) and resets the Intelligence consumer's
// bus cursor, so the reader re-drains every historical Position event and re-embeds it with the
// current model. Safe because the cursor is only an optimization — correctness is the inbox
// (EDR-EVENTBUS-01 D5). A no-op on the cursor when the bus is not configured.
func rebuildIndex(ctx context.Context, st *store.Store, busPool *pgxpool.Pool) error {
	if err := st.Purge(ctx); err != nil {
		return err
	}
	if busPool != nil {
		// BOTH cursors — a rebuild that reset only the Position cursor would replay Positions
		// against an index the enrichment stream still believed it had already refreshed.
		if _, err := busPool.Exec(ctx,
			`DELETE FROM stream_cursor WHERE consumer = ANY($1)`,
			[]string{inbound.Subscription.Consumer, inbound.FaultlineSubscription.Consumer}); err != nil {
			return err
		}
	}
	return nil
}

// readerLoop drains the subscribed stream on a fixed cadence. A poison halt stops the loop
// loudly rather than silent-skipping — the reader has already alerted.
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

// openBus opens the pool on the `bus` database (optionally migrating it), or returns nil when no
// bus DSN is configured. The returned cleanup closes the pool (a no-op when nil).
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

func envDefault(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// envDurationDefault parses a Go duration from key, falling back to def when unset or unparseable.
func envDurationDefault(key string, def time.Duration) time.Duration {
	if v := os.Getenv(key); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return def
}

// envIntDefault parses a positive int from key, falling back to def when unset or unparseable.
func envFloatDefault(key string, def float64) float64 {
	if v := os.Getenv(key); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil && f > 0 && f < 1 {
			return f
		}
	}
	return def
}

func envIntDefault(key string, def int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return def
}

// envSignedIntDefault accepts negatives (unlike envIntDefault), so a knob whose negative value is
// meaningful — e.g. AUTO_MAX_PER_PASS < 0 = uncapped (AUTO-VOL-1) — reads correctly.
func envSignedIntDefault(key string, def int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

// effectiveAutoFloat / effectiveAutoCap mirror the wiring's AUTO-VOL-1 fallback so the startup log
// shows the values the sweep will actually use (0 ⇒ code default; a negative cap ⇒ uncapped).
func effectiveAutoFloat(configured, def float64) float64 {
	if configured > 0 {
		return configured
	}
	return def
}

func effectiveAutoCap(configured int) int {
	switch {
	case configured < 0:
		return 0 // uncapped
	case configured > 0:
		return configured
	default:
		return 20 // app.DefaultAutoMaxPerPass — mirrored here to keep cmd free of an app import for one const
	}
}
