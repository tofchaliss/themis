// Command communication runs the Communication bounded context as an independent service
// (EDR-COMMUNICATION-01 D12): the publication surface. It serves the human-triggered
// publish + read/preview REST API, consumes Governance Position events into the
// publishable-positions worklist, delivers recorded Publications on their channels (exactly-
// once via the durable pending status), drains the terminal-event outbox, and prunes payload
// storage past the retention window. Composition lives in
// internal/communication/adapters/wiring.
package main

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/golang-migrate/migrate/v4"
	_ "github.com/golang-migrate/migrate/v4/database/postgres"
	_ "github.com/golang-migrate/migrate/v4/source/file"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/themis-project/themis/internal/communication/adapters/delivery"
	commhttp "github.com/themis-project/themis/internal/communication/adapters/http"
	"github.com/themis-project/themis/internal/communication/adapters/inbound"
	knowclient "github.com/themis-project/themis/internal/communication/adapters/knowledge"
	"github.com/themis-project/themis/internal/communication/adapters/store"
	"github.com/themis-project/themis/internal/communication/adapters/wiring"
	"github.com/themis-project/themis/internal/kernel/event"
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
	addr           string // THEMIS_COMMUNICATION_ADDR — listen address (default ":8084").
	governanceURL  string // THEMIS_GOVERNANCE_URL — Governance read-API base URL (default "http://localhost:8083").
	knowledgeURL   string // THEMIS_KNOWLEDGE_URL — Knowledge read-API base URL, read for the daily PSIRT mail's new CVEs no release is tied to (EDR-PSIRT-02 section 26; default "http://localhost:8085").
	registryURL    string // THEMIS_REGISTRY_URL — Registry read-API base URL (release rollups' name chain, D13.4 fail-closed; default "http://localhost:8082").
	readAPIKey     string // THEMIS_API_KEY — sent as X-API-Key on the Governance and Registry READS above. Required on an estate with THEMIS_AUTH_REQUIRED=1, where an unauthenticated read answers 401 and the remediation-ticket intent is never recorded. A READ-SCOPED key is enough: this node writes to neither. Empty = reads are unauthenticated (auth-off dev). Same variable name the Dashboard proxy and the Intelligence node use. TRIMMED at read time (as well as inside each client): a key pasted into an env file or a unit arrives with whitespace the operator cannot see, and what this node passes on — and reports as set — should be the key itself, not a key plus a newline that only the clients know to strip.
	migrate        bool   // THEMIS_COMMUNICATION_MIGRATE=1 — apply the communication migrations on startup.
	devPurge       bool   // THEMIS_COMMUNICATION_DEV_PURGE=1 — expose DELETE /dev/communication (dev only).
	migrationsPath string // THEMIS_COMMUNICATION_MIGRATIONS — path to the communication migrations dir.

	busDSN            string // THEMIS_BUS_DATABASE_DSN — DSN of the platform `bus` database holding the event_log. When set, the outbox relay publishes to the real event bus (EB-04); when empty, a logging stand-in is used (single-context dev without the bus).
	busMigrate        bool   // THEMIS_BUS_MIGRATE=1 — apply the bus migrations to THEMIS_BUS_DATABASE_DSN on startup (dev convenience).
	busMigrationsPath string // THEMIS_BUS_MIGRATIONS — path to the bus migrations dir (default internal/platform/eventbus/migrations).

	// Outward delivery (N-M1a/N-M1b) is configured by delivery.ConfigFromEnv — the knobs are
	// documented there and in deploy/node.env.example:
	// THEMIS_COMMUNICATION_DELIVERY_{ENABLED,WORKERS,BATCH,MAX_ATTEMPTS,BACKOFF_INITIAL,BACKOFF_MAX,INTERVAL},
	// THEMIS_COMMUNICATION_DEADLETTER_AUDIENCE, and the two REAL senders' switches
	// THEMIS_COMMUNICATION_JIRA_* / THEMIS_COMMUNICATION_MAIL_* (both off by default; their
	// SECRETS — the Jira API token, the SMTP password — are read from the environment only and
	// never appear in the startup line this config prints).

	authDSN      string // THEMIS_AUTH_DATABASE_DSN — DSN of the shared `auth` database (api_keys). When set, inbound /api/v1 requests require a valid X-API-Key (EDR-SECURITY-01); when empty, auth is disabled (dev) unless THEMIS_AUTH_REQUIRED=1.
	authRequired bool   // THEMIS_AUTH_REQUIRED=1 — hard-fail startup when THEMIS_AUTH_DATABASE_DSN is empty (production guard so a node can never boot open).
}

func loadConfig() config {
	return config{
		dsn:            os.Getenv("THEMIS_DATABASE_DSN"),
		dbPoolMax:      health.PoolMax(os.Getenv(health.PoolMaxEnv)),
		addr:           envDefault("THEMIS_COMMUNICATION_ADDR", ":8084"),
		governanceURL:  envDefault("THEMIS_GOVERNANCE_URL", "http://localhost:8083"),
		registryURL:    envDefault("THEMIS_REGISTRY_URL", "http://localhost:8082"),
		knowledgeURL:   envDefault("THEMIS_KNOWLEDGE_URL", "http://localhost:8085"),
		readAPIKey:     strings.TrimSpace(os.Getenv("THEMIS_API_KEY")),
		migrate:        os.Getenv("THEMIS_COMMUNICATION_MIGRATE") == "1",
		devPurge:       os.Getenv("THEMIS_COMMUNICATION_DEV_PURGE") == "1",
		migrationsPath: envDefault("THEMIS_COMMUNICATION_MIGRATIONS", "internal/communication/adapters/store/migrations"),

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

	logger, shutdownObs, err := observability.Setup(ctx, observability.ConfigFromEnv("communication"))
	if err != nil {
		log.Fatalf("communication: observability: %v", err)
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

	comm := wiring.Wire(pool, cfg.governanceURL, cfg.registryURL, cfg.readAPIKey,
		delivery.NewLogDeliverer(logger.Component("delivery")), delivery.PassThroughRedactor{}, publisher)
	psirtAlert := knowclient.NewClient(cfg.knowledgeURL, nil).WithAPIKey(cfg.readAPIKey)
	comm.PSIRTNew, comm.PSIRTNameOnly = psirtAlert, psirtAlert

	// Whether the read seams carry a credential is the difference between a working pipeline and a
	// 401 loop on an auth-enabled estate, so it is said once at startup — as a BOOLEAN. The key
	// itself is never logged.
	logger.Info("governance/registry read seams",
		observability.String("governance_url", cfg.governanceURL),
		observability.String("registry_url", cfg.registryURL),
		observability.String("knowledge_url", cfg.knowledgeURL),
		observability.Bool("api_key_set", cfg.readAPIKey != ""))

	go workerLoop(comm, logger.Component("worker"))

	// Outward delivery (N-M1a/N-M1b, EDR-DELIVERY-01 Revisions 3–4). Off by default: with it off
	// the event reader records no delivery intents and no sender runs, so the node performs no
	// outward action at all. Wired BEFORE the bus reader starts, because this is what attaches
	// the intent intake to the consumer. With it ON, the senders are still FAKE until a channel's
	// own switch is set — "delivery is running" never implies "something left the estate".
	deliveryCfg := delivery.ConfigFromEnv()
	if worker := wiring.WireDelivery(comm, deliveryCfg, logger.Component("delivery-intents")); worker != nil {
		go worker.Run(ctx)
		logger.Info("outward delivery enabled", observability.String("config", deliveryCfg.String()))
	} else {
		logger.Info("outward delivery DISABLED (THEMIS_COMMUNICATION_DELIVERY_ENABLED != 1): no delivery intents recorded, no senders running")
	}

	// The bus reader drives the publishable-positions worklist off the Governance stream
	// (EB-07/08). Without a bus it is disabled — Position events then arrive only over the
	// /internal HTTP seam below (dev).
	if busPool != nil {
		reader := inbound.Subscription.NewReader(busPool, logger.Component("reader"),
			store.NewInboxConsumer(pool, comm.Consumer))
		go readerLoop(reader, logger.Component("reader"))
		logger.Info("governance-stream reader enabled")
		// The second binding (EDR-PSIRT-02 D9, task 8.6): the knowledge stream, for the PSIRT
		// tie event only. Its own cursor, the same inbox. On its first start it reads the
		// knowledge stream from the beginning, skipping every other type, so each tick drains
		// until a batch comes back short.
		psirtReader := inbound.KnowledgeSubscription.NewReader(busPool, logger.Component("knowledge-reader"),
			store.NewInboxConsumer(pool, comm.Consumer))
		go catchUpReaderLoop(psirtReader, logger.Component("knowledge-reader"))
		logger.Info("knowledge-stream reader enabled (PSIRT ties)")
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
	closeAuth := authedMount(ctx, router, cfg, logger, comm.Handler)
	defer closeAuth()

	// Inbound Governance Position-event intake. Until the Event Infrastructure (M5) bus
	// reader lands, the seam is fed over HTTP with the full kernel Envelope JSON (the reader
	// will call the same Consumer.Handle). A body carrying only {"type","payload"} still
	// decodes — the unset envelope fields are transport metadata the ACL does not read.
	router.Post("/internal/governance-events", func(w http.ResponseWriter, r *http.Request) {
		var env event.Envelope
		if err := json.NewDecoder(r.Body).Decode(&env); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := comm.Consumer.Handle(r.Context(), env); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	if cfg.devPurge {
		router.Delete("/dev/communication", func(w http.ResponseWriter, r *http.Request) {
			if err := comm.Store.Purge(r.Context()); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		})
		logger.Info("DEV purge route enabled (DELETE /dev/communication)")
	}

	logger.Info("listening", observability.String("addr", cfg.addr))
	if err := http.ListenAndServe(cfg.addr, router); err != nil {
		logger.Error("server failed", observability.Err(err))
		os.Exit(1)
	}
}

// workerLoop runs the background workers on a fixed cadence: deliver pending Publications,
// drain the terminal-event outbox (the state-based reconciler), and prune payloads past the
// retention window.
func workerLoop(comm wiring.Communication, logger *observability.Logger) {
	deliverTick := time.NewTicker(2 * time.Second)
	pruneTick := time.NewTicker(1 * time.Hour)
	defer deliverTick.Stop()
	defer pruneTick.Stop()
	ctx := context.Background()
	for {
		select {
		case <-deliverTick.C:
			if _, err := comm.Delivery.DeliverPending(ctx); err != nil {
				logger.Error("deliver failed", observability.Err(err))
			}
			if _, err := comm.Reconcile.Reconcile(ctx); err != nil {
				logger.Error("reconcile failed", observability.Err(err))
			}
		case <-pruneTick.C:
			if n, err := comm.Retention.Prune(ctx); err != nil {
				logger.Error("prune failed", observability.Err(err))
			} else if n > 0 {
				logger.Info("pruned payloads", observability.Int("count", n))
			}
		}
	}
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
		// The CI rebuild callback is the one POST the method-based floor must not judge: its
		// caller holds `delivery:callback`, which can write nothing, and the handler enforces
		// that scope itself (EDR-DELIVERY-01 M2-7 / N-M2h). Every other route keeps the floor.
		r.Use(commhttp.WriteFloorExcept("/api/v1"+commhttp.CallbackRoutePath, auth.RequireWriteScope))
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

// openBus opens the pool on the `bus` database (optionally migrating it), or returns nil when
// no bus DSN is configured — in which case the relay uses a logging publisher and the reader
// is disabled (a single context stays runnable without the bus, dev). The returned cleanup
// closes the pool (a no-op when nil).
func openBus(ctx context.Context, cfg config, logger *observability.Logger) (*pgxpool.Pool, func()) {
	if cfg.busDSN == "" {
		logger.Info("event bus not configured (THEMIS_BUS_DATABASE_DSN empty); using logging publisher, reader disabled")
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

// readerLoop drains the subscribed stream on a fixed cadence; a poison halt (D8) stops the
// loop loudly rather than silent-skipping (the reader has already alerted).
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

// catchUpBatch is the reader's batch size (eventbus' default): a drain that applied this many
// may have more waiting.
const catchUpBatch = 100

// catchUpReaderLoop is readerLoop for a stream read from far behind: each tick drains until a
// batch comes back short, so a first start over a long stream catches up in minutes, not hours.
func catchUpReaderLoop(reader *eventbus.Reader, logger *observability.Logger) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		for {
			n, err := reader.Drain(context.Background())
			if err != nil {
				logger.Error("reader drain failed", observability.Err(err))
				if reader.Halted() {
					logger.Error("stream halted — reader loop stopping until restart")
					return
				}
				break
			}
			if n < catchUpBatch {
				break
			}
		}
	}
}

type logPublisher struct{ logger *observability.Logger }

func (p logPublisher) Publish(_ context.Context, env event.Envelope) error {
	p.logger.Info("published envelope",
		observability.String("id", env.ID), observability.String("type", env.Type),
		observability.String("subject", env.Subject))
	return nil
}
