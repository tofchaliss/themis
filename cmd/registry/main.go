// Command registry runs the registry supporting context as an independent service:
// the REST API for registering the Product → Project → Release identity hierarchy and
// looking up releases (including the ReleaseExists query that backs Evidence's
// SubjectRef). Composition (adapters -> app ports) lives in
// internal/registry/adapters/wiring.
package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"

	"github.com/go-chi/chi/v5"
	"github.com/golang-migrate/migrate/v4"
	_ "github.com/golang-migrate/migrate/v4/database/postgres"
	_ "github.com/golang-migrate/migrate/v4/source/file"

	"github.com/themis-project/themis/internal/platform/auth"
	"github.com/themis-project/themis/internal/platform/health"
	"github.com/themis-project/themis/internal/platform/observability"
	"github.com/themis-project/themis/internal/registry/adapters/wiring"
)

// config is read from the environment. Every option is documented here (the
// self-documented-config convention); there is no separate config reference.
type config struct {
	dsn            string // THEMIS_DATABASE_DSN — Postgres DSN (required).
	dbPoolMax      int    // THEMIS_DB_POOL_MAX — the most connections this node holds on its own database (default 8). pgx would otherwise size the pool by the CPU count, and on a large host the nodes together asked Postgres for more connections than it allows (OPS-PGPOOL-1). The bus and auth pools are bounded at 3 each.
	addr           string // THEMIS_REGISTRY_ADDR — listen address (default ":8082").
	migrate        bool   // THEMIS_REGISTRY_MIGRATE=1 — apply the registry migrations on startup.
	devPurge       bool   // THEMIS_REGISTRY_DEV_PURGE=1 — expose DELETE /dev/registry (dev only; never in production).
	migrationsPath string // THEMIS_REGISTRY_MIGRATIONS — path to the registry migrations dir.

	authDSN      string // THEMIS_AUTH_DATABASE_DSN — DSN of the shared `auth` database (api_keys). When set, inbound /api/v1 requests require a valid X-API-Key (EDR-SECURITY-01); when empty, auth is disabled (dev) unless THEMIS_AUTH_REQUIRED=1.
	authRequired bool   // THEMIS_AUTH_REQUIRED=1 — hard-fail startup when THEMIS_AUTH_DATABASE_DSN is empty (production guard so a node can never boot open).
}

func loadConfig() config {
	return config{
		dsn:            os.Getenv("THEMIS_DATABASE_DSN"),
		dbPoolMax:      health.PoolMax(os.Getenv(health.PoolMaxEnv)),
		addr:           envDefault("THEMIS_REGISTRY_ADDR", ":8082"),
		migrate:        os.Getenv("THEMIS_REGISTRY_MIGRATE") == "1",
		devPurge:       os.Getenv("THEMIS_REGISTRY_DEV_PURGE") == "1",
		migrationsPath: envDefault("THEMIS_REGISTRY_MIGRATIONS", "internal/registry/adapters/store/migrations"),

		authDSN:      os.Getenv("THEMIS_AUTH_DATABASE_DSN"),
		authRequired: os.Getenv("THEMIS_AUTH_REQUIRED") == "1",
	}
}

func main() {
	cfg := loadConfig()
	ctx := context.Background()

	logger, shutdownObs, err := observability.Setup(ctx, observability.ConfigFromEnv("registry"))
	if err != nil {
		log.Fatalf("registry: observability: %v", err)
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

	apiHandler, st := wiring.RegistryAPI(pool)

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
		health.ExecCheck("migrations", pool, "SELECT version FROM "+registryMigrationsTable+" LIMIT 1"),
		credWatch.Check("db-credentials"),
	))
	closeAuth := authedMount(ctx, router, cfg, logger, apiHandler)
	defer closeAuth()
	if cfg.devPurge {
		router.Delete("/dev/registry", func(w http.ResponseWriter, r *http.Request) {
			if err := st.Purge(r.Context()); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		})
		logger.Info("DEV purge route enabled (DELETE /dev/registry)")
	}

	logger.Info("listening", observability.String("addr", cfg.addr))
	if err := http.ListenAndServe(cfg.addr, router); err != nil {
		logger.Error("server failed", observability.Err(err))
		os.Exit(1)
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
		r.Use(auth.RequireWriteScope)
		r.Mount("/api/v1", handler)
	})
	logger.Info("API-key auth enabled (X-API-Key)")
	return closeAuth
}

// registryMigrationsTable is Registry's OWN golang-migrate bookkeeping table.
//
// Registry co-locates its identity tables in the `evidence` database, because the
// registry-backed SubjectRef reads them in-process over Evidence's pool. Both binaries
// therefore migrate the same database, and golang-migrate defaults to one shared
// `schema_migrations` table — so whichever migrated second read the other's version number,
// concluded it was up to date, and silently skipped its own CREATE TABLEs.
const registryMigrationsTable = "registry_schema_migrations"

// migrationDSN returns dsn with the migrations-table parameter attached.
//
// It MUST be a separate string from the pool DSN, which is the trap this fixes: the obvious
// approach — putting `x-migrations-table` on the one shared DSN — makes migration succeed and
// then kills the service, because pgx forwards the unknown parameter to Postgres as a startup
// option and every runtime connection fails with
// `FATAL: unrecognized configuration parameter "x-migrations-table"`. golang-migrate reads it
// from the URL; pgx must never see it.
func migrationDSN(dsn string) (string, error) {
	u, err := url.Parse(dsn)
	if err != nil {
		return "", fmt.Errorf("registry: unparseable DSN: %w", err)
	}
	q := u.Query()
	q.Set("x-migrations-table", registryMigrationsTable)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func applyMigrations(dsn, path string) error {
	mdsn, err := migrationDSN(dsn)
	if err != nil {
		return err
	}
	m, err := migrate.New("file://"+path, mdsn)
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
