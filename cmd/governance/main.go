// Command governance runs the Governance bounded context as an independent service
// (EDR-GOVERNANCE-01 D13): the authority for Findings + Enterprise Positions. It serves the
// triage + read REST API, drains the transactional outbox to publish Position/lifecycle
// events, and accepts inbound Knowledge events (ComponentMatched / FaultlineEnriched /
// FaultlineSuperseded) that open-or-update Findings and raise re-evaluation proposals.
// Composition (adapters -> app ports) lives in internal/governance/adapters/wiring.
package main

import (
	"context"
	"encoding/json"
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

	"github.com/themis-project/themis/internal/governance/adapters/inbound"
	"github.com/themis-project/themis/internal/governance/adapters/intelligence"
	"github.com/themis-project/themis/internal/governance/adapters/store"
	"github.com/themis-project/themis/internal/governance/adapters/wiring"
	"github.com/themis-project/themis/internal/governance/app"
	"github.com/themis-project/themis/internal/governance/domain"
	"github.com/themis-project/themis/internal/kernel/event"
	"github.com/themis-project/themis/internal/platform/auth"
	"github.com/themis-project/themis/internal/platform/eventbus"
	"github.com/themis-project/themis/internal/platform/health"
	"github.com/themis-project/themis/internal/platform/observability"
)

// config is read from the environment. Every option is documented here (the
// self-documented-config convention); there is no separate config reference.
type config struct {
	dsn             string // THEMIS_DATABASE_DSN — Postgres DSN (required).
	dbPoolMax       int    // THEMIS_DB_POOL_MAX — the most connections this node holds on its own database (default 8). pgx would otherwise size the pool by the CPU count, and on a large host the nodes together asked Postgres for more connections than it allows (OPS-PGPOOL-1). The bus and auth pools are bounded at 3 each.
	addr            string // THEMIS_GOVERNANCE_ADDR — listen address (default ":8083").
	migrate         bool   // THEMIS_GOVERNANCE_MIGRATE=1 — apply the governance migrations on startup.
	devPurge        bool   // THEMIS_GOVERNANCE_DEV_PURGE=1 — expose DELETE /dev/governance (dev only; never in production).
	migrationsPath  string // THEMIS_GOVERNANCE_MIGRATIONS — path to the governance migrations dir.
	aiEnabled       bool   // THEMIS_GOVERNANCE_AI_ENABLED=1 (and THEMIS_INTELLIGENCE_ENABLED!=0) — wire the real Intelligence client (D13 disable gate).
	intelligenceURL string // THEMIS_INTELLIGENCE_URL — Intelligence Gateway base URL (when AI enabled).
	// THEMIS_INTELLIGENCE_TIMEOUT — how long Governance waits for a recommendation (Go duration,
	// default 60s). It must be >= the Gateway's own per-invocation budget (THEMIS_LLM_TIMEOUT on
	// the Intelligence node), because whichever deadline is SHORTER decides. When this one fires
	// first, Governance hangs up, the Gateway sees its request context cancelled mid-provider-call
	// and reports `provider_error` — so a caller-side timeout is misread as an Intelligence fault.
	intelligenceTimeout time.Duration
	readAPIKey          string // THEMIS_API_KEY — sent as X-API-Key on the Registry, Knowledge and Evidence READS. Required where those nodes run with auth on, or the reads answer 401 (the release-evaluation worker then never publishes). A read-scoped key is enough. Empty = unauthenticated reads (auth-off dev). Never logged.
	registryURL         string // THEMIS_REGISTRY_URL — Registry read-API base URL for the blast-radius multiplier (C2); empty ⇒ the multiplier defaults to 1.0 (fail-safe, no estate amplification).
	knowledgeURL        string // THEMIS_KNOWLEDGE_URL — Knowledge read-API base URL feeding the FindingAssessment Domain Projection (EDR-TRUST-01 T10); empty ⇒ the projection carries the Finding alone (fail-safe, no enrichment).
	evidenceURL         string // THEMIS_EVIDENCE_URL — Evidence read-API base URL for the compare read's evidence-presence guard (EDR-GOVERNANCE-01 D16); empty ⇒ GET /releases/{id}/compare/{candidate} refuses (fail-CLOSED — a compare that cannot verify evidence would over-claim "fixed"). Every other read is unaffected.
	blastRadiusCap      int    // THEMIS_BLAST_RADIUS_CAP — unique-customer count at which the blast multiplier saturates to 2.0× (C2). Default 10 (legacy `intelligence.blast_radius_cap` parity); values < 2 are normalized to the default.
	autoAccept          string // THEMIS_GOVERNANCE_AUTOACCEPT — the Governance-owned auto-accept policy (EDR-GOVERNANCE-01 D15). `observed_not_affected` (default) ships one rule: open + system-raised + not_affected + evidence class `observed` (re-derivable — the version-range verdict and upstream CVE withdrawal). `off` disables auto-accept entirely, so every suppression waits for a human. Vendor VEX (Asserted) is deliberately NOT auto-accepted under either setting.
	// THEMIS_EPSS_DRIFT_THRESHOLD — the EPSS rise that re-surfaces a SUPPRESSED Finding
	// (GOV-14b / D14). Default 0.20, ABSOLUTE not relative: 0.02 → 0.25 is a fringe CVE becoming
	// a likely one, while 0.60 → 0.75 is the same story told louder. This is the safety net under
	// `residual_priority` — zeroing a not_affected / accepted_risk Finding removes it from the
	// queue, which is only safe because this brings it back when the premise moves. An
	// out-of-range value falls back to the default; a misconfigured knob must not disable it.
	epssDriftThreshold float64
	mitigatedWeight    float64 // THEMIS_MITIGATED_WEIGHT — stance weight for `mitigated` in residual_priority (EDR-GOVERNANCE-01 D14). Default 0.5; must be in (0,1]. The other weights are structural and not configurable: not_affected/accepted_risk 0, deferred 0.9, everything open 1.0.

	// THEMIS_REVIEW_BY_INTERVAL — cadence of the review-by timer (EDR-GOVERNANCE-01 D14, RF-2)
	// and of the SLA breach sweep beside it (EDR-REMEDIATION-01 D1):
	// a suppressed Finding whose decision carried a review_by date now past is re-surfaced on a
	// clock, not only when its CVE happens to be enriched. Go duration, default 1h; "0" disables.
	reviewByInterval time.Duration
	// THEMIS_GOVERNANCE_AI_TRIAGE_ENABLED — "1" switches on the AI first look at a Finding that
	// breached its SLA (EDR-AITRIAGE-01). Off by default. On, a worker asks the AI once per
	// breached Critical or High Finding nobody decided and stores the answer as an AI proposal;
	// a person still decides, and the SLA clock and the breach are untouched. Needs the breach
	// sweep (THEMIS_REVIEW_BY_INTERVAL not 0) and the AI seam (THEMIS_GOVERNANCE_AI_ENABLED=1).
	aiTriageEnabled bool
	// THEMIS_GOVERNANCE_AI_TRIAGE_DAILY_LIMIT — most asks per rolling 24 hours. Default 50.
	aiTriageDailyLimit int
	// THEMIS_REVIEW_WARNING — how far ahead of a decision's review-by date the review-by sweep
	// announces governance.review_due_soon.v1, once per Position version (EDR-REMEDIATION-01 D2).
	// Go duration, default 336h (14 days); "0" turns the warning off (expiry still re-surfaces).
	reviewWarning time.Duration
	// THEMIS_FIX_AVAILABLE_INTERVAL — cadence of the fix-available sweep (EDR-INCIDENT-01 D1):
	// Knowledge's per-occurrence "a vendor fix is newly on record for something this release
	// has open" notices are gathered per release and announced as ONE governance.fix_available.v1
	// each; the interval is also the gathering window. Go duration, default 10m; "0" disables
	// (notices are still recorded, nothing announces them).
	fixAvailableInterval time.Duration
	// THEMIS_SCOPE_SWEEP_INTERVAL — cadence of the scoped-decision sweep (EDR-SYNC-01 D4): a
	// decision taken with scope project / product is applied to the Findings it reaches on this
	// clock (the person asked for minutes, not seconds). Findings born later are reached on the
	// release-evaluation worker regardless. Go duration, default 1m; "0" disables the sweep
	// (decisions stay pending; nothing is lost).
	scopeSweepInterval time.Duration
	// caseRefreshInterval — THEMIS_PSIRT_CASE_REFRESH_INTERVAL — how often every OPEN PSIRT case
	// is brought in line with what its CVE is tied to (EDR-PSIRT-02 step I5 part 2). A new match
	// reaches its case within seconds over the event path; this period is what moves a
	// candidate, which no event announces. Go duration, default 1h; "0" disables (a case then
	// moves on a new match, or when a person refreshes it).
	caseRefreshInterval time.Duration
	// THEMIS_SCORE_SWEEP_INTERVAL — cadence of the CVSS assessment sweep (EDR-SCORING-01 S4,
	// shadow): every Finding's components are re-assessed from Knowledge's source ratings and
	// Registry's CR / IR / AR, and a revision is written only where something changed. It runs
	// once at startup. Go duration, default 6h; "0" disables (GET /findings/{id}/score then
	// shows only what was assessed before). Nothing reads these scores for priority yet.
	scoreSweepInterval time.Duration
	rejudgeRanges      bool // THEMIS_GOVERNANCE_REJUDGE_RANGES=1 — run the ONE-TIME version-range re-judge at startup (KN-GO-2): every undecided Finding is re-checked against its card's reconciled ranges with the same rule an enrichment applies, and (VEX-RAISE-1) against its card's vendor statements, so a not_affected that applies to the release gets its proposal; the configured policy decides. For after a comparator correction (KN-GO-1), when the cards did not change and nothing else re-triggers the rule. Idempotent; set it once, restart, unset it.

	busDSN            string // THEMIS_BUS_DATABASE_DSN — DSN of the platform `bus` database holding the event_log. When set, the outbox relay publishes to the real event bus (EB-04); when empty, a logging stand-in is used (single-context dev without the bus).
	busMigrate        bool   // THEMIS_BUS_MIGRATE=1 — apply the bus migrations to THEMIS_BUS_DATABASE_DSN on startup (dev convenience).
	busMigrationsPath string // THEMIS_BUS_MIGRATIONS — path to the bus migrations dir (default internal/platform/eventbus/migrations).

	authDSN      string // THEMIS_AUTH_DATABASE_DSN — DSN of the shared `auth` database (api_keys). When set, inbound /api/v1 requests require a valid X-API-Key (EDR-SECURITY-01); when empty, auth is disabled (dev) unless THEMIS_AUTH_REQUIRED=1.
	authRequired bool   // THEMIS_AUTH_REQUIRED=1 — hard-fail startup when THEMIS_AUTH_DATABASE_DSN is empty (production guard so a node can never boot open).
}

func loadConfig() config {
	return config{
		dsn:                 os.Getenv("THEMIS_DATABASE_DSN"),
		dbPoolMax:           health.PoolMax(os.Getenv(health.PoolMaxEnv)),
		addr:                envDefault("THEMIS_GOVERNANCE_ADDR", ":8083"),
		migrate:             os.Getenv("THEMIS_GOVERNANCE_MIGRATE") == "1",
		devPurge:            os.Getenv("THEMIS_GOVERNANCE_DEV_PURGE") == "1",
		migrationsPath:      envDefault("THEMIS_GOVERNANCE_MIGRATIONS", "internal/governance/adapters/store/migrations"),
		aiEnabled:           os.Getenv("THEMIS_GOVERNANCE_AI_ENABLED") == "1" && os.Getenv("THEMIS_INTELLIGENCE_ENABLED") != "0",
		intelligenceURL:     envDefault("THEMIS_INTELLIGENCE_URL", "http://localhost:8086"),
		intelligenceTimeout: envDurationDefault("THEMIS_INTELLIGENCE_TIMEOUT", 60*time.Second),
		readAPIKey:          strings.TrimSpace(os.Getenv("THEMIS_API_KEY")),
		registryURL:         envDefault("THEMIS_REGISTRY_URL", "http://localhost:8082"),
		knowledgeURL:        envDefault("THEMIS_KNOWLEDGE_URL", "http://localhost:8085"),
		evidenceURL:         envDefault("THEMIS_EVIDENCE_URL", "http://localhost:8081"),
		blastRadiusCap:      envIntDefault("THEMIS_BLAST_RADIUS_CAP", domain.DefaultBlastRadiusCap),
		autoAccept:          envDefault("THEMIS_GOVERNANCE_AUTOACCEPT", autoAcceptObservedNotAffected),
		mitigatedWeight:     envFloatDefault("THEMIS_MITIGATED_WEIGHT", domain.DefaultMitigatedWeight),
		epssDriftThreshold:  envFloatDefault("THEMIS_EPSS_DRIFT_THRESHOLD", domain.DefaultEPSSDriftThreshold),

		busDSN:               os.Getenv("THEMIS_BUS_DATABASE_DSN"),
		rejudgeRanges:        os.Getenv("THEMIS_GOVERNANCE_REJUDGE_RANGES") == "1",
		reviewByInterval:     envDurationDefault("THEMIS_REVIEW_BY_INTERVAL", time.Hour),
		reviewWarning:        envDurationDefault("THEMIS_REVIEW_WARNING", domain.DefaultReviewWarning),
		aiTriageEnabled:      os.Getenv("THEMIS_GOVERNANCE_AI_TRIAGE_ENABLED") == "1",
		aiTriageDailyLimit:   envIntDefault("THEMIS_GOVERNANCE_AI_TRIAGE_DAILY_LIMIT", app.DefaultAITriageDailyLimit),
		fixAvailableInterval: envDurationDefault("THEMIS_FIX_AVAILABLE_INTERVAL", app.DefaultFixAvailableInterval),
		scopeSweepInterval:   envDurationDefault("THEMIS_SCOPE_SWEEP_INTERVAL", app.DefaultScopeSweepInterval),
		scoreSweepInterval:   envDurationDefault("THEMIS_SCORE_SWEEP_INTERVAL", app.DefaultScoreSweepInterval),
		caseRefreshInterval:  envDurationDefault("THEMIS_PSIRT_CASE_REFRESH_INTERVAL", app.DefaultCaseRefreshInterval),
		busMigrate:           os.Getenv("THEMIS_BUS_MIGRATE") == "1",
		busMigrationsPath:    envDefault("THEMIS_BUS_MIGRATIONS", eventbus.DefaultMigrationsPath),

		authDSN:      os.Getenv("THEMIS_AUTH_DATABASE_DSN"),
		authRequired: os.Getenv("THEMIS_AUTH_REQUIRED") == "1",
	}
}

func main() {
	cfg := loadConfig()
	ctx := context.Background()

	logger, shutdownObs, err := observability.Setup(ctx, observability.ConfigFromEnv("governance"))
	if err != nil {
		log.Fatalf("governance: observability: %v", err)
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

	// Disable gate (D13): one wiring choice — the real Intelligence client enables AI,
	// the no-op advisor disables it. The pipeline is correct either way.
	var advisor app.PositionAdvisor = intelligence.NoopAdvisor{}
	if cfg.aiEnabled {
		// The SAME node credential the three read seams carry (THEMIS_API_KEY). Note the scope
		// this one needs is larger: a capability invoke is a POST, so an Intelligence node with
		// auth on refuses a read-only key — see WithAPIKey's doc and INSTALLATION.md.
		advisor = intelligence.NewClient(cfg.intelligenceURL, &http.Client{Timeout: cfg.intelligenceTimeout}).
			WithAPIKey(cfg.readAPIKey)
		logger.Info("AI enrichment enabled",
			observability.String("intelligence_url", cfg.intelligenceURL),
			observability.Bool("api_key_set", cfg.readAPIKey != ""))
	}

	busPool, closeBus := openBus(ctx, cfg, logger)
	defer closeBus()

	var publisher store.Publisher = logPublisher{logger}
	if busPool != nil {
		publisher = eventbus.NewPublisher(busPool)
	}

	gov := wiring.Wire(pool, publisher, advisor, cfg.registryURL, cfg.knowledgeURL, cfg.evidenceURL, cfg.readAPIKey,
		cfg.blastRadiusCap, cfg.mitigatedWeight, cfg.epssDriftThreshold, logger.Component("api"),
		autoAcceptPolicies(cfg.autoAccept, logger)...)

	// Whether the read seams carry a credential is the difference between a working pipeline and
	// a 401 loop on an auth-enabled estate, so it is said once at startup — as a BOOLEAN. The
	// key itself is never logged.
	logger.Info("registry/knowledge/evidence read seams",
		observability.String("registry_url", cfg.registryURL),
		observability.String("knowledge_url", cfg.knowledgeURL),
		observability.String("evidence_url", cfg.evidenceURL),
		observability.Bool("api_key_set", cfg.readAPIKey != ""))

	go relayLoop(gov.Reconcile, logger.Component("reconcile"))

	// The one-time version-range re-judge (KN-GO-2). Opt-in, runs once, and says what it did:
	// the operator who set the variable is waiting for exactly these three numbers.
	if cfg.rejudgeRanges {
		if gov.Rejudge == nil {
			logger.Warn("THEMIS_GOVERNANCE_REJUDGE_RANGES=1 but THEMIS_KNOWLEDGE_URL is empty — nothing to judge against; pass skipped")
		} else {
			go func() {
				rl := logger.Component("rejudge")
				rl.Info("version-range re-judge starting (THEMIS_GOVERNANCE_REJUDGE_RANGES=1)")
				res, err := gov.Rejudge.Run(ctx)
				if err != nil {
					rl.Error("version-range re-judge aborted", observability.Err(err),
						observability.Int("faultlines", res.Faultlines), observability.Int("raised", res.Raised), observability.Int("vendor_raised", res.VendorRaised), observability.Int("rollforward_raised", res.RollForwardRaised), observability.Int("fixes_restamped", res.FixesRestamped), observability.Int("skipped", res.Skipped))
					return
				}
				rl.Info("version-range re-judge done — unset THEMIS_GOVERNANCE_REJUDGE_RANGES before the next restart",
					observability.Int("faultlines", res.Faultlines), observability.Int("raised", res.Raised), observability.Int("vendor_raised", res.VendorRaised), observability.Int("rollforward_raised", res.RollForwardRaised), observability.Int("fixes_restamped", res.FixesRestamped), observability.Int("skipped", res.Skipped))
			}()
		}
	}

	// The release-evaluation worker (EDR-DELIVERY-01 N-M2b): the inbound consumer records a
	// pending row inside the inbox transaction, and this drains it — resolving the Release's
	// product and project over the Registry read API, counting its Findings and publishing
	// governance.release_evaluated.v1. It runs here rather than on the reader path because a
	// handler error halts the whole Knowledge stream (EDR-EVENTBUS-01 D8), and a Registry outage
	// must cost a retry, not the pipeline.
	// The review-by timer (RF-2): asks "has anyone looked at this lately?" on a clock. It marks
	// and announces; it decides nothing.
	if cfg.reviewByInterval > 0 {
		gov.ReviewBy.WithWarnings(gov.Store, cfg.reviewWarning)
		rb := logger.Component("review-by")
		go gov.ReviewBy.RunEvery(ctx, cfg.reviewByInterval, func(checked, resurfaced, warned int, err error) {
			if err != nil {
				rb.Error("review-by sweep failed", observability.Err(err), observability.Int("checked", checked), observability.Int("resurfaced", resurfaced), observability.Int("warned", warned))
				return
			}
			if checked > 0 || warned > 0 {
				rb.Info("review-by sweep", observability.Int("checked", checked), observability.Int("resurfaced", resurfaced), observability.Int("warned", warned))
			}
		})
		logger.Info("review-by timer enabled", observability.String("interval", cfg.reviewByInterval.String()))
		// The SLA breach sweep (EDR-REMEDIATION-01 D1) rides the same cadence: it announces
		// governance.sla_breached.v1 once per Finding per SLA period and changes nothing else.
		sl := logger.Component("sla")
		go gov.SLA.RunEvery(ctx, cfg.reviewByInterval, func(checked, breached int, err error) {
			if err != nil {
				sl.Error("SLA breach sweep failed", observability.Err(err), observability.Int("checked", checked), observability.Int("breached", breached))
				return
			}
			if breached > 0 {
				sl.Info("SLA breach sweep", observability.Int("checked", checked), observability.Int("breached", breached))
			}
		})
	} else {
		logger.Warn("review-by timer DISABLED (THEMIS_REVIEW_BY_INTERVAL=0) — an expired review_by date re-surfaces a Finding only when its CVE is next enriched, and no SLA breach is announced (deadlines still show on the posture)")
	}
	// The fix-available sweep (EDR-INCIDENT-01 D1): one message per release when a vendor fix is
	// newly on record for something it has open. It announces; it decides nothing.
	if cfg.fixAvailableInterval > 0 {
		fa := logger.Component("fix-available")
		go gov.FixAvailable.RunEvery(ctx, cfg.fixAvailableInterval, func(announced int, err error) {
			if err != nil {
				fa.Error("fix-available sweep failed", observability.Err(err), observability.Int("announced", announced))
				return
			}
			if announced > 0 {
				fa.Info("fix-available sweep", observability.Int("releases_announced", announced))
			}
		})
		logger.Info("fix-available sweep enabled", observability.String("interval", cfg.fixAvailableInterval.String()))
	} else {
		logger.Warn("fix-available sweep DISABLED (THEMIS_FIX_AVAILABLE_INTERVAL=0) — a vendor fix published for an open component is recorded but never announced")
	}
	// The CVSS assessment sweep (EDR-SCORING-01 S4, shadow). It writes assessment revisions only.
	switch {
	case gov.Scores == nil:
		logger.Warn("CVSS assessment DISABLED: no Knowledge read seam (THEMIS_KNOWLEDGE_URL)")
	case cfg.scoreSweepInterval > 0:
		sc := logger.Component("cvss-assessment")
		go gov.Scores.RunEvery(ctx, cfg.scoreSweepInterval, func(r app.SweepResult, err error) {
			if err != nil {
				sc.Error("CVSS assessment sweep failed", observability.Err(err))
				return
			}
			fields := []observability.Field{observability.Int("assessed", r.Assessed), observability.Int("changed", r.Changed), observability.Int("failed", r.Failed)}
			if r.FirstError != nil {
				sc.Warn("CVSS assessment sweep", append(fields, observability.Err(r.FirstError))...)
				return
			}
			sc.Info("CVSS assessment sweep", fields...)
		})
		logger.Info("CVSS assessment sweep enabled", observability.String("interval", cfg.scoreSweepInterval.String()))
	default:
		logger.Warn("CVSS assessment sweep DISABLED (THEMIS_SCORE_SWEEP_INTERVAL=0)")
	}
	// The scoped-decision sweep (EDR-SYNC-01 D4): a person's project- or product-wide decision
	// reaches the Findings it covers. It applies the person's own decision; it decides nothing.
	switch {
	case gov.Scope == nil:
		logger.Warn("scope sweep DISABLED (no Registry seam) — a decision taken with scope project/product stays pending until THEMIS_REGISTRY_URL is set, and a decision cannot be copied")
	case cfg.scopeSweepInterval > 0:
		sc := logger.Component("scope")
		go gov.Scope.RunEvery(ctx, cfg.scopeSweepInterval, func(res app.ScopeResult, err error) {
			if err != nil {
				sc.Error("scope sweep failed", observability.Err(err), observability.Int("decisions", res.Decisions), observability.Int("applied", res.Applied), observability.Int("copies", res.Copies), observability.Int("copied", res.Copied))
				return
			}
			if res.Decisions > 0 {
				sc.Info("scope sweep", observability.Int("decisions", res.Decisions), observability.Int("applied", res.Applied))
			}
			if res.Copies > 0 {
				// EDR-SYNC-01 D11: the one-time copies of a decision to the Findings the person picked.
				sc.Info("decision copy", observability.Int("decisions", res.Copies), observability.Int("copied", res.Copied))
			}
		})
		logger.Info("scope sweep enabled", observability.String("interval", cfg.scopeSweepInterval.String()))
	default:
		logger.Warn("scope sweep DISABLED (THEMIS_SCOPE_SWEEP_INTERVAL=0) — scoped decisions reach Findings born later only, and decision copies stay pending")
	}
	// The expiry of rebuild recommendations (EDR-REBUILD-01 D32, step R4), on the cadence of the
	// review-by timer. It evaluates nothing and builds nothing; with the timer off, an expired
	// recommendation is still expired by the clock and is recorded by the next trigger or approval.
	if cfg.reviewByInterval > 0 {
		go gov.RebuildExpiry.RunEvery(ctx, cfg.reviewByInterval, func(expired int, err error) {
			if err != nil {
				logger.Error("rebuild recommendation expiry sweep failed", observability.Err(err))
			} else if expired > 0 {
				logger.Info("rebuild recommendations expired", observability.Int("expired", expired))
			}
		})
	}
	// The PSIRT case worker (EDR-PSIRT-02 step I5 part 2): it settles the case signals the event
	// path recorded (the case rule, an open case kept in line, a closed case reopened on a new
	// exposure) and refreshes every open case on its own period.
	go gov.CaseSignals.RunEvery(ctx, app.DefaultCaseSignalInterval, cfg.caseRefreshInterval)
	logger.Info("psirt case worker enabled",
		observability.String("poll", app.DefaultCaseSignalInterval.String()),
		observability.String("refresh", cfg.caseRefreshInterval.String()))
	// The AI first look at a breached Finding (EDR-AITRIAGE-01). Off unless switched on; it
	// reads the breach log the SLA sweep writes and asks the AI one Finding at a time.
	if cfg.aiTriageEnabled {
		gov.AITriage.Configure(app.AITriageConfig{Enabled: true, DailyLimit: cfg.aiTriageDailyLimit})
		tl := logger.Component("ai-triage")
		go gov.AITriage.RunEvery(ctx, app.DefaultAITriageInterval, func(run app.AITriageRun, err error) {
			if err != nil {
				tl.Error("AI triage pass failed", observability.Err(err), observability.Int("proposed", run.Proposed),
					observability.Int("no_answer", run.NoAnswer), observability.Int("outages", run.Outages))
				return
			}
			if run.Proposed+run.NoAnswer+run.Skipped+run.Outages > 0 || (run.Stopped != "" && run.Stopped != app.AITriageStoppedDailyLimit) {
				tl.Info("AI triage pass", observability.Int("proposed", run.Proposed), observability.Int("no_answer", run.NoAnswer),
					observability.Int("skipped", run.Skipped), observability.Int("outages", run.Outages), observability.String("stopped", run.Stopped))
			}
		})
		logger.Info("AI triage worker enabled", observability.String("poll", app.DefaultAITriageInterval.String()),
			observability.Int("daily_limit", cfg.aiTriageDailyLimit))
		if !cfg.aiEnabled {
			logger.Warn("AI triage is on but the AI seam is off (THEMIS_GOVERNANCE_AI_ENABLED is not 1, or THEMIS_INTELLIGENCE_ENABLED=0) — every pass stops at once and nothing is asked or recorded")
		}
		if cfg.reviewByInterval <= 0 {
			logger.Warn("AI triage is on but the SLA breach sweep is off (THEMIS_REVIEW_BY_INTERVAL=0) — no new breach is recorded, so no new Finding will be asked about")
		}
	} else {
		logger.Info("AI triage worker off (THEMIS_GOVERNANCE_AI_TRIAGE_ENABLED is not 1)")
	}
	// The rebuild-trigger worker (EDR-REBUILD-01 step R2 part 2): it judges each recorded trigger
	// and records a decision with its event. It asks no build system for anything.
	if gov.RebuildTriggers != nil {
		go gov.RebuildTriggers.RunEvery(ctx, app.DefaultRebuildTriggerInterval)
		logger.Info("rebuild-trigger worker enabled",
			observability.String("poll", app.DefaultRebuildTriggerInterval.String()))
	} else {
		logger.Warn("rebuild-trigger worker DISABLED (needs THEMIS_REGISTRY_URL and THEMIS_KNOWLEDGE_URL) — rebuild triggers are recorded and wait unjudged")
	}
	if gov.Evaluations != nil {
		go gov.Evaluations.Run(ctx)
		logger.Info("release-evaluation worker enabled",
			observability.String("poll", app.DefaultReleaseEvaluationPoll.String()))
	} else {
		logger.Warn("release-evaluation worker DISABLED — THEMIS_REGISTRY_URL is empty, so a Release's " +
			"product and project cannot be resolved; pending evaluations will queue until it is set")
	}

	// The bus reader drives Finding open/update + re-evaluation off the Knowledge stream
	// (EB-07/08). Without a bus it is disabled — inbound events then arrive only over the
	// /internal HTTP seam below (dev).
	if busPool != nil {
		reader := inbound.Subscription.NewReader(busPool, logger.Component("reader"),
			store.NewInboxConsumer(pool, gov.Consumer))
		go readerLoop(reader, logger.Component("reader"))
		logger.Info("knowledge-stream reader enabled")
		// The Communication stream carries one fact for Governance: a rebuild cycle closed
		// while decisions had joined it, so the policy is evaluated once more (EDR-REBUILD-01
		// D21). Its own cursor, the same inbox.
		cycles := inbound.CommunicationSubscription.NewReader(busPool, logger.Component("reader-communication"),
			store.NewInboxConsumer(pool, gov.Consumer))
		go readerLoop(cycles, logger.Component("reader-communication"))
		logger.Info("communication-stream reader enabled")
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
	closeAuth := authedMount(ctx, router, cfg, logger, gov.Handler)
	defer closeAuth()

	// Inbound Knowledge-event intake. Until the Event Infrastructure (M5) bus reader lands,
	// the seam is fed over HTTP with the full kernel Envelope JSON (the reader will call the
	// same Consumer.Handle). A body carrying only {"type","payload"} still decodes — the
	// unset envelope fields are transport metadata the ACL does not read.
	router.Post("/internal/knowledge-events", func(w http.ResponseWriter, r *http.Request) {
		var env event.Envelope
		if err := json.NewDecoder(r.Body).Decode(&env); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := gov.Consumer.Handle(r.Context(), env); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	if cfg.devPurge {
		router.Delete("/dev/governance", func(w http.ResponseWriter, r *http.Request) {
			if err := gov.Store.Purge(r.Context()); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		})
		logger.Info("DEV purge route enabled (DELETE /dev/governance)")
	}

	logger.Info("listening", observability.String("addr", cfg.addr))
	if err := http.ListenAndServe(cfg.addr, router); err != nil {
		logger.Error("server failed", observability.Err(err))
		os.Exit(1)
	}
}

// relayLoop drains the transactional outbox on a fixed cadence via the state-based
// reconciler (D12) — publishing Position/lifecycle events. The publisher is a logging
// stand-in until the Event Infrastructure (M5) event bus is available.
func relayLoop(recon *app.ReconcileService, logger *observability.Logger) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		if _, err := recon.Reconcile(context.Background()); err != nil {
			logger.Error("reconcile failed", observability.Err(err))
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

// envDurationDefault reads a Go duration env var, falling back to def when unset or unparseable.
func envDurationDefault(key string, def time.Duration) time.Duration {
	if v := os.Getenv(key); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return def
}

// envIntDefault reads an integer env var, falling back to def when unset, empty, or unparseable
// (the wiring layer further normalizes out-of-range values, so a bad value degrades to the
// default rather than failing startup).
func envIntDefault(key string, def int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

// Auto-accept policy names for THEMIS_GOVERNANCE_AUTOACCEPT (EDR-GOVERNANCE-01 D15).
const (
	autoAcceptObservedNotAffected = "observed_not_affected"
	autoAcceptOff                 = "off"
)

// autoAcceptPolicies resolves the configured Governance-owned auto-accept policy (D15).
//
// It is logged either way, and that is deliberate: which suppressions happen without a human is
// the kind of thing an operator must be able to read off a node's startup line rather than infer
// from behaviour. The empty-policy state is exactly what made the EDR-TRUST-01 T4 constitutional
// bar unobservable on the VM (TRUST-7) — "barred by the constitution" and "no policy configured"
// looked identical — so `off` now announces itself instead of being the silent default.
//
// An unrecognized value falls back to the default rather than failing startup, and says so. A
// typo must not silently disable governance automation, nor take a node down.
func autoAcceptPolicies(name string, logger *observability.Logger) []domain.PolicyRule {
	switch name {
	case autoAcceptOff:
		logger.Info("auto-accept DISABLED — every proposal, including provable not_affected, waits for a human",
			observability.String("policy", autoAcceptOff))
		return nil
	case autoAcceptObservedNotAffected:
	default:
		logger.Warn("unknown THEMIS_GOVERNANCE_AUTOACCEPT — falling back to the default policy",
			observability.String("given", name), observability.String("using", autoAcceptObservedNotAffected))
	}
	rule := domain.AutoAcceptObservedNotAffectedPolicy()
	logger.Info("auto-accept policy enabled: system-raised not_affected on observed evidence only "+
		"(vendor VEX is Asserted and still waits for a human)", observability.String("policy", rule.Name()))
	return []domain.PolicyRule{rule}
}

// envFloatDefault reads a float knob, falling back to def when unset or unparseable. Out-of-range
// values are rejected here as well as in the domain: a weight outside (0,1] would either suppress
// Findings that should still be triaged or inflate one past its intrinsic priority, and neither
// is worth failing startup over when a sane default exists.
func envFloatDefault(key string, def float64) float64 {
	if v := os.Getenv(key); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil && f > 0 && f <= 1 {
			return f
		}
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

type logPublisher struct{ logger *observability.Logger }

func (p logPublisher) Publish(_ context.Context, env event.Envelope) error {
	p.logger.Info("published envelope",
		observability.String("id", env.ID), observability.String("type", env.Type),
		observability.String("subject", env.Subject))
	return nil
}
