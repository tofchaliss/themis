// Package wiring is the Knowledge context's composition helper: it builds the read-side
// REST handler and the full correlation pipeline (Evidence read-API client → discovery →
// FaultlineService → store) over a pgx pool, so the binary and tests share one wiring. The
// Postgres Store implements the read ports (Repository + ProjectionReader), the MatchRecorder,
// and the transactional outbox directly.
package wiring

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/themis-project/themis/internal/knowledge/adapters/evidence"
	"github.com/themis-project/themis/internal/knowledge/adapters/feed"
	"github.com/themis-project/themis/internal/knowledge/adapters/governance"
	knhttp "github.com/themis-project/themis/internal/knowledge/adapters/http"
	"github.com/themis-project/themis/internal/knowledge/adapters/inbound"
	"github.com/themis-project/themis/internal/knowledge/adapters/registry"
	"github.com/themis-project/themis/internal/knowledge/adapters/store"
	"github.com/themis-project/themis/internal/knowledge/adapters/vex"
	"github.com/themis-project/themis/internal/knowledge/app"
	"github.com/themis-project/themis/internal/knowledge/domain"
)

// vexParserAdapter bridges the OpenVEX parser (an adapter) to the app's VEXParser port.
type vexParserAdapter struct{}

func (vexParserAdapter) Parse(raw []byte) ([]app.VEXStatement, error) {
	stmts, err := vex.ParseOpenVEX(raw)
	if err != nil {
		return nil, err
	}
	out := make([]app.VEXStatement, len(stmts))
	for i, s := range stmts {
		out[i] = app.VEXStatement{CVE: s.CVE, Package: s.Package, Status: s.Status, Justification: s.Justification}
	}
	return out, nil
}

// evidenceClient builds the ONE Evidence read client every seam in this context shares
// (correlation's inventory, the uploaded VEX document, the scanner report's identity
// candidates, the re-verdict bridge), so the credential is attached in exactly one place — a
// second client built without the key would 401 on an auth-enabled Evidence node while the
// first one worked.
//
// With a key every read carries it as X-API-Key: on an estate where Evidence runs with auth on
// (THEMIS_AUTH_DATABASE_DSN set), an unauthenticated inventory read answers 401 and an uploaded
// SBOM correlates to nothing — the pipeline stops at its first hop, silently. A READ-scoped key
// is enough; Knowledge writes to no peer. Empty = unauthenticated reads (auth-off dev). Same
// variable, THEMIS_API_KEY, as every other node's inter-service calls.
func evidenceClient(baseURL, apiKey string) *evidence.Client {
	return evidence.NewClient(baseURL, nil).WithAPIKey(apiKey)
}

type idGen struct{}

func (idGen) NewID() string { return uuid.NewString() }

type sysClock struct{}

func (sysClock) Now() time.Time { return time.Now().UTC() }

// Knowledge bundles the composed Knowledge components: the read-API handler (routes under
// /faultlines — mount under /api/v1), the Store (operational tasks / dev purge), the inbound
// Evidence-event Consumer (the correlation worker's input), the outbox Relay, and (when the
// NVD watch is enabled) the scheduled Watch worker for the composition root to poll.
type Knowledge struct {
	Handler  http.Handler
	Store    *store.Store
	Consumer *inbound.Consumer
	// Correlation is exposed so the composition root can attach the progress reporter
	// (OBS-CORR-1) — the one place a logger lives.
	Correlation *app.CorrelationService
	Relay       *store.Relay
	Backfill    *app.BackfillService         // nil when NVD enrichment is disabled
	Signals     *app.SignalEnrichmentService // nil when exploit-signal enrichment is disabled
	RedHat      *app.RedHatEnrichmentService // nil when the Red Hat vendor feed is disabled
	Alpine      *app.AlpineEnrichmentService // nil when the Alpine secdb feed is disabled
	Rocky       *app.RockyEnrichmentService  // nil when the Rocky RXSA errata feed is disabled
	// RockyErrata is the per-CVE RLSA fix-bound sweep (KN-MODULE-4); nil when Rocky is disabled.
	// It rides the same enable flag as Rocky — one Rocky source, two shapes: RXSA whole-universe
	// (tiny, Rocky-exclusive packages) and RLSA per-CVE (large, the modular fix bounds).
	RockyErrata *app.BackfillService
	Vexfeed     *app.VexEnrichmentService // nil when the generic CSAF-VEX feed is disabled
	// Ratings records and reads CVSS source truth (EDR-SCORING-01 S2). Always set.
	Ratings *app.RatingService
	// CVEOrg records CVE.org CNA / ADP ratings; nil unless THEMIS_CVEORG_ENABLED=1.
	CVEOrg *app.CVEOrgEnrichmentService
	Health *app.FeedHealthService // always set; the schedulers record into it (B1)
	// Reattribute re-asks the discovery feeds about components already in the estate, so cards
	// folded before fix-attribution existed gain it without a new SBOM (KN-FIX-2). Always set —
	// it rides the always-on OSV discovery source, not an opt-in feed.
	Reattribute *app.ReattributeService
	// Rediscovery re-runs the full discovery fan-out for the stalest correlated releases
	// (KN-RECOR-1), so a CVE published after a release's last upload still reaches its
	// inventory. Always set — like Reattribute, it rides the always-on discovery source; the
	// composition root decides whether to run its loop.
	Rediscovery *app.RediscoveryService
	// Reverdict re-judges match rows whose verdict stamp lags their card (EDR-VERDICT-01 D6):
	// the catch-up sweep over history plus the Nudge()-driven immediate path the fix-folding
	// feed loops kick. Always set — it rides only Knowledge's own store and the Evidence read
	// seam; the composition root runs its loop.
	Reverdict *app.ReverdictService
	// Fence is the judging-generation fence (EDR-PSIRT-02 D9). The composition root runs its
	// Startup before any worker, and starts no assessment worker when it refuses.
	Fence *app.FenceService
	// RangeRepair is the one-time KN-GO-3 pass, run by the composition root only when
	// THEMIS_KNOWLEDGE_REPAIR_RANGES=1.
	RangeRepair *app.RangeRepair
	// Reclassify re-announces the recorded matches of cards whose claim-class stamps lag their
	// version or the current rule generation (EDR-CORRELATION-01 D3/D4, KN-CLAIM-1). Always
	// set — it rides only Knowledge's own store; the composition root runs its loop.
	Reclassify *app.ReclassifyService
	// Scanner is the scanner-report ingestion service. Exposed so the composition root can
	// attach the D6 ingest reporter (the app ring never logs — CONVENTIONS R1). It is already
	// wired into Consumer; this is the same instance, not a second one.
	Scanner *app.ScannerReportService
	// Retire runs the duplicate-identity repair (KN-SCAN-4(b)): a raw scanner identity whose
	// canonical twin is already recorded leaves the active projection. Always set — it rides
	// only Knowledge's own store; the composition root runs it.
	Retire *app.RetireService
	// PSIRTWarm computes ahead of time the answer of the Overview's opening view of the PSIRT
	// alert (backlog PSIRT-COLD-READ-1). The composition root calls it on a period; it is
	// never nil.
	PSIRTWarm func(ctx context.Context) error
	// PSIRTMatch runs one pass of the background matching (EDR-PSIRT-02 I3): it walks the
	// estate's inventories, ties the world index to their components and stores each tie with
	// its rung, so that a page read only reads rows. The composition root calls it on a
	// period; it is never nil. A pass that changed a tie drops the kept alert answers.
	PSIRTMatch func(ctx context.Context) (app.CandidatePassReport, error)
	// PSIRTJudge runs one pass of what follows a match (EDR-PSIRT-02 D5, step I4 part 2): it
	// fetches the cards the matches wait for and lets the engine judge them. It records
	// verdicts, so the composition root runs it only in a process that assesses.
	PSIRTJudge func(ctx context.Context) (app.JudgeReport, error)
	// PSIRTNudge asks the loop of the two passes above to run now, and PSIRTNudged is the
	// channel that loop waits on beside its period.
	PSIRTNudge  func()
	PSIRTNudged <-chan struct{}
	// PSIRTGatherLimit is the bound on automatic card fetches in force, for the startup log.
	PSIRTGatherLimit int
	// PSIRTIngest is the worker that stores the world's source records for the PSIRT index
	// (EDR-PSIRT-02 I1); nil unless THEMIS_PSIRT_INGEST_ENABLED=1. The composition root runs
	// its loop.
	PSIRTIngest *app.PSIRTIngestService
	// PSIRTAdvisories is the same worker over a vendor's advisory list (EDR-PSIRT-02 I7): one
	// advisory is one source record that names its CVEs. nil unless the ingest worker is on
	// and THEMIS_PSIRT_ADVISORIES names the vendor; the composition root runs its loop.
	PSIRTAdvisories *app.PSIRTIngestService
	// PSIRTEnrich is the worker of the enrichment queue (EDR-PSIRT-02 I2): it asks CVE.org
	// about the stored records NVD left without a score or names. nil unless the ingest
	// worker is on; the composition root runs its loop.
	PSIRTEnrich *app.PSIRTEnrichService
	// PSIRTRetain prunes the PSIRT index rows nothing points at once they are older than the
	// retention (EDR-PSIRT-02 O1, O5; PSIRT-RETAIN-1). nil unless a Governance URL is set and
	// the retention is on: without Governance's references nothing may be pruned.
	PSIRTRetain *app.PSIRTRetainService
	// PSIRTHistory is the operator-started history run of the NVD ingest worker; nil unless
	// THEMIS_PSIRT_HISTORY_FROM names a day and the worker is on. The composition root runs it
	// in the worker's own loop, after each run, so the two walks never write at once.
	PSIRTHistory *app.PSIRTHistoryService
}

// RediscoveryConfig tunes the KN-RECOR-1 sweep. Zero values select the app defaults
// (24h staleness, 3 releases per sweep).
type RediscoveryConfig struct {
	StaleAfter time.Duration
	Limit      int
}

// NVDConfig configures the optional scheduled NVD modified-since watch (EDR-KNOWLEDGE-01 D5).
// When Enabled, Wire builds the NVD client, filters it to already-carded CVEs (relevance
// bound), and returns a WatchService on Knowledge.Watch (nil when disabled); the composition
// root schedules its Poll.
type NVDConfig struct {
	Enabled bool
	// BackfillLimit caps how many carded CVEs one enrichment sweep fetches (0 → the default).
	BackfillLimit int
	// StaleAfter is how long a card's NVD facts stay fresh before the sweep revisits it
	// (0 → the default). Revisiting is what catches revised scores and withdrawn CVEs.
	StaleAfter time.Duration
	BaseURL    string       // "" → the client default (services.nvd.nist.gov)
	APIKey     string       // optional; empty uses NVD's lower unauthenticated rate limit
	HTTP       *http.Client // optional; nil → http.DefaultClient

	// Discovery adds NVD to the correlation discovery fan-out (A2): a per-component,
	// CPE-product-gated keyword query so a CVE only NVD's CPE data covers still yields a
	// finding. Opt-in and bounded per component (D5); off by default (no silent NVD calls at
	// correlation time). An API key is recommended — discovery issues one query per component.
	Discovery bool
}

// SignalsConfig configures the optional scheduled exploit-signal enrichment sweep (EPSS / KEV
// / ExploitDB). When Enabled, Wire builds the bulk client and a SignalEnrichmentService on
// Knowledge.Signals (nil when disabled); the composition root schedules its Enrich. Each feed
// URL may be empty to skip that source; relevance is bounded to already-carded CVEs.
type SignalsConfig struct {
	Enabled      bool
	EPSSURL      string
	KEVURL       string
	ExploitDBURL string
	HTTP         *http.Client // optional; nil → http.DefaultClient
}

// RedHatConfig configures the optional Red Hat vendor feed (parity B3, EDR-VEX-01 D2/Phase 3).
// When Enabled, Wire builds the per-CVE Red Hat Security Data client and a
// RedHatEnrichmentService on Knowledge.RedHat (nil when disabled); the composition root
// schedules its Enrich. Relevance-bounded to already-carded CVEs (D5); the public Hydra API
// needs no key. Covers RHEL and its 1:1 rebuilds (Rocky, Alma).
type RedHatConfig struct {
	Enabled bool
	BaseURL string // "" → the client default (access.redhat.com Hydra)
	// ChangesURL overrides the per-CVE VEX changes.csv the D10 modified-since gate reads
	// ("" → Red Hat's public VEX change log). The gate is an efficiency gate riding the same
	// opt-in: it fails open to a full sweep, so it needs no switch of its own.
	ChangesURL string
	HTTP       *http.Client // optional; nil → http.DefaultClient
}

// CVEOrgConfig configures the optional CVE.org feed (EDR-SCORING-01 S2, F13): the CNA's and
// every ADP's CVSS ratings for the already-carded CVEs, recorded as source truth only (no
// Proposal, so nothing about a card's headline changes). Off by default: no silent outbound call.
type CVEOrgConfig struct {
	Enabled bool
	BaseURL string       // "" → the public CVE Services API
	HTTP    *http.Client // optional; nil → http.DefaultClient
}

// PSIRTConfig configures the PSIRT early alert (EDR-PSIRT-01 P2, EDR-PSIRT-02 I1, I3). The
// alert itself is a read of the stored world index and the stored ties, and has no enable flag.
// RegistryURL is the product source of the background matching: empty ⇒ no pass can complete
// and the alert says estate_unavailable, never a silent "no product hit".
//
// IngestEnabled switches on the worker that FEEDS the index (opt-in like every outbound feed:
// no silent outbound calls). Without it the alert answers with fed=false and whatever an
// earlier run stored. The worker reads NVD with the NVD client settings (URL, API key). The same
// switch runs the enrichment queue (step I2), which asks CVE.org about the records NVD left
// without a score or names.
type PSIRTConfig struct {
	RegistryURL string
	CVEOrgURL   string       // "" → the public CVE Services API (the enrichment queue's source)
	HTTP        *http.Client // optional; nil → http.DefaultClient

	IngestEnabled bool
	// RedHatAdvisories adds Red Hat's public list of security advisories as a source of the
	// world index (EDR-PSIRT-02 I7). It is its own opt-in on top of IngestEnabled: another
	// outbound host, read under the Red Hat base URL of RedHatConfig.
	RedHatAdvisories bool
	// BackfillDays is how far back the worker's first run reaches (0 → 30, owner choice O2).
	BackfillDays int
	// ReconcileLookbackDays is how many days the daily reconcile walks again (0 → 3).
	ReconcileLookbackDays int
	// PollInterval is the worker's cadence; the read derives "behind" from it (0 → 12h).
	PollInterval time.Duration
	// EnrichLimit is how many waiting records one pass of the enrichment queue asks about
	// (0 → 2000).
	EnrichLimit int
	// GatherLimit is how many CVE cards one background pass fetches for the matches whose rung
	// fetches by itself (EDR-PSIRT-02 D5, step I4 part 2). 0 switches the automatic fetch off.
	// It is also off while IngestEnabled is false: fetching by itself is a silent outbound
	// call, and the ingest switch is the operator's opt-in for those on the PSIRT path. A
	// person's check fetches either way: the person is the opt-in.
	GatherLimit int
	// GovernanceURL is Governance's read API, asked what its Security Issues and cases point at
	// before anything is pruned (PSIRT-RETAIN-1). "" → no retention.
	GovernanceURL string
	// RetainMonths is how long an index row nothing points at is kept (O1: 13). 0 → no retention.
	RetainMonths int
	// HistoryFrom starts the operator's history run back to that day (O6; PSIRT-BACKFILL-1).
	// Zero → none. It runs only while IngestEnabled.
	HistoryFrom time.Time
}

// RockyConfig configures the optional Rocky errata feeds (GUI-5, EDR-VEX-01 D11; KN-MODULE-4).
// One flag arms two sweeps over the same Apollo client, because they are one Rocky knowledge
// source in two shapes:
//
//   - RXSA, whole-universe (Knowledge.Rocky): Rocky-exclusive/SIG packages that exist in no Red
//     Hat data. The set is tiny (29 advisories, 2026-08-27), so the D5 bound lives in the client
//     — the advisory list is walked whole and uncarded records are discarded in memory.
//   - RLSA, per-CVE (Knowledge.RockyErrata): the fix BOUNDS for modular packages. Red Hat's CVE
//     record states an el8 modular fix as a module NEVRA whose version is the stream NAME, which
//     bounds nothing, so RLSA is the only place the real build appears. The RLSA universe is 4103
//     advisories against 3 for one CVE (measured 2026-09-09), so this one is per-CVE and
//     staleness-bounded through BackfillService rather than a walk.
//
// RLSA is an additional evidence source for fix bounds, never a second authority: its Proposals
// carry SeverityUnknown and create no applicability path of their own.
type RockyConfig struct {
	Enabled bool
	BaseURL string       // "" → the client default (errata.rockylinux.org)
	HTTP    *http.Client // optional; nil → http.DefaultClient
	// BackfillLimit and StaleAfter bound the per-CVE RLSA sweep (KN-MODULE-4); 0 → the
	// BackfillService defaults (200 CVEs per sweep, 7-day staleness).
	BackfillLimit int
	StaleAfter    time.Duration
}

// AlpineConfig configures the optional Alpine secdb feed (GUI-2, EDR-VEX-01 D7). When Enabled,
// Wire builds the branch-DB client and an AlpineEnrichmentService on Knowledge.Alpine (nil when
// disabled); the composition root schedules its Enrich. The secdb is not per-CVE addressable, so
// the D5 bound is applied inside the client: whole branch DBs are fetched and only records
// matching carded CVEs are kept. Branches must be configured — no machine-readable index exists.
type AlpineConfig struct {
	Enabled  bool
	BaseURL  string       // "" → the client default (secdb.alpinelinux.org)
	Branches []string     // secdb branches to sweep, e.g. ["v3.18", "v3.19"]
	HTTP     *http.Client // optional; nil → http.DefaultClient
}

// VexfeedConfig configures the optional generic vendor CSAF-VEX feed (parity B4, EDR-VEX-01 D2).
// When Enabled, Wire builds the multi-base per-CVE CSAF-VEX client and a VexEnrichmentService on
// Knowledge.Vexfeed (nil when disabled); the composition root schedules its Enrich.
// Relevance-bounded to already-carded CVEs (D5). BaseURLs are CSAF-VEX directory bases whose
// per-CVE files live at /<year>/cve-<id>.json.
type VexfeedConfig struct {
	Enabled  bool
	BaseURLs []string
	HTTP     *http.Client // optional; nil → http.DefaultClient
}

// VerdictConfig carries the occurrence-verdict switches (EDR-VERDICT-01).
type VerdictConfig struct {
	// DisableInferredBridge switches OFF the ownership bridge's guess grade (D4 strict mode;
	// THEMIS_VERDICT_INFERRED_BRIDGE=0). Stated as the negation so the zero value keeps the
	// documented default: the Inferred grade is ON.
	DisableInferredBridge bool
	// ReverdictBatch bounds one re-verdict sweep (THEMIS_REVERDICT_BATCH; <=0 → default 200).
	ReverdictBatch int
	// FanoutSuspectAt is the fan-out guard's threshold (KN-SANITY-1,
	// THEMIS_CORRELATION_FANOUT_SUSPECT_AT; default 50; 0 disables): a component whose discovery
	// returns at least this many distinct CVEs for a version Themis cannot parse is flagged.
	FanoutSuspectAt int
	// ReclassifyBatch bounds one re-classification sweep (THEMIS_RECLASSIFY_BATCH; <=0 →
	// default 100). Counted in CARDS, not rows — the stamps live on the card.
	ReclassifyBatch int
	// The three bounds of the assessment commit protocol (EDR-PSIRT-02 D9, open choice O13).
	// Zero or less keeps each default — an unbounded wait is not offered.
	//
	// AssessmentLockTimeout is how long one assessment waits for a lock before it discards
	// (THEMIS_KNOWLEDGE_ASSESSMENT_LOCK_TIMEOUT, default 2s).
	AssessmentLockTimeout time.Duration
	// InputLockTimeout is how long a writer of a card, an inventory stamp or the fence waits
	// for its row before it tries again (THEMIS_KNOWLEDGE_INPUT_LOCK_TIMEOUT, default 5s). It
	// also bounds the inbox unit of work, which writes cards.
	InputLockTimeout time.Duration
	// MaxDiscards is how many consecutive discards one occurrence takes before it is left to
	// the re-judge sweep (THEMIS_KNOWLEDGE_ASSESSMENT_MAX_DISCARDS, default 3, minimum 1).
	MaxDiscards int
}

// Wire builds the Knowledge components over the given pool, Evidence read-API base URL, OSV
// discovery base URL, the node's read API key for the Evidence seam (THEMIS_API_KEY; empty =
// unauthenticated reads, the auth-off dev case), outbox publisher, and NVD-watch config.
// Reconciliation precedence ranks NVD over OSV (the authoritative source wins ties — D-FEED-2
// source tiers), so NVD's watch Proposals become the reconciled headline on cards OSV created.
func Wire(pool *pgxpool.Pool, evidenceBaseURL, osvBaseURL, readAPIKey string, pub store.Publisher, nvd NVDConfig, signals SignalsConfig, redhat RedHatConfig, alpine AlpineConfig, rocky RockyConfig, vexfeed VexfeedConfig, rediscovery RediscoveryConfig, verdict VerdictConfig, cveorg CVEOrgConfig, psirt PSIRTConfig) Knowledge {
	st := store.New(pool).WithAssessmentBounds(verdict.AssessmentLockTimeout, verdict.InputLockTimeout)
	read := app.NewReadService(st, st).WithRecent(st).WithAdvisory(st).WithFixVerdicts(st)
	// Precedence ranks distro-authoritative Red Hat first, then NVD, then OSV (D-FEED-2 tiers;
	// the reconcile policy is "distro-authoritative first, then NVD, then others"). Red Hat's
	// vendor-severity + not_affected statements therefore headline the reconciled distro view.
	fold := app.NewFaultlineService(st, idGen{}, sysClock{}, domain.NewPrecedence("redhat", "nvd", "osv"), newTrustPolicy()).
		// Carrier attribution lands on NVD's cadence, later than correlation. This lets a card
		// that gains it correct the classes already stamped on its matches (CORR-1 D3/D4);
		// without it, a stable estate — where no new correlation runs — keeps every component
		// `unknown` forever.
		WithMatchReader(st)
	// Source ratings (EDR-SCORING-01 S2) are always recorded: every feed path folds through
	// FoldProposal, and a feed that attaches its source revision is recorded there. It costs
	// only local writes, never an outbound call.
	ratings := app.NewRatingService(st, idGen{}, sysClock{})
	fold.WithRatings(ratings)
	evClient := evidenceClient(evidenceBaseURL, readAPIKey)
	health := app.NewFeedHealthService(st, sysClock{})
	// OSV is the always-on discovery feed — queried per component on every upload, with no poll
	// loop to hang health off. Wrapping it is what puts the one feed that runs constantly into
	// GET /feeds alongside the scheduled ones (B1).
	disc := feed.NewHealthRecordingSource("osv", feed.NewOSVClient(osvBaseURL, nil), health)
	if nvd.Discovery {
		// NVD joins the discovery fan-out beside OSV (A2). The reconciled version-range gate in
		// correlation (A1) + the client's CPE-product gate keep the fuzzy keyword source precise.
		disc = feed.NewMultiSource(disc, feed.NewNVDClient(nvd.BaseURL, nvd.APIKey, nvd.HTTP))
	}
	corr := app.NewCorrelationService(evClient, disc, fold, st, sysClock{}).WithLedger(st).
		// The per-SBOM completion fact (EDR-DELIVERY-01 M2-1): the same store, appending one
		// more outbox row at the end of the same unit of work. Without this line correlation
		// behaves exactly as before and the event is simply never published — so it is wired
		// here, where the store is already in hand, rather than left to a toggle.
		WithCompletion(st).
		WithInferredBridge(!verdict.DisableInferredBridge).
		// The fan-out guard (KN-SANITY-1): measures and names a suspect discovery answer; the
		// matches are still recorded, the flag is readable at GET /sanity and by the census.
		WithFanoutGuard(verdict.FanoutSuspectAt, st).
		// The assessment contract (EDR-PSIRT-02 D9): the store is the inventory ledger whose
		// stamp every verdict is judged against, and takes a release's occurrences before its
		// cards. Without this line every verdict would be judged against the zero stamp and
		// discarded as stale the first time a release had an SBOM.
		WithAssessment(st, st, verdict.MaxDiscards)
	// Uploaded VEX: the same Evidence client serves the raw document; the OpenVEX parser turns
	// it into applicability Proposals folded onto the cards (EDR-VEX-01 D2).
	vexSvc := app.NewVEXApplicabilityService(evClient, vexParserAdapter{}, fold, sysClock{})
	// Uploaded scanner report (KN-SCAN-1): the same client serves the document, the scanner
	// ACL translates each finding, and matches record so Governance opens Findings. Before
	// this line existed, a scanner-report upload was accepted by Evidence and silently
	// no-op'd here — the "wiring is no gate" class.
	scanSvc := app.NewScannerReportService(evidence.NewScannerSource(evClient, feed.NewRegistry()), fold, st, sysClock{}).
		// Identity candidates (EDR-IDENTITY-01 D2): the store resolves a release to its
		// correlated evidence id and the Evidence client reads that document's canonical
		// inventory — the same two ports the D6 re-verdict bridge uses. Without them the
		// candidate set is the report alone, which ABSTAINS rather than guessing.
		WithIdentityCandidates(st, evClient).
		// KN-SCAN-RACE-1: until the SBOM's correlation completes the ledger has no row, so
		// the candidate SBOM is read from Evidence's own list — the report must not resolve
		// against nothing because it arrived a minute after the SBOM it describes.
		WithReleaseSBOMs(evClient).
		WithDiscovery(corr, st, st).
		// The on-demand unresolved query (D6) resolves an evidence id to its release through
		// Evidence's own facts endpoint, so an operator needs only the id the upload returned.
		WithEvidenceFacts(evClient).
		WithInferredBridge(!verdict.DisableInferredBridge).
		WithAssessment(st, st, verdict.MaxDiscards)
	// The on-demand per-CVE gather (G-AI-1): explicit operator POSTs only, so it needs no
	// enable flag — the scheduled watch's opt-in guards SILENT outbound calls, and this one is
	// never silent. It reuses the same NVD client + fold path as the backfill sweep.
	// Red Hat rides the gather too (EDR-INCIDENT-01 D4), whatever the sweep's switch says: during
	// a wave the operator wants TODAY's advisory bounds on a card now, not after the next
	// THEMIS_REDHAT_POLL_INTERVAL. Same client, same fold, same "gathered, not obeyed" boundary.
	gather := app.NewGatherService(fold,
		app.GatherSource{Name: "nvd", Src: feed.NewNVDClient(nvd.BaseURL, nvd.APIKey, nvd.HTTP)}).
		WithVendorSources(app.GatherVendorSource{Name: "redhat", Src: feed.NewRedHatClient(redhat.BaseURL, redhat.HTTP)}).
		// CVE.org fills a gap and nothing more (EDR-PSIRT-02 section 16): it is asked last, and
		// only about a card that states no version range after NVD and Red Hat were asked. It
		// rides the gather whatever THEMIS_CVEORG_ENABLED says, for the reason NVD and Red Hat
		// do: a gather is an explicit act (an operator's POST, a person's "Check") or the PSIRT
		// card fetch, which has its own switch.
		WithRangeGapSources(app.GatherSource{Name: feed.CVEOrgSourceName, Src: feed.NewCVEOrgClient(cveorg.BaseURL, cveorg.HTTP)})
	// The live latest-published read (GUI-16 layer 2) is explicit like the gather — a button
	// press, never a schedule — so it needs no enable flag either, and it stores nothing.
	published := app.NewPublishedService(feed.NewNVDClient(nvd.BaseURL, nvd.APIKey, nvd.HTTP), st, sysClock{})
	// The PSIRT early alert (EDR-PSIRT-01 P2) reads the STORED world index (EDR-PSIRT-02 I1: no
	// source is walked or asked on a page view) and the STORED ties to the products'
	// components (I3). The ties are made by the background matching: Registry names the
	// products, the same Evidence client supplies each release's SBOM inventory, and the
	// ladder (D4) says how strong each tie is. What NVD left open is filled by the enrichment
	// queue (I2), whose length the read states.
	var estate app.EstateProducts
	if strings.TrimSpace(psirt.RegistryURL) != "" {
		estate = registry.NewClient(psirt.RegistryURL, psirt.HTTP).WithAPIKey(readAPIKey)
	}
	world := app.NewWorldIndexService(st, sysClock{}, psirt.IngestEnabled, psirt.PollInterval).WithEnrichment(feed.CVEOrgSourceName)
	candidates := app.NewCandidateService(estate, evClient, evClient, st, sysClock{})
	psirtSvc := app.NewPSIRTService(world, st).WithMatching(candidates)
	aliases := app.NewAliasService(st, sysClock{}).WithTies(candidates)
	// The judging-generation fence (EDR-PSIRT-02 D9). This binary's generation is the constant
	// it was compiled with; the fence row says whether that is the estate's.
	fence := app.NewFenceService(st, sysClock{}, domain.VerdictGeneration)
	// What follows a match (EDR-PSIRT-02 D5): the card is fetched through the SAME gather the
	// operator's POST uses, and the engine judges through the same store seam as every match.
	gatherLimit := psirt.GatherLimit
	if !psirt.IngestEnabled {
		gatherLimit = 0
	}
	judge := app.NewCandidateJudgeService(st, st, gather, st, evClient, st, sysClock{}, gatherLimit).
		WithInferredBridge(!verdict.DisableInferredBridge).
		WithMaxDiscards(verdict.MaxDiscards)
	handler := knhttp.NewHandler(read, health).WithFence(fence).WithCandidateJudge(judge).WithGather(gather).WithPublished(published).WithPSIRT(psirtSvc).WithAliases(aliases).WithScanner(scanSvc).WithSanity(st).WithRatings(ratings).WithBulletins(app.NewBulletinService(st, idGen{}, sysClock{})).WithAnnounce(app.NewAnnounceService(st, sysClock{}))
	kn := Knowledge{
		Handler:     handler.Router(),
		PSIRTWarm:   handler.WarmPSIRT,
		PSIRTMatch:  handler.MatchPSIRT(candidates),
		PSIRTJudge:  handler.JudgePSIRT(judge),
		PSIRTNudge:  candidates.Nudge,
		PSIRTNudged: candidates.NudgeC(),

		PSIRTGatherLimit: judge.GatherLimit(),
		Store:            st,
		Consumer: inbound.NewConsumer(app.NewCoordinator(corr, vexSvc).WithScanner(scanSvc).
			// A document's withdrawal (EDR-EVIDENCE-01 D11): the same Evidence client reads the
			// withdrawn inventory and the documents still in force; the store retires and repoints.
			WithWithdrawals(app.NewWithdrawalService(evClient, evClient, st, st, sysClock{}))),
		Correlation: corr,
		Relay:       store.NewRelay(pool, pub, 100),
		Health:      health,
		// Same discovery fan-out correlation uses — one path to the feeds, not two.
		Reattribute: app.NewReattributeService(st, disc, fold, 0),
		RangeRepair: app.NewRangeRepair(st, st, fold, sysClock{}),
		Rediscovery: app.NewRediscoveryService(st, corr, sysClock{}, rediscovery.StaleAfter, rediscovery.Limit).WithScanner(scanSvc, st),
		// The re-verdict (EDR-VERDICT-01 D6): store supplies the stale rows, the ledger and the
		// Evidence client rebuild each release's bridge context, and RecordMatch is the same
		// seam intake judged through — one judge, every door, every moment.
		Reverdict: app.NewReverdictService(st, st, st, evClient, st, st, sysClock{}, verdict.ReverdictBatch).
			WithInferredBridge(!verdict.DisableInferredBridge).
			WithAssessment(st, verdict.MaxDiscards),
		Fence: fence,
		// Re-classification (KN-CLAIM-1): the store supplies the stale cards and stamps them
		// atomically with the notes, and the notes are built by the SAME reannounce path the
		// inline carrier-change trigger uses — one definition of a re-announcement, two
		// moments it can fire.
		Reclassify: app.NewReclassifyService(st, st, st, st, sysClock{}, verdict.ReclassifyBatch),
		Scanner:    scanSvc,
		Retire:     app.NewRetireService(st, st, st, sysClock{}, 0),
	}
	if nvd.Enabled {
		// Per-CVE over the carded set (D5a), not a modified-since window walk. The relevance
		// bound becomes structural — only CVEs the enterprise holds are ever requested — so
		// there is no RelevanceFilteredSource to wrap it in and nothing fetched to discard.
		kn.Backfill = app.NewBackfillService("nvd",
			feed.NewNVDClient(nvd.BaseURL, nvd.APIKey, nvd.HTTP), st, fold, nvd.BackfillLimit, nvd.StaleAfter)
	}
	if signals.Enabled {
		src := feed.NewExploitSignalClient(signals.EPSSURL, signals.KEVURL, signals.ExploitDBURL, signals.HTTP)
		kn.Signals = app.NewSignalEnrichmentService(src, st, fold, sysClock{})
	}
	if redhat.Enabled {
		kn.RedHat = app.NewRedHatEnrichmentService(feed.NewRedHatClient(redhat.BaseURL, redhat.HTTP), st, fold).
			// The D10 modified-since gate: after the first full sweep, only carded CVEs the VEX
			// change log reports modified (or never-fetched ones) are re-asked. Fails open to a
			// full sweep, so it rides the feed's own opt-in with no switch of its own.
			WithChangeSignal(feed.NewRedHatChangesClient(redhat.ChangesURL, redhat.HTTP), sysClock{})
	}
	if alpine.Enabled {
		kn.Alpine = app.NewAlpineEnrichmentService(feed.NewAlpineClient(alpine.BaseURL, alpine.Branches, alpine.HTTP), st, fold)
	}
	if rocky.Enabled {
		rockyClient := feed.NewRockyClient(rocky.BaseURL, rocky.HTTP)
		kn.Rocky = app.NewRockyEnrichmentService(rockyClient, st, fold)
		// The per-CVE RLSA sweep (KN-MODULE-4), riding the same enable flag: one Rocky knowledge
		// source, not two configuration surfaces. It is the ONLY place a modular package's fix is
		// stated as a real build — Red Hat's CVE record gives the module stream name, which bounds
		// nothing, so without this a PATCHED modular build can never clear. Per-CVE and
		// staleness-bounded through the same BackfillService NVD uses, because the RLSA universe
		// is 4103 advisories (measured 2026-09-09) against 3 for one CVE: the D5 relevance bound
		// made structural, not a second global feed.
		// The queue key MUST equal the source the Proposals carry. CVEsNeedingRefresh asks
		// "which cards have no Proposal from source X, or a stale one"; the Proposals folded
		// here are stamped `rocky` (the precedence identity, D11), so keying the queue on
		// anything else means no card is ever recorded as visited. Measured live 2026-09-09
		// with the key "rocky-errata": the first sweep folded 187, the second folded 18, and
		// the queue kept returning the same front-of-list CVEs forever — cards further back,
		// including the one this feature was built for, were never reached.
		kn.RockyErrata = app.NewBackfillService("rocky", rockyClient, st, fold,
			rocky.BackfillLimit, rocky.StaleAfter)
	}
	kn.Ratings = ratings
	if psirt.IngestEnabled {
		// Its own client: the HTTP timeout and the pacing are the NVD client's, and a failed
		// slice is retried by the worker, never skipped.
		kn.PSIRTIngest = app.NewPSIRTIngestService(feed.NVDSourceName,
			feed.NewNVDWorldSource(feed.NewNVDClient(nvd.BaseURL, nvd.APIKey, nvd.HTTP)),
			st, sysClock{}, psirt.BackfillDays, psirt.ReconcileLookbackDays)
		if !psirt.HistoryFrom.IsZero() {
			// The operator-started history run (PSIRT-BACKFILL-1 + PSIRT-IDENTITY-BACKFILL-1):
			// NVD's publish walk back to the named day, and CVE.org's records asked again.
			kn.PSIRTHistory = app.NewPSIRTHistoryService(kn.PSIRTIngest, st, feed.CVEOrgSourceName, psirt.HistoryFrom, 0)
		}
		if psirt.RedHatAdvisories {
			// The list cannot be walked by change date, so only the publish walk runs and
			// the daily reconcile reaches further back (WithoutChangesWalk).
			kn.PSIRTAdvisories = app.NewPSIRTIngestService(feed.RedHatAdvisorySourceName,
				feed.NewRedHatAdvisorySource(redhat.BaseURL, psirt.HTTP),
				st, sysClock{}, psirt.BackfillDays, psirt.ReconcileLookbackDays).WithoutChangesWalk()
		}
		// The enrichment queue (I2): CVE.org is asked in the background, one record at a time.
		kn.PSIRTEnrich = app.NewPSIRTEnrichService(feed.CVEOrgSourceName,
			feed.NewCVEOrgClient(psirt.CVEOrgURL, psirt.HTTP), st, sysClock{}, psirt.EnrichLimit)
	}
	if strings.TrimSpace(psirt.GovernanceURL) != "" && psirt.RetainMonths > 0 {
		refs := governance.NewClient(psirt.GovernanceURL, psirt.HTTP).WithAPIKey(readAPIKey)
		kn.PSIRTRetain = app.NewPSIRTRetainService(refs, st, sysClock{}, psirt.RetainMonths)
	}
	if cveorg.Enabled {
		kn.CVEOrg = app.NewCVEOrgEnrichmentService(feed.NewCVEOrgClient(cveorg.BaseURL, cveorg.HTTP), st, ratings)
	}
	if vexfeed.Enabled {
		kn.Vexfeed = app.NewVexEnrichmentService(feed.NewCSAFVexClient(vexfeed.BaseURLs, vexfeed.HTTP), st, fold)
	}
	return kn
}
