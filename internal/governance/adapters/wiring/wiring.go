// Package wiring is the Governance context's composition helper: it builds the triage +
// read REST handler, the inbound Knowledge-event consumer, the outbox relay, and the
// state-based reconciler over a single pgx pool, for a cmd composition root. The Postgres
// Store implements the Repository and ProjectionReader ports directly.
package wiring

import (
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/themis-project/themis/internal/governance/adapters/evidence"
	govhttp "github.com/themis-project/themis/internal/governance/adapters/http"
	"github.com/themis-project/themis/internal/governance/adapters/inbound"
	"github.com/themis-project/themis/internal/governance/adapters/knowledge"
	"github.com/themis-project/themis/internal/governance/adapters/registry"
	"github.com/themis-project/themis/internal/governance/adapters/store"
	"github.com/themis-project/themis/internal/governance/app"
	"github.com/themis-project/themis/internal/governance/domain"
	"github.com/themis-project/themis/internal/platform/observability"
)

// The Registry client IS the handler's product-scope seam (EDR-DELIVERY-01 D3). Stated as an
// assertion rather than left to the call below, so a change to either side fails here — at the
// one place that can see both — instead of degrading a security check to "seam not wired".
var _ govhttp.ProductResolver = (*registry.Client)(nil)

type idGen struct{}

func (idGen) NewID() string { return uuid.NewString() }

type sysClock struct{}

func (sysClock) Now() time.Time { return time.Now().UTC() }

// Governance bundles the wired Governance components for a composition root: the REST
// handler (routes under /findings, /releases, /faultlines — mount under /api/v1), the
// Store (operational tasks / dev purge), the inbound Knowledge-event consumer (the Finding
// worker's input), the outbox Relay, the state-based Reconcile service, and the
// release-evaluation worker.
type Governance struct {
	Handler   http.Handler
	Store     *store.Store
	Consumer  *inbound.Consumer
	Relay     *store.Relay
	Reconcile *app.ReconcileService
	// Evaluations publishes governance.release_evaluated.v1 for the recorded pending rows
	// (EDR-DELIVERY-01 N-M2b). The composition root runs it on its own goroutine. It is nil when
	// no Registry URL is configured: the event names the product and the project, and the one
	// thing the worker must never do is publish them blank — so with no seam to resolve them the
	// rows stay queued, visibly, rather than draining into half-stated events.
	Evaluations *app.ReleaseEvaluationWorker
	// Rejudge is the one-time version-range re-judge pass (KN-GO-2), run by the composition
	// root only when THEMIS_GOVERNANCE_REJUDGE_RANGES=1. Nil without a Knowledge seam: the pass
	// reads each card's reconciled ranges there, and with nothing to read it has nothing to judge.
	Rejudge *app.RangeRejudge
	// ReviewBy is the review-by timer (EDR-GOVERNANCE-01 D14, RF-2): the composition root runs it
	// on THEMIS_REVIEW_BY_INTERVAL. Always wired; the cadence (or 0) is the switch.
	ReviewBy *app.ReviewBySweep
	// SLA is the remediation clock (EDR-REMEDIATION-01 D1): it serves the deadline on the
	// posture and /sla-policy, and its breach sweep runs on the review-by cadence. Always wired;
	// without a Registry seam every Finding reads the estate policy.
	SLA *app.SLAService
	// AITriage is the AI first look at a breached Finding (EDR-AITRIAGE-01): it serves
	// /ai-triage, and its worker asks the AI once per breached Critical or High Finding nobody
	// decided. Always wired and OFF; the composition root switches it on from
	// THEMIS_GOVERNANCE_AI_TRIAGE_ENABLED and runs it.
	AITriage *app.AITriageService
	// FixAvailable is the fix-available sweep (EDR-INCIDENT-01 D1): it gathers Knowledge's
	// fix-published notices and announces one governance.fix_available.v1 per release. Always
	// wired; the composition root runs it on THEMIS_FIX_AVAILABLE_INTERVAL (0 disables).
	FixAvailable *app.FixAvailableSweep
	// RebuildTriggers judges the recorded rebuild triggers (EDR-REBUILD-01 step R2 part 2). Nil
	// when the Registry or the Knowledge read seam is missing.
	RebuildTriggers *app.RebuildTriggerWorker
	// CaseSignals settles the recorded PSIRT case signals and keeps the open cases in line with
	// the sources (EDR-PSIRT-02 step I5 part 2). Always wired.
	CaseSignals *app.CaseSignalWorker
	// RebuildExpiry records recommendations that waited 7 days unanswered (EDR-REBUILD-01 D32,
	// step R4). The composition root runs it on the cadence of the review-by timer.
	RebuildExpiry *app.RebuildExpirySweep
	// Scope applies scoped decisions (EDR-SYNC-01): the composition root runs its sweep on
	// THEMIS_SCOPE_SWEEP_INTERVAL. Nil without a Registry seam — the owners of a release cannot
	// be resolved, so a scoped decision stays pending, visibly, rather than guessed at.
	Scope *app.ScopePropagation
	// Scores is the CVSS assessment re-assessment sweep (EDR-SCORING-01 S4, shadow): the
	// composition root runs it on THEMIS_SCORE_SWEEP_INTERVAL. Nil without a Knowledge seam —
	// the source ratings live there, so there is nothing to assess.
	Scores *app.ScoreSweep
}

// Wire builds the Governance components over the given pool, outbox publisher, an optional
// Intelligence advisor (the D13 disable gate — pass a real client to enable AI, a no-op or
// nil to disable it), the Registry read-API base URL for the blast-radius multiplier (empty ⇒
// the multiplier defaults to 1.0 — fail-safe, C2), the Knowledge and Evidence read-API base
// URLs (empty degrades the assessment projection / refuses the compare read respectively —
// D16), the blast-radius saturation cap (any value < 2 is normalized to
// domain.DefaultBlastRadiusCap), the shared logger (nil ⇒ no-op; it carries the detail an
// authorization refusal withholds from the caller — EDR-DELIVERY-01 D1), and optional
// Governance-owned auto-accept policies (D11).
func Wire(
	pool *pgxpool.Pool, pub store.Publisher, advisor app.PositionAdvisor,
	registryURL, knowledgeURL, evidenceURL, readAPIKey string, blastCap int, mitigatedWeight, epssDriftThreshold float64,
	logger *observability.Logger,
	policies ...domain.PolicyRule,
) Governance {
	st := store.New(pool)
	write := app.NewFindingService(st, idGen{}, sysClock{}, policies...)
	// The disposition watcher's sensitivity (GOV-14b). An out-of-range value falls back to the
	// domain default inside the rule — a misconfigured knob must not disable the safety net under
	// a suppression mechanism that is already live.
	if epssDriftThreshold > 0 {
		write = write.WithEPSSDriftThreshold(epssDriftThreshold)
	}
	if advisor != nil {
		write = write.WithAdvisor(advisor)
	}
	// One Registry client, two seams: the blast-radius multiplier (fail-open to 1.0×) and the
	// release → product hop that confines a `product:<id>` key to its own product's Findings
	// (fail-closed — EDR-DELIVERY-01 N-M0). Empty URL ⇒ neither is wired, so only `admin` may
	// write.
	var reg *registry.Client
	var blast app.BlastRadiusReader
	if registryURL != "" {
		reg = registry.NewClient(registryURL, readClient(readAPIKey))
		blast = reg
	}
	// The SLA clock. The Registry hop picks a Product's override; with no seam (a nil
	// *registry.Client must not become a non-nil interface) the estate policy applies.
	var productOf app.ProductOfRelease
	if reg != nil {
		productOf = reg
	}
	sla := app.NewSLAService(st, productOf, sysClock{})
	// blastCap normalization (< 2 ⇒ domain.DefaultBlastRadiusCap) is owned by NewReadService.
	read := app.NewReadService(st, st, blast, blastCap).WithReleaseEvaluatedEvents(st).WithSLA(sla).WithUploadOutcomeReader(st).WithAITriageMarks(st)
	// The one configurable stance weight (D14). A zero or out-of-range value keeps the domain
	// default rather than silently zeroing every mitigated Finding's triage number.
	if mitigatedWeight > 0 {
		read = read.WithMitigatedWeight(mitigatedWeight)
	}
	// The Knowledge read seam feeds the FindingAssessment Domain Projection (T10). Empty ⇒
	// the projection carries the Finding alone, which is the same fail-safe posture the
	// blast-radius reader takes: a missing seam degrades the view, never the request.
	var rejudge *app.RangeRejudge
	var kn *knowledge.Client
	if knowledgeURL != "" {
		kn = knowledge.NewClient(knowledgeURL, readClient(readAPIKey))
		read = read.WithKnowledge(kn)
		rejudge = app.NewRangeRejudge(write, st, kn)
	}
	// The Evidence presence seam under the compare read (D16). Empty ⇒ CompareReleases refuses —
	// fail-CLOSED, unlike the two seams above: a degraded compare would over-claim "fixed".
	var ev *evidence.Client
	if evidenceURL != "" {
		ev = evidence.NewClient(evidenceURL, readClient(readAPIKey))
		read = read.WithEvidence(ev)
	}
	relay := store.NewRelay(pool, pub, 100)
	// Remediation metrics (EDR-REMEDIATION-01 D6): grouped by Product through the Registry
	// estate walk; without the Registry seam only the estate figures are given.
	var estate app.EstateReader
	if reg != nil {
		estate = reg
	}
	// EDR-REBUILD-01 steps R1 and R1a: the rebuild policy records. Step R2 part 1 adds the
	// judgement of one Release as a read: the tags come from Registry (fail-closed: with no
	// Registry seam the read refuses) and the fix verdicts from Knowledge (with no Knowledge
	// seam every fix reads unknown, so nothing counts under fix_required). Nothing here asks
	// for a build. A nil *Client must not become a non-nil interface, hence the guards.
	rebuildPolicy := app.NewRebuildPolicyService(st, sysClock{}).WithIdentity(productOf)
	if reg != nil {
		rebuildPolicy = rebuildPolicy.WithTags(reg)
	}
	var fixVerdicts app.ReleaseFixVerdictReader
	if kn != nil {
		fixVerdicts = kn
	}
	rebuildEval := app.NewRebuildEvaluationService(rebuildPolicy, st, fixVerdicts, sysClock{})
	// The AI first look (EDR-AITRIAGE-01) asks through the same use case a person's click runs.
	aiTriage := app.NewAITriageService(st, write, sysClock{}, app.AITriageConfig{})
	handler := govhttp.NewHandler(write, read).WithLogger(logger).WithSLA(sla).WithAITriage(aiTriage).
		WithMetrics(app.NewMetricsService(st, estate, sla, sysClock{})).
		WithRebuildPolicy(rebuildPolicy).
		WithRebuildEvaluation(rebuildEval).
		WithRebuildDecisions(app.NewRebuildDecisionReader(st)).
		WithRebuildApproval(app.NewRebuildApprovalService(st, rebuildPolicy, idGen{}, sysClock{}))
	// Step R2 part 2: the worker that judges the recorded triggers (a new SBOM that was judged,
	// a fix that became available) and records a decision with its event. It needs both read
	// seams: without Registry there is no mode, and without Knowledge no fix verdict, and a
	// trigger judged on "everything unknown" would record "nothing counts" for a Release that
	// was never judged. Without them no worker is wired and the triggers simply hold.
	var rebuildTriggers *app.RebuildTriggerWorker
	if reg != nil && kn != nil {
		rebuildTriggers = app.NewRebuildTriggerWorker(st, rebuildEval, reg, idGen{}, sysClock{}, evaluationLog{logger})
	}
	if reg != nil {
		handler = handler.WithProductResolver(reg)
	}
	// Watches (EDR-INCIDENT-01 D2): the list is kept whatever is wired; the table needs the
	// Knowledge seam to resolve identifiers (503 without it), names come from Registry and
	// "last proof" from Evidence when those are wired. A nil *Client must not become a non-nil
	// interface, hence the three guards.
	watches := app.NewWatchService(st, st, nil, idGen{}, sysClock{})
	if kn != nil {
		watches = app.NewWatchService(st, st, kn, idGen{}, sysClock{})
	}
	if reg != nil {
		watches = watches.WithOwners(reg)
	}
	if ev != nil {
		watches = watches.WithEvidence(ev)
	}
	handler = handler.WithWatches(watches)
	// PSIRT cases (EDR-PSIRT-02 step I5). A case is kept whatever is wired: the engine's matches
	// are Governance's own Findings. The candidates come from Knowledge and the product names
	// from Registry when those seams are wired; without them a case says what it could not
	// read. A nil *Client must not become a non-nil interface, hence the guards.
	cases := app.NewCaseService(st, st, idGen{}, sysClock{})
	if kn != nil {
		cases = cases.WithCandidates(kn)
	}
	if reg != nil {
		cases = cases.WithEstate(reg)
	}
	// Security Issues (step I9 part 1): a case is opened on an issue and reads every CVE it
	// holds. The proposals of a join are read from Knowledge's records when that seam is wired.
	cases = cases.WithIssues(st)
	// Customer report intake (step I9 part 2): a report is filed onto an issue, and a case
	// takes up every report waiting on its issue when it is opened or saved.
	cases = cases.WithReports(st)
	// Duplicate consolidation (step I9 part 3a): a person consolidates two cases of one issue;
	// a split of the merge behind it undoes it.
	cases = cases.WithConsolidations(st)
	handler = handler.WithCases(cases)
	issues := app.NewIssueService(st, sysClock{}).WithConsolidationUndo(cases)
	if kn != nil {
		issues = issues.WithRecords(kn)
	}
	handler = handler.WithIssues(issues)
	// The case rule and the case signals (step I5 part 2): the rule is a stored setting, off
	// until a person switches it on. The worker settles what the event path recorded and keeps
	// the open cases in line; the composition root runs it.
	handler = handler.WithCaseRule(app.NewCaseRuleService(st, st, sysClock{}))
	caseSignals := app.NewCaseSignalWorker(st, st, cases, sysClock{}, caseSignalLog{logger})
	// The CVSS assessment (EDR-SCORING-01 S4, shadow): source ratings and the card from
	// Knowledge, CR / IR / AR from Registry when wired (else X). It writes only its own
	// revisions; priority, SLA and Positions never read them (EDR 8.6).
	var scores *app.ScoreSweep
	if kn != nil {
		var reqs app.RequirementsReader
		if reg != nil {
			reqs = reg
		}
		svc := app.NewScoreService(st, kn, kn, reqs, st, sysClock{})
		handler = handler.WithScores(svc)
		scores = app.NewScoreSweep(svc)
	}
	// The release-evaluation worker (N-M2b) — the half of the path that may fail. The inbound
	// consumer only records a pending row; this resolves the Release's owners, counts its
	// Findings and publishes. Without a Registry seam there is nothing to resolve them WITH, so
	// no worker is wired and the queue simply holds.
	var evaluations *app.ReleaseEvaluationWorker
	var scope *app.ScopePropagation
	// Owner-set severity (EDR-SCORING-01 section 7.1). Without the Registry seam a severity can
	// still be set on one Finding; only the pick list of other releases is unavailable.
	var severityCandidates app.SeverityCandidates
	if reg != nil {
		// Same-CVE roll-forward (EDR-ROLLFORWARD-01) rides the worker: it needs the same
		// release → project hop, and the same "defer and retry" posture when Registry is down.
		rollForward := app.NewRollForward(write, st, reg)
		// Scoped decisions (EDR-SYNC-01) ride it too, BEFORE roll-forward: a Finding the person
		// decided for the whole product should carry no sibling's proposal.
		scope = app.NewScopePropagation(write, st, st, reg)
		handler = handler.WithScopePropagation(scope)
		severityCandidates = scope
		evaluations = app.NewReleaseEvaluationWorker(st, reg, sysClock{}, evaluationLog{logger}).WithScopePropagation(scope).WithRollForward(rollForward)
		if rejudge != nil {
			rejudge = rejudge.WithRollForward(rollForward)
		}
		// A new release is judged against its cards as soon as its correlation completes
		// (VEX-RAISE-2): the version-range rule and the vendor statements, per release, on the
		// same worker. Needs the Knowledge read seam.
		if kn != nil {
			evaluations = evaluations.WithReleaseRejudge(app.NewReleaseRejudge(write, st, kn))
		}
		// What a new SBOM changed (EDR-REMEDIATION-01 D3), read from both SBOMs' inventories.
		// Without the Evidence seam the evaluation simply carries no outcome.
		if ev != nil {
			evaluations = evaluations.WithUploadOutcomes(app.NewUploadOutcomes(ev, st).WithPresence(st, sysClock{}))
		}
	}
	severity := app.NewSeverityService(st, st, severityCandidates, sysClock{})
	handler = handler.WithSeverity(severity)
	if scope != nil {
		// A copied decision carries the source's owner-set severity (EDR-SYNC-01 D12).
		scope.WithSeverityCopy(severity)
	}
	return Governance{
		Handler:         handler.Router(),
		Store:           st,
		Consumer:        inbound.NewConsumer(app.NewCoordinator(write).WithEvaluations(st).WithFixNotices(st).WithRebuildTriggers(st).WithCaseSignals(st)).WithLogger(logger),
		Relay:           relay,
		Reconcile:       app.NewReconcileService(relay),
		Evaluations:     evaluations,
		Rejudge:         rejudge,
		ReviewBy:        app.NewReviewBySweep(write, st, sysClock{}),
		SLA:             sla,
		AITriage:        aiTriage,
		FixAvailable:    app.NewFixAvailableSweep(st, sysClock{}),
		RebuildTriggers: rebuildTriggers,
		CaseSignals:     caseSignals,
		RebuildExpiry:   app.NewRebuildExpirySweep(st, sysClock{}),
		Scope:           scope,
		Scores:          scores,
	}
}

// evaluationLog adapts the shared logger to the worker's narrow reporting port (R1: the app ring
// may not import the observability package, so the adapter ring supplies it).
type evaluationLog struct{ logger *observability.Logger }

func (l evaluationLog) Error(msg, releaseID string, err error) {
	if l.logger == nil {
		return
	}
	l.logger.Error(msg, observability.String("release_id", releaseID), observability.Err(err))
}

// caseSignalLog adapts the shared logger to the case-signal worker's reporting port.
type caseSignalLog struct{ logger *observability.Logger }

func (l caseSignalLog) Error(msg, cve string, err error) {
	if l.logger == nil {
		return
	}
	l.logger.Error(msg, observability.String("cve", cve), observability.Err(err))
}

// readClient is the HTTP client for Governance's three read seams (Registry, Knowledge,
// Evidence). With a key, every request carries it as X-API-Key: on an estate where those nodes
// run with auth on, an unauthenticated read answers 401, which silently degrades the blast-radius
// multiplier and the assessment projection and stalls the release-evaluation worker forever
// (N-M2b). A READ-scoped key is enough — Governance writes to none of them. Empty = reads are
// unauthenticated (auth-off dev). Same variable, THEMIS_API_KEY, as Communication's reads.
func readClient(apiKey string) *http.Client {
	c := &http.Client{Timeout: 10 * time.Second}
	if apiKey = strings.TrimSpace(apiKey); apiKey != "" {
		c.Transport = apiKeyTransport{key: apiKey, base: http.DefaultTransport}
	}
	return c
}

type apiKeyTransport struct {
	key  string
	base http.RoundTripper
}

func (t apiKeyTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context()) // a RoundTripper must not modify the caller's request
	r.Header.Set("X-API-Key", t.key)
	return t.base.RoundTrip(r)
}
