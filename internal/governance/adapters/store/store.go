// Package store is the Governance context's Postgres persistence adapter: it owns the
// findings / finding_components / finding_proposals / finding_positions /
// governance_outbox tables and implements the application Repository and ProjectionReader
// ports as an aggregate-root store with optimistic concurrency and a transactional outbox
// (D9). jsonb columns receive string(...) because pgx encodes []byte as bytea.
package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/themis-project/themis/internal/governance/app"
	"github.com/themis-project/themis/internal/governance/domain"
	"github.com/themis-project/themis/internal/kernel/value"
)

// ErrNotFound is returned by GetByID when no Finding exists.
var ErrNotFound = errors.New("governance: finding not found")

// sourceContext stamps every outbox row's source_context (M5 EB-02). correlation_id is
// the Finding id — the workflow anchor for its lifecycle.
const sourceContext = "governance"

// schemaRefByEventType pins each published Governance event type to its frozen
// integration-contract v1 schema (M5 EB-03 / D9 / BCK-0046). This producer-owned mapping
// stamps the outbox row's schema_ref; the checked-in schemas under schemas/ and the
// contract test guard the wire shape so a domain refactor fails the build rather than
// silently breaking a consumer.
var schemaRefByEventType = map[string]string{
	app.EventFindingOpened:                "governance.finding_opened.v1",
	app.EventFindingResolved:              "governance.finding_resolved.v1",
	app.EventFindingReopened:              "governance.finding_reopened.v1",
	app.EventFindingArchived:              "governance.finding_archived.v1",
	app.EventProposalRaised:               "governance.proposal_raised.v1",
	app.EventProposalAccepted:             "governance.proposal_accepted.v1",
	app.EventProposalRejected:             "governance.proposal_rejected.v1",
	app.EventPositionEstablished:          "governance.position_established.v1",
	app.EventPositionRevised:              "governance.position_revised.v1",
	app.EventDispositionStale:             "governance.disposition_stale.v1",
	app.EventFindingCommissioned:          "governance.finding_commissioned.v1",
	app.EventCommissionWithdrawn:          "governance.commission_withdrawn.v1",
	app.EventReleaseEvaluated:             "governance.release_evaluated.v1",
	app.EventSLABreached:                  "governance.sla_breached.v1",
	app.EventReviewDueSoon:                "governance.review_due_soon.v1",
	app.EventFixAvailable:                 "governance.fix_available.v1",
	app.EventRebuildRecommended:           "governance.rebuild_recommended.v1",
	app.EventRebuildRequested:             "governance.rebuild_requested.v1",
	app.EventRebuildRecommendationExpired: "governance.rebuild_recommendation_expired.v1",
	// EDR-PSIRT-02 D9, gate F1 (step I9 part 3b): the Case-lifecycle family.
	app.EventPSIRTCaseOpened:   "governance.psirt_case_opened.v1",
	app.EventPSIRTCaseReopened: "governance.psirt_case_reopened.v1",
	app.EventPSIRTCaseClosed:   "governance.psirt_case_closed.v1",
	app.EventPSIRTCaseRequired: "governance.psirt_case_required.v1",
}

// schemaRefFor returns the pinned v1 schema_ref for a published event type. An unmapped
// type falls back to the raw type so the outbox write still succeeds; the contract test
// forbids that gap.
func schemaRefFor(eventType string) string {
	if ref, ok := schemaRefByEventType[eventType]; ok {
		return ref
	}
	return eventType
}

// Store is the Governance Finding aggregate repository.
type Store struct {
	pool *pgxpool.Pool
}

// New builds a Store over the given pool.
func New(pool *pgxpool.Pool) *Store { return &Store{pool: pool} }

// GetByKey loads the Finding for a (Release, Faultline) business key; found=false if none.
func (s *Store) GetByKey(ctx context.Context, releaseID, faultlineID string) (domain.Finding, bool, error) {
	f, err := s.load(ctx, "release_id = $1 AND faultline_id = $2", releaseID, faultlineID)
	if errors.Is(err, ErrNotFound) {
		return domain.Finding{}, false, nil
	}
	if err != nil {
		return domain.Finding{}, false, err
	}
	return f, true, nil
}

// GetByID loads the Finding by its own identity (with proposals + position history).
func (s *Store) GetByID(ctx context.Context, id domain.FindingID) (domain.Finding, error) {
	return s.load(ctx, "id = $1", string(id))
}

func (s *Store) load(ctx context.Context, where string, args ...any) (domain.Finding, error) {
	var (
		id, releaseID, faultlineID, cve, stage string
		version                                int
	)
	var sig domain.ExploitSignals
	row := s.querier(ctx).QueryRow(ctx,
		"SELECT id, release_id, faultline_id, cve, stage, version, signal_kev, signal_exploit_public, signal_epss, signal_kev_ransomware, signal_kev_due, stale_since, stale_reason "+
			"FROM findings WHERE "+where, args...)
	var (
		staleSince  *time.Time
		staleReason string
		kevDue      *time.Time
	)
	if err := row.Scan(&id, &releaseID, &faultlineID, &cve, &stage, &version,
		&sig.KEV, &sig.ExploitPublic, &sig.EPSS, &sig.KEVRansomware, &kevDue, &staleSince, &staleReason); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.Finding{}, ErrNotFound
		}
		return domain.Finding{}, err
	}
	sig.KEVDue = derefTime(kevDue)

	components, err := s.loadComponents(ctx, id)
	if err != nil {
		return domain.Finding{}, err
	}
	proposals, err := s.loadProposals(ctx, id)
	if err != nil {
		return domain.Finding{}, err
	}
	positions, err := s.loadPositions(ctx, id)
	if err != nil {
		return domain.Finding{}, err
	}
	commissions, err := s.loadCommissions(ctx, id)
	if err != nil {
		return domain.Finding{}, err
	}

	f := domain.ReconstituteFinding(domain.FindingID(id), releaseID, faultlineID, cve,
		components, domain.Stage(stage), proposals, positions, version, sig)
	domain.ReconstituteCommissions(&f, commissions)
	if staleSince != nil {
		domain.RestoreDispositionStale(&f, *staleSince, staleReason)
	}
	return f, nil
}

func (s *Store) loadComponents(ctx context.Context, id string) ([]domain.MatchedComponent, error) {
	// Retired rows are loaded ON PURPOSE (KN-SCAN-4(b)). This is the AGGREGATE, not a query:
	// retirement removes a component from the ACTIVE PROJECTION (entriesForRelease, which is
	// what openCarriers and the cleared tile read), never from the write model. Keeping the row
	// here is what makes a re-delivered ComponentMatched a no-op instead of resurrecting the
	// duplicate — AbsorbComponent sees the purl it already holds and reports no change.
	// The flag rides along so a read projection can exclude them: domain.ActiveComponents is the
	// one place that knows which list a consumer wants, and every projection uses it.
	rows, err := s.querier(ctx).Query(ctx,
		`SELECT purl, name, version, ecosystem, source, claim_class, detection_origin,
		        verdict_state, verdict_grade, verdict_reason, verdict_reason_code, retired_at IS NOT NULL
		 FROM finding_components WHERE finding_id = $1 ORDER BY purl`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []domain.MatchedComponent
	for rows.Next() {
		var c domain.MatchedComponent
		if err := rows.Scan(&c.PURL, &c.Name, &c.Version, &c.Ecosystem, &c.Source, &c.ClaimClass, &c.DetectionOrigin,
			&c.VerdictState, &c.VerdictGrade, &c.VerdictReason, &c.VerdictReasonCode, &c.Retired); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) loadProposals(ctx context.Context, id string) ([]domain.GovernanceProposal, error) {
	rows, err := s.querier(ctx).Query(ctx, `
		SELECT proposal_id, proposer_kind, proposer_id, stance, rationale, raised_at,
		       status, decided_kind, decided_id, decided_at, evidence_trust, harness_evidence
		FROM finding_proposals WHERE finding_id = $1 ORDER BY seq`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []domain.GovernanceProposal
	for rows.Next() {
		var (
			pid, proposerKind, proposerID, stance, rationale, status, decidedKind, decidedID string
			evidenceTrust                                                                    string
			raisedAt                                                                         time.Time
			decidedAt                                                                        *time.Time
			harnessJSON                                                                      []byte
		)
		if err := rows.Scan(&pid, &proposerKind, &proposerID, &stance, &rationale, &raisedAt,
			&status, &decidedKind, &decidedID, &decidedAt, &evidenceTrust, &harnessJSON); err != nil {
			return nil, err
		}
		var dat time.Time
		if decidedAt != nil {
			dat = *decidedAt
		}
		p := domain.ReconstituteProposal(
			domain.ProposalID(pid),
			domain.Actor{Kind: domain.ActorKind(proposerKind), ID: proposerID},
			domain.Stance(stance), rationale, raisedAt,
			domain.ProposalStatus(status),
			decidedActor(decidedKind, decidedID), dat,
			value.TrustClass(evidenceTrust),
		)
		if len(harnessJSON) > 0 {
			ev, err := decodeHarnessEvidence(harnessJSON)
			if err != nil {
				return nil, err
			}
			domain.ReconstituteProposalHarness(&p, ev)
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) loadPositions(ctx context.Context, id string) ([]domain.Position, error) {
	rows, err := s.querier(ctx).Query(ctx, `
		SELECT version, stance, rationale, actor_kind, actor_id, accepted_proposal_id, faultline_ref, established_at,
		       decided_kev, decided_exploit_public, decided_epss, decided_kev_ransomware, review_by,
		       owner, treatment, proof, scope, propagated_from_finding, propagated_from_version, copy_to
		FROM finding_positions WHERE finding_id = $1 ORDER BY version`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []domain.Position
	for rows.Next() {
		var (
			version                                                   int
			stance, rationale, actorKind, actorID, acceptedPID, flRef string
			establishedAt                                             time.Time
			sig                                                       domain.ExploitSignals
			reviewBy                                                  *time.Time
			owner, treatment, proof                                   string
			scope, fromFinding                                        string
			fromVersion                                               int
			copyTo                                                    []string
		)
		if err := rows.Scan(&version, &stance, &rationale, &actorKind, &actorID, &acceptedPID, &flRef, &establishedAt,
			&sig.KEV, &sig.ExploitPublic, &sig.EPSS, &sig.KEVRansomware, &reviewBy, &owner, &treatment, &proof,
			&scope, &fromFinding, &fromVersion, &copyTo); err != nil {
			return nil, err
		}
		out = append(out, domain.ReconstitutePosition(version, domain.Stance(stance), rationale,
			domain.Actor{Kind: domain.ActorKind(actorKind), ID: actorID},
			domain.PositionInputs{
				AcceptedProposalID: domain.ProposalID(acceptedPID), FaultlineRef: flRef, DecidedWith: sig,
				ReviewBy: derefTime(reviewBy),
				Owner:    owner, Treatment: domain.Treatment(treatment), Proof: proof,
				Scope:          domain.DecisionScope(scope),
				PropagatedFrom: domain.PropagationSource{FindingID: domain.FindingID(fromFinding), Version: fromVersion},
				CopyTo:         findingIDs(copyTo),
			},
			establishedAt))
	}
	return out, rows.Err()
}

// decidedActor rebuilds the deciding actor, or the zero Actor when the proposal is
// still open (no decision recorded).
func decidedActor(kind, id string) domain.Actor {
	if kind == "" && id == "" {
		return domain.Actor{}
	}
	return domain.Actor{Kind: domain.ActorKind(kind), ID: id}
}

// Save persists the aggregate + outbox notes atomically (D9). A new Finding is inserted; an
// existing Finding is updated under optimistic concurrency (WHERE version=prevVersion),
// returning app.ErrConcurrent on a mismatch or a duplicate (Release, Faultline) insert.
// Components/proposals/positions are upserted idempotently; only a proposal's decision
// columns are ever updated (immutable columns never change).
func (s *Store) Save(ctx context.Context, f domain.Finding, created bool, prevVersion int, notes []app.OutboxNote) error {
	// Join the inbox unit of work when one rides the context (EB-06), so the aggregate
	// write commits atomically with the envelope claim; otherwise own a fresh transaction.
	tx, own, err := s.beginOrJoin(ctx)
	if err != nil {
		return err
	}
	if own {
		defer func() { _ = tx.Rollback(ctx) }()
	}

	now := time.Now().UTC()
	curStance, curVersion := materializedPosition(f)
	var staleSince *time.Time
	staleReason := ""
	if since, reason, ok := f.DispositionStale(); ok {
		staleSince, staleReason = &since, reason
	}

	if created {
		if _, err := tx.Exec(ctx, `
			INSERT INTO findings (id, release_id, faultline_id, cve, stage, version, current_stance, current_position_version, created_at, updated_at, stale_since, stale_reason)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$9,$10,$11)`,
			string(f.ID()), f.ReleaseID(), f.FaultlineID(), f.CVE(), string(f.Stage()), f.Version(), curStance, curVersion, now, staleSince, staleReason); err != nil {
			// A concurrent writer created this (Release, Faultline) first — converge by retry.
			if isUniqueViolation(err) {
				return app.ErrConcurrent
			}
			return err
		}
	} else {
		ct, err := tx.Exec(ctx, `
			UPDATE findings SET stage=$1, version=$2, current_stance=$3, current_position_version=$4, updated_at=$5,
			       stale_since=$8, stale_reason=$9,
			       -- The SLA's stage stop (EDR-REMEDIATION-01 D1): the FIRST time it reached
			       -- resolved/archived; cleared on a reopen so the next stop is its own.
			       stage_stopped_at = CASE WHEN $1 IN ('resolved', 'archived') THEN COALESCE(stage_stopped_at, $5) ELSE NULL END
			WHERE id=$6 AND version=$7`,
			string(f.Stage()), f.Version(), curStance, curVersion, now, string(f.ID()), prevVersion, staleSince, staleReason)
		if err != nil {
			return err
		}
		if ct.RowsAffected() == 0 {
			return app.ErrConcurrent
		}
	}

	if err := s.saveComponents(ctx, tx, f); err != nil {
		return err
	}
	if err := s.saveProposals(ctx, tx, f); err != nil {
		return err
	}
	if err := s.savePositions(ctx, tx, f); err != nil {
		return err
	}
	if err := s.saveCommissions(ctx, tx, f); err != nil {
		return err
	}
	if err := s.saveNotes(ctx, tx, f, notes); err != nil {
		return err
	}

	if own {
		return tx.Commit(ctx)
	}
	return nil // the inbox unit of work owns the commit
}

func (s *Store) saveComponents(ctx context.Context, tx pgx.Tx, f domain.Finding) error {
	for _, c := range f.Components() {
		if _, err := tx.Exec(ctx, `
			INSERT INTO finding_components (finding_id, purl, name, version, ecosystem, source, claim_class, detection_origin,
			                                verdict_state, verdict_grade, verdict_reason, verdict_reason_code)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
			ON CONFLICT (finding_id, purl) DO UPDATE SET
				source = CASE WHEN finding_components.source = '' THEN EXCLUDED.source ELSE finding_components.source END,
				-- A later, better-attributed classification may arrive once NVD has enriched the
				-- card, so a non-empty incoming class wins.
				--
				-- An EMPTY incoming class is the interesting case, and the rule INVERTS here
				-- relative to every other column (KN-CLAIM-1 Q1, 2026-09-17). Elsewhere empty
				-- means "a poorer observation" and must never blank a recorded value. For
				-- claim_class, empty means UNKNOWN -- and unknown ACTS AS CARRIER, so empty is
				-- the SAFE value here, not the poorer one.
				--
				-- The hazard: a card can legitimately hold NO carriers (every CPE product it
				-- named was a bundler, or its only sources are distro records, which cannot
				-- attribute a carrier at all). Classification then yields unknown, and under a
				-- plain never-blank rule a row that once recorded scope would keep it -- staying
				-- out of the triage queue, out of remediation plans and out of the AI grounding,
				-- on evidence that no longer supports the exclusion.
				--
				-- This is safe to act on ONLY because every Knowledge path that records a match
				-- now computes a class (the D6 verdict sweep included, fixed 2026-09-17). Before
				-- that, an empty class also meant "this event had no opinion", and clearing on it
				-- would have wiped every scope classification on the next verdict sweep.
				--
				-- So unknown CLEARS a recorded scope (toward carrier, the fail-safe direction)
				-- and never disturbs a recorded carrier (that already acts as carrier, and
				-- keeping the more specific value loses nothing). Monotone toward safety both
				-- ways.
				claim_class = CASE
					WHEN EXCLUDED.claim_class <> '' THEN EXCLUDED.claim_class
					WHEN finding_components.claim_class = 'scope' THEN ''
					ELSE finding_components.claim_class
				END,
				-- First-wins, like source: Knowledge records one match per occurrence, so a
				-- non-empty origin only ever arrives once — but an empty one (an older payload
				-- replayed) must never blank a recorded origin.
				detection_origin = CASE WHEN finding_components.detection_origin = '' THEN EXCLUDED.detection_origin ELSE finding_components.detection_origin END,
				-- The verdict mirror (EDR-VERDICT-01 D5): Knowledge is authoritative, so a
				-- NON-EMPTY incoming state overwrites — a re-judgement may legitimately flip a
				-- clearance back to open. An empty one (an older payload replayed) must never
				-- blank a recorded verdict.
				verdict_state = CASE WHEN EXCLUDED.verdict_state <> '' THEN EXCLUDED.verdict_state ELSE finding_components.verdict_state END,
				verdict_grade = CASE WHEN EXCLUDED.verdict_state <> '' THEN EXCLUDED.verdict_grade ELSE finding_components.verdict_grade END,
				verdict_reason = CASE WHEN EXCLUDED.verdict_state <> '' THEN EXCLUDED.verdict_reason ELSE finding_components.verdict_reason END,
				-- The reason code rides with the verdict it explains (EDR-PSIRT-02 O8). A payload
				-- that states a verdict and no code (a Knowledge node older than the code) must
				-- not blank a code already recorded for the SAME state; for another state the
				-- old code would explain a verdict that no longer stands, so it goes.
				verdict_reason_code = CASE
					WHEN EXCLUDED.verdict_state = '' THEN finding_components.verdict_reason_code
					WHEN EXCLUDED.verdict_reason_code <> '' THEN EXCLUDED.verdict_reason_code
					WHEN EXCLUDED.verdict_state = finding_components.verdict_state THEN finding_components.verdict_reason_code
					ELSE ''
				END`,
			string(f.ID()), c.PURL, c.Name, c.Version, c.Ecosystem, c.Source, c.ClaimClass, c.DetectionOrigin,
			c.VerdictState, c.VerdictGrade, c.VerdictReason, c.VerdictReasonCode); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) saveProposals(ctx context.Context, tx pgx.Tx, f domain.Finding) error {
	for seq, p := range f.Proposals() {
		var decidedAt *time.Time
		if !p.DecidedAt().IsZero() {
			t := p.DecidedAt()
			decidedAt = &t
		}
		harnessJSON, commissionID, err := encodeHarnessEvidence(p.HarnessEvidence())
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO finding_proposals
			  (finding_id, proposal_id, seq, proposer_kind, proposer_id, stance, rationale, raised_at, status, decided_kind, decided_id, decided_at, evidence_trust, commission_id, harness_evidence)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
			ON CONFLICT (finding_id, proposal_id)
			DO UPDATE SET status=EXCLUDED.status, decided_kind=EXCLUDED.decided_kind,
			              decided_id=EXCLUDED.decided_id, decided_at=EXCLUDED.decided_at`,
			string(f.ID()), string(p.ID()), seq, string(p.Proposer().Kind), p.Proposer().ID,
			string(p.Stance()), p.Rationale(), p.RaisedAt(), string(p.Status()),
			string(p.DecidedBy().Kind), p.DecidedBy().ID, decidedAt, string(p.EvidenceTrust()), commissionID, harnessJSON); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) savePositions(ctx context.Context, tx pgx.Tx, f domain.Finding) error {
	for _, pos := range f.Positions() {
		// A propagated Position is born applied: it follows its source and is never one itself
		// (EDR-SYNC-01 D3), so it must not sit in the sweep's queue.
		var appliedAt *time.Time
		if _, propagated := pos.PropagatedFrom(); propagated {
			at := pos.EstablishedAt()
			appliedAt = &at
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO finding_positions
			  (finding_id, version, stance, rationale, actor_kind, actor_id, accepted_proposal_id, faultline_ref, established_at,
			   decided_kev, decided_exploit_public, decided_epss, review_by, decided_kev_ransomware,
			   owner, treatment, proof, scope, propagated_from_finding, propagated_from_version, scope_applied_at, copy_to)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22) ON CONFLICT (finding_id, version) DO NOTHING`,
			string(f.ID()), pos.Version(), string(pos.Stance()), pos.Rationale(),
			string(pos.Actor().Kind), pos.Actor().ID,
			string(pos.Inputs().AcceptedProposalID), pos.Inputs().FaultlineRef, pos.EstablishedAt(),
			pos.Inputs().DecidedWith.KEV, pos.Inputs().DecidedWith.ExploitPublic, pos.Inputs().DecidedWith.EPSS,
			nullableTime(pos.Inputs().ReviewBy), pos.Inputs().DecidedWith.KEVRansomware,
			pos.Inputs().Owner, string(pos.Inputs().Treatment), pos.Inputs().Proof,
			string(pos.Inputs().Scope), string(pos.Inputs().PropagatedFrom.FindingID), pos.Inputs().PropagatedFrom.Version, appliedAt, idStrings(pos.Inputs().CopyTo)); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) saveNotes(ctx context.Context, tx pgx.Tx, f domain.Finding, notes []app.OutboxNote) error {
	for _, n := range notes {
		payload, err := json.Marshal(n.Event)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO governance_outbox (id, source_context, subject, event_type, schema_ref, correlation_id, payload, occurred_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
			uuid.NewString(), sourceContext, string(f.ID()), n.EventType, schemaRefFor(n.EventType), string(f.ID()), string(payload), n.OccurredAt); err != nil {
			return err
		}
	}
	return nil
}

// materializedPosition returns the current-position stance + version to denormalize onto
// the Finding row (NULL when the Finding has no Position yet), so the read-side rollups
// (D10) never scan the position history.
func materializedPosition(f domain.Finding) (*string, *int) {
	pos, ok := f.CurrentPosition()
	if !ok {
		return nil, nil
	}
	stance := string(pos.Stance())
	version := pos.Version()
	return &stance, &version
}

// UndecidedFaultlines lists the distinct Faultlines that still have at least one Finding with
// no current Position — the population the one-time range re-judge may touch (KN-GO-2). A
// decided Finding is materialized with a non-null current_stance, so "undecided" is a null
// stance, not a stage: a reopened Finding is undecided again and belongs here.
func (s *Store) UndecidedFaultlines(ctx context.Context) ([]string, error) {
	rows, err := s.querier(ctx).Query(ctx,
		`SELECT DISTINCT faultline_id FROM findings WHERE current_stance IS NULL ORDER BY faultline_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// FindingsByFaultline lists the ids of every Finding referencing a Faultline — the
// FaultlineEnriched fan-out (D6).
// UndecidedFindingsByRelease lists the Findings of one release with no Position yet — the
// population roll-forward proposes on (EDR-ROLLFORWARD-01). Implements app.UndecidedFindingLister.
func (s *Store) UndecidedFindingsByRelease(ctx context.Context, releaseID string) ([]domain.FindingID, error) {
	rows, err := s.querier(ctx).Query(ctx,
		`SELECT id FROM findings WHERE release_id = $1 AND current_stance IS NULL ORDER BY id`, releaseID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.FindingID
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, domain.FindingID(id))
	}
	return out, rows.Err()
}

// SuppressedWithExpiredReview lists Findings whose CURRENT suppressing Position carries a
// review-by date already past and that have not been re-surfaced yet (RF-2). Implements
// app.ExpiredReviewLister. Oldest review date first, bounded by limit.
func (s *Store) SuppressedWithExpiredReview(ctx context.Context, now time.Time, limit int) ([]domain.FindingID, error) {
	rows, err := s.querier(ctx).Query(ctx, `
		SELECT f.id
		FROM findings f
		JOIN finding_positions po ON po.finding_id = f.id AND po.version = f.current_position_version
		WHERE f.current_stance IN ('not_affected', 'accepted_risk', 'deferred')
		  AND f.stale_since IS NULL
		  AND po.review_by IS NOT NULL AND po.review_by < $1
		  AND `+notWithdrawn("f")+`
		ORDER BY po.review_by, f.id
		LIMIT $2`, now, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.FindingID
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, domain.FindingID(id))
	}
	return out, rows.Err()
}

// UndecidedFaultlinesByRelease lists the distinct Faultlines of one release that still have an
// undecided Finding (VEX-RAISE-2). Implements app.UndecidedFaultlineByReleaseLister.
func (s *Store) UndecidedFaultlinesByRelease(ctx context.Context, releaseID string) ([]string, error) {
	rows, err := s.querier(ctx).Query(ctx,
		`SELECT DISTINCT faultline_id FROM findings WHERE release_id = $1 AND current_stance IS NULL ORDER BY faultline_id`, releaseID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func (s *Store) FindingsByFaultline(ctx context.Context, faultlineID string) ([]domain.FindingID, error) {
	rows, err := s.querier(ctx).Query(ctx, `SELECT id FROM findings WHERE faultline_id = $1 ORDER BY id`, faultlineID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []domain.FindingID
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, domain.FindingID(id))
	}
	return out, rows.Err()
}

// ReleaseScope resolves a release's product scope from the components of every Finding on it
// (EDR-VEX-02 D12, DEF_GOV_RELEASE_SCOPE_FROM_FINDING).
//
// The scope is derived in Go, from the version strings, by the SAME kernel function the narrow
// path uses (`value.ScopeFromRPMRelease`) — deliberately NOT by an SQL regex. A second
// implementation of "what major is this build" in another language is a second thing to keep
// correct, and `RPMReleaseMajor` already handles the forms that matter (`.el8`, `+el8`,
// `el8_10`). The query's job is to fetch distinct versions; the judgement stays in one place.
//
// Returns the ZERO scope unless the release resolves to EXACTLY ONE major. Several majors is not
// a tie to break: a release built from one base with packages from another genuinely has no
// single product scope, and picking the most common one would assert a fact nobody established.
// Measured 2026-09-21 — the estate's release resolves cleanly (688 components at `el8`, 33 with
// no marker at all, zero conflicts), so the multi-major branch is a guard rather than a workaround.
//
// It reads through `querier` so it joins an ambient inbox transaction when one is open
// (CONVENTIONS R3) — the same requirement that BUG-1 established for aggregate reads inside an
// event handler.
func (s *Store) ReleaseScope(ctx context.Context, releaseID string) (value.ProductScope, error) {
	rows, err := s.querier(ctx).Query(ctx, `
		SELECT DISTINCT c.purl, c.version
		  FROM finding_components c
		  JOIN findings f ON f.id = c.finding_id
		 WHERE f.release_id = $1 AND (c.version <> '' OR c.purl LIKE '%distro=%')`, releaseID)
	if err != nil {
		return value.ProductScope{}, err
	}
	defer rows.Close()

	var resolved value.ProductScope
	for rows.Next() {
		var purl, version string
		if err := rows.Scan(&purl, &version); err != nil {
			return value.ProductScope{}, err
		}
		scope := value.ScopeFromComponent(purl, version)
		if !scope.Known() {
			continue // not a distribution build — says nothing about the release's major
		}
		if resolved.Known() && resolved != scope {
			// Two majors on one release: no single scope exists. Bail immediately rather than
			// counting, because there is no count at which a conflict becomes an answer.
			return value.ProductScope{}, nil
		}
		resolved = scope
	}
	if err := rows.Err(); err != nil {
		return value.ProductScope{}, err
	}
	return resolved, nil
}

// ReleasePosture returns the Release security-posture rollup — every Finding + its current
// stance for a Release (D10), served from the materialized current-position columns.
func (s *Store) ReleasePosture(ctx context.Context, releaseID string) ([]app.PostureEntry, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT f.id, f.faultline_id, f.cve, f.stage, f.current_stance, f.current_position_version,
		       COALESCE(f.owner_base_score, f.base_score), COALESCE(pr.evidence_trust, ''), f.band, f.selected_fixes,
		       COALESCE(po.rationale, ''), f.stale_since, f.stale_reason,
		       COALESCE(po.actor_kind, ''), po.established_at
		FROM findings f
		-- The reservation (EDR-TRUST-01 T12) is DERIVED, never stored: join the current
		-- Position to the proposal it accepted and read that proposal's evidence class. A
		-- stored flag could disagree with the evidence it describes; a join cannot.
		LEFT JOIN finding_positions po
		       ON po.finding_id = f.id AND po.version = f.current_position_version
		LEFT JOIN finding_proposals pr
		       ON pr.finding_id = f.id AND pr.proposal_id = po.accepted_proposal_id
		WHERE f.release_id = $1 AND `+notWithdrawn("f")+` ORDER BY f.id`, releaseID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []app.PostureEntry
	for rows.Next() {
		var (
			id, faultlineID, cve, stage string
			curStance                   *string
			curVersion                  *int
			baseScore                   int
			evidenceTrust, band         string
			fixesRaw                    []byte
			positionRationale           string
			staleSince                  *time.Time
			staleReason                 string
			decidedByKind               string
			decidedAt                   *time.Time
		)
		if err := rows.Scan(&id, &faultlineID, &cve, &stage, &curStance, &curVersion, &baseScore,
			&evidenceTrust, &band, &fixesRaw, &positionRationale, &staleSince, &staleReason,
			&decidedByKind, &decidedAt); err != nil {
			return nil, err
		}
		var fixes []app.FixedVersion
		if len(fixesRaw) > 0 {
			if err := json.Unmarshal(fixesRaw, &fixes); err != nil {
				return nil, err
			}
		}
		e := app.PostureEntry{
			FindingID:   domain.FindingID(id),
			ReleaseID:   releaseID,
			FaultlineID: faultlineID,
			StaleReason: staleReason,
			CVE:         cve,
			Stage:       domain.Stage(stage),
			BaseScore:   baseScore,
			Band:        band,
			Fixes:       fixes,
		}
		if staleSince != nil {
			e.StaleSince = staleSince.UTC()
		}
		if curStance != nil {
			e.Stance = domain.Stance(*curStance)
			e.HasPosition = true
			// The decided-input handle a release-scoped consumer records to make its snapshot's
			// staleness computable (EDR-COMMUNICATION-01 D13.2). Was scanned and dropped here.
			if curVersion != nil {
				e.PositionVersion = *curVersion
			}
			e.PositionRationale = positionRationale
			e.DecidedByKind = domain.ActorKind(decidedByKind)
			if decidedAt != nil {
				e.DecidedAt = decidedAt.UTC()
			}
			// Derived must not mean invisible (T12): a Position resting on anything weaker
			// than Observed carries its class here, beside stance and priority.
			if c := value.MaxTrust(value.TrustClass(evidenceTrust)); c != value.TrustObserved {
				e.Reservation = c
			}
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out, err = s.attachComponents(ctx, releaseID, out)
	if err != nil {
		return nil, err
	}
	out, err = s.attachScores(ctx, releaseID, out)
	if err != nil {
		return nil, err
	}
	return s.attachOwnerSeverities(ctx, releaseID, out)
}

// attachOwnerSeverities fills each posture row's owner-set severity in force (EDR-SCORING-01
// section 7.1), in ONE query for the release. The row's BaseScore already reads it.
func (s *Store) attachOwnerSeverities(ctx context.Context, releaseID string, entries []app.PostureEntry) ([]app.PostureEntry, error) {
	if len(entries) == 0 {
		return entries, nil
	}
	rows, err := s.pool.Query(ctx, `
		SELECT `+ownerSeverityRead+` FROM finding_owner_severities
		WHERE ended_at IS NULL AND finding_id IN (SELECT id FROM findings WHERE release_id = $1)`, releaseID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	byFinding := map[domain.FindingID]domain.OwnerSeverity{}
	for rows.Next() {
		id, o, err := scanOwnerSeverity(rows)
		if err != nil {
			return nil, err
		}
		byFinding[id] = o
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(byFinding) == 0 {
		return entries, nil
	}
	// OS6: has the original moved since the person set (or last kept) the severity?
	ids := make([]domain.FindingID, 0, len(byFinding))
	for id := range byFinding {
		ids = append(ids, id)
	}
	originals, err := s.OriginalSeverities(ctx, ids)
	if err != nil {
		return nil, err
	}
	for i := range entries {
		if o, ok := byFinding[entries[i].FindingID]; ok {
			entries[i].OwnerSeverity = &o
			now := originals[entries[i].FindingID]
			entries[i].SeverityReview = o.ReviewReason(now.Score, now.Vector)
		}
	}
	return entries, nil
}

// attachScores fills each posture row's original and expert severity from the newest stored
// CVSS assessment (EDR-SCORING-01 S4; EDR-GUI-02 D13 amendment), in ONE query for the release.
//
// Expert is the roll-up's own score (the highest Environmental score over the open carrier
// components). Original is the highest source Base score over the SAME components, so the two
// numbers describe the same thing before and after Themis's assessment; only when no such
// component has a score (all cleared, or scope-only) does Original fall back to every current
// component, so a cleared CVE still shows what its source said. Retired matches never count.
func (s *Store) attachScores(ctx context.Context, releaseID string, entries []app.PostureEntry) ([]app.PostureEntry, error) {
	if len(entries) == 0 {
		return entries, nil
	}
	rows, err := s.pool.Query(ctx, `
		WITH f AS (SELECT id FROM findings WHERE release_id = $1),
		roll AS (
			SELECT DISTINCT ON (r.finding_id) r.finding_id, r.state, r.score,
			       COALESCE(r.snapshot->>'score_status', '') AS status
			FROM finding_score_revisions r JOIN f ON f.id = r.finding_id
			ORDER BY r.finding_id, r.revision DESC),
		latest AS (
			SELECT DISTINCT ON (c.finding_id, c.purl) c.finding_id, c.snapshot
			FROM component_score_revisions c
			JOIN f ON f.id = c.finding_id
			JOIN finding_components m ON m.finding_id = c.finding_id AND m.purl = c.purl AND m.retired_at IS NULL
			ORDER BY c.finding_id, c.purl, c.revision DESC),
		orig AS (
			SELECT finding_id,
			       COALESCE(
			         MAX((snapshot->'scores'->>'base')::float8)
			           FILTER (WHERE COALESCE((snapshot->>'eligible')::bool, false) AND COALESCE((snapshot->>'open')::bool, false)),
			         MAX((snapshot->'scores'->>'base')::float8)) AS base
			FROM latest WHERE snapshot->'scores' IS NOT NULL AND jsonb_typeof(snapshot->'scores') = 'object'
			GROUP BY finding_id)
		SELECT f.id, COALESCE(roll.state, ''), roll.score, COALESCE(roll.status, ''), orig.base
		FROM f LEFT JOIN roll ON roll.finding_id = f.id LEFT JOIN orig ON orig.finding_id = f.id
		WHERE roll.finding_id IS NOT NULL OR orig.finding_id IS NOT NULL`, releaseID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type scores struct {
		state, status    string
		expert, original *float64
	}
	byFinding := map[string]scores{}
	for rows.Next() {
		var id string
		var sc scores
		if err := rows.Scan(&id, &sc.state, &sc.expert, &sc.status, &sc.original); err != nil {
			return nil, err
		}
		byFinding[id] = sc
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range entries {
		sc, ok := byFinding[string(entries[i].FindingID)]
		if !ok {
			continue
		}
		entries[i].ScoreState = sc.state
		entries[i].OriginalScore = sc.original
		if sc.state == domain.RollupScored {
			entries[i].ExpertScore = sc.expert
			entries[i].ExpertStatus = sc.status
		}
	}
	return entries, nil
}

// attachComponents fills each posture row's components in ONE additional query (AI-GROUND-1 /
// the release-scoped Domain Projection).
//
// One query for the whole release, not one per row: a release carries hundreds of Findings, and
// a per-row read would make the rollup's cost linear in its own length — the N+1 that already
// makes `release-posture.sh` issue ~460 calls to render one table.
func (s *Store) attachComponents(ctx context.Context, releaseID string, entries []app.PostureEntry) ([]app.PostureEntry, error) {
	if len(entries) == 0 {
		return entries, nil
	}
	rows, err := s.pool.Query(ctx, `
		SELECT c.finding_id, c.purl, c.name, c.version, c.ecosystem, c.source, c.claim_class, c.detection_origin,
		       c.verdict_state, c.verdict_grade, c.verdict_reason, c.verdict_reason_code
		FROM finding_components c
		JOIN findings f ON f.id = c.finding_id
		WHERE f.release_id = $1 AND c.retired_at IS NULL
		ORDER BY c.finding_id, c.purl`, releaseID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	byFinding := make(map[string][]domain.MatchedComponent, len(entries))
	for rows.Next() {
		var fid string
		var c domain.MatchedComponent
		if err := rows.Scan(&fid, &c.PURL, &c.Name, &c.Version, &c.Ecosystem, &c.Source, &c.ClaimClass, &c.DetectionOrigin,
			&c.VerdictState, &c.VerdictGrade, &c.VerdictReason, &c.VerdictReasonCode); err != nil {
			return nil, err
		}
		byFinding[fid] = append(byFinding[fid], c)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range entries {
		entries[i].Components = byFinding[string(entries[i].FindingID)]
	}
	return entries, nil
}

// SetBaseScore materializes Knowledge's CVE-intrinsic base score onto every Finding for a
// Faultline (C6). It is a denormalized read-column update, independent of aggregate version.
// The first score a Finding receives also freezes its SLA bucket (EDR-REMEDIATION-01 Q1).
func (s *Store) SetBaseScore(ctx context.Context, faultlineID string, score int) error {
	_, err := s.exec(ctx).Exec(ctx,
		`UPDATE findings SET base_score = $2,
		        sla_bucket = CASE WHEN sla_bucket = '' THEN $3 ELSE sla_bucket END
		 WHERE faultline_id = $1`, faultlineID, score, domain.SLABucketOf(score))
	return err
}

// SetComponentVerdict mirrors a re-judged occurrence verdict onto the matching component row
// (EDR-VERDICT-01 D5). Like SetBaseScore it is denormalized read-data Knowledge owns —
// independent of aggregate version, and a zero-row update (the Finding or the row does not
// exist yet) is a no-op: the ComponentMatched that creates the row carries the same verdict.
func (s *Store) SetComponentVerdict(ctx context.Context, releaseID, faultlineID string, comp domain.MatchedComponent) error {
	_, err := s.exec(ctx).Exec(ctx, `
		UPDATE finding_components c
		SET verdict_state = $4, verdict_grade = $5, verdict_reason = $6,
		    verdict_reason_code = CASE
		        WHEN $7 <> '' THEN $7
		        WHEN c.verdict_state = $4 THEN c.verdict_reason_code
		        ELSE ''
		    END
		FROM findings f
		WHERE c.finding_id = f.id AND f.release_id = $1 AND f.faultline_id = $2 AND c.purl = $3`,
		releaseID, faultlineID, comp.PURL, comp.VerdictState, comp.VerdictGrade, comp.VerdictReason, comp.VerdictReasonCode)
	return err
}

// SetBandAndFixes materializes Knowledge's exploitability band and the per-Finding SELECTED fix
// versions (DASH-2 / PLAN-3).
//
// The fixes are selected per Finding, so this is one statement per Finding rather than one per
// Faultline — unlike the band, which is CVE-intrinsic and the same for every Finding on the card.
// Both together are what let a release posture answer "which are critical, and what do I upgrade?"
// in a single read.
func (s *Store) SetBandAndFixes(ctx context.Context, findingID, band string, fixes []app.FixedVersion) error {
	// `null` and `[]` are DIFFERENT ANSWERS here and are stored as written — do not normalize
	// them, however convenient it makes a query.
	//
	//   null  the card carried no fix versions at all: NOTHING TO COMPUTE FROM
	//   []    the card carried fixes and none of them applies to this Finding's components:
	//         COMPUTED, NOTHING APPLICABLE
	//
	// selectFixesFor produces exactly that distinction (nil on an empty input, a non-nil empty
	// slice on an empty result), and "no fix has been published" versus "fixes exist and none is
	// yours" is a distinction this projection already exists to preserve — it is what
	// `unattributed_fixes` reports on the other side. Collapsing the column to `[]` would make
	// the two indistinguishable in storage for the sake of SQL ergonomics.
	//
	// The cost is real and must be paid by the QUERY, not the writer: a `jsonb_array_elements`
	// over this column fails with "cannot extract elements from a scalar" on the `null` rows
	// (121 of 809, measured 2026-09-22), so every such query needs
	// `jsonb_typeof(selected_fixes) = 'array'`.
	raw, err := json.Marshal(fixes)
	if err != nil {
		return err
	}
	_, err = s.exec(ctx).Exec(ctx,
		// An empty band keeps the stored one: a write that carries only fixes (the restamp
		// pass, an enrichment with no band) must not blank a band it never read.
		`UPDATE findings SET band = COALESCE(NULLIF($2, ''), band), selected_fixes = $3 WHERE id = $1`,
		findingID, band, string(raw))
	return err
}

// SetSignals materializes the current exploitability picture onto every Finding for a Faultline
// (GOV-14b), beside the base score and for the same reason: a decision must be able to record the
// premise it rested on without a live cross-context read.
func (s *Store) SetSignals(ctx context.Context, faultlineID string, sig domain.ExploitSignals) error {
	_, err := s.exec(ctx).Exec(ctx,
		`UPDATE findings SET signal_kev = $2, signal_exploit_public = $3, signal_epss = $4,
		        signal_kev_ransomware = $5, signal_kev_due = $6
		 WHERE faultline_id = $1`, faultlineID, sig.KEV, sig.ExploitPublic, sig.EPSS, sig.KEVRansomware, nullableTime(sig.KEVDue))
	return err
}

// FaultlineBlastRadius returns the Releases affected by a Faultline (D10).
func (s *Store) FaultlineBlastRadius(ctx context.Context, faultlineID string) ([]string, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT DISTINCT release_id FROM findings WHERE faultline_id = $1 AND `+notWithdrawn("findings")+` ORDER BY release_id`, faultlineID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []string
	for rows.Next() {
		var rel string
		if err := rows.Scan(&rel); err != nil {
			return nil, err
		}
		out = append(out, rel)
	}
	return out, rows.Err()
}

// isUniqueViolation reports whether err is a Postgres unique-constraint violation
// (SQLSTATE 23505) — e.g. two writers creating the same (Release, Faultline) at once.
func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

// Purge removes all Governance rows (dev/test only).
func (s *Store) Purge(ctx context.Context) error {
	_, err := s.pool.Exec(ctx,
		`TRUNCATE processed_events, governance_outbox, release_evaluations_pending, release_evaluated_events, finding_positions, finding_proposals, finding_components, findings RESTART IDENTITY CASCADE`)
	return err
}

// nullableTime maps a zero time to SQL NULL. "No review-by date was set" and "the epoch" are
// different statements, and a zero timestamp stored as a value would read as an expiry in 1970.
func nullableTime(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t
}

func derefTime(t *time.Time) time.Time {
	if t == nil {
		return time.Time{}
	}
	return *t
}
