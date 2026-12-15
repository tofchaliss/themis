// Package store is the Knowledge context's Postgres persistence adapter: it owns the
// faultlines / faultline_proposals / knowledge_outbox tables and implements the
// application Repository port as an aggregate-root store with optimistic concurrency
// and a transactional outbox (D9). jsonb columns receive string(...) because pgx
// encodes []byte as bytea.
package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/themis-project/themis/internal/kernel/value"
	"github.com/themis-project/themis/internal/knowledge/app"
	"github.com/themis-project/themis/internal/knowledge/domain"
)

// ErrNotFound is returned by GetByID when no card exists.
var ErrNotFound = errors.New("knowledge: faultline not found")

// sourceContext stamps every outbox row's source_context (M5 EB-02). correlation_id
// defaults to the subject (the faultline) until true upstream propagation is threaded
// with the pipeline wiring (EB-07/08).
const sourceContext = "knowledge"

// schemaRefByEventType pins each published Knowledge event type to its frozen
// integration-contract v1 schema (M5 EB-03 / D9 / BCK-0046). This producer-owned mapping
// is what stamps the outbox row's schema_ref; the checked-in schemas under schemas/ and
// the contract test guard the wire shape so a domain refactor fails the build rather than
// silently breaking a consumer.
var schemaRefByEventType = map[string]string{
	app.EventFaultlineCreated:        "knowledge.faultline_created.v1",
	app.EventFaultlineEnriched:       "knowledge.faultline_enriched.v1",
	app.EventFaultlineMatured:        "knowledge.faultline_matured.v1",
	app.EventFaultlineSuperseded:     "knowledge.faultline_superseded.v1",
	app.EventComponentMatched:        "knowledge.component_matched.v1",
	app.EventComponentVerdictChanged: "knowledge.component_verdict_changed.v1",
	app.EventComponentRetired:        "knowledge.component_retired.v1",
	app.EventComponentRestored:       "knowledge.component_restored.v1",
	app.EventFixPublished:            "knowledge.fix_published.v1",

	app.EventReleaseCorrelationCompleted: "knowledge.release_correlation_completed.v1",
	app.EventPSIRTAssociated:             "knowledge.psirt_associated.v1",
}

// schemaRefFor returns the pinned v1 schema_ref for a published event type. An unmapped
// type (a new event added without freezing its contract) falls back to the raw type so
// the outbox write still succeeds; the contract test forbids that gap.
func schemaRefFor(eventType string) string {
	if ref, ok := schemaRefByEventType[eventType]; ok {
		return ref
	}
	return eventType
}

// Store is the Knowledge Faultline aggregate repository.
type Store struct {
	pool *pgxpool.Pool
	// generation is the judging-logic generation this binary IMPLEMENTS (EDR-PSIRT-02 D9). It
	// stamps every verdict, and an assessment commits only while the fence row equals it. It is
	// a field so that the concurrency regression can be two binaries at once; production never
	// sets it to anything but domain.VerdictGeneration.
	generation int
	// The bounded waits of the assessment protocol (see assessment.go).
	assessTimeout time.Duration
	inputTimeout  time.Duration
	inputBackoff  time.Duration
	// observe is the regression's window on a live transaction (see assessment.go); nil in
	// production.
	observe func(ctx context.Context, point string, tx pgx.Tx)
}

// New builds a Store over the given pool.
func New(pool *pgxpool.Pool) *Store {
	return &Store{
		pool: pool, generation: domain.VerdictGeneration,
		assessTimeout: DefaultAssessmentLockTimeout, inputTimeout: DefaultInputLockTimeout,
		inputBackoff: defaultInputBackoff,
	}
}

// rowQuerier is the read subset shared by *pgxpool.Pool and pgx.Tx.
type rowQuerier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// querier returns the ambient inbox transaction when one rides the context, else the pool.
// Reading through the joined tx lets a load see that transaction's own in-flight writes — e.g.
// a Faultline card created for the same CVE earlier in the same correlation batch — so a later
// component reuses it (update path) instead of re-inserting and colliding on faultlines_cve_key.
func (s *Store) querier(ctx context.Context) rowQuerier {
	if tx, ok := txFromCtx(ctx); ok {
		return tx
	}
	return s.pool
}

// GetByCVE loads the card for a canonical CVE; found=false if none exists.
func (s *Store) GetByCVE(ctx context.Context, cve string) (domain.Faultline, bool, error) {
	f, err := s.load(ctx, "cve", cve)
	if errors.Is(err, ErrNotFound) {
		return domain.Faultline{}, false, nil
	}
	if err != nil {
		return domain.Faultline{}, false, err
	}
	return f, true, nil
}

// GetByID loads the card by its own identity.
// AllFaultlineIDs lists every card, in id order — the population of a one-time estate pass
// (KN-GO-3 range repair). Implements app.FaultlineLister.
func (s *Store) AllFaultlineIDs(ctx context.Context) ([]domain.FaultlineID, error) {
	rows, err := s.pool.Query(ctx, `SELECT id FROM faultlines ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.FaultlineID
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, domain.FaultlineID(id))
	}
	return out, rows.Err()
}

func (s *Store) GetByID(ctx context.Context, id domain.FaultlineID) (domain.Faultline, error) {
	return s.load(ctx, "id", string(id))
}

func (s *Store) load(ctx context.Context, column, arg string) (domain.Faultline, error) {
	var (
		id, cve, stage string
		version        int
		viewRaw        []byte
	)
	q := s.querier(ctx)
	query := "SELECT id, cve, stage, version, view FROM faultlines WHERE " + column + " = $1"
	err := q.QueryRow(ctx, query, arg).Scan(&id, &cve, &stage, &version, &viewRaw)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.Faultline{}, ErrNotFound
	}
	if err != nil {
		return domain.Faultline{}, err
	}

	cveID, err := value.NewCVEID(cve)
	if err != nil {
		return domain.Faultline{}, err
	}
	view, err := unmarshalView(viewRaw)
	if err != nil {
		return domain.Faultline{}, err
	}

	rows, err := q.Query(ctx,
		`SELECT source, observed_at, kind, payload FROM faultline_proposals WHERE faultline_id = $1 ORDER BY seq`, id)
	if err != nil {
		return domain.Faultline{}, err
	}
	defer rows.Close()

	var proposals []domain.Proposal
	for rows.Next() {
		var source, kind string
		var observedAt time.Time
		var payload []byte
		if err := rows.Scan(&source, &observedAt, &kind, &payload); err != nil {
			return domain.Faultline{}, err
		}
		p, err := unmarshalProposal(source, observedAt, kind, payload)
		if err != nil {
			return domain.Faultline{}, err
		}
		proposals = append(proposals, p)
	}
	if err := rows.Err(); err != nil {
		return domain.Faultline{}, err
	}

	// A view written before a fix bound carried its vendor states none; the Proposals do, so
	// it is read off them here (EDR-VERDICT-01 D12). Nothing stored changes.
	view.Fixes = domain.StampFixVendors(view.Fixes, proposals)
	return domain.Reconstitute(domain.FaultlineID(id), cveID, proposals, view, domain.Stage(stage), version), nil
}

// Save persists the aggregate + outbox notes atomically. A new card is inserted; an
// existing card is updated under optimistic concurrency (WHERE version=prevVersion),
// returning app.ErrConcurrent on a mismatch. Newly-appended proposals are inserted by
// sequence with ON CONFLICT DO NOTHING, so a retry re-persists only the new tail.
//
// Save is the card's INPUT WRITER (EDR-PSIRT-02 D9). Its first statement on an existing card is
// the UPDATE that takes the row exclusively and advances content and version together, so an
// assessment holding the card shared makes it wait, and one that asks afterwards reads the
// whole new card or the whole old one. The wait is bounded: in a transaction of its own it is
// asked again, and after the last attempt reports app.ErrInputBusy with nothing written.
func (s *Store) Save(ctx context.Context, f domain.Faultline, created bool, prevVersion int, notes []app.OutboxNote) error {
	viewRaw, err := marshalView(f.View())
	if err != nil {
		return err
	}
	// Join the inbox unit of work when one rides the context (EB-06), so the aggregate
	// write commits atomically with the envelope claim; otherwise own a fresh transaction.
	if tx, joined := txFromCtx(ctx); joined {
		return assessmentFailure(s.save(ctx, tx, f, created, prevVersion, viewRaw, notes), false)
	}
	return s.writeInput(ctx,
		func() string { return fmt.Sprintf("card %s at version %d", f.ID(), prevVersion) },
		func(tx pgx.Tx) error { return s.save(ctx, tx, f, created, prevVersion, viewRaw, notes) })
}

func (s *Store) save(ctx context.Context, tx pgx.Tx, f domain.Faultline, created bool, prevVersion int, viewRaw []byte, notes []app.OutboxNote) error {
	s.at(ctx, pointCardBegin, tx)
	now := time.Now().UTC()
	if created {
		// Guard the INSERT with a savepoint: a duplicate-CVE unique violation (a concurrent
		// creator, or one that raced the GetByCVE read) otherwise aborts a joined inbox tx, so
		// no later statement — including the ErrConcurrent retry's reload — can run. Rolling
		// back to the savepoint clears the abort; ErrConcurrent then reloads and folds as an
		// update. (A fresh, self-owned tx would abort too, so the savepoint is needed either way.)
		if _, err := tx.Exec(ctx, "SAVEPOINT faultline_ins"); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO faultlines (id, cve, stage, version, view, created_at, updated_at)
			VALUES ($1,$2,$3,$4,$5,$6,$6)`,
			string(f.ID()), f.CVE().String(), string(f.Stage()), f.Version(), string(viewRaw), now); err != nil {
			// A concurrent writer created this CVE first — converge by retrying as an update.
			if isUniqueViolation(err) {
				if _, rbErr := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT faultline_ins"); rbErr != nil {
					return rbErr
				}
				return app.ErrConcurrent
			}
			return err
		}
		if _, err := tx.Exec(ctx, "RELEASE SAVEPOINT faultline_ins"); err != nil {
			return err
		}
	} else {
		ct, err := tx.Exec(ctx, `
			UPDATE faultlines SET stage=$1, version=$2, view=$3, updated_at=$4
			WHERE id=$5 AND version=$6`,
			string(f.Stage()), f.Version(), string(viewRaw), now, string(f.ID()), prevVersion)
		if err != nil {
			return err
		}
		if ct.RowsAffected() == 0 {
			return app.ErrConcurrent
		}
	}
	s.at(ctx, pointCardWritten, tx)

	// Only the new tail is written. Proposals are append-only and `seq` is their index, so
	// everything below the stored maximum is already there. Re-sending the whole history made
	// every fold cost one round trip per proposal the card had ever held.
	start := 0
	if !created {
		if err := tx.QueryRow(ctx,
			`SELECT COALESCE(MAX(seq) + 1, 0) FROM faultline_proposals WHERE faultline_id = $1`,
			string(f.ID())).Scan(&start); err != nil {
			return err
		}
	}
	proposals := f.Proposals()
	for seq := start; seq < len(proposals); seq++ {
		p := proposals[seq]
		payload, err := marshalProposalPayload(p)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO faultline_proposals (faultline_id, seq, source, observed_at, kind, payload)
			VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (faultline_id, seq) DO NOTHING`,
			string(f.ID()), seq, p.Source(), p.ObservedAt(), string(p.Kind()), string(payload)); err != nil {
			return err
		}
	}

	for _, n := range notes {
		payload, err := json.Marshal(n.Event)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO knowledge_outbox (id, source_context, subject, event_type, schema_ref, correlation_id, payload, occurred_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
			uuid.NewString(), sourceContext, string(f.ID()), n.EventType, schemaRefFor(n.EventType), string(f.ID()), string(payload), n.OccurredAt); err != nil {
			return err
		}
	}
	return nil // the caller commits: writeInput for an own transaction, the inbox for a joined one
}

// matchedComponentOf renders one Match as its wire component, verdict included
// (EDR-VERDICT-01 D5).
// overlayField is the KN-SCAN-4a per-field overlay rule: a non-empty incoming observation that
// differs replaces the recorded value; an empty incoming one never blanks what is recorded.
func overlayField(recorded, incoming string) string {
	if v := strings.TrimSpace(incoming); v != "" {
		return v
	}
	return recorded
}

func matchedComponentOf(m app.Match) domain.MatchedComponent {
	return domain.MatchedComponent{
		PURL: m.Component.PURL, Name: m.Component.Name, Version: m.Component.Version,
		Ecosystem: m.Component.Ecosystem, Source: m.Component.Source,
		ClaimClass: m.ClaimClass, DetectionOrigin: m.DetectionOrigin,
		VerdictState: m.Verdict.State, VerdictGrade: m.Verdict.Grade, VerdictReason: m.Verdict.Reason,
		VerdictReasonCode: m.Verdict.Code,
	}
}

// The verdict-logic generation is stamped HERE rather than carried on app.Match, deliberately
// (KN-VERDICT-2). Every judgement in a running binary comes from one judgeOccurrence, so the
// generation the Store was built for is always the truth about what produced this verdict;
// putting it on Match would make three callers repeat the same value and let a forgotten field
// mark a fresh row permanently stale. The stamp is written on every path that writes
// verdict_card_version, and resets with it — the two stamps answer the same question about
// different inputs.

// RecordMatch records a release-component match idempotently (D3). On a new match it stores
// the occurrence WITH its verdict (EDR-VERDICT-01 D2), advances the card to Correlated
// (monotonic — never regressing a mature/superseded card) and queues a ComponentMatched
// event, all in one transaction.
//
// A re-judgement of an EXISTING occurrence never duplicates it: when the verdict state
// actually changed, the row is updated and a ComponentVerdictChanged event is queued (D6);
// when only the judged-against card version advanced, the stamp alone is refreshed silently.
// Rows are never deleted — a clearance is recorded state, not a removal.
//
// It is the ASSESSMENT of EDR-PSIRT-02 D9 (gate F4), steps 3 to 7 of the commit protocol; the
// caller did steps 1 and 2 — it captured the card version and the inventory stamp on the Match
// and computed the verdict outside any transaction. The verdict is committed only if those
// inputs, and this binary's judging generation, are still the authoritative ones while the
// transaction HOLDS them. Otherwise nothing is written — no verdict, no generation, no event —
// and the error says which: app.ErrAssessmentStale (recompute), app.ErrAssessmentBusy (a lock
// was not granted in time; recompute) or app.ErrAssessmentFenced (do not recompute).
func (s *Store) RecordMatch(ctx context.Context, m app.Match) (bool, error) {
	// Join the inbox unit of work when one rides the context (EB-06); correlation fans out
	// over an SBOM's components, so every match for one EvidenceRegistered shares one tx.
	tx, own, err := s.beginOrJoin(ctx)
	if err != nil {
		return false, err
	}
	if own {
		defer func() { _ = tx.Rollback(ctx) }()
		// The bounded wait. A joined unit of work was bounded when it was opened (inbox.go).
		if err := setLockTimeout(ctx, tx, s.assessTimeout); err != nil {
			return false, err
		}
	}
	s.at(ctx, pointAssessmentBegin, tx)
	created, err := s.assess(ctx, tx, m)
	if err != nil {
		return false, assessmentFailure(err, own)
	}
	if own {
		if err := tx.Commit(ctx); err != nil {
			return false, assessmentFailure(err, own)
		}
	}
	return created, nil // a joined unit of work owns the commit
}

// recordedOccurrence is an occurrence row as it stood when the assessment took it.
type recordedOccurrence struct {
	state, reason, code, origin string
	cardStamp                   int64
	generation                  int
	name, version, eco, source  string
	behind                      []string
	assessment                  int64
	digest                      string
	inventoryVersion            int64
	// retiredReason is why the row was retired, '' while active (EDR-EVIDENCE-01 D11).
	retiredReason string
}

// assess is steps 3 to 7 inside the transaction.
func (s *Store) assess(ctx context.Context, tx pgx.Tx, m app.Match) (bool, error) {
	// Step 3: the occurrence row, so no second assessment of it can interleave from here on.
	var old recordedOccurrence
	exists := true
	err := tx.QueryRow(ctx, `
		SELECT verdict_state, verdict_reason, verdict_card_version, verdict_generation,
		       component_name, component_version, component_ecosystem, component_source,
		       verdict_behind, assessment_generation, assessment_input_digest,
		       verdict_inventory_version, verdict_reason_code, detection_origin, retired_reason
		FROM faultline_matches
		WHERE release_id=$1 AND faultline_id=$2 AND component_purl=$3 FOR UPDATE`,
		m.ReleaseID, string(m.FaultlineID), m.Component.PURL).
		Scan(&old.state, &old.reason, &old.cardStamp, &old.generation,
			&old.name, &old.version, &old.eco, &old.source,
			&old.behind, &old.assessment, &old.digest,
			&old.inventoryVersion, &old.code, &old.origin, &old.retiredReason)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		exists = false // a new occurrence: there is no row to take, and the card is taken exclusively instead
	case err != nil:
		return false, err
	}

	// Step 4: the three inputs, held from here to the end of the transaction.
	held, err := s.holdInputs(ctx, tx, m, !exists)
	if err != nil {
		return false, err
	}
	s.at(ctx, pointAssessmentHeld, tx)

	// Step 5: currency, against stamps that can no longer move.
	if err := s.revalidate(m, held); err != nil {
		return false, err
	}

	// Steps 6 and 7: materiality, then the write set.
	if !exists {
		return s.insertOccurrence(ctx, tx, m, held)
	}
	if err := s.updateOccurrence(ctx, tx, m, old, held); err != nil {
		return false, err
	}
	return false, s.restoreWithdrawn(ctx, tx, m, old)
}

// restoreWithdrawn brings back an occurrence a document's withdrawal retired, now that an
// assessment from a document in force has named it again (EDR-EVIDENCE-01 D11), and queues the
// ComponentRestored note in the same transaction. Only the withdrawal reason is restorable: a
// duplicate-identity retirement is final. Nothing judges from a withdrawn SBOM any more (its
// stamp and ledger row were moved off it), so an assessment reaching here is a live one.
func (s *Store) restoreWithdrawn(ctx context.Context, tx pgx.Tx, m app.Match, old recordedOccurrence) error {
	if old.retiredReason != domain.RetiredEvidenceWithdrawn {
		return nil
	}
	var cve string
	err := tx.QueryRow(ctx, `
		UPDATE faultline_matches SET retired_at = NULL, retired_reason = ''
		WHERE release_id=$1 AND faultline_id=$2 AND component_purl=$3 AND retired_reason = $4
		RETURNING (SELECT f.cve FROM faultlines f WHERE f.id = faultline_matches.faultline_id)`,
		m.ReleaseID, string(m.FaultlineID), m.Component.PURL, domain.RetiredEvidenceWithdrawn).Scan(&cve)
	if err != nil {
		return err
	}
	at := m.OccurredAt
	if at.IsZero() {
		at = time.Now()
	}
	return s.queueOutbox(ctx, tx, app.EventComponentRestored, string(m.FaultlineID), domain.ComponentRestored{
		FaultlineID: m.FaultlineID, CVE: cve, ReleaseID: m.ReleaseID, PURL: m.Component.PURL, OccurredAt: at.UTC(),
	}, at)
}

// judgedState is the state a Match records: an unjudged caller records a live match.
func judgedState(m app.Match) domain.VerdictState {
	if m.Verdict.State == "" {
		return domain.VerdictOpen
	}
	return m.Verdict.State
}

// insertOccurrence records a new occurrence: its verdict, its stamps and its FIRST assessment
// generation, the card's advance to Correlated, and the ComponentMatched note.
func (s *Store) insertOccurrence(ctx context.Context, tx pgx.Tx, m app.Match, held heldInputs) (bool, error) {
	// The row is stamped with the card version it leaves behind: the advance to Correlated
	// below is this transaction's own, and changes nothing a verdict reads. Stamping the
	// version it found would make every new row stale by one the moment it committed.
	cardVersion := held.cardVersion
	if held.advances {
		cardVersion++
	}
	digest := domain.AssessmentInput{
		CardVersion: cardVersion, LogicGeneration: s.generation, EvidenceID: held.inventory.EvidenceID,
		PURL: m.Component.PURL, Name: m.Component.Name, Version: m.Component.Version,
		Ecosystem: m.Component.Ecosystem, Source: m.Component.Source,
	}.Digest()

	ct, err := tx.Exec(ctx, `
		INSERT INTO faultline_matches
			(release_id, faultline_id, component_purl, matched_at,
			 component_name, component_version, component_ecosystem, component_source,
			 verdict_state, verdict_grade, verdict_reason, verdict_card_version, verdict_generation,
			 verdict_behind,
			 assessment_generation, assessment_input_digest, verdict_inventory_version,
			 verdict_evidence_id, verdict_reason_code, detection_origin)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14, 1,$15,$16,$17,$18,$19)
		ON CONFLICT (release_id, faultline_id, component_purl) DO NOTHING`,
		m.ReleaseID, string(m.FaultlineID), m.Component.PURL, m.OccurredAt,
		m.Component.Name, m.Component.Version, m.Component.Ecosystem, m.Component.Source,
		string(judgedState(m)), string(m.Verdict.Grade), m.Verdict.Reason, cardVersion,
		s.generation, behindOf(m.Verdict),
		digest, held.inventory.Version, held.inventory.EvidenceID,
		string(m.Verdict.Code), strings.TrimSpace(m.DetectionOrigin))
	if err != nil {
		return false, err
	}
	if ct.RowsAffected() == 0 {
		// Another assessment recorded this occurrence after this one looked for it and before
		// it held the card. That one decided; this one read a world without the row.
		return false, fmt.Errorf("%w: occurrence %s / %s / %s was recorded by another assessment",
			app.ErrAssessmentStale, m.ReleaseID, m.FaultlineID, m.Component.PURL)
	}

	if held.advances {
		if _, err := tx.Exec(ctx, `
			UPDATE faultlines SET stage='correlated', version=version+1, updated_at=now()
			WHERE id=$1 AND stage IN ('created','enriched')`, string(m.FaultlineID)); err != nil {
			return false, err
		}
	}

	event := domain.ComponentMatched{
		FaultlineID: m.FaultlineID, CVE: m.CVE, ReleaseID: m.ReleaseID,
		// Source rides along (AI-GROUND-1): it is already on the inventory component and was
		// being dropped here, which left every downstream consumer unable to tell which of a
		// card's fix versions belongs to this component.
		Components: []domain.MatchedComponent{matchedComponentOf(m)},
		Score:      m.Score,
		Priority:   m.Priority,
		Fixes:      append([]domain.FixedVersion(nil), m.Fixes...),
		OccurredAt: m.OccurredAt.UTC(),
	}
	if err := s.queueOutbox(ctx, tx, app.EventComponentMatched, string(m.FaultlineID), event, m.OccurredAt); err != nil {
		return false, err
	}
	return true, nil
}

// updateOccurrence re-judges an occurrence that is already recorded.
func (s *Store) updateOccurrence(ctx context.Context, tx pgx.Tx, m app.Match, old recordedOccurrence, held heldInputs) error {
	newState := judgedState(m)
	behind := behindOf(m.Verdict)
	code := string(m.Verdict.Code)

	// A dedup hit is a NEW OBSERVATION of the same occurrence, not merely a duplicate to
	// swallow (KN-SCAN-4a). The recorded component detail is overlaid with the incoming
	// observation where it differs: last observation wins, except that a non-empty recorded
	// field is never blanked by an empty incoming one (a poorer observation must not erase
	// attribution a better one supplied).
	//
	// Why this exists, measured 2026-09-10: a broken converter recorded 492 occurrences
	// with component_source = "Managed by the Package Manager" (the CSV's file_path).
	// componentPackage() prefers source, the recorded identity was immutable, so every
	// re-judgement asked the feeds about a package of that literal name — permanently
	// unclearable — and re-uploading the CORRECTED report deduped here and healed nothing.
	name := overlayField(old.name, m.Component.Name)
	version := overlayField(old.version, m.Component.Version)
	eco := overlayField(old.eco, m.Component.Ecosystem)
	source := overlayField(old.source, m.Component.Source)
	detailChanged := name != old.name || version != old.version || eco != old.eco || source != old.source
	// The origin is which engine FIRST named the occurrence: a recorded one is never replaced,
	// an empty one (a row from before the column) is filled by whoever observes it next.
	origin := old.origin
	if origin == "" {
		origin = strings.TrimSpace(m.DetectionOrigin)
	}

	// Step 6: is this a NEW assessment? The digest is over the inputs as they are HELD and the
	// component as it will be STORED, so a retried or repeated assessment computes the same
	// value, finds it recorded, and mints nothing.
	digest := domain.AssessmentInput{
		CardVersion: held.cardVersion, LogicGeneration: s.generation, EvidenceID: held.inventory.EvidenceID,
		PURL: m.Component.PURL, Name: name, Version: version, Ecosystem: eco, Source: source,
	}.Digest()
	recorded := domain.VerdictState(old.state)
	assessment := old.assessment
	mints := domain.MintsGeneration(old.digest, digest, recorded, newState)
	if mints {
		assessment++
	}

	// A CHANGE is a semantic one — open became cleared or cleared re-opened; the empty
	// string a pre-feature row may hold reads as open (D2).
	if recorded.IsOpen() != newState.IsOpen() {
		if _, err := tx.Exec(ctx, `
			UPDATE faultline_matches
			SET verdict_state=$4, verdict_grade=$5, verdict_reason=$6, verdict_card_version=$7,
			    verdict_generation=$8,
			    component_name=$9, component_version=$10, component_ecosystem=$11, component_source=$12,
			    verdict_behind=$13,
			    assessment_generation=$14, assessment_input_digest=$15, verdict_inventory_version=$16,
			    verdict_evidence_id=$17, verdict_reason_code=$18, detection_origin=$19
			WHERE release_id=$1 AND faultline_id=$2 AND component_purl=$3`,
			m.ReleaseID, string(m.FaultlineID), m.Component.PURL,
			string(newState), string(m.Verdict.Grade), m.Verdict.Reason, held.cardVersion,
			s.generation,
			name, version, eco, source, behind,
			assessment, digest, held.inventory.Version,
			held.inventory.EvidenceID, code, origin); err != nil {
			return err
		}
		changed := domain.ComponentVerdictChanged{
			FaultlineID: m.FaultlineID, CVE: m.CVE, ReleaseID: m.ReleaseID,
			Component: matchedComponentOf(m), OccurredAt: m.OccurredAt.UTC(),
		}
		// The PSIRT tie of this occurrence enters the new verdict (D9 write set, items 5-6).
		if err := s.enterVerdictState(ctx, tx, m, domain.VerdictReasonCode(old.code).Status(), m.Verdict.Code.Status(), assessment); err != nil {
			return err
		}
		// A re-opened row (cleared → open again) is behind whatever it is behind NOW, and the
		// bounds it was behind before it was cleared were announced then (or were never
		// news); so the fix alert fires only on the same-state path below.
		return s.queueOutbox(ctx, tx, app.EventComponentVerdictChanged, string(m.FaultlineID), changed, m.OccurredAt)
	}

	// Same conclusion. The unchanged recalculation writes NOTHING: same inputs, same stamps,
	// same premise. Every term is load-bearing, and the absence of one was measured live
	// (2026-09-17, first VM run of KN-VERDICT-2): a row that was version-current but
	// generation-stale satisfied no condition, so no UPDATE ran, verdict_generation stayed
	// behind, and the sweep re-judged the same 200 rows every 2 minutes forever —
	// `rejudged:200 changed:0` on every sweep, correct verdicts, zero progress. So a row is
	// left alone only when ALL THREE stamps are current, and the stamps are the queue.
	current := old.cardStamp == int64(held.cardVersion) && old.generation == s.generation &&
		old.inventoryVersion == held.inventory.Version
	reasonChanged := m.Verdict.Reason != old.reason
	if !mints && current && !reasonChanged && code == old.code && equalStrings(behind, old.behind) &&
		!detailChanged && origin == old.origin {
		return nil
	}

	// A confirming re-judgement — under new logic, against a newer card or a newer inventory —
	// is exactly the case this branch exists for: the conclusion did not change, and that fact
	// is itself the thing worth recording. The stamps are refreshed so the catch-up sweep does
	// not re-judge a current row.
	stamp, generation := held.cardVersion, s.generation
	if detailChanged {
		// A detail-only correction resets the stamps instead, and the digest with them: the
		// verdict in hand was computed for the component as OBSERVED, and the row now holds
		// the component as OVERLAID, which may judge differently against knowledge the card
		// already holds. A stale stamp is precisely what invites the sweep to find out — a
		// current GENERATION stamp would keep it away as effectively as a current version
		// stamp. No assessment generation is minted for a verdict nobody trusts yet; the
		// sweep's re-judgement finds an empty digest and mints then.
		stamp, generation, digest, assessment = 0, 0, "", old.assessment
	}
	// The premise is refreshed with the stamps (D10): a same-state re-judgement under
	// new logic, or against a card that learned a bound, can change WHY a row is open
	// or cleared without changing WHETHER. Governance mirrors the three verdict
	// columns verbatim, so a new premise travels as the same event a state change
	// does — otherwise the drawer, which reads Governance, keeps showing the old text
	// (or none: every pre-D10 open row carries an empty reason).
	if _, err := tx.Exec(ctx, `
		UPDATE faultline_matches
		SET verdict_card_version=$4, verdict_generation=$5,
		    component_name=$6, component_version=$7, component_ecosystem=$8, component_source=$9,
		    verdict_reason=$10, verdict_behind=$11,
		    assessment_generation=$12, assessment_input_digest=$13, verdict_inventory_version=$14,
		    verdict_evidence_id=$15, verdict_reason_code=$16, detection_origin=$17
		WHERE release_id=$1 AND faultline_id=$2 AND component_purl=$3`,
		m.ReleaseID, string(m.FaultlineID), m.Component.PURL, stamp, generation,
		name, version, eco, source, m.Verdict.Reason, behind,
		assessment, digest, held.inventory.Version,
		held.inventory.EvidenceID, code, origin); err != nil {
		return err
	}
	// A new assessment generation is a new verdict entry of the PSIRT tie, if it holds one
	// (D9). A detail-only correction minted nothing and records nothing.
	if mints && !detailChanged {
		if err := s.enterVerdictState(ctx, tx, m, domain.VerdictReasonCode(old.code).Status(), m.Verdict.Code.Status(), assessment); err != nil {
			return err
		}
	}
	// A published fix (EDR-INCIDENT-01 D1): the row stays open, but it is now behind a
	// bound the previous judgement did not know. Announced only when the previous
	// judgement COULD have known it — a row last judged before bounds were recorded
	// (domain.BehindRecordedFrom) never recorded its bounds, so its first recording is
	// history, not news (the 2026-11-02 upgrade would otherwise have announced every open
	// row on the estate).
	if newState.IsOpen() && old.generation >= domain.BehindRecordedFrom {
		if added := m.Verdict.NewlyBehind(old.behind); len(added) > 0 {
			published := domain.FixPublished{
				FaultlineID: m.FaultlineID, CVE: m.CVE, ReleaseID: m.ReleaseID,
				Component: matchedComponentOf(m),
				Package:   componentPackageOf(m.Component), Ecosystem: m.Component.Ecosystem,
				Fixes: added, Advisories: m.Verdict.Advisories, OccurredAt: m.OccurredAt.UTC(),
			}
			if err := s.queueOutbox(ctx, tx, app.EventFixPublished, string(m.FaultlineID), published, m.OccurredAt); err != nil {
				return err
			}
		}
	}
	// A reason CODE that changes alone announces nothing: the first judgement under the
	// generation that introduced codes writes one onto every row, and that is history.
	if reasonChanged {
		changed := domain.ComponentVerdictChanged{
			FaultlineID: m.FaultlineID, CVE: m.CVE, ReleaseID: m.ReleaseID,
			Component: matchedComponentOf(m), OccurredAt: m.OccurredAt.UTC(),
		}
		return s.queueOutbox(ctx, tx, app.EventComponentVerdictChanged, string(m.FaultlineID), changed, m.OccurredAt)
	}
	return nil
}

// behindOf is the stored form of a verdict's Behind set: never NULL (the column is NOT NULL and
// the empty set is a value), so a cleared verdict stores {}.
func behindOf(v domain.OccurrenceVerdict) []string {
	if len(v.Behind) == 0 {
		return []string{}
	}
	return v.Behind
}

// equalStrings compares two string sets stored in order (behindBounds sorts; a stored set reads
// back as it was written).
func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// componentPackageOf is the fix-attribution key of a component — the source package for a
// distro component, else its name — restated here because the app ring's helper is unexported
// and the event must name the key the bounds were selected by.
func componentPackageOf(c app.InventoryComponent) string {
	if s := strings.TrimSpace(c.Source); s != "" {
		return s
	}
	return strings.TrimSpace(c.Name)
}

// queueOutbox marshals one integration event into the knowledge outbox inside the caller's
// transaction.
func (s *Store) queueOutbox(ctx context.Context, tx pgx.Tx, eventType, subject string, event any, at time.Time) error {
	payload, err := json.Marshal(event)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `
		INSERT INTO knowledge_outbox (id, source_context, subject, event_type, schema_ref, correlation_id, payload, occurred_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		uuid.NewString(), sourceContext, subject, eventType, schemaRefFor(eventType), subject, string(payload), at)
	return err
}

// isUniqueViolation reports whether err is a Postgres unique-constraint violation
// (SQLSTATE 23505) — e.g. two writers creating the same CVE at once.
func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

// AffectedReleases returns the releases affected by a card — the projection over the
// faultline_matches rows (D10).
func (s *Store) AffectedReleases(ctx context.Context, faultlineID string) ([]string, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT DISTINCT release_id FROM faultline_matches WHERE faultline_id = $1 ORDER BY release_id`, faultlineID)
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

// ReconcileStuckStages advances any card that has matches but never reached the
// Correlated stage — state-based recovery from persisted authoritative state (D11), no
// workflow replay. It returns how many cards it fixed.
//
// It advances card versions, so it is an input writer like Save (EDR-PSIRT-02 D9): its own
// transaction, a bounded wait for the rows, and nothing written when the wait runs out.
func (s *Store) ReconcileStuckStages(ctx context.Context) (int, error) {
	var fixed int
	err := s.writeInput(ctx,
		func() string { return "the cards stuck before Correlated" },
		func(tx pgx.Tx) error {
			ct, err := tx.Exec(ctx, `
				UPDATE faultlines SET stage='correlated', version=version+1, updated_at=now()
				WHERE stage IN ('created','enriched')
				  AND EXISTS (SELECT 1 FROM faultline_matches m WHERE m.faultline_id = faultlines.id)`)
			fixed = int(ct.RowsAffected())
			return err
		})
	if err != nil {
		return 0, err
	}
	return fixed, nil
}

// CVEsNeedingRefresh returns the carded CVEs a source is due to visit: never-enriched cards
// first, then those whose newest Proposal from that source is older than staleAfter. Capped at
// limit.
//
// Ordering never-enriched first, then oldest-enriched, makes the sweep DETERMINISTIC and fair:
// a large estate drains front-to-back instead of re-rolling the same dice and leaving some cards
// permanently unvisited.
//
// It selects by STALENESS rather than by absence, which is the difference between a sweep that
// is correct on the day it runs and one that stays correct. Upstream data changes — scores get
// revised, severities corrected, CVEs rejected — and an enrich-once queue would report itself
// empty while carrying stale facts and live cards for withdrawn CVEs.
//
// Superseded cards are excluded: the lifecycle is terminal there, so re-fetching them would
// spend requests to learn nothing and would keep a retired card in the rotation forever.
//
// This replaces the watch watermark that used to live here. There is no watermark now, and that
// is the structural point: the QUERY is the state, so there is nothing to advance past unread
// work — the failure mode NVD-WATCH-1 was.
func (s *Store) CVEsNeedingRefresh(ctx context.Context, source string, staleAfter time.Duration, limit int) ([]string, error) {
	if limit <= 0 {
		return nil, nil
	}
	rows, err := s.pool.Query(ctx, `
		SELECT f.cve
		  FROM faultlines f
		  LEFT JOIN LATERAL (
		       SELECT max(p.observed_at) AS last_at
		         FROM faultline_proposals p
		        WHERE p.faultline_id = f.id AND p.source = $1
		  ) e ON TRUE
		 WHERE f.stage <> 'superseded'
		   AND (e.last_at IS NULL OR e.last_at < $2)
		 ORDER BY e.last_at ASC NULLS FIRST, f.created_at, f.cve
		 LIMIT $3`, source, time.Now().UTC().Add(-staleAfter), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var cve string
		if err := rows.Scan(&cve); err != nil {
			return nil, err
		}
		out = append(out, cve)
	}
	return out, rows.Err()
}

// KnownCVEs returns the set of canonical CVEs that already have a card — the relevance
// bound for the scheduled watch (D5): the modified-since feed is filtered to these so the
// watch enriches known cards instead of mirroring the whole feed.
func (s *Store) KnownCVEs(ctx context.Context) (map[string]struct{}, error) {
	rows, err := s.pool.Query(ctx, `SELECT cve FROM faultlines`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	set := map[string]struct{}{}
	for rows.Next() {
		var cve string
		if err := rows.Scan(&cve); err != nil {
			return nil, err
		}
		set[cve] = struct{}{}
	}
	return set, rows.Err()
}

// Purge removes all Knowledge rows (dev/test only).
func (s *Store) Purge(ctx context.Context) error {
	_, err := s.pool.Exec(ctx, `TRUNCATE processed_events, knowledge_watch_state, faultline_matches, knowledge_outbox, faultline_proposals, faultlines RESTART IDENTITY CASCADE`)
	return err
}

// CardsNeedingAttribution finds cards holding at least one fix version with no package, paired
// with a component known to have matched them (KN-FIX-2 — app.UnattributedCardReader).
//
// Only rows carrying the component detail are eligible: a match recorded before migration 000005
// holds a PURL alone, which is not enough to ask a feed about. Skipping it is the honest choice —
// a component we cannot re-query is one we must not guess about — and it self-heals as those
// releases are re-correlated.
//
// Superseded cards are excluded: a withdrawn CVE is not worth a feed request. One component per
// card (DISTINCT ON) keeps the sweep bounded at one query per card rather than per match.
func (s *Store) CardsNeedingAttribution(ctx context.Context, limit int) ([]app.UnattributedCard, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT DISTINCT ON (f.id)
		       f.cve, m.component_purl, m.component_name, m.component_version,
		       m.component_ecosystem, m.component_source
		FROM faultlines f
		JOIN faultline_matches m ON m.faultline_id = f.id
		WHERE f.stage <> 'superseded'
		  AND m.component_ecosystem <> ''
		  AND EXISTS (
		        SELECT 1 FROM jsonb_array_elements(COALESCE(f.view->'fixes', '[]'::jsonb)) AS fx
		        WHERE COALESCE(fx->>'package', '') = ''
		      )
		ORDER BY f.id, m.matched_at DESC
		LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []app.UnattributedCard
	for rows.Next() {
		var c app.UnattributedCard
		if err := rows.Scan(&c.CVE, &c.Component.PURL, &c.Component.Name,
			&c.Component.Version, &c.Component.Ecosystem, &c.Component.Source); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// MatchesForFaultline lists the occurrences recorded against a card — which release, which
// component (EDR-CORRELATION-01 D4).
//
// It exists because carrier attribution arrives on NVD's cadence, which is later than
// correlation. Without a way to revisit the matches already recorded, the class stamped at match
// time would be the one that lasts, and on a stable estate — where no new correlation ever runs —
// every component would stay `unknown` forever.
func (s *Store) MatchesForFaultline(ctx context.Context, faultlineID string) ([]app.MatchedOccurrence, error) {
	rows, err := s.querier(ctx).Query(ctx, `
		SELECT release_id, component_purl, component_name, component_version,
		       component_ecosystem, component_source
		  FROM faultline_matches
		 WHERE faultline_id = $1 AND retired_at IS NULL
		 ORDER BY release_id, component_purl`, faultlineID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []app.MatchedOccurrence
	for rows.Next() {
		var o app.MatchedOccurrence
		if err := rows.Scan(&o.ReleaseID, &o.Component.PURL, &o.Component.Name,
			&o.Component.Version, &o.Component.Ecosystem, &o.Component.Source); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// RecentFaultlines lists the newest cards by creation time (GUI-16). The ids are read in one
// query and each card loaded whole through the one loader, so the page carries exactly what
// GetByCVE would — the same view, the same proposals — rather than a second projection to keep
// in step. Implements app.RecentLister.
func (s *Store) RecentFaultlines(ctx context.Context, limit int) ([]app.RecentFaultline, error) {
	if limit <= 0 {
		limit = app.RecentDefaultLimit
	}
	rows, err := s.pool.Query(ctx, `SELECT cve, created_at FROM faultlines ORDER BY created_at DESC, cve LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	type head struct {
		cve string
		at  time.Time
	}
	var heads []head
	for rows.Next() {
		var h head
		if err := rows.Scan(&h.cve, &h.at); err != nil {
			rows.Close()
			return nil, err
		}
		heads = append(heads, h)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]app.RecentFaultline, 0, len(heads))
	for _, h := range heads {
		f, err := s.load(ctx, "cve", h.cve)
		if err != nil {
			return nil, err
		}
		out = append(out, app.RecentFaultline{Faultline: f, CreatedAt: h.at})
	}
	return out, nil
}

// FaultlinesByAdvisory lists the cards whose reconciled vendor statements carry the advisory
// (EDR-INCIDENT-01 D2), in CVE order. Implements app.AdvisoryLister. The alias lives on the
// `fixed` statements of the persisted view (EDR-VEX-02 D14), so the match is a JSONB scan of
// `view -> 'applicabilities'`; an advisory no card carries is an empty list, not an error.
func (s *Store) FaultlinesByAdvisory(ctx context.Context, advisory string) ([]domain.Faultline, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id FROM faultlines
		WHERE jsonb_typeof(view -> 'applicabilities') = 'array'
		  AND EXISTS (SELECT 1 FROM jsonb_array_elements(view -> 'applicabilities') a WHERE upper(a ->> 'advisory') = $1)
		ORDER BY cve`, advisory)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]domain.Faultline, 0, len(ids))
	for _, id := range ids {
		f, err := s.load(ctx, "id", id)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, nil
}
