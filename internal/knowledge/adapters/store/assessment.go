package store

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/themis-project/themis/internal/knowledge/app"
	"github.com/themis-project/themis/internal/knowledge/domain"
)

// The assessment contract of EDR-PSIRT-02 D9 (gate F4), as the database holds it.
//
// Two kinds of transaction meet on four rows. An ASSESSMENT writes one occurrence verdict and
// holds, from its currency check to its commit, the three inputs that verdict was computed
// from: the card, the release's inventory stamp and the judging-generation fence. An INPUT
// WRITER changes one of those three and takes only its own row, exclusively. The rule that
// follows is one rule: whichever transaction takes a contested row first decides the outcome,
// and a transaction that is waiting is invisible to the one holding the lock.
//
//	assessment     occurrence FOR UPDATE -> card FOR SHARE -> inventory FOR SHARE -> fence FOR SHARE
//	input writer   its own row, FOR UPDATE, and nothing else
//
// The order is fixed and an input writer never reaches for an occurrence, so no cycle can form.
// Every transaction here runs at READ COMMITTED, the PostgreSQL default, and that level is
// load-bearing: a locking read that waited on a concurrent update proceeds against the newly
// committed row, which is what lets an assessment that lost the race read the new stamp and
// discard. At REPEATABLE READ the same wait would raise 40001 instead.

// The bounded waits (EDR-PSIRT-02 D9, open choice O13). An assessment that gives up loses only
// a recomputation, so it waits briefly and discards; a writer that gives up defers the truth,
// so it waits longer and retries.
const (
	// DefaultAssessmentLockTimeout — THEMIS_KNOWLEDGE_ASSESSMENT_LOCK_TIMEOUT.
	DefaultAssessmentLockTimeout = 2 * time.Second
	// DefaultInputLockTimeout — THEMIS_KNOWLEDGE_INPUT_LOCK_TIMEOUT.
	DefaultInputLockTimeout = 5 * time.Second
	// inputLockAttempts is how many times an input writer asks for its row before it reports
	// app.ErrInputBusy. Nothing is written by an attempt that gave up.
	inputLockAttempts = 3
	// defaultInputBackoff is the pause after the first refused attempt; it grows linearly.
	defaultInputBackoff = 200 * time.Millisecond
)

// ErrProtocolDefect is a deadlock (40P01) or a serialization failure (40001) inside the
// assessment protocol. Neither can arise while the lock order and the isolation level are the
// ones stated above, so either is a defect to be reported with what was observed. It is still
// never a commit: PostgreSQL has aborted the transaction.
var ErrProtocolDefect = errors.New("knowledge: a deadlock or a serialization failure in the assessment protocol (a defect; nothing was committed)")

// The SQLSTATEs the protocol names.
const (
	codeLockNotAvailable     = "55P03"
	codeDeadlockDetected     = "40P01"
	codeSerializationFailure = "40001"
)

func sqlState(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code
	}
	return ""
}

// isLockTimeout reports whether a bounded wait ran out.
func isLockTimeout(err error) bool { return sqlState(err) == codeLockNotAvailable }

// protocolDefect wraps a 40P01 / 40001 so that it is named for what it is; any other error
// passes through.
func protocolDefect(err error) error {
	switch sqlState(err) {
	case codeDeadlockDetected, codeSerializationFailure:
		return fmt.Errorf("%w: %w", ErrProtocolDefect, err)
	default:
		return err
	}
}

// assessmentFailure names what ended an assessment. A lock that was not granted in time is a
// discard when the assessment owns its transaction — nothing was written, the caller recomputes
// — and an input-side failure when it rides a unit of work, because PostgreSQL has aborted that
// whole transaction and the unit of work is retried by whoever delivered it.
func assessmentFailure(err error, own bool) error {
	if isLockTimeout(err) {
		if own {
			return fmt.Errorf("%w: %w", app.ErrAssessmentBusy, err)
		}
		return fmt.Errorf("%w: %w", app.ErrInputBusy, err)
	}
	return protocolDefect(err)
}

// WithAssessmentBounds sets the two bounded waits. A value of zero or less keeps the default:
// zero would mean "wait forever", which the contract refuses — the fail-safe is to discard,
// not to queue.
func (s *Store) WithAssessmentBounds(assessment, input time.Duration) *Store {
	if assessment > 0 {
		s.assessTimeout = assessment
	}
	if input > 0 {
		s.inputTimeout = input
	}
	return s
}

// AssessmentBounds reports the two waits in force, so the composition root logs what it applies.
func (s *Store) AssessmentBounds() (assessment, input time.Duration) {
	return s.assessTimeout, s.inputTimeout
}

// setLockTimeout bounds every lock wait of the transaction (SET LOCAL, through set_config so
// the value is a parameter).
func setLockTimeout(ctx context.Context, tx pgx.Tx, d time.Duration) error {
	_, err := tx.Exec(ctx, `SELECT set_config('lock_timeout', $1, true)`,
		strconv.FormatInt(d.Milliseconds(), 10)+"ms")
	return err
}

// The points at which a transaction of this protocol can be observed from outside. They exist
// for the concurrency regression, which must pause the REAL code path at a known place and
// read the lock catalog — a test that re-implemented the locking would prove only itself.
const (
	pointAssessmentBegin = "assessment:begin"  // transaction open, no lock taken
	pointAssessmentHeld  = "assessment:held"   // occurrence + the three inputs held, nothing written
	pointCardBegin       = "card:begin"        // a card writer's transaction is open
	pointCardWritten     = "card:written"      // content and version written, not committed
	pointInventoryBegin  = "inventory:begin"   // an inventory writer's transaction is open
	pointInventoryLocked = "inventory:locked"  // its row taken exclusively, content untouched
	pointInventoryDone   = "inventory:written" // evidence and stamp written, not committed
	pointFenceBegin      = "fence:begin"       // a fence transaction is open
	pointFenceLocked     = "fence:locked"      // the fence row taken exclusively, undecided
)

// at reports a protocol point to the observer, when there is one. Production has none.
func (s *Store) at(ctx context.Context, point string, tx pgx.Tx) {
	if s.observe != nil {
		s.observe(ctx, point, tx)
	}
}

// writeInput runs one input writer's transaction: its own, bounded by the input lock timeout,
// and asked again — the whole transaction, never a part — when the wait ran out. what names
// the row and the stamp it could not advance, for the error an operator reads.
func (s *Store) writeInput(ctx context.Context, what func() string, fn func(tx pgx.Tx) error) error {
	for attempt := 1; ; attempt++ {
		err := s.inputTx(ctx, fn)
		if !isLockTimeout(err) {
			return protocolDefect(err)
		}
		if attempt >= inputLockAttempts {
			return fmt.Errorf("%w: %s (%d attempts of %s): %w", app.ErrInputBusy, what(), attempt, s.inputTimeout, err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(s.inputBackoff * time.Duration(attempt)):
		}
	}
}

func (s *Store) inputTx(ctx context.Context, fn func(tx pgx.Tx) error) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := setLockTimeout(ctx, tx, s.inputTimeout); err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// LockReleaseOccurrences takes every occurrence of a release for the unit of work that rides
// the context. Implements app.AssessmentScope.
//
// The inbox transaction folds cards and then records matches, so left alone it would hold a
// card while asking for an occurrence — the reverse of an assessment's order, and a deadlock
// the first time the re-judge sweep met it. Taking the release's occurrences FIRST restores the
// one order. Outside a unit of work there is nothing to protect: each assessment is its own
// transaction and takes its own occurrence first.
func (s *Store) LockReleaseOccurrences(ctx context.Context, releaseID string) error {
	tx, joined := txFromCtx(ctx)
	if !joined {
		return nil
	}
	// Ordered, so two units of work over one release ask in the same sequence.
	_, err := tx.Exec(ctx, `
		SELECT 1 FROM faultline_matches WHERE release_id = $1
		ORDER BY faultline_id, component_purl FOR UPDATE`, releaseID)
	return assessmentFailure(err, false)
}

// AdvanceInventory makes evidenceID the SBOM a release is judged from. Implements
// app.InventoryLedger.
//
// It is the inventory's input writer, so it is a transaction of ITS OWN whatever rides the
// context: it takes the release's row exclusively BEFORE it touches it, and the SBOM and the
// stamp change together or not at all. A waiting writer invalidates nothing — an assessment
// that already holds the row shared commits, and the advanced stamp is what makes the next
// assessment necessary.
func (s *Store) AdvanceInventory(ctx context.Context, releaseID, evidenceID string, at time.Time) (domain.InventoryStamp, error) {
	if evidenceID == "" {
		return s.InventoryOf(ctx, releaseID) // no SBOM to judge from: nothing advances
	}
	// The usual case — a re-correlation of the SBOM already on record — takes no lock at all.
	if cur, err := s.inventoryOf(ctx, s.pool, releaseID); err != nil {
		return domain.InventoryStamp{}, err
	} else if cur.Version > 0 && cur.EvidenceID == evidenceID {
		return cur, nil
	}

	var stamp domain.InventoryStamp
	err := s.writeInput(ctx,
		func() string { return "the inventory stamp of release " + releaseID + " for SBOM " + evidenceID },
		func(tx pgx.Tx) error {
			s.at(ctx, pointInventoryBegin, tx)
			if _, err := tx.Exec(ctx, `
				INSERT INTO release_inventory_versions (release_id, inventory_version, evidence_id, advanced_at)
				VALUES ($1, 0, '', $2) ON CONFLICT (release_id) DO NOTHING`, releaseID, at.UTC()); err != nil {
				return err
			}
			var cur domain.InventoryStamp
			if err := tx.QueryRow(ctx, `
				SELECT inventory_version, evidence_id FROM release_inventory_versions
				WHERE release_id = $1 FOR UPDATE`, releaseID).Scan(&cur.Version, &cur.EvidenceID); err != nil {
				return err
			}
			s.at(ctx, pointInventoryLocked, tx)
			if cur.Version > 0 && cur.EvidenceID == evidenceID {
				stamp = cur // another writer made it current while this one waited
				return nil
			}
			stamp = domain.InventoryStamp{EvidenceID: evidenceID}
			if err := tx.QueryRow(ctx, `
				UPDATE release_inventory_versions
				SET inventory_version = inventory_version + 1, evidence_id = $2, advanced_at = $3
				WHERE release_id = $1 RETURNING inventory_version`,
				releaseID, evidenceID, at.UTC()).Scan(&stamp.Version); err != nil {
				return err
			}
			s.at(ctx, pointInventoryDone, tx)
			return nil
		})
	if err != nil {
		return domain.InventoryStamp{}, err
	}
	return stamp, nil
}

// InventoryOf returns the stamp a release is judged from; the zero stamp when it has none.
// Implements app.InventoryLedger.
func (s *Store) InventoryOf(ctx context.Context, releaseID string) (domain.InventoryStamp, error) {
	return s.inventoryOf(ctx, s.querier(ctx), releaseID)
}

func (s *Store) inventoryOf(ctx context.Context, q rowQuerier, releaseID string) (domain.InventoryStamp, error) {
	var stamp domain.InventoryStamp
	err := q.QueryRow(ctx, `
		SELECT inventory_version, evidence_id FROM release_inventory_versions WHERE release_id = $1`,
		releaseID).Scan(&stamp.Version, &stamp.EvidenceID)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.InventoryStamp{}, nil
	}
	return stamp, err
}

// heldInputs is what an assessment holds between its currency check and its commit.
type heldInputs struct {
	cardVersion int
	// advances is true when recording this occurrence will advance the card to Correlated,
	// which the assessment does under the exclusive card lock it took for that purpose.
	advances  bool
	inventory domain.InventoryStamp
	fence     domain.Fence
}

// holdInputs is step 4 of the commit protocol: the card, the release's inventory stamp and the
// fence, in that order, each held until the transaction ends. A new occurrence takes the card
// EXCLUSIVELY, because its first match advances the card's stage and version: that write is a
// card writer's, made inside the assessment that causes it.
func (s *Store) holdInputs(ctx context.Context, tx pgx.Tx, m app.Match, newOccurrence bool) (heldInputs, error) {
	var held heldInputs

	cardLock := "FOR SHARE"
	if newOccurrence {
		cardLock = "FOR UPDATE"
	}
	var stage string
	err := tx.QueryRow(ctx, `SELECT version, stage FROM faultlines WHERE id = $1 `+cardLock,
		string(m.FaultlineID)).Scan(&held.cardVersion, &stage)
	if errors.Is(err, pgx.ErrNoRows) {
		return held, ErrNotFound
	}
	if err != nil {
		return held, err
	}
	held.advances = newOccurrence && (stage == string(domain.StageCreated) || stage == string(domain.StageEnriched))

	const readInventory = `
		SELECT inventory_version, evidence_id FROM release_inventory_versions
		WHERE release_id = $1 FOR SHARE`
	err = tx.QueryRow(ctx, readInventory, m.ReleaseID).Scan(&held.inventory.Version, &held.inventory.EvidenceID)
	if errors.Is(err, pgx.ErrNoRows) {
		// A release nobody has stamped yet has the zero stamp, and gets its row so that there
		// is something to hold: an SBOM that becomes its inventory must wait for this commit.
		if _, err = tx.Exec(ctx, `
			INSERT INTO release_inventory_versions (release_id, inventory_version, evidence_id, advanced_at)
			VALUES ($1, 0, '', $2) ON CONFLICT (release_id) DO NOTHING`, m.ReleaseID, m.OccurredAt.UTC()); err != nil {
			return held, err
		}
		err = tx.QueryRow(ctx, readInventory, m.ReleaseID).Scan(&held.inventory.Version, &held.inventory.EvidenceID)
	}
	if err != nil {
		return held, err
	}

	const readFence = `SELECT generation, pinned FROM active_verdict_generation WHERE id = 1 FOR SHARE`
	err = tx.QueryRow(ctx, readFence).Scan(&held.fence.Generation, &held.fence.Pinned)
	if errors.Is(err, pgx.ErrNoRows) {
		// An empty fence is seeded by the first process to reach it. Seeding is not a
		// transition: there is no older generation to fence out. Whoever loses the key reads
		// the winner's row and is held to it like anyone else.
		if _, err = tx.Exec(ctx, `
			INSERT INTO active_verdict_generation (id, generation, advanced_at)
			VALUES (1, $1, $2) ON CONFLICT (id) DO NOTHING`, s.generation, m.OccurredAt.UTC()); err != nil {
			return held, err
		}
		err = tx.QueryRow(ctx, readFence).Scan(&held.fence.Generation, &held.fence.Pinned)
	}
	return held, err
}

// revalidate is step 5: the verdict commits only if what it was computed from is what is held
// now. The fence is read first — a binary that is not the estate's generation does not
// recompute, it is superseded or held out — and then the two data stamps, either of which
// having moved means the verdict describes a world that no longer exists.
func (s *Store) revalidate(m app.Match, held heldInputs) error {
	if !held.fence.AdmitsCommit(s.generation) {
		return fmt.Errorf("%w: this binary implements generation %d, the fence is at %d (pinned: %t)",
			app.ErrAssessmentFenced, s.generation, held.fence.Generation, held.fence.Pinned)
	}
	if held.cardVersion != m.CardVersion {
		return fmt.Errorf("%w: card %s was read at version %d and is at %d",
			app.ErrAssessmentStale, m.FaultlineID, m.CardVersion, held.cardVersion)
	}
	if held.inventory.Version != m.Inventory.Version {
		return fmt.Errorf("%w: release %s was read at inventory version %d and is at %d",
			app.ErrAssessmentStale, m.ReleaseID, m.Inventory.Version, held.inventory.Version)
	}
	return nil
}
