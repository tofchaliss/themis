// Package store is the Evidence context's PostgreSQL persistence: the aggregate-root
// repository plus the transactional-outbox relay. It owns the Evidence tables
// (Book III §3.5) and is the only place SQL for this context lives.
package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/themis-project/themis/internal/evidence/app"
	"github.com/themis-project/themis/internal/evidence/domain"
	"github.com/themis-project/themis/internal/kernel/value"
)

const (
	eventTypeEvidenceRegistered = "EvidenceRegistered"
	// sourceContext + schemaRef stamp the outbox row as a full kernel Envelope (M5 EB-02).
	// schemaRef is the integration-contract id of the payload (EB-03 pins it to a checked-in
	// JSON schema); correlation_id is the workflow root — the Evidence id, propagated downstream.
	sourceContext               = "evidence"
	schemaRefEvidenceRegistered = "evidence.registered.v1"
	// The withdrawal fact (EDR-EVIDENCE-01 D11).
	eventTypeEvidenceWithdrawn = "EvidenceWithdrawn"
	schemaRefEvidenceWithdrawn = "evidence.withdrawn.v1"
)

// ErrNotFound indicates no Evidence exists for the requested id.
var ErrNotFound = errors.New("evidence: not found")

// Store is the Evidence aggregate-root repository over PostgreSQL.
type Store struct {
	pool *pgxpool.Pool
}

// New builds a Store over the given connection pool.
func New(pool *pgxpool.Pool) *Store { return &Store{pool: pool} }

// SaveResult reports the outcome of Save.
type SaveResult struct {
	ID      domain.EvidenceID
	Created bool // false when a byte-identical record already existed (dedup, D3)
}

// Save persists an Evidence aggregate and, atomically in the same transaction, its
// EvidenceRegistered outbox note (BCK-0041). It is idempotent by content
// fingerprint (D3): a byte-identical record already present is not re-inserted and
// no new event is emitted — its existing id is returned with Created=false.
func (s *Store) Save(ctx context.Context, e domain.Evidence, raw []byte, event domain.EvidenceRegistered) (SaveResult, error) {
	inv, err := marshalInventory(e.Inventory())
	if err != nil {
		return SaveResult{}, err
	}
	payload, err := json.Marshal(newEventPayload(event))
	if err != nil {
		return SaveResult{}, err
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return SaveResult{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// A converted document filed before EDR-INTAKE-01 D3b carries the plain content fingerprint.
	// The same source re-sent to the same release must still dedup onto it rather than file a
	// second copy under the new identity. Another release's row is not this source's: two
	// different scans with identical output are exactly what D3b stopped calling duplicates.
	if content := value.NewContentFingerprint(raw); !content.Equal(e.Fingerprint()) {
		var legacyID string
		err := tx.QueryRow(ctx, `SELECT id FROM evidence WHERE fingerprint = $1 AND subject_release_id = $2`,
			content.String(), e.Subject().ReleaseID).Scan(&legacyID)
		switch {
		case err == nil:
			if err := tx.Commit(ctx); err != nil {
				return SaveResult{}, err
			}
			return SaveResult{ID: domain.EvidenceID(legacyID), Created: false}, nil
		case !errors.Is(err, pgx.ErrNoRows):
			return SaveResult{}, fmt.Errorf("evidence: resolve pre-D3b dedup: %w", err)
		}
	}

	var insertedID string
	provSource, provDigest, provBuildID := provenanceColumns(e.Provenance())
	err = tx.QueryRow(ctx, `
		INSERT INTO evidence (id, kind, fingerprint, subject_release_id, provenance_source,
			provenance_image_digest, provenance_build_id, trust_status, raw_document,
			canonical_inventory, filed_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
		ON CONFLICT (fingerprint) DO NOTHING
		RETURNING id
	`, string(e.ID()), string(e.Kind()), e.Fingerprint().String(), e.Subject().ReleaseID,
		provSource, provDigest, provBuildID, string(e.Trust()), raw, string(inv), e.FiledAt(),
	).Scan(&insertedID)

	switch {
	case errors.Is(err, pgx.ErrNoRows):
		// A byte-identical record already exists. Same release ⇒ benign dedup (idempotent
		// re-run, D3): return its id, no event. DIFFERENT release ⇒ refuse LOUDLY — the
		// caller's release received nothing, and returning the other release's id used to
		// read as success (measured live 2026-08-19).
		var existingID, existingRelease string
		if err := tx.QueryRow(ctx, `SELECT id, subject_release_id FROM evidence WHERE fingerprint = $1`,
			e.Fingerprint().String()).Scan(&existingID, &existingRelease); err != nil {
			return SaveResult{}, fmt.Errorf("evidence: resolve dedup id: %w", err)
		}
		if existingRelease != e.Subject().ReleaseID {
			return SaveResult{}, &app.ContentFiledElsewhereError{EvidenceID: existingID, ReleaseID: existingRelease}
		}
		if err := tx.Commit(ctx); err != nil {
			return SaveResult{}, err
		}
		return SaveResult{ID: domain.EvidenceID(existingID), Created: false}, nil
	case err != nil:
		return SaveResult{}, fmt.Errorf("evidence: insert: %w", err)
	}

	if _, err := tx.Exec(ctx, `
		INSERT INTO evidence_outbox (id, source_context, subject, event_type, schema_ref, correlation_id, payload, occurred_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
	`, uuid.NewString(), sourceContext, insertedID, eventTypeEvidenceRegistered, schemaRefEvidenceRegistered, insertedID, string(payload), event.OccurredAt); err != nil {
		return SaveResult{}, fmt.Errorf("evidence: outbox insert: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return SaveResult{}, err
	}
	return SaveResult{ID: domain.EvidenceID(insertedID), Created: true}, nil
}

// GetByID loads the whole Evidence aggregate by its id.
func (s *Store) GetByID(ctx context.Context, id domain.EvidenceID) (domain.Evidence, error) {
	var (
		kind, fingerprint, releaseID        string
		provSource, provDigest, provBuildID string
		trust                               string
		invJSON                             []byte
		filedAt                             time.Time
	)
	err := s.pool.QueryRow(ctx, `
		SELECT kind, fingerprint, subject_release_id, provenance_source, provenance_image_digest,
			provenance_build_id, trust_status, canonical_inventory, filed_at
		FROM evidence WHERE id = $1
	`, string(id)).Scan(&kind, &fingerprint, &releaseID, &provSource, &provDigest, &provBuildID,
		&trust, &invJSON, &filedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.Evidence{}, ErrNotFound
	}
	if err != nil {
		return domain.Evidence{}, err
	}
	fp, err := value.ParseContentFingerprint(fingerprint)
	if err != nil {
		return domain.Evidence{}, err
	}
	inv, err := unmarshalInventory(invJSON)
	if err != nil {
		return domain.Evidence{}, err
	}
	return domain.NewEvidence(id, domain.Kind(kind), fp, domain.SubjectRef{ReleaseID: releaseID},
		provenanceFromColumns(provSource, provDigest, provBuildID), domain.TrustStatus(trust), inv, filedAt)
}

// GetInventory returns just the canonical component inventory for an Evidence id —
// the read path downstream contexts use after EvidenceRegistered (D6).
func (s *Store) GetInventory(ctx context.Context, id domain.EvidenceID) (domain.Inventory, error) {
	var invJSON []byte
	err := s.pool.QueryRow(ctx, `SELECT canonical_inventory FROM evidence WHERE id = $1`, string(id)).Scan(&invJSON)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.Inventory{}, ErrNotFound
	}
	if err != nil {
		return domain.Inventory{}, err
	}
	return unmarshalInventory(invJSON)
}

// GetRawDocument returns an evidence document's kind and raw stored bytes — the read path
// Knowledge uses to parse an uploaded VEX (EDR-VEX-01 D1). Evidence serves the bytes; it does
// not parse them (it stays a filing cabinet — EDR-EVIDENCE-01 D4).
func (s *Store) GetRawDocument(ctx context.Context, id domain.EvidenceID) (string, []byte, error) {
	var (
		kind string
		doc  []byte
	)
	err := s.pool.QueryRow(ctx, `SELECT kind, raw_document FROM evidence WHERE id = $1`, string(id)).Scan(&kind, &doc)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil, ErrNotFound
	}
	if err != nil {
		return "", nil, err
	}
	return kind, doc, nil
}

// Purge deletes all Evidence and outbox rows. It is a DEV/TEST-ONLY affordance for
// resetting data (EDR-EVIDENCE-01 D8) and must be gated off in production — the
// production Evidence contract has no delete (CON-0007 immutability).
func (s *Store) Purge(ctx context.Context) error {
	_, err := s.pool.Exec(ctx, "TRUNCATE evidence_outbox, evidence RESTART IDENTITY CASCADE")
	return err
}

// Summary is a list-view row for evidence filed against a release.
type Summary struct {
	ID               domain.EvidenceID
	Kind             domain.Kind
	Fingerprint      string
	ProvenanceSource string
	FiledAt          time.Time
	// WithdrawnAt is when the document was withdrawn (D10); nil while it is in force.
	WithdrawnAt *time.Time
}

// ListByRelease returns evidence summaries for a release, newest first. A withdrawn document
// is listed too, with its withdrawal time: the list is the release's audit trail.
func (s *Store) ListByRelease(ctx context.Context, releaseID string) ([]Summary, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT e.id, e.kind, e.fingerprint, e.provenance_source, e.filed_at, w.withdrawn_at
		FROM evidence e LEFT JOIN evidence_withdrawals w ON w.evidence_id = e.id
		WHERE e.subject_release_id = $1 ORDER BY e.filed_at DESC, e.id
	`, releaseID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Summary
	for rows.Next() {
		var id, kind string
		var sum Summary
		if err := rows.Scan(&id, &kind, &sum.Fingerprint, &sum.ProvenanceSource, &sum.FiledAt, &sum.WithdrawnAt); err != nil {
			return nil, err
		}
		sum.ID = domain.EvidenceID(id)
		sum.Kind = domain.Kind(kind)
		out = append(out, sum)
	}
	return out, rows.Err()
}

// Withdraw records a withdrawal and, in the same transaction, its EvidenceWithdrawn outbox note
// (EDR-EVIDENCE-01 D11). created=false when the document was already withdrawn: no row, no note.
func (s *Store) Withdraw(ctx context.Context, ev domain.EvidenceWithdrawn) (bool, error) {
	payload, err := json.Marshal(newWithdrawnPayload(ev))
	if err != nil {
		return false, err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	ct, err := tx.Exec(ctx, `
		INSERT INTO evidence_withdrawals (evidence_id, actor_id, reason, withdrawn_at)
		VALUES ($1,$2,$3,$4) ON CONFLICT (evidence_id) DO NOTHING`,
		string(ev.EvidenceID), ev.ActorID, ev.Reason, ev.OccurredAt.UTC())
	if err != nil {
		return false, fmt.Errorf("evidence: withdrawal insert: %w", err)
	}
	if ct.RowsAffected() == 0 {
		return false, nil
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO evidence_outbox (id, source_context, subject, event_type, schema_ref, correlation_id, payload, occurred_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
	`, uuid.NewString(), sourceContext, string(ev.EvidenceID), eventTypeEvidenceWithdrawn, schemaRefEvidenceWithdrawn,
		string(ev.EvidenceID), string(payload), ev.OccurredAt); err != nil {
		return false, fmt.Errorf("evidence: outbox insert: %w", err)
	}
	return true, tx.Commit(ctx)
}

// --- row codecs ------------------------------------------------------------

// provenanceColumns and provenanceFromColumns are the Provenance <-> stored-columns
// pair, written as a PAIR so a provenance column cannot be written without being
// read back — which is the whole failure mode a label like `build_id` has: nothing
// reads it to decide anything (EDR-INTAKE-01 B5), so a write-only column would look
// exactly like a working one until an operator asked which build produced a document.
//
// Only the three columns the `evidence` table has are here. `SourceDigest`,
// `ConvertedBy` and `WithoutSBOM` carry no column yet — they live on the intake
// receipt — and this pair does not pretend otherwise.
func provenanceColumns(p domain.Provenance) (source, imageDigest, buildID string) {
	return p.Source, p.ImageDigest, p.BuildID
}

func provenanceFromColumns(source, imageDigest, buildID string) domain.Provenance {
	return domain.Provenance{Source: source, ImageDigest: imageDigest, BuildID: buildID}
}

// --- JSON codecs -----------------------------------------------------------

type eventPayload struct {
	EvidenceID       string    `json:"evidence_id"`
	Kind             string    `json:"kind"`
	SubjectReleaseID string    `json:"subject_release_id"`
	Fingerprint      string    `json:"fingerprint"`
	OccurredAt       time.Time `json:"occurred_at"`
}

// withdrawnPayload is the evidence.withdrawn.v1 wire shape (D10).
type withdrawnPayload struct {
	EvidenceID       string    `json:"evidence_id"`
	Kind             string    `json:"kind"`
	SubjectReleaseID string    `json:"subject_release_id"`
	ActorID          string    `json:"actor_id"`
	Reason           string    `json:"reason"`
	OccurredAt       time.Time `json:"occurred_at"`
}

func newWithdrawnPayload(e domain.EvidenceWithdrawn) withdrawnPayload {
	return withdrawnPayload{
		EvidenceID:       string(e.EvidenceID),
		Kind:             string(e.Kind),
		SubjectReleaseID: e.SubjectReleaseID,
		ActorID:          e.ActorID,
		Reason:           e.Reason,
		OccurredAt:       e.OccurredAt,
	}
}

func newEventPayload(e domain.EvidenceRegistered) eventPayload {
	return eventPayload{
		EvidenceID:       string(e.EvidenceID),
		Kind:             string(e.Kind),
		SubjectReleaseID: e.SubjectReleaseID,
		Fingerprint:      e.Fingerprint,
		OccurredAt:       e.OccurredAt,
	}
}

type inventoryJSON struct {
	Components   []componentJSON `json:"components"`
	Dependencies []edgeJSON      `json:"dependencies"`
}

type componentJSON struct {
	PURL      string `json:"purl"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	Ecosystem string `json:"ecosystem"`
	Source    string `json:"source,omitempty"`
}

type edgeJSON struct {
	From         string `json:"from"`
	To           string `json:"to"`
	Relationship string `json:"relationship"`
}

func marshalInventory(inv domain.Inventory) ([]byte, error) {
	dto := inventoryJSON{}
	for _, c := range inv.Components() {
		dto.Components = append(dto.Components, componentJSON{PURL: c.PURL.String(), Name: c.Name, Version: c.Version, Ecosystem: c.Ecosystem, Source: c.Source})
	}
	for _, e := range inv.Dependencies() {
		dto.Dependencies = append(dto.Dependencies, edgeJSON{From: e.From.String(), To: e.To.String(), Relationship: e.Relationship})
	}
	return json.Marshal(dto)
}

func unmarshalInventory(data []byte) (domain.Inventory, error) {
	if len(data) == 0 {
		return domain.NewInventory(nil, nil), nil
	}
	var dto inventoryJSON
	if err := json.Unmarshal(data, &dto); err != nil {
		return domain.Inventory{}, fmt.Errorf("inventory: %w", err)
	}
	comps := make([]domain.Component, 0, len(dto.Components))
	for _, c := range dto.Components {
		purl, err := value.NewPURL(c.PURL)
		if err != nil {
			return domain.Inventory{}, fmt.Errorf("inventory component: %w", err)
		}
		comps = append(comps, domain.Component{PURL: purl, Name: c.Name, Version: c.Version, Ecosystem: c.Ecosystem, Source: c.Source})
	}
	edges := make([]domain.DependencyEdge, 0, len(dto.Dependencies))
	for _, e := range dto.Dependencies {
		from, err := value.NewPURL(e.From)
		if err != nil {
			return domain.Inventory{}, fmt.Errorf("inventory edge from: %w", err)
		}
		to, err := value.NewPURL(e.To)
		if err != nil {
			return domain.Inventory{}, fmt.Errorf("inventory edge to: %w", err)
		}
		edges = append(edges, domain.DependencyEdge{From: from, To: to, Relationship: e.Relationship})
	}
	return domain.NewInventory(comps, edges), nil
}
