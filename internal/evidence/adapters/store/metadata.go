package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// IntakeMetadata is the key:value labels one filed intake attempt sent (EDR-INTAKE-01
// B9), kept in their own table beside the upload.
type IntakeMetadata struct {
	IntakeID   string
	EvidenceID string
	ReleaseID  string
	BuildID    string
	Labels     map[string]string
	RecordedAt time.Time
}

// SaveIntakeMetadata records an attempt's labels. It is idempotent on the intake id: a
// second write for the same attempt (the overflow worker after a slow inline run) keeps
// the first row.
func (s *Store) SaveIntakeMetadata(ctx context.Context, m IntakeMetadata) error {
	labels, err := json.Marshal(m.Labels)
	if err != nil {
		return fmt.Errorf("evidence: intake metadata encode: %w", err)
	}
	if m.RecordedAt.IsZero() {
		m.RecordedAt = time.Now().UTC()
	}
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO intake_metadata (intake_id, evidence_id, release_id, build_id, metadata, recorded_at)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (intake_id) DO NOTHING
	`, m.IntakeID, m.EvidenceID, m.ReleaseID, m.BuildID, labels, m.RecordedAt); err != nil {
		return fmt.Errorf("evidence: intake metadata save: %w", err)
	}
	return nil
}

// IntakeMetadataFor returns the labels an intake attempt sent, or nil when it sent none.
func (s *Store) IntakeMetadataFor(ctx context.Context, intakeID string) (map[string]string, error) {
	var raw []byte
	err := s.pool.QueryRow(ctx, `SELECT metadata FROM intake_metadata WHERE intake_id = $1`, intakeID).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("evidence: intake metadata read: %w", err)
	}
	var out map[string]string
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("evidence: intake metadata decode: %w", err)
	}
	return out, nil
}
