//go:build integration

package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// The seams of the EDR-PSIRT-02 D9 concurrency regression. They are compiled into the test
// binary only: production cannot be another generation, and nothing in production observes a
// transaction.

// The protocol points, for the external test package.
const (
	PointAssessmentBegin = pointAssessmentBegin
	PointAssessmentHeld  = pointAssessmentHeld
	PointCardBegin       = pointCardBegin
	PointCardWritten     = pointCardWritten
	PointInventoryBegin  = pointInventoryBegin
	PointInventoryLocked = pointInventoryLocked
	PointInventoryDone   = pointInventoryDone
	PointFenceBegin      = pointFenceBegin
	PointFenceLocked     = pointFenceLocked
)

// InputLockAttempts is how many times an input writer asks before it reports ErrInputBusy.
const InputLockAttempts = inputLockAttempts

// AsGeneration makes the Store a binary implementing the given judging generation.
func (s *Store) AsGeneration(n int) *Store {
	s.generation = n
	return s
}

// Observe installs the regression's window on every transaction of the protocol.
func (s *Store) Observe(fn func(ctx context.Context, point string, tx pgx.Tx)) *Store {
	s.observe = fn
	return s
}

// WithInputBackoff shortens the pause between an input writer's attempts.
func (s *Store) WithInputBackoff(d time.Duration) *Store {
	s.inputBackoff = d
	return s
}
