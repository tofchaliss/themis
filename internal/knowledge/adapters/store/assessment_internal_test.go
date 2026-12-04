package store

import (
	"errors"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/themis-project/themis/internal/knowledge/app"
)

// How the store names what ended a transaction of the assessment protocol (EDR-PSIRT-02 D9).
// A deadlock or a serialization failure cannot be provoked while the protocol holds — that is
// the point of the protocol — so the naming of one is tested on a constructed error.
func TestAssessmentFailureNaming(t *testing.T) {
	pg := func(code string) error {
		return fmt.Errorf("exec: %w", &pgconn.PgError{Code: code, Message: "from the server"})
	}
	plain := errors.New("connection reset")

	if got := sqlState(pg("55P03")); got != "55P03" {
		t.Errorf("sqlState of a wrapped server error = %q", got)
	}
	if got := sqlState(plain); got != "" {
		t.Errorf("sqlState of a plain error = %q, want none", got)
	}
	if !isLockTimeout(pg("55P03")) || isLockTimeout(pg("40P01")) || isLockTimeout(nil) {
		t.Error("only 55P03 is a bounded wait that ran out")
	}

	// A wait that ran out: a discard in an assessment's own transaction, an input-side failure
	// inside a unit of work — whose whole transaction PostgreSQL has aborted.
	if err := assessmentFailure(pg("55P03"), true); !errors.Is(err, app.ErrAssessmentBusy) || errors.Is(err, app.ErrInputBusy) {
		t.Errorf("own transaction: %v, want ErrAssessmentBusy", err)
	}
	if err := assessmentFailure(pg("55P03"), false); !errors.Is(err, app.ErrInputBusy) || errors.Is(err, app.ErrAssessmentBusy) {
		t.Errorf("joined transaction: %v, want ErrInputBusy", err)
	}

	// A deadlock or a serialization failure is a defect, reported with what was observed, and
	// never read as a discard a caller may answer by recomputing.
	for _, code := range []string{"40P01", "40001"} {
		for _, own := range []bool{true, false} {
			err := assessmentFailure(pg(code), own)
			var observed *pgconn.PgError
			if !errors.Is(err, ErrProtocolDefect) || !errors.As(err, &observed) || observed.Code != code {
				t.Errorf("%s (own=%t): %v, want ErrProtocolDefect carrying the server error", code, own, err)
			}
			if errors.Is(err, app.ErrAssessmentBusy) || errors.Is(err, app.ErrAssessmentStale) || errors.Is(err, app.ErrInputBusy) {
				t.Errorf("%s (own=%t) reads as a discard: %v", code, own, err)
			}
		}
	}

	// Anything else passes through as it is, nil included.
	if err := assessmentFailure(plain, true); err != plain {
		t.Errorf("a plain error was rewritten: %v", err)
	}
	if err := protocolDefect(nil); err != nil {
		t.Errorf("nil became %v", err)
	}
	if err := assessmentFailure(nil, false); err != nil {
		t.Errorf("nil became %v", err)
	}
}
