//go:build integration

package store_test

import (
	"context"
	"testing"

	"github.com/themis-project/themis/internal/evidence/adapters/store"
)

// TestIntakeMetadata_SaveReadIdempotent — EDR-INTAKE-01 B9: the labels live in their own
// table, keyed by the intake attempt, and a second save for the same attempt keeps the
// first row.
func TestIntakeMetadata_SaveReadIdempotent(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	s := store.New(pool)

	e, ev := sampleEvidence(t, "ev-md", "rel-md", []byte("raw-md"))
	if _, err := s.Save(ctx, e, []byte("raw-md"), ev); err != nil {
		t.Fatal(err)
	}
	if got, err := s.IntakeMetadataFor(ctx, "in-md"); err != nil || got != nil {
		t.Fatalf("before save: %v, %v; want nil, nil", got, err)
	}
	md := store.IntakeMetadata{IntakeID: "in-md", EvidenceID: "ev-md", ReleaseID: "rel-md", BuildID: "p:i:1", Labels: map[string]string{"job": "image-build"}}
	if err := s.SaveIntakeMetadata(ctx, md); err != nil {
		t.Fatal(err)
	}
	md.Labels = map[string]string{"job": "second"}
	if err := s.SaveIntakeMetadata(ctx, md); err != nil {
		t.Fatal(err)
	}
	got, err := s.IntakeMetadataFor(ctx, "in-md")
	if err != nil || got["job"] != "image-build" {
		t.Fatalf("got %v, %v; want the first labels kept", got, err)
	}
	if n := count(t, pool, `SELECT count(*) FROM intake_metadata WHERE evidence_id = 'ev-md' AND release_id = 'rel-md' AND build_id = 'p:i:1'`); n != 1 {
		t.Errorf("rows = %d, want 1", n)
	}

	// A row naming a document that does not exist is refused by the foreign key.
	if err := s.SaveIntakeMetadata(ctx, store.IntakeMetadata{IntakeID: "in-x", EvidenceID: "nope", ReleaseID: "r", Labels: map[string]string{}}); err == nil {
		t.Error("a label row for a missing document was accepted")
	}
}
