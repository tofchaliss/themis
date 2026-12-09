package domain_test

import (
	"errors"
	"testing"
	"time"

	"github.com/themis-project/themis/internal/evidence/domain"
	"github.com/themis-project/themis/internal/kernel/value"
)

func withdrawable(t *testing.T, kind domain.Kind) domain.Evidence {
	t.Helper()
	p, err := value.NewPURL("pkg:rpm/redhat/brotli@1.0.6-4.el8_10")
	if err != nil {
		t.Fatal(err)
	}
	e, err := domain.NewEvidence("ev-1", kind, value.NewContentFingerprint([]byte("raw")),
		domain.SubjectRef{ReleaseID: "rel-1"}, domain.Provenance{}, domain.TrustAccepted,
		domain.NewInventory([]domain.Component{{PURL: p, Name: "brotli"}}, nil), time.Unix(1, 0))
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestNewEvidenceWithdrawn(t *testing.T) {
	at := time.Unix(2, 0)
	ev, err := domain.NewEvidenceWithdrawn(withdrawable(t, domain.KindSBOM), "  alice ", " wrong scan ", at)
	if err != nil {
		t.Fatalf("withdraw: %v", err)
	}
	want := domain.EvidenceWithdrawn{EvidenceID: "ev-1", Kind: domain.KindSBOM, SubjectReleaseID: "rel-1",
		ActorID: "alice", Reason: "wrong scan", OccurredAt: at}
	if ev != want {
		t.Errorf("event = %+v, want %+v", ev, want)
	}
}

func TestNewEvidenceWithdrawnRefusals(t *testing.T) {
	cases := []struct {
		name          string
		kind          domain.Kind
		actor, reason string
		want          error
	}{
		{"vex", domain.KindVEX, "alice", "why", domain.ErrWithdrawKind},
		{"scanner report", domain.KindScannerReport, "alice", "why", domain.ErrWithdrawKind},
		{"no actor", domain.KindSBOM, " ", "why", domain.ErrWithdrawActor},
		{"no reason", domain.KindSBOM, "alice", "", domain.ErrWithdrawReason},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := domain.NewEvidenceWithdrawn(withdrawable(t, c.kind), c.actor, c.reason, time.Unix(2, 0))
			if !errors.Is(err, c.want) {
				t.Errorf("err = %v, want %v", err, c.want)
			}
		})
	}
}
