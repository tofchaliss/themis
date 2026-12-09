package app_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/themis-project/themis/internal/evidence/app"
	"github.com/themis-project/themis/internal/evidence/domain"
	"github.com/themis-project/themis/internal/kernel/value"
)

type fakeWithdrawer struct {
	created bool
	err     error
	got     domain.EvidenceWithdrawn
}

func (f *fakeWithdrawer) Withdraw(_ context.Context, ev domain.EvidenceWithdrawn) (bool, error) {
	f.got = ev
	return f.created, f.err
}

func sbomEvidence(t *testing.T) domain.Evidence {
	t.Helper()
	e, err := domain.NewEvidence("ev-1", domain.KindSBOM, value.NewContentFingerprint([]byte("raw")),
		domain.SubjectRef{ReleaseID: "rel-1"}, domain.Provenance{}, domain.TrustAccepted, inventory(t), time.Unix(1, 0))
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestWithdraw_Recorded(t *testing.T) {
	w := &fakeWithdrawer{created: true}
	svc := newService(nil, nil, nil, &fakeRepo{getEv: sbomEvidence(t)}).WithWithdrawer(w)
	ev, err := svc.Withdraw(context.Background(), "ev-1", "alice", "old scan")
	if err != nil {
		t.Fatalf("withdraw: %v", err)
	}
	if ev.EvidenceID != "ev-1" || ev.SubjectReleaseID != "rel-1" || ev.ActorID != "alice" || ev.Reason != "old scan" ||
		!ev.OccurredAt.Equal(fakeClock{}.Now()) {
		t.Errorf("event = %+v", ev)
	}
	if w.got != ev {
		t.Errorf("stored %+v, returned %+v", w.got, ev)
	}
}

func TestWithdraw_Refusals(t *testing.T) {
	boom := errors.New("boom")
	cases := []struct {
		name string
		repo *fakeRepo
		w    *fakeWithdrawer
		want error
	}{
		{"not wired", &fakeRepo{getEv: sbomEvidence(t)}, nil, app.ErrWithdrawUnavailable},
		{"unknown document", &fakeRepo{getErr: boom}, &fakeWithdrawer{created: true}, boom},
		{"store fails", &fakeRepo{getEv: sbomEvidence(t)}, &fakeWithdrawer{err: boom}, boom},
		{"already withdrawn", &fakeRepo{getEv: sbomEvidence(t)}, &fakeWithdrawer{}, app.ErrAlreadyWithdrawn},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			svc := newService(nil, nil, nil, c.repo)
			if c.w != nil {
				svc = svc.WithWithdrawer(c.w)
			}
			if _, err := svc.Withdraw(context.Background(), "ev-1", "alice", "old scan"); !errors.Is(err, c.want) {
				t.Errorf("err = %v, want %v", err, c.want)
			}
		})
	}
}

func TestWithdraw_DomainRefusalStoresNothing(t *testing.T) {
	w := &fakeWithdrawer{created: true}
	svc := newService(nil, nil, nil, &fakeRepo{getEv: sbomEvidence(t)}).WithWithdrawer(w)
	if _, err := svc.Withdraw(context.Background(), "ev-1", "", "old scan"); !errors.Is(err, domain.ErrWithdrawActor) {
		t.Fatalf("err = %v, want ErrWithdrawActor", err)
	}
	if w.got.EvidenceID != "" {
		t.Errorf("a refused withdrawal reached the store: %+v", w.got)
	}
}
