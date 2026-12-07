package app_test

import (
	"context"
	"errors"
	"testing"

	"github.com/themis-project/themis/internal/knowledge/app"
	"github.com/themis-project/themis/internal/knowledge/domain"
)

type reannounceStore struct {
	got domain.ReannounceRequest
	err error
}

func (s *reannounceStore) Reannounce(_ context.Context, r domain.ReannounceRequest) (domain.AssociationAnnounced, error) {
	s.got = r
	return domain.AssociationAnnounced{AssociationID: r.AssociationID, Reannounced: true, ReannounceReason: r.Reason}, s.err
}

func TestAnnounceService_Reannounce(t *testing.T) {
	st := &reannounceStore{}
	svc := app.NewAnnounceService(st, fixedClock{})
	ev, err := svc.Reannounce(context.Background(), 7, "key:abc", "the exposure changed")
	if err != nil || ev.AssociationID != 7 || !ev.Reannounced {
		t.Fatalf("Reannounce = %+v, %v", ev, err)
	}
	if st.got.ActorID != "key:abc" || st.got.Reason != "the exposure changed" || !st.got.At.Equal(fixedClock{}.Now()) {
		t.Errorf("store got %+v", st.got)
	}

	st = &reannounceStore{}
	if _, err := app.NewAnnounceService(st, fixedClock{}).Reannounce(context.Background(), 7, "key:abc", " "); !errors.Is(err, domain.ErrReannounceInvalid) {
		t.Errorf("no reason: %v", err)
	}
	if st.got.AssociationID != 0 {
		t.Error("a refused request reached the store")
	}

	st = &reannounceStore{err: app.ErrAssociationRetired}
	if _, err := app.NewAnnounceService(st, fixedClock{}).Reannounce(context.Background(), 7, "key:abc", "why"); !errors.Is(err, app.ErrAssociationRetired) {
		t.Errorf("store error: %v", err)
	}
}
