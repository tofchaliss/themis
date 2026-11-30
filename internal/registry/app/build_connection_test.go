package app_test

import (
	"context"
	"errors"
	"sort"
	"testing"

	"github.com/themis-project/themis/internal/registry/app"
	"github.com/themis-project/themis/internal/registry/domain"
)

type memConnections struct {
	recs      map[string][]domain.BuildConnectionRecord // newest first
	appendErr error
	histErr   error
}

func (m *memConnections) AppendBuildConnection(_ context.Context, r domain.BuildConnectionRecord) (domain.BuildConnectionRecord, error) {
	if m.appendErr != nil {
		return domain.BuildConnectionRecord{}, m.appendErr
	}
	r.Revision = len(m.recs[r.ProductID]) + 1
	m.recs[r.ProductID] = append([]domain.BuildConnectionRecord{r}, m.recs[r.ProductID]...)
	return r, nil
}

func (m *memConnections) BuildConnectionHistory(_ context.Context, productID string) ([]domain.BuildConnectionRecord, error) {
	return m.recs[productID], m.histErr
}

func (m *memConnections) CurrentBuildConnections(context.Context) ([]domain.BuildConnectionRecord, error) {
	var out []domain.BuildConnectionRecord
	for _, h := range m.recs {
		if !h[0].Removed {
			out = append(out, h[0])
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ProductID < out[j].ProductID })
	return out, m.histErr
}

const connJSON = `{"server_url":"https://ci.example/","jobs":{"team/build":{"parameters":{"BRANCH":{"rule":"branch","required":true}}}}}`

// D47: a Product has one connection; every change is a revision with its actor; a removal is a
// record, and the Product then drops out of what a connector reads.
func TestBuildConnection_SetListRemove(t *testing.T) {
	ctx := context.Background()
	_, svc, prod, _, _ := estateFixture(t)
	svc.WithBuildConnections(&memConnections{recs: map[string][]domain.BuildConnectionRecord{}}, reqClock)

	if all, err := svc.BuildConnections(ctx); err != nil || len(all) != 0 {
		t.Fatalf("nothing stored: %+v %v", all, err)
	}
	r1, err := svc.SetBuildConnection(ctx, prod, []byte(connJSON), "alice", "gui-key")
	if err != nil || r1.Revision != 1 || r1.Actor != "alice" || r1.Via != "gui-key" || !r1.At.Equal(reqClock()) {
		t.Fatalf("set: %+v %v", r1, err)
	}
	all, err := svc.BuildConnections(ctx)
	if err != nil || len(all) != 1 || all[0].ProductID != prod {
		t.Fatalf("listed: %+v %v", all, err)
	}
	gone, err := svc.RemoveBuildConnection(ctx, prod, "bob", "")
	if err != nil || !gone.Removed || gone.Revision != 2 {
		t.Fatalf("removal: %+v %v", gone, err)
	}
	if all, _ := svc.BuildConnections(ctx); len(all) != 0 {
		t.Errorf("a removed connection is still listed: %+v", all)
	}
	if _, err := svc.RemoveBuildConnection(ctx, prod, "bob", ""); !errors.Is(err, app.ErrNoBuildConnection) {
		t.Errorf("second removal: %v", err)
	}
	hist, err := svc.BuildConnectionHistory(ctx, prod)
	if err != nil || len(hist) != 2 || !hist[0].Removed {
		t.Errorf("history: %+v %v", hist, err)
	}
}

func TestBuildConnection_Refusals(t *testing.T) {
	ctx := context.Background()
	_, svc, prod, _, _ := estateFixture(t)
	ok := []byte(connJSON)

	if _, err := svc.SetBuildConnection(ctx, prod, ok, "a", ""); !errors.Is(err, app.ErrBuildConnectionsUnavailable) {
		t.Errorf("unwired set: %v", err)
	}
	if _, err := svc.RemoveBuildConnection(ctx, prod, "a", ""); !errors.Is(err, app.ErrBuildConnectionsUnavailable) {
		t.Errorf("unwired remove: %v", err)
	}
	if _, err := svc.BuildConnectionHistory(ctx, prod); !errors.Is(err, app.ErrBuildConnectionsUnavailable) {
		t.Errorf("unwired history: %v", err)
	}
	if _, err := svc.BuildConnections(ctx); !errors.Is(err, app.ErrBuildConnectionsUnavailable) {
		t.Errorf("unwired list: %v", err)
	}

	store := &memConnections{recs: map[string][]domain.BuildConnectionRecord{}}
	svc.WithBuildConnections(store, reqClock)
	if _, err := svc.SetBuildConnection(ctx, prod, []byte(`{"server_url":"http://ci.example","jobs":{}}`), "a", ""); !errors.Is(err, domain.ErrInvalidBuildConnection) {
		t.Errorf("bad value: %v", err)
	}
	if _, err := svc.RemoveBuildConnection(ctx, prod, " ", ""); !errors.Is(err, domain.ErrInvalidBuildConnection) {
		t.Errorf("removal without actor: %v", err)
	}
	if _, err := svc.SetBuildConnection(ctx, "missing", ok, "a", ""); !errors.Is(err, app.ErrUnknownProduct) {
		t.Errorf("unknown product set: %v", err)
	}
	if _, err := svc.RemoveBuildConnection(ctx, "missing", "a", ""); !errors.Is(err, app.ErrUnknownProduct) {
		t.Errorf("unknown product remove: %v", err)
	}
	if _, err := svc.BuildConnectionHistory(ctx, "missing"); !errors.Is(err, app.ErrUnknownProduct) {
		t.Errorf("unknown product history: %v", err)
	}
	boom := errors.New("boom")
	store.histErr = boom
	if _, err := svc.RemoveBuildConnection(ctx, prod, "a", ""); !errors.Is(err, boom) {
		t.Errorf("store fault on remove: %v", err)
	}
}
