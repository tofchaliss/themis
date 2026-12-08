package app_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/themis-project/themis/internal/knowledge/app"
)

type refSource struct {
	refs app.PSIRTReferences
	err  error
}

func (r refSource) PSIRTReferences(context.Context) (app.PSIRTReferences, error) {
	return r.refs, r.err
}

type pruneStore struct {
	cutoff time.Time
	keep   app.PSIRTReferences
	calls  int
	err    error
}

func (p *pruneStore) PruneIndex(_ context.Context, cutoff time.Time, keep app.PSIRTReferences) (app.PruneReport, error) {
	p.calls++
	p.cutoff, p.keep = cutoff, keep
	return app.PruneReport{Records: 2, Statements: 3, Lines: 1}, p.err
}

type retainClock struct{ t time.Time }

func (c retainClock) Now() time.Time { return c.t }

func TestPSIRTRetain_PrunesBeforeThirteenMonthsAndKeepsTheReferences(t *testing.T) {
	now := time.Date(2028, 3, 15, 10, 0, 0, 0, time.UTC)
	st := &pruneStore{}
	refs := app.PSIRTReferences{CVEs: []string{"CVE-2026-0001"}, Advisories: []app.AdvisoryRef{{Source: "redhat", ID: "ADV-1"}}}
	svc := app.NewPSIRTRetainService(refSource{refs: refs}, st, retainClock{now}, 0)
	rep, err := svc.RunOnce(context.Background())
	want := time.Date(2027, 2, 15, 10, 0, 0, 0, time.UTC)
	if err != nil || st.calls != 1 || !st.cutoff.Equal(want) || !rep.Cutoff.Equal(want) || rep.Records != 2 || len(st.keep.CVEs) != 1 || st.keep.Advisories[0].ID != "ADV-1" {
		t.Fatalf("rep = %+v, store = %+v, err %v", rep, st, err)
	}
	// A shorter setting moves the cutoff.
	_, _ = app.NewPSIRTRetainService(refSource{}, st, retainClock{now}, 1).RunOnce(context.Background())
	if !st.cutoff.Equal(time.Date(2028, 2, 15, 10, 0, 0, 0, time.UTC)) {
		t.Errorf("cutoff for 1 month = %v", st.cutoff)
	}
}

func TestPSIRTRetain_NothingIsPrunedWithoutTheReferences(t *testing.T) {
	st := &pruneStore{}
	if _, err := app.NewPSIRTRetainService(refSource{err: errors.New("governance down")}, st, retainClock{time.Now()}, 13).RunOnce(context.Background()); err == nil || st.calls != 0 {
		t.Fatalf("unread references: err %v, prune calls %d", err, st.calls)
	}
	if _, err := app.NewPSIRTRetainService(nil, st, retainClock{time.Now()}, 13).RunOnce(context.Background()); !errors.Is(err, app.ErrNoReferenceSource) || st.calls != 0 {
		t.Fatalf("no source: err %v, prune calls %d", err, st.calls)
	}
	st.err = errors.New("db down")
	if _, err := app.NewPSIRTRetainService(refSource{}, st, retainClock{time.Now()}, 13).RunOnce(context.Background()); err == nil {
		t.Fatal("a store failure must be returned")
	}
}
