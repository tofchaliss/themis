package app_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/themis-project/themis/internal/knowledge/app"
	"github.com/themis-project/themis/internal/knowledge/domain"
)

// byDoc serves one inventory per evidence id; a missing id fails like an unreadable Evidence.
type byDoc map[string][]string

func (b byDoc) GetInventory(_ context.Context, id string) (app.Inventory, error) {
	purls, ok := b[id]
	if !ok {
		return app.Inventory{}, errors.New("evidence unreachable")
	}
	inv := app.Inventory{}
	for _, p := range purls {
		inv.Components = append(inv.Components, app.InventoryComponent{PURL: p})
	}
	return inv, nil
}

type liveDocs struct {
	docs []app.LiveDocument
	err  error
}

func (l liveDocs) LiveDocuments(context.Context, string) ([]app.LiveDocument, error) {
	return l.docs, l.err
}

type withdrawStore struct {
	active     []app.ActiveOccurrence
	activeErr  error
	repointErr error
	retireErr  error
	done       bool
	repointed  [4]string
	retired    []app.ActiveOccurrence
	events     []domain.ComponentRetired
}

func (w *withdrawStore) ActiveOccurrences(context.Context, string) ([]app.ActiveOccurrence, error) {
	return w.active, w.activeErr
}

func (w *withdrawStore) RepointRelease(_ context.Context, rel, withdrawn, replacement string, _ time.Time) error {
	w.repointed = [4]string{rel, withdrawn, replacement, "called"}
	return w.repointErr
}

func (w *withdrawStore) RetireWithdrawn(_ context.Context, _ string, o app.ActiveOccurrence, _ time.Time, event any) (bool, error) {
	if w.retireErr != nil {
		return false, w.retireErr
	}
	w.retired = append(w.retired, o)
	w.events = append(w.events, event.(domain.ComponentRetired))
	return w.done, nil
}

const (
	oldBrotli = "pkg:rpm/redhat/brotli@1.0.6-4.el8_10"
	newBrotli = "pkg:rpm/redhat/brotli@1.0.6-5.el8_10"
	nss       = "pkg:rpm/redhat/nss-sysinit@3.90.0-6.el8_9"
	scanned   = "pkg:rpm/redhat/krb5-libs@1.18.2-34.el8_10"
	elsewhere = "pkg:rpm/redhat/kernel@4.18.0-553.el8_10"
)

// The measured case: one wrong SBOM replaced by the right one. Only what the withdrawn SBOM alone
// named closes; a component the right SBOM still lists stays, a component the withdrawn SBOM did
// not list is not this withdrawal's business, and a scanner's own occurrence stays.
func TestWithdrawalClosesOnlyWhatTheWithdrawnSBOMAloneNamed(t *testing.T) {
	repo := newRepo()
	card := retireCard(t, repo, "CVE-2026-111497")
	t0 := time.Unix(1_700_000_000, 0)
	inv := byDoc{
		"ev-wrong": {oldBrotli, nss, scanned},
		"ev-old":   {oldBrotli},
		"ev-right": {newBrotli, nss},
	}
	docs := liveDocs{docs: []app.LiveDocument{
		{ID: "ev-old", Kind: "sbom", FiledAt: t0},
		{ID: "ev-scan", Kind: "scanner-report", FiledAt: t0.Add(3 * time.Hour)},
		{ID: "ev-right", Kind: "sbom", FiledAt: t0.Add(2 * time.Hour)},
		{ID: "ev-wrong", Kind: "sbom", FiledAt: t0.Add(time.Hour)},
	}}
	st := &withdrawStore{done: true, active: []app.ActiveOccurrence{
		{FaultlineID: card.ID(), PURL: oldBrotli, DetectionOrigin: "discovery"},
		{FaultlineID: card.ID(), PURL: nss, DetectionOrigin: "discovery"},
		{FaultlineID: card.ID(), PURL: scanned, DetectionOrigin: "scanner/nessus"},
		{FaultlineID: card.ID(), PURL: elsewhere, DetectionOrigin: "discovery"},
		{FaultlineID: card.ID(), PURL: newBrotli, DetectionOrigin: "discovery"},
	}}
	inv["ev-old"] = []string{}
	svc := app.NewWithdrawalService(inv, docs, st, repo, fixedClock{})
	plan, err := svc.PlanWithdrawal(context.Background(), app.EvidenceWithdrawn{EvidenceID: "ev-wrong", ReleaseID: "rel-1", Kind: "sbom"})
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if plan.Replacement != "ev-right" {
		t.Errorf("replacement = %q, want the newest SBOM still in force", plan.Replacement)
	}
	n, err := svc.ApplyWithdrawal(context.Background(), plan)
	if err != nil || n != 1 {
		t.Fatalf("apply = %d, %v; want 1 retired", n, err)
	}
	if len(st.retired) != 1 || st.retired[0].PURL != oldBrotli {
		t.Fatalf("retired = %+v, want only the old brotli", st.retired)
	}
	ev := st.events[0]
	if ev.Reason != domain.RetiredEvidenceWithdrawn || ev.CVE != "CVE-2026-111497" || ev.ReleaseID != "rel-1" || ev.PURL != oldBrotli {
		t.Errorf("event = %+v", ev)
	}
	if st.repointed != [4]string{"rel-1", "ev-wrong", "ev-right", "called"} {
		t.Errorf("repoint = %v", st.repointed)
	}
}

// The only SBOM withdrawn: the release is judged from nothing, and every occurrence it named
// closes. A re-delivery retires nothing more and is not an error.
func TestWithdrawalOfTheOnlySBOM(t *testing.T) {
	repo := newRepo()
	card := retireCard(t, repo, "CVE-2026-111497")
	st := &withdrawStore{done: false, active: []app.ActiveOccurrence{{FaultlineID: card.ID(), PURL: oldBrotli, DetectionOrigin: "discovery"}}}
	svc := app.NewWithdrawalService(byDoc{"ev-wrong": {oldBrotli}}, liveDocs{}, st, repo, fixedClock{})
	plan, err := svc.PlanWithdrawal(context.Background(), app.EvidenceWithdrawn{EvidenceID: "ev-wrong", ReleaseID: "rel-1", Kind: "sbom"})
	if err != nil {
		t.Fatal(err)
	}
	if n, err := svc.ApplyWithdrawal(context.Background(), plan); err != nil || n != 0 {
		t.Fatalf("re-delivered apply = %d, %v; want 0, nil", n, err)
	}
	if plan.Replacement != "" || st.repointed[2] != "" || st.repointed[3] != "called" {
		t.Errorf("repoint = %v, want the release judged from no SBOM", st.repointed)
	}
}

// Another kind plans and applies nothing: Evidence refuses to withdraw it anyway.
func TestWithdrawalIgnoresAnotherKind(t *testing.T) {
	st := &withdrawStore{}
	svc := app.NewWithdrawalService(byDoc{}, liveDocs{}, st, newRepo(), fixedClock{})
	plan, err := svc.PlanWithdrawal(context.Background(), app.EvidenceWithdrawn{EvidenceID: "ev-v", ReleaseID: "rel-1", Kind: "vex"})
	if err != nil {
		t.Fatal(err)
	}
	if n, err := svc.ApplyWithdrawal(context.Background(), plan); err != nil || n != 0 || st.repointed[3] != "" {
		t.Errorf("apply = %d, %v, repoint %v; want nothing at all", n, err, st.repointed)
	}
}

func TestWithdrawalFailures(t *testing.T) {
	boom := errors.New("boom")
	repo := newRepo()
	card := retireCard(t, repo, "CVE-2026-111497")
	active := []app.ActiveOccurrence{{FaultlineID: card.ID(), PURL: oldBrotli}}
	unknownCard := []app.ActiveOccurrence{{FaultlineID: "fl-missing", PURL: oldBrotli}}
	ev := app.EvidenceWithdrawn{EvidenceID: "ev-wrong", ReleaseID: "rel-1", Kind: "sbom"}
	good := byDoc{"ev-wrong": {oldBrotli}}
	plans := []struct {
		name string
		inv  byDoc
		docs liveDocs
		st   *withdrawStore
	}{
		{"withdrawn inventory unreadable", byDoc{}, liveDocs{}, &withdrawStore{active: active}},
		{"documents unreadable", good, liveDocs{err: boom}, &withdrawStore{active: active}},
		{"a live inventory unreadable", good, liveDocs{docs: []app.LiveDocument{{ID: "ev-x", Kind: "sbom"}}}, &withdrawStore{active: active}},
		{"occurrences unreadable", good, liveDocs{}, &withdrawStore{activeErr: boom}},
		{"card unreadable", good, liveDocs{}, &withdrawStore{active: unknownCard}},
	}
	for _, c := range plans {
		t.Run(c.name, func(t *testing.T) {
			svc := app.NewWithdrawalService(c.inv, c.docs, c.st, repo, fixedClock{})
			if _, err := svc.PlanWithdrawal(context.Background(), ev); err == nil {
				t.Error("plan succeeded, want the read failure surfaced")
			}
		})
	}
	applies := []struct {
		name string
		st   *withdrawStore
	}{
		{"repoint fails", &withdrawStore{active: active, repointErr: boom}},
		{"retire fails", &withdrawStore{active: active, retireErr: boom}},
	}
	for _, c := range applies {
		t.Run(c.name, func(t *testing.T) {
			svc := app.NewWithdrawalService(good, liveDocs{}, c.st, repo, fixedClock{})
			plan, err := svc.PlanWithdrawal(context.Background(), ev)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := svc.ApplyWithdrawal(context.Background(), plan); !errors.Is(err, boom) {
				t.Errorf("apply err = %v, want boom", err)
			}
		})
	}
}

// The coordinator: unwired, a withdrawal is a no-op; wired, both phases run.
func TestCoordinatorWithdrawal(t *testing.T) {
	ev := app.EvidenceWithdrawn{EvidenceID: "ev-wrong", ReleaseID: "rel-1", Kind: "sbom"}
	if err := app.NewCoordinator(nil, nil).OnEvidenceWithdrawn(context.Background(), ev); err != nil {
		t.Fatalf("unwired: %v", err)
	}
	repo := newRepo()
	card := retireCard(t, repo, "CVE-2026-111497")
	st := &withdrawStore{done: true, active: []app.ActiveOccurrence{{FaultlineID: card.ID(), PURL: oldBrotli}}}
	c := app.NewCoordinator(nil, nil).WithWithdrawals(app.NewWithdrawalService(byDoc{"ev-wrong": {oldBrotli}}, liveDocs{}, st, repo, fixedClock{}))
	if err := c.OnEvidenceWithdrawn(context.Background(), ev); err != nil || len(st.retired) != 1 {
		t.Fatalf("wired: err=%v retired=%v", err, st.retired)
	}
	failing := app.NewCoordinator(nil, nil).WithWithdrawals(app.NewWithdrawalService(byDoc{}, liveDocs{}, st, repo, fixedClock{}))
	if err := failing.OnEvidenceWithdrawn(context.Background(), ev); err == nil {
		t.Error("a failed read phase must surface")
	}
}
