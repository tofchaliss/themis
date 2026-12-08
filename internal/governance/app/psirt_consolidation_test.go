package app_test

import (
	"context"
	"errors"
	"testing"

	"github.com/themis-project/themis/internal/governance/app"
	"github.com/themis-project/themis/internal/governance/domain"
)

// memConsolidations is the consolidation store in memory, over the case store.
type memConsolidations struct {
	cases *memCases
	list  []app.Consolidation
	fail  map[string]error
}

func (m *memConsolidations) SaveConsolidation(ctx context.Context, survivor, dup domain.Case, k app.Consolidation) (domain.Case, error) {
	if err := m.fail["save"]; err != nil {
		return domain.Case{}, err
	}
	saved, err := m.cases.SaveCase(ctx, survivor)
	if err != nil {
		return domain.Case{}, err
	}
	if _, err := m.cases.SaveCase(ctx, dup); err != nil {
		return domain.Case{}, err
	}
	k.ID = int64(len(m.list) + 1)
	m.list = append(m.list, k)
	return saved, nil
}

func (m *memConsolidations) UndoConsolidation(ctx context.Context, survivor, dup domain.Case, k app.Consolidation) error {
	if err := m.fail["undo"]; err != nil {
		return err
	}
	m.list[k.ID-1] = k
	if _, err := m.cases.SaveCase(ctx, survivor); err != nil {
		return err
	}
	_, err := m.cases.SaveCase(ctx, dup)
	return err
}

func (m *memConsolidations) Consolidations(_ context.Context, cases []domain.CaseID) ([]app.Consolidation, error) {
	if err := m.fail["list"]; err != nil {
		return nil, err
	}
	var out []app.Consolidation
	for _, k := range m.list {
		for _, id := range cases {
			if k.UndoneAt.IsZero() && (k.Survivor == id || k.Duplicate == id) {
				out = append(out, k)
				break
			}
		}
	}
	return out, nil
}

// consolidationWorld is two issues, each with an open case, the second merged into the first.
type consolidationWorld struct {
	*caseWorld
	issues *memIssues
	k      *memConsolidations
	split  *app.IssueService
	s, d   domain.Case
}

func newConsolidationWorld(t *testing.T) *consolidationWorld {
	t.Helper()
	ctx := context.Background()
	w := &consolidationWorld{caseWorld: newCaseWorld(t), issues: newMemIssues()}
	w.k = &memConsolidations{cases: w.store, fail: map[string]error{}}
	w.svc.WithIssues(w.issues).WithConsolidations(w.k)
	w.split = app.NewIssueService(w.issues, fixedClock{}).WithConsolidationUndo(w.svc)
	var err error
	if w.s, _, err = w.svc.Open(ctx, app.OpenCaseInput{CVE: "CVE-2026-0001", Owner: "alice", Actor: "key:k1"}); err != nil {
		t.Fatal(err)
	}
	if w.d, _, err = w.svc.Open(ctx, app.OpenCaseInput{CVE: "CVE-2026-0002", Owner: "bob", Actor: "key:k1"}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []domain.Case{w.s, w.d} {
		w.issues.cases[c.IssueID] = []app.CaseSummary{{ID: c.ID, IssueID: c.IssueID, Issue: c.Issue, State: c.State}}
	}
	if _, err := w.split.Merge(ctx, w.s.IssueID, w.d.IssueID, "same flaw", "key:k1"); err != nil {
		t.Fatal(err)
	}
	return w
}

func TestCaseService_DuplicateCases(t *testing.T) {
	w := newConsolidationWorld(t)
	ctx := context.Background()
	got, err := w.svc.DuplicateCases(ctx, w.s)
	if err != nil || len(got) != 1 || got[0].ID != w.d.ID {
		t.Fatalf("duplicates of the survivor = %+v, %v", got, err)
	}
	if got, _ := w.svc.DuplicateCases(ctx, w.d); len(got) != 1 || got[0].ID != w.s.ID {
		t.Fatalf("duplicates of the absorbed = %+v", got)
	}
	closed := w.s
	closed.State = domain.CaseClosed
	if got, err := w.svc.DuplicateCases(ctx, closed); got != nil || err != nil {
		t.Fatalf("closed = %+v, %v", got, err)
	}
	for _, op := range []string{"survivor", "family", "cases"} {
		w.issues.fail[op] = errCaseDB
		if _, err := w.svc.DuplicateCases(ctx, w.d); !errors.Is(err, errCaseDB) {
			t.Errorf("%s down: %v", op, err)
		}
		delete(w.issues.fail, op)
	}
	w.issues.survivorLoop = true
	if _, err := w.svc.DuplicateCases(ctx, domain.Case{ID: "x", IssueID: "a"}); err == nil {
		t.Error("a loop of merges is not walked forever")
	}
}

func TestCaseService_Consolidate(t *testing.T) {
	w := newConsolidationWorld(t)
	ctx := context.Background()
	// The case that stays is the case of the issue that absorbed the other.
	if _, err := w.svc.Consolidate(ctx, w.d.ID, w.s.ID, "same flaw", "key:k1"); !errors.Is(err, app.ErrNotDuplicates) {
		t.Fatalf("wrong way round: %v", err)
	}
	if _, err := w.svc.Consolidate(ctx, w.s.ID, w.s.ID, "same flaw", "key:k1"); !errors.Is(err, app.ErrNotDuplicates) {
		t.Fatalf("itself: %v", err)
	}
	if _, err := w.svc.Consolidate(ctx, w.s.ID, w.d.ID, " ", "key:k1"); !errors.Is(err, domain.ErrCaseInvalid) {
		t.Fatalf("no reason: %v", err)
	}
	got, err := w.svc.Consolidate(ctx, w.s.ID, w.d.ID, "same flaw", "key:k1")
	if err != nil {
		t.Fatal(err)
	}
	dup := w.store.byID[w.d.ID]
	if got.History[len(got.History)-1].Kind != domain.CaseEventConsolidated || dup.State != domain.CaseClosed ||
		dup.Closure.DuplicateOf != w.s.ID || len(w.k.list) != 1 || w.k.list[0].DuplicateIssue != w.d.IssueID {
		t.Fatalf("survivor %v, duplicate %+v, rows %+v", got.History, dup.Closure, w.k.list)
	}
	// The duplicate cannot be reopened by hand while the consolidation stands.
	if _, _, err := w.svc.Reopen(ctx, w.d.ID, "x", "key:k1"); !errors.Is(err, app.ErrConsolidated) {
		t.Fatalf("reopen of the duplicate: %v", err)
	}
	w.k.fail["list"] = errCaseDB
	if _, _, err := w.svc.Reopen(ctx, w.d.ID, "x", "key:k1"); !errors.Is(err, errCaseDB) {
		t.Fatalf("reopen, store down: %v", err)
	}
}

func TestCaseService_ConsolidateFailures(t *testing.T) {
	ctx := context.Background()
	bare := newCaseWorld(t)
	if _, err := bare.svc.Consolidate(ctx, "a", "b", "r", "key:k1"); !errors.Is(err, app.ErrConsolidationsUnavailable) {
		t.Fatalf("not wired: %v", err)
	}
	w := newConsolidationWorld(t)
	if _, err := w.svc.Consolidate(ctx, "nope", w.d.ID, "r", "key:k1"); !errors.Is(err, app.ErrCaseNotFound) {
		t.Errorf("no survivor: %v", err)
	}
	if _, err := w.svc.Consolidate(ctx, w.s.ID, "nope", "r", "key:k1"); !errors.Is(err, app.ErrCaseNotFound) {
		t.Errorf("no duplicate: %v", err)
	}
	w.issues.fail["family"] = errCaseDB
	if _, err := w.svc.Consolidate(ctx, w.s.ID, w.d.ID, "r", "key:k1"); !errors.Is(err, errCaseDB) {
		t.Errorf("family down: %v", err)
	}
	delete(w.issues.fail, "family")
	w.k.fail["save"] = errCaseDB
	if _, err := w.svc.Consolidate(ctx, w.s.ID, w.d.ID, "r", "key:k1"); !errors.Is(err, errCaseDB) {
		t.Errorf("save down: %v", err)
	}
	// A case written before issues has none: nothing to consolidate.
	old := w.store.byID[w.d.ID]
	old.IssueID = ""
	w.store.byID[w.d.ID] = old
	if _, err := w.svc.Consolidate(ctx, w.s.ID, w.d.ID, "r", "key:k1"); !errors.Is(err, app.ErrNotDuplicates) {
		t.Errorf("no issue: %v", err)
	}
}

// A split of the merge behind a consolidation undoes it: the links end, the duplicate reopens.
func TestIssueService_SplitUndoesConsolidation(t *testing.T) {
	w := newConsolidationWorld(t)
	ctx := context.Background()
	if _, err := w.svc.Consolidate(ctx, w.s.ID, w.d.ID, "same flaw", "key:k1"); err != nil {
		t.Fatal(err)
	}
	if _, err := w.split.SplitMerge(ctx, 1, "two flaws after all", "key:k2"); err != nil {
		t.Fatal(err)
	}
	s, d := w.store.byID[w.s.ID], w.store.byID[w.d.ID]
	if d.State != domain.CaseInvestigation || s.History[len(s.History)-1].Kind != domain.CaseEventConsolidationUndone ||
		w.k.list[0].UndoneBy != "key:k2" || w.k.list[0].UndoneReason != "two flaws after all" {
		t.Fatalf("survivor %v, duplicate %s, row %+v", s.History, d.State, w.k.list[0])
	}
	// Reopening by hand now works again (it is open already, so it says so).
	if _, _, err := w.svc.Reopen(ctx, w.d.ID, "x", "key:k1"); !errors.Is(err, domain.ErrCaseOpen) {
		t.Fatalf("reopen after undo: %v", err)
	}
}

func TestIssueService_SplitUndoFailures(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name  string
		setup func(w *consolidationWorld)
	}{
		{"family", func(w *consolidationWorld) { w.issues.fail["family"] = errCaseDB }},
		{"cases", func(w *consolidationWorld) { w.issues.fail["cases"] = errCaseDB }},
		{"list", func(w *consolidationWorld) { w.k.fail["list"] = errCaseDB }},
		{"undo", func(w *consolidationWorld) { w.k.fail["undo"] = errCaseDB }},
		{"get survivor", func(w *consolidationWorld) { w.store.getErr, w.store.getErrFor = errCaseDB, w.s.ID }},
		{"get duplicate", func(w *consolidationWorld) { w.store.getErr, w.store.getErrFor = errCaseDB, w.d.ID }},
	} {
		w := newConsolidationWorld(t)
		if _, err := w.svc.Consolidate(ctx, w.s.ID, w.d.ID, "same flaw", "key:k1"); err != nil {
			t.Fatal(err)
		}
		tc.setup(w)
		if _, err := w.split.SplitMerge(ctx, 1, "r", "key:k2"); !errors.Is(err, errCaseDB) {
			t.Errorf("%s: %v", tc.name, err)
		}
		if !w.issues.merges[0].InForce() {
			t.Errorf("%s: the merge was split although its consolidations were not undone", tc.name)
		}
	}
}

func TestCaseService_UndoConsolidationsSkips(t *testing.T) {
	ctx := context.Background()
	// Not wired: nothing to undo.
	if err := newCaseWorld(t).svc.UndoConsolidations(ctx, []domain.IssueID{"a"}, "r", "key:k1"); err != nil {
		t.Fatal(err)
	}
	w := newConsolidationWorld(t)
	// No case in the family: nothing to undo.
	if err := w.svc.UndoConsolidations(ctx, []domain.IssueID{"none"}, "r", "key:k1"); err != nil {
		t.Fatal(err)
	}
	if _, err := w.svc.Consolidate(ctx, w.s.ID, w.d.ID, "same flaw", "key:k1"); err != nil {
		t.Fatal(err)
	}
	// Both sides in the family split away: the consolidation stands.
	if err := w.svc.UndoConsolidations(ctx, []domain.IssueID{w.s.IssueID, w.d.IssueID}, "r", "key:k1"); err != nil {
		t.Fatal(err)
	}
	if !w.k.list[0].UndoneAt.IsZero() {
		t.Fatal("a consolidation both of whose issues stay together was undone")
	}
	// The duplicate was reopened some other way already: it is not reopened twice.
	d := w.store.byID[w.d.ID]
	d.State = domain.CaseInvestigation
	w.store.byID[w.d.ID] = d
	if err := w.svc.UndoConsolidations(ctx, []domain.IssueID{w.d.IssueID}, "r", "key:k1"); err != nil {
		t.Fatal(err)
	}
	if w.k.list[0].UndoneAt.IsZero() {
		t.Fatal("not undone")
	}
}
