package http_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	govhttp "github.com/themis-project/themis/internal/governance/adapters/http"
	"github.com/themis-project/themis/internal/governance/app"
	"github.com/themis-project/themis/internal/governance/domain"
	"github.com/themis-project/themis/internal/platform/auth"
)

// memConsolidationStore is the consolidation store in memory, over the fixture's case store.
type memConsolidationStore struct {
	cases *memCaseStore
	list  []app.Consolidation
	err   error
}

func (m *memConsolidationStore) SaveConsolidation(ctx context.Context, survivor, dup domain.Case, k app.Consolidation) (domain.Case, error) {
	if m.err != nil {
		return domain.Case{}, m.err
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

func (m *memConsolidationStore) UndoConsolidation(ctx context.Context, survivor, dup domain.Case, k app.Consolidation) error {
	m.list[k.ID-1] = k
	if _, err := m.cases.SaveCase(ctx, survivor); err != nil {
		return err
	}
	_, err := m.cases.SaveCase(ctx, dup)
	return err
}

func (m *memConsolidationStore) Consolidations(_ context.Context, cases []domain.CaseID) ([]app.Consolidation, error) {
	var out []app.Consolidation
	for _, k := range m.list {
		for _, id := range cases {
			if k.UndoneAt.IsZero() && (k.Survivor == id || k.Duplicate == id) {
				out = append(out, k)
				break
			}
		}
	}
	return out, m.err
}

type consolidationFixture struct {
	*issueFixture
	k *memConsolidationStore
}

// serve wires the cases, the issues and, when consolidations is true, consolidation.
func (f *consolidationFixture) serve(t *testing.T, scopes []string, wired, consolidations bool) *httptest.Server {
	t.Helper()
	repo := newRepo()
	h := govhttp.NewHandler(app.NewFindingService(repo, &seqIDs{}, fixedClock{}), app.NewReadService(repo, fakeProjection{}, nil, 0))
	if wired {
		estate := caseEstate{"rel-a": {ID: "p1", Name: "first"}, "rel-b": {ID: "p2", Name: "second"}}
		cases := app.NewCaseService(f.store, f.findings, &seqIDs{}, fixedClock{}).WithEstate(estate).WithIssues(f.issues)
		issues := app.NewIssueService(f.issues, fixedClock{})
		if consolidations {
			cases = cases.WithConsolidations(f.k)
			issues = issues.WithConsolidationUndo(cases)
		}
		h = h.WithCases(cases).WithIssues(issues)
	}
	router := h.Router()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if scopes != nil {
			r = r.WithContext(auth.WithPrincipal(r.Context(), auth.Principal{KeyID: "k-1", Name: "ci-key", Scopes: scopes}))
		}
		router.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func newConsolidationFixture() *consolidationFixture {
	fx := newIssueFixture()
	return &consolidationFixture{issueFixture: fx, k: &memConsolidationStore{cases: fx.store}}
}

// pair opens two cases on two CVEs and merges the second issue into the first.
func (f *consolidationFixture) pair(t *testing.T, url string) (string, string) {
	t.Helper()
	_, b := call(t, http.MethodPost, url+"/psirt/cases", map[string]any{"cve": httpCaseCVE})
	first := decodeInto[caseResult](t, b).Case.ID
	_, b = call(t, http.MethodPost, url+"/psirt/cases", map[string]any{"cve": "CVE-2026-0003", "note": "a second report of it"})
	second := decodeInto[caseResult](t, b).Case.ID
	if s, b := call(t, http.MethodPost, url+"/psirt/issues/"+first+"/merges", map[string]any{"absorb": second, "reason": "same flaw"}); s != http.StatusOK {
		t.Fatalf("merge = %d %s", s, b)
	}
	return first, second
}

// EDR-PSIRT-02 D14 over the API: both cases say so, a person consolidates, the duplicate cannot
// be reopened by hand, and a split of the merge undoes it.
func TestPSIRTCases_Consolidate(t *testing.T) {
	fx := newConsolidationFixture()
	srv := fx.serve(t, []string{auth.ScopeAdmin}, true, true)
	first, second := fx.pair(t, srv.URL)

	s, b := call(t, http.MethodGet, srv.URL+"/psirt/cases/"+first, nil)
	if s != http.StatusOK || !strings.Contains(string(b), `"open_duplicates":[{"id":"`+second+`"`) {
		t.Fatalf("read = %d %s", s, b)
	}
	if s, b := call(t, http.MethodPost, srv.URL+"/psirt/cases/"+second+"/consolidate", map[string]any{"duplicate_case": first, "reason": "r"}); s != http.StatusConflict {
		t.Fatalf("wrong way round = %d %s", s, b)
	}
	if s, b := call(t, http.MethodPost, srv.URL+"/psirt/cases/"+first+"/consolidate", map[string]any{"duplicate_case": "nope", "reason": "r"}); s != http.StatusNotFound {
		t.Fatalf("unknown duplicate = %d %s", s, b)
	}
	if s, b := call(t, http.MethodPost, srv.URL+"/psirt/cases/"+first+"/consolidate", map[string]any{"duplicate_case": second, "reason": " "}); s != http.StatusBadRequest {
		t.Fatalf("no reason = %d %s", s, b)
	}
	s, b = call(t, http.MethodPost, srv.URL+"/psirt/cases/"+first+"/consolidate", map[string]any{"duplicate_case": second, "reason": "same flaw"})
	if s != http.StatusOK || !strings.Contains(string(b), `"kind":"consolidated"`) {
		t.Fatalf("consolidate = %d %s", s, b)
	}
	s, b = call(t, http.MethodGet, srv.URL+"/psirt/cases/"+second, nil)
	if s != http.StatusOK || !strings.Contains(string(b), `"duplicate_of":"`+first+`"`) || strings.Contains(string(b), "open_duplicates") {
		t.Fatalf("duplicate = %d %s", s, b)
	}
	if s, b := call(t, http.MethodPost, srv.URL+"/psirt/cases/"+second+"/reopen", map[string]any{"reason": "x"}); s != http.StatusConflict {
		t.Fatalf("reopen of the duplicate = %d %s", s, b)
	}
	if s, b := call(t, http.MethodPost, srv.URL+"/psirt/issue-merges/1/split", map[string]any{"reason": "two flaws"}); s != http.StatusOK {
		t.Fatalf("split = %d %s", s, b)
	}
	s, b = call(t, http.MethodGet, srv.URL+"/psirt/cases/"+second, nil)
	if s != http.StatusOK || !strings.Contains(string(b), `"state":"investigation"`) {
		t.Fatalf("after split = %d %s", s, b)
	}
}

func TestPSIRTCases_ConsolidateGates(t *testing.T) {
	fx := newConsolidationFixture()
	admin := fx.serve(t, []string{auth.ScopeAdmin}, true, true)
	first, second := fx.pair(t, admin.URL)
	url := "/psirt/cases/" + first + "/consolidate"
	body := map[string]any{"duplicate_case": second, "reason": "r"}
	if s, _ := call(t, http.MethodPost, fx.serve(t, []string{auth.ScopeRead}, true, true).URL+url, body); s != http.StatusForbidden {
		t.Errorf("read key = %d", s)
	}
	if s, _ := call(t, http.MethodPost, fx.serve(t, nil, true, true).URL+url, body); s != http.StatusBadRequest {
		t.Errorf("no actor = %d", s)
	}
	if s, _ := call(t, http.MethodPost, fx.serve(t, []string{auth.ScopeAdmin}, false, false).URL+url, body); s != http.StatusServiceUnavailable {
		t.Errorf("not wired = %d", s)
	}
	if s, _ := call(t, http.MethodPost, fx.serve(t, []string{auth.ScopeAdmin}, true, false).URL+url, body); s != http.StatusServiceUnavailable {
		t.Errorf("consolidation not wired = %d", s)
	}
	if s, _ := call(t, http.MethodPost, admin.URL+url, "{"); s != http.StatusBadRequest {
		t.Errorf("bad body = %d", s)
	}
	// The duplicates cannot be read: the case is still shown, without them.
	fx.issues.err = errors.New("db down")
	if s, b := call(t, http.MethodGet, admin.URL+"/psirt/cases/"+first, nil); s != http.StatusOK || strings.Contains(string(b), "open_duplicates") {
		t.Errorf("read with issues down = %d %s", s, b)
	}
	fx.issues.err = nil
	fx.k.err = errors.New("db down")
	if s, _ := call(t, http.MethodPost, admin.URL+url, body); s != http.StatusInternalServerError {
		t.Errorf("store down = %d", s)
	}
}
