package http_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	govhttp "github.com/themis-project/themis/internal/governance/adapters/http"
	"github.com/themis-project/themis/internal/governance/app"
	"github.com/themis-project/themis/internal/governance/domain"
	"github.com/themis-project/themis/internal/platform/auth"
)

// memIssueStore is the issue store in memory, with the two rules the real one keeps: an
// identifier is in force on one issue at a time, and an issue is absorbed once at a time.
type memIssueStore struct {
	issues  map[domain.IssueID]domain.Issue
	merges  []domain.IssueMerge
	cases   *memCaseStore
	seq     int64
	err     error
	refsErr error
}

func (m *memIssueStore) holder(kind, key string) (domain.IssueID, bool) {
	for id, i := range m.issues {
		for _, x := range i.Identifiers {
			if x.InForce() && x.Kind == kind && x.Key == key {
				return id, true
			}
		}
	}
	return "", false
}

func (m *memIssueStore) CreateIssue(_ context.Context, i domain.Issue) error {
	for n := range i.Identifiers {
		m.seq++
		i.Identifiers[n].Seq = m.seq
	}
	m.issues[i.ID] = i
	return m.err
}

func (m *memIssueStore) GetIssue(_ context.Context, id domain.IssueID) (domain.Issue, bool, error) {
	i, ok := m.issues[id]
	i.Identifiers = append([]domain.IssueIdentifier(nil), i.Identifiers...)
	return i, ok, m.err
}

func (m *memIssueStore) IssueByIdentifier(_ context.Context, kind, key string) (domain.IssueID, bool, error) {
	id, ok := m.holder(kind, key)
	return id, ok, m.err
}

func (m *memIssueStore) AddIdentifier(_ context.Context, issue domain.IssueID, x domain.IssueIdentifier) (domain.IssueIdentifier, error) {
	if h, ok := m.holder(x.Kind, x.Key); ok {
		return domain.IssueIdentifier{}, &app.IdentifierTakenError{Kind: x.Kind, Key: x.Key, Issue: h}
	}
	m.seq++
	x.Seq = m.seq
	i := m.issues[issue]
	i.Identifiers = append(i.Identifiers, x)
	m.issues[issue] = i
	return x, nil
}

func (m *memIssueStore) EndIdentifier(_ context.Context, issue domain.IssueID, x domain.IssueIdentifier) error {
	i := m.issues[issue]
	for n := range i.Identifiers {
		if i.Identifiers[n].Seq == x.Seq {
			i.Identifiers[n] = x
		}
	}
	return nil
}

func (m *memIssueStore) SaveMerge(_ context.Context, mg domain.IssueMerge) (domain.IssueMerge, error) {
	mg.ID = int64(len(m.merges) + 1)
	m.merges = append(m.merges, mg)
	return mg, nil
}

func (m *memIssueStore) GetMerge(_ context.Context, id int64) (domain.IssueMerge, bool, error) {
	if id < 1 || int(id) > len(m.merges) {
		return domain.IssueMerge{}, false, m.err
	}
	return m.merges[id-1], true, nil
}

func (m *memIssueStore) SplitMerge(_ context.Context, mg domain.IssueMerge) error {
	m.merges[mg.ID-1] = mg
	return nil
}

func (m *memIssueStore) IssueSurvivor(_ context.Context, id domain.IssueID) (domain.IssueID, bool, error) {
	for _, mg := range m.merges {
		if mg.InForce() && mg.Absorbed == id {
			return mg.Survivor, true, nil
		}
	}
	return "", false, nil
}

func (m *memIssueStore) IssueFamily(_ context.Context, root domain.IssueID) ([]domain.IssueID, error) {
	out := []domain.IssueID{root}
	for _, mg := range m.merges {
		if mg.InForce() && mg.Survivor == root {
			out = append(out, mg.Absorbed)
		}
	}
	return out, m.err
}

func (m *memIssueStore) IssueMerges(context.Context, []domain.IssueID) ([]domain.IssueMerge, error) {
	return m.merges, nil
}

func (m *memIssueStore) IssueCases(_ context.Context, ids []domain.IssueID) ([]app.CaseSummary, error) {
	var out []app.CaseSummary
	for _, id := range ids {
		for _, cid := range m.cases.order {
			if c := m.cases.byID[cid]; c.IssueID == id {
				out = append(out, app.CaseSummary{ID: c.ID, IssueID: c.IssueID, Issue: c.Issue, State: c.State, OpenedHow: c.Opening.How})
			}
		}
	}
	return out, nil
}

func (m *memIssueStore) References(context.Context) (app.PSIRTReferences, error) {
	if m.refsErr != nil {
		return app.PSIRTReferences{}, m.refsErr
	}
	var refs app.PSIRTReferences
	for _, i := range m.issues {
		for _, id := range i.Identifiers {
			if id.InForce() && id.Kind == domain.IdentifierAdvisory {
				refs.Advisories = append(refs.Advisories, app.AdvisoryRef{Source: id.Source, Key: id.Key})
			}
		}
		refs.CVEs = append(refs.CVEs, i.CVEs()...)
	}
	return refs, nil
}

func (m *memIssueStore) IssueCVEs(_ context.Context, id domain.IssueID) ([]string, error) {
	return m.issues[id].CVEs(), nil
}

type issueRecords map[string][]app.PSIRTRecord

func (r issueRecords) PSIRTRecords(_ context.Context, cve string) ([]app.PSIRTRecord, error) {
	return r[cve], nil
}

// issueFixture serves the cases and the issues over one store.
type issueFixture struct {
	*caseFixture
	issues *memIssueStore
}

func newIssueFixture() *issueFixture {
	fx := newCaseFixture()
	return &issueFixture{caseFixture: fx, issues: &memIssueStore{issues: map[domain.IssueID]domain.Issue{}, cases: fx.store}}
}

func (f *issueFixture) serve(t *testing.T, scopes []string, wired bool) *httptest.Server {
	t.Helper()
	repo := newRepo()
	h := govhttp.NewHandler(app.NewFindingService(repo, &seqIDs{}, fixedClock{}), app.NewReadService(repo, fakeProjection{}, nil, 0))
	if wired {
		ties := caseTies{{ReleaseID: "rel-b", ProductID: "p2", ProductName: "second", ComponentKey: "name:lib", ComponentName: "lib", Kind: "name", VersionStatus: "unknown"}}
		estate := caseEstate{"rel-a": {ID: "p1", Name: "first"}, "rel-b": {ID: "p2", Name: "second"}}
		h = h.WithCases(app.NewCaseService(f.store, f.findings, &seqIDs{}, fixedClock{}).WithCandidates(ties).WithEstate(estate).WithIssues(f.issues))
		records := issueRecords{httpCaseCVE: {
			{Source: "nvd", SourceID: httpCaseCVE, Own: true},
			{Source: "redhat", SourceID: "RHSA-1", Severity: "important", Published: fixedClock{}.Now()},
		}}
		h = h.WithIssues(app.NewIssueService(f.issues, fixedClock{}).WithRecords(records))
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

type issueViewDTO struct {
	Issue struct {
		ID          string `json:"id"`
		Identifiers []struct {
			ID        int64   `json:"id"`
			Kind      string  `json:"kind"`
			Key       string  `json:"key"`
			Source    string  `json:"source"`
			Statement *string `json:"statement"`
			Founding  bool    `json:"founding"`
			JoinedBy  string  `json:"joined_by"`
			Reason    *string `json:"reason"`
			InForce   bool    `json:"in_force"`
			EndedBy   *string `json:"ended_by"`
		} `json:"identifiers"`
	} `json:"issue"`
	Root   string `json:"root"`
	Family []struct {
		ID string `json:"id"`
	} `json:"family"`
	Merges []struct {
		ID       int64   `json:"id"`
		Survivor string  `json:"survivor"`
		Absorbed string  `json:"absorbed"`
		InForce  bool    `json:"in_force"`
		SplitBy  *string `json:"split_by"`
	} `json:"merges"`
	Cases []struct {
		ID      string  `json:"id"`
		IssueID *string `json:"issue_id"`
	} `json:"cases"`
	CVEs      []string `json:"cves"`
	OpenCases int      `json:"open_cases"`
	Proposals []struct {
		Kind      string  `json:"kind"`
		Key       string  `json:"key"`
		Source    string  `json:"source"`
		Statement string  `json:"statement"`
		NamesCVE  string  `json:"names_cve"`
		Severity  *string `json:"severity"`
		HeldBy    *string `json:"held_by"`
	} `json:"proposals"`
	ProposalsRead  bool    `json:"proposals_read"`
	ProposalsError *string `json:"proposals_error"`
}

func readIssue(t *testing.T, body []byte) issueViewDTO {
	t.Helper()
	var v issueViewDTO
	if err := json.Unmarshal(body, &v); err != nil {
		t.Fatalf("%v: %s", err, body)
	}
	return v
}

// EDR-PSIRT-02 step I9 part 1: a case opened over the API founds its issue; the issue shows its
// founding CVE, its case and the join an advisory proposes; an admin approves the join, undoes
// it, merges a second issue in and splits the merge again, each answered with the issue.
func TestSecurityIssue_API(t *testing.T) {
	fx := newIssueFixture()
	srv := fx.serve(t, []string{auth.ScopeAdmin}, true)

	status, body := call(t, http.MethodPost, srv.URL+"/psirt/cases", map[string]any{"cve": httpCaseCVE})
	if status != http.StatusCreated {
		t.Fatalf("open = %d: %s", status, body)
	}
	var opened struct {
		Case struct {
			ID          string  `json:"id"`
			IssueID     *string `json:"issue_id"`
			Workstreams []struct {
				Exposures []struct {
					CVE *string `json:"cve"`
				} `json:"exposures"`
			} `json:"workstreams"`
		} `json:"case"`
	}
	_ = json.Unmarshal(body, &opened)
	if opened.Case.IssueID == nil || *opened.Case.IssueID != opened.Case.ID ||
		opened.Case.Workstreams[0].Exposures[0].CVE == nil || *opened.Case.Workstreams[0].Exposures[0].CVE != httpCaseCVE {
		t.Fatalf("case = %s", body)
	}
	issue := *opened.Case.IssueID

	status, body = call(t, http.MethodGet, srv.URL+"/psirt/issues?cve="+strings.ToLower(httpCaseCVE), nil)
	v := readIssue(t, body)
	if status != http.StatusOK || v.Issue.ID != issue || v.Root != issue || len(v.Issue.Identifiers) != 1 || !v.Issue.Identifiers[0].Founding ||
		v.Issue.Identifiers[0].Source != "case" || len(v.Cases) != 1 || v.Cases[0].IssueID == nil || v.OpenCases != 1 ||
		len(v.CVEs) != 1 || !v.ProposalsRead || v.ProposalsError != nil || len(v.Proposals) != 1 {
		t.Fatalf("by cve = %d %s", status, body)
	}
	p := v.Proposals[0]
	if p.Kind != "advisory" || p.Key != "RHSA-1" || p.Source != "redhat" || p.NamesCVE != httpCaseCVE || p.Severity == nil || p.HeldBy != nil {
		t.Fatalf("proposal = %+v", p)
	}

	// The admin approves the proposal: it is joined, with its statement and reason.
	join := map[string]any{"kind": "advisory", "key": p.Key, "source": p.Source, "statement": p.Statement, "reason": "the advisory fixes it"}
	status, body = call(t, http.MethodPost, srv.URL+"/psirt/issues/"+issue+"/identifiers", join)
	v = readIssue(t, body)
	if status != http.StatusOK || len(v.Issue.Identifiers) != 2 || len(v.Proposals) != 0 {
		t.Fatalf("join = %d %s", status, body)
	}
	joined := v.Issue.Identifiers[1]
	if joined.Key != "RHSA-1" || joined.Founding || joined.JoinedBy != "key:k-1" || joined.Reason == nil || joined.Statement == nil || !joined.InForce {
		t.Fatalf("joined = %+v", joined)
	}
	if s, b := call(t, http.MethodPost, srv.URL+"/psirt/issues/"+issue+"/identifiers", join); s != http.StatusConflict {
		t.Fatalf("join twice = %d %s", s, b)
	}
	if s, _ := call(t, http.MethodPost, srv.URL+"/psirt/issues/"+issue+"/identifiers", map[string]any{"kind": "advisory", "key": "X", "source": "redhat", "reason": " "}); s != http.StatusBadRequest {
		t.Fatalf("join with no reason = %d", s)
	}
	if s, _ := call(t, http.MethodPost, srv.URL+"/psirt/issues/nope/identifiers", join); s != http.StatusNotFound {
		t.Fatalf("join on nothing = %d", s)
	}

	// Undo the join; the founding CVE is never split; an unknown row is 404.
	split := map[string]any{"reason": "not the same"}
	status, body = call(t, http.MethodPost, fmt.Sprintf("%s/psirt/issues/%s/identifiers/%d/split", srv.URL, issue, joined.ID), split)
	v = readIssue(t, body)
	if status != http.StatusOK || v.Issue.Identifiers[1].InForce || v.Issue.Identifiers[1].EndedBy == nil || len(v.Proposals) != 1 {
		t.Fatalf("split = %d %s", status, body)
	}
	if s, _ := call(t, http.MethodPost, fmt.Sprintf("%s/psirt/issues/%s/identifiers/%d/split", srv.URL, issue, v.Issue.Identifiers[0].ID), split); s != http.StatusConflict {
		t.Fatalf("founding split = %d", s)
	}
	if s, _ := call(t, http.MethodPost, srv.URL+"/psirt/issues/"+issue+"/identifiers/99/split", split); s != http.StatusNotFound {
		t.Fatalf("unknown split = %d", s)
	}

	// A second case founds a second issue; the admin merges it in, and splits the merge.
	if s, b := call(t, http.MethodPost, srv.URL+"/psirt/cases", map[string]any{"cve": "CVE-2026-0002", "note": "a customer report"}); s != http.StatusCreated {
		t.Fatalf("second open = %d %s", s, b)
	}
	second := "id-2"
	status, body = call(t, http.MethodPost, srv.URL+"/psirt/issues/"+issue+"/merges", map[string]any{"absorb": second, "reason": "the same flaw"})
	v = readIssue(t, body)
	if status != http.StatusOK || len(v.Family) != 2 || v.OpenCases != 2 || len(v.Merges) != 1 || !v.Merges[0].InForce || v.Merges[0].Absorbed != second {
		t.Fatalf("merge = %d %s", status, body)
	}
	if s, _ := call(t, http.MethodPost, srv.URL+"/psirt/issues/"+second+"/merges", map[string]any{"absorb": issue, "reason": "back"}); s != http.StatusConflict {
		t.Fatalf("merge from an absorbed issue = %d", s)
	}
	if s, b := call(t, http.MethodGet, srv.URL+"/psirt/issues/"+second, nil); s != http.StatusOK || readIssue(t, b).Root != issue {
		t.Fatalf("absorbed read = %d %s", s, b)
	}
	mergeURL := fmt.Sprintf("%s/psirt/issue-merges/%d/split", srv.URL, v.Merges[0].ID)
	status, body = call(t, http.MethodPost, mergeURL, split)
	v = readIssue(t, body)
	if status != http.StatusOK || len(v.Family) != 1 || v.Merges[0].InForce || v.Merges[0].SplitBy == nil {
		t.Fatalf("split merge = %d %s", status, body)
	}
	if s, _ := call(t, http.MethodPost, mergeURL, split); s != http.StatusConflict {
		t.Fatalf("split merge twice = %d", s)
	}
	if s, _ := call(t, http.MethodPost, srv.URL+"/psirt/issue-merges/9/split", split); s != http.StatusNotFound {
		t.Fatalf("unknown merge = %d", s)
	}

	// Reads.
	if s, _ := call(t, http.MethodGet, srv.URL+"/psirt/issues?cve=CVE-2026-0099", nil); s != http.StatusNotFound {
		t.Fatalf("no issue = %d", s)
	}
	if s, _ := call(t, http.MethodGet, srv.URL+"/psirt/issues?cve=libfoo", nil); s != http.StatusBadRequest {
		t.Fatalf("not a CVE = %d", s)
	}
	if s, _ := call(t, http.MethodGet, srv.URL+"/psirt/issues/nope", nil); s != http.StatusNotFound {
		t.Fatalf("no such issue = %d", s)
	}
}

// A read key may read and not write; an auth-off node needs an actor; a node without the
// service answers 503; a broken body is 400; a store that fails is 500.
func TestSecurityIssue_Gates(t *testing.T) {
	fx := newIssueFixture()
	admin := fx.serve(t, []string{auth.ScopeAdmin}, true)
	if s, b := call(t, http.MethodPost, admin.URL+"/psirt/cases", map[string]any{"cve": httpCaseCVE}); s != http.StatusCreated {
		t.Fatalf("open = %d %s", s, b)
	}
	issue := "id-1"
	join := map[string]any{"kind": "cve", "key": "CVE-2026-0003", "source": "person", "reason": "r"}
	split := map[string]any{"reason": "r"}
	writes := []struct {
		url  string
		body any
	}{
		{"/psirt/issues/" + issue + "/identifiers", join},
		{"/psirt/issues/" + issue + "/identifiers/1/split", split},
		{"/psirt/issues/" + issue + "/merges", map[string]any{"absorb": "x", "reason": "r"}},
		{"/psirt/issue-merges/1/split", split},
	}
	reader := fx.serve(t, []string{auth.ScopeRead}, true)
	if s, _ := call(t, http.MethodGet, reader.URL+"/psirt/issues/"+issue, nil); s != http.StatusOK {
		t.Fatalf("read key reads = %d", s)
	}
	authOff := fx.serve(t, nil, true)
	bare := fx.serve(t, []string{auth.ScopeAdmin}, false)
	for _, w := range writes {
		if s, _ := call(t, http.MethodPost, reader.URL+w.url, w.body); s != http.StatusForbidden {
			t.Errorf("read key %s = %d, want 403", w.url, s)
		}
		if s, _ := call(t, http.MethodPost, authOff.URL+w.url, w.body); s != http.StatusBadRequest {
			t.Errorf("no actor %s = %d, want 400", w.url, s)
		}
		if s, _ := call(t, http.MethodPost, bare.URL+w.url, w.body); s != http.StatusServiceUnavailable {
			t.Errorf("not wired %s = %d, want 503", w.url, s)
		}
		if s, _ := call(t, http.MethodPost, admin.URL+w.url, "{"); s != http.StatusBadRequest {
			t.Errorf("bad body %s = %d, want 400", w.url, s)
		}
	}
	for _, path := range []string{"/psirt/issues/" + issue, "/psirt/issues?cve=" + httpCaseCVE} {
		if s, _ := call(t, http.MethodGet, bare.URL+path, nil); s != http.StatusServiceUnavailable {
			t.Errorf("not wired %s = %d, want 503", path, s)
		}
	}

	// With auth off, the declared actor is the author.
	if s, b := call(t, http.MethodPost, authOff.URL+"/psirt/issues/"+issue+"/identifiers",
		map[string]any{"kind": "cve", "key": "CVE-2026-0003", "source": "person", "reason": "r", "actor_id": "dev-1"}); s != http.StatusOK ||
		!strings.Contains(string(b), `"joined_by":"dev:dev-1"`) {
		t.Fatalf("auth off join = %d %s", s, b)
	}

	fx.issues.err = errors.New("db down")
	for _, w := range writes {
		if s, _ := call(t, http.MethodPost, admin.URL+w.url, w.body); s != http.StatusInternalServerError {
			t.Errorf("store down %s = %d, want 500", w.url, s)
		}
	}
	for _, path := range []string{"/psirt/issues/" + issue, "/psirt/issues?cve=" + httpCaseCVE} {
		if s, _ := call(t, http.MethodGet, admin.URL+path, nil); s != http.StatusInternalServerError {
			t.Errorf("store down %s = %d, want 500", path, s)
		}
	}
}

// GET /psirt/references (PSIRT-RETAIN-1): the CVEs and advisories the issues hold in force, for
// Knowledge's retention; a split identifier is no longer listed.
func TestIssue_References(t *testing.T) {
	fx := newIssueFixture()
	at := fixedClock{}.Now()
	fx.issues.issues["iss-1"] = domain.Issue{ID: "iss-1", Identifiers: []domain.IssueIdentifier{
		{Kind: domain.IdentifierCVE, Key: "CVE-2026-0001", Founding: true},
		{Kind: domain.IdentifierAdvisory, Key: "ADV-1", Source: "redhat"},
		{Kind: domain.IdentifierAdvisory, Key: "ADV-2", Source: "redhat", EndedBy: "key:a", EndedAt: at},
	}}
	srv := fx.serve(t, []string{"read"}, true)
	s, b := call(t, http.MethodGet, srv.URL+"/psirt/references", nil)
	if s != http.StatusOK || string(b) != `{"advisories":[{"key":"ADV-1","source":"redhat"}],"cves":["CVE-2026-0001"]}`+"\n" {
		t.Fatalf("references = %d %s", s, b)
	}
	if s, _ := call(t, http.MethodGet, fx.serve(t, []string{"read"}, false).URL+"/psirt/references", nil); s != http.StatusServiceUnavailable {
		t.Errorf("not wired = %d, want 503", s)
	}
	fx.issues.refsErr = errors.New("db down")
	if s, _ := call(t, http.MethodGet, srv.URL+"/psirt/references", nil); s != http.StatusInternalServerError {
		t.Errorf("store down = %d, want 500", s)
	}
}
