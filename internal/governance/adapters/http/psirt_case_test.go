package http_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	govhttp "github.com/themis-project/themis/internal/governance/adapters/http"
	"github.com/themis-project/themis/internal/governance/app"
	"github.com/themis-project/themis/internal/governance/domain"
	"github.com/themis-project/themis/internal/kernel/value"
	"github.com/themis-project/themis/internal/platform/auth"
)

// memCaseStore is the case store in memory: one case per issue, a save guarded by the version.
type memCaseStore struct {
	byID   map[domain.CaseID]domain.Case
	order  []domain.CaseID
	triage []domain.Triage
	err    error
	// What the Overview reads beside the cases: the Findings and the counters.
	ovFindings []app.OverviewFinding
	ovCounters app.OverviewCounters
}

func (m *memCaseStore) OverviewCases(_ context.Context, cves []string) ([]app.OverviewCase, error) {
	var out []app.OverviewCase
	for _, id := range m.order {
		c := m.byID[id]
		if strings.Contains(","+strings.Join(cves, ",")+",", ","+c.Issue.Key+",") {
			out = append(out, app.OverviewCase{CVE: c.Issue.Key, ID: c.ID, State: c.State})
		}
	}
	return out, m.err
}

func (m *memCaseStore) OverviewFindings(context.Context, []string) ([]app.OverviewFinding, error) {
	return m.ovFindings, m.err
}

func (m *memCaseStore) OverviewCounters(context.Context) (app.OverviewCounters, error) {
	return m.ovCounters, m.err
}

func newMemCaseStore() *memCaseStore { return &memCaseStore{byID: map[domain.CaseID]domain.Case{}} }

func (m *memCaseStore) SaveCase(_ context.Context, c domain.Case) (domain.Case, error) {
	if m.err != nil {
		return domain.Case{}, m.err
	}
	stored, exists := m.byID[c.ID]
	switch {
	case c.Version == 0 && exists:
		return domain.Case{}, app.ErrCaseExists
	case c.Version != 0 && (!exists || stored.Version != c.Version):
		return domain.Case{}, app.ErrConcurrent
	}
	if !exists {
		m.order = append(m.order, c.ID)
	}
	c.Version++
	m.byID[c.ID] = c
	return c, nil
}

func (m *memCaseStore) GetCase(_ context.Context, id domain.CaseID) (domain.Case, bool, error) {
	c, ok := m.byID[id]
	return c, ok, m.err
}

func (m *memCaseStore) CaseByIssue(_ context.Context, issue domain.CaseIssue) (domain.Case, bool, error) {
	for _, id := range m.order {
		if c := m.byID[id]; c.Issue == issue {
			return c, true, m.err
		}
	}
	return domain.Case{}, false, m.err
}

func (m *memCaseStore) ListCases(_ context.Context, state domain.CaseState, cve string) ([]app.CaseSummary, error) {
	if m.err != nil {
		return nil, m.err
	}
	var out []app.CaseSummary
	for _, id := range m.order {
		c := m.byID[id]
		if (state != "" && c.State != state) || (cve != "" && c.Issue.Key != cve) {
			continue
		}
		out = append(out, app.CaseSummary{
			ID: c.ID, Issue: c.Issue, State: c.State, Owner: c.Owner, OpenedHow: c.Opening.How, OpenedAt: c.Opening.At,
			ClosedReason: c.Closure.Reason, ClosedAt: c.Closure.At, UpdatedAt: c.Opening.At,
			Workstreams: len(c.Workstreams), Findings: len(c.LinkedFindings()),
		})
	}
	return out, nil
}

func (m *memCaseStore) SaveTriage(_ context.Context, t domain.Triage) error {
	m.triage = append(m.triage, t)
	return m.err
}

func (m *memCaseStore) Triages(_ context.Context, cves []string) ([]domain.Triage, error) {
	if m.err != nil {
		return nil, m.err
	}
	latest := map[string]domain.Triage{}
	for _, t := range m.triage {
		latest[t.Issue.Key] = t
	}
	var out []domain.Triage
	for key, t := range latest {
		if len(cves) == 0 || strings.Contains(","+strings.Join(cves, ",")+",", ","+key+",") {
			out = append(out, t)
		}
	}
	return out, nil
}

// caseFindingsStub is the Findings of the test CVE.
type caseFindingsStub struct {
	byID map[domain.FindingID]domain.Finding
}

func (c caseFindingsStub) FindingsByCVE(_ context.Context, cve string) ([]domain.FindingID, error) {
	var out []domain.FindingID
	for id, f := range c.byID {
		if f.CVE() == cve {
			out = append(out, id)
		}
	}
	return out, nil
}

func (c caseFindingsStub) GetByID(_ context.Context, id domain.FindingID) (domain.Finding, error) {
	f, ok := c.byID[id]
	if !ok {
		return domain.Finding{}, errors.New("not found")
	}
	return f, nil
}

type caseTies []app.PSIRTTie

func (c caseTies) PSIRTTies(_ context.Context, cve string) ([]app.PSIRTTie, error) {
	if cve != httpCaseCVE {
		return nil, nil
	}
	return c, nil
}

type caseEstate map[string]app.ProductRef

func (c caseEstate) ReleaseProducts(context.Context) (map[string]app.ProductRef, error) {
	return c, nil
}

const httpCaseCVE = "CVE-2026-0001"

// caseFixture is two products: P1 has an engine match with a Finding, P2 a name candidate.
type caseFixture struct {
	store    *memCaseStore
	findings caseFindingsStub
}

func newCaseFixture() *caseFixture {
	f := domain.ReconstituteFinding("f1", "rel-a", "fl-1", httpCaseCVE,
		[]domain.MatchedComponent{{PURL: "pkg:generic/lib@1.0", Name: "lib", VerdictState: "open", VerdictReasonCode: "in_range"}},
		domain.StageIdentified, nil, nil, 1)
	return &caseFixture{store: newMemCaseStore(), findings: caseFindingsStub{byID: map[domain.FindingID]domain.Finding{"f1": f}}}
}

// decide gives the fixture's Finding a Position.
func (c *caseFixture) decide(t *testing.T, stance domain.Stance) {
	t.Helper()
	f := c.findings.byID["f1"]
	who := domain.Actor{Kind: domain.ActorHuman, ID: "key:k-1"}
	p, err := domain.NewGovernanceProposal("p1", who, stance, "x", fixedClock{}.Now(), value.TrustAsserted)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.RaiseProposal(p); err != nil {
		t.Fatal(err)
	}
	if _, err := f.AcceptProposalWith("p1", who, fixedClock{}.Now(), domain.AcceptanceTerms{}); err != nil {
		t.Fatal(err)
	}
	c.findings.byID["f1"] = f
}

// serve serves the handler with the case service; scopes nil = an auth-off node, otherwise
// every request carries a principal with those scopes. wired false leaves the service out.
func (c *caseFixture) serve(t *testing.T, scopes []string, wired bool) *httptest.Server {
	t.Helper()
	repo := newRepo()
	h := govhttp.NewHandler(app.NewFindingService(repo, &seqIDs{}, fixedClock{}), app.NewReadService(repo, fakeProjection{}, nil, 0))
	if wired {
		ties := caseTies{{ReleaseID: "rel-b", ProductID: "p2", ProductName: "second", ComponentKey: "name:lib", ComponentName: "lib", Kind: "name", VersionStatus: "unknown"}}
		estate := caseEstate{"rel-a": {ID: "p1", Name: "first"}, "rel-b": {ID: "p2", Name: "second"}}
		h = h.WithCases(app.NewCaseService(c.store, c.findings, &seqIDs{}, fixedClock{}).WithCandidates(ties).WithEstate(estate))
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

// call sends a JSON body (or the raw string given) and reads the whole answer: a case with its
// history is longer than the shared helper's buffer.
func call(t *testing.T, method, url string, body any) (int, []byte) {
	t.Helper()
	var rdr io.Reader = http.NoBody
	switch b := body.(type) {
	case nil:
	case string:
		rdr = strings.NewReader(b)
	default:
		raw, _ := json.Marshal(b)
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, url, rdr)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, out
}

type caseView struct {
	ID    string `json:"id"`
	Issue struct {
		Kind string `json:"kind"`
		Key  string `json:"key"`
	} `json:"issue"`
	State   string `json:"state"`
	Owner   string `json:"owner"`
	Version int    `json:"version"`
	Opening struct {
		How     string  `json:"how"`
		By      string  `json:"by"`
		On      string  `json:"on"`
		Note    *string `json:"note"`
		Rule    *string `json:"rule"`
		Trigger *string `json:"trigger"`
	} `json:"opening"`
	Closure *struct {
		Reason      string  `json:"reason"`
		Evidence    string  `json:"evidence"`
		DuplicateOf *string `json:"duplicate_of"`
		By          string  `json:"by"`
	} `json:"closure"`
	Workstreams []struct {
		ProductID   string `json:"product_id"`
		ProductName string `json:"product_name"`
		Owner       string `json:"owner"`
		State       string `json:"state"`
		Ticket      string `json:"ticket"`
		Exposures   []struct {
			ReleaseID     string  `json:"release_id"`
			ComponentKey  string  `json:"component_key"`
			Evidence      string  `json:"evidence"`
			VersionStatus string  `json:"version_status"`
			FindingID     *string `json:"finding_id"`
			InForce       bool    `json:"in_force"`
			EndedAt       *string `json:"ended_at"`
		} `json:"exposures"`
	} `json:"workstreams"`
	Dispositions []struct {
		ProductID    string   `json:"product_id"`
		Code         *string  `json:"code"`
		Version      int      `json:"version"`
		StateAtClose string   `json:"state_at_close"`
		Reason       string   `json:"reason"`
		EvidenceRefs []string `json:"evidence_refs"`
		Source       *string  `json:"source"`
		Current      bool     `json:"current"`
		SupersededAt *string  `json:"superseded_at"`
	} `json:"dispositions"`
	History []struct {
		Seq       int     `json:"seq"`
		Kind      string  `json:"kind"`
		Actor     string  `json:"actor"`
		ProductID *string `json:"product_id"`
	} `json:"history"`
}

type caseResult struct {
	Case    caseView `json:"case"`
	Sources struct {
		CandidatesRead   bool     `json:"candidates_read"`
		CandidatesError  *string  `json:"candidates_error"`
		UnplacedFindings []string `json:"unplaced_findings"`
	} `json:"sources"`
}

func decodeInto[T any](t *testing.T, body []byte) T {
	t.Helper()
	var out T
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode: %v in %s", err, body)
	}
	return out
}

// EDR-PSIRT-02 step I5, end to end over the API: a person opens one case across two products,
// names owners, links a ticket, is refused a close with everything that stands in the way, then
// closes with a reason, corrects an account and reopens.
func TestPSIRTCases_Lifecycle(t *testing.T) {
	fx := newCaseFixture()
	srv := fx.serve(t, []string{auth.ScopeAdmin}, true)

	status, body := call(t, http.MethodPost, srv.URL+"/psirt/cases", map[string]any{"cve": "cve-2026-0001", "owner": "alice", "actor_id": "ignored"})
	if status != http.StatusCreated {
		t.Fatalf("open = %d: %s", status, body)
	}
	opened := decodeInto[caseResult](t, body)
	c := opened.Case
	if c.ID == "" || c.Issue.Kind != "cve" || c.Issue.Key != httpCaseCVE || c.State != "intake" || c.Owner != "alice" || c.Version != 1 ||
		c.Opening.How != "person" || c.Opening.By != "key:k-1" || c.Opening.On != "match" || c.Opening.Note != nil ||
		c.Opening.Rule != nil || c.Opening.Trigger != nil || c.Closure != nil {
		t.Fatalf("case = %+v", c)
	}
	if !opened.Sources.CandidatesRead || opened.Sources.CandidatesError != nil || opened.Sources.UnplacedFindings == nil {
		t.Fatalf("sources = %+v: %s", opened.Sources, body)
	}
	if len(c.Workstreams) != 2 || c.Workstreams[0].ProductID != "p1" || c.Workstreams[0].ProductName != "first" || c.Workstreams[1].ProductID != "p2" {
		t.Fatalf("workstreams = %+v", c.Workstreams)
	}
	match, candidate := c.Workstreams[0].Exposures[0], c.Workstreams[1].Exposures[0]
	if match.Evidence != "match" || match.VersionStatus != "affected" || match.FindingID == nil || *match.FindingID != "f1" || !match.InForce || match.EndedAt != nil {
		t.Errorf("match = %+v", match)
	}
	if candidate.Evidence != "name" || candidate.VersionStatus != "unknown" || candidate.FindingID != nil {
		t.Errorf("candidate = %+v", candidate)
	}
	if len(c.Dispositions) != 0 || len(c.History) == 0 || c.History[0].Kind != "opened" {
		t.Errorf("dispositions %v, history %+v", c.Dispositions, c.History)
	}
	base := srv.URL + "/psirt/cases/" + c.ID

	// One issue has one case.
	status, body = call(t, http.MethodPost, srv.URL+"/psirt/cases", map[string]any{"cve": httpCaseCVE})
	exists := decodeInto[struct {
		CaseID string `json:"case_id"`
		State  string `json:"state"`
		Detail string `json:"detail"`
	}](t, body)
	if status != http.StatusConflict || exists.CaseID != c.ID || exists.State != "intake" || strings.Contains(exists.Detail, "reopen") {
		t.Fatalf("second open = %d: %s", status, body)
	}

	// The list, whole and narrowed.
	status, body = call(t, http.MethodGet, srv.URL+"/psirt/cases", nil)
	list := decodeInto[[]struct {
		ID           string  `json:"id"`
		State        string  `json:"state"`
		OpenedHow    string  `json:"opened_how"`
		Workstreams  int     `json:"workstreams"`
		Findings     int     `json:"findings"`
		ClosedReason *string `json:"closed_reason"`
		ClosedAt     *string `json:"closed_at"`
	}](t, body)
	if status != http.StatusOK || len(list) != 1 || list[0].ID != c.ID || list[0].OpenedHow != "person" || list[0].Workstreams != 2 ||
		list[0].Findings != 1 || list[0].ClosedReason != nil || list[0].ClosedAt != nil {
		t.Fatalf("list = %d: %s", status, body)
	}
	if status, body = call(t, http.MethodGet, srv.URL+"/psirt/cases?state=closed&cve="+httpCaseCVE, nil); status != http.StatusOK || strings.TrimSpace(string(body)) != "[]" {
		t.Errorf("no closed case yet: %d %s", status, body)
	}
	if status, _ = call(t, http.MethodGet, srv.URL+"/psirt/cases?state=done", nil); status != http.StatusBadRequest {
		t.Errorf("an unknown state = %d, want 400", status)
	}
	if status, _ = call(t, http.MethodGet, srv.URL+"/psirt/cases?cve=nope", nil); status != http.StatusBadRequest {
		t.Errorf("an invalid CVE = %d, want 400", status)
	}

	// One case, read whole; an unknown id is 404.
	if status, body = call(t, http.MethodGet, base, nil); status != http.StatusOK || decodeInto[caseView](t, body).ID != c.ID {
		t.Fatalf("get = %d: %s", status, body)
	}
	if status, _ = call(t, http.MethodGet, srv.URL+"/psirt/cases/nope", nil); status != http.StatusNotFound {
		t.Errorf("unknown case = %d, want 404", status)
	}

	// Owner and state.
	status, body = call(t, http.MethodPost, base+"/owner", map[string]any{"owner": "bob"})
	if status != http.StatusOK || decodeInto[caseView](t, body).Owner != "bob" {
		t.Fatalf("owner = %d: %s", status, body)
	}
	if status, _ = call(t, http.MethodPost, base+"/owner", map[string]any{"owner": " "}); status != http.StatusBadRequest {
		t.Errorf("an empty owner = %d, want 400", status)
	}
	status, body = call(t, http.MethodPost, base+"/state", map[string]any{"state": "investigation", "note": "started"})
	if status != http.StatusOK || decodeInto[caseView](t, body).State != "investigation" {
		t.Fatalf("state = %d: %s", status, body)
	}
	if status, _ = call(t, http.MethodPost, base+"/state", map[string]any{"state": "closed"}); status != http.StatusBadRequest {
		t.Errorf("closing by a move = %d, want 400", status)
	}

	// A workstream per product: its owner, its progress, its ticket.
	status, body = call(t, http.MethodPost, base+"/workstreams/p1", map[string]any{"owner": "dana", "state": "assessed", "note": "looked"})
	if got := decodeInto[caseView](t, body); status != http.StatusOK || got.Workstreams[0].Owner != "dana" || got.Workstreams[0].State != "assessed" {
		t.Fatalf("workstream = %d: %s", status, body)
	}
	if status, _ = call(t, http.MethodPost, base+"/workstreams/p1", map[string]any{"state": "remediation_linked"}); status != http.StatusBadRequest {
		t.Errorf("remediation_linked with no ticket = %d, want 400", status)
	}
	if status, _ = call(t, http.MethodPost, base+"/workstreams/p9", map[string]any{"owner": "x"}); status != http.StatusNotFound {
		t.Errorf("an unknown product = %d, want 404", status)
	}

	// A refresh needs no body.
	status, body = call(t, http.MethodPost, base+"/refresh", nil)
	if got := decodeInto[caseResult](t, body); status != http.StatusOK || !got.Sources.CandidatesRead || len(got.Case.Workstreams) != 2 {
		t.Fatalf("refresh = %d: %s", status, body)
	}

	// The close is refused with everything that stands in the way at once.
	closeBody := map[string]any{"reason": "remediation_in_tickets", "evidence": "the ticket carries the fix"}
	status, body = call(t, http.MethodPost, base+"/close", closeBody)
	refused := decodeInto[struct {
		Detail      string   `json:"detail"`
		NoOwner     bool     `json:"no_owner"`
		Undecided   []string `json:"undecided_findings"`
		NoTicket    []string `json:"products_without_ticket"`
		Unaccounted []string `json:"workstreams_unaccounted"`
	}](t, body)
	if status != http.StatusConflict || refused.NoOwner || len(refused.Undecided) != 1 || refused.Undecided[0] != "f1" ||
		refused.NoTicket == nil || len(refused.NoTicket) != 0 || len(refused.Unaccounted) != 2 || refused.Detail == "" {
		t.Fatalf("refused close = %d: %s", status, body)
	}

	// Decided affected, ticket linked, each open workstream accounted for: it closes.
	fx.decide(t, domain.StanceAffected)
	if status, body = call(t, http.MethodPost, base+"/workstreams/p1", map[string]any{"state": "remediation_linked", "ticket": "T-1"}); status != http.StatusOK {
		t.Fatalf("ticket = %d: %s", status, body)
	}
	closeBody["dispositions"] = []map[string]any{
		{"product_id": "p1", "code": "work_in_tickets", "reason": "the fix is tracked in the ticket", "evidence_refs": []string{"T-1"}, "source": "dana"},
		{"product_id": "p2", "code": "exposure_not_confirmed", "reason": "the name match was not confirmed"},
	}
	status, body = call(t, http.MethodPost, base+"/close", closeBody)
	closed := decodeInto[caseResult](t, body).Case
	if status != http.StatusOK || closed.State != "closed" || closed.Closure == nil || closed.Closure.Reason != "remediation_in_tickets" ||
		closed.Closure.By != "key:k-1" || closed.Closure.DuplicateOf != nil || len(closed.Dispositions) != 2 {
		t.Fatalf("close = %d: %s", status, body)
	}
	d := closed.Dispositions[0]
	if d.ProductID != "p1" || d.Version != 1 || d.Code == nil || *d.Code != "work_in_tickets" || d.StateAtClose != "remediation_linked" || len(d.EvidenceRefs) != 1 || d.Source == nil ||
		*d.Source != "dana" || !d.Current || d.SupersededAt != nil {
		t.Errorf("disposition = %+v", d)
	}
	if d2 := closed.Dispositions[1]; d2.EvidenceRefs == nil || len(d2.EvidenceRefs) != 0 || d2.Source != nil {
		t.Errorf("a disposition that cites nothing carries [] and no source: %+v", d2)
	}
	if closed.Workstreams[0].State != "remediation_linked" || closed.Workstreams[1].State != "open" {
		t.Error("closing does not move a workstream")
	}

	// A closed case: listed as closed, takes no change, and a second open says "reopen".
	status, body = call(t, http.MethodGet, srv.URL+"/psirt/cases?state=closed", nil)
	if status != http.StatusOK || !strings.Contains(string(body), `"closed_reason":"remediation_in_tickets"`) || !strings.Contains(string(body), `"closed_at"`) {
		t.Errorf("closed list = %d: %s", status, body)
	}
	if status, _ = call(t, http.MethodPost, base+"/owner", map[string]any{"owner": "carol"}); status != http.StatusConflict {
		t.Errorf("a change on a closed case = %d, want 409", status)
	}
	if status, _ = call(t, http.MethodPost, base+"/close", closeBody); status != http.StatusConflict {
		t.Errorf("closing twice = %d, want 409", status)
	}
	if status, _ = call(t, http.MethodPost, base+"/refresh", map[string]any{}); status != http.StatusConflict {
		t.Errorf("refreshing a closed case = %d, want 409", status)
	}
	if status, body = call(t, http.MethodPost, srv.URL+"/psirt/cases", map[string]any{"cve": httpCaseCVE}); status != http.StatusConflict || !strings.Contains(string(body), "reopen it") {
		t.Errorf("opening over a closed case = %d: %s", status, body)
	}

	// A correction is a new version; then the case is reopened.
	status, body = call(t, http.MethodPost, base+"/workstreams/p2/disposition", map[string]any{"code": "out_of_support", "reason": "the product is out of support", "evidence_refs": []string{"note-1"}})
	corrected := decodeInto[caseView](t, body)
	if status != http.StatusOK || len(corrected.Dispositions) != 3 || corrected.Dispositions[2].Version != 2 || corrected.Dispositions[1].Current ||
		corrected.Dispositions[1].SupersededAt == nil {
		t.Fatalf("correction = %d: %s", status, body)
	}
	if status, _ = call(t, http.MethodPost, base+"/workstreams/p2/disposition", map[string]any{"reason": " "}); status != http.StatusBadRequest {
		t.Errorf("a correction with no reason = %d, want 400", status)
	}
	status, body = call(t, http.MethodPost, base+"/reopen", map[string]any{"reason": "a new release carries it"})
	if got := decodeInto[caseResult](t, body).Case; status != http.StatusOK || got.State != "investigation" || got.Closure != nil {
		t.Fatalf("reopen = %d: %s", status, body)
	}
	if status, _ = call(t, http.MethodPost, base+"/reopen", map[string]any{"reason": "again"}); status != http.StatusConflict {
		t.Errorf("reopening an open case = %d, want 409", status)
	}
	if status, _ = call(t, http.MethodPost, base+"/workstreams/p2/disposition", map[string]any{"reason": "x"}); status != http.StatusConflict {
		t.Errorf("a correction on an open case = %d, want 409", status)
	}
}

// Every write is admin, somebody is always named, and a body that is not JSON is a 400.
func TestPSIRTCases_GatesAndBadRequests(t *testing.T) {
	fx := newCaseFixture()
	admin := fx.serve(t, []string{auth.ScopeAdmin}, true)
	status, body := call(t, http.MethodPost, admin.URL+"/psirt/cases", map[string]any{"cve": httpCaseCVE})
	if status != http.StatusCreated {
		t.Fatalf("open = %d: %s", status, body)
	}
	id := decodeInto[caseResult](t, body).Case.ID
	writes := []struct {
		method, path string
		body         map[string]any
	}{
		{http.MethodPost, "/psirt/cases", map[string]any{"cve": "CVE-2026-0002", "note": "x"}},
		{http.MethodPost, "/psirt/cases/" + id + "/owner", map[string]any{"owner": "bob"}},
		{http.MethodPost, "/psirt/cases/" + id + "/state", map[string]any{"state": "assessment"}},
		{http.MethodPost, "/psirt/cases/" + id + "/refresh", map[string]any{}},
		{http.MethodPost, "/psirt/cases/" + id + "/close", map[string]any{"reason": "duplicate", "evidence": "x"}},
		{http.MethodPost, "/psirt/cases/" + id + "/reopen", map[string]any{"reason": "x"}},
		{http.MethodPost, "/psirt/cases/" + id + "/workstreams/p1", map[string]any{"owner": "x"}},
		{http.MethodPost, "/psirt/cases/" + id + "/workstreams/p1/disposition", map[string]any{"reason": "x"}},
		{http.MethodPut, "/psirt/triage/" + httpCaseCVE, map[string]any{"state": "triaged"}},
	}

	// A key that is not admin reads and never writes.
	reader := fx.serve(t, []string{"product:p1"}, true)
	for _, w := range writes {
		if status, _ := call(t, w.method, reader.URL+w.path, w.body); status != http.StatusForbidden {
			t.Errorf("%s %s with a product key = %d, want 403", w.method, w.path, status)
		}
	}
	if status, _ := call(t, http.MethodGet, reader.URL+"/psirt/cases/"+id, nil); status != http.StatusOK {
		t.Errorf("a read with a product key = %d, want 200", status)
	}

	// Not JSON.
	for _, w := range writes {
		if status, _ := call(t, w.method, admin.URL+w.path, "{not json"); status != http.StatusBadRequest {
			t.Errorf("%s %s with a broken body = %d, want 400", w.method, w.path, status)
		}
	}

	// An auth-off node: nobody named is a 400; a declared name is recorded as a dev identity.
	open := fx.serve(t, nil, true)
	for _, w := range writes {
		if status, _ := call(t, w.method, open.URL+w.path, w.body); status != http.StatusBadRequest {
			t.Errorf("%s %s with nobody named = %d, want 400", w.method, w.path, status)
		}
	}
	status, body = call(t, http.MethodPost, open.URL+"/psirt/cases/"+id+"/owner", map[string]any{"owner": "bob", "actor_id": "erin"})
	got := decodeInto[caseView](t, body)
	if status != http.StatusOK || got.History[len(got.History)-1].Actor != "dev:erin" {
		t.Errorf("a declared actor = %d: %s", status, body)
	}

	// Not wired: 503 on every route.
	bare := fx.serve(t, []string{auth.ScopeAdmin}, false)
	for _, w := range writes {
		if status, _ := call(t, w.method, bare.URL+w.path, w.body); status != http.StatusServiceUnavailable {
			t.Errorf("%s %s with no service = %d, want 503", w.method, w.path, status)
		}
	}
	for _, path := range []string{"/psirt/cases", "/psirt/cases/" + id, "/psirt/triage"} {
		if status, _ := call(t, http.MethodGet, bare.URL+path, nil); status != http.StatusServiceUnavailable {
			t.Errorf("GET %s with no service = %d, want 503", path, status)
		}
	}

	// The store fails: a 500, never a silent empty answer.
	fx.store.err = errors.New("db down")
	for _, path := range []string{"/psirt/cases", "/psirt/cases/" + id, "/psirt/triage"} {
		if status, _ := call(t, http.MethodGet, admin.URL+path, nil); status != http.StatusInternalServerError {
			t.Errorf("GET %s with a failing store = %d, want 500", path, status)
		}
	}
}

// A duplicate names the case that stays; a close with a reason outside the set is a 400.
func TestPSIRTCases_CloseAsDuplicate(t *testing.T) {
	fx := newCaseFixture()
	srv := fx.serve(t, []string{auth.ScopeAdmin}, true)
	_, body := call(t, http.MethodPost, srv.URL+"/psirt/cases", map[string]any{"cve": httpCaseCVE, "owner": "alice"})
	first := decodeInto[caseResult](t, body).Case.ID
	_, body = call(t, http.MethodPost, srv.URL+"/psirt/cases", map[string]any{"cve": "CVE-2026-0002", "owner": "alice", "note": "the same flaw under another id"})
	second := decodeInto[caseResult](t, body).Case
	if second.Opening.On != "nothing" || second.Opening.Note == nil || len(second.Workstreams) != 0 {
		t.Fatalf("second case = %+v", second)
	}
	// A CVE tied to nothing, with nothing said about what prompted the case, is refused.
	if status, _ := call(t, http.MethodPost, srv.URL+"/psirt/cases", map[string]any{"cve": "CVE-2026-0003"}); status != http.StatusBadRequest {
		t.Errorf("a case on nothing with no note = %d, want 400", status)
	}
	base := srv.URL + "/psirt/cases/" + second.ID
	if status, _ := call(t, http.MethodPost, base+"/close", map[string]any{"reason": "finished", "evidence": "x"}); status != http.StatusBadRequest {
		t.Errorf("a reason outside the set = %d, want 400", status)
	}
	if status, _ := call(t, http.MethodPost, base+"/close", map[string]any{"reason": "duplicate", "evidence": "x", "duplicate_of": "nope"}); status != http.StatusBadRequest {
		t.Errorf("a duplicate of a case that does not exist = %d, want 400", status)
	}
	status, body := call(t, http.MethodPost, base+"/close", map[string]any{"reason": "duplicate", "evidence": "the same flaw", "duplicate_of": " " + first + " "})
	closed := decodeInto[caseResult](t, body).Case
	if status != http.StatusOK || closed.Closure == nil || closed.Closure.DuplicateOf == nil || *closed.Closure.DuplicateOf != first {
		t.Fatalf("close as duplicate = %d: %s", status, body)
	}
}

// The triage state is its own state: set, read by CVE in the order asked, read whole.
func TestPSIRTTriage(t *testing.T) {
	fx := newCaseFixture()
	srv := fx.serve(t, []string{auth.ScopeAdmin}, true)
	type row struct {
		CVE   string  `json:"cve"`
		State string  `json:"state"`
		SetBy *string `json:"set_by"`
		SetAt *string `json:"set_at"`
		Note  *string `json:"note"`
	}

	status, body := call(t, http.MethodPut, srv.URL+"/psirt/triage/cve-2026-0001", map[string]any{"state": "under_investigation", "note": "looking"})
	set := decodeInto[row](t, body)
	if status != http.StatusOK || set.CVE != httpCaseCVE || set.State != "under_investigation" || set.SetBy == nil || *set.SetBy != "key:k-1" ||
		set.SetAt == nil || set.Note == nil {
		t.Fatalf("set = %d: %s", status, body)
	}
	if len(fx.store.byID) != 0 {
		t.Error("a triage state opens no case")
	}

	status, body = call(t, http.MethodGet, srv.URL+"/psirt/triage?cves=CVE-2026-0009,%20"+httpCaseCVE+",", nil)
	rows := decodeInto[[]row](t, body)
	if status != http.StatusOK || len(rows) != 2 || rows[0].CVE != "CVE-2026-0009" || rows[0].State != "awaiting_triage" || rows[0].SetBy != nil ||
		rows[0].SetAt != nil || rows[0].Note != nil || rows[1].State != "under_investigation" {
		t.Fatalf("by CVE = %d: %s", status, body)
	}
	status, body = call(t, http.MethodGet, srv.URL+"/psirt/triage", nil)
	if all := decodeInto[[]row](t, body); status != http.StatusOK || len(all) != 1 {
		t.Fatalf("all = %d: %s", status, body)
	}
	if status, _ = call(t, http.MethodGet, srv.URL+"/psirt/triage?cves=nope", nil); status != http.StatusBadRequest {
		t.Errorf("an invalid CVE = %d, want 400", status)
	}
	if status, _ = call(t, http.MethodPut, srv.URL+"/psirt/triage/"+httpCaseCVE, map[string]any{"state": "done"}); status != http.StatusBadRequest {
		t.Errorf("an unknown state = %d, want 400", status)
	}
	if status, _ = call(t, http.MethodPut, srv.URL+"/psirt/triage/nope", map[string]any{"state": "triaged"}); status != http.StatusBadRequest {
		t.Errorf("an invalid CVE in the path = %d, want 400", status)
	}
}

// What a read could not place is said, and a case a rule opened shows its trigger.
func TestPSIRTCases_UnplacedFindingsAndARuleOpening(t *testing.T) {
	fx := newCaseFixture()
	fx.findings.byID["f9"] = domain.ReconstituteFinding("f9", "rel-nowhere", "fl-1", httpCaseCVE,
		[]domain.MatchedComponent{{PURL: "pkg:generic/lib@2.0"}}, domain.StageIdentified, nil, nil, 1)
	srv := fx.serve(t, []string{auth.ScopeAdmin}, true)
	status, body := call(t, http.MethodPost, srv.URL+"/psirt/cases", map[string]any{"cve": httpCaseCVE})
	got := decodeInto[caseResult](t, body)
	if status != http.StatusCreated || len(got.Sources.UnplacedFindings) != 1 || got.Sources.UnplacedFindings[0] != "f9" {
		t.Fatalf("open = %d: %s", status, body)
	}

	issue, err := domain.CVEIssue("CVE-2026-0005")
	if err != nil {
		t.Fatal(err)
	}
	byRule, err := domain.OpenCase("rule-case", issue,
		domain.CaseOpening{How: domain.OpenedByRule, By: "rule:psirt-open", At: fixedClock{}.Now(), Rule: "psirt-open",
			Trigger: domain.TriggerKnownExploited, Value: "listed", ReadFrom: "known exploited list"},
		"", domain.Observation{Seen: []domain.SeenExposure{{ProductID: "p1", ReleaseID: "rel-a", ComponentKey: "pkg:generic/lib@1.0",
			Evidence: domain.EvidenceMatch, VersionStatus: domain.VersionAffected, FindingID: "f5"}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fx.store.SaveCase(context.Background(), byRule); err != nil {
		t.Fatal(err)
	}
	status, body = call(t, http.MethodGet, srv.URL+"/psirt/cases/rule-case", nil)
	view := decodeInto[caseView](t, body)
	if status != http.StatusOK || view.Opening.How != "rule" || view.Opening.Rule == nil || *view.Opening.Rule != "psirt-open" ||
		view.Opening.Trigger == nil || *view.Opening.Trigger != "known_exploited" || view.Owner != "" {
		t.Fatalf("rule case = %d: %s", status, body)
	}
}

// EDR-PSIRT-02 D8 (step I6): the Governance half of the Overview. The Position is absent while
// a Finding is undecided, and the case is absent while the issue has none.
func TestPSIRTOverview(t *testing.T) {
	fx := newCaseFixture()
	fx.store.ovCounters = app.OverviewCounters{OpenCases: 1, IssuesWithOpenCase: 1}
	fx.store.ovFindings = []app.OverviewFinding{
		{CVE: httpCaseCVE, FindingID: "f1", ReleaseID: "rel-a", Stage: domain.StageIdentified},
		{CVE: httpCaseCVE, FindingID: "f2", ReleaseID: "rel-b", Stage: domain.StagePositionEstablished, Stance: "accepted_risk"},
	}
	srv := fx.serve(t, []string{auth.ScopeRead}, true)
	type overview struct {
		Issues []struct {
			CVE    string `json:"cve"`
			Triage struct {
				State string `json:"state"`
			} `json:"triage"`
			Case *struct {
				ID    string `json:"id"`
				State string `json:"state"`
			} `json:"case"`
			Findings []struct {
				FindingID string  `json:"finding_id"`
				ReleaseID string  `json:"release_id"`
				Stage     string  `json:"stage"`
				Position  *string `json:"position"`
			} `json:"findings"`
		} `json:"issues"`
		Counters *struct {
			OpenCases                 *int `json:"open_cases"`
			IssuesWithOpenCase        *int `json:"issues_with_open_case"`
			InRemediationCoordination *int `json:"in_remediation_coordination"`
		} `json:"counters"`
	}

	// No case yet: the row says so by leaving the case out.
	status, body := call(t, http.MethodGet, srv.URL+"/psirt/overview?cves="+httpCaseCVE+",%20CVE-2026-0009,", nil)
	ov := decodeInto[overview](t, body)
	if status != http.StatusOK || len(ov.Issues) != 2 || ov.Issues[0].CVE != httpCaseCVE || ov.Issues[0].Case != nil || ov.Issues[0].Triage.State != "awaiting_triage" {
		t.Fatalf("overview = %d: %s", status, body)
	}
	fs := ov.Issues[0].Findings
	if len(fs) != 2 || fs[0].Position != nil || fs[0].Stage != "identified" || fs[1].Position == nil || *fs[1].Position != "accepted_risk" || fs[1].ReleaseID != "rel-b" {
		t.Errorf("findings = %s", body)
	}
	if c := ov.Counters; c == nil || c.OpenCases == nil || *c.OpenCases != 1 || c.InRemediationCoordination == nil || *c.InRemediationCoordination != 0 {
		t.Errorf("counters = %s", body)
	}

	// With a case: its id and state are on the row.
	admin := fx.serve(t, []string{auth.ScopeAdmin}, true)
	if s, b := call(t, http.MethodPost, admin.URL+"/psirt/cases", map[string]any{"cve": httpCaseCVE}); s != http.StatusCreated {
		t.Fatalf("open = %d: %s", s, b)
	}
	_, body = call(t, http.MethodGet, srv.URL+"/psirt/overview?cves="+httpCaseCVE, nil)
	if ov = decodeInto[overview](t, body); len(ov.Issues) != 1 || ov.Issues[0].Case == nil || ov.Issues[0].Case.ID == "" || ov.Issues[0].Case.State != "intake" {
		t.Errorf("with a case = %s", body)
	}
	// Without CVEs: the counters, and a list that is [] and not null.
	_, body = call(t, http.MethodGet, srv.URL+"/psirt/overview", nil)
	if !strings.Contains(string(body), `"issues":[]`) {
		t.Errorf("no CVEs asked = %s", body)
	}

	if status, _ = call(t, http.MethodGet, srv.URL+"/psirt/overview?cves=nope", nil); status != http.StatusBadRequest {
		t.Errorf("an invalid CVE = %d, want 400", status)
	}
	if status, _ = call(t, http.MethodGet, fx.serve(t, nil, false).URL+"/psirt/overview", nil); status != http.StatusServiceUnavailable {
		t.Errorf("not wired = %d, want 503", status)
	}
	fx.store.err = errors.New("db down")
	if status, _ = call(t, http.MethodGet, srv.URL+"/psirt/overview", nil); status != http.StatusInternalServerError {
		t.Errorf("a store that cannot be read = %d, want 500", status)
	}
}
