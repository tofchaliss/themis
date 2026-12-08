package app_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/themis-project/themis/internal/governance/app"
	"github.com/themis-project/themis/internal/governance/domain"
)

// --- fakes -----------------------------------------------------------------------------

var errCaseDB = errors.New("db down")

// memCases is the case store in memory, with the two rules the real one keeps: one case per
// issue, and a save guarded by the version.
type memCases struct {
	byID    map[domain.CaseID]domain.Case
	order   []domain.CaseID
	triage  []domain.Triage
	saves   int
	saveErr error
	// saveErrAt fails the n-th save only (1-based); 0 never.
	saveErrAt     int
	getErr        error
	getErrFor     domain.CaseID
	byIssueErr    error
	listErr       error
	triageErr     error
	saveTriageErr error
	listed        []string
	// What the Overview's reads answer, and the read that fails ("counters", "cases", "findings").
	ovCases    []app.OverviewCase
	ovFindings []app.OverviewFinding
	ovCounters app.OverviewCounters
	ovFail     string
	ovAsked    []string
}

var errOverview = errors.New("overview store down")

func (m *memCases) ovErr(op string) error {
	if m.ovFail == op {
		return errOverview
	}
	return nil
}

func (m *memCases) OverviewCases(_ context.Context, cves []string) ([]app.OverviewCase, error) {
	m.ovAsked = cves
	return m.ovCases, m.ovErr("cases")
}

func (m *memCases) OverviewFindings(context.Context, []string) ([]app.OverviewFinding, error) {
	return m.ovFindings, m.ovErr("findings")
}

func (m *memCases) OverviewCounters(context.Context) (app.OverviewCounters, error) {
	return m.ovCounters, m.ovErr("counters")
}

func newMemCases() *memCases { return &memCases{byID: map[domain.CaseID]domain.Case{}} }

func (m *memCases) SaveCase(_ context.Context, c domain.Case) (domain.Case, error) {
	m.saves++
	if m.saveErr != nil || m.saves == m.saveErrAt {
		return domain.Case{}, errCaseDB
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

func (m *memCases) GetCase(_ context.Context, id domain.CaseID) (domain.Case, bool, error) {
	if m.getErr != nil && (m.getErrFor == "" || m.getErrFor == id) {
		return domain.Case{}, false, m.getErr
	}
	c, ok := m.byID[id]
	return c, ok, nil
}

func (m *memCases) CaseByIssue(_ context.Context, issue domain.CaseIssue) (domain.Case, bool, error) {
	if m.byIssueErr != nil {
		return domain.Case{}, false, m.byIssueErr
	}
	for _, id := range m.order {
		if c := m.byID[id]; c.Issue == issue {
			return c, true, nil
		}
	}
	return domain.Case{}, false, nil
}

func (m *memCases) ListCases(_ context.Context, state domain.CaseState, cve string) ([]app.CaseSummary, error) {
	if m.listErr != nil {
		return nil, m.listErr
	}
	m.listed = append(m.listed, string(state)+"|"+cve)
	var out []app.CaseSummary
	for _, id := range m.order {
		c := m.byID[id]
		if (state == "" || c.State == state) && (cve == "" || c.Issue.Key == cve) {
			out = append(out, app.CaseSummary{ID: c.ID, Issue: c.Issue, State: c.State, Workstreams: len(c.Workstreams)})
		}
	}
	return out, nil
}

func (m *memCases) SaveTriage(_ context.Context, t domain.Triage) error {
	if m.saveTriageErr != nil {
		return m.saveTriageErr
	}
	m.triage = append(m.triage, t)
	return nil
}

func (m *memCases) Triages(_ context.Context, cves []string) ([]domain.Triage, error) {
	if m.triageErr != nil {
		return nil, m.triageErr
	}
	latest := map[string]domain.Triage{}
	var keys []string
	for _, t := range m.triage {
		if _, seen := latest[t.Issue.Key]; !seen {
			keys = append(keys, t.Issue.Key)
		}
		latest[t.Issue.Key] = t
	}
	var out []domain.Triage
	for _, k := range keys {
		if len(cves) == 0 || strings.Contains(","+strings.Join(cves, ",")+",", ","+k+",") {
			out = append(out, latest[k])
		}
	}
	return out, nil
}

// caseFindings is the slice of the Finding repository a case reads.
type caseFindings struct {
	byID     map[domain.FindingID]domain.Finding
	order    []domain.FindingID
	byCVEErr error
	gets     int
	// getErrAt fails the n-th GetByID only (1-based); 0 never.
	getErrAt int
}

func newCaseFindings(fs ...domain.Finding) *caseFindings {
	c := &caseFindings{byID: map[domain.FindingID]domain.Finding{}}
	for _, f := range fs {
		c.put(f)
	}
	return c
}

func (c *caseFindings) put(f domain.Finding) {
	if _, ok := c.byID[f.ID()]; !ok {
		c.order = append(c.order, f.ID())
	}
	c.byID[f.ID()] = f
}

func (c *caseFindings) FindingsByCVE(_ context.Context, cve string) ([]domain.FindingID, error) {
	if c.byCVEErr != nil {
		return nil, c.byCVEErr
	}
	var out []domain.FindingID
	for _, id := range c.order {
		if c.byID[id].CVE() == cve {
			out = append(out, id)
		}
	}
	return out, nil
}

func (c *caseFindings) GetByID(_ context.Context, id domain.FindingID) (domain.Finding, error) {
	c.gets++
	if c.gets == c.getErrAt {
		return domain.Finding{}, errCaseDB
	}
	f, ok := c.byID[id]
	if !ok {
		return domain.Finding{}, errors.New("not found")
	}
	return f, nil
}

type tiesOf struct {
	ties []app.PSIRTTie
	err  error
}

func (t *tiesOf) PSIRTTies(context.Context, string) ([]app.PSIRTTie, error) { return t.ties, t.err }

const caseCVE = "CVE-2026-0001"

// caseFinding is a Finding of the case's CVE on one release, with the components given.
func caseFinding(id, release string, comps ...domain.MatchedComponent) domain.Finding {
	return domain.ReconstituteFinding(domain.FindingID(id), release, "fl-1", caseCVE, comps, domain.StageIdentified, nil, nil, 1)
}

// caseWorld is two products: P1 has an engine match on rel-a, P2 a name candidate on rel-b.
type caseWorld struct {
	svc      *app.CaseService
	store    *memCases
	findings *caseFindings
	ties     *tiesOf
	estate   *estateMap
}

func newCaseWorld(t *testing.T) *caseWorld {
	t.Helper()
	w := &caseWorld{
		store: newMemCases(),
		findings: newCaseFindings(caseFinding("f1", "rel-a",
			domain.MatchedComponent{PURL: "pkg:generic/lib@1.0", Name: "lib", VerdictState: "open", VerdictReasonCode: "in_range"})),
		ties: &tiesOf{ties: []app.PSIRTTie{
			{ReleaseID: "rel-b", ProductID: "p2", ProductName: "second", ComponentKey: "name:lib", ComponentName: "lib", Kind: "name", VersionStatus: "unknown"},
		}},
		estate: &estateMap{m: map[string]app.ProductRef{"rel-a": {ID: "p1", Name: "first"}, "rel-b": {ID: "p2", Name: "second"}}},
	}
	w.svc = app.NewCaseService(w.store, w.findings, &seqIDs{}, fixedClock{}).WithCandidates(w.ties).WithEstate(w.estate)
	return w
}

func (w *caseWorld) open(t *testing.T) domain.Case {
	t.Helper()
	c, _, err := w.svc.Open(context.Background(), app.OpenCaseInput{CVE: caseCVE, Owner: "alice", Actor: "key:k1"})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return c
}

func exposureOf(c domain.Case, product, release, key string) (domain.Exposure, bool) {
	for _, ws := range c.Workstreams {
		if ws.ProductID != product {
			continue
		}
		for _, e := range ws.Exposures {
			if e.ReleaseID == release && e.ComponentKey == key {
				return e, true
			}
		}
	}
	return domain.Exposure{}, false
}

// --- opening ----------------------------------------------------------------------------

func TestCase_Open(t *testing.T) {
	w := newCaseWorld(t)
	c, src, err := w.svc.Open(context.Background(), app.OpenCaseInput{CVE: " cve-2026-0001 ", Owner: "alice", Actor: "key:k1"})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if c.ID != "id-1" || c.Issue.Key != caseCVE || c.State != domain.CaseIntake || c.Owner != "alice" || c.Version != 1 ||
		c.Opening.How != domain.OpenedByPerson || c.Opening.On != domain.OpenedOnMatch || c.Opening.By != "key:k1" {
		t.Fatalf("case = %+v", c)
	}
	if !src.CandidatesRead || src.CandidatesError != "" || len(src.Unplaced) != 0 {
		t.Fatalf("sources = %+v", src)
	}
	if len(c.Workstreams) != 2 || c.Workstreams[0].ProductID != "p1" || c.Workstreams[1].ProductID != "p2" {
		t.Fatalf("workstreams = %+v", c.Workstreams)
	}
	match, ok := exposureOf(c, "p1", "rel-a", "pkg:generic/lib@1.0")
	if !ok || match.Evidence != domain.EvidenceMatch || match.FindingID != "f1" || match.VersionStatus != domain.VersionAffected {
		t.Fatalf("match = %+v", match)
	}
	candidate, ok := exposureOf(c, "p2", "rel-b", "name:lib")
	if !ok || candidate.Evidence != domain.EvidenceName || candidate.FindingID != "" || candidate.VersionStatus != domain.VersionUnknown {
		t.Fatalf("candidate = %+v", candidate)
	}

	// One issue has one case: the second opening answers the case there is.
	again, _, err := w.svc.Open(context.Background(), app.OpenCaseInput{CVE: caseCVE, Actor: "key:k2"})
	if !errors.Is(err, app.ErrCaseExists) || again.ID != c.ID || w.store.saves != 1 {
		t.Fatalf("second Open: case %q, err %v, saves %d", again.ID, err, w.store.saves)
	}
}

func TestCase_OpenRefusalsAndFailures(t *testing.T) {
	ctx := context.Background()
	in := app.OpenCaseInput{CVE: caseCVE, Actor: "key:k1"}

	w := newCaseWorld(t)
	if _, _, err := w.svc.Open(ctx, app.OpenCaseInput{CVE: "nope", Actor: "key:k1"}); !errors.Is(err, domain.ErrCaseIssue) {
		t.Fatalf("invalid CVE: %v", err)
	}
	w.store.byIssueErr = errCaseDB
	if _, _, err := w.svc.Open(ctx, in); !errors.Is(err, errCaseDB) {
		t.Fatalf("CaseByIssue fails: %v", err)
	}

	w = newCaseWorld(t)
	w.findings.byCVEErr = errCaseDB
	if _, _, err := w.svc.Open(ctx, in); !errors.Is(err, errCaseDB) {
		t.Fatalf("FindingsByCVE fails: %v", err)
	}

	w = newCaseWorld(t)
	w.findings.getErrAt = 1
	if _, _, err := w.svc.Open(ctx, in); !errors.Is(err, errCaseDB) {
		t.Fatalf("GetByID fails: %v", err)
	}

	w = newCaseWorld(t)
	w.store.saveErr = errCaseDB
	if _, _, err := w.svc.Open(ctx, in); !errors.Is(err, errCaseDB) {
		t.Fatalf("SaveCase fails: %v", err)
	}

	// A CVE tied to nothing needs what prompted the case.
	w = newCaseWorld(t)
	w.findings, w.ties.ties = newCaseFindings(), nil
	svc := app.NewCaseService(w.store, w.findings, &seqIDs{}, fixedClock{}).WithCandidates(w.ties)
	if _, _, err := svc.Open(ctx, in); !errors.Is(err, domain.ErrCaseInvalid) {
		t.Fatalf("on nothing with no note: %v", err)
	}
	c, _, err := svc.Open(ctx, app.OpenCaseInput{CVE: caseCVE, Actor: "key:k1", Note: "a customer asked"})
	if err != nil || c.Opening.On != domain.OpenedOnNothing || len(c.Workstreams) != 0 {
		t.Fatalf("on nothing with a note: %+v, %v", c.Opening, err)
	}
}

// --- what a read gathers ----------------------------------------------------------------

func TestCase_ReadWithoutKnowledge(t *testing.T) {
	ctx := context.Background()
	w := newCaseWorld(t)

	// No Knowledge seam: the case holds the engine's matches only, and says why.
	svc := app.NewCaseService(w.store, w.findings, &seqIDs{}, fixedClock{}).WithEstate(w.estate)
	c, src, err := svc.Open(ctx, app.OpenCaseInput{CVE: caseCVE, Actor: "key:k1"})
	if err != nil || len(c.Workstreams) != 1 || src.CandidatesRead || !strings.Contains(src.CandidatesError, "not wired") {
		t.Fatalf("no seam: %d workstreams, sources %+v, err %v", len(c.Workstreams), src, err)
	}

	// Knowledge does not answer: the same, with its error, and the case still opens.
	w = newCaseWorld(t)
	w.ties.err = errors.New("knowledge: status 502")
	c, src, err = w.svc.Open(ctx, app.OpenCaseInput{CVE: caseCVE, Actor: "key:k1"})
	if err != nil || len(c.Workstreams) != 1 || src.CandidatesRead || src.CandidatesError != "knowledge: status 502" {
		t.Fatalf("no answer: %d workstreams, sources %+v, err %v", len(c.Workstreams), src, err)
	}
}

func TestCase_ReadPlacesReleasesOnProducts(t *testing.T) {
	ctx := context.Background()

	// Registry does not answer: the product comes from the tie stored for the same release;
	// a Finding whose release nobody can name is reported, not dropped silently.
	w := newCaseWorld(t)
	w.estate.err = errors.New("registry down")
	w.ties.ties = append(w.ties.ties,
		app.PSIRTTie{ReleaseID: "rel-a", ProductID: "p1", ProductName: "first", ComponentKey: "pkg:generic/lib@1.0", Kind: "match", VersionStatus: "affected"})
	w.findings.put(caseFinding("f9", "rel-nowhere", domain.MatchedComponent{PURL: "pkg:generic/lib@2.0"}))
	c, src, err := w.svc.Open(ctx, app.OpenCaseInput{CVE: caseCVE, Actor: "key:k1"})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if len(c.Workstreams) != 2 || c.Workstreams[0].ProductName != "first" {
		t.Fatalf("workstreams = %+v", c.Workstreams)
	}
	if len(src.Unplaced) != 1 || src.Unplaced[0] != "f9" {
		t.Fatalf("unplaced = %v", src.Unplaced)
	}

	// No Registry seam at all, and a Registry row with no product id: both fall back the same way.
	w = newCaseWorld(t)
	svc := app.NewCaseService(w.store, w.findings, &seqIDs{}, fixedClock{}).WithCandidates(w.ties)
	if _, src, err := svc.Open(ctx, app.OpenCaseInput{CVE: caseCVE, Actor: "key:k1"}); err != nil || len(src.Unplaced) != 1 {
		t.Fatalf("no estate: unplaced %v, err %v", src.Unplaced, err)
	}
	w = newCaseWorld(t)
	w.estate.m["rel-a"] = app.ProductRef{}
	if _, src, err := w.svc.Open(ctx, app.OpenCaseInput{CVE: caseCVE, Actor: "key:k1"}); err != nil || len(src.Unplaced) != 1 {
		t.Fatalf("a row with no product id: unplaced %v, err %v", src.Unplaced, err)
	}
}

func TestCase_ReadMergesFindingsAndTies(t *testing.T) {
	w := newCaseWorld(t)
	w.findings.put(caseFinding("f1", "rel-a",
		// No reason code mirrored yet: Knowledge's tie supplies the engine's word.
		domain.MatchedComponent{PURL: "pkg:generic/lib@1.0", Name: "lib", VerdictState: "open"},
		// The code is mirrored: the Finding's own word stands, whatever the tie says.
		domain.MatchedComponent{PURL: "pkg:generic/other@1.0", Name: "other", VerdictState: "open", VerdictReasonCode: "no_range"},
		// The same purl twice is one exposure; a component with no purl is keyed by its name;
		// one with neither cannot be held; a retired one is not an exposure.
		domain.MatchedComponent{PURL: "pkg:generic/lib@1.0", Name: "lib"},
		domain.MatchedComponent{Name: "bare"},
		domain.MatchedComponent{},
		domain.MatchedComponent{PURL: "pkg:generic/gone@1.0", Retired: true},
	))
	w.ties.ties = []app.PSIRTTie{
		{ReleaseID: "rel-a", ProductID: "p1", ComponentKey: "pkg:generic/lib@1.0", Kind: "match", VersionStatus: "cannot_tell"},
		{ReleaseID: "rel-a", ProductID: "p1", ComponentKey: "pkg:generic/other@1.0", Kind: "match", VersionStatus: "affected"},
		// The engine's match the Finding of which has not arrived yet: a match with no Finding.
		{ReleaseID: "rel-b", ProductID: "p2", ComponentKey: "pkg:generic/lib@3.0", ComponentPURL: "pkg:generic/lib@3.0", Kind: "match", VersionStatus: "affected"},
		{ReleaseID: "rel-b", ProductID: "p2", ComponentKey: "name:lib", ComponentName: "lib", Kind: "alias", VersionStatus: "not_affected"},
		// Rows a case cannot hold: an unknown kind, no release, no component, no product anywhere.
		{ReleaseID: "rel-b", ProductID: "p2", ComponentKey: "k1", Kind: "report"},
		{ReleaseID: "", ProductID: "p2", ComponentKey: "k2", Kind: "name"},
		{ReleaseID: "rel-b", ProductID: "p2", ComponentKey: "", Kind: "name"},
		{ReleaseID: "rel-x", ComponentKey: "k3", Kind: "name"},
	}
	c := w.open(t)
	n := 0
	for _, ws := range c.Workstreams {
		n += len(ws.Exposures)
	}
	if len(c.Workstreams) != 2 || n != 5 {
		t.Fatalf("%d workstreams, %d exposures: %+v", len(c.Workstreams), n, c.Workstreams)
	}
	for key, want := range map[string]domain.VersionStatus{
		"pkg:generic/lib@1.0": domain.VersionCannotTell, "pkg:generic/other@1.0": domain.VersionCannotTell, "name:bare": domain.VersionUnknown,
	} {
		e, ok := exposureOf(c, "p1", "rel-a", key)
		if !ok || e.Evidence != domain.EvidenceMatch || e.FindingID != "f1" || e.VersionStatus != want {
			t.Errorf("%s = %+v (found %v), want status %s", key, e, ok, want)
		}
	}
	early, ok := exposureOf(c, "p2", "rel-b", "pkg:generic/lib@3.0")
	if !ok || early.Evidence != domain.EvidenceMatch || early.FindingID != "" || early.VersionStatus != domain.VersionAffected {
		t.Fatalf("a match with no Finding yet = %+v", early)
	}
	alias, ok := exposureOf(c, "p2", "rel-b", "name:lib")
	if !ok || alias.Evidence != domain.EvidenceAlias || alias.VersionStatus != domain.VersionNotAffected {
		t.Fatalf("alias = %+v", alias)
	}
}

// --- reading ----------------------------------------------------------------------------

func TestCase_GetAndList(t *testing.T) {
	ctx := context.Background()
	w := newCaseWorld(t)
	c := w.open(t)

	got, err := w.svc.Get(ctx, c.ID)
	if err != nil || got.ID != c.ID {
		t.Fatalf("Get: %+v, %v", got, err)
	}
	if _, err := w.svc.Get(ctx, "nope"); !errors.Is(err, app.ErrCaseNotFound) {
		t.Fatalf("Get unknown: %v", err)
	}
	w.store.getErr = errCaseDB
	if _, err := w.svc.Get(ctx, c.ID); !errors.Is(err, errCaseDB) {
		t.Fatalf("Get fails: %v", err)
	}
	w.store.getErr = nil

	for _, tc := range []struct{ state, cve, want string }{
		{"", "", "|"}, {" intake ", " cve-2026-0001 ", "intake|" + caseCVE}, {"closed", "", "closed|"},
	} {
		list, err := w.svc.List(ctx, tc.state, tc.cve)
		if err != nil {
			t.Fatalf("List(%q, %q): %v", tc.state, tc.cve, err)
		}
		if got := w.store.listed[len(w.store.listed)-1]; got != tc.want {
			t.Errorf("List(%q, %q) asked the store for %q, want %q", tc.state, tc.cve, got, tc.want)
		}
		if tc.state != "closed" && len(list) != 1 {
			t.Errorf("List(%q, %q) = %d rows", tc.state, tc.cve, len(list))
		}
	}
	if _, err := w.svc.List(ctx, "done", ""); !errors.Is(err, domain.ErrCaseInvalid) {
		t.Fatalf("List with an unknown state: %v", err)
	}
	if _, err := w.svc.List(ctx, "", "nope"); !errors.Is(err, domain.ErrCaseIssue) {
		t.Fatalf("List with an invalid CVE: %v", err)
	}
	w.store.listErr = errCaseDB
	if _, err := w.svc.List(ctx, "", ""); !errors.Is(err, errCaseDB) {
		t.Fatalf("List fails: %v", err)
	}
}

// --- a person's changes -----------------------------------------------------------------

func TestCase_Changes(t *testing.T) {
	ctx := context.Background()
	w := newCaseWorld(t)
	c := w.open(t)

	c, err := w.svc.SetOwner(ctx, c.ID, "bob", "key:k1")
	if err != nil || c.Owner != "bob" || c.Version != 2 {
		t.Fatalf("SetOwner: %+v, %v", c, err)
	}
	c, err = w.svc.Move(ctx, c.ID, domain.CaseInvestigation, "started", "key:k1")
	if err != nil || c.State != domain.CaseInvestigation || c.Version != 3 {
		t.Fatalf("Move: %+v, %v", c, err)
	}
	owner, state := "dana", domain.WorkstreamAssessed
	c, err = w.svc.ChangeWorkstream(ctx, c.ID, "p1", domain.WorkstreamChange{Owner: &owner, State: &state}, "key:k1")
	if err != nil || c.Workstreams[0].Owner != "dana" || c.Workstreams[0].State != domain.WorkstreamAssessed {
		t.Fatalf("ChangeWorkstream: %+v, %v", c.Workstreams, err)
	}
	if stored := w.store.byID[c.ID]; stored.Version != 4 || stored.Workstreams[0].Owner != "dana" {
		t.Fatalf("stored = %+v", stored)
	}

	// A change the case refuses is not stored; an unknown case is not found.
	saves := w.store.saves
	if _, err := w.svc.Move(ctx, c.ID, domain.CaseClosed, "", "key:k1"); !errors.Is(err, domain.ErrCaseInvalid) || w.store.saves != saves {
		t.Fatalf("refused Move: %v, saves %d", err, w.store.saves-saves)
	}
	if _, err := w.svc.SetOwner(ctx, "nope", "bob", "key:k1"); !errors.Is(err, app.ErrCaseNotFound) {
		t.Fatalf("unknown case: %v", err)
	}
}

func TestCase_Refresh(t *testing.T) {
	ctx := context.Background()
	w := newCaseWorld(t)
	c := w.open(t)

	// A new release of P1 carries the CVE, and Knowledge no longer ties P2's component.
	w.findings.put(caseFinding("f2", "rel-a2", domain.MatchedComponent{PURL: "pkg:generic/lib@1.1", VerdictState: "cleared_vendor_fix"}))
	w.estate.m["rel-a2"] = app.ProductRef{ID: "p1", Name: "first"}
	w.ties.ties = nil
	c, src, err := w.svc.Refresh(ctx, c.ID, "key:k2")
	if err != nil || !src.CandidatesRead {
		t.Fatalf("Refresh: %v, sources %+v", err, src)
	}
	added, ok := exposureOf(c, "p1", "rel-a2", "pkg:generic/lib@1.1")
	if !ok || added.FindingID != "f2" || added.VersionStatus != domain.VersionNotAffected {
		t.Fatalf("added = %+v", added)
	}
	ended, _ := exposureOf(c, "p2", "rel-b", "name:lib")
	if ended.InForce() {
		t.Fatal("a tie Knowledge no longer holds is ended")
	}
	if len(c.Workstreams) != 2 {
		t.Fatal("nothing is deleted")
	}

	w.findings.byCVEErr = errCaseDB
	if _, _, err := w.svc.Refresh(ctx, c.ID, "key:k2"); !errors.Is(err, errCaseDB) {
		t.Fatalf("Refresh with a failing read: %v", err)
	}
}

// --- closing ----------------------------------------------------------------------------

// decideCase gives the Finding of the case world a Position.
func (w *caseWorld) decide(t *testing.T, stance domain.Stance) {
	t.Helper()
	w.findings.put(decidedAs(t, w.findings.byID["f1"], stance))
}

func accounts(products ...string) []domain.DispositionInput {
	out := make([]domain.DispositionInput, 0, len(products))
	for _, p := range products {
		out = append(out, domain.DispositionInput{ProductID: p, Code: domain.DispositionNoActionRequired, Reason: "handled elsewhere"})
	}
	return out
}

func TestCase_CloseUnderTheGuard(t *testing.T) {
	ctx := context.Background()
	w := newCaseWorld(t)
	c := w.open(t)
	in := app.CloseCaseInput{Reason: domain.ClosureRemediationInTickets, Evidence: "the ticket carries the fix", Actor: "key:k1"}

	// Nothing decided, nothing accounted for. A new release appeared since the case was last
	// read: the guard judges the case as it is NOW, and the refresh is kept though the close
	// was refused.
	w.findings.put(caseFinding("f2", "rel-a2", domain.MatchedComponent{PURL: "pkg:generic/lib@1.1"}))
	w.estate.m["rel-a2"] = app.ProductRef{ID: "p1", Name: "first"}
	got, _, err := w.svc.Close(ctx, c.ID, in)
	var refusal *domain.CaseCloseRefusal
	if !errors.As(err, &refusal) {
		t.Fatalf("err = %v, want a refusal", err)
	}
	if len(refusal.Undecided) != 2 || len(refusal.Unaccounted) != 2 || refusal.NoOwner || len(refusal.NoTicket) != 0 {
		t.Fatalf("refusal = %+v", refusal)
	}
	if got.State == domain.CaseClosed || got.Version != 2 {
		t.Fatalf("refused close: state %s, version %d", got.State, got.Version)
	}
	if _, ok := exposureOf(w.store.byID[c.ID], "p1", "rel-a2", "pkg:generic/lib@1.1"); !ok {
		t.Fatal("the refresh is stored though the close was refused")
	}

	// Decided affected with no ticket: the product is named.
	w.decide(t, domain.StanceAffected)
	w.findings.put(decidedAs(t, w.findings.byID["f2"], domain.StanceNotAffected))
	in.Dispositions = accounts("p1", "p2")
	_, _, err = w.svc.Close(ctx, c.ID, in)
	if !errors.As(err, &refusal) || len(refusal.NoTicket) != 1 || refusal.NoTicket[0] != "p1" || len(refusal.Undecided) != 0 {
		t.Fatalf("refusal = %+v (%v)", refusal, err)
	}

	// The ticket is linked: the case closes, and each workstream that is not done has its account.
	ticket := "T-1"
	if _, err := w.svc.ChangeWorkstream(ctx, c.ID, "p1", domain.WorkstreamChange{Ticket: &ticket}, "key:k1"); err != nil {
		t.Fatal(err)
	}
	closed, src, err := w.svc.Close(ctx, c.ID, in)
	if err != nil || closed.State != domain.CaseClosed || closed.Closure.Reason != domain.ClosureRemediationInTickets ||
		len(closed.Dispositions) != 2 || !src.CandidatesRead {
		t.Fatalf("Close: %+v, %v", closed.Closure, err)
	}
	if stored := w.store.byID[c.ID]; stored.State != domain.CaseClosed {
		t.Fatal("the close is stored")
	}
	if _, _, err := w.svc.Close(ctx, c.ID, in); !errors.Is(err, domain.ErrCaseClosed) {
		t.Fatalf("Close twice: %v", err)
	}
	if _, _, err := w.svc.Refresh(ctx, c.ID, "key:k1"); !errors.Is(err, domain.ErrCaseClosed) {
		t.Fatalf("Refresh a closed case: %v", err)
	}

	// A correction on the closed case, then a reopening that also reads the sources again.
	c2, err := w.svc.CorrectDisposition(ctx, c.ID, domain.DispositionInput{ProductID: "p2", Code: domain.DispositionNoActionRequired, Reason: "out of support"}, "key:k1")
	if err != nil || len(c2.Dispositions) != 3 {
		t.Fatalf("CorrectDisposition: %d dispositions, %v", len(c2.Dispositions), err)
	}
	w.findings.put(caseFinding("f3", "rel-b", domain.MatchedComponent{Name: "lib"}))
	reopened, src, err := w.svc.Reopen(ctx, c.ID, "the engine confirmed the second product", "key:k2")
	if err != nil || reopened.State != domain.CaseInvestigation || !src.CandidatesRead {
		t.Fatalf("Reopen: %+v, %v", reopened.State, err)
	}
	e, _ := exposureOf(reopened, "p2", "rel-b", "name:lib")
	if e.Evidence != domain.EvidenceMatch || e.FindingID != "f3" {
		t.Fatalf("after reopening the candidate is a match: %+v", e)
	}
	if _, _, err := w.svc.Reopen(ctx, c.ID, "again", "key:k2"); !errors.Is(err, domain.ErrCaseOpen) {
		t.Fatalf("Reopen an open case: %v", err)
	}
}

func TestCase_ReopenWithAFailingRead(t *testing.T) {
	ctx := context.Background()
	w := newCaseWorld(t)
	c := w.open(t)
	w.decide(t, domain.StanceNotAffected)
	in := app.CloseCaseInput{Reason: domain.ClosureAllNotAffected, Evidence: "not affected", Actor: "key:k1", Dispositions: accounts("p1", "p2")}
	if _, _, err := w.svc.Close(ctx, c.ID, in); err != nil {
		t.Fatal(err)
	}
	w.findings.byCVEErr = errCaseDB
	if _, _, err := w.svc.Reopen(ctx, c.ID, "new evidence", "key:k1"); !errors.Is(err, errCaseDB) {
		t.Fatalf("Reopen with a failing read: %v", err)
	}
	if w.store.byID[c.ID].State != domain.CaseClosed {
		t.Fatal("a reopening that could not read is not stored")
	}
}

func TestCase_CloseRequestsThatAreNotJudged(t *testing.T) {
	ctx := context.Background()
	ok := app.CloseCaseInput{Reason: domain.ClosureAllNotAffected, Evidence: "x", Actor: "key:k1", Dispositions: accounts("p1", "p2")}

	w := newCaseWorld(t)
	if _, _, err := w.svc.Close(ctx, "nope", ok); !errors.Is(err, app.ErrCaseNotFound) {
		t.Fatalf("unknown case: %v", err)
	}
	c := w.open(t)
	w.decide(t, domain.StanceNotAffected)

	// A duplicate names a case that exists.
	dup := ok
	dup.Reason, dup.DuplicateOf = domain.ClosureDuplicate, "nope"
	if _, _, err := w.svc.Close(ctx, c.ID, dup); !errors.Is(err, domain.ErrCaseInvalid) {
		t.Fatalf("a duplicate of a case that does not exist: %v", err)
	}
	w.store.getErr, w.store.getErrFor = errCaseDB, "nope"
	if _, _, err := w.svc.Close(ctx, c.ID, dup); !errors.Is(err, errCaseDB) {
		t.Fatalf("the other case cannot be read: %v", err)
	}
	w.store.getErr, w.store.getErrFor = nil, ""

	// The read fails; nobody is named; the request names no reason; a linked Finding cannot be
	// read; the store fails.
	w.findings.byCVEErr = errCaseDB
	if _, _, err := w.svc.Close(ctx, c.ID, ok); !errors.Is(err, errCaseDB) {
		t.Fatalf("a failing read: %v", err)
	}
	w.findings.byCVEErr = nil
	noActor := ok
	noActor.Actor = ""
	if _, _, err := w.svc.Close(ctx, c.ID, noActor); !errors.Is(err, domain.ErrCaseInvalid) {
		t.Fatalf("no actor: %v", err)
	}
	noReason := ok
	noReason.Reason = "finished"
	saves := w.store.saves
	if _, _, err := w.svc.Close(ctx, c.ID, noReason); !errors.Is(err, domain.ErrCaseInvalid) || w.store.saves != saves {
		t.Fatalf("no reason: %v, saves %d", err, w.store.saves-saves)
	}
	w.findings.gets, w.findings.getErrAt = 0, 2 // the first read is the gathering, the second the decision
	if _, _, err := w.svc.Close(ctx, c.ID, ok); !errors.Is(err, errCaseDB) {
		t.Fatalf("a linked Finding cannot be read: %v", err)
	}
	w.findings.getErrAt = 0
	w.store.saveErr = errCaseDB
	if _, _, err := w.svc.Close(ctx, c.ID, ok); !errors.Is(err, errCaseDB) {
		t.Fatalf("SaveCase fails: %v", err)
	}
	w.store.saveErr = nil

	// A second case, closed as a duplicate of the first.
	other := newCaseWorld(t)
	other.store = w.store
	other.findings = newCaseFindings(domain.ReconstituteFinding("g1", "rel-a", "fl-2", "CVE-2026-0002",
		[]domain.MatchedComponent{{PURL: "pkg:generic/lib@1.0"}}, domain.StageIdentified, nil, nil, 1))
	other.ties.ties = nil
	svc := app.NewCaseService(other.store, other.findings, &seqIDs{n: 10}, fixedClock{}).WithCandidates(other.ties).WithEstate(other.estate)
	second, _, err := svc.Open(ctx, app.OpenCaseInput{CVE: "CVE-2026-0002", Owner: "alice", Actor: "key:k1"})
	if err != nil {
		t.Fatal(err)
	}
	other.findings.put(decidedAs(t, other.findings.byID["g1"], domain.StanceNotAffected))
	dup = app.CloseCaseInput{Reason: domain.ClosureDuplicate, Evidence: "the same flaw", DuplicateOf: c.ID, Actor: "key:k1", Dispositions: accounts("p1")}
	closed, _, err := svc.Close(ctx, second.ID, dup)
	if err != nil || closed.Closure.DuplicateOf != c.ID {
		t.Fatalf("duplicate: %+v, %v", closed.Closure, err)
	}
}

// --- triage -----------------------------------------------------------------------------

func TestCase_Triage(t *testing.T) {
	ctx := context.Background()
	w := newCaseWorld(t)

	tr, err := w.svc.SetTriage(ctx, " cve-2026-0001 ", domain.TriageUnderInvestigation, "looking", "key:k1")
	if err != nil || tr.Issue.Key != caseCVE || tr.State != domain.TriageUnderInvestigation || tr.By != "key:k1" {
		t.Fatalf("SetTriage: %+v, %v", tr, err)
	}
	if _, err := w.svc.SetTriage(ctx, caseCVE, domain.TriageTriaged, "", "key:k2"); err != nil {
		t.Fatal(err)
	}
	if len(w.store.triage) != 2 {
		t.Fatal("every setting is kept")
	}
	// It is its own state: no case came of it.
	if len(w.store.byID) != 0 {
		t.Fatal("a triage state opens no case")
	}

	// Asked by CVE: one row each, in the order asked; a CVE nobody touched awaits triage.
	list, err := w.svc.Triage(ctx, []string{"CVE-2026-0009", caseCVE})
	if err != nil || len(list) != 2 {
		t.Fatalf("Triage: %+v, %v", list, err)
	}
	if list[0].Issue.Key != "CVE-2026-0009" || list[0].State != domain.TriageAwaiting || list[0].By != "" {
		t.Fatalf("untouched = %+v", list[0])
	}
	if list[1].State != domain.TriageTriaged || list[1].By != "key:k2" {
		t.Fatalf("set = %+v", list[1])
	}
	// Not asked by CVE: what is stored.
	all, err := w.svc.Triage(ctx, nil)
	if err != nil || len(all) != 1 || all[0].State != domain.TriageTriaged {
		t.Fatalf("all = %+v, %v", all, err)
	}

	if _, err := w.svc.SetTriage(ctx, "nope", domain.TriageTriaged, "", "key:k1"); !errors.Is(err, domain.ErrCaseIssue) {
		t.Fatalf("invalid CVE: %v", err)
	}
	if _, err := w.svc.SetTriage(ctx, caseCVE, "done", "", "key:k1"); !errors.Is(err, domain.ErrCaseInvalid) {
		t.Fatalf("unknown state: %v", err)
	}
	if _, err := w.svc.Triage(ctx, []string{"nope"}); !errors.Is(err, domain.ErrCaseIssue) {
		t.Fatalf("Triage with an invalid CVE: %v", err)
	}
	w.store.saveTriageErr, w.store.triageErr = errCaseDB, errCaseDB
	if _, err := w.svc.SetTriage(ctx, caseCVE, domain.TriageTriaged, "", "key:k1"); !errors.Is(err, errCaseDB) {
		t.Fatalf("SaveTriage fails: %v", err)
	}
	if _, err := w.svc.Triage(ctx, nil); !errors.Is(err, errCaseDB) {
		t.Fatalf("Triages fails: %v", err)
	}
}

// EDR-PSIRT-02 D8 (step I6): what Governance holds about the CVEs of the Overview. One row for
// each CVE asked, in the order asked, a CVE named twice answered once: its triage state, its
// case when it has one, and its Findings with the stance of the Position, "" while undecided.
func TestCase_Overview(t *testing.T) {
	ctx := context.Background()
	w := newCaseWorld(t)
	if _, err := w.svc.SetTriage(ctx, caseCVE, domain.TriageTriaged, "", "key:k1"); err != nil {
		t.Fatal(err)
	}
	w.store.ovCounters = app.OverviewCounters{OpenCases: 2, IssuesWithOpenCase: 2, InRemediationCoordination: 1}
	w.store.ovCases = []app.OverviewCase{{CVE: caseCVE, ID: "case-1", State: domain.CaseInvestigation}}
	w.store.ovFindings = []app.OverviewFinding{
		{CVE: caseCVE, FindingID: "f1", ReleaseID: "rel-a", Stage: domain.StageIdentified},
		{CVE: caseCVE, FindingID: "f2", ReleaseID: "rel-b", Stage: domain.StagePositionEstablished, Stance: "not_affected"},
	}

	ov, err := w.svc.Overview(ctx, []string{"CVE-2026-0009", " cve-2026-0001 ", caseCVE})
	if err != nil || len(ov.Issues) != 2 || ov.Counters.OpenCases != 2 || ov.Counters.InRemediationCoordination != 1 {
		t.Fatalf("Overview: %+v, %v", ov, err)
	}
	if fmt.Sprint(w.store.ovAsked) != "[CVE-2026-0009 CVE-2026-0001]" {
		t.Errorf("asked the store for %v", w.store.ovAsked)
	}
	bare, held := ov.Issues[0], ov.Issues[1]
	if bare.CVE != "CVE-2026-0009" || bare.Triage.State != domain.TriageAwaiting || bare.Case != nil || len(bare.Findings) != 0 {
		t.Errorf("a CVE Governance holds nothing about: %+v", bare)
	}
	if held.CVE != caseCVE || held.Triage.State != domain.TriageTriaged || held.Case == nil || held.Case.ID != "case-1" || held.Case.State != domain.CaseInvestigation {
		t.Errorf("a CVE with a case: %+v", held)
	}
	if len(held.Findings) != 2 || held.Findings[0].Stance != "" || held.Findings[1].Stance != "not_affected" {
		t.Errorf("findings = %+v", held.Findings)
	}

	// No CVE asked: the counters only, and nothing else is read.
	w.store.ovAsked = nil
	ov, err = w.svc.Overview(ctx, nil)
	if err != nil || len(ov.Issues) != 0 || ov.Issues == nil || ov.Counters.OpenCases != 2 || w.store.ovAsked != nil {
		t.Errorf("counters only: %+v, %v", ov, err)
	}

	// Refused: an id that is no CVE, and more CVEs than one read takes.
	if _, err := w.svc.Overview(ctx, []string{"nope"}); !errors.Is(err, domain.ErrCaseIssue) {
		t.Errorf("invalid CVE: %v", err)
	}
	many := make([]string, app.OverviewMaxCVEs+1)
	for i := range many {
		many[i] = fmt.Sprintf("CVE-2026-%04d", i+1)
	}
	if _, err := w.svc.Overview(ctx, many); !errors.Is(err, domain.ErrCaseInvalid) {
		t.Errorf("too many CVEs: %v", err)
	}
	if _, err := w.svc.Overview(ctx, many[:app.OverviewMaxCVEs]); err != nil {
		t.Errorf("the most one read takes: %v", err)
	}

	// A read that fails is an error, never a row that says "nothing".
	for _, op := range []string{"counters", "cases", "findings"} {
		w.store.ovFail = op
		if _, err := w.svc.Overview(ctx, []string{caseCVE}); !errors.Is(err, errOverview) {
			t.Errorf("%s down: %v", op, err)
		}
	}
	w.store.ovFail = ""
	w.store.triageErr = errOverview
	if _, err := w.svc.Overview(ctx, []string{caseCVE}); !errors.Is(err, errOverview) {
		t.Errorf("triage down: %v", err)
	}
}
