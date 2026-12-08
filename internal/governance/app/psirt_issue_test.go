package app_test

import (
	"context"
	"errors"
	"sort"
	"testing"
	"time"

	"github.com/themis-project/themis/internal/governance/app"
	"github.com/themis-project/themis/internal/governance/domain"
)

// --- fakes -----------------------------------------------------------------------------

var errIssueDB = errors.New("issue db down")

// memIssues is the issue store in memory, with the rules the real one keeps: an identifier is
// in force on one issue at a time, and an issue is absorbed by one survivor at a time.
type memIssues struct {
	issues map[domain.IssueID]domain.Issue
	merges []domain.IssueMerge
	// cases are the cases of each issue, as IssueCases answers them.
	cases map[domain.IssueID][]app.CaseSummary
	seq   int64
	// fail makes one operation fail by name; failGetFor fails GetIssue for one id only.
	fail       map[string]error
	failGetFor domain.IssueID
	// takeOnCreate makes CreateIssue find its identifier taken by this issue (another writer
	// founded it first); "-" finds it taken and then gone.
	takeOnCreate domain.IssueID
	// survivorLoop makes IssueSurvivor answer a loop between two issues.
	survivorLoop bool
}

func newMemIssues() *memIssues {
	return &memIssues{issues: map[domain.IssueID]domain.Issue{}, cases: map[domain.IssueID][]app.CaseSummary{}, fail: map[string]error{}}
}

func (m *memIssues) put(i domain.Issue) domain.Issue {
	for n := range i.Identifiers {
		if i.Identifiers[n].Seq == 0 {
			m.seq++
			i.Identifiers[n].Seq = m.seq
		}
	}
	m.issues[i.ID] = i
	return i
}

func (m *memIssues) holder(kind, key string) (domain.IssueID, bool) {
	ids := make([]string, 0, len(m.issues))
	for id := range m.issues {
		ids = append(ids, string(id))
	}
	sort.Strings(ids)
	for _, id := range ids {
		for _, x := range m.issues[domain.IssueID(id)].Identifiers {
			if x.InForce() && x.Kind == kind && x.Key == key {
				return domain.IssueID(id), true
			}
		}
	}
	return "", false
}

func (m *memIssues) CreateIssue(_ context.Context, i domain.Issue) error {
	if err := m.fail["create"]; err != nil {
		return err
	}
	if m.takeOnCreate != "" {
		if m.takeOnCreate != "-" {
			taken, _ := domain.NewIssueFromCVE(m.takeOnCreate, i.Identifiers[0].Key, "key:other", i.CreatedAt)
			m.put(taken)
		}
		return &app.IdentifierTakenError{Kind: i.Identifiers[0].Kind, Key: i.Identifiers[0].Key, Issue: m.takeOnCreate}
	}
	m.put(i)
	return nil
}

func (m *memIssues) GetIssue(_ context.Context, id domain.IssueID) (domain.Issue, bool, error) {
	if err := m.fail["get"]; err != nil && (m.failGetFor == "" || m.failGetFor == id) {
		return domain.Issue{}, false, err
	}
	i, ok := m.issues[id]
	i.Identifiers = append([]domain.IssueIdentifier(nil), i.Identifiers...)
	return i, ok, nil
}

func (m *memIssues) IssueByIdentifier(_ context.Context, kind, key string) (domain.IssueID, bool, error) {
	if err := m.fail["byIdentifier"]; err != nil {
		return "", false, err
	}
	id, ok := m.holder(kind, key)
	return id, ok, nil
}

func (m *memIssues) AddIdentifier(_ context.Context, issue domain.IssueID, x domain.IssueIdentifier) (domain.IssueIdentifier, error) {
	if err := m.fail["add"]; err != nil {
		return domain.IssueIdentifier{}, err
	}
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

func (m *memIssues) EndIdentifier(_ context.Context, issue domain.IssueID, x domain.IssueIdentifier) error {
	if err := m.fail["end"]; err != nil {
		return err
	}
	i := m.issues[issue]
	for n := range i.Identifiers {
		if i.Identifiers[n].Seq == x.Seq && i.Identifiers[n].InForce() {
			i.Identifiers[n] = x
			return nil
		}
	}
	return app.ErrConcurrent
}

func (m *memIssues) SaveMerge(_ context.Context, mg domain.IssueMerge) (domain.IssueMerge, error) {
	if err := m.fail["saveMerge"]; err != nil {
		return domain.IssueMerge{}, err
	}
	mg.ID = int64(len(m.merges) + 1)
	m.merges = append(m.merges, mg)
	return mg, nil
}

func (m *memIssues) GetMerge(_ context.Context, id int64) (domain.IssueMerge, bool, error) {
	if err := m.fail["getMerge"]; err != nil {
		return domain.IssueMerge{}, false, err
	}
	for _, mg := range m.merges {
		if mg.ID == id {
			return mg, true, nil
		}
	}
	return domain.IssueMerge{}, false, nil
}

func (m *memIssues) SplitMerge(_ context.Context, mg domain.IssueMerge) error {
	if err := m.fail["splitMerge"]; err != nil {
		return err
	}
	m.merges[mg.ID-1] = mg
	return nil
}

func (m *memIssues) IssueSurvivor(_ context.Context, id domain.IssueID) (domain.IssueID, bool, error) {
	if err := m.fail["survivor"]; err != nil {
		return "", false, err
	}
	if m.survivorLoop {
		if id == "a" {
			return "b", true, nil
		}
		return "a", true, nil
	}
	for _, mg := range m.merges {
		if mg.InForce() && mg.Absorbed == id {
			return mg.Survivor, true, nil
		}
	}
	return "", false, nil
}

func (m *memIssues) IssueFamily(_ context.Context, root domain.IssueID) ([]domain.IssueID, error) {
	if err := m.fail["family"]; err != nil {
		return nil, err
	}
	out := []domain.IssueID{root}
	for n := 0; n < len(out); n++ {
		for _, mg := range m.merges {
			if mg.InForce() && mg.Survivor == out[n] {
				out = append(out, mg.Absorbed)
			}
		}
	}
	return out, nil
}

func (m *memIssues) IssueMerges(_ context.Context, ids []domain.IssueID) ([]domain.IssueMerge, error) {
	if err := m.fail["merges"]; err != nil {
		return nil, err
	}
	in := map[domain.IssueID]bool{}
	for _, id := range ids {
		in[id] = true
	}
	var out []domain.IssueMerge
	for _, mg := range m.merges {
		if in[mg.Survivor] || in[mg.Absorbed] {
			out = append(out, mg)
		}
	}
	return out, nil
}

func (m *memIssues) IssueCases(_ context.Context, ids []domain.IssueID) ([]app.CaseSummary, error) {
	if err := m.fail["cases"]; err != nil {
		return nil, err
	}
	var out []app.CaseSummary
	for _, id := range ids {
		out = append(out, m.cases[id]...)
	}
	return out, nil
}

func (m *memIssues) References(context.Context) (app.PSIRTReferences, error) {
	if err := m.fail["refs"]; err != nil {
		return app.PSIRTReferences{}, err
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

func (m *memIssues) IssueCVEs(_ context.Context, id domain.IssueID) ([]string, error) {
	if err := m.fail["cves"]; err != nil {
		return nil, err
	}
	out := m.issues[id].CVEs()
	for _, mg := range m.merges {
		if mg.InForce() && mg.Survivor == id && len(m.cases[mg.Absorbed]) == 0 {
			out = append(out, m.issues[mg.Absorbed].CVEs()...)
		}
	}
	return out, nil
}

// recordsOf is Knowledge's records naming each CVE.
type recordsOf struct {
	by  map[string][]app.PSIRTRecord
	err error
}

func (r *recordsOf) PSIRTRecords(_ context.Context, cve string) ([]app.PSIRTRecord, error) {
	return r.by[cve], r.err
}

var issueTime = time.Unix(1_700_000_000, 0).UTC()

func issueOn(t *testing.T, id domain.IssueID, cve string) domain.Issue {
	t.Helper()
	i, err := domain.NewIssueFromCVE(id, cve, "key:a", issueTime)
	if err != nil {
		t.Fatal(err)
	}
	return i
}

// issueWorld is two issues, each with an open case, and Knowledge's records: an advisory names
// the first CVE, another names both.
func issueWorld(t *testing.T) (*app.IssueService, *memIssues, *recordsOf) {
	t.Helper()
	store := newMemIssues()
	store.put(issueOn(t, "i1", "CVE-2026-0001"))
	store.put(issueOn(t, "i2", "CVE-2026-0002"))
	store.cases["i1"] = []app.CaseSummary{{ID: "c1", IssueID: "i1", State: domain.CaseIntake}}
	store.cases["i2"] = []app.CaseSummary{{ID: "c2", IssueID: "i2", State: domain.CaseInvestigation}}
	records := &recordsOf{by: map[string][]app.PSIRTRecord{
		"CVE-2026-0001": {
			{Source: "nvd", SourceID: "CVE-2026-0001", Own: true, Score: 9.8},
			{Source: "redhat", SourceID: "RHSA-1", Severity: "important", Published: issueTime},
			{Source: "redhat", SourceID: "RHSA-2"},
		},
		"CVE-2026-0002": {{Source: "redhat", SourceID: "RHSA-2"}},
	}}
	return app.NewIssueService(store, fixedClock{}).WithRecords(records), store, records
}

// --- the issue service ------------------------------------------------------------------

// EDR-PSIRT-02 D12: a record that names a CVE of the issue is a proposed join, shown with what
// the source said; the CVE's own record is not, and one the issue holds is not proposed again.
func TestIssue_GetProposesJoins(t *testing.T) {
	svc, store, _ := issueWorld(t)
	ctx := context.Background()
	v, err := svc.Get(ctx, "i1")
	if err != nil {
		t.Fatal(err)
	}
	if v.Issue.ID != "i1" || v.Root != "i1" || len(v.Family) != 1 || len(v.Cases) != 1 || v.OpenCases != 1 ||
		len(v.CVEs) != 1 || !v.ProposalsRead || v.ProposalsError != "" || len(v.Merges) != 0 {
		t.Fatalf("view = %+v", v)
	}
	if len(v.Proposals) != 2 {
		t.Fatalf("proposals = %+v", v.Proposals)
	}
	p := v.Proposals[0]
	if p.Kind != domain.IdentifierAdvisory || p.Key != "RHSA-1" || p.Source != "redhat" || p.NamesCVE != "CVE-2026-0001" ||
		p.Statement != "redhat RHSA-1 names CVE-2026-0001" || p.Severity != "important" || !p.Published.Equal(issueTime) || p.HeldBy != "" {
		t.Fatalf("proposal = %+v", p)
	}

	// The second issue holds RHSA-2 already: the proposal says so, and joining it is a merge.
	if _, err := svc.Join(ctx, "i2", domain.JoinInput{Kind: domain.IdentifierAdvisory, Key: "RHSA-2", Source: "redhat", Reason: "fixes it"}, "key:b"); err != nil {
		t.Fatal(err)
	}
	v, _ = svc.Get(ctx, "i1")
	if v.Proposals[1].Key != "RHSA-2" || v.Proposals[1].HeldBy != "i2" {
		t.Fatalf("held elsewhere = %+v", v.Proposals)
	}
	if _, err := svc.Join(ctx, "i1", domain.JoinInput{Kind: domain.IdentifierAdvisory, Key: "RHSA-2", Source: "redhat", Reason: "r"}, "key:b"); !errors.Is(err, app.ErrIdentifierTaken) {
		t.Fatalf("joining a held identifier: %v", err)
	} else {
		var taken *app.IdentifierTakenError
		if !errors.As(err, &taken) || taken.Issue != "i2" || taken.Error() == "" {
			t.Fatalf("taken = %+v", taken)
		}
	}
	// Joined, it is no longer proposed.
	v, _ = svc.Get(ctx, "i2")
	if len(v.Proposals) != 0 {
		t.Fatalf("joined is not proposed: %+v", v.Proposals)
	}

	// No Knowledge seam, or a seam that fails: said, never "nothing proposed".
	bare := app.NewIssueService(store, fixedClock{})
	if v, _ := bare.Get(ctx, "i1"); v.ProposalsRead || v.ProposalsError == "" || len(v.Proposals) != 0 {
		t.Fatalf("no seam = %+v", v)
	}
	failing := app.NewIssueService(store, fixedClock{}).WithRecords(&recordsOf{err: errors.New("knowledge down")})
	if v, err := failing.Get(ctx, "i1"); err != nil || v.ProposalsRead || v.ProposalsError != "knowledge down" {
		t.Fatalf("failing seam = %+v %v", v, err)
	}
}

// EDR-PSIRT-02 D12, D14: a merge moves nothing. The survivor's view shows the family, both
// cases, both counted open, and every CVE; the absorbed issue is read through to its survivor,
// and a person acts on the survivor. A split puts both back.
func TestIssue_MergeAndSplit(t *testing.T) {
	svc, _, _ := issueWorld(t)
	ctx := context.Background()
	v, err := svc.Merge(ctx, "i1", "i2", "the same flaw", "key:b")
	if err != nil {
		t.Fatal(err)
	}
	if v.Root != "i1" || len(v.Family) != 2 || v.Family[1].ID != "i2" || v.OpenCases != 2 || len(v.CVEs) != 2 || len(v.Merges) != 1 {
		t.Fatalf("merged = %+v", v)
	}
	m := v.Merges[0]
	if m.Survivor != "i1" || m.Absorbed != "i2" || m.By != "key:b" || m.Reason != "the same flaw" || !m.InForce() {
		t.Fatalf("merge = %+v", m)
	}
	absorbed, err := svc.Get(ctx, "i2")
	if err != nil || absorbed.Issue.ID != "i2" || absorbed.Root != "i1" || len(absorbed.Family) != 2 {
		t.Fatalf("absorbed = %+v %v", absorbed, err)
	}
	join := domain.JoinInput{Kind: domain.IdentifierCVE, Key: "CVE-2026-0003", Source: "person", Reason: "r"}
	if _, err := svc.Join(ctx, "i2", join, "key:b"); !errors.Is(err, app.ErrIssueAbsorbed) {
		t.Fatalf("join on the absorbed issue: %v", err)
	} else {
		var ab *app.IssueAbsorbedError
		if !errors.As(err, &ab) || ab.Survivor != "i1" || ab.Error() == "" {
			t.Fatalf("absorbed = %+v", ab)
		}
	}
	if _, err := svc.Merge(ctx, "i2", "i1", "back", "key:b"); !errors.Is(err, app.ErrIssueAbsorbed) {
		t.Fatalf("merge from an absorbed issue: %v", err)
	}

	v, err = svc.SplitMerge(ctx, m.ID, " not the same ", "key:c")
	if err != nil || len(v.Family) != 1 || len(v.Merges) != 1 || v.Merges[0].InForce() || v.Merges[0].SplitBy != "key:c" {
		t.Fatalf("split = %+v %v", v, err)
	}
	if _, err := svc.SplitMerge(ctx, m.ID, "again", "key:c"); !errors.Is(err, domain.ErrMergeEnded) {
		t.Fatalf("split twice: %v", err)
	}
	if _, err := svc.SplitMerge(ctx, 9, "r", "key:c"); !errors.Is(err, app.ErrMergeNotFound) {
		t.Fatalf("no such merge: %v", err)
	}
	if v, err := svc.Get(ctx, "i2"); err != nil || v.Root != "i2" {
		t.Fatalf("after the split = %+v %v", v, err)
	}
	if _, err := svc.Merge(ctx, "i1", "i1", "r", "key:b"); !errors.Is(err, domain.ErrIssueInvalid) {
		t.Fatalf("merge with itself: %v", err)
	}
	if _, err := svc.Merge(ctx, "i1", "nope", "r", "key:b"); !errors.Is(err, app.ErrIssueNotFound) {
		t.Fatalf("merge with nothing: %v", err)
	}
}

// EDR-PSIRT-02 D12: a join and its undoing are kept; the founding CVE is never split.
func TestIssue_JoinAndSplitIdentifier(t *testing.T) {
	svc, _, _ := issueWorld(t)
	ctx := context.Background()
	v, err := svc.Join(ctx, "i1", domain.JoinInput{Kind: domain.IdentifierCVE, Key: "cve-2026-0009", Source: "person", Reason: "same flaw"}, "key:b")
	if err != nil || len(v.CVEs) != 2 || v.CVEs[1] != "CVE-2026-0009" {
		t.Fatalf("join = %+v %v", v, err)
	}
	joined := v.Issue.Identifiers[1]
	if _, err := svc.Join(ctx, "i1", domain.JoinInput{Kind: domain.IdentifierCVE, Key: "CVE-2026-0009", Source: "person"}, "key:b"); !errors.Is(err, domain.ErrIssueInvalid) {
		t.Fatalf("join with no reason: %v", err)
	}
	if _, err := svc.Join(ctx, "nope", domain.JoinInput{}, "key:b"); !errors.Is(err, app.ErrIssueNotFound) {
		t.Fatalf("join on nothing: %v", err)
	}
	v, err = svc.SplitIdentifier(ctx, "i1", joined.Seq, "not the same", "key:c")
	if err != nil || len(v.CVEs) != 1 || v.Issue.Identifiers[1].InForce() {
		t.Fatalf("split = %+v %v", v, err)
	}
	if _, err := svc.SplitIdentifier(ctx, "i1", v.Issue.Identifiers[0].Seq, "r", "key:c"); !errors.Is(err, domain.ErrIdentifierFounding) {
		t.Fatalf("founding split: %v", err)
	}
	if _, err := svc.SplitIdentifier(ctx, "nope", 1, "r", "key:c"); !errors.Is(err, app.ErrIssueNotFound) {
		t.Fatalf("split on nothing: %v", err)
	}

	// By CVE.
	if v, err := svc.ByCVE(ctx, " cve-2026-0002 "); err != nil || v.Issue.ID != "i2" {
		t.Fatalf("by CVE = %+v %v", v, err)
	}
	if _, err := svc.ByCVE(ctx, "CVE-2026-0009"); !errors.Is(err, app.ErrIssueNotFound) {
		t.Fatalf("a split CVE has no issue: %v", err)
	}
	if _, err := svc.ByCVE(ctx, "nope"); !errors.Is(err, domain.ErrIssueInvalid) {
		t.Fatalf("not a CVE: %v", err)
	}
}

// Every store failure is the answer, and nothing is half-written.
func TestIssue_StoreFailures(t *testing.T) {
	ctx := context.Background()
	join := domain.JoinInput{Kind: domain.IdentifierCVE, Key: "CVE-2026-0009", Source: "person", Reason: "r"}
	for _, op := range []string{"get", "survivor", "family", "merges", "cases", "byIdentifier"} {
		svc, store, _ := issueWorld(t)
		store.fail[op] = errIssueDB
		if _, err := svc.Get(ctx, "i1"); !errors.Is(err, errIssueDB) {
			t.Errorf("Get with %s failing: %v", op, err)
		}
	}
	for _, op := range []string{"get", "survivor", "add"} {
		svc, store, _ := issueWorld(t)
		store.fail[op] = errIssueDB
		if _, err := svc.Join(ctx, "i1", join, "key:b"); !errors.Is(err, errIssueDB) {
			t.Errorf("Join with %s failing: %v", op, err)
		}
	}
	svc, store, _ := issueWorld(t)
	store.fail["byIdentifier"] = errIssueDB
	if _, err := svc.ByCVE(ctx, "CVE-2026-0001"); !errors.Is(err, errIssueDB) {
		t.Errorf("ByCVE: %v", err)
	}

	svc, store, _ = issueWorld(t)
	v, _ := svc.Join(ctx, "i1", join, "key:b")
	store.fail["end"] = errIssueDB
	if _, err := svc.SplitIdentifier(ctx, "i1", v.Issue.Identifiers[1].Seq, "r", "key:c"); !errors.Is(err, errIssueDB) {
		t.Errorf("SplitIdentifier: %v", err)
	}

	svc, store, _ = issueWorld(t)
	store.fail["saveMerge"] = errIssueDB
	if _, err := svc.Merge(ctx, "i1", "i2", "r", "key:b"); !errors.Is(err, errIssueDB) {
		t.Errorf("Merge: %v", err)
	}
	svc, store, _ = issueWorld(t)
	_, _ = svc.Merge(ctx, "i1", "i2", "r", "key:b")
	store.fail["getMerge"] = errIssueDB
	if _, err := svc.SplitMerge(ctx, 1, "r", "key:c"); !errors.Is(err, errIssueDB) {
		t.Errorf("SplitMerge read: %v", err)
	}
	delete(store.fail, "getMerge")
	store.fail["splitMerge"] = errIssueDB
	if _, err := svc.SplitMerge(ctx, 1, "r", "key:c"); !errors.Is(err, errIssueDB) {
		t.Errorf("SplitMerge write: %v", err)
	}

	// A member of the family that cannot be read fails the read; so does a loop in the merges.
	svc, store, _ = issueWorld(t)
	_, _ = svc.Merge(ctx, "i1", "i2", "r", "key:b")
	store.fail["get"], store.failGetFor = errIssueDB, "i2"
	if _, err := svc.Get(ctx, "i1"); !errors.Is(err, errIssueDB) {
		t.Errorf("a member fails: %v", err)
	}
	loop := newMemIssues()
	loop.put(issueOn(t, "a", "CVE-2026-0001"))
	loop.survivorLoop = true
	if _, err := app.NewIssueService(loop, fixedClock{}).Get(ctx, "a"); err == nil {
		t.Error("a loop in the merges is an error")
	}
}

// --- a case on an issue ----------------------------------------------------------------------

// tiesByCVE is Knowledge's ties, per CVE.
type tiesByCVE struct {
	by  map[string][]app.PSIRTTie
	err map[string]error
}

func (t *tiesByCVE) PSIRTTies(_ context.Context, cve string) ([]app.PSIRTTie, error) {
	return t.by[cve], t.err[cve]
}

// EDR-PSIRT-02 step I9: a new case founds its issue on its CVE, with the case's own id; a case
// opened on a CVE whose issue holds a second CVE reads both, and each exposure names its CVE.
func TestCase_OpenOnAnIssue(t *testing.T) {
	ctx := context.Background()
	w := newCaseWorld(t)
	issues := newMemIssues()
	w.svc.WithIssues(issues)
	c := w.open(t)
	if c.IssueID != domain.IssueID(c.ID) {
		t.Fatalf("issue = %q, case %q", c.IssueID, c.ID)
	}
	if i := issues.issues[c.IssueID]; len(i.Identifiers) != 1 || !i.Identifiers[0].Founding || i.Identifiers[0].Key != caseCVE || i.CreatedBy != "key:k1" {
		t.Fatalf("founded = %+v", i)
	}
	if e, _ := exposureOf(c, "p1", "rel-a", "pkg:generic/lib@1.0"); e.CVE != caseCVE {
		t.Fatalf("exposure CVE = %q", e.CVE)
	}

	// An issue with a second CVE and no case yet: the case is opened on it and reads both.
	w = newCaseWorld(t)
	issues = newMemIssues()
	held := issueOn(t, "iss-x", "CVE-2026-0005")
	_, _ = held.Join(domain.JoinInput{Kind: domain.IdentifierCVE, Key: caseCVE, Source: "person", Reason: "same flaw"}, "key:b", issueTime)
	issues.put(held)
	ties := &tiesByCVE{by: map[string][]app.PSIRTTie{
		caseCVE:         w.ties.ties,
		"CVE-2026-0005": {{ReleaseID: "rel-b", ProductID: "p2", ComponentKey: "name:lib", Kind: "alias", VersionStatus: "unknown"}},
	}}
	svc := app.NewCaseService(w.store, w.findings, &seqIDs{}, fixedClock{}).WithCandidates(ties).WithEstate(w.estate).WithIssues(issues)
	c, src, err := svc.Open(ctx, app.OpenCaseInput{CVE: caseCVE, Actor: "key:k1"})
	if err != nil || !src.CandidatesRead {
		t.Fatalf("Open: %v %+v", err, src)
	}
	if c.IssueID != "iss-x" || len(issues.issues) != 1 {
		t.Fatalf("issue = %q, issues %d", c.IssueID, len(issues.issues))
	}
	var cves []string
	for _, e := range c.Workstreams[1].Exposures {
		cves = append(cves, e.CVE)
	}
	if len(cves) != 2 || cves[0] != caseCVE || cves[1] != "CVE-2026-0005" {
		t.Fatalf("p2 exposures by CVE = %v", cves)
	}

	// Knowledge fails for the second CVE only: the read says so for the whole case.
	ties.err = map[string]error{"CVE-2026-0005": errors.New("knowledge down")}
	_, src, err = svc.Refresh(ctx, c.ID, "key:k1")
	if err != nil || src.CandidatesRead || src.CandidatesError != "knowledge down" {
		t.Fatalf("refresh = %+v %v", src, err)
	}
}

// Another writer founds the issue first: the case is opened on that one. Every failure of the
// issue layer stops the opening before a case is stored.
func TestCase_OpenOnAnIssueRacesAndFailures(t *testing.T) {
	ctx := context.Background()
	in := app.OpenCaseInput{CVE: caseCVE, Actor: "key:k1"}

	w := newCaseWorld(t)
	issues := newMemIssues()
	issues.takeOnCreate = "iss-first"
	w.svc.WithIssues(issues)
	c, _, err := w.svc.Open(ctx, in)
	if err != nil || c.IssueID != "iss-first" {
		t.Fatalf("race = %q %v", c.IssueID, err)
	}

	for name, set := range map[string]func(m *memIssues){
		"lookup":           func(m *memIssues) { m.fail["byIdentifier"] = errIssueDB },
		"create":           func(m *memIssues) { m.fail["create"] = errIssueDB },
		"cves":             func(m *memIssues) { m.put(issueOn(t, "iss-x", caseCVE)); m.fail["cves"] = errIssueDB },
		"taken, then gone": func(m *memIssues) { m.takeOnCreate = "-" },
	} {
		w := newCaseWorld(t)
		issues := newMemIssues()
		set(issues)
		w.svc.WithIssues(issues)
		if _, _, err := w.svc.Open(ctx, in); err == nil || w.store.saves != 0 {
			t.Errorf("%s: err %v, saves %d", name, err, w.store.saves)
		}
	}

	// The lookup fails only after the race: the opening fails too.
	w = newCaseWorld(t)
	w.svc.WithIssues(&racyIssues{memIssues: newMemIssues()})
	if _, _, err := w.svc.Open(ctx, in); !errors.Is(err, errIssueDB) {
		t.Errorf("lookup after the race: %v", err)
	}

	// A refused opening founds no issue.
	w = newCaseWorld(t)
	plain := newMemIssues()
	w.svc.WithIssues(plain)
	if _, _, err := w.svc.Open(ctx, app.OpenCaseInput{CVE: caseCVE}); !errors.Is(err, domain.ErrCaseInvalid) || len(plain.issues) != 0 {
		t.Errorf("refused opening: %v, issues %d", err, len(plain.issues))
	}

	// The rule opens on an issue too.
	w = newCaseWorld(t)
	plain = newMemIssues()
	w.svc.WithIssues(plain)
	verdict := domain.CaseRuleVerdict{Open: true, Trigger: domain.TriggerSeverity, Value: "critical 9.8", ReadFrom: "nvd"}
	c, err = w.svc.OpenByRule(ctx, caseCVE, domain.CaseRuleVersion{Version: 1}, verdict)
	if err != nil || c.IssueID != domain.IssueID(c.ID) || len(plain.issues) != 1 {
		t.Fatalf("by rule = %q %v", c.IssueID, err)
	}
	for name, op := range map[string]string{"lookup": "byIdentifier", "create": "create"} {
		w := newCaseWorld(t)
		failing := newMemIssues()
		failing.fail[op] = errIssueDB
		w.svc.WithIssues(failing)
		if _, err := w.svc.OpenByRule(ctx, caseCVE, domain.CaseRuleVersion{Version: 1}, verdict); !errors.Is(err, errIssueDB) {
			t.Errorf("by rule, %s fails: %v", name, err)
		}
	}
}

// racyIssues finds the identifier taken on create, and then cannot read who took it.
type racyIssues struct {
	*memIssues
	created bool
}

func (r *racyIssues) CreateIssue(_ context.Context, i domain.Issue) error {
	r.created = true
	return &app.IdentifierTakenError{Kind: domain.IdentifierCVE, Key: i.Identifiers[0].Key, Issue: "someone"}
}

func (r *racyIssues) IssueByIdentifier(ctx context.Context, kind, key string) (domain.IssueID, bool, error) {
	if r.created {
		return "", false, errIssueDB
	}
	return r.memIssues.IssueByIdentifier(ctx, kind, key)
}

// References passes the store's answer through (PSIRT-RETAIN-1).
func TestIssue_References(t *testing.T) {
	st := newMemIssues()
	st.issues["iss-1"] = domain.Issue{ID: "iss-1", Identifiers: []domain.IssueIdentifier{
		{Kind: domain.IdentifierCVE, Key: "CVE-2026-0001", Founding: true},
		{Kind: domain.IdentifierAdvisory, Key: "ADV-1", Source: "redhat"},
	}}
	svc := app.NewIssueService(st, fixedClock{})
	refs, err := svc.References(context.Background())
	if err != nil || len(refs.CVEs) != 1 || refs.CVEs[0] != "CVE-2026-0001" || len(refs.Advisories) != 1 || refs.Advisories[0] != (app.AdvisoryRef{Source: "redhat", Key: "ADV-1"}) {
		t.Fatalf("references = %+v, %v", refs, err)
	}
	st.fail["refs"] = errors.New("db down")
	if _, err := svc.References(context.Background()); err == nil {
		t.Fatal("a store failure must be returned")
	}
}
