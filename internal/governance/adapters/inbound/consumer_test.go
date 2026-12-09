package inbound_test

import (
	"context"
	"testing"
	"time"

	"github.com/themis-project/themis/internal/governance/adapters/inbound"
	"github.com/themis-project/themis/internal/governance/app"
	"github.com/themis-project/themis/internal/governance/domain"
	"github.com/themis-project/themis/internal/kernel/event"
	"github.com/themis-project/themis/internal/kernel/value"
)

// mkEnv wraps an event type + payload in the kernel Envelope the consumer now handles
// (M5 EB-02). The other envelope fields are transport metadata the ACL does not read.
func mkEnv(typ string, payload []byte) event.Envelope {
	return event.Envelope{Type: typ, Payload: payload}
}

// --- minimal in-memory repo (drives the real FindingService) -------------------------

type memRepo struct {
	lastBand    string
	lastFixes   []app.FixedVersion
	lastSignals domain.ExploitSignals
	byID        map[domain.FindingID]domain.Finding
	order       []domain.FindingID
	baseScores  map[string]int

	retired              map[string]string
	restored             map[string]bool
	lastVerdictRelease   string
	lastVerdictFaultline string
	lastVerdict          domain.MatchedComponent
}

func (r *memRepo) SetBaseScore(_ context.Context, fl string, score int) error {
	if r.baseScores == nil {
		r.baseScores = map[string]int{}
	}
	r.baseScores[fl] = score
	return nil
}

func (r *memRepo) SetSignals(_ context.Context, faultlineID string, sig domain.ExploitSignals) error {
	r.lastSignals = sig
	return nil
}

func (r *memRepo) SetComponentVerdict(_ context.Context, releaseID, faultlineID string, comp domain.MatchedComponent) error {
	r.lastVerdictRelease, r.lastVerdictFaultline, r.lastVerdict = releaseID, faultlineID, comp
	return nil
}

// retired records withdrawals so a test can assert the consumer dispatched one (KN-SCAN-4(b)).
func (r *memRepo) RetireComponent(_ context.Context, releaseID, faultlineID, purl, reason string, _ time.Time) error {
	if r.retired == nil {
		r.retired = map[string]string{}
	}
	r.retired[releaseID+"|"+faultlineID+"|"+purl] = reason
	return nil
}

// restored records restores so a test can assert the consumer dispatched one (D10).
func (r *memRepo) RestoreComponent(_ context.Context, releaseID, faultlineID, purl string) error {
	if r.restored == nil {
		r.restored = map[string]bool{}
	}
	r.restored[releaseID+"|"+faultlineID+"|"+purl] = true
	return nil
}

func (r *memRepo) SetBandAndFixes(_ context.Context, findingID, band string, fixes []app.FixedVersion) error {
	r.lastBand = band
	r.lastFixes = fixes
	return nil
}

func newMemRepo() *memRepo { return &memRepo{byID: map[domain.FindingID]domain.Finding{}} }

func (r *memRepo) seed(f domain.Finding) {
	if _, ok := r.byID[f.ID()]; !ok {
		r.order = append(r.order, f.ID())
	}
	r.byID[f.ID()] = f
}

func clone(f domain.Finding) domain.Finding {
	return domain.ReconstituteFinding(f.ID(), f.ReleaseID(), f.FaultlineID(), f.CVE(),
		f.Components(), f.Stage(), f.Proposals(), f.Positions(), f.Version())
}

func (r *memRepo) GetByKey(_ context.Context, rel, fl string) (domain.Finding, bool, error) {
	for _, id := range r.order {
		if f := r.byID[id]; f.ReleaseID() == rel && f.FaultlineID() == fl {
			return clone(f), true, nil
		}
	}
	return domain.Finding{}, false, nil
}

func (r *memRepo) GetByID(_ context.Context, id domain.FindingID) (domain.Finding, error) {
	f, ok := r.byID[id]
	if !ok {
		return domain.Finding{}, errNotFound
	}
	return clone(f), nil
}

func (r *memRepo) FindingsByFaultline(_ context.Context, fl string) ([]domain.FindingID, error) {
	var out []domain.FindingID
	for _, id := range r.order {
		if r.byID[id].FaultlineID() == fl {
			out = append(out, id)
		}
	}
	return out, nil
}

func (r *memRepo) Save(_ context.Context, f domain.Finding, _ bool, _ int, _ []app.OutboxNote) error {
	r.seed(f)
	return nil
}

var errNotFound = errNotFoundType("not found")

type errNotFoundType string

func (e errNotFoundType) Error() string { return string(e) }

type ids struct{ n int }

func (g *ids) NewID() string { g.n++; return "id-x" }

type clk struct{}

func (clk) Now() time.Time { return time.Unix(1_700_000_000, 0).UTC() }

func consumer(repo *memRepo) *inbound.Consumer {
	svc := app.NewFindingService(repo, &ids{}, clk{})
	return inbound.NewConsumer(app.NewCoordinator(svc))
}

// --- tests ---------------------------------------------------------------------------

func TestConsumer_ComponentMatched(t *testing.T) {
	repo := newMemRepo()
	// A payload shaped like Knowledge's ComponentMatched (PascalCase keys, no json tags).
	payload := []byte(`{"FaultlineID":"fl-1","CVE":"CVE-2024-1","ReleaseID":"rel-1",
		"Components":[{"PURL":"pkg:apk/openssl@3","Name":"openssl","Version":"3","Ecosystem":"Alpine","DetectionOrigin":"scanner/trivy"}]}`)
	if err := consumer(repo).Handle(context.Background(), mkEnv("knowledge.component_matched", payload)); err != nil {
		t.Fatalf("handle: %v", err)
	}
	if len(repo.order) != 1 {
		t.Fatalf("expected a Finding, got %d", len(repo.order))
	}
	f := repo.byID[repo.order[0]]
	if f.ReleaseID() != "rel-1" || f.FaultlineID() != "fl-1" || len(f.Components()) != 1 || f.Components()[0].PURL != "pkg:apk/openssl@3" {
		t.Errorf("finding = %+v", f)
	}
	// KN-SCAN-2: origin is carried, never re-derived — Governance's answer to "which engine
	// found this" is whatever Knowledge said.
	if f.Components()[0].DetectionOrigin != "scanner/trivy" {
		t.Errorf("detection origin = %q, want scanner/trivy", f.Components()[0].DetectionOrigin)
	}
}

// The verdict rides ComponentMatched additively and the change event dispatches to the
// mirror (EDR-VERDICT-01 D5): Governance stores what Knowledge concluded, verbatim, and
// re-derives nothing.
func TestConsumer_ComponentMatchedCarriesVerdict(t *testing.T) {
	repo := newMemRepo()
	payload := []byte(`{"FaultlineID":"fl-1","CVE":"CVE-2025-47273","ReleaseID":"rel-1",
		"Components":[{"PURL":"pkg:pypi/setuptools@39.2.0","Name":"setuptools","Version":"39.2.0","Ecosystem":"pypi",
		"VerdictState":"cleared_vendor_fix","VerdictGrade":"observed","VerdictReason":"vendor fix present",
		"VerdictReasonCode":"vendor_fix_present"}]}`)
	if err := consumer(repo).Handle(context.Background(), mkEnv("knowledge.component_matched", payload)); err != nil {
		t.Fatalf("handle: %v", err)
	}
	c := repo.byID[repo.order[0]].Components()[0]
	if c.VerdictState != "cleared_vendor_fix" || c.VerdictGrade != "observed" || c.VerdictReason != "vendor fix present" {
		t.Errorf("component verdict = %q/%q/%q, want the mirrored clearance", c.VerdictState, c.VerdictGrade, c.VerdictReason)
	}
	// The closed reason code rides with the verdict, as stated (EDR-PSIRT-02 O8).
	if c.VerdictReasonCode != "vendor_fix_present" {
		t.Errorf("reason code = %q, want vendor_fix_present", c.VerdictReasonCode)
	}
}

func TestConsumer_ComponentVerdictChanged(t *testing.T) {
	repo := newMemRepo()
	payload := []byte(`{"FaultlineID":"fl-1","CVE":"CVE-2025-47273","ReleaseID":"rel-1",
		"Component":{"PURL":"pkg:pypi/setuptools@39.2.0","Name":"setuptools","Version":"39.2.0","Ecosystem":"pypi",
		"VerdictState":"cleared_vendor_fix","VerdictGrade":"inferred","VerdictReason":"matched to python-setuptools at the distro version",
		"VerdictReasonCode":"vendor_fix_present"}}`)
	if err := consumer(repo).Handle(context.Background(), mkEnv("knowledge.component_verdict_changed", payload)); err != nil {
		t.Fatalf("handle: %v", err)
	}
	if repo.lastVerdictRelease != "rel-1" || repo.lastVerdictFaultline != "fl-1" {
		t.Errorf("mirror keyed to %s/%s, want rel-1/fl-1", repo.lastVerdictRelease, repo.lastVerdictFaultline)
	}
	if repo.lastVerdict.VerdictState != "cleared_vendor_fix" || repo.lastVerdict.VerdictGrade != "inferred" {
		t.Errorf("mirrored verdict = %+v, want the inferred clearance", repo.lastVerdict)
	}
	if repo.lastVerdict.VerdictReasonCode != "vendor_fix_present" {
		t.Errorf("mirrored reason code = %q, want vendor_fix_present", repo.lastVerdict.VerdictReasonCode)
	}
}

func TestConsumer_FaultlineEnriched(t *testing.T) {
	repo := newMemRepo()
	f, _ := domain.NewFinding("fnd-1", "rel-1", "fl-1", "CVE-1")
	repo.seed(f)
	payload := []byte(`{"FaultlineID":"fl-1","CVE":"CVE-1","Severity":"high","KEV":false,"ExploitPublic":false}`)
	if err := consumer(repo).Handle(context.Background(), mkEnv("knowledge.faultline_enriched", payload)); err != nil {
		t.Fatalf("handle: %v", err)
	}
	got := repo.byID["fnd-1"]
	if len(got.Proposals()) != 1 || got.Proposals()[0].Stance() != domain.StanceAffected {
		t.Errorf("proposals = %+v", got.Proposals())
	}
}

func TestConsumer_FaultlineEnriched_Applicability(t *testing.T) {
	repo := newMemRepo()
	f, _ := domain.NewFinding("fnd-1", "rel-1", "fl-1", "CVE-1")
	// The el8 version places the release, so the statement's scope below can cover it
	// (EDR-VEX-02 D6).
	if _, err := f.AbsorbComponent(domain.MatchedComponent{
		PURL: "pkg:rpm/openssl@1.0.2", Name: "openssl", Version: "1.0.2k-16.el8_10",
	}); err != nil {
		t.Fatalf("absorb: %v", err)
	}
	repo.seed(f)
	// A vendor not_affected statement on the wire (EDR-VEX-01 D5) is decoded and drives a system
	// not_affected Proposal on the covered Finding (D4). Severity is low, so this is the only one.
	// The `Scope` field rides the same payload (EDR-VEX-02 D5) and must survive decoding, or the
	// statement would read as unplaceable and be blocked.
	payload := []byte(`{"FaultlineID":"fl-1","CVE":"CVE-1","Severity":"low","Applicabilities":[{"Package":"openssl","Status":"not_affected","Justification":"vulnerable_code_not_present","Scope":{"Family":"enterprise-linux","Major":"8"}}]}`)
	if err := consumer(repo).Handle(context.Background(), mkEnv("knowledge.faultline_enriched", payload)); err != nil {
		t.Fatalf("handle: %v", err)
	}
	got := repo.byID["fnd-1"]
	if len(got.Proposals()) != 1 || got.Proposals()[0].Stance() != domain.StanceNotAffected {
		t.Errorf("proposals = %+v, want one system not_affected", got.Proposals())
	}
}

func TestConsumer_FaultlineSuperseded(t *testing.T) {
	repo := newMemRepo()
	f, _ := domain.NewFinding("fnd-1", "rel-1", "fl-1", "CVE-1")
	repo.seed(f)
	payload := []byte(`{"FaultlineID":"fl-1","CVE":"CVE-1"}`)
	if err := consumer(repo).Handle(context.Background(), mkEnv("knowledge.faultline_superseded", payload)); err != nil {
		t.Fatalf("handle: %v", err)
	}
	got := repo.byID["fnd-1"]
	if len(got.Proposals()) != 1 || got.Proposals()[0].Stance() != domain.StanceNotAffected {
		t.Errorf("proposals = %+v", got.Proposals())
	}
}

// TRUST-4: the Trust field on the superseded payload must survive the DTO and reach the raised
// proposal's evidence class. Decoding it into a field nothing reads would look identical from
// the outside, so this asserts the value that policy actually gates on.
//
// The empty case is the wire-compatibility contract: an event predating the field must keep
// reading as Observed, or replaying old bus rows would retroactively bar auto-acceptance.
func TestConsumer_FaultlineSupersededCarriesTrustToTheProposal(t *testing.T) {
	for _, tc := range []struct {
		name, payload string
		want          value.TrustClass
	}{
		{"asserted rides the wire", `{"FaultlineID":"fl-1","CVE":"CVE-1","Trust":"asserted"}`, value.TrustAsserted},
		{"observed rides the wire", `{"FaultlineID":"fl-1","CVE":"CVE-1","Trust":"observed"}`, value.TrustObserved},
		{"absent falls back to observed", `{"FaultlineID":"fl-1","CVE":"CVE-1"}`, value.TrustObserved},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := newMemRepo()
			f, _ := domain.NewFinding("fnd-1", "rel-1", "fl-1", "CVE-1")
			repo.seed(f)
			if err := consumer(repo).Handle(context.Background(),
				mkEnv("knowledge.faultline_superseded", []byte(tc.payload))); err != nil {
				t.Fatalf("handle: %v", err)
			}
			props := repo.byID["fnd-1"].Proposals()
			if len(props) != 1 {
				t.Fatalf("proposals = %d, want 1", len(props))
			}
			if got := props[0].EvidenceTrust(); got != tc.want {
				t.Errorf("EvidenceTrust = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestConsumer_UnknownTypeIgnored(t *testing.T) {
	repo := newMemRepo()
	if err := consumer(repo).Handle(context.Background(), mkEnv("knowledge.something_else", []byte(`{}`))); err != nil {
		t.Errorf("unknown type should be ignored, got %v", err)
	}
	if len(repo.order) != 0 {
		t.Error("unknown event must not create a Finding")
	}
}

func TestConsumer_MalformedPayloads(t *testing.T) {
	repo := newMemRepo()
	c := consumer(repo)
	for _, evt := range []string{"knowledge.component_matched", "knowledge.component_verdict_changed", "knowledge.faultline_enriched", "knowledge.faultline_superseded"} {
		if err := c.Handle(context.Background(), mkEnv(evt, []byte("{not json"))); err == nil {
			t.Errorf("%s: malformed payload should error", evt)
		}
	}
}

// KN-SCAN-4(b): the retirement event reaches the repository through the coordinator, and
// nothing else happens — no Finding loaded, no Position touched.
func TestConsumer_ComponentRetired(t *testing.T) {
	repo := newMemRepo()
	payload := []byte(`{"FaultlineID":"fl-1","CVE":"CVE-2023-31122","ReleaseID":"rel-1",
		"PURL":"app:httpd@2.4.37","Reason":"duplicate_identity"}`)
	if err := consumer(repo).Handle(context.Background(), mkEnv("knowledge.component_retired", payload)); err != nil {
		t.Fatalf("handle: %v", err)
	}
	if got := repo.retired["rel-1|fl-1|app:httpd@2.4.37"]; got != "duplicate_identity" {
		t.Errorf("retired = %q, want duplicate_identity; map=%v", got, repo.retired)
	}
}

// EDR-VEX-02 D2: a statement whose scope does NOT cover the release raises no Proposal, so it
// cannot clear the Finding — the block is structural, since a Proposal is the only thing that
// can. The measured case: a Rocky 8.10 estate shown "not affected in Red Hat Enterprise Linux 7".
func TestConsumer_FaultlineEnriched_ApplicabilityScopeMismatchRaisesNothing(t *testing.T) {
	repo := newMemRepo()
	f, _ := domain.NewFinding("fnd-1", "rel-1", "fl-1", "CVE-1")
	if _, err := f.AbsorbComponent(domain.MatchedComponent{
		PURL: "pkg:rpm/openssl@1.0.2", Name: "openssl", Version: "1.0.2k-16.el8_10",
	}); err != nil {
		t.Fatalf("absorb: %v", err)
	}
	repo.seed(f)
	for _, tc := range []struct {
		name, scope string
	}{
		{"different major — the measured RHEL 7 case", `{"Family":"enterprise-linux","Major":"7"}`},
		{"different product — OpenShift Pipelines", `{"Family":"openshift_pipelines","Major":"1"}`},
		{"unreadable scope — epistemic uncertainty, also blocked", `{"Family":"","Major":""}`},
		{"scope absent entirely — an older payload", `null`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo.byID["fnd-1"] = f // reset
			payload := []byte(`{"FaultlineID":"fl-1","CVE":"CVE-1","Severity":"low","Applicabilities":[{"Package":"openssl","Status":"not_affected","Justification":"vulnerable_code_not_present","Scope":` + tc.scope + `}]}`)
			if err := consumer(repo).Handle(context.Background(), mkEnv("knowledge.faultline_enriched", payload)); err != nil {
				t.Fatalf("handle: %v", err)
			}
			for _, p := range repo.byID["fnd-1"].Proposals() {
				if p.Stance() == domain.StanceNotAffected {
					t.Errorf("a scope-mismatched statement raised %+v — it must not be usable for disposition", p)
				}
			}
		})
	}
}

// ReleaseScope is the WIDE release evidence (EDR-VEX-02 D12). The zero scope means the release
// does not resolve, which reproduces the pre-D12 behaviour — so these consumer tests keep
// asserting exactly what they asserted before.
func (r *memRepo) ReleaseScope(_ context.Context, _ string) (value.ProductScope, error) {
	return value.ProductScope{}, nil
}

// EDR-VEX-02 D13–D15 on the wire: a `fixed` statement with its advisory and build decodes and
// raises nothing; only `not_affected` is a premise for a proposal.
func TestConsumer_FaultlineEnriched_FixedStatementRaisesNothing(t *testing.T) {
	repo := newMemRepo()
	f, _ := domain.NewFinding("fnd-1", "rel-1", "fl-1", "CVE-1")
	if _, err := f.AbsorbComponent(domain.MatchedComponent{PURL: "pkg:rpm/git-lfs@2.13.3", Name: "git-lfs", Version: "2.13.3-2.el8"}); err != nil {
		t.Fatalf("absorb: %v", err)
	}
	repo.seed(f)
	payload := []byte(`{"FaultlineID":"fl-1","CVE":"CVE-1","Severity":"low","Applicabilities":[{"Package":"git-lfs","Status":"fixed","Justification":"Red Hat: fixed in git-lfs-0:2.13.3-3.el8_6 (RHSA-2022:7129)","Advisory":"RHSA-2022:7129","FixedVersion":"git-lfs-0:2.13.3-3.el8_6","Scope":{"Family":"enterprise-linux","Major":"8"}}]}`)
	if err := consumer(repo).Handle(context.Background(), mkEnv("knowledge.faultline_enriched", payload)); err != nil {
		t.Fatalf("handle: %v", err)
	}
	if got := repo.byID["fnd-1"]; len(got.Proposals()) != 0 {
		t.Errorf("a fixed statement must raise nothing; got %+v", got.Proposals())
	}
}

// KN-RANGE-ECO-1: the statements on the wire reach the version-range rule. The flat union
// alone would hold a Go component inside an Oracle range; with the statements the rule clears it.
func TestConsumer_FaultlineEnriched_RangeStatementsReachTheRule(t *testing.T) {
	repo := newMemRepo()
	f, _ := domain.NewFinding("fnd-1", "rel-1", "fl-1", "CVE-2019-17596")
	_, _ = f.AbsorbComponent(domain.MatchedComponent{PURL: "pkg:golang/stdlib@1.27.1", Name: "stdlib", Version: "go1.27.1", Ecosystem: "golang"})
	repo.seed(f)
	payload := []byte(`{"FaultlineID":"fl-1","CVE":"CVE-2019-17596","Severity":"high","RangeTrust":"observed",
		"AffectedRanges":["<1.13.2","<21.1.1.1.0"],
		"RangeStatements":[{"Ecosystem":"go","Package":"stdlib","Range":"<1.13.2"},{"Ecosystem":"oracle","Package":"weblogic","Range":"<21.1.1.1.0"}]}`)
	if err := consumer(repo).Handle(context.Background(), mkEnv("knowledge.faultline_enriched", payload)); err != nil {
		t.Fatalf("handle: %v", err)
	}
	var rangeProposal bool
	for _, p := range repo.byID["fnd-1"].Proposals() {
		if p.Stance() == domain.StanceNotAffected && p.Proposer().Kind == domain.ActorSystem {
			rangeProposal = true
		}
	}
	if !rangeProposal {
		t.Fatalf("no version-range not_affected proposal; proposals = %+v", repo.byID["fnd-1"].Proposals())
	}
}

// EDR-REMEDIATION-01 D5: the enrichment's KEV due date and ransomware flag reach the Finding's
// signals; an older payload without them reads as not stated.
func TestConsumer_FaultlineEnriched_KEVDetail(t *testing.T) {
	repo := newMemRepo()
	f, _ := domain.NewFinding("fnd-1", "rel-1", "fl-1", "CVE-1")
	repo.seed(f)
	payload := []byte(`{"FaultlineID":"fl-1","CVE":"CVE-1","Severity":"high","KEV":true,"KEVDue":"2024-03-26T00:00:00Z","KEVRansomware":true}`)
	if err := consumer(repo).Handle(context.Background(), mkEnv("knowledge.faultline_enriched", payload)); err != nil {
		t.Fatalf("handle: %v", err)
	}
	if s := repo.lastSignals; !s.KEV || !s.KEVRansomware || s.KEVDue.Format("2006-01-02") != "2024-03-26" {
		t.Errorf("signals = %+v", s)
	}
	old := []byte(`{"FaultlineID":"fl-1","CVE":"CVE-1","Severity":"high","KEV":true}`)
	if err := consumer(repo).Handle(context.Background(), mkEnv("knowledge.faultline_enriched", old)); err != nil {
		t.Fatalf("handle old: %v", err)
	}
	if s := repo.lastSignals; s.KEVRansomware || !s.KEVDue.IsZero() {
		t.Errorf("an older payload must read as not stated: %+v", s)
	}
}

// fixNotices records what the coordinator handed the notice store (EDR-INCIDENT-01 D1).
type fixNotices struct{ recorded []app.FixNotice }

func (f *fixNotices) RecordFixNotices(_ context.Context, n []app.FixNotice) error {
	f.recorded = append(f.recorded, n...)
	return nil
}
func (f *fixNotices) PendingFixNotices(context.Context, int) ([]app.FixNotice, error) {
	return nil, nil
}
func (f *fixNotices) MarkFixNoticesAnnounced(context.Context, string, []app.FixNotice, app.OutboxNote) error {
	return nil
}

// knowledge.fix_published.v1 is decoded onto the notice store: the occurrence's key, the package
// the bounds were selected by, one notice per new bound, the advisories, and when.
func TestConsumer_FixPublished(t *testing.T) {
	notices := &fixNotices{}
	c := inbound.NewConsumer(app.NewCoordinator(app.NewFindingService(newMemRepo(), &ids{}, clk{})).WithFixNotices(notices))
	payload := []byte(`{"FaultlineID":"fl-1","CVE":"CVE-2026-1","ReleaseID":"rel-1",
		"Component":{"PURL":"pkg:rpm/redhat/kernel@4.18.0-553.el8_10","Name":"kernel","Version":"4.18.0-553.el8_10","Ecosystem":"rpm","VerdictState":"open"},
		"Package":"kernel","Ecosystem":"rpm","Fixes":["0:4.18.0-553.72.1.el8_10","0:4.18.0-553.80.1.el8_10"],
		"Advisories":["RHSA-2026:0001"],"OccurredAt":"2026-11-02T10:00:00Z"}`)
	if err := c.Handle(context.Background(), mkEnv("knowledge.fix_published", payload)); err != nil {
		t.Fatalf("handle: %v", err)
	}
	if len(notices.recorded) != 2 {
		t.Fatalf("notices = %+v, want 2", notices.recorded)
	}
	n := notices.recorded[1]
	if n.ReleaseID != "rel-1" || n.FaultlineID != "fl-1" || n.CVE != "CVE-2026-1" || n.PURL != "pkg:rpm/redhat/kernel@4.18.0-553.el8_10" ||
		n.Package != "kernel" || n.Ecosystem != "rpm" || n.Fix != "0:4.18.0-553.80.1.el8_10" || len(n.Advisories) != 1 ||
		!n.LearnedAt.Equal(time.Date(2026, 11, 2, 10, 0, 0, 0, time.UTC)) {
		t.Errorf("notice = %+v", n)
	}
	if err := c.Handle(context.Background(), mkEnv("knowledge.fix_published", []byte(`{nope`))); err == nil {
		t.Error("malformed payload must be an error (retried), not a drop")
	}
	if !inbound.Subscription.InInterest("knowledge.fix_published") {
		t.Error("fix_published must be in the interest set")
	}
}

type cycleTriggers struct {
	got    [][4]string
	closed [][]string
}

func (c *cycleTriggers) MarkRebuildCyclesClosed(_ context.Context, ids []string) (bool, error) {
	c.closed = append(c.closed, ids)
	return false, nil
}

func (c *cycleTriggers) RecordRebuildTrigger(_ context.Context, id, source, typ, release string) error {
	c.got = append(c.got, [4]string{id, source, typ, release})
	return nil
}

// communication.rebuild_cycle_closed.v1 (EDR-REBUILD-01 D21) becomes a rebuild trigger under the
// id of the envelope, and it rides Governance's second binding, the Communication stream.
func TestConsumer_RebuildCycleClosed(t *testing.T) {
	rec := &cycleTriggers{}
	c := inbound.NewConsumer(app.NewCoordinator(app.NewFindingService(newMemRepo(), &ids{}, clk{})).WithRebuildTriggers(rec))
	env := mkEnv("communication.rebuild_cycle_closed", []byte(`{"cycle_id":7,"release_id":"rel-1","state":"succeeded","decision_id":"dec-1","joined_decision_ids":["dec-2"]}`))
	env.ID = "ev-1"
	if err := c.Handle(context.Background(), env); err != nil {
		t.Fatalf("handle: %v", err)
	}
	if len(rec.got) != 1 || rec.got[0] != [4]string{env.ID, "communication", "cycle_closed", "rel-1"} ||
		len(rec.closed) != 1 || len(rec.closed[0]) != 2 || rec.closed[0][0] != "dec-1" || rec.closed[0][1] != "dec-2" {
		t.Fatalf("recorded = %v closed = %v", rec.got, rec.closed)
	}
	if err := c.Handle(context.Background(), mkEnv("communication.rebuild_cycle_closed", []byte(`{nope`))); err == nil {
		t.Error("malformed payload must be an error (retried), not a drop")
	}
	s := inbound.CommunicationSubscription
	if s.Consumer != "governance" || s.Stream != "communication" || len(s.Interest) != 1 || !s.InInterest("communication.rebuild_cycle_closed") {
		t.Errorf("subscription = %+v", s)
	}
}

// EDR-EVIDENCE-01 D10: the restore event reaches the repository; a malformed one is retried.
func TestConsumer_ComponentRestored(t *testing.T) {
	repo := newMemRepo()
	payload := []byte(`{"FaultlineID":"fl-1","CVE":"CVE-2026-1","ReleaseID":"rel-1","PURL":"pkg:rpm/redhat/nss@3.90.0-6.el8_9","OccurredAt":"2026-12-09T00:00:00Z"}`)
	if err := consumer(repo).Handle(context.Background(), mkEnv("knowledge.component_restored", payload)); err != nil {
		t.Fatalf("handle: %v", err)
	}
	if !repo.restored["rel-1|fl-1|pkg:rpm/redhat/nss@3.90.0-6.el8_9"] {
		t.Errorf("restored = %v", repo.restored)
	}
	if err := consumer(repo).Handle(context.Background(), mkEnv("knowledge.component_restored", []byte("{not json"))); err == nil {
		t.Error("malformed restore should error")
	}
}
