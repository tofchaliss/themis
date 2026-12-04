package app_test

// The on-demand gather (G-AI-1's explicit half): one CVE, every wired source, ordinary
// Proposals. Same fold path as the sweeps — these tests mirror backfill_test's harness.

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/themis-project/themis/internal/kernel/value"
	"github.com/themis-project/themis/internal/knowledge/app"
	"github.com/themis-project/themis/internal/knowledge/domain"
)

type gatherSrc struct {
	facts app.CVEFacts
	err   error
	calls int
}

func (g *gatherSrc) VulnsForCVE(context.Context, value.CVEID) (app.CVEFacts, error) {
	g.calls++
	return g.facts, g.err
}

func TestGatherCVE_FoldsWhatSourcesReturn(t *testing.T) {
	repo := newRepo()
	found := &gatherSrc{facts: app.CVEFacts{Proposal: proposalFor(t, "CVE-2026-0001", "nvd"), Found: true}}
	empty := &gatherSrc{} // a source with nothing is an honest answer, not a failure
	s := app.NewGatherService(foldSvc(repo),
		app.GatherSource{Name: "nvd", Src: found},
		app.GatherSource{Name: "quiet", Src: empty})

	res, err := s.GatherCVE(context.Background(), "CVE-2026-0001")
	if err != nil {
		t.Fatalf("gather: %v", err)
	}
	if res.CVE != "CVE-2026-0001" || res.FaultlineID == "" {
		t.Fatalf("result = %+v, want a card created", res)
	}
	if len(res.Sources) != 2 || !res.Sources[0].Found || !res.Sources[0].Recorded || res.Sources[1].Found {
		t.Errorf("sources = %+v", res.Sources)
	}

	// A second gather of the same facts is a restatement: found, not recorded.
	res2, err := s.GatherCVE(context.Background(), "CVE-2026-0001")
	if err != nil {
		t.Fatal(err)
	}
	if !res2.Sources[0].Found || res2.Sources[0].Recorded {
		t.Errorf("restatement = %+v, want found but not recorded", res2.Sources[0])
	}
}

func TestGatherCVE_WithdrawnRetiresAndSourceErrorsAreReported(t *testing.T) {
	repo := newRepo()
	dead := &gatherSrc{err: errors.New("nvd down")}
	withdrawn := &gatherSrc{facts: app.CVEFacts{Withdrawn: true}}
	s := app.NewGatherService(foldSvc(repo),
		app.GatherSource{Name: "dead", Src: dead},
		app.GatherSource{Name: "nvd", Src: withdrawn})

	res, err := s.GatherCVE(context.Background(), "CVE-2026-0002")
	if err != nil {
		t.Fatalf("gather: %v", err)
	}
	if res.Sources[0].Err == "" || res.Sources[0].Found {
		t.Errorf("dead source = %+v, want reported error", res.Sources[0])
	}
	if !res.Sources[1].Withdrawn {
		t.Errorf("withdrawn source = %+v", res.Sources[1])
	}
}

func TestGatherCVE_InvalidAndEnabled(t *testing.T) {
	s := app.NewGatherService(foldSvc(newRepo()), app.GatherSource{Name: "nvd", Src: &gatherSrc{}})
	if _, err := s.GatherCVE(context.Background(), "not-a-cve"); !errors.Is(err, app.ErrInvalidCVE) {
		t.Errorf("invalid cve err = %v", err)
	}
	if !s.Enabled() {
		t.Error("a service with a source must be enabled")
	}
	if app.NewGatherService(nil).Enabled() {
		t.Error("no sources must read disabled")
	}
	var nilSvc *app.GatherService
	if nilSvc.Enabled() {
		t.Error("nil service must read disabled")
	}
}

// A store failure is fatal — the gather must not claim to have recorded what it could not.
func TestGatherCVE_StoreFailuresAreFatal(t *testing.T) {
	broken := newRepo()
	broken.saveErr = errors.New("db down")
	s := app.NewGatherService(foldSvc(broken),
		app.GatherSource{Name: "nvd", Src: &gatherSrc{facts: app.CVEFacts{Proposal: proposalFor(t, "CVE-2026-0003", "nvd"), Found: true}}})
	if _, err := s.GatherCVE(context.Background(), "CVE-2026-0003"); err == nil {
		t.Error("fold store failure must be fatal")
	}

	// And the supersede path: withdrawn + a card present + failing save.
	seeded := newRepo()
	preSeed := app.NewGatherService(foldSvc(seeded),
		app.GatherSource{Name: "nvd", Src: &gatherSrc{facts: app.CVEFacts{Proposal: proposalFor(t, "CVE-2026-0004", "nvd"), Found: true}}})
	if _, err := preSeed.GatherCVE(context.Background(), "CVE-2026-0004"); err != nil {
		t.Fatal(err)
	}
	seeded.saveErr = errors.New("db down")
	s2 := app.NewGatherService(foldSvc(seeded),
		app.GatherSource{Name: "nvd", Src: &gatherSrc{facts: app.CVEFacts{Withdrawn: true}}})
	if _, err := s2.GatherCVE(context.Background(), "CVE-2026-0004"); err == nil {
		t.Error("supersede store failure must be fatal")
	}
}

// vendorSrc is a per-CVE vendor source (the Red Hat shape): several Proposals per CVE, or none.
type vendorSrc struct {
	props []app.ProposalFor
	err   error
	calls int
}

func (v *vendorSrc) FetchCVE(context.Context, string) ([]app.ProposalFor, error) {
	v.calls++
	return v.props, v.err
}

// EDR-INCIDENT-01 D4: a vendor source rides the gather. Several Proposals fold as one found
// source (recorded while any of them is new); an empty answer is "not tracked", not a failure; a
// dead vendor is reported, not fatal; a store fault IS fatal; and vendor sources alone enable it.
func TestGatherCVE_VendorSources(t *testing.T) {
	repo := newRepo()
	redhat := &vendorSrc{props: []app.ProposalFor{proposalFor(t, "CVE-2026-0010", "redhat"), proposalFor(t, "CVE-2026-0010", "redhat-vex")}}
	s := app.NewGatherService(foldSvc(repo), app.GatherSource{Name: "nvd", Src: &gatherSrc{}}).
		WithVendorSources(app.GatherVendorSource{Name: "redhat", Src: redhat},
			app.GatherVendorSource{Name: "quiet", Src: &vendorSrc{}},
			app.GatherVendorSource{Name: "dead", Src: &vendorSrc{err: errors.New("hydra down")}})
	res, err := s.GatherCVE(context.Background(), "CVE-2026-0010")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Sources) != 4 || res.FaultlineID == "" {
		t.Fatalf("result = %+v, want 4 sources and a card", res)
	}
	if rh := res.Sources[1]; rh.Source != "redhat" || !rh.Found || !rh.Recorded || rh.Err != "" {
		t.Errorf("redhat = %+v", rh)
	}
	if q := res.Sources[2]; q.Found || q.Recorded || q.Err != "" {
		t.Errorf("quiet vendor = %+v, want an honest nothing", q)
	}
	if d := res.Sources[3]; d.Err == "" || d.Found {
		t.Errorf("dead vendor = %+v, want the error reported", d)
	}
	// A restatement: found, not recorded.
	res2, err := s.GatherCVE(context.Background(), "CVE-2026-0010")
	if err != nil || !res2.Sources[1].Found || res2.Sources[1].Recorded {
		t.Errorf("restatement = %+v err=%v", res2.Sources[1], err)
	}
	if redhat.calls != 2 {
		t.Errorf("vendor consulted %d times, want 2", redhat.calls)
	}
	// Vendor sources alone enable the gather.
	if !app.NewGatherService(foldSvc(newRepo())).WithVendorSources(app.GatherVendorSource{Name: "redhat", Src: redhat}).Enabled() {
		t.Error("a vendor-only gather must be enabled")
	}
	// A store fault is fatal.
	broken := newRepo()
	broken.saveErr = errors.New("db down")
	if _, err := app.NewGatherService(foldSvc(broken)).WithVendorSources(app.GatherVendorSource{Name: "redhat", Src: redhat}).
		GatherCVE(context.Background(), "CVE-2026-0010"); err == nil {
		t.Error("fold store failure must be fatal")
	}
}

// rangeOnly is what a gap source returns: a Proposal that states a range for a named product
// and nothing else.
func rangeOnly(t *testing.T, cveID, source, pkg, rng string) app.CVEFacts {
	t.Helper()
	p, err := domain.NewVulnFactsProposal(source, time.Unix(1_700_000_100, 0), domain.VulnFacts{
		Severity: value.SeverityUnknown, RangeStatements: []value.RangeStatement{{Package: pkg, Range: rng}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return app.CVEFacts{Proposal: app.ProposalFor{CVE: cve(t, cveID), Proposal: p}, Found: true}
}

// A gap source is asked last, and only about a card that states no version range (EDR-PSIRT-02
// section 16). It fills the gap under its own source name; it adds nothing where another source
// already stated a range, starts no card, and touches no retired one.
func TestGatherCVE_RangeGapSources(t *testing.T) {
	ctx := context.Background()
	const id = "CVE-2026-0010"
	scored := func() *gatherSrc {
		return &gatherSrc{facts: app.CVEFacts{Proposal: proposalFor(t, id, "nvd"), Found: true}}
	}

	// The card states no range: the gap source is asked, its range is folded, and a second gap
	// source is not asked, because the gap is closed.
	repo := newRepo()
	gap, second := &gatherSrc{facts: rangeOnly(t, id, "cveorg", "lib", "< 2.0")}, &gatherSrc{facts: rangeOnly(t, id, "other", "lib", "< 9.0")}
	s := app.NewGatherService(foldSvc(repo), app.GatherSource{Name: "nvd", Src: scored()}).
		WithRangeGapSources(app.GatherSource{Name: "cveorg", Src: gap}, app.GatherSource{Name: "other", Src: second})
	res, err := s.GatherCVE(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Sources) != 2 || res.Sources[1].Source != "cveorg" || !res.Sources[1].Found || !res.Sources[1].Recorded || res.FaultlineID == "" {
		t.Fatalf("result = %+v", res)
	}
	view := repo.cards[id].View()
	if got := view.RangesFor("pypi", "lib"); len(got) != 1 || got[0] != "< 2.0" || gap.calls != 1 || second.calls != 0 {
		t.Errorf("ranges = %v, gap asked %d times, the second %d times", got, gap.calls, second.calls)
	}
	if view.Severity != value.SeverityHigh || view.SeveritySource != "nvd" {
		t.Errorf("the gap source touched the headline: %s from %s", view.Severity, view.SeveritySource)
	}
	// Gathered again: the card states a range now, so the gap source is not asked.
	if res, err = s.GatherCVE(ctx, id); err != nil || len(res.Sources) != 1 || gap.calls != 1 {
		t.Errorf("second gather = %+v, %v, gap asked %d times", res, err, gap.calls)
	}

	// Another source states a range in the same gather: there is no gap.
	repo, gap = newRepo(), &gatherSrc{facts: rangeOnly(t, id, "cveorg", "lib", "< 2.0")}
	ranged := &gatherSrc{facts: app.CVEFacts{Proposal: app.ProposalFor{CVE: cve(t, id), Proposal: vulnFactsRanged(t, "nvd", "< 3.0")}, Found: true}}
	s = app.NewGatherService(foldSvc(repo), app.GatherSource{Name: "nvd", Src: ranged}).WithRangeGapSources(app.GatherSource{Name: "cveorg", Src: gap})
	if res, err = s.GatherCVE(ctx, id); err != nil || len(res.Sources) != 1 || gap.calls != 0 {
		t.Errorf("no gap: %+v, %v, gap asked %d times", res, err, gap.calls)
	}

	// No card: a gap source starts none.
	repo, gap = newRepo(), &gatherSrc{facts: rangeOnly(t, id, "cveorg", "lib", "< 2.0")}
	s = app.NewGatherService(foldSvc(repo), app.GatherSource{Name: "nvd", Src: &gatherSrc{}}).WithRangeGapSources(app.GatherSource{Name: "cveorg", Src: gap})
	if res, err = s.GatherCVE(ctx, id); err != nil || res.FaultlineID != "" || gap.calls != 0 || len(repo.cards) != 0 {
		t.Errorf("no card: %+v, %v, gap asked %d times", res, err, gap.calls)
	}

	// A retired card is left alone.
	repo, gap = newRepo(), &gatherSrc{facts: rangeOnly(t, id, "cveorg", "lib", "< 2.0")}
	if _, err := app.NewGatherService(foldSvc(repo), app.GatherSource{Name: "nvd", Src: scored()}).GatherCVE(ctx, id); err != nil {
		t.Fatal(err)
	}
	s = app.NewGatherService(foldSvc(repo), app.GatherSource{Name: "nvd", Src: &gatherSrc{facts: app.CVEFacts{Withdrawn: true}}}).
		WithRangeGapSources(app.GatherSource{Name: "cveorg", Src: gap})
	if res, err = s.GatherCVE(ctx, id); err != nil || gap.calls != 0 || repo.cards[id].Stage() != domain.StageSuperseded {
		t.Errorf("retired card: %+v, %v, gap asked %d times", res, err, gap.calls)
	}

	// A gap source that fails, and one that has nothing, are reported; the next one is asked.
	repo = newRepo()
	dead, quiet, gap := &gatherSrc{err: errors.New("cveorg down")}, &gatherSrc{}, &gatherSrc{facts: rangeOnly(t, id, "third", "lib", "< 2.0")}
	s = app.NewGatherService(foldSvc(repo), app.GatherSource{Name: "nvd", Src: scored()}).WithRangeGapSources(
		app.GatherSource{Name: "dead", Src: dead}, app.GatherSource{Name: "quiet", Src: quiet}, app.GatherSource{Name: "third", Src: gap})
	if res, err = s.GatherCVE(ctx, id); err != nil || len(res.Sources) != 4 {
		t.Fatalf("result = %+v, %v", res, err)
	}
	if res.Sources[1].Err == "" || res.Sources[1].Found || res.Sources[2].Found || res.Sources[2].Err != "" || !res.Sources[3].Recorded {
		t.Errorf("sources = %+v", res.Sources)
	}

	// The card cannot be read, or the range cannot be stored: the gather ends with the error.
	repo = newRepo()
	if _, err := app.NewGatherService(foldSvc(repo), app.GatherSource{Name: "nvd", Src: scored()}).GatherCVE(ctx, id); err != nil {
		t.Fatal(err)
	}
	onlyGap := app.NewGatherService(foldSvc(repo)).WithRangeGapSources(app.GatherSource{Name: "cveorg", Src: &gatherSrc{facts: rangeOnly(t, id, "cveorg", "lib", "< 2.0")}})
	repo.saveErr = errors.New("db down")
	if _, err := onlyGap.GatherCVE(ctx, id); err == nil {
		t.Error("a range that cannot be stored must end the gather")
	}
	repo.saveErr, repo.getErr = nil, errors.New("db down")
	if _, err := onlyGap.GatherCVE(ctx, id); err == nil {
		t.Error("a card that cannot be read must end the gather")
	}
}
