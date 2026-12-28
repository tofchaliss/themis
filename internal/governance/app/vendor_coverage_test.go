package app_test

import (
	"context"
	"testing"

	"github.com/themis-project/themis/internal/governance/app"
	"github.com/themis-project/themis/internal/governance/domain"
	"github.com/themis-project/themis/internal/kernel/value"
)

// EDR-VEX-02 D26 (VEX-PARTIAL-1): a vendor not_affected statement is about one package, and the
// proposal is about the Finding. It is raised only when every live component is settled and
// nothing of the same kind of build says otherwise.
func TestReactToEnrichment_NotAffectedNeedsTheWholeFinding(t *testing.T) {
	const (
		plain  = "1.0.2k-16.el8_10"
		module = "5.32.1-473.module+el8.10.0+1616+0d20cc68"
	)
	libs := domain.MatchedComponent{PURL: "pkg:rpm/rocky/foo-libs@" + plain, Name: "foo-libs", Version: plain, Ecosystem: "rpm", Source: "foo"}
	other := domain.MatchedComponent{PURL: "pkg:rpm/rocky/bar@" + plain, Name: "bar", Version: plain, Ecosystem: "rpm", Source: "bar"}
	with := func(c domain.MatchedComponent, set func(*domain.MatchedComponent)) domain.MatchedComponent {
		set(&c)
		return c
	}
	modular := with(libs, func(c *domain.MatchedComponent) {
		c.PURL, c.Version = "pkg:rpm/rocky/foo-libs@"+module, module
	})
	st := func(pkg, status, fixed string) app.Applicability {
		a := scopedStatement(pkg, status, value.FamilyEnterpriseLinux, "8")
		a.FixedVersion = fixed
		return a
	}
	foo := st("foo", "not_affected", "")
	for name, tc := range map[string]struct {
		components []domain.MatchedComponent
		statements []app.Applicability
		fixes      []app.FixedVersion
		raised     bool
	}{
		"every component settled":                 {components: []domain.MatchedComponent{libs, other}, statements: []app.Applicability{foo, st("bar", "not_affected", "")}, raised: true},
		"another component is not named":          {components: []domain.MatchedComponent{libs, other}, statements: []app.Applicability{foo}},
		"an unknown claim class is live":          {components: []domain.MatchedComponent{libs, with(other, func(c *domain.MatchedComponent) { c.ClaimClass = "" })}, statements: []app.Applicability{foo}},
		"the other one is only in a rebuild set":  {components: []domain.MatchedComponent{libs, with(other, func(c *domain.MatchedComponent) { c.ClaimClass = domain.ClaimScope })}, statements: []app.Applicability{foo}, raised: true},
		"the other one already carries its fix":   {components: []domain.MatchedComponent{libs, with(other, func(c *domain.MatchedComponent) { c.VerdictState = "cleared_vendor_fix" })}, statements: []app.Applicability{foo}, raised: true},
		"the other one is not installed any more": {components: []domain.MatchedComponent{libs, with(other, func(c *domain.MatchedComponent) { c.Retired = true })}, statements: []app.Applicability{foo}, raised: true},

		"no component is installed any more":      {components: []domain.MatchedComponent{with(libs, func(c *domain.MatchedComponent) { c.Retired = true })}, statements: []app.Applicability{foo}},
		"every component carries its fix already": {components: []domain.MatchedComponent{with(libs, func(c *domain.MatchedComponent) { c.VerdictState = "cleared_vendor_fix" })}, statements: []app.Applicability{foo}},
		"every component is only a rebuild set":   {components: []domain.MatchedComponent{with(libs, func(c *domain.MatchedComponent) { c.ClaimClass = domain.ClaimScope })}, statements: []app.Applicability{foo}},

		"the vendor also says affected":                 {components: []domain.MatchedComponent{libs}, statements: []app.Applicability{foo, st("foo", "affected", "")}},
		"another status for another release":            {components: []domain.MatchedComponent{libs}, statements: []app.Applicability{foo, scopedStatement("foo", "affected", value.FamilyEnterpriseLinux, "9")}, raised: true},
		"another status for another package":            {components: []domain.MatchedComponent{libs}, statements: []app.Applicability{foo, st("bar", "affected", ""), st("", "affected", "")}, raised: true},
		"fixed in a newer plain build":                  {components: []domain.MatchedComponent{libs}, statements: []app.Applicability{foo, st("foo", "fixed", "0:1.0.2k-26.el8_10")}},
		"fixed, with no build named":                    {components: []domain.MatchedComponent{libs}, statements: []app.Applicability{foo, st("foo", "fixed", "")}},
		"fixed in a build these files are past":         {components: []domain.MatchedComponent{libs}, statements: []app.Applicability{foo, st("foo", "fixed", "0:1.0.2k-10.el8_10")}, raised: true},
		"fixed in the module, installed plain":          {components: []domain.MatchedComponent{libs}, statements: []app.Applicability{foo, st("foo", "fixed", "foo:5.32-8100020240314121426.9fe1d287")}, raised: true},
		"a plain statement does not speak for a module": {components: []domain.MatchedComponent{modular}, statements: []app.Applicability{foo}},
		"a statement naming the module's purl does":     {components: []domain.MatchedComponent{modular}, statements: []app.Applicability{st("pkg:rpm/rocky/foo-libs", "not_affected", "")}, raised: true},

		"a newer plain fix build is published":  {components: []domain.MatchedComponent{libs}, statements: []app.Applicability{foo}, fixes: []app.FixedVersion{{Package: "foo", Version: "0:1.0.2k-26.el8_10", Ecosystem: "rpm"}}},
		"a fix build of the installed or older": {components: []domain.MatchedComponent{libs}, statements: []app.Applicability{foo}, fixes: []app.FixedVersion{{Package: "foo", Version: "0:" + plain, Ecosystem: "rpm"}}, raised: true},
		"fix builds that say nothing here": {components: []domain.MatchedComponent{libs}, statements: []app.Applicability{foo}, raised: true, fixes: []app.FixedVersion{
			{Package: "foo", Version: module, Ecosystem: "rpm"},        // the module build
			{Package: "foo", Version: "0:9.0-1.el9", Ecosystem: "rpm"}, // another EL major
			{Package: "bar", Version: "0:9.0-1.el8", Ecosystem: "rpm"}, // another package
			{Package: "foo", Version: "3.0.7"},                         // an upstream version
		}},
	} {
		t.Run(name, func(t *testing.T) {
			f := identified(t, "fnd-1", "rel-1", "fl-1", "CVE-2026-1")
			for _, c := range tc.components {
				if _, err := f.AbsorbComponent(c); err != nil {
					t.Fatal(err)
				}
			}
			repo := newRepo()
			repo.seed(f)
			if err := writeSvc(repo).ReactToEnrichment(context.Background(), app.EnrichmentSignal{
				FaultlineID: "fl-1", Applicabilities: tc.statements, Fixes: tc.fixes,
			}); err != nil {
				t.Fatal(err)
			}
			if got := len(repo.byID["fnd-1"].Proposals()) == 1; got != tc.raised {
				t.Fatalf("raised = %v, want %v", got, tc.raised)
			}
			// D27: the projection gives the raise rule's own answer, with the reason.
			kn := stubKnowledge{k: app.FaultlineKnowledge{FaultlineID: "fl-1", Applicabilities: tc.statements, Fixes: tc.fixes}}
			a, err := app.NewReadService(repo, nil, nil, 0).WithKnowledge(kn).GetFindingAssessment(context.Background(), "fnd-1")
			if err != nil {
				t.Fatal(err)
			}
			if v := a.VendorNotAffected; v == nil || v.SettlesFinding != tc.raised || (v.Gap == "") != tc.raised {
				t.Fatalf("vendor_not_affected = %+v, want settles %v", v, tc.raised)
			}
		})
	}
}

// The re-judge passes read the card, so its fixes must reach the rule there too.
func TestRangeRejudge_AFixBuildStopsTheVendorProposal(t *testing.T) {
	repo := newRepo()
	repo.seed(withComponent(t, "fnd-1", "rel-1", "fl-1", "CVE-2026-1", "pkg:rpm/rocky/foo@1.0.2k-16.el8_10", "foo"))
	kn := knowledgeByID{"fl-1": {FaultlineID: "fl-1", Applicabilities: []app.Applicability{notAffected("foo", "")},
		Fixes: []app.FixedVersion{{Package: "foo", Version: "0:1.0.2k-26.el8_10", Ecosystem: "rpm"}}}}
	res, err := app.NewRangeRejudge(writeSvc(repo), fixedLister{ids: []string{"fl-1"}}, kn).Run(context.Background())
	if err != nil || res.VendorRaised != 0 {
		t.Fatalf("result = %+v err=%v, want nothing raised", res, err)
	}
}
