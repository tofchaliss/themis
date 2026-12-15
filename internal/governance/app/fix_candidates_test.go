package app_test

import (
	"context"
	"errors"
	"testing"

	"github.com/themis-project/themis/internal/governance/app"
	"github.com/themis-project/themis/internal/governance/domain"
)

const (
	rhMod2Installed = "1.15.7-10.module+el8.10.0+21653+eaff63f0"
	rhMod2Fix       = "0:1.15.7-10.module+el8.10.0+24521+219dcfc5.7"
	otherMod2Fix    = "0:1.15.7-10.module+el8.10.0+1775+6b057638"
	httpdFix        = "0:2.4.37-65.module+el8.10.0+24521+219dcfc5.9"
)

func rpmComp(name, version string) domain.MatchedComponent {
	return domain.MatchedComponent{PURL: "pkg:rpm/redhat/" + name + "@" + version, Name: name, Version: version, Ecosystem: "rpm"}
}

// GOV-FIX-STALE-1 (measured 2026-12-15). The fix list a Finding STORES is every fix that
// applies to a component it holds, whatever that component's state: a cleared or withdrawn
// component's fix is kept, because the state can change and nothing writes the list again.
func TestRestampFixes_KeepsCandidatesForEveryComponentWhateverItsState(t *testing.T) {
	f := identified(t, "fnd-1", "rel-1", "fl-1", "CVE-2026-0001")
	cleared := rpmComp("mod_http2", rhMod2Installed)
	cleared.VerdictState = "cleared_vendor_fix"
	withdrawn := rpmComp("httpd-tools", "2.4.37-65.module+el8.10.0+24281+ea10630c.8")
	withdrawn.Retired = true
	for _, c := range []domain.MatchedComponent{cleared, withdrawn} {
		if _, err := f.AbsorbComponent(c); err != nil {
			t.Fatalf("absorb: %v", err)
		}
	}
	repo := newRepo()
	repo.seed(f)
	svc := writeSvc(repo)

	n, err := svc.RestampFixes(context.Background(), "fl-1", []app.FixedVersion{
		{Package: "mod_http2", Version: rhMod2Fix, Ecosystem: "rpm", Vendor: "redhat"},
		{Package: "httpd-tools", Version: httpdFix, Ecosystem: "rpm", Vendor: "redhat"},
		{Package: "nginx", Version: "1:1.20.1-1.el8", Ecosystem: "rpm"},
	})
	if err != nil || n != 1 {
		t.Fatalf("restamp = %d, %v; want one Finding written", n, err)
	}
	if len(repo.lastFixes) != 2 || repo.lastFixes[0].Package != "mod_http2" || repo.lastFixes[1].Package != "httpd-tools" {
		t.Fatalf("stored candidates = %+v, want the cleared and the withdrawn component's, not another package's", repo.lastFixes)
	}
	if repo.lastBand != "" {
		t.Errorf("band = %q: the pass carries none and must not invent one", repo.lastBand)
	}

	// Nothing to write from, and both failures surface.
	if n, err := svc.RestampFixes(context.Background(), "fl-1", nil); n != 0 || err != nil {
		t.Errorf("no fixes: %d, %v; want a no-op", n, err)
	}
	repo.setBandErr = errors.New("db down")
	if _, err := svc.RestampFixes(context.Background(), "fl-1", []app.FixedVersion{{Package: "mod_http2", Version: rhMod2Fix}}); err == nil {
		t.Error("a write failure must surface")
	}
	repo.setBandErr, repo.byFaultlineErr = nil, errors.New("db down")
	if _, err := svc.RestampFixes(context.Background(), "fl-1", []app.FixedVersion{{Package: "mod_http2", Version: rhMod2Fix}}); err == nil {
		t.Error("a read failure must surface")
	}
}

// The read decides which stored candidates are the Finding's TODAY: those of a component that
// is installed and still open, and — for a module build — only its own vendor's
// (EDR-VERDICT-01 D12).
func TestReleasePosture_PicksFixesForLiveOpenComponentsOfTheirOwnVendor(t *testing.T) {
	open := rpmComp("mod_http2", rhMod2Installed)
	open.VerdictState = "open"
	clearedPkg := rpmComp("mod_ssl", "2.4.37-65.module+el8.10.0+25092+6f3ea0dd.13")
	clearedPkg.VerdictState = "cleared_vendor_fix"
	gone := rpmComp("httpd-tools", "2.4.37-65.module+el8.10.0+24281+ea10630c.8")
	gone.Retired = true
	plain := rpmComp("openssl", "1.1.1k-12.el8_9")

	proj := fakeProjection{posture: []app.PostureEntry{{
		FindingID: "fnd-1", FaultlineID: "fl-1",
		Components: []domain.MatchedComponent{open, clearedPkg, gone, plain},
		Fixes: []app.FixedVersion{
			{Package: "mod_http2", Version: otherMod2Fix, Ecosystem: "rpm", Vendor: "rocky"},
			{Package: "mod_http2", Version: rhMod2Fix, Ecosystem: "rpm", Vendor: "redhat"},
			{Package: "mod_http2", Version: "0:1.15.7-10.module+el8.10.0+30000+aaaaaaaa", Ecosystem: "rpm"},
			{Package: "mod_ssl", Version: "1:" + httpdFix[2:], Ecosystem: "rpm", Vendor: "redhat"},
			{Package: "httpd-tools", Version: httpdFix, Ecosystem: "rpm", Vendor: "redhat"},
			{Package: "openssl", Version: "1:1.1.1k-14.el8_6", Ecosystem: "rpm", Vendor: "rocky"},
		},
	}, {
		FindingID: "fnd-2", FaultlineID: "fl-2", // a card that carried no fix at all stays "nothing to compute from"
	}}}
	got, err := app.NewReadService(newRepo(), proj, nil, 0).ReleasePosture(context.Background(), "rel-1")
	if err != nil {
		t.Fatalf("posture: %v", err)
	}
	var versions []string
	for _, f := range got[0].Fixes {
		versions = append(versions, f.Package+" "+f.Version)
	}
	want := []string{
		"mod_http2 " + rhMod2Fix,                               // its own vendor's module build
		"mod_http2 0:1.15.7-10.module+el8.10.0+30000+aaaaaaaa", // vendor not stated: never excluded
		"openssl 1:1.1.1k-14.el8_6",                            // a plain build stays comparable across vendors
	}
	if len(versions) != len(want) {
		t.Fatalf("fixes = %q, want %q", versions, want)
	}
	for i := range want {
		if versions[i] != want[i] {
			t.Errorf("fix %d = %q, want %q", i, versions[i], want[i])
		}
	}
	if got[1].Fixes != nil {
		t.Errorf("no stored fixes must stay nil, got %+v", got[1].Fixes)
	}
}

// The catch-up pass writes the candidates again for a card that has fixes, also when the card
// has no range and no vendor statement to judge by.
func TestRangeRejudge_RestampsFixCandidates(t *testing.T) {
	f := identified(t, "fnd-1", "rel-1", "fl-1", "CVE-2026-0001")
	if _, err := f.AbsorbComponent(rpmComp("mod_http2", rhMod2Installed)); err != nil {
		t.Fatalf("absorb: %v", err)
	}
	repo := newRepo()
	repo.seed(f)
	kn := knowledgeByID{"fl-1": {FaultlineID: "fl-1", Fixes: []app.FixedVersion{{Package: "mod_http2", Version: rhMod2Fix, Ecosystem: "rpm", Vendor: "redhat"}}}}

	res, err := app.NewRangeRejudge(writeSvc(repo), fixedLister{ids: []string{"fl-1"}}, kn).Run(context.Background())
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res.FixesRestamped != 1 || res.Skipped != 1 || len(repo.lastFixes) != 1 || repo.lastFixes[0].Vendor != "redhat" {
		t.Fatalf("res = %+v, stored = %+v; want one Finding restamped with the vendor kept, the rules skipped", res, repo.lastFixes)
	}

	repo.setBandErr = errors.New("db down")
	if _, err := app.NewRangeRejudge(writeSvc(repo), fixedLister{ids: []string{"fl-1"}}, kn).Run(context.Background()); err == nil {
		t.Fatal("a restamp write failure must abort the pass")
	}
}
