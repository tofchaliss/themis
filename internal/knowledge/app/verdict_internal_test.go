package app

import (
	"strings"
	"testing"

	"github.com/themis-project/themis/internal/kernel/value"
	"github.com/themis-project/themis/internal/knowledge/domain"
)

// The fixtures are the measured KN-VERDICT-1 estate (CVE-2025-47273 / P1, 2026-09-02):
// a card holding the Red Hat bound attributed to the SOURCE package, an rpm owner at the
// patched build, and its pypi .egg-info shadow reporting the bare upstream version.
var (
	cardView = domain.EnterpriseView{Fixes: []domain.FixedVersion{
		{Package: "python-setuptools", Version: "0:39.2.0-9.el8_10", Ecosystem: "rpm"},
		{Package: "setuptools", Version: "78.1.1", Ecosystem: "pypi"},
	}}
	patchedRPM = InventoryComponent{
		PURL: "pkg:rpm/rhel/platform-python-setuptools@39.2.0-9.el8_10", Name: "platform-python-setuptools",
		Version: "39.2.0-9.el8_10", Ecosystem: "rpm", Source: "python-setuptools",
	}
	unpatchedRPM = InventoryComponent{
		PURL: "pkg:rpm/rhel/platform-python-setuptools@39.2.0-8.el8", Name: "platform-python-setuptools",
		Version: "39.2.0-8.el8", Ecosystem: "rpm", Source: "python-setuptools",
	}
	pypiShadow = InventoryComponent{
		PURL: "pkg:pypi/setuptools@39.2.0", Name: "setuptools", Version: "39.2.0", Ecosystem: "pypi",
	}
	pipCopy = InventoryComponent{
		PURL: "pkg:pypi/setuptools@70.3.0", Name: "setuptools", Version: "70.3.0", Ecosystem: "pypi",
	}
)

// The Observed hop: an explicit SBOM ownership edge routes the verdict through the owning
// rpm's own build — and only an owner that actually carries the fix clears anything.
func TestBridgeObserved(t *testing.T) {
	owners := map[string]string{pypiShadow.PURL: patchedRPM.PURL}

	v := judgeOccurrence(cardView, pypiShadow, BridgeContext{
		Siblings: []InventoryComponent{patchedRPM}, Owners: owners, InferredBridge: false,
	})
	if v.State != domain.VerdictClearedVendorFix || v.Grade != domain.VerdictGradeObserved {
		t.Fatalf("edge to patched owner: verdict = %+v, want an observed clearance", v)
	}
	if !strings.Contains(v.Reason, "SBOM ownership") || !strings.Contains(v.Reason, "platform-python-setuptools") {
		t.Errorf("reason must name the owner and the evidence kind, got %q", v.Reason)
	}

	// Owner BELOW the bound: the machine genuinely is vulnerable — the edge must not clear.
	v = judgeOccurrence(cardView, pypiShadow, BridgeContext{
		Siblings: []InventoryComponent{unpatchedRPM},
		Owners:   map[string]string{pypiShadow.PURL: unpatchedRPM.PURL},
	})
	if !v.State.IsOpen() {
		t.Errorf("edge to UNPATCHED owner cleared: %+v — the bridge routed the verdict but the verdict must still fail", v)
	}

	// An edge whose owner is not on record, or not rpm-class, proves nothing.
	v = judgeOccurrence(cardView, pypiShadow, BridgeContext{Owners: owners})
	if !v.State.IsOpen() {
		t.Errorf("edge with no owner in the sibling set cleared: %+v", v)
	}
	v = judgeOccurrence(cardView, pypiShadow, BridgeContext{
		Siblings: []InventoryComponent{{PURL: patchedRPM.PURL, Name: "x", Version: "1", Ecosystem: "npm"}},
		Owners:   owners,
	})
	if !v.State.IsOpen() {
		t.Errorf("non-rpm owner cleared: %+v", v)
	}
}

// The Inferred hop is the measured P1 case: no ownership edge, but the same inventory holds
// the patched rpm whose fix-attribution key normalizes to the language row's name and whose
// upstream version equals it exactly. Cleared — labeled as Themis's own match.
func TestBridgeInferred_TheMeasuredCase(t *testing.T) {
	bridge := BridgeContext{Siblings: []InventoryComponent{patchedRPM, pipCopy}, InferredBridge: true}

	v := judgeOccurrence(cardView, pypiShadow, bridge)
	if v.State != domain.VerdictClearedVendorFix || v.Grade != domain.VerdictGradeInferred {
		t.Fatalf("P1 shape: verdict = %+v, want an INFERRED clearance", v)
	}
	if !strings.Contains(v.Reason, "inferred") || !strings.Contains(v.Reason, "0:39.2.0-9.el8_10") {
		t.Errorf("reason must be labeled inferred and name the bound, got %q", v.Reason)
	}

	// THE binding validation bound: the pip-installed 70.3.0 copy is BELOW the upstream fix
	// and no distro backport covers it — it must stay open however the bridge is armed.
	v = judgeOccurrence(cardView, pipCopy, bridge)
	if !v.State.IsOpen() {
		t.Fatalf("the pip copy (70.3.0) was cleared: %+v — the fix was validated against the wrong outcome", v)
	}

	// Strict mode (D4 switch off): the same shape stays open.
	v = judgeOccurrence(cardView, pypiShadow, BridgeContext{Siblings: []InventoryComponent{patchedRPM}})
	if !v.State.IsOpen() {
		t.Errorf("strict mode cleared without an edge: %+v", v)
	}
}

// The accepted, documented limit of the guess grade (EDR-VERDICT-01 honest limits): a
// hand-installed pip copy of the EXACT distro version is indistinguishable from the rpm's
// shadow by name+version alone, and WOULD be cleared. This test pins the limit so a future
// change that silently widens or narrows it fails loudly.
func TestBridgeInferred_ExactDistroVersionPipCopyIsTheKnownLimit(t *testing.T) {
	handInstalled := InventoryComponent{
		PURL: "pkg:pypi/setuptools@39.2.0?vcs_url=local", Name: "setuptools", Version: "39.2.0", Ecosystem: "pypi",
	}
	v := judgeOccurrence(cardView, handInstalled, BridgeContext{
		Siblings: []InventoryComponent{patchedRPM}, InferredBridge: true,
	})
	if v.State != domain.VerdictClearedVendorFix || v.Grade != domain.VerdictGradeInferred {
		t.Errorf("the documented limit changed: %+v — update EDR-VERDICT-01's honest limits if this is intentional", v)
	}
}

// The name-affinity guard: version equality alone must never clear a stranger. python3-ply
// sits at upstream 3.9 on the same module-stream card — a pypi row named differently at 3.9
// stays open.
func TestBridgeInferred_Guards(t *testing.T) {
	ply := InventoryComponent{
		PURL: "pkg:rpm/rhel/python3-ply@3.9-9.el8", Name: "python3-ply",
		Version: "3.9-9.el8", Ecosystem: "rpm", Source: "python-ply",
	}
	plyCard := domain.EnterpriseView{Fixes: []domain.FixedVersion{
		{Package: "python-ply", Version: "0:3.9-10.el8", Ecosystem: "rpm"},
	}}
	stranger := InventoryComponent{PURL: "pkg:pypi/foo@3.9", Name: "foo", Version: "3.9", Ecosystem: "pypi"}
	// ply's own build is below its fix here, so first make it at/above to isolate the name guard.
	plyPatched := ply
	plyPatched.Version = "3.9-10.el8"
	if v := judgeOccurrence(plyCard, stranger, BridgeContext{Siblings: []InventoryComponent{plyPatched}, InferredBridge: true}); !v.State.IsOpen() {
		t.Errorf("version-only affinity cleared a stranger: %+v", v)
	}
	// And the guard passes when the SIBLING's bare name (not its source) is the affine one.
	pyyaml := InventoryComponent{
		PURL: "pkg:rpm/rhel/python3-pyyaml@5.4.1-1.el8", Name: "python3-pyyaml",
		Version: "5.4.1-1.el8", Ecosystem: "rpm", Source: "PyYAML",
	}
	yamlCard := domain.EnterpriseView{Fixes: []domain.FixedVersion{
		{Package: "PyYAML", Version: "0:5.4.1-1.el8", Ecosystem: "rpm"},
	}}
	shadow := InventoryComponent{PURL: "pkg:pypi/pyyaml@5.4.1", Name: "pyyaml", Version: "5.4.1", Ecosystem: "pypi"}
	if v := judgeOccurrence(yamlCard, shadow, BridgeContext{Siblings: []InventoryComponent{pyyaml}, InferredBridge: true}); v.State.IsOpen() {
		t.Errorf("name-affine sibling (via bare name) did not clear: %+v", v)
	}

	// Non-candidates never reach the guess: rpm/apk-class rows, deb rows, blank versions/names,
	// the row itself, and non-rpm siblings.
	bridge := BridgeContext{Siblings: []InventoryComponent{patchedRPM, pypiShadow}, InferredBridge: true}
	for name, comp := range map[string]InventoryComponent{
		"rpm-class":     {PURL: "pkg:rpm/x@1", Name: "setuptools", Version: "39.2.0", Ecosystem: "rpm"},
		"deb-class":     {PURL: "pkg:deb/x@1", Name: "setuptools", Version: "39.2.0", Ecosystem: "deb"},
		"blank-version": {PURL: "pkg:pypi/setuptools", Name: "setuptools", Ecosystem: "pypi"},
		"blank-name":    {PURL: "pkg:pypi/x@39.2.0", Version: "39.2.0", Ecosystem: "pypi"},
	} {
		if v := judgeOccurrence(domain.EnterpriseView{Fixes: cardView.Fixes}, comp, bridge); v.State != domain.VerdictOpen && name != "rpm-class" {
			t.Errorf("%s reached a clearance: %+v", name, v)
		}
	}
	// A pypi sibling (the row's own shadow twin) is not a bridge candidate.
	if v := judgeOccurrence(cardView, pypiShadow, BridgeContext{Siblings: []InventoryComponent{pipCopy}, InferredBridge: true}); !v.State.IsOpen() {
		t.Errorf("a non-rpm sibling bridged: %+v", v)
	}
}

func TestRPMUpstreamVersion(t *testing.T) {
	for in, want := range map[string]string{
		"0:39.2.0-9.el8_10": "39.2.0",
		"39.2.0-9.el8_10":   "39.2.0",
		"platform-python-setuptools-39.2.0-9.el8_10.noarch": "39.2.0",
		"3.9-9.el8": "3.9",
		"1.0.2k":    "1.0.2k",
		"":          "",
	} {
		if got := rpmUpstreamVersion(in); got != want {
			t.Errorf("rpmUpstreamVersion(%q) = %q, want %q", in, got, want)
		}
	}
}

// D10 / KN-OPEN-REASON-1 (2026-10-26): an open rpm verdict states its premise. The fixtures are
// the measured fully-patched RHEL 8 host: mysql 8.0 and ruby 2.5 module streams whose el8 fixes
// are all 8.4 / 3.x module builds.
func TestOpenReason_Shapes(t *testing.T) {
	view := domain.EnterpriseView{Fixes: []domain.FixedVersion{
		{Package: "mysql-libs", Version: "0:8.4.11-1.module+el8.10.0+24662+2d989aa9", Ecosystem: "rpm"},
		{Package: "mysql-libs", Version: "0:8.4.11-1.module+el9.8.0+24663+27effc5a", Ecosystem: "rpm"},
		{Package: "ruby-libs", Version: "0:3.1.5-6.module+el8.10.0+24567+c4e5368e", Ecosystem: "rpm"},
		{Package: "ruby-libs", Version: "0:3.3.12-8.module+el8.10.0+24568+2bbebe96", Ecosystem: "rpm"},
		{Package: "httpd", Version: "0:2.4.37-65.module+el8.10.0+40257+286895ef.9", Ecosystem: "rpm"},
		{Package: "perl-File-Path", Version: "0:2.16-439.module+el8.10.0+1616+0d20cc68", Ecosystem: "rpm"},
		{Package: "perl-File-Path", Version: "0:2.16-439.module+el8.10.0+21354+3ad137bb", Ecosystem: "rpm"},
		{Package: "openssl", Version: "1:1.1.1k-14.el8_6", Ecosystem: "rpm"},
		{Package: "kernel", Version: "0:5.14.0-570.el9_6", Ecosystem: "rpm"},
	}}
	rpm := func(name, version string) InventoryComponent {
		return InventoryComponent{PURL: "pkg:rpm/redhat/" + name + "@" + version, Name: name, Version: version, Ecosystem: "rpm"}
	}
	cases := []struct {
		name string
		comp InventoryComponent
		want []string // every substring the reason must carry
		not  []string // substrings it must not
	}{
		{"another module stream, one series", rpm("mysql-libs", "8.0.46-1.module+el8.10.0+24370+d5a391f0"),
			[]string{"below every el8 fix for mysql-libs", "0:8.4.11-1.module+el8.10.0", "another series (8.4, installed 8.0)", "likely another module stream"},
			[]string{"el9.8.0"}},
		{"another module stream, two series", rpm("ruby-libs", "2.5.9-116.module+el8.10.0+24853+52b5af56"),
			[]string{"below every el8 fix for ruby-libs", "another series (3.1, 3.3, installed 2.5)"}, nil},
		{"base-repo install, module-only fixes", rpm("perl-File-Path", "2.15-2.el8"),
			[]string{"below every el8 fix for perl-File-Path", "installed package is not (base repository)", "published only for a module stream"}, []string{"another series"}},
		{"same stream, simply behind", rpm("httpd", "2.4.37-30.module+el8.3.0+1234+abcd"),
			[]string{"installed 2.4.37-30.module+el8.3.0+1234+abcd is below every el8 fix for httpd"}, []string{"another series"}},
		{"plain build behind a plain fix", rpm("openssl", "1:1.1.1k-12.el8_5"),
			[]string{"below every el8 fix for openssl: 1:1.1.1k-14.el8_6"}, []string{"module"}},
		{"fixes only for other majors", rpm("kernel", "4.18.0-553.el8_10"),
			[]string{"no el8 fix on record for kernel", "1 fix bound(s) known for other EL streams"}, nil},
		{"no fix at all", rpm("curl", "7.61.1-34.el8"), []string{"no vendor fix on record for curl"}, nil},
		{"no EL marker on the install", rpm("openssl", "1.1.1k-12"), []string{"names no EL stream"}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v := judgeOccurrence(view, c.comp, BridgeContext{})
			if !v.State.IsOpen() {
				t.Fatalf("state = %q, want open", v.State)
			}
			for _, w := range c.want {
				if !strings.Contains(v.Reason, w) {
					t.Errorf("reason %q must contain %q", v.Reason, w)
				}
			}
			for _, n := range c.not {
				if strings.Contains(v.Reason, n) {
					t.Errorf("reason %q must not contain %q", v.Reason, n)
				}
			}
		})
	}
}

// Only the rpm world gets a premise; a cleared row keeps its own; a language row stays as
// before — "open" there already means exactly "not cleared".
func TestOpenReason_ScopeAndClearance(t *testing.T) {
	if v := judgeOccurrence(cardView, pypiShadow, BridgeContext{}); v.Reason != "" || !v.State.IsOpen() {
		t.Errorf("a non-rpm open row carries no premise, got %q / %q", v.State, v.Reason)
	}
	if v := judgeOccurrence(cardView, patchedRPM, BridgeContext{}); v.State.IsOpen() || !strings.Contains(v.Reason, "vendor fix") {
		t.Errorf("a cleared row keeps its clearance premise, got %q / %q", v.State, v.Reason)
	}
	if v := judgeOccurrence(cardView, unpatchedRPM, BridgeContext{}); !v.State.IsOpen() || !strings.Contains(v.Reason, "below every el8 fix for python-setuptools") {
		t.Errorf("an open rpm row says what it was compared against, got %q / %q", v.State, v.Reason)
	}
}

func TestListBoundsAndJoinReasons(t *testing.T) {
	if got := listBounds([]string{"a", "b", "c", "d", "e"}); got != "a, b, c (+2 more)" {
		t.Errorf("listBounds = %q", got)
	}
	if got := listBounds([]string{"a"}); got != "a" {
		t.Errorf("listBounds one = %q", got)
	}
	for _, c := range [][3]string{{"", "p", "p"}, {"f", "", "f"}, {"f", "p", "f; p"}, {"", "", ""}} {
		if got := joinReasons(c[0], c[1]); got != c[2] {
			t.Errorf("joinReasons(%q,%q) = %q, want %q", c[0], c[1], got, c[2])
		}
	}
	if s := upstreamSeries("15-1.module+el8.6.0+1+a"); s != "15" {
		t.Errorf("single-segment series = %q", s)
	}
	// A plain build on either side, or a fix in the install's own series, is "simply behind".
	if otherStreamSeries("8.0.46-1.module+el8.10.0+1+a", []string{"0:8.4.11-1.el8"}) != nil {
		t.Error("a plain fix must not read as another stream")
	}
	if otherStreamSeries("8.0.46-1.module+el8.10.0+1+a", []string{"0:8.4.11-1.module+el8.10.0+2+b", "0:8.0.50-1.module+el8.10.0+3+c"}) != nil {
		t.Error("a fix in the install's own series means the install is behind, not on another stream")
	}
	// A build whose upstream segment cannot be read (nothing before the first hyphen) names no
	// series on either side, so no stream claim is made.
	if otherStreamSeries("-1.module+el8.10.0+1+a", []string{"0:8.4.11-1.module+el8.10.0+2+b"}) != nil {
		t.Error("an unreadable installed series must not read as another stream")
	}
	if otherStreamSeries("8.0.46-1.module+el8.10.0+1+a", []string{"-1.module+el8.10.0+2+b"}) != nil {
		t.Error("an unreadable fix series must not read as another stream")
	}
}

// KN-EPOCH-1 (2026-10-27): the Nessus inventory keeps the epoch on the purl only. The verdict
// must compare the install WITH it, or a fully patched epoch-1 package reads as behind forever.
func TestJudgeOccurrence_EpochRestoredFromPURL(t *testing.T) {
	view := domain.EnterpriseView{Fixes: []domain.FixedVersion{
		{Package: "java-21-openjdk", Version: "1:21.0.12.1.1-1.1.el8", Ecosystem: "rpm"},
	}}
	nessus := InventoryComponent{
		PURL: "pkg:rpm/redhat/java-21-openjdk@21.0.12.1.1-1.1.el8?distro=rhel-8.10&epoch=1",
		Name: "java-21-openjdk", Version: "21.0.12.1.1-1.1.el8", Ecosystem: "rpm",
	}
	v := judgeOccurrence(view, nessus, BridgeContext{})
	if v.State.IsOpen() || !strings.Contains(v.Reason, "installed 1:21.0.12.1.1-1.1.el8") {
		t.Errorf("the same build must clear, and the premise must show the epoch it was compared with; got %q / %q", v.State, v.Reason)
	}
	// Without the qualifier nothing is invented: the row stays open and says so.
	bare := nessus
	bare.PURL = "pkg:rpm/redhat/java-21-openjdk@21.0.12.1.1-1.1.el8?distro=rhel-8.10"
	if v := judgeOccurrence(view, bare, BridgeContext{}); !v.State.IsOpen() || !strings.Contains(v.Reason, "installed 21.0.12.1.1-1.1.el8 is below") {
		t.Errorf("no epoch anywhere: open, compared as written; got %q / %q", v.State, v.Reason)
	}
	// The bridge hops read their rpm the same way.
	owner := InventoryComponent{PURL: "pkg:rpm/redhat/java-21-openjdk-headless@21.0.12.1.1-1.1.el8?epoch=1",
		Name: "java-21-openjdk-headless", Version: "21.0.12.1.1-1.1.el8", Ecosystem: "rpm", Source: "java-21-openjdk"}
	shadow := InventoryComponent{PURL: "pkg:maven/openjdk@21.0.12", Name: "openjdk", Version: "21.0.12", Ecosystem: "maven"}
	v = judgeOccurrence(view, shadow, BridgeContext{Siblings: []InventoryComponent{owner}, Owners: map[string]string{shadow.PURL: owner.PURL}})
	if v.State.IsOpen() || v.Grade != domain.VerdictGradeObserved {
		t.Errorf("observed hop through an epoch-on-purl owner must clear; got %q / %q / %q", v.State, v.Grade, v.Reason)
	}
}

// The bounds an open verdict is behind (EDR-INCIDENT-01 D1): the same-EL-major rpm bounds and
// the strict apk bounds, nothing for the other shapes — a row that is open because nothing
// comparable is on record is behind no fix, so a later first bound IS news for it. Advisories
// come from the card's `fixed` statements naming the bound (EDR-VEX-02 D14), display only.
func TestBehindBounds(t *testing.T) {
	view := domain.EnterpriseView{
		Fixes: []domain.FixedVersion{
			{Package: "kernel", Version: "0:4.18.0-553.80.1.el8_10", Ecosystem: "rpm"},
			{Package: "kernel", Version: "0:4.18.0-553.80.1.el8_10", Ecosystem: "rpm"}, // a restatement dedups
			{Package: "kernel", Version: "0:4.18.0-553.72.1.el8_10", Ecosystem: "rpm"},
			{Package: "kernel", Version: "0:5.14.0-570.el9_6", Ecosystem: "rpm"},
			{Package: "openssl", Version: "3.1.4-r5", Ecosystem: "apk"},
		},
		Applicabilities: []domain.Applicability{
			{Package: "kernel", Status: domain.StatusFixed, Advisory: "RHSA-2026:0002", FixedVersion: "0:4.18.0-553.80.1.el8_10"},
			{Package: "kernel", Status: domain.StatusFixed, Advisory: "RHSA-2026:0001", FixedVersion: "0:4.18.0-553.72.1.el8_10"},
			{Package: "kernel", Status: domain.StatusFixed, Advisory: "RHSA-2026:0009", FixedVersion: "0:5.14.0-570.el9_6"},       // another major: not behind it
			{Package: "kernel", Status: domain.StatusFixed, Advisory: "RHSA-2026:0002", FixedVersion: "0:4.18.0-553.80.1.el8_10"}, // restated: one advisory
			{Package: "kernel", Status: domain.StatusFixed, Advisory: "", FixedVersion: "0:4.18.0-553.72.1.el8_10"},               // no advisory recorded: nothing to name
			{Package: "kernel", Status: domain.StatusNotAffected},
		},
	}
	rpm := InventoryComponent{PURL: "pkg:rpm/redhat/kernel@4.18.0-553.el8_10", Name: "kernel", Version: "4.18.0-553.el8_10", Ecosystem: "rpm"}
	v := judgeOccurrence(view, rpm, BridgeContext{})
	if !v.State.IsOpen() {
		t.Fatalf("state = %q, want open", v.State)
	}
	if want := []string{"0:4.18.0-553.72.1.el8_10", "0:4.18.0-553.80.1.el8_10"}; strings.Join(v.Behind, "|") != strings.Join(want, "|") {
		t.Errorf("Behind = %v, want the sorted, deduplicated el8 bounds %v", v.Behind, want)
	}
	if want := []string{"RHSA-2026:0001", "RHSA-2026:0002"}; strings.Join(v.Advisories, "|") != strings.Join(want, "|") {
		t.Errorf("Advisories = %v, want %v", v.Advisories, want)
	}
	if v := judgeOccurrence(view, InventoryComponent{PURL: "pkg:rpm/redhat/kernel@4.18.0-553.el8_10", Name: "kernel", Version: "4.18.0-553.el8_10", Ecosystem: "rpm", Source: "kernel"}, BridgeContext{}); len(v.Behind) != 2 {
		t.Errorf("source-package key: Behind = %v, want 2", v.Behind)
	}
	// Patched: cleared, behind nothing.
	if v := judgeOccurrence(view, InventoryComponent{PURL: "pkg:rpm/redhat/kernel@4.18.0-553.80.1.el8_10", Name: "kernel", Version: "4.18.0-553.80.1.el8_10", Ecosystem: "rpm"}, BridgeContext{}); v.State.IsOpen() || v.Behind != nil {
		t.Errorf("a cleared row is behind nothing, got %q / %v", v.State, v.Behind)
	}
	// Fixes only for another major, no EL marker, no fix at all, a non-rpm/apk row: open, behind nothing.
	for name, comp := range map[string]InventoryComponent{
		"other major only": {PURL: "pkg:rpm/redhat/kernel@3.10.0-1160.el7", Name: "kernel", Version: "3.10.0-1160.el7", Ecosystem: "rpm"},
		"no EL marker":     {PURL: "pkg:rpm/redhat/kernel@4.18.0-553", Name: "kernel", Version: "4.18.0-553", Ecosystem: "rpm"},
		"no fix at all":    {PURL: "pkg:rpm/redhat/curl@7.61.1-34.el8", Name: "curl", Version: "7.61.1-34.el8", Ecosystem: "rpm"},
		"language row":     {PURL: "pkg:pypi/kernel@1.0", Name: "kernel", Version: "1.0", Ecosystem: "pypi"},
	} {
		if v := judgeOccurrence(view, comp, BridgeContext{}); !v.State.IsOpen() || v.Behind != nil || v.Advisories != nil {
			t.Errorf("%s: want open and behind nothing, got %q / %v / %v", name, v.State, v.Behind, v.Advisories)
		}
	}
	// apk: the strict bounds.
	apk := InventoryComponent{PURL: "pkg:apk/alpine/openssl@3.1.4-r3", Name: "openssl", Version: "3.1.4-r3", Ecosystem: "apk"}
	if v := judgeOccurrence(view, apk, BridgeContext{}); !v.State.IsOpen() || strings.Join(v.Behind, "|") != "3.1.4-r5" {
		t.Errorf("apk: Behind = %v, want [3.1.4-r5] (state %q)", v.Behind, v.State)
	}
}

// The fixtures are the measured KN-MODULE-BUILD-1 shape (2026-12-15): a card that states the
// installed stream's fix under the SOURCE package only, and another stream's build under the
// bundled sub-package, beside an inventory that holds both rpms of one module build.
var (
	moduleCard = domain.EnterpriseView{Fixes: []domain.FixedVersion{
		{Package: "interp", Version: "0:2.5.9-111.module+el8.9.0+19193+435404ae", Ecosystem: "rpm"},
		{Package: "interp", Version: "0:2.7.8-139.module+el8.8.0+18745+f1bef313", Ecosystem: "rpm"},
		{Package: "interp", Version: "interp:2.5-8090020230627084142.b46abd14", Ecosystem: "rpm"},
		{Package: "interp-bundled", Version: "0:2.1.4-139.module+el8.8.0+18745+f1bef313", Ecosystem: "rpm"},
	}}
	moduleInterp = InventoryComponent{
		PURL: "pkg:rpm/redhat/interp@2.5.9-119.module+el8.10.0+25387+b232f1b4", Name: "interp",
		Version: "2.5.9-119.module+el8.10.0+25387+b232f1b4", Ecosystem: "rpm",
	}
	moduleBundled = InventoryComponent{
		PURL: "pkg:rpm/redhat/interp-bundled@2.1.2-119.module+el8.10.0+25387+b232f1b4", Name: "interp-bundled",
		Version: "2.1.2-119.module+el8.10.0+25387+b232f1b4", Ecosystem: "rpm",
	}
)

// The measured case: the bundled package is below the only bound it has, that bound belongs to
// a build the interpreter also has a bound from, and the interpreter of the SAME module build
// carries the vendor fix — so the bundled package carries it too, and says through whom.
func TestBridgeModuleBuild_TheMeasuredCase(t *testing.T) {
	bridge := BridgeContext{Siblings: []InventoryComponent{moduleBundled, moduleInterp}, InferredBridge: true}

	v := judgeOccurrence(moduleCard, moduleBundled, bridge)
	if v.State != domain.VerdictClearedVendorFix || v.Grade != domain.VerdictGradeInferred {
		t.Fatalf("verdict = %+v, want an inferred clearance", v)
	}
	for _, want := range []string{"same module build as interp", "el8.10.0+25387+b232f1b4",
		"0:2.5.9-111.module+el8.9.0+19193+435404ae", "inferred"} {
		if !strings.Contains(v.Reason, want) {
			t.Errorf("reason %q does not name %q", v.Reason, want)
		}
	}

	// The interpreter itself is cleared directly, at the Observed grade — the bridge is not
	// what clears a package that has its own satisfied bound.
	if own := judgeOccurrence(moduleCard, moduleInterp, bridge); own.Grade != domain.VerdictGradeObserved {
		t.Errorf("the sibling's own verdict = %+v, want an observed clearance", own)
	}

	// Strict estates switch the guess grade off, and with it this conclusion.
	bridge.InferredBridge = false
	if strict := judgeOccurrence(moduleCard, moduleBundled, bridge); !strict.State.IsOpen() {
		t.Errorf("strict mode cleared through the same-build bridge: %+v", strict)
	}
}

// Every precondition is affirmative: each case below removes exactly one, and each must stay open.
func TestBridgeModuleBuild_Guards(t *testing.T) {
	with := func(c InventoryComponent, version string) InventoryComponent {
		c.Version = version
		c.PURL = "pkg:rpm/redhat/" + c.Name + "@" + version
		return c
	}
	card := func(fixes ...domain.FixedVersion) domain.EnterpriseView {
		return domain.EnterpriseView{Fixes: fixes}
	}
	ownFix := domain.FixedVersion{Package: "interp-bundled", Ecosystem: "rpm"}
	interpFix := domain.FixedVersion{Package: "interp", Ecosystem: "rpm"}
	fix := func(f domain.FixedVersion, version string) domain.FixedVersion {
		f.Version = version
		return f
	}

	cases := []struct {
		name     string
		view     domain.EnterpriseView
		comp     InventoryComponent
		siblings []InventoryComponent
	}{
		{"no sibling of the same module build on record", moduleCard, moduleBundled,
			[]InventoryComponent{with(moduleInterp, "2.5.9-119.module+el8.10.0+25388+b232f1b4")}},
		{"only the component itself is on record", moduleCard, moduleBundled,
			[]InventoryComponent{moduleBundled}},
		{"the sibling is below its own bound", moduleCard,
			with(moduleBundled, "2.1.2-105.module+el8.6.0+15956+aa803fc1"),
			[]InventoryComponent{with(moduleInterp, "2.5.9-105.module+el8.6.0+15956+aa803fc1")}},
		{"the component is a plain build", moduleCard, with(moduleBundled, "2.1.2-119.el8_10"),
			[]InventoryComponent{with(moduleInterp, "2.5.9-119.el8_10")}},
		{"the sibling is not an rpm", moduleCard, moduleBundled,
			[]InventoryComponent{{PURL: "pkg:gem/interp@2.5.9", Name: "interp",
				Version: moduleInterp.Version, Ecosystem: "gem"}}},
		// The component's OWN source was fixed: the advisory lists a new build for it and the
		// reused, older build for everything else, so no sibling bound shares the new build.
		{"the component is below a bound of a build the sibling has no bound from",
			card(fix(interpFix, "0:2.5.9-111.module+el8.9.0+19193+435404ae"),
				fix(ownFix, "0:2.1.2-125.module+el8.10.0+26001+b232f1b4")),
			moduleBundled, []InventoryComponent{moduleInterp}},
		{"the component is below a plain build of its own package",
			card(fix(interpFix, "0:2.5.9-111.module+el8.9.0+19193+435404ae"),
				fix(ownFix, "0:2.1.2-125.el8_10")),
			moduleBundled, []InventoryComponent{moduleInterp}},
		// The sibling is cleared by a plain bound: that says nothing about a module build.
		{"the sibling's satisfied bound is not a module build",
			card(fix(interpFix, "0:2.5.9-111.el8_9")), moduleBundled, []InventoryComponent{moduleInterp}},
	}
	for _, tc := range cases {
		v := judgeOccurrence(tc.view, tc.comp, BridgeContext{Siblings: tc.siblings, InferredBridge: true})
		if !v.State.IsOpen() {
			t.Errorf("%s: cleared (%+v), want open", tc.name, v)
		}
	}

	// A component the card states no bound for at all is cleared through its build sibling:
	// it has nothing of its own to be below (the httpd-filesystem shape).
	noOwn := card(fix(interpFix, "0:2.5.9-111.module+el8.9.0+19193+435404ae"))
	v := judgeOccurrence(noOwn, moduleBundled, BridgeContext{Siblings: []InventoryComponent{moduleInterp}, InferredBridge: true})
	if v.State != domain.VerdictClearedVendorFix || v.Grade != domain.VerdictGradeInferred {
		t.Errorf("no own bound: verdict = %+v, want an inferred clearance", v)
	}

	// A component with no package name cannot be judged at all.
	if _, ok := bridgeModuleBuild(moduleCard, moduleBundled, "", BridgeContext{Siblings: []InventoryComponent{moduleInterp}}); ok {
		t.Error("an unnamed package was bridged")
	}
}

func TestSameComponent(t *testing.T) {
	a := InventoryComponent{Name: "interp", Version: "1-1.el8"}
	if !sameComponent(a, a) {
		t.Error("two purl-less rows with one name and version are one component")
	}
	if sameComponent(a, InventoryComponent{Name: "interp", Version: "1-2.el8"}) {
		t.Error("another version is another component")
	}
	if sameComponent(a, InventoryComponent{PURL: "pkg:rpm/redhat/interp@1-1.el8", Name: "interp", Version: "1-1.el8"}) {
		t.Error("a row with a purl and one without are not shown to be one component")
	}
}

// EDR-VERDICT-01 D12 (KN-STREAM-1, measured 2026-12-15): the build number inside a module build
// marker is issued by the vendor's own build service, so a small number from one vendor and a
// large one from another say nothing about each other. The fixture is the measured shape: one
// package, one bound from each vendor, and the installed build between the two.
func TestJudgeOccurrence_AnotherVendorsModuleBuildIsNotComparable(t *testing.T) {
	const (
		rockyBound  = "0:1.15.7-10.module+el8.10.0+1775+6b057638"
		redhatBound = "0:1.15.7-10.module+el8.10.0+24521+219dcfc5.7"
		installed   = "1.15.7-10.module+el8.10.0+21653+eaff63f0"
	)
	view := domain.EnterpriseView{Fixes: []domain.FixedVersion{
		{Package: "mod_http2", Version: rockyBound, Ecosystem: "rpm", Vendor: value.RPMVendorRocky},
		{Package: "mod_http2", Version: redhatBound, Ecosystem: "rpm", Vendor: value.RPMVendorRedHat},
	}}
	on := func(namespace, version string) InventoryComponent {
		return InventoryComponent{PURL: "pkg:rpm/" + namespace + "/mod_http2@" + version, Name: "mod_http2", Version: version, Ecosystem: "rpm"}
	}

	// The Red Hat install is judged against Red Hat's bound alone: open, and the premise names it.
	v := judgeOccurrence(view, on("redhat", installed), BridgeContext{})
	if !v.State.IsOpen() || !strings.Contains(v.Reason, redhatBound) || strings.Contains(v.Reason, rockyBound) {
		t.Fatalf("a Red Hat module build must not be judged by a Rocky bound, got %q / %q", v.State, v.Reason)
	}
	if strings.Join(v.Behind, "|") != redhatBound {
		t.Errorf("Behind = %v, want only the install's own vendor's bound", v.Behind)
	}

	// The Rocky install of the Rocky fix build is cleared by the Rocky bound, as before.
	if v := judgeOccurrence(view, on("rocky", "1.15.7-10.module+el8.10.0+1775+6b057638"), BridgeContext{}); v.State.IsOpen() || !strings.Contains(v.Reason, rockyBound) {
		t.Errorf("a Rocky module build at its own vendor's bound must clear, got %q / %q", v.State, v.Reason)
	}

	// An install whose vendor the purl does not state keeps every bound: unknown never excludes.
	if v := judgeOccurrence(view, on("example", installed), BridgeContext{}); v.State.IsOpen() {
		t.Errorf("an install of unknown vendor is compared as before, got %q / %q", v.State, v.Reason)
	}

	// A bound whose vendor was never recorded is compared as before, too.
	unknown := domain.EnterpriseView{Fixes: []domain.FixedVersion{{Package: "mod_http2", Version: rockyBound, Ecosystem: "rpm"}}}
	if v := judgeOccurrence(unknown, on("redhat", installed), BridgeContext{}); v.State.IsOpen() {
		t.Errorf("a bound of unknown vendor is compared as before, got %q / %q", v.State, v.Reason)
	}

	// Only another vendor's module builds on record: the row says so instead of "no vendor fix".
	foreign := domain.EnterpriseView{Fixes: []domain.FixedVersion{{Package: "mod_http2", Version: rockyBound, Ecosystem: "rpm", Vendor: value.RPMVendorRocky}}}
	v = judgeOccurrence(foreign, on("redhat", installed), BridgeContext{})
	if !v.State.IsOpen() || !strings.Contains(v.Reason, "no redhat fix on record for mod_http2") ||
		!strings.Contains(v.Reason, "1 module build bound(s) of another vendor are not comparable") {
		t.Errorf("want the not-comparable premise, got %q / %q", v.State, v.Reason)
	}
	if v.Behind != nil {
		t.Errorf("Behind = %v, want nothing: the install is not known to be behind any comparable bound", v.Behind)
	}
}

// A PLAIN build carries no build-service number, and the clone vendors rebuild Red Hat's plain
// builds under the same version — which is why their feeds skip those advisories and their
// hosts rest on Red Hat's bounds. So a plain bound stays comparable across vendors (D12).
func TestJudgeOccurrence_PlainBoundStaysComparableAcrossVendors(t *testing.T) {
	view := domain.EnterpriseView{Fixes: []domain.FixedVersion{
		{Package: "openssl", Version: "1:1.1.1k-14.el8_6", Ecosystem: "rpm", Vendor: value.RPMVendorRedHat},
	}}
	rocky := InventoryComponent{PURL: "pkg:rpm/rocky/openssl@1.1.1k-14.el8_6?epoch=1", Name: "openssl", Version: "1.1.1k-14.el8_6", Ecosystem: "rpm"}
	if v := judgeOccurrence(view, rocky, BridgeContext{}); v.State.IsOpen() {
		t.Errorf("a Rocky plain build at Red Hat's plain bound must clear, got %q / %q", v.State, v.Reason)
	}
}

// The bridges read the SIBLING's bounds with the sibling's vendor, so no bridge can carry a
// foreign module bound in through another package.
func TestBridges_ReadTheSiblingsBoundsWithItsVendor(t *testing.T) {
	stamp := func(vendor string) domain.EnterpriseView {
		fixes := append([]domain.FixedVersion(nil), moduleCard.Fixes...)
		for i := range fixes {
			fixes[i].Vendor = vendor
		}
		return domain.EnterpriseView{Fixes: fixes}
	}
	bridge := BridgeContext{Siblings: []InventoryComponent{moduleBundled, moduleInterp}, InferredBridge: true}
	if v := judgeOccurrence(stamp(value.RPMVendorRedHat), moduleBundled, bridge); v.State.IsOpen() {
		t.Errorf("same vendor: the same-build bridge still clears, got %q / %q", v.State, v.Reason)
	}
	if v := judgeOccurrence(stamp(value.RPMVendorRocky), moduleBundled, bridge); !v.State.IsOpen() {
		t.Errorf("another vendor's module bounds must clear nothing through a sibling, got %q / %q", v.State, v.Reason)
	}
}
