package value_test

import (
	"testing"

	"github.com/themis-project/themis/internal/kernel/value"
)

func TestRPMReleaseMajor(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"1.0.2k-16.el8_10", "8"},
		{"openssl-1:1.0.2k-16.el8_10.x86_64", "8"},
		{"0:3.0.1-47.el9_3", "9"},
		{"1.0-1.el10_0", "10"},                    // two-digit major
		{"8.14.1-r2?arch=x86_64&distro=3.20", ""}, // apk-style, no .el marker
		{"1.2.3-4", ""},                           // no release stream marker
		{"", ""},
	}
	for _, tc := range cases {
		if got := value.RPMReleaseMajor(tc.in); got != tc.want {
			t.Errorf("RPMReleaseMajor(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestRPMFixedByStream(t *testing.T) {
	cases := []struct {
		name      string
		ecosystem string
		installed string
		fixes     []string
		want      bool
	}{
		{
			name:      "installed above same-stream fix is fixed",
			ecosystem: "rhel", installed: "1.0.2k-17.el8_10",
			fixes: []string{"openssl-1.0.2k-16.el8_10"}, want: true,
		},
		{
			name:      "installed equal to same-stream fix is fixed",
			ecosystem: "rocky", installed: "1.0.2k-16.el8_10",
			fixes: []string{"openssl-1.0.2k-16.el8_10.x86_64"}, want: true,
		},
		{
			name:      "installed below same-stream fix stays affected",
			ecosystem: "rhel", installed: "1.0.2k-15.el8_10",
			fixes: []string{"openssl-1.0.2k-16.el8_10"}, want: false,
		},
		{
			name:      "cross-major fix is never compared (no false fixed)",
			ecosystem: "rhel", installed: "1.0.2k-99.el8_10",
			fixes: []string{"openssl-1.0.2k-16.el9_2"}, want: false,
		},
		{
			name:      "picks the matching-major fix among several",
			ecosystem: "almalinux", installed: "1.0.2k-20.el8_10",
			fixes: []string{"openssl-1.0.2k-16.el9_2", "openssl-1.0.2k-16.el8_10"}, want: true,
		},
		{
			name:      "install without an el marker is undecidable → not fixed",
			ecosystem: "rhel", installed: "1.0.2k-16",
			fixes: []string{"openssl-1.0.2k-16.el8_10"}, want: false,
		},
		{
			name:      "non-rpm ecosystem is never stream-fixed here",
			ecosystem: "npm", installed: "1.0.2k-17.el8_10",
			fixes: []string{"openssl-1.0.2k-16.el8_10"}, want: false,
		},
		{
			name:      "no fixes → not fixed",
			ecosystem: "rhel", installed: "1.0.2k-17.el8_10",
			fixes: nil, want: false,
		},
		{
			name:      "epoch-only fix outranks an epoch-less install → conservative not fixed",
			ecosystem: "rhel", installed: "1.0.2k-16.el8_10",
			fixes: []string{"openssl-1:1.0.2k-16.el8_10"}, want: false,
		},
		{
			// Defensive: a hyphenless (malformed) version must normalize without panicking.
			name:      "hyphenless install/fix normalize without a name split",
			ecosystem: "rhel", installed: "5.el8",
			fixes: []string{"3-1.el8"}, want: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := value.RPMFixedByStream(tc.ecosystem, tc.installed, tc.fixes); got != tc.want {
				t.Errorf("RPMFixedByStream(%q, %q, %v) = %v, want %v", tc.ecosystem, tc.installed, tc.fixes, got, tc.want)
			}
		})
	}
}

// RPMPackageName is what lets a vendor fix stated as a NEVRA be ATTRIBUTED to its package. A fix
// whose package cannot be recovered must return "" rather than a guess: an unattributed fix is
// excluded from per-component verdicts, and a wrong attribution would reintroduce KN-FIX-1.
func TestRPMPackageName(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"openssl-1:1.0.2k-16.el8", "openssl"},
		{"python3-ply-3.9-9.el8", "python3-ply"},      // a name containing hyphens
		{"openssl-1:1.0.2k-16.el8.x86_64", "openssl"}, // arch suffix stripped
		{"1:1.0.2k-16.el8", ""},                       // bare EVR names nothing
		{"1.0.2k-16.el8", ""},                         // bare VR names nothing
		{"", ""},                                      // nothing at all
		{"nohyphens", ""},                             // unparseable
	} {
		if got := value.RPMPackageName(tc.in); got != tc.want {
			t.Errorf("RPMPackageName(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// KN-MODULE-1: a modular advisory lists every RPM rebuilt in the stream, so a fix attributed to a
// package may be a stream rebuild rather than a fix to that package. Labelling it is what lets a
// consumer prefer a direct fix without discarding the module one (which IS valid remediation).
func TestIsRPMModuleStream(t *testing.T) {
	for _, tc := range []struct {
		version string
		want    bool
	}{
		{"0:3.11-10.module+el8.10.0+1582+bc278001", true},
		{"0:5.4.1-1.module+el8.9.0+1418+f0d66789", true},
		{"0:4.19.4-16.el8_10", false}, // a normal package fix
		{"0:2.28-251.el8_10.38", false},
		{"3.11", false}, // a bare upstream version
		{"", false},
	} {
		t.Run(tc.version, func(t *testing.T) {
			if got := value.IsRPMModuleStream(tc.version); got != tc.want {
				t.Errorf("IsRPMModuleStream(%q) = %v, want %v", tc.version, got, tc.want)
			}
		})
	}
}

// KN-MODULE-2: Red Hat states modular fixes as a MODULE NEVRA ("name:stream-context"), which the
// plain-NEVRA rule reads as fewer than three hyphen segments and therefore attributes to NOTHING.
// The consequence measured live 2026-09-09: the el8 module fix for CVE-2021-40438 was stored
// unattributed, an unattributed fix may never satisfy a per-component verdict (KN-FIX-1), and a
// PATCHED httpd 2.4.37-65.module+el8.10.0 sat `open` on a KEV CVE while the posture offered an
// el7 build (0:2.4.6-97.el7_9.1) as its fix.
func TestRPMPackageNameReadsModuleNEVRA(t *testing.T) {
	for _, tc := range []struct {
		nevra string
		want  string
	}{
		// The live fixtures, verbatim from Red Hat's CVE-2021-40438 record.
		{"httpd:2.4-8040020211008164252.522a0ee4", "httpd"},
		{"httpd:2.4-8010020211008125020.c27ad7f8", "httpd"},
		{"httpd:2.4-8020020211008164029.4cda2c84", "httpd"},
		// Other modular streams on the same estate.
		{"python38:3.8-8040020210427111907.522a0ee4", "python38"},
		{"nodejs:14-8040020210817145317.522a0ee4", "nodejs"},
		// Regression — the plain NEVRA forms must be unchanged. The epoch colon here falls
		// AFTER a hyphen, which is what keeps it out of the module path.
		{"httpd-0:2.4.6-97.el7_9.1", "httpd"},
		{"httpd24-httpd-0:2.4.34-22.el7.1", "httpd24-httpd"},
		{"openssl-1:1.0.2k-16.el8", "openssl"},
		// Regression — a bare EVR still names no package.
		{"1.0.2k-16.el8", ""},
		{"2.4.49", ""},
		{"", ""},
	} {
		t.Run(tc.nevra, func(t *testing.T) {
			if got := value.RPMPackageName(tc.nevra); got != tc.want {
				t.Errorf("RPMPackageName(%q) = %q, want %q", tc.nevra, got, tc.want)
			}
		})
	}
}

// A module NEVRA carries no `.module+el` marker — that marker is on the INSTALLED build, not on
// the advisory's identifier — so the classifier must recognize the form itself. Without this, a
// module fix sorts as a DIRECT fix and the KN-MODULE-1 ordering silently inverts.
func TestIsRPMModuleStreamRecognizesModuleNEVRA(t *testing.T) {
	for _, tc := range []struct {
		version string
		want    bool
	}{
		{"httpd:2.4-8040020211008164252.522a0ee4", true},
		{"nodejs:14-8040020210817145317.522a0ee4", true},
		// Not module streams: a plain NEVRA with an epoch colon, and a bare EVR.
		{"httpd-0:2.4.6-97.el7_9.1", false},
		{"openssl-1:1.0.2k-16.el8", false},
		{"0:2.28-251.el8_10.38", false},
	} {
		t.Run(tc.version, func(t *testing.T) {
			if got := value.IsRPMModuleStream(tc.version); got != tc.want {
				t.Errorf("IsRPMModuleStream(%q) = %v, want %v", tc.version, got, tc.want)
			}
		})
	}
}

// KN-MODULE-3: a MODULAR build spells its EL marker "+elN", not ".elN". Matching only ".el" left
// every modular build unplaceable, so RPMFixedByStream's instMajor=="" guard refused before any
// fix was considered — no modular RHEL/Rocky package could EVER be cleared by the vendor-fix
// verdict. Measured live 2026-09-09: a patched httpd 2.4.37-65.module+el8.10.0 sat `open` on a
// KEV CVE with correct purl, ecosystem and vendor data all present.
func TestRPMReleaseMajorReadsModularMarker(t *testing.T) {
	for _, tc := range []struct {
		version string
		want    string
	}{
		{"2.4.37-65.module+el8.10.0+40257+286895ef.9", "8"},    // the live fixture
		{"httpd-0:2.4.37-43.module+el8.4.0+571+fd70afb1", "8"}, // modular fix NEVRA
		{"0:3.11-10.module+el8.10.0+1582+bc278001", "8"},
		{"nodejs-1:14.21.3-2.module+el9.2.0+18279+d5b3d2f9", "9"},
		// Regression: the plain ".elN" forms are unchanged.
		{"1.0.2k-16.el8_10", "8"},
		{"openssl-1:1.0.2k-16.el8_10.x86_64", "8"},
		{"httpd-0:2.4.6-97.el7_9.1", "7"},
		// A module NEVRA names a STREAM, not a build: it carries no EL marker and must stay
		// unplaceable, so no compare is attempted against it.
		{"httpd:2.4-8040020211008164252.522a0ee4", ""},
		{"2.4.49", ""},
		{"", ""},
	} {
		t.Run(tc.version, func(t *testing.T) {
			if got := value.RPMReleaseMajor(tc.version); got != tc.want {
				t.Errorf("RPMReleaseMajor(%q) = %q, want %q", tc.version, got, tc.want)
			}
		})
	}
}

// The safety properties the modular marker must not weaken. A false "fixed" hides a live
// vulnerability and is the only unsafe direction, so each case below is a guard, not a nicety.
func TestRPMFixedByStreamModularSafety(t *testing.T) {
	const installed = "2.4.37-65.module+el8.10.0+40257+286895ef.9"

	// A same-stream modular fix the install is at/above: cleared.
	if !value.RPMFixedByStream("rpm", installed, []string{"httpd-0:2.4.37-43.module+el8.4.0+571+fd70afb1"}) {
		t.Error("a patched modular build must be cleared by its same-stream vendor fix")
	}
	// A DIFFERENT EL major must never clear, however the versions compare.
	if value.RPMFixedByStream("rpm", installed, []string{"httpd-0:2.4.6-97.el7_9.1"}) {
		t.Error("an el7 fix must never clear an el8 install")
	}
	if value.RPMFixedByStream("rpm", installed, []string{"httpd-0:2.4.37-99.module+el9.0.0+1+aaaa"}) {
		t.Error("an el9 fix must never clear an el8 install")
	}
	// An install BELOW the same-stream fix stays affected.
	if value.RPMFixedByStream("rpm", "2.4.37-30.module+el8.3.0+100+abcd1234",
		[]string{"httpd-0:2.4.37-43.module+el8.4.0+571+fd70afb1"}) {
		t.Error("a build below the vendor fix must stay affected")
	}
	// A module NEVRA states a stream name ("2.4"), not a build, so it can never decide.
	if value.RPMFixedByStream("rpm", installed, []string{"httpd:2.4-8040020211008164252.522a0ee4"}) {
		t.Error("a module NEVRA names a stream, not a version — it must never clear a build")
	}
}

// KN-MODULE-4 safety: admitting RLSA as a fix-bound source must NOT let a bound that names no
// build become a clearance. The invariant is
//
//	concrete NEVRA + compatible EL major + RPMFixedByStream → clear
//
// never "any advisory mentioning the package → clear". This is the exact failure mode
// KN-MODULE-3 was about, restated as a guard so the new evidence path cannot weaken it.
func TestMalformedBoundNeverClears(t *testing.T) {
	const installed = "2.4.37-65.module+el8.10.0+40257+286895ef.9"
	for _, bound := range []string{
		"httpd:2.4",                              // a module STREAM NAME, bounds nothing
		"httpd:2.4-8040020211008164252.522a0ee4", // Red Hat's module NEVRA — a stream, not a build
		"2.4",                                    // a bare upstream version
		"2.4.47",                                 // upstream Apache, as a scanner reports it
		"httpd",                                  // a name alone
		"",
	} {
		t.Run(bound, func(t *testing.T) {
			if value.RPMFixedByStream("rpm", installed, []string{bound}) {
				t.Errorf("bound %q cleared a build it cannot bound — a false 'fixed' hides a live vulnerability", bound)
			}
		})
	}
}

// The live regression, end to end over the real strings: the RLSA bound clears the patched build,
// and every unsafe direction stays closed. CVE-2021-40438 on release 7bc21a1b, 2026-09-09.
func TestRLSABoundClearsThePatchedModularBuild(t *testing.T) {
	const (
		installed = "2.4.37-65.module+el8.10.0+40257+286895ef.9"
		older     = "2.4.37-30.module+el8.3.0+100+abcd1234"
		rlsaFix   = "httpd-0:2.4.37-39.module+el8.4.0+571+fd70afb1"
	)
	if !value.RPMFixedByStream("rpm", installed, []string{rlsaFix}) {
		t.Error("65 >= 39 in the same el8 modular family: the patched build must clear")
	}
	if value.RPMFixedByStream("rpm", older, []string{rlsaFix}) {
		t.Error("30 < 39: a build below the vendor fix must stay affected")
	}
	if value.RPMFixedByStream("rpm", installed, []string{"httpd-0:2.4.6-97.el7_9.1"}) {
		t.Error("an el7 bound must never clear an el8 install")
	}
	if value.RPMFixedByStream("rpm", installed, []string{"httpd-0:2.4.37-99.module+el9.0.0+1+aaaa"}) {
		t.Error("an el9 bound must never clear an el8 install")
	}
}

// KN-EPOCH-1 (2026-10-27): the install is compared with its epoch, restored from the purl when
// the version field omits it. Measured: java-21-openjdk 21.0.12.1.1-1.1.el8 (purl epoch=1) read
// as below 1:21.0.12.1.1-1.1.el8 — the same build.
func TestRPMInstalledVersion(t *testing.T) {
	cases := []struct{ eco, version, purl, want string }{
		{"rpm", "21.0.12.1.1-1.1.el8", "pkg:rpm/redhat/java-21-openjdk@21.0.12.1.1-1.1.el8?distro=rhel-8.10&epoch=1", "1:21.0.12.1.1-1.1.el8"},
		{"rpm", "1:21.0.12.1.1-1.1.el8", "pkg:rpm/redhat/java-21-openjdk@21.0.12.1.1-1.1.el8?epoch=1", "1:21.0.12.1.1-1.1.el8"}, // Trivy/Syft spelling: unchanged
		{"rpm", "1.45.6-5.el8", "pkg:rpm/redhat/e2fsprogs-libs@1.45.6-5.el8?distro=rhel-8.10", "1.45.6-5.el8"},                  // no epoch anywhere
		{"rpm", "1.45.6-5.el8", "pkg:rpm/redhat/e2fsprogs-libs@1.45.6-5.el8?epoch=0", "1.45.6-5.el8"},                           // epoch 0 is the default
		{"rpm", "1.2-3.el8", "pkg:rpm/redhat/x@1.2-3.el8?epoch=abc", "1.2-3.el8"},                                               // not a number: ignored
		{"pypi", "39.2.0", "pkg:pypi/setuptools@39.2.0?epoch=1", "39.2.0"},                                                      // not rpm: untouched
		{"rpm", "  ", "pkg:rpm/redhat/x@1?epoch=1", ""},
	}
	for _, c := range cases {
		if got := value.RPMInstalledVersion(c.eco, c.version, c.purl); got != c.want {
			t.Errorf("value.RPMInstalledVersion(%q, %q, %q) = %q, want %q", c.eco, c.version, c.purl, got, c.want)
		}
	}
	// The measured consequence: with the epoch restored the install satisfies the bound.
	if !value.RPMFixedByStream("rpm", "1:21.0.12.1.1-1.1.el8", []string{"1:21.0.12.1.1-1.1.el8"}) {
		t.Error("the same build with its epoch must satisfy its own bound")
	}
	if value.RPMFixedByStream("rpm", "21.0.12.1.1-1.1.el8", []string{"1:21.0.12.1.1-1.1.el8"}) {
		t.Error("without the epoch the same build reads as below the bound — the defect this pins")
	}
	for v, want := range map[string]bool{"1:1.2-3": true, "0:1.2-3": true, "1.2-3": false, ":1.2": false, "a:1.2": false, "httpd:2.4-80": false} {
		if got := value.HasRPMEpoch(v); got != want {
			t.Errorf("value.HasRPMEpoch(%q) = %v, want %v", v, got, want)
		}
	}
}

// The module build is read for equality only: the minor stream, build number and context, and
// nothing after them. A plain build, a module NEVRA and a malformed marker name no build.
func TestRPMModuleBuild(t *testing.T) {
	cases := []struct{ in, want string }{
		{"2.1.2-119.module+el8.10.0+25387+b232f1b4", "el8.10.0+25387+b232f1b4"},
		{"0:2.5.9-111.module+el8.9.0+19193+435404ae", "el8.9.0+19193+435404ae"},
		{"2.4.37-65.module+el8.10.0+40257+286895ef.9", "el8.10.0+40257+286895ef"},
		{"ruby-0:2.5.9-111.module+el8.9.0+19193+435404ae.src", "el8.9.0+19193+435404ae"},
		{" 2.1.2-119.module+el8.10.0+25387+b232f1b4?distro=rhel-8.10 ", "el8.10.0+25387+b232f1b4"},
		{"1.1.1k-19.el8_10", ""},
		{"ruby:2.5-8090020230627084142.b46abd14", ""},
		{"2.1.2-119.module+el8.10.0+25387", ""},
		{"2.1.2-119.module+el8.10.0++b232f1b4", ""},
		{"2.1.2-119.module+el8.10.0+25x87+b232f1b4", ""},
		{"2.1.2-119.module+el8.10.0+25387+.9", ""},
		{"", ""},
	}
	for _, tc := range cases {
		if got := value.RPMModuleBuild(tc.in); got != tc.want {
			t.Errorf("RPMModuleBuild(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// The vendor is read from the purl namespace only; anything else is "cannot tell".
func TestRPMVendor(t *testing.T) {
	cases := []struct{ in, want string }{
		{"pkg:rpm/redhat/httpd@2.4.37-65.el8", value.RPMVendorRedHat},
		{"pkg:rpm/rhel/httpd@2.4.37-65.el8", value.RPMVendorRedHat},
		{" PKG:RPM/Rocky/httpd@2.4.37-65.el8?distro=rocky-8.10 ", value.RPMVendorRocky},
		{"pkg:rpm/rocky-linux/httpd@2.4.37", value.RPMVendorRocky},
		{"pkg:rpm/rockylinux/httpd@2.4.37", value.RPMVendorRocky},
		{"pkg:rpm/almalinux/httpd@2.4.37", value.RPMVendorAlma},
		{"pkg:rpm/alma/httpd@2.4.37", value.RPMVendorAlma},
		{"pkg:rpm/fedora/httpd@2.4.37", ""},
		{"pkg:rpm/httpd@2.4.37", ""},
		{"pkg:deb/debian/openssl@3.0.11", ""},
		{"", ""},
	}
	for _, tc := range cases {
		if got := value.RPMVendor(tc.in); got != tc.want {
			t.Errorf("RPMVendor(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// AI-FIX-DATA-2 (2026-12-21): a module NEVRA has no ".elN" marker, so the EL-major checks failed
// open on it and an el9 Finding was offered an el8 module as its fix.
func TestRPMModuleNEVRAMajor(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"httpd:2.4-8100020261209200150.489197e6", "8"},
		{" nodejs:20-9040020260101120000.abcdef12 ", "9"},
		{"mod:1-10010020260101120000.abcdef12", "10"},
		{"httpd:2.4-8100020261209200150", "8"},
		{"0:2.4.62-13.el9_9.10", ""},                        // an epoch, not a module name
		{"httpd-0:2.4.62-13.el9_9.10", ""},                  // a plain NEVRA
		{"2.4.37-65.module+el8.10.0+25535+bfebd4b2.14", ""}, // an installed modular build
		{"httpd:2.4", ""},                                   // no version part
		{"httpd:2.4-81000.489197e6", ""},                    // too short to hold a platform and a stamp
		{"httpd:2.4-81000202612092001xx.489197e6", ""},      // not a number
		{"", ""},
	} {
		if got := value.RPMModuleNEVRAMajor(tc.in); got != tc.want {
			t.Errorf("RPMModuleNEVRAMajor(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
