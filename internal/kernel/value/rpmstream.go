package value

import "strings"

// EL-stream-scoped RPM fixed-verdict logic (EDR-VEX-01 Phase 3). A vendor (Red Hat and its 1:1
// rebuilds) ships a CVE fix per EL stream — openssl-…-16.el8_10 for RHEL 8, …-16.el9_2 for
// RHEL 9. Deciding "the installed build carries the fix" is only sound WITHIN the same EL major:
// comparing a RHEL-8 install against a RHEL-9 fix (or a rolling main-stream install against a
// minor-locked EUS/AUS backport) can yield a false "fixed" that hides a live vulnerability. This
// file scopes the compare to the same EL major; the feed is responsible for only surfacing
// MAIN-stream fixes (it excludes EUS/AUS/E4S/TUS via the advisory CPE). Every uncertain case
// resolves to "not fixed" (stays affected) — a false "fixed" is the only unsafe direction.

// rpmArchSuffixes are the trailing .arch tokens stripped from an RPM NEVRA before comparison.
var rpmArchSuffixes = []string{"x86_64", "noarch", "aarch64", "s390x", "ppc64le", "i686", "src"}

// RPMReleaseMajor extracts the RHEL major from an RPM version or NEVRA's EL release marker
// (e.g. "1.0.2k-16.el8_10" or "openssl-1:1.0.2k-16.el8_10.x86_64" → "8"). Returns "" when there
// is no EL marker, so a non-EL rpm never decides a stream-scoped verdict.
//
// A MODULAR build spells the marker "+elN", not ".elN" — RHEL 8 ships httpd as
// "2.4.37-65.module+el8.10.0+40257+286895ef.9". Matching only ".el" left every modular build
// unplaceable, and RPMFixedByStream's `instMajor == ""` guard then returned false before any fix
// was considered: NO modular RHEL/Rocky package could be cleared by the vendor-fix verdict,
// however good its evidence (measured live 2026-09-09 on a patched el8.10 httpd carrying a KEV
// CVE — KN-MODULE-3).
func RPMReleaseMajor(version string) string {
	v := StripVersionQualifiers(strings.TrimSpace(version))
	idx := strings.LastIndex(v, ".el")
	if i := strings.LastIndex(v, "+el"); i > idx {
		idx = i
	}
	if idx < 0 {
		return ""
	}
	rest := v[idx+len(".el"):] // ".el" and "+el" are the same length
	i := 0
	for i < len(rest) && rest[i] >= '0' && rest[i] <= '9' {
		i++
	}
	return rest[:i]
}

// RPMFixedByStream reports whether an installed RPM build is at or above a same-EL-stream vendor
// fix — i.e. the installed build carries the backported fix and is NOT affected. It applies only
// to the rpm version class and compares only within the same EL major; a fix in a different
// stream, an install/fix without a resolvable `.elN`, or a non-rpm ecosystem never decides
// "fixed" here (all fail safe toward "affected"). fixedVersions are the reconciled vendor fixes
// (the feed has already excluded EUS/AUS/E4S/TUS backport lines).
//
// # Semantic contract: ANY-match, not HIGHEST-match
//
// The question answered is *"does there exist a same-major fixed bound this install satisfies?"* —
// NOT *"is the install at least the highest published bound?"* It returns true on the FIRST
// qualifying bound.
//
// That distinction is not cosmetic, and reading version strings instead of running the comparator
// gets it wrong. Measured 2026-09-17 on CVE-2026-29167: the card carries 13 el8 bounds; the
// install `2.4.37-65.module+el8.10.0+40257+286895ef.9` sits ABOVE the base build
// `…+1830+22f0c9e0` and BELOW `…+40312+2c72bb9b.10`. It is correctly CLEARED, at `observed`
// grade, because the fix shipped in the base build and every later rebuild carries it. An
// eyeball comparison against the highest bound concluded "one build behind" and was wrong.
//
// # "Highest-match" is NOT the safer rule — do not "harden" this loop into it
//
// A property asserting `any-match == highest-match` under monotonic same-major bounds was
// proposed as regression protection and DISPROVED by rapid immediately:
//
//	installed  2.4.37-1.module+el8.0.0+9999+def
//	bounds     2.4.37-1.module+el8.0.0+1000+abc0   (satisfied)
//	           2.4.37-80.module+el8.0.0+1100+abc1  (not satisfied)
//
// The install carries the fix that shipped in `2.4.37-1…+1000`; a later `2.4.37-80` bound also
// carrying that fix does not make the install vulnerable. **Highest-match would UNDER-clear**,
// refusing to clear installs that demonstrably hold the fix. The equivalence is false, and
// any-match is the correct question. `TestRPMFixedByStreamHighestMatchWouldUnderClear` pins it.
//
// # The honest residual limit
//
// Any-match over-clears in exactly one shape: two same-major bounds representing PARALLEL module
// contexts, where the estate sits on a branch that never received the lower-numbered fix. That
// risk is real in principle and **cannot be detected by comparing against the highest bound** —
// it needs module-CONTEXT awareness, which `RPMReleaseMajor` deliberately discards (it resolves
// only the EL major).
//
// No such case could be constructed from the 2026-09-17 estate: every multi-bound card inspected
// was a progression, including CVE-2021-44790's el8.2/el8.4/el8.5 spread, where release numbers
// are monotonic across minor streams (`2.4.37-21.module+el8.2.0` < `2.4.37-65.module+el8.10.0`).
// Tracked as the open question **KN-STREAM-1**, with
// TestRPMFixedByStreamClearsOnAnySameMajorBoundProperty characterizing the current answer.
//
// **If a parallel-context counterexample ever appears, this comparator's design must be
// revisited — with module context, not with a highest-bound rule.**
func RPMFixedByStream(ecosystem, installed string, fixedVersions []string) bool {
	if ClassifyEcosystem(ecosystem) != VersionClassRPM {
		return false
	}
	instMajor := RPMReleaseMajor(installed)
	if instMajor == "" {
		return false // can't place the install in an EL stream → never claim fixed
	}
	inst := RPMEVR(installed)
	for _, fix := range fixedVersions {
		if RPMReleaseMajor(fix) != instMajor {
			continue // different EL major (or no marker) → not comparable
		}
		if compareRPMVersion(inst, RPMEVR(fix)) >= 0 {
			return true // installed >= same-stream fix → the fix is present
		}
	}
	return false
}

// RPMEVR normalizes an RPM NEVRA or bare version to its epoch:version-release for comparison: it
// strips a trailing .arch and takes the last two hyphen-separated segments (version-release),
// which drops a package-name prefix ("openssl-1:1.0.2k-16.el8" → "1:1.0.2k-16.el8") while
// leaving an already-bare EVR ("1.0.2k-16.el8") unchanged. RPM versions and releases never
// contain a hyphen, so the last-two split is exact for a NEVRA and a no-op for an EVR.
//
// Exported as THE single rpm fix-version normalization (EDR-VEX-01 D8): Red Hat states fixes as
// full NEVRAs while OSV states bare EVRs, and two normalization paths rendered the same fix
// twice. Knowledge's reconciliation runs every rpm-class fix through this before folding.
func RPMEVR(nevra string) string {
	s := StripVersionQualifiers(strings.TrimSpace(nevra))
	if i := strings.LastIndex(s, "."); i >= 0 {
		for _, arch := range rpmArchSuffixes {
			if s[i+1:] == arch {
				s = s[:i]
				break
			}
		}
	}
	parts := strings.Split(s, "-")
	if len(parts) >= 2 {
		return parts[len(parts)-2] + "-" + parts[len(parts)-1]
	}
	return s
}

// RPMPackageName extracts the package name from an RPM NEVRA ("openssl-1:1.0.2k-16.el8" ->
// "openssl"), returning "" for a bare EVR that names no package.
//
// It is the inverse of RPMEVR: RPM versions and releases never contain a hyphen, so a NEVRA is
// exactly name + "-" + version + "-" + release and the name is everything before the last two
// segments. Two segments alone is a bare EVR, which names nothing.
//
// It exists so a vendor fix expressed as a NEVRA can be ATTRIBUTED to its package. A fix whose
// package is unknown cannot be used to decide about a component (KN-FIX-1) — the association is
// what makes the verdict about the right software.
func RPMPackageName(nevra string) string {
	s := StripVersionQualifiers(strings.TrimSpace(nevra))
	if name, ok := moduleNEVRAName(s); ok {
		return name
	}
	if i := strings.LastIndex(s, "."); i >= 0 {
		for _, arch := range rpmArchSuffixes {
			if s[i+1:] == arch {
				s = s[:i]
				break
			}
		}
	}
	parts := strings.Split(s, "-")
	if len(parts) < 3 {
		return "" // bare EVR (or unparseable) — names no package
	}
	return strings.Join(parts[:len(parts)-2], "-")
}

// moduleNEVRAName reads the package name out of a MODULE NEVRA — the `name:stream-context`
// form Red Hat states modular fixes in ("httpd:2.4-8040020211008164252.522a0ee4" -> "httpd").
//
// It is separate from the NEVRA path because the two forms disagree on what a hyphen means: a
// plain NEVRA is name-version-release, so the name is everything before the LAST two hyphen
// segments; a module NEVRA has exactly one hyphen (stream/context) and its name ends at the
// FIRST colon. Running the NEVRA rule over a module NEVRA yields "" — fewer than three
// segments — which is how KN-MODULE-2 happened: Red Hat's el8 module fix was stored
// unattributed, an unattributed fix may never satisfy a per-component verdict (KN-FIX-1), and a
// patched el8.10 modular httpd therefore sat `open` on a KEV CVE while the posture offered an
// el7 build as its fix.
//
// Two forms must NOT be mistaken for it, and both were caught by the existing tests:
//
//   - a plain NEVRA whose epoch colon follows a hyphen — "openssl-1:1.0.2k-16.el8";
//   - a BARE EVR carrying an epoch, where the colon leads — "1:1.0.2k-16.el8", "0:2.28-251.el8".
//
// The second is why a position rule alone is not enough: that colon leads, exactly like a module
// name's. The discriminator is that an epoch is a NUMBER while a module name is a name — an rpm
// epoch is defined as an unsigned integer, and no rpm package name may be all digits (nor contain
// ":"), so an all-digit prefix is an epoch and never a module.
func moduleNEVRAName(s string) (string, bool) {
	colon := strings.Index(s, ":")
	if colon <= 0 {
		return "", false
	}
	if hyphen := strings.Index(s, "-"); hyphen >= 0 && hyphen < colon {
		return "", false // epoch colon inside a plain NEVRA, not a module stream
	}
	name := s[:colon]
	if strings.TrimLeft(name, "0123456789") == "" {
		return "", false // a leading all-digit segment is an EPOCH, not a module name
	}
	return name, true
}

// RPMModuleNEVRAMajor reads the RHEL major out of a Red Hat MODULE NEVRA
// ("httpd:2.4-8100020261209200150.489197e6" → "8"). The module version is the platform
// (major, two-digit minor, two-digit patch) followed by a 14-digit build timestamp, so the
// major is whatever leads those eighteen digits. Returns "" for anything that is not a module
// NEVRA or does not spell that shape.
//
// It exists because a module NEVRA carries no ".elN" marker, so RPMReleaseMajor cannot place
// it and every "same EL major" check failed open on it: measured 2026-12-21, an el9 Finding
// was offered the el8 module `httpd:2.4-8100020261209200150…` as its fix (AI-FIX-DATA-2). It is
// deliberately a separate reader — RPMReleaseMajor decides vendor-fix VERDICTS, and a module
// identifier names no build an installed rpm can be ordered against.
func RPMModuleNEVRAMajor(version string) string {
	v := strings.TrimSpace(version)
	if _, ok := moduleNEVRAName(v); !ok {
		return ""
	}
	dash := strings.LastIndex(v, "-")
	if dash < 0 {
		return ""
	}
	digits := v[dash+1:]
	if dot := strings.Index(digits, "."); dot >= 0 {
		digits = digits[:dot]
	}
	const platformMinorPatchAndStamp = 18
	if len(digits) <= platformMinorPatchAndStamp || strings.TrimLeft(digits, "0123456789") != "" {
		return ""
	}
	return digits[:len(digits)-platformMinorPatchAndStamp]
}

// IsRPMModuleStream reports whether a fix version is a MODULE-STREAM rebuild rather than a fix to
// the package itself — RHEL/Rocky modular builds carry a `.module+elN` marker.
//
// The distinction matters because a modular advisory (RHSA for `python38`, `python39`, …) lists
// EVERY RPM rebuilt in that stream as affected-and-fixed, not only the package carrying the flaw.
// A vulnerability database records that faithfully, so a card legitimately attributes a Python
// `tarfile` fix to `python-ply`. Measured on a live estate: five of the top fifteen posture rows
// pinned interpreter CVEs onto unrelated packages this way (KN-MODULE-1).
//
// It is NOT a reason to drop the fix — upgrading the module IS the correct remediation on a
// modular system. It is a reason to label it, and to prefer a package-specific fix when the card
// holds both, so an operator is not told to upgrade python3-ply for a tarfile bug when a direct
// fix exists.
//
// The second form is Red Hat's MODULE NEVRA ("httpd:2.4-8040020211008164252.522a0ee4"), which
// carries no `.module+el` marker at all — that marker appears on the INSTALLED build, not on the
// advisory's module identifier. Both are module-stream rebuilds and must classify alike, or the
// KN-MODULE-1 ordering silently treats a module fix as a direct one (KN-MODULE-2).
func IsRPMModuleStream(version string) bool {
	if strings.Contains(version, ".module+el") {
		return true
	}
	_, ok := moduleNEVRAName(strings.TrimSpace(version))
	return ok
}

// RPMModuleBuild names the MODULE BUILD an rpm was produced by: the part of a modular release
// that follows ".module+" up to the build context, minor stream included
// ("2.1.2-119.module+el8.10.0+25387+b232f1b4" -> "el8.10.0+25387+b232f1b4"). Returns "" for a
// plain build, for a module NEVRA (`name:stream-context`, which names a module and no build),
// and for anything that does not spell the three parts.
//
// The build number is issued once by the module build service, so two rpms that carry the same
// value were produced by ONE build of one module stream — a package the build reused from an
// earlier one keeps the earlier value. That is the fact the same-build verdict leans on
// (EDR-VERDICT-01 D11): the value is compared for equality and never ordered. A rebuild suffix
// after the context (httpd's "+40257+286895ef.9") and a trailing arch are not part of it.
func RPMModuleBuild(version string) string {
	v := StripVersionQualifiers(strings.TrimSpace(version))
	i := strings.Index(v, ".module+el")
	if i < 0 {
		return ""
	}
	parts := strings.SplitN(v[i+len(".module+"):], "+", 3)
	if len(parts) != 3 {
		return ""
	}
	context := parts[2]
	if j := strings.IndexByte(context, '.'); j >= 0 {
		context = context[:j]
	}
	if parts[1] == "" || strings.TrimLeft(parts[1], "0123456789") != "" || context == "" {
		return ""
	}
	return parts[0] + "+" + parts[1] + "+" + context
}

// The rpm vendors a module build number can belong to (EDR-VERDICT-01 D12). Each runs its own
// module build service, so a build number is only ordered against one from the same vendor.
const (
	RPMVendorRedHat = "redhat"
	RPMVendorRocky  = "rocky"
	RPMVendorAlma   = "almalinux"
)

// RPMVendor names the vendor that built an rpm component, read from its purl namespace
// ("pkg:rpm/redhat/…" -> "redhat", "pkg:rpm/rocky/…" -> "rocky"). Returns "" for anything that
// is not an rpm purl and for a namespace this table does not know: an unknown vendor is a valid
// state, and the caller must treat it as "cannot tell", never as a mismatch.
func RPMVendor(purl string) string {
	rest, ok := strings.CutPrefix(strings.ToLower(strings.TrimSpace(purl)), "pkg:rpm/")
	if !ok {
		return ""
	}
	namespace, _, found := strings.Cut(rest, "/")
	if !found {
		return ""
	}
	switch namespace {
	case "redhat", "rhel":
		return RPMVendorRedHat
	case "rocky", "rocky-linux", "rockylinux":
		return RPMVendorRocky
	case "almalinux", "alma":
		return RPMVendorAlma
	default:
		return ""
	}
}

// RPMInstalledVersion is the version an rpm-class component is COMPARED as: its version field
// with the epoch restored from the purl's `epoch=` qualifier when the field omits it. Returns
// the version unchanged for any other ecosystem, for a version that already carries a numeric
// "N:" prefix, or when the purl states no epoch (or epoch 0).
//
// It exists because producers disagree on where the epoch lives. Trivy and Syft spell the
// version "1:21.0.12.1.1-1.1.el8" and ALSO put `epoch=1` on the purl; the Nessus inventory
// converter puts it on the purl only (so a Nessus advisory line, which never prints the epoch,
// still resolves onto the component). Red Hat and OSV state every fix bound WITH its epoch, and
// rpm ordering compares the epoch first — so a version read without it sits below every bound
// of an epoch-1 package however new its build. Measured 2026-10-27 on a fully patched RHEL 8
// host: java-21-openjdk 21.0.12.1.1-1.1.el8 "below" 1:21.0.12.1.1-1.1.el8, the same build.
// OSV discovery already restored the epoch this way for its query; the fixed-verdict did not,
// and the two read the same component differently (KN-EPOCH-1).
func RPMInstalledVersion(ecosystem, version, purl string) string {
	v := strings.TrimSpace(version)
	if v == "" || ClassifyEcosystem(ecosystem) != VersionClassRPM || HasRPMEpoch(v) {
		return v
	}
	if ep := PURLQualifier(purl, "epoch"); ep != "" && ep != "0" && strings.TrimLeft(ep, "0123456789") == "" {
		return ep + ":" + v
	}
	return v
}

// HasRPMEpoch reports whether an rpm version already carries a numeric "N:" epoch prefix.
func HasRPMEpoch(v string) bool {
	i := strings.IndexByte(v, ':')
	return i > 0 && strings.TrimLeft(v[:i], "0123456789") == ""
}
