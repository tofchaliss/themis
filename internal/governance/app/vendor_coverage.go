package app

import (
	"strings"

	"github.com/themis-project/themis/internal/governance/domain"
	"github.com/themis-project/themis/internal/kernel/value"
)

// VendorNotAffected is the raise rule's answer, readable: whether the vendor's not_affected
// statements settle the whole Finding, and if not, what stands in the way (EDR-VEX-02 D27). A
// proposal raised before the rule existed is still waiting on many Findings; this is what tells a
// reader, and the bulk-accept script, that it would not be raised today.
type VendorNotAffected struct {
	SettlesFinding bool
	Gap            string // plain language; "" when it settles the Finding
}

// vendorNotAffectedFor derives it at read time from the same rule the raise uses, so the two
// cannot disagree. nil when no applicable not_affected statement names a component here.
func vendorNotAffectedFor(f *domain.Finding, release value.ProductScope, statements []Applicability, fixes []FixedVersion) *VendorNotAffected {
	for _, a := range statements {
		if a.Status == vexStatusNotAffected && applicabilityOf(release, a) == value.ScopeApplicable && f.CoversPackage(a.Package) {
			gap := notAffectedGap(f, release, statements, fixes)
			return &VendorNotAffected{SettlesFinding: gap == "", Gap: gap}
		}
	}
	return nil
}

// notAffectedGap says why the vendor's not_affected statements do NOT settle a whole Finding,
// or "" when they do (EDR-VEX-02 D26, VEX-PARTIAL-1).
//
// A proposal's stance is about the Finding, while a vendor statement is about one package.
// Raising on the first covered component turned "openssl-libs is not affected" into "this
// Finding is not affected", whatever the other components or the vendor's other statements
// said. So every LIVE component must be settled: installed, not already cleared by a vendor
// fix, and not merely in a rebuild set (an unknown claim class counts as live, as everywhere).
//
// Every doubt is a gap. The cost of a gap is that a person decides without a suggestion; the
// cost of a wrong suggestion is a live vulnerability signed off as harmless.
func notAffectedGap(f *domain.Finding, release value.ProductScope, statements []Applicability, fixes []FixedVersion) string {
	var applicable []Applicability
	for _, a := range statements {
		if strings.TrimSpace(a.Package) != "" && applicabilityOf(release, a) == value.ScopeApplicable {
			applicable = append(applicable, a)
		}
	}
	settled := 0
	for _, c := range f.ActiveComponents() {
		if !c.VerdictIsOpen() || !c.ActsAsCarrier() {
			continue
		}
		if gap := componentGap(c, applicable, fixes); gap != "" {
			return gap
		}
		settled++
	}
	if settled == 0 {
		// "Every live component is settled" is trivially true of none, and says nothing.
		return "none of its packages is still open to the flaw, so the vendor statement clears nothing"
	}
	return ""
}

// componentGap says why the applicable statements do not settle one component, or "".
func componentGap(c domain.MatchedComponent, applicable []Applicability, fixes []FixedVersion) string {
	module := value.IsRPMModuleStream(c.Version)
	stated := false
	for _, a := range applicable {
		if !c.NamedBy(a.Package) {
			continue
		}
		if a.Status == vexStatusNotAffected {
			// A bare package name is the vendor's name for the PLAIN build; a module build is
			// a separate product of theirs. Only a statement naming the PURL speaks for one.
			stated = stated || !module || strings.HasPrefix(strings.TrimSpace(a.Package), "pkg:")
			continue
		}
		if a.Status == vexStatusFixed && a.FixedVersion != "" &&
			(value.IsRPMModuleStream(a.FixedVersion) != module || carriesFix(c, a.FixedVersion)) {
			continue // the other kind of build, or a fix these files already carry
		}
		return "the vendor also says " + a.Status + " for " + a.Package
	}
	if !stated {
		return "no vendor statement clears " + c.Name
	}
	for _, x := range fixes {
		// Only a build that is POSITIVELY of this component's own EL stream and kind counts: an
		// upstream version number is expected to sit above a distro backport and says nothing.
		major := value.RPMReleaseMajor(x.Version)
		if major == "" || major != value.RPMReleaseMajor(c.Version) ||
			value.IsRPMModuleStream(x.Version) != module || !fixAppliesTo(x, c) || carriesFix(c, x.Version) {
			continue
		}
		return "a newer fix build " + x.Version + " is published for " + x.Package
	}
	return ""
}

// carriesFix reports that the installed rpm is at or past a fix build of its own EL stream.
func carriesFix(c domain.MatchedComponent, fix string) bool {
	return value.RPMFixedByStream("rpm", value.RPMInstalledVersion("rpm", c.Version, c.PURL), []string{fix})
}
