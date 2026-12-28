package domain

import (
	"net/url"
	"strings"
)

// ComponentLines renders the Finding's components for a DECISION prompt: FindingView's own
// lines, with every OPEN one read against the vendor statements first (AI-EVAL-2).
//
// Which statement settles which component is a join over names and build kinds, not a
// judgement. Asked to do it from prompt rules, the model repeatedly missed that perl-libs is
// built from the source package the vendor named. Nothing is decided here: the label is
// context for a recommendation that a human or a policy still has to accept.
func (p FindingAssessment) ComponentLines() []string {
	lines := p.Finding.ComponentLines()
	open := make([]rpmComponent, len(lines))
	settled := map[string]bool{}
	for i, purl := range p.Finding.Components {
		class := ""
		if i < len(p.Finding.ClaimClasses) {
			class = p.Finding.ClaimClasses[i]
		}
		state, _, _ := p.Finding.verdictAt(i)
		c, ok := parseRPMComponent(purl)
		if !ok || c.module || class == "scope" || state == "cleared_vendor_fix" {
			continue
		}
		open[i] = c
		by := p.notAffectedFor(c)
		if by == "" {
			continue
		}
		if why := p.evidenceAgainst(c); why != "" {
			lines[i] = purl + " — OPEN, CONFLICTING EVIDENCE: the vendor says not_affected for " + by + ", but " + why
			continue
		}
		settled[strings.ToLower(by)] = true
		lines[i] = purl + " — SETTLED by the vendor: not_affected, stated for " + by + " and matched to this release"
	}
	if !p.onlyModuleFixes() {
		return lines
	}
	for i, c := range open {
		if c.name == "" || p.notAffectedFor(c) != "" || p.evidenceAgainst(c) != "" {
			continue
		}
		for pkg := range settled {
			if strings.HasPrefix(strings.ToLower(c.name), pkg+"-") {
				lines[i] = p.Finding.Components[i] + " — TO CHECK: the vendor cleared " + pkg +
					" but does not name this add-on package, and every fix build on record is for the separate MODULE build; no evidence that this copy is affected"
				break
			}
		}
	}
	return lines
}

// notAffectedFor returns the package of an applicable vendor not_affected statement that names
// the component, by its own name or its source package; "" when there is none.
func (p FindingAssessment) notAffectedFor(c rpmComponent) string {
	for _, v := range p.VendorStatements {
		if v.Applicability == "applicable" && v.CoversComponent && v.Status == "not_affected" && c.named(v.Package) {
			return v.Package
		}
	}
	return ""
}

// evidenceAgainst says what contradicts a not_affected for a plain component: any other vendor
// status for its package, or a fix build for it. Module builds are a separate product of the
// vendor and contradict nothing; a statement that does not say which build it means does.
func (p FindingAssessment) evidenceAgainst(c rpmComponent) string {
	for _, v := range p.VendorStatements {
		if v.Applicability != "applicable" || !v.CoversComponent || v.Status == "not_affected" ||
			!c.named(v.Package) || isModuleBuild(v.FixedVersion) {
			continue
		}
		return "it also says " + v.Status + " for " + v.Package
	}
	for _, f := range p.Knowledge.Fixes {
		if c.named(f.Package) && !isModuleBuild(f.Version) {
			return "a fix build " + f.Version + " is published for " + f.Package
		}
	}
	return ""
}

// onlyModuleFixes reports that fixes are on record and every one is a module build.
func (p FindingAssessment) onlyModuleFixes() bool {
	for _, f := range p.Knowledge.Fixes {
		if !isModuleBuild(f.Version) {
			return false
		}
	}
	return len(p.Knowledge.Fixes) > 0
}

// rpmComponent is what a statement can be matched against: the package, the source package it
// was built from, and whether this copy is itself a module build.
type rpmComponent struct {
	name, source string
	module       bool
}

func (c rpmComponent) named(pkg string) bool {
	return pkg != "" && (strings.EqualFold(pkg, c.name) || strings.EqualFold(pkg, c.source))
}

// parseRPMComponent reads an rpm purl. Anything else reports false: the plain/module split and
// the source-package naming are rpm notions.
func parseRPMComponent(purl string) (rpmComponent, bool) {
	if !strings.HasPrefix(purl, "pkg:rpm/") {
		return rpmComponent{}, false
	}
	path, query, _ := strings.Cut(purl, "?")
	path, version, _ := strings.Cut(path, "@")
	name := unescape(path[strings.LastIndex(path, "/")+1:])
	c := rpmComponent{name: name, module: isModuleBuild(unescape(version))}
	for _, kv := range strings.Split(query, "&") {
		key, val, _ := strings.Cut(kv, "=")
		switch key {
		case "rpmmod":
			c.module = true
		case "upstream":
			c.source = sourceName(unescape(val))
		}
	}
	return c, name != ""
}

// sourceName takes the package out of a source rpm file name, `perl-5.26.3-423.el8.src.rpm`.
func sourceName(s string) string {
	nvr, isFile := strings.CutSuffix(s, ".src.rpm")
	if !isFile {
		return s
	}
	for range 2 { // drop the release, then the version
		i := strings.LastIndex(nvr, "-")
		if i < 0 {
			return ""
		}
		nvr = nvr[:i]
	}
	return nvr
}

// isModuleBuild recognises `…module+el8…` and the `name:stream-number` form of a module
// advisory. A numeric prefix (`4:5.26`) is an rpm epoch, not a module name.
func isModuleBuild(version string) bool {
	if strings.Contains(version, ".module") {
		return true
	}
	prefix, _, found := strings.Cut(version, ":")
	return found && strings.Trim(prefix, "0123456789") != ""
}

func unescape(s string) string {
	if out, err := url.PathUnescape(s); err == nil {
		return out
	}
	return s
}
