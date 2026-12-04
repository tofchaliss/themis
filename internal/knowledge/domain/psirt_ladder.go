package domain

import (
	"net/url"
	"strings"
)

// The PSIRT matching ladder (EDR-PSIRT-02 D4, step I3). A world CVE is tied to a release's
// component on one of four rungs, and the rung says how strong the tie is:
//
//	1  match     the Themis engine matched the component (purl, range, vendor statement)
//	2  identity  the source states the same package identity (purl type, namespace, name)
//	3  alias     a person confirmed that the source's name means this component (D6)
//	4  name      the normalized names are alike, and nothing more
//
// Rungs 2 to 4 say "may be present" and never "affected": the ladder compares no version, the
// engine does. A lower rung never becomes a higher one by itself; only a person's confirmation
// (rung 3) or the engine's own match (rung 1) raises it. These are the pure rules; the app
// supplies the names and stores what the rules find.

// The rungs, strongest first.
const (
	RungMatch    = 1
	RungIdentity = 2
	RungAlias    = 3
	RungName     = 4
)

// What a tie was made on, on our side.
const (
	FieldEngine          = "engine"           // the engine's own match
	FieldPackageIdentity = "package_identity" // the component's purl identity
	FieldAlias           = "alias"            // a confirmed alias for the component's identity
	FieldName            = "name"             // the component's name
	FieldSourcePackage   = "source_package"   // the source package the component was built from
	FieldPath            = "path"             // the last segment of a path-shaped name
)

// MatchedOnEngine is what an engine match shows as "matched on": it rests on no source name.
const MatchedOnEngine = "themis"

// RungKind is the rung's name on the wire; "" for a number that is no rung.
func RungKind(rung int) string {
	switch rung {
	case RungMatch:
		return "match"
	case RungIdentity:
		return "identity"
	case RungAlias:
		return "alias"
	case RungName:
		return "name"
	default:
		return ""
	}
}

// PackageIdentity reads a purl into the package identity the ladder compares:
// "type/namespace/name" in lower case, percent-decoded, without version, qualifiers or
// subpath ("pkg:npm/%40scope/core@7.0.0" reads "npm/@scope/core"). A PyPI name is compared the
// way PyPI compares it ("_" and "." as "-"). "" when the text is not a purl with a type and a
// name.
func PackageIdentity(purl string) string {
	rest, ok := strings.CutPrefix(strings.TrimSpace(purl), "pkg:")
	if !ok {
		return ""
	}
	if i := strings.IndexAny(rest, "?#"); i >= 0 {
		rest = rest[:i]
	}
	if i := strings.LastIndexByte(rest, '@'); i > strings.LastIndexByte(rest, '/') {
		rest = rest[:i]
	}
	segs := strings.Split(strings.Trim(rest, "/"), "/")
	if len(segs) < 2 {
		return ""
	}
	for i, seg := range segs {
		if decoded, err := url.PathUnescape(seg); err == nil {
			seg = decoded
		}
		seg = strings.ToLower(strings.TrimSpace(seg))
		if seg == "" {
			return ""
		}
		segs[i] = seg
	}
	if segs[0] == "pypi" {
		last := len(segs) - 1
		segs[last] = strings.NewReplacer("_", "-", ".", "-").Replace(segs[last])
	}
	return strings.Join(segs, "/")
}

// ComponentIdentity is our side of an alias and of rung 2: the component's package identity
// when it has a purl, else "name:" and its normalized name. It carries no version, so one
// identity covers every release that ships the package. "" when the component has neither.
func ComponentIdentity(purl, name string) string {
	if id := PackageIdentity(purl); id != "" {
		return id
	}
	if n := NormalizeProductName(name); n != "" {
		return "name:" + n
	}
	return ""
}

// ComponentKey names a component within one release: its purl as the SBOM wrote it, else
// "name:" and its name. Unlike the identity it keeps the version, so a release that moves to
// a new version of a package holds a new component.
func ComponentKey(purl, name string) string {
	if p := strings.TrimSpace(purl); p != "" {
		return p
	}
	if n := strings.TrimSpace(name); n != "" {
		return "name:" + n
	}
	return ""
}

// LadderComponent is one component of one release, as the ladder sees it.
type LadderComponent struct {
	ReleaseID string
	Name      string
	Source    string
	PURL      string
}

// Key is the component's key within its release (ComponentKey).
func (c LadderComponent) Key() string { return ComponentKey(c.PURL, c.Name) }

// Identity is the component's version-free identity (ComponentIdentity).
func (c LadderComponent) Identity() string { return ComponentIdentity(c.PURL, c.Name) }

// Evidence is what ties a CVE to a component: the rung, what the source said that matched,
// which side of ours it matched, and the source's name pair when a name was what matched.
type Evidence struct {
	Rung         int
	MatchedOn    string
	Field        string
	SourceVendor string
	SourceName   string
}

// StrongerThan orders evidence: the lower rung first, then the texts, so that the one an
// association shows does not depend on the order the sources were read in.
func (e Evidence) StrongerThan(o Evidence) bool {
	if e.Rung != o.Rung {
		return e.Rung < o.Rung
	}
	if e.MatchedOn != o.MatchedOn {
		return e.MatchedOn < o.MatchedOn
	}
	if e.Field != o.Field {
		return e.Field < o.Field
	}
	if e.SourceVendor != o.SourceVendor {
		return e.SourceVendor < o.SourceVendor
	}
	return e.SourceName < o.SourceName
}

// LineNames is what one index line says it affects: the names its sources gave
// ("vendor:product", read by AffectedRefs) and the package identities they stated.
type LineNames struct {
	Refs     []AffectedRef
	Packages []string
}

// LadderIndex holds the components of the estate so that one index line is looked up, not
// compared against every component: a pass ties tens of thousands of lines to thousands of
// components.
type LadderIndex struct {
	comps      []LadderComponent
	identity   []string
	others     []map[string]struct{} // the segments before the last, of a path-shaped name
	whole      map[string][]wholeEntry
	last       map[string][]int
	byIdentity map[string][]int
	byKey      map[[2]string]int // release id and component key: one component per key
}

type wholeEntry struct {
	idx   int
	field string
}

// NewLadderIndex indexes the components. A component with no name and no purl has no key and
// is left out, and so is a second component with the key of one already indexed.
func NewLadderIndex(comps []LadderComponent) *LadderIndex {
	x := &LadderIndex{whole: map[string][]wholeEntry{}, last: map[string][]int{}, byIdentity: map[string][]int{}, byKey: map[[2]string]int{}}
	for _, c := range comps {
		key := [2]string{c.ReleaseID, c.Key()}
		if _, dup := x.byKey[key]; dup || key[1] == "" {
			continue
		}
		i := len(x.comps)
		x.byKey[key] = i
		x.comps = append(x.comps, c)
		id := c.Identity()
		x.identity = append(x.identity, id)
		x.byIdentity[id] = append(x.byIdentity[id], i)
		name := NormalizeProductName(c.Name)
		if name != "" {
			x.whole[nameKey(name)] = append(x.whole[nameKey(name)], wholeEntry{idx: i, field: FieldName})
		}
		if src := NormalizeProductName(c.Source); src != "" && src != name {
			x.whole[nameKey(src)] = append(x.whole[nameKey(src)], wholeEntry{idx: i, field: FieldSourcePackage})
		}
		var others map[string]struct{}
		if segs := strings.Split(c.Name, "/"); len(segs) > 1 {
			others = map[string]struct{}{}
			for _, s := range segs[:len(segs)-1] {
				n := NormalizeProductName(s)
				others[n] = struct{}{}
				if dot := strings.Index(n, "."); dot > 0 {
					others[n[:dot]] = struct{}{}
				}
			}
			l := NormalizeProductName(segs[len(segs)-1])
			x.last[l] = append(x.last[l], i)
		}
		x.others = append(x.others, others)
	}
	return x
}

// Len is the number of indexed components.
func (x *LadderIndex) Len() int { return len(x.comps) }

// Component returns the component at an index Candidates reported.
func (x *LadderIndex) Component(i int) LadderComponent { return x.comps[i] }

// Candidates ties one index line to the components it may be present in, on rungs 2 to 4, and
// returns the strongest evidence per component. rejectedOnly are the components whose only tie
// was a name a person rejected for them: they are not candidates, and the caller records why.
//
// The name rule is the one the alert has used since EDR-PSIRT-01 (measured on the VM,
// 2026-11-24): a component matches when its name or its source package equals the affected
// product after normalization, a leading "lib" aside; a path-shaped name (a Go module, a scoped
// npm package) also matches on its last segment, but only when the ref's vendor is one of its
// other segments. A name shorter than three characters matches nothing.
func (x *LadderIndex) Candidates(line LineNames, book AliasBook) (found map[int]Evidence, rejectedOnly map[int]struct{}) {
	found = map[int]Evidence{}
	offer := func(i int, e Evidence) {
		if cur, ok := found[i]; !ok || e.StrongerThan(cur) {
			found[i] = e
		}
	}
	for _, p := range line.Packages {
		for _, i := range x.byIdentity[p] {
			offer(i, Evidence{Rung: RungIdentity, MatchedOn: p, Field: FieldPackageIdentity})
		}
	}
	rejected := map[int]struct{}{}
	for _, r := range line.Refs {
		product, vendor := NormalizeProductName(r.Product), NormalizeProductName(r.Vendor)
		if len(product) < minMatchNameLen {
			continue
		}
		said := product
		if vendor != "" {
			said = vendor + ":" + product
		}
		// A confirmed alias names its component whatever the two spellings are.
		for _, id := range book.confirmedFor(vendor, product) {
			for _, i := range x.byIdentity[id] {
				offer(i, Evidence{Rung: RungAlias, MatchedOn: said, Field: FieldAlias, SourceVendor: vendor, SourceName: product})
			}
		}
		byName := func(i int, on, field string) {
			switch book.State(AliasPair{SourceVendor: vendor, SourceName: product, ComponentIdentity: x.identity[i]}) {
			case AliasRejected:
				rejected[i] = struct{}{}
			case AliasConfirmed: // offered above, as rung 3
			default:
				offer(i, Evidence{Rung: RungName, MatchedOn: on, Field: field, SourceVendor: vendor, SourceName: product})
			}
		}
		for _, w := range x.whole[nameKey(product)] {
			byName(w.idx, product, w.field)
		}
		if vendor == "" {
			continue
		}
		for _, i := range x.last[product] {
			if _, ok := x.others[i][vendor]; ok {
				byName(i, vendor+":"+product, FieldPath)
			}
		}
	}
	rejectedOnly = map[int]struct{}{}
	for i := range rejected {
		if _, tied := found[i]; !tied {
			rejectedOnly[i] = struct{}{}
		}
	}
	return found, rejectedOnly
}
