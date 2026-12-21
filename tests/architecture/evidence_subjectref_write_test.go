package architecture

// EDR-INTAKE-01 B2: the Evidence -> Registry seam gains EXACTLY ONE write — find or
// create a VERSION under a project that already exists — and the bound is structural
// rather than a comment asking for restraint. D7's wall ("a write from Evidence into
// Registry is neither an event nor a read") is narrowed, not removed: a typo in a
// Product or Project name must stay a refusal, and it does because there is no verb
// here that could create either.
//
// This is the assertion the EDR promises ("an architecture test asserts the seam
// exposes no other write"). It is written against the seam's EXPORTED types rather than
// its call sites, because a second write would arrive as a new method on one of them
// long before anybody called it — and the exported surface is what a future caller can
// reach for. The registry's own `UpsertRelease` verb therefore lives on an unexported
// interface inside the adapter: a write the package cannot offer anyone is not a second
// write, and anything that re-exported it would be caught here.
//
// B8 (owner, 2026-12-16) widens the bound by exactly one named write — find or create a
// PROJECT under an existing product, for a routing build_id (`project:image:tag`) — and
// this test is where that widening is recorded. A product verb is still refused.

import (
	"go/types"
	"sort"
	"strings"
	"testing"

	"golang.org/x/tools/go/packages"
)

// `module` is this suite's own module path, declared once in architecture_test.go and
// shared by every file in package `architecture`.
const (
	evidenceApp        = module + "/internal/evidence/app"
	evidenceSubjectRef = module + "/internal/evidence/adapters/subjectref"
)

// seamReads are the seam's READ methods, named one by one. An allow-list rather than a
// name heuristic: "a method starting with Get is a read" is a convention a future
// method can quietly break, while a name missing from this list fails the test and
// forces the question "is that a write?" to be answered deliberately.
var seamReads = map[string]bool{
	"ReleaseExists":      true, // does this release id exist (Evidence's SubjectRef port)
	"ProductIDByName":    true, // exact product name -> id, abstaining
	"ProjectIDByName":    true, // exact project name under a product -> id
	"ReleaseIDByVersion": true, // exact version under a project -> id
	"ProductOfRelease":   true, // release -> project -> owning product (B7's authorization hop)
	"Resolve":            true, // the resolver's own read-only answer
}

// theWrites are the writes the seam may expose, by name, each with its pinned shape.
// EDR-INTAKE-01 B2 allowed ONE (find or create a version under an existing project);
// B8 (owner, 2026-12-16) added ONE more, visibly here: find or create a PROJECT under an
// existing product, for a routing build_id (`project:image:tag`). There is still no
// product verb, so a typo in a product name stays a refusal. Anything else is a third
// write and fails this test; a widening of either shape (a fourth parameter would be
// the beginning of "create whatever is missing") fails it too.
var theWrites = map[string]struct{ params, results []string }{
	"FindOrCreateRelease": {params: []string{"context.Context", "string", "string"}, results: []string{"string", "bool", "error"}},
	"FindOrCreateProject": {params: []string{"context.Context", "string", "string"}, results: []string{"string", "bool", "error"}},
}

// theOneWrite names the B2 write in messages of the import test below.
const theOneWrite = "FindOrCreateRelease"

func TestEvidenceRegistrySeamExposesOneWrite(t *testing.T) {
	pkgs := loadTyped(t, evidenceApp, evidenceSubjectRef)

	// 1. The port itself: exactly the named writes, and no product verb to reach for.
	port := lookupInterface(t, pkgs[evidenceApp], "ReleaseProvisioner")
	if n := port.NumMethods(); n != len(theWrites) {
		t.Fatalf("app.ReleaseProvisioner has %d methods, want exactly %d — the interface's shape IS B2/B8's bound", n, len(theWrites))
	}
	for i := 0; i < port.NumMethods(); i++ {
		if _, ok := theWrites[port.Method(i).Name()]; !ok {
			t.Errorf("app.ReleaseProvisioner has %q, which is not one of the named writes", port.Method(i).Name())
		}
	}

	// 2. The seam: every method it EXPOSES is one of the named reads, or one of the
	// named writes — under those names, because a second name for the same operation is
	// a second thing a future caller can reach for.
	var writes []string
	for name, m := range exportedMethods(t, pkgs[evidenceSubjectRef]) {
		method := strings.SplitN(name, ".", 2)[1]
		if seamReads[method] {
			continue
		}
		want, ok := theWrites[method]
		if !ok {
			t.Errorf("%s is neither one of the seam's documented reads nor one of its named writes; "+
				"another write into Registry is a decision, not an implementation detail (EDR-INTAKE-01 B2, B8)", name)
			continue
		}
		writes = append(writes, name)
		if got := signatureShape(m.Type()); got.params != nil &&
			(strings.Join(got.params, ",") != strings.Join(want.params, ",") ||
				strings.Join(got.results, ",") != strings.Join(want.results, ",")) {
			t.Errorf("%s takes (%s) and returns (%s), want (%s) -> (%s)",
				name, strings.Join(got.params, ", "), strings.Join(got.results, ", "),
				strings.Join(want.params, ", "), strings.Join(want.results, ", "))
		}
		if strings.Contains(method, "Product") {
			t.Errorf("%s names Product: intake never creates a product, which stays human-owned", name)
		}
	}
	sort.Strings(writes)
	// Counted: fewer means the seam lost a write, more means two exported types can
	// each write into Registry — which is the shape this test exists to refuse.
	if len(writes) != len(theWrites) {
		t.Errorf("the seam's exported write surface is %v, want exactly the named writes", writes)
	}
	t.Logf("the seam's write surface: %v", writes)
}

// TestEvidenceDoesNotImportRegistry is the other half of the same bound, and the half
// that makes the first one worth having: the seam exposes one write BECAUSE the Evidence
// context cannot reach the registry's own API at all. Only `cmd/evidence` — the
// composition root, the one place that is allowed to know both sides — imports it, and
// what it hands in is a value satisfying the seam's interfaces, carrying primitives only
// (EDR-INTAKE-01 B2/D7; the read half's "no registry type reaches this context").
//
// Without this, "exactly one write" would be a statement about one package while any
// adapter could import `registry/app` and call whatever it liked.
//
// Test packages are loaded too (`Tests: true`): a test is also code that compiles, and a
// test reaching into the registry to set up an estate is exactly how the import creeps in
// — the same reason go-cleanarch scans test files.
func TestEvidenceDoesNotImportRegistry(t *testing.T) {
	const (
		evidenceTree = module + "/internal/evidence"
		registryTree = module + "/internal/registry"
		root         = module + "/cmd/evidence"
	)
	cfg := &packages.Config{Mode: packages.NeedName | packages.NeedImports, Tests: true}
	pkgs, err := packages.Load(cfg, evidenceTree+"/...", root)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if n := packages.PrintErrors(pkgs); n > 0 {
		t.Fatalf("%d load error(s)", n)
	}

	rootImportsRegistry := false
	for _, p := range pkgs {
		// The loader reports a tested package twice (the package, and the test
		// variant), and `PkgPath` carries the module path either way.
		inEvidence := strings.HasPrefix(p.PkgPath, evidenceTree+"/") || p.PkgPath == evidenceTree
		isRoot := strings.HasPrefix(p.PkgPath, root)
		for imp := range p.Imports {
			if imp != registryTree && !strings.HasPrefix(imp, registryTree+"/") {
				continue
			}
			switch {
			case isRoot:
				rootImportsRegistry = true
			case inEvidence:
				t.Errorf("%s imports %s — the Evidence context reaches Registry only through the subjectref seam, "+
					"which carries primitives and exactly one write (%s); only cmd/evidence may name a registry package",
					p.PkgPath, imp, theOneWrite)
			}
		}
	}

	// The positive control, so the rule cannot pass by the seam having quietly
	// disappeared: the composition root is where the two sides meet, and it is still
	// wiring them. If that genuinely changes — the registry read moving onto an HTTP
	// client seam, say — this line is the deliberate place to record it.
	if !rootImportsRegistry {
		t.Errorf("%s imports no registry package; the seam is wired at the composition root, so either the wiring moved "+
			"(and this test should say where) or Evidence lost its ability to resolve identity at all", root)
	}
}

// signatureShape reduces a method to its parameter and result TYPES, which is what the
// pin is about: names and receivers differ between an interface method and the concrete
// one that satisfies it, while the shape must not.
func signatureShape(t types.Type) struct{ params, results []string } {
	var out struct{ params, results []string }
	sig, ok := t.(*types.Signature)
	if !ok {
		return out
	}
	for i := 0; i < sig.Params().Len(); i++ {
		out.params = append(out.params, sig.Params().At(i).Type().String())
	}
	for i := 0; i < sig.Results().Len(); i++ {
		out.results = append(out.results, sig.Results().At(i).Type().String())
	}
	return out
}

func loadTyped(t *testing.T, patterns ...string) map[string]*packages.Package {
	t.Helper()
	cfg := &packages.Config{Mode: packages.NeedName | packages.NeedTypes | packages.NeedSyntax | packages.NeedTypesInfo}
	pkgs, err := packages.Load(cfg, patterns...)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if n := packages.PrintErrors(pkgs); n > 0 {
		t.Fatalf("%d load error(s)", n)
	}
	out := map[string]*packages.Package{}
	for _, p := range pkgs {
		out[p.PkgPath] = p
	}
	for _, want := range patterns {
		if out[want] == nil {
			t.Fatalf("package %s did not load", want)
		}
	}
	return out
}

func lookupInterface(t *testing.T, p *packages.Package, name string) *types.Interface {
	t.Helper()
	obj := p.Types.Scope().Lookup(name)
	if obj == nil {
		t.Fatalf("%s.%s is not declared", p.PkgPath, name)
	}
	iface, ok := obj.Type().Underlying().(*types.Interface)
	if !ok {
		t.Fatalf("%s.%s is not an interface", p.PkgPath, name)
	}
	return iface
}

// exportedMethods is every exported method the package's exported types expose, keyed
// "Type.Method" — interface methods and concrete methods alike, because the seam is
// both (the port and the adapter that satisfies it).
func exportedMethods(t *testing.T, p *packages.Package) map[string]types.Object {
	t.Helper()
	out := map[string]types.Object{}
	scope := p.Types.Scope()
	for _, name := range scope.Names() {
		obj := scope.Lookup(name)
		tn, ok := obj.(*types.TypeName)
		if !ok || !obj.Exported() {
			continue
		}
		if iface, ok := tn.Type().Underlying().(*types.Interface); ok {
			for i := 0; i < iface.NumMethods(); i++ {
				if m := iface.Method(i); m.Exported() {
					out[name+"."+m.Name()] = m
				}
			}
			continue
		}
		named, ok := tn.Type().(*types.Named)
		if !ok {
			continue
		}
		for _, recv := range []types.Type{named, types.NewPointer(named)} {
			for _, sel := range typeutilMethods(recv) {
				if sel.Exported() {
					out[name+"."+sel.Name()] = sel
				}
			}
		}
	}
	return out
}

// typeutilMethods is the method set of t, without pulling in a helper package for one
// loop.
func typeutilMethods(t types.Type) []*types.Func {
	ms := types.NewMethodSet(t)
	out := make([]*types.Func, 0, ms.Len())
	for i := 0; i < ms.Len(); i++ {
		if fn, ok := ms.At(i).Obj().(*types.Func); ok {
			out = append(out, fn)
		}
	}
	return out
}
