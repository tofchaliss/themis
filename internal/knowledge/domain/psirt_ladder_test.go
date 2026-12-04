package domain_test

import (
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/themis-project/themis/internal/knowledge/domain"
)

func comps(release string, pairs ...[2]string) []domain.LadderComponent {
	out := make([]domain.LadderComponent, 0, len(pairs))
	for _, p := range pairs {
		out = append(out, domain.LadderComponent{ReleaseID: release, Name: p[0], Source: p[1]})
	}
	return out
}

// nameTies lists what the name rung finds, as "{component matched-on}" in component order.
func nameTies(entries []string, cs []domain.LadderComponent) string {
	x := domain.NewLadderIndex(cs)
	found, _ := x.Candidates(domain.LineNames{Refs: refs(entries...)}, domain.NewAliasBook(nil))
	var rows []string
	for i, e := range found {
		rows = append(rows, fmt.Sprintf("{%s %s}", x.Component(i).Name, e.MatchedOn))
	}
	sort.Strings(rows)
	return "[" + strings.Join(rows, " ") + "]"
}

// The name rung (EDR-PSIRT-01 Q1, kept as rung 4): a component matches on its name or source
// package; a path's last segment matches only with the vendor among its other segments; one
// tie per component, nothing on an empty side.
func TestLadder_NameRung(t *testing.T) {
	cs := comps("r1",
		[2]string{"openssl-libs", "openssl"},
		[2]string{"golang.org/x/net", ""},
		[2]string{"github.com/go-openapi/runtime", ""},
		[2]string{"libxml2", "libxml2"},
		[2]string{"unrelated", ""},
	)
	if got := nameTies([]string{"openssl", "golang:net", "xmlsoft:libxml2", "xy", "othervendor:runtime", "runtime"}, cs); got != "[{golang.org/x/net golang:net} {libxml2 libxml2} {openssl-libs openssl}]" {
		t.Errorf("ties = %v", got)
	}
	// The VM case (2026-11-24): another vendor's "runtime" never hits the Go module; its own does.
	if got := nameTies([]string{"othervendor:runtime"}, cs); got != "[]" {
		t.Errorf("another vendor's runtime = %v", got)
	}
	if got := nameTies([]string{"go-openapi:runtime"}, cs); got != "[{github.com/go-openapi/runtime go-openapi:runtime}]" {
		t.Errorf("its own vendor = %v", got)
	}
	// The whole path as the product matches like any name.
	if got := nameTies([]string{"golang.org/x/net"}, cs); got != "[{golang.org/x/net golang.org/x/net}]" {
		t.Errorf("whole path = %v", got)
	}
	// Two affected names hit one component: one tie, the first name in sorted order shown.
	if got := nameTies([]string{"zlib", "zlib-ng"}, comps("r1", [2]string{"zlib-ng", "zlib"})); got != "[{zlib-ng zlib}]" {
		t.Errorf("two names = %v", got)
	}
	if nameTies(nil, cs) != "[]" || nameTies([]string{"openssl"}, nil) != "[]" {
		t.Error("an empty side matches nothing")
	}
	// A leading "lib" is not part of the spelling (VM 2026-11-24: "libexpat" vs "expat"); the
	// source's name is the one shown, and "libc" keeps its prefix.
	if got := nameTies([]string{"libexpat", "libc"}, comps("r1", [2]string{"expat-devel", "expat"}, [2]string{"c", ""}, [2]string{"libcurl", ""})); got != "[{expat-devel libexpat}]" {
		t.Errorf("lib prefix = %v", got)
	}
	if got := nameTies([]string{"zlib"}, comps("r1", [2]string{"libzlib", ""})); got != "[{libzlib zlib}]" {
		t.Errorf("lib prefix on the component side = %v", got)
	}
	x := domain.NewLadderIndex(cs)
	if found, _ := x.Candidates(domain.LineNames{Refs: []domain.AffectedRef{{Product: "ab"}}}, domain.NewAliasBook(nil)); len(found) != 0 {
		t.Errorf("a short ref = %v", found)
	}
}

func TestRungKind(t *testing.T) {
	for rung, want := range map[int]string{1: "match", 2: "identity", 3: "alias", 4: "name", 0: "", 5: ""} {
		if got := domain.RungKind(rung); got != want {
			t.Errorf("RungKind(%d) = %q, want %q", rung, got, want)
		}
	}
}

// The package identity is a purl without what changes between releases, in one spelling.
func TestPackageIdentity(t *testing.T) {
	for in, want := range map[string]string{
		"pkg:rpm/distro/openssl-libs@3.0.7-27.el9?arch=x86_64&distro=el9": "rpm/distro/openssl-libs",
		"pkg:npm/%40Scope/Core@7.0.0":                                     "npm/@scope/core",
		"pkg:npm/@scope/core":                                             "npm/@scope/core",
		"pkg:golang/github.com/go-openapi/runtime@v0.26.0#sub":            "golang/github.com/go-openapi/runtime",
		"pkg:pypi/Typing_Extensions@4.0":                                  "pypi/typing-extensions",
		" pkg:generic/zlib ":                                              "generic/zlib",
		"pkg:npm/%zz/core":                                                "npm/%zz/core",
		"pkg:npm":                                                         "",
		"pkg:npm//core":                                                   "",
		"openssl":                                                         "",
		"":                                                                "",
	} {
		if got := domain.PackageIdentity(in); got != want {
			t.Errorf("PackageIdentity(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestComponentIdentityAndKey(t *testing.T) {
	if got := domain.ComponentIdentity("pkg:npm/left-pad@1.0.0", "left-pad"); got != "npm/left-pad" {
		t.Errorf("identity from a purl = %q", got)
	}
	if got := domain.ComponentIdentity("", "Left_Pad"); got != "name:left-pad" {
		t.Errorf("identity from a name = %q", got)
	}
	if got := domain.ComponentIdentity("not a purl", ""); got != "" {
		t.Errorf("identity of nothing = %q", got)
	}
	if got := domain.ComponentKey(" pkg:npm/left-pad@1.0.0 ", "left-pad"); got != "pkg:npm/left-pad@1.0.0" {
		t.Errorf("key from a purl = %q", got)
	}
	if got := domain.ComponentKey("", " left-pad "); got != "name:left-pad" {
		t.Errorf("key from a name = %q", got)
	}
	if got := domain.ComponentKey("", ""); got != "" {
		t.Errorf("key of nothing = %q", got)
	}
	c := domain.LadderComponent{ReleaseID: "r1", Name: "left-pad", PURL: "pkg:npm/left-pad@1.0.0"}
	if c.Key() != "pkg:npm/left-pad@1.0.0" || c.Identity() != "npm/left-pad" {
		t.Errorf("component key %q identity %q", c.Key(), c.Identity())
	}
}

// Evidence orders by rung first, then by its texts, so the one shown is stable.
func TestEvidence_StrongerThan(t *testing.T) {
	base := domain.Evidence{Rung: 4, MatchedOn: "m", Field: "name", SourceVendor: "v", SourceName: "n"}
	weaker := []domain.Evidence{
		{Rung: 4, MatchedOn: "n", Field: "name", SourceVendor: "v", SourceName: "n"},
		{Rung: 4, MatchedOn: "m", Field: "path", SourceVendor: "v", SourceName: "n"},
		{Rung: 4, MatchedOn: "m", Field: "name", SourceVendor: "w", SourceName: "n"},
		{Rung: 4, MatchedOn: "m", Field: "name", SourceVendor: "v", SourceName: "o"},
	}
	for _, w := range weaker {
		if !base.StrongerThan(w) || w.StrongerThan(base) {
			t.Errorf("%+v must come before %+v", base, w)
		}
	}
	if stronger := (domain.Evidence{Rung: 2, MatchedOn: "z"}); !stronger.StrongerThan(base) {
		t.Error("a lower rung comes first whatever the texts")
	}
	if base.StrongerThan(base) {
		t.Error("evidence is not stronger than itself")
	}
}

func alias(t *testing.T, vendor, name, identity, state string) domain.Alias {
	t.Helper()
	a, err := domain.NewAliasStatement(vendor, name, identity, state, "checked by hand", "key:k1", t0)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// The index keeps one component per release and key, and leaves out a component with no key.
func TestLadderIndex_OneComponentPerKey(t *testing.T) {
	x := domain.NewLadderIndex([]domain.LadderComponent{
		{ReleaseID: "r1", Name: "httpd", PURL: "pkg:rpm/distro/httpd@2.4.57"},
		{ReleaseID: "r1", Name: "httpd", PURL: "pkg:rpm/distro/httpd@2.4.57"},
		{ReleaseID: "r2", Name: "httpd", PURL: "pkg:rpm/distro/httpd@2.4.57"},
		{ReleaseID: "r1"},
	})
	if x.Len() != 2 {
		t.Fatalf("indexed %d components, want 2", x.Len())
	}
	if x.Component(0).ReleaseID != "r1" || x.Component(1).ReleaseID != "r2" {
		t.Errorf("components = %+v, %+v", x.Component(0), x.Component(1))
	}
}

// Rung 2: the source states our package identity. Rung 3: a person confirmed the name, also
// when the two spellings differ. A rejected name is no tie; another tie to the same component
// still counts.
func TestLadder_IdentityAliasAndRejection(t *testing.T) {
	cs := []domain.LadderComponent{
		{ReleaseID: "r1", Name: "httpd", PURL: "pkg:rpm/distro/httpd@2.4.57"},
		{ReleaseID: "r1", Name: "left-pad", PURL: "pkg:npm/left-pad@1.3.0"},
		{ReleaseID: "r1", Name: "dashboard", PURL: "pkg:npm/dashboard@2.0.0"},
		{ReleaseID: "r2", Name: "dashboard"},
	}
	x := domain.NewLadderIndex(cs)
	book := domain.NewAliasBook([]domain.Alias{
		alias(t, "apache", "http_server", "pkg:rpm/distro/httpd@2.4.57", domain.AliasConfirmed),
		alias(t, "acme", "dashboard", "npm/dashboard", domain.AliasRejected),
		alias(t, "", "left-pad", "npm/left-pad", domain.AliasProposed),
	})
	line := domain.LineNames{
		Refs:     refs("apache:http_server", "acme:dashboard", "left-pad"),
		Packages: []string{"npm/left-pad"},
	}
	found, rejectedOnly := x.Candidates(line, book)
	got := map[string]string{}
	for i, e := range found {
		c := x.Component(i)
		got[c.ReleaseID+"/"+c.Name] = fmt.Sprintf("%d %s %s %s:%s", e.Rung, e.MatchedOn, e.Field, e.SourceVendor, e.SourceName)
	}
	want := map[string]string{
		"r1/httpd":     "3 apache:http-server alias apache:http-server",
		"r1/left-pad":  "2 npm/left-pad package_identity :",
		"r2/dashboard": "4 dashboard name acme:dashboard",
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("found = %v\n want %v", got, want)
	}
	if len(rejectedOnly) != 1 {
		t.Fatalf("rejectedOnly = %v", rejectedOnly)
	}
	for i := range rejectedOnly {
		if c := x.Component(i); c.ReleaseID != "r1" || c.Name != "dashboard" {
			t.Errorf("rejected only = %+v", c)
		}
	}

	// A proposed alias changes nothing: the name still ties on rung 4.
	found, _ = x.Candidates(domain.LineNames{Refs: refs("left-pad")}, book)
	if len(found) != 1 {
		t.Fatalf("proposed alias: found = %v", found)
	}
	for _, e := range found {
		if e.Rung != domain.RungName {
			t.Errorf("proposed alias rung = %d", e.Rung)
		}
	}

	// A confirmed alias for a pair whose names are alike shows as rung 3, once.
	same := domain.NewAliasBook([]domain.Alias{alias(t, "", "left-pad", "npm/left-pad", domain.AliasConfirmed)})
	found, _ = x.Candidates(domain.LineNames{Refs: refs("left-pad")}, same)
	for _, e := range found {
		if e.Rung != domain.RungAlias || e.Field != domain.FieldAlias {
			t.Errorf("confirmed alias on alike names = %+v", e)
		}
	}

	// A rejected name does not hide another tie to the same component.
	both := domain.NewAliasBook([]domain.Alias{alias(t, "acme", "dashboard", "npm/dashboard", domain.AliasRejected)})
	found, rejectedOnly = x.Candidates(domain.LineNames{Refs: refs("acme:dashboard"), Packages: []string{"npm/dashboard"}}, both)
	if len(rejectedOnly) != 0 {
		t.Errorf("a component with another tie is not rejected-only: %v", rejectedOnly)
	}
	const dashboard = 2 // cs[2], the npm dashboard of r1
	if x.Component(dashboard).PURL != "pkg:npm/dashboard@2.0.0" || found[dashboard].Rung != domain.RungIdentity {
		t.Errorf("identity tie beside a rejected name = %+v", found[dashboard])
	}
}
