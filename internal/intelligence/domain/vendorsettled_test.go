package domain

import (
	"strings"
	"testing"
)

const (
	plainLibs     = "pkg:rpm/alpha/foo-libs@5.26.3-423.el8?arch=x86_64&upstream=foo-5.26.3-423.el8.src.rpm"
	plainAddon    = "pkg:rpm/alpha/foo-Addon@3.28-395.el8?upstream=foo-Addon-3.28-395.el8.src.rpm"
	otherPlain    = "pkg:rpm/alpha/bar@1.0-1.el8?upstream=bar-1.0-1.el8.src.rpm"
	moduleVersion = "4:5.32.1-473.module+el8.10.0+1616+0d20cc68"
)

func stmt(pkg, status, fixed string) VendorStatementView {
	return VendorStatementView{Package: pkg, Status: status, FixedVersion: fixed, Applicability: "applicable", CoversComponent: true}
}

func TestAssessmentComponentLines(t *testing.T) {
	na := stmt("Foo", "not_affected", "")
	moduleFix := []AttributedFix{{Package: "foo", Version: moduleVersion}}
	elsewhere := na
	elsewhere.Applicability = "not_applicable"
	uncovered := na
	uncovered.CoversComponent = false
	for name, tc := range map[string]struct {
		components []string
		classes    []string
		verdicts   []string
		statements []VendorStatementView
		fixes      []AttributedFix
		want       []string // the label each line must carry
	}{
		"module fix and module statement do not contradict a plain build": {
			components: []string{plainLibs, plainAddon},
			statements: []VendorStatementView{stmt("foo", "fixed", "foo:5.32-8100020240314.9fe1d287"), na},
			fixes:      moduleFix, want: []string{"SETTLED", "TO CHECK"},
		},
		"a plain fix contradicts": {
			components: []string{plainLibs}, statements: []VendorStatementView{na},
			fixes: []AttributedFix{{Package: "foo-libs", Version: "4:5.26.3-500.el8"}}, want: []string{"OPEN, CONFLICTING"},
		},
		"another vendor status contradicts": {
			components: []string{plainLibs}, statements: []VendorStatementView{na, stmt("foo", "affected", "")},
			want: []string{"OPEN, CONFLICTING"},
		},
		"an add-on the vendor calls affected stays open": {
			components: []string{plainLibs, plainAddon},
			statements: []VendorStatementView{na, stmt("foo-Addon", "affected", "")},
			fixes:      moduleFix, want: []string{"SETTLED", "OPEN"},
		},
		"an unrelated package stays open": {
			components: []string{plainLibs, otherPlain}, statements: []VendorStatementView{na},
			fixes: moduleFix, want: []string{"SETTLED", "OPEN"},
		},
		"an add-on stays open when no fix shows the flaw is the module's": {
			components: []string{plainLibs, plainAddon}, statements: []VendorStatementView{na},
			want: []string{"SETTLED", "OPEN"},
		},
		"a statement for another release or component settles nothing": {
			components: []string{plainLibs}, statements: []VendorStatementView{elsewhere, uncovered}, want: []string{"OPEN"},
		},
		"a module copy is not settled by a plain statement": {
			components: []string{
				"pkg:rpm/alpha/foo@5.32.1-1.module%2Bel8.10.0%2B1?upstream=foo-5.32.1-1.src.rpm",
				"pkg:rpm/alpha/foo@5.32.1-1.el8?rpmmod=foo%3A5.32",
			},
			statements: []VendorStatementView{na}, want: []string{"OPEN", "OPEN"},
		},
		"cleared, scope and non-rpm lines are unchanged": {
			components: []string{plainLibs, plainLibs, "pkg:pypi/foo@1.0"},
			classes:    []string{"carrier", "scope", ""}, verdicts: []string{"cleared_vendor_fix", "", ""},
			statements: []VendorStatementView{na}, want: []string{"CLEARED", "scope-class", "OPEN"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			lines := FindingAssessment{
				Finding:          FindingView{Components: tc.components, ClaimClasses: tc.classes, VerdictStates: tc.verdicts},
				VendorStatements: tc.statements, Knowledge: FaultlineView{Fixes: tc.fixes},
			}.ComponentLines()
			if len(lines) != len(tc.want) {
				t.Fatalf("lines = %v", lines)
			}
			for i, want := range tc.want {
				if !strings.HasPrefix(lines[i], tc.components[i]+" — "+want) {
					t.Errorf("line %d = %q, want label %q", i, lines[i], want)
				}
			}
		})
	}
}

func TestParseRPMComponentOddInput(t *testing.T) {
	for in, want := range map[string]string{
		"foo":                 "foo",
		"foo-1.src.rpm":       "",
		"foo-bar-1-2.src.rpm": "foo-bar",
	} {
		if got := sourceName(in); got != want {
			t.Errorf("sourceName(%q) = %q, want %q", in, got, want)
		}
	}
	if got := unescape("%zz"); got != "%zz" {
		t.Errorf("unescape = %q", got)
	}
	if _, ok := parseRPMComponent("pkg:rpm/alpha/@1"); ok {
		t.Error("a purl with no name must not parse")
	}
}
