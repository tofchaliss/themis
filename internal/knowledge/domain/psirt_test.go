package domain_test

import (
	"fmt"
	"testing"

	"github.com/themis-project/themis/internal/knowledge/domain"
)

// EDR-PSIRT-01 Q1 (name match): both sides compare in one spelling.
func TestNormalizeProductName(t *testing.T) {
	for in, want := range map[string]string{
		" HTTP_Server ": "http-server",
		"lib foo":       "lib-foo",
		"openssl":       "openssl",
		"":              "",
	} {
		if got := domain.NormalizeProductName(in); got != want {
			t.Errorf("NormalizeProductName(%q) = %q, want %q", in, got, want)
		}
	}
}

// NVD's CPE products are taken whole; a CNA entry "vendor:product[:package]" gives its product
// and package, the vendor only when it is the whole entry; short names and "n/a" never match.
func TestAffectedNames(t *testing.T) {
	got := domain.AffectedNames(
		[]string{"libxml2", "go", "Http_Server"},
		[]string{"example:libfoo:libfoo-core", "lonevendor", "acme:n/a", "acme:ui"},
	)
	if fmt.Sprint(got) != "[http-server libfoo libfoo-core libxml2 lonevendor]" {
		t.Errorf("AffectedNames = %v", got)
	}
	if got := domain.AffectedNames(nil, nil); len(got) != 0 {
		t.Errorf("no input = %v", got)
	}
}

// AffectedRefs keeps the vendor beside each product or package; a bare entry has none, and an
// "n/a" vendor reads as none.
func TestAffectedRefs(t *testing.T) {
	got := domain.AffectedRefs([]string{"Go-OpenAPI:runtime", "example:libfoo:libfoo-core", "lonevendor", "n/a:libbar", "acme:ui", "acme:n/a", "example:libfoo"})
	if fmt.Sprint(got) != "[{ libbar} {example libfoo} {example libfoo-core} { lonevendor} {go-openapi runtime}]" {
		t.Errorf("AffectedRefs = %v", got)
	}
	if got := domain.AffectedRefs(nil); len(got) != 0 {
		t.Errorf("no input = %v", got)
	}
}

func refs(entries ...string) []domain.AffectedRef { return domain.AffectedRefs(entries) }
