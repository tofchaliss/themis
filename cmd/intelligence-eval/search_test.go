//go:build llm

package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/themis-project/themis/internal/intelligence/adapters/store"
	"github.com/themis-project/themis/internal/intelligence/domain"
)

// manyFlawsOnePackage is the weak point the measurement exists to show: every CVE on one package
// and severity has the same vector, so the five results are picked by the tie-break.
func manyFlawsOnePackage() []store.EmbeddingRecord {
	var out []store.EmbeddingRecord
	for _, rel := range []string{"R1", "R2"} {
		for i := range 8 {
			cve := fmt.Sprintf("CVE-2026-%d", i)
			out = append(out, store.EmbeddingRecord{
				FindingID: rel + cve, FaultlineID: "FL-" + cve, ReleaseID: rel, CVE: cve,
				Component: "pkg:rpm/alpha@1.0", Stance: "affected", Vector: []float32{1, 1}, TextHash: "same",
			})
		}
	}
	return out
}

func TestMeasureIndexSeesTheMissedSameCVE(t *testing.T) {
	r := measureIndex(context.Background(), manyFlawsOnePackage(), nil, 5, 0)
	if r.Decisions != 16 || r.Asked != 16 || r.Found != 10 || r.First != 2 || r.SharedText != 16 || r.Empty != 0 {
		t.Errorf("got %+v", r)
	}
	var b strings.Builder
	printSearch(&b, r, nil, 5, 2)
	for _, want := range []string{"10/16 (62%)", "2/16 (12%)", "0/2    CVE-2026-5", "THEMIS_GOVERNANCE_URL is not set"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("the report lacks %q:\n%s", want, b.String())
		}
	}
	if strings.Contains(b.String(), "CVE-2026-7") {
		t.Errorf("--worst 2 listed a third CVE:\n%s", b.String())
	}
}

type brokenComparisons struct{}

func (brokenComparisons) GetReleaseComparison(context.Context, string, string) (domain.ReleaseComparison, error) {
	return domain.ReleaseComparison{}, errors.New("down")
}

func TestComparisonFailuresAreReportedOncePerPair(t *testing.T) {
	cmp := &countedComparisons{next: brokenComparisons{}, seen: map[[2]string]comparison{}}
	r := measureIndex(context.Background(), manyFlawsOnePackage(), cmp, 5, 0)
	var b strings.Builder
	printSearch(&b, r, cmp, 5, 0)
	if !strings.Contains(b.String(), "2 of 2 release comparisons could not be read") {
		t.Errorf("report:\n%s", b.String())
	}
}

// The exact lookup answers when the similarity search has nothing.
func TestExactLookupStandsInForAnUnusableVector(t *testing.T) {
	recs := manyFlawsOnePackage()
	for i := range recs {
		recs[i].Vector = []float32{0, 0}
	}
	if r := measureIndex(context.Background(), recs, nil, 5, 0); r.Found != 16 || r.First != 16 {
		t.Errorf("got %+v", r)
	}
}

func TestParseMinScore(t *testing.T) {
	for in, want := range map[string]float64{"": 0, "0": 0, "0.95": 0.95, "95": -1, "1": -1, "x": -1, "-0.1": -1} {
		got, err := parseMinScore(in)
		if (err != nil) != (want < 0) || (err == nil && got != want) {
			t.Errorf("%q: got %v, %v", in, got, err)
		}
	}
}
