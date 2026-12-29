package app

import (
	"math"
	"reflect"
	"testing"

	"github.com/themis-project/themis/internal/intelligence/domain"
)

func TestMeasureSearch(t *testing.T) {
	decisions := []PastDecision{
		// CVE-1 is decided in three releases and shares its search text with CVE-2.
		{FindingID: "a", ReleaseID: "R1", CVE: "CVE-1", Component: "alpha", TextHash: "t1"},
		{FindingID: "b", ReleaseID: "R2", CVE: "CVE-1", Component: "alpha", TextHash: "t1"},
		{FindingID: "c", ReleaseID: "R3", CVE: "CVE-1", Component: "alpha", TextHash: "t1"},
		{FindingID: "d", ReleaseID: "R1", CVE: "CVE-2", Component: "alpha", TextHash: "t1"},
		// CVE-3 is decided in two releases, CVE-4 in two, CVE-5 in two.
		{FindingID: "e", ReleaseID: "R1", CVE: "CVE-3", Component: "beta", TextHash: "t2"},
		{FindingID: "f", ReleaseID: "R2", CVE: "CVE-3", Component: "beta", TextHash: "t2"},
		{FindingID: "g", ReleaseID: "R1", CVE: "CVE-4", TextHash: "t3"},
		{FindingID: "h", ReleaseID: "R2", CVE: "CVE-4", TextHash: "t3"},
		{FindingID: "i", ReleaseID: "R1", CVE: "CVE-5", TextHash: "t4"},
		{FindingID: "j", ReleaseID: "R2", CVE: "CVE-5", TextHash: "t4"},
	}
	hit := func(cve, stance string) domain.PrecedentPosition {
		return domain.PrecedentPosition{SourceCVE: cve, Stance: stance}
	}
	results := map[string][]domain.PrecedentPosition{
		"a": {hit("CVE-2", "affected"), hit("CVE-1", "not_affected")}, // found, not first; mixed
		"b": {hit("CVE-2", "affected")},                               // missed
		"c": {{ExactCVE: true, Stance: "affected"}},                   // found by the exact lookup
		"d": {hit("CVE-1", "affected")},                               // nothing to find: not asked
		"e": {hit("CVE-3", "affected")},
		"f": {hit("CVE-3", "affected")},
		// g to j: the search returns nothing
	}
	got := MeasureSearch(decisions, func(d PastDecision) []domain.PrecedentPosition { return results[d.FindingID] })

	want := SearchReport{
		Decisions: 10, CVEs: 5, Releases: 3,
		Asked: 9, Found: 4, First: 3,
		ByCVE: []CVESearch{
			{CVE: "CVE-4", Asked: 2},
			{CVE: "CVE-5", Asked: 2},
			{CVE: "CVE-1", Component: "alpha", Asked: 3, Found: 2, First: 1},
			{CVE: "CVE-3", Component: "beta", Asked: 2, Found: 2, First: 2},
		},
		SharedText: 4, Mixed: 1, Empty: 4,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
	if f, want := got.FoundPerCVE(), (2.0/3+1)/4; math.Abs(f-want) > 1e-9 {
		t.Errorf("FoundPerCVE = %v, want %v", f, want)
	}
	if f, want := got.FirstPerCVE(), (1.0/3+1)/4; math.Abs(f-want) > 1e-9 {
		t.Errorf("FirstPerCVE = %v, want %v", f, want)
	}
}

// More asks sort first among CVEs missed equally often.
func TestMeasureSearchOrdersTheWorstFirst(t *testing.T) {
	var decisions []PastDecision
	for _, d := range [][2]string{{"CVE-1", "R1"}, {"CVE-1", "R2"}, {"CVE-2", "R1"}, {"CVE-2", "R2"}, {"CVE-2", "R3"}} {
		decisions = append(decisions, PastDecision{CVE: d[0], ReleaseID: d[1]})
	}
	got := MeasureSearch(decisions, func(PastDecision) []domain.PrecedentPosition { return nil })
	if len(got.ByCVE) != 2 || got.ByCVE[0].CVE != "CVE-2" {
		t.Errorf("order = %+v", got.ByCVE)
	}
}

func TestMeasureSearchWithNothingToAsk(t *testing.T) {
	got := MeasureSearch(nil, nil)
	if got.FoundPerCVE() != 0 || got.FirstPerCVE() != 0 || got.Asked != 0 {
		t.Errorf("empty index: %+v", got)
	}
}
