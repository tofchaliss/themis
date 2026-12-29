package app

import (
	"reflect"
	"testing"

	"github.com/themis-project/themis/internal/intelligence/domain"
)

func TestMeasureOpenSearch(t *testing.T) {
	shown := [][]ShownDecision{
		{{Score: 0.6, SameCVE: true, SharesPackage: true}, {Score: 0.9, SharesPackage: true}, {Score: 0.7}},
		{{Score: 0.75}, {Score: 0.65}}, // nothing but unrelated decisions
		{},
	}
	got := MeasureOpenSearch(shown, []float64{0.7, 0.8})
	want := OpenSearchReport{
		Findings: 3, Shown: 5, SameCVE: 1, SharesPackage: 1, Unrelated: 3, OnlyUnrelated: 1,
		Cutoffs: []CutoffEffect{
			{Min: 0.7, Related: 2, Unrelated: 2, Bare: 1},
			{Min: 0.8, Related: 2, Unrelated: 0, Bare: 2},
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
}

func TestSharePackage(t *testing.T) {
	c := func(name, source string) []domain.PostureComponent {
		return []domain.PostureComponent{{Name: name, Source: source}}
	}
	for _, tc := range []struct {
		a, b []domain.PostureComponent
		want bool
	}{
		{c("perl-libs", "perl"), c("Perl", ""), true},
		{c("perl-libs", "perl"), c("perl-Errno", "perl"), true},
		{c("alpha", ""), c("beta", ""), false}, // two unknown sources are not a common one
		{nil, c("alpha", ""), false},
	} {
		if got := SharePackage(tc.a, tc.b); got != tc.want {
			t.Errorf("SharePackage(%v, %v) = %v", tc.a, tc.b, got)
		}
	}
}
